//go:build windows

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func decodeApplianceOwner(contents []byte) (applianceLedgerRecord, string, error) {
	var record applianceLedgerRecord
	root, err := applianceRecordKey(contents)
	if err != nil || !strings.HasPrefix(root, "Owner-") || json.Unmarshal(contents, &record) != nil {
		return record, "", applianceLedgerUnavailable
	}
	return record, root, nil
}

// readApplianceOwnerChain returns every owner of one mutation domain, oldest
// first. Each successor key is derived from its predecessor's exact bytes, so
// a predecessor can have only one successor and no record is ever replaced.
// Only an absent successor ends the chain; a partial one blocks it.
func readApplianceOwnerChain(parent registry.Key, trusted map[string]bool, root string) ([][]byte, error) {
	var chain [][]byte
	visited := map[string]bool{}
	for name := root; !visited[name]; {
		visited[name] = true
		contents, err := readApplianceRecordBytes(parent, trusted, name, applianceLedgerRecordLimit)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && len(chain) > 0 {
			return chain, nil
		}
		if err != nil {
			return nil, applianceLedgerUnavailable
		}
		if _, domain, err := decodeApplianceOwner(contents); err != nil || domain != root {
			return nil, applianceLedgerUnavailable
		}
		chain = append(chain, contents)
		name = "Owner-Next-" + checkpointSHA256(contents)
	}
	return nil, applianceLedgerUnavailable
}

// confirmApplianceOwner accepts only the current owner and returns the whole chain.
func confirmApplianceOwner(parent registry.Key, trusted map[string]bool, contents []byte) ([][]byte, error) {
	_, root, err := decodeApplianceOwner(contents)
	if err != nil {
		return nil, err
	}
	chain, err := readApplianceOwnerChain(parent, trusted, root)
	if err != nil || !bytes.Equal(chain[len(chain)-1], contents) {
		return nil, applianceLedgerUnavailable
	}
	return chain, nil
}

func runApplianceOwnerRenewal(parent registry.Key, trusted map[string]bool, sddl string, request applianceLedgerRequest, output io.Writer) error {
	contents, err := base64.StdEncoding.Strict().DecodeString(request.Record)
	if err != nil || base64.StdEncoding.EncodeToString(contents) != request.Record ||
		request.Sequence != 0 || request.Checkpoint != "" ||
		request.DestinationKind != "" || request.ApplianceSHA256 != "" || request.OriginSHA256 != "" {
		return applianceLedgerUnavailable
	}
	next, root, err := decodeApplianceOwner(contents)
	if err != nil {
		return err
	}
	chain, err := readApplianceOwnerChain(parent, trusted, root)
	if err != nil {
		return err
	}
	tip := chain[len(chain)-1]
	reply := struct {
		Status string `json:"status"`
		Owner  string `json:"owner,omitempty"`
	}{}
	if request.Command == "owner-current" {
		if request.PreviousSHA256 != "" || request.ObservationSHA256 != "" || request.FingerprintSHA256 != "" {
			return applianceLedgerUnavailable
		}
		reply.Status, reply.Owner = "owner-current", base64.StdEncoding.EncodeToString(tip)
		return json.NewEncoder(output).Encode(reply)
	}
	if !applianceDigest.MatchString(request.ObservationSHA256) || !applianceDigest.MatchString(request.FingerprintSHA256) {
		return applianceLedgerUnavailable
	}
	observation := "Owner-Observed-" + request.ObservationSHA256
	switch request.Command {
	case "owner-observe":
		// Evidence only. Recording an observation never grants another write.
		if request.PreviousSHA256 != "" || !bytes.Equal(tip, contents) {
			return applianceLedgerUnavailable
		}
		fingerprint := []byte(request.FingerprintSHA256)
		if _, err := createApplianceRecord(parent, trusted, sddl, observation, fingerprint); err != nil {
			return err
		}
		if readApplianceRecord(parent, trusted, observation, fingerprint) != nil {
			return applianceLedgerUnavailable
		}
		reply.Status = "owner-observed"
	case "owner-extend":
		previous := checkpointSHA256(tip)
		if request.PreviousSHA256 != previous {
			return applianceLedgerUnavailable
		}
		for _, prior := range chain {
			record, _, err := decodeApplianceOwner(prior)
			if err != nil || record.OperationID == next.OperationID || record.JobID == next.JobID ||
				record.OwnerClaimID == next.OwnerClaimID {
				return applianceLedgerUnavailable
			}
		}
		observed, err := readApplianceRecordBytes(parent, trusted, observation, applianceLedgerRecordLimit)
		if err != nil || !applianceDigest.Match(observed) || string(observed) == request.FingerprintSHA256 {
			return applianceLedgerUnavailable
		}
		created, err := createApplianceRecord(parent, trusted, sddl, "Owner-Next-"+previous, contents)
		if err != nil {
			return err
		}
		reply.Status = "held"
		if created {
			reply.Status = "owner-extended"
		}
	default:
		return applianceLedgerUnavailable
	}
	return json.NewEncoder(output).Encode(reply)
}
