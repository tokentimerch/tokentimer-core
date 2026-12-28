//go:build windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var applianceDestinationKind = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

type applianceVendorBinding struct {
	IntentSHA256    string `json:"intentSha256"`
	DestinationKind string `json:"destinationKind"`
	ApplianceSHA256 string `json:"applianceSha256"`
	OriginSHA256    string `json:"originSha256"`
}

// inheritedVendorBinding finds the binding under which the first owner in this
// chain reserved its aliases. It returns nil when no prior owner reserved any,
// and refuses a renewal that names a different appliance or origin.
func inheritedVendorBinding(parent registry.Key, trusted map[string]bool, ancestors [][]byte, request applianceLedgerRequest) ([]byte, error) {
	for _, contents := range ancestors {
		owner, _, err := decodeApplianceOwner(contents)
		if err != nil {
			return nil, err
		}
		saved, err := readApplianceRecordBytes(parent, trusted, "Exclusion-Operation-"+owner.OperationID, applianceLedgerRecordLimit)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			continue
		}
		var binding applianceVendorBinding
		if err != nil || json.Unmarshal(saved, &binding) != nil || binding.DestinationKind != request.DestinationKind ||
			binding.ApplianceSHA256 != request.ApplianceSHA256 || binding.OriginSHA256 != request.OriginSHA256 {
			return nil, applianceLedgerUnavailable
		}
		return saved, nil
	}
	return nil, nil
}

func runApplianceVendorExclusion(parent registry.Key, trusted map[string]bool, sddl string, request applianceLedgerRequest, output io.Writer) error {
	if request.Sequence != 0 || request.PreviousSHA256 != "" || request.Checkpoint != "" ||
		!applianceDestinationKind.MatchString(request.DestinationKind) ||
		!applianceDigest.MatchString(request.ApplianceSHA256) || !applianceDigest.MatchString(request.OriginSHA256) {
		return applianceLedgerUnavailable
	}
	intent, err := base64.StdEncoding.Strict().DecodeString(request.Record)
	if err != nil || base64.StdEncoding.EncodeToString(intent) != request.Record {
		return applianceLedgerUnavailable
	}
	operation, chain, err := confirmCheckpointOwner(parent, trusted, intent)
	if err != nil {
		return err
	}
	// Alias keys are deliberately independent of the controller domain and
	// workspace. The final operation key caps an owner at one pair of aliases.
	keys := []string{
		"Exclusion-Appliance-" + checkpointSHA256([]byte(request.DestinationKind+"\n"+request.ApplianceSHA256)),
		"Exclusion-Origin-" + checkpointSHA256([]byte(request.DestinationKind+"\n"+request.OriginSHA256)),
		"Exclusion-Operation-" + operation,
	}
	binding, err := json.Marshal(applianceVendorBinding{checkpointSHA256(intent), request.DestinationKind, request.ApplianceSHA256, request.OriginSHA256})
	if err != nil {
		return applianceLedgerUnavailable
	}
	aliasBinding, err := inheritedVendorBinding(parent, trusted, chain[:len(chain)-1], request)
	if err != nil {
		return err
	}
	acquired := keys
	expected := [][]byte{binding, binding, binding}
	if aliasBinding != nil {
		// The first owner's aliases stay in place. A renewal adds only its own
		// operation record, after confirming that those aliases are intact.
		for _, name := range keys[:2] {
			if readApplianceRecord(parent, trusted, name, aliasBinding) != nil {
				return applianceLedgerUnavailable
			}
		}
		acquired = keys[2:]
		expected[0], expected[1] = aliasBinding, aliasBinding
	}
	status := "vendor-exclusion-owned"
	if request.Command == "vendor-exclusion-acquire" {
		// Avoid acquiring any aliases on a known existing hold. Exclusive
		// creates close the race with a different owner after this read.
		for _, name := range acquired {
			key, err := openApplianceKey(parent, name, registry.QUERY_VALUE)
			if err == nil {
				key.Close()
			}
			if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				return applianceLedgerUnavailable
			}
		}
		for _, name := range acquired {
			created, err := createApplianceRecord(parent, trusted, sddl, name, binding)
			if err != nil || !created {
				// Earlier reservations stay fenced if a later one is uncertain.
				return applianceLedgerUnavailable
			}
		}
		status = "vendor-exclusion-acquired"
	}
	for index, name := range keys {
		if readApplianceRecord(parent, trusted, name, expected[index]) != nil {
			return applianceLedgerUnavailable
		}
	}
	return json.NewEncoder(output).Encode(struct {
		Status string `json:"status"`
	}{Status: status})
}
