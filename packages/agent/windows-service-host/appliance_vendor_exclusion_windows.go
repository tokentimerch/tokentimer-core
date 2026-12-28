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
	operation, err := confirmCheckpointOwner(parent, trusted, intent)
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
	binding, err := json.Marshal(struct {
		IntentSHA256    string `json:"intentSha256"`
		DestinationKind string `json:"destinationKind"`
		ApplianceSHA256 string `json:"applianceSha256"`
		OriginSHA256    string `json:"originSha256"`
	}{checkpointSHA256(intent), request.DestinationKind, request.ApplianceSHA256, request.OriginSHA256})
	if err != nil {
		return applianceLedgerUnavailable
	}
	status := "vendor-exclusion-owned"
	if request.Command == "vendor-exclusion-acquire" {
		// Avoid acquiring any aliases on a known existing hold. Exclusive
		// creates close the race with a different owner after this read.
		for _, name := range keys {
			key, err := openApplianceKey(parent, name, registry.QUERY_VALUE)
			if err == nil {
				key.Close()
			}
			if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
				return applianceLedgerUnavailable
			}
		}
		for _, name := range keys {
			created, err := createApplianceRecord(parent, trusted, sddl, name, binding)
			if err != nil || !created {
				// Earlier reservations stay fenced if a later one is uncertain.
				return applianceLedgerUnavailable
			}
		}
		status = "vendor-exclusion-acquired"
	}
	for _, name := range keys {
		if readApplianceRecord(parent, trusted, name, binding) != nil {
			return applianceLedgerUnavailable
		}
	}
	return json.NewEncoder(output).Encode(struct {
		Status string `json:"status"`
	}{Status: status})
}
