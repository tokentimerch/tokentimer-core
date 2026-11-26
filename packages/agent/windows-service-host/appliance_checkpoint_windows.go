//go:build windows

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const checkpointLimit = 16 * 1024
const checkpointRecordLimit = 24 * 1024
const checkpointCountLimit = 32

type applianceCheckpoint struct {
	Sequence       int    `json:"sequence"`
	PreviousSHA256 string `json:"previousSha256"`
	Data           string `json:"data"`
}

func checkpointKey(operation string, sequence int) string {
	return "Checkpoint-" + operation + "-" + strconv.Itoa(sequence)
}

func checkpointBytes(encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) == 0 || len(data) > checkpointLimit || !json.Valid(data) ||
		!bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || base64.StdEncoding.EncodeToString(data) != encoded {
		return nil, applianceLedgerUnavailable
	}
	return data, nil
}

func checkpointSHA256(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func confirmCheckpointOwner(parent registry.Key, trusted map[string]bool, intentBytes []byte) (string, error) {
	intentName, err := applianceRecordKey(intentBytes)
	if err != nil || !strings.HasPrefix(intentName, "Intent-") || readApplianceRecord(parent, trusted, intentName, intentBytes) != nil {
		return "", applianceLedgerUnavailable
	}
	var record applianceLedgerRecord
	if json.Unmarshal(intentBytes, &record) != nil {
		return "", applianceLedgerUnavailable
	}
	owner := applianceLedgerRecord{Version: 1, WorkspaceID: strings.ToLower(record.WorkspaceID), JobID: record.OwnerJobID,
		OwnerClaimID: record.OwnerClaimID, OperationID: record.OperationID, MutationDomainSHA256: record.MutationDomainSHA256}
	ownerBytes, _ := json.Marshal(owner)
	ownerBytes = append(ownerBytes, '\n')
	name, err := applianceRecordKey(ownerBytes)
	if err != nil || readApplianceRecord(parent, trusted, name, ownerBytes) != nil {
		return "", applianceLedgerUnavailable
	}
	return record.OperationID, nil
}

func loadApplianceCheckpoints(parent registry.Key, trusted map[string]bool, operation string) ([]string, string, error) {
	history := make([]string, 0, checkpointCountLimit)
	previous := ""
	for sequence := 1; sequence <= checkpointCountLimit; sequence++ {
		bytesIn, err := readApplianceRecordBytes(parent, trusted, checkpointKey(operation, sequence), checkpointRecordLimit)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			continue
		}
		var row applianceCheckpoint
		if err != nil || sequence != len(history)+1 || json.Unmarshal(bytesIn, &row) != nil ||
			row.Sequence != sequence || row.PreviousSHA256 != previous {
			return nil, "", applianceLedgerUnavailable
		}
		canonical, err := json.Marshal(row)
		if err != nil || !bytes.Equal(canonical, bytesIn) {
			return nil, "", applianceLedgerUnavailable
		}
		data, err := checkpointBytes(row.Data)
		if err != nil {
			return nil, "", err
		}
		history = append(history, row.Data)
		previous = checkpointSHA256(data)
	}
	return history, previous, nil
}

func runApplianceCheckpoints(parent registry.Key, trusted map[string]bool, sddl string, request applianceLedgerRequest, output io.Writer) error {
	intent, err := base64.StdEncoding.Strict().DecodeString(request.Record)
	if err != nil || base64.StdEncoding.EncodeToString(intent) != request.Record {
		return applianceLedgerUnavailable
	}
	operation, err := confirmCheckpointOwner(parent, trusted, intent)
	if err != nil {
		return err
	}
	history, previous, err := loadApplianceCheckpoints(parent, trusted, operation)
	if err != nil {
		return err
	}
	if request.Command == "checkpoint-read" {
		if request.Sequence != 0 || request.PreviousSHA256 != "" || request.Checkpoint != "" {
			return applianceLedgerUnavailable
		}
		// If a prior process died near its write-through boundary, flush before
		// returning any discovered content as recovery evidence. No key is changed.
		if len(history) > 0 && flushApplianceKey(parent) != nil {
			return applianceLedgerUnavailable
		}
		return json.NewEncoder(output).Encode(struct {
			Status      string   `json:"status"`
			Checkpoints []string `json:"checkpoints"`
		}{Status: "checkpoint-series", Checkpoints: history})
	}
	if request.Sequence != len(history)+1 || request.Sequence > checkpointCountLimit ||
		request.PreviousSHA256 != previous {
		return applianceLedgerUnavailable
	}
	if _, err := checkpointBytes(request.Checkpoint); err != nil {
		return err
	}
	record, err := json.Marshal(applianceCheckpoint{Sequence: request.Sequence,
		PreviousSHA256: previous, Data: request.Checkpoint})
	if err != nil {
		return applianceLedgerUnavailable
	}
	created, err := createBoundedApplianceRecord(parent, trusted, sddl, checkpointKey(operation, request.Sequence), record, checkpointRecordLimit)
	if err != nil || !created {
		return applianceLedgerUnavailable
	}
	return json.NewEncoder(output).Encode(struct {
		Status string `json:"status"`
	}{Status: "checkpoint-created"})
}
