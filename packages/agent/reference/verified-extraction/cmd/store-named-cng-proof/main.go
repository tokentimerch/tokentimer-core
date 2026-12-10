//go:build reviewedrecoveryexperiment

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	extraction "tokentimer-verified-extraction"
)

const maxInput = 710 << 10

// The protected runner supplies the scoped request and the pinned public keys.
// This command performs the join over retained bytes. It opens no log, performs
// no key operation, and makes no statement about the whole observation window.
func run(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	if err != nil || len(data) == 0 || len(data) > maxInput {
		return errors.New("bounded named CNG proof input required")
	}
	var request struct {
		Scope       extraction.StoreNamedCNGGenerationScope    `json:"scope"`
		Evidence    extraction.StoreNamedCNGGenerationEvidence `json:"evidence"`
		AuditPublic ed25519.PublicKey                          `json:"auditPublicKey"`
		CallPublic  ed25519.PublicKey                          `json:"callPublicKey"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return errors.New("invalid named CNG proof input")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("unexpected data follows named CNG proof input")
	}
	id, err := extraction.VerifyStoreNamedCNGGeneration(request.Scope, request.Evidence, request.AuditPublic, request.CallPublic)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		RecordID string `json:"recordId"`
	}{RecordID: strconv.FormatUint(id, 10)})
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
