package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
)

const (
	actorScope = "certops-adcs-store-etw-actor-v1"
	traceScope = "certops-adcs-store-native-process-trace-v1"
)

type traceAnchor struct {
	ObservationRunID string `json:"observationRunId"`
	SessionGUID      string `json:"sessionGuid"`
	AfterOrdinal     string `json:"afterOrdinal"`
	Computer         string `json:"computer"`
}

type traceReceipt struct {
	Scope        string          `json:"scope"`
	Kind         string          `json:"kind"`
	Binding      json.RawMessage `json:"binding"`
	Nonce        string          `json:"nonce"`
	Anchor       traceAnchor     `json:"anchor"`
	LossFileTime string          `json:"lossFileTime,omitempty"`
	WindowSHA256 string          `json:"windowSha256,omitempty"`
}

type signedFrame struct {
	ReceiptBase64   string `json:"receiptBase64"`
	SignatureBase64 string `json:"signatureBase64"`
	WindowBase64    string `json:"windowBase64,omitempty"`
}

func spkiSHA256(public ed25519.PublicKey) string {
	der := append([]byte{
		0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
	}, public...)
	sum := sha256.Sum256(der)
	return hexEncode(sum[:])
}

func signTrace(kind string, binding json.RawMessage, nonce string, anchor traceAnchor, key ed25519.PrivateKey, window []byte, lossFileTime string) (signedFrame, error) {
	if len(key) != ed25519.PrivateKeySize || !json.Valid(binding) {
		return signedFrame{}, errors.New("trace signature input invalid")
	}
	receipt := traceReceipt{Scope: traceScope, Kind: kind, Binding: json.RawMessage(binding), Nonce: nonce, Anchor: anchor}
	if kind == "final" {
		if len(window) == 0 || lossFileTime == "" {
			return signedFrame{}, errors.New("final trace window required")
		}
		sum := sha256.Sum256(window)
		receipt.LossFileTime = lossFileTime
		receipt.WindowSHA256 = hexEncode(sum[:])
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return signedFrame{}, err
	}
	frame := signedFrame{
		ReceiptBase64:   base64.StdEncoding.EncodeToString(raw),
		SignatureBase64: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)),
	}
	if kind == "final" {
		frame.WindowBase64 = base64.StdEncoding.EncodeToString(window)
	}
	return frame, nil
}

func hexEncode(in []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(in)*2)
	for i, b := range in {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}
