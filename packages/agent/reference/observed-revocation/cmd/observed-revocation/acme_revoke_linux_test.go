package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func TestLoadCertbotSigner(t *testing.T) {
	id := strings.Repeat("a", 32)
	dir := filepath.Join(t.TempDir(), id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(jose.JSONWebKey{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "private_key.json")
	account := "https://ca.example.test/acme/account/1"
	if err := os.WriteFile(keyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "regr.json"), []byte(`{"uri":"`+account+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	signer, err := loadCertbotSigner(dir, id, account)
	if err != nil || !key.PublicKey.Equal(signer.Public()) {
		t.Fatal("exact private account key was not loaded")
	}
	if _, err := loadCertbotSigner(dir, id, account+"0"); err == nil {
		t.Fatal("loaded the wrong account")
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCertbotSigner(dir, id, account); err == nil {
		t.Fatal("loaded a group/world-readable account key")
	}
	if err := os.Rename(keyPath, filepath.Join(dir, "different-key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "different-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("different-key", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCertbotSigner(dir, id, account); err == nil {
		t.Fatal("followed an account key symlink")
	}
}

func TestACMECommandRefusesUnapprovedOriginBeforeSend(t *testing.T) {
	var output bytes.Buffer
	request := strings.NewReader(`{"directoryUrl":"https://other.example.test/dir","approvedOrigin":"https://ca.example.test","reason":0}` + "\n")
	if err := runACME(request, &output); err != nil {
		t.Fatal(err)
	}
	if output.String() != "{\"status\":\"pre_send_failure\"}\n" {
		t.Fatal("expected refusal without a send gate")
	}
}
