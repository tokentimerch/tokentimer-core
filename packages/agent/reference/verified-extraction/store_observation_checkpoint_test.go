//go:build reviewedrecoveryexperiment

package verifiedextraction

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"
)

func storeCheckpointFixture(t *testing.T) (*StoreCheckpointVerifier, ed25519.PrivateKey, storeCheckpoint, [32]byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	binding := StoreObservationBinding{ArchiveSHA256: strings.Repeat("a", 64), CollectorSHA256: strings.Repeat("b", 64),
		PreparationSHA256: strings.Repeat("c", 64), ObservationRunID: strings.Repeat("a", 32),
		CaptureID: strings.Repeat("b", 32), ExpiresUnixMs: now.Add(time.Minute).UnixMilli()}
	var challenge [32]byte
	challenge[0] = 13
	cp := storeCheckpoint{Schema: storeCheckpointSchema, Binding: binding,
		Host: StoreObservationHost{PID: 42, CreatedTime: "01abc00000000000"}, Challenge: hex.EncodeToString(challenge[:]), IssuedMs: now.UnixMilli()}
	baselines := make(map[string]string)
	for _, source := range storeSources {
		initial := fmt.Sprintf("%x", sha256.Sum256([]byte(source+"-baseline")))
		cut := fmt.Sprintf("%x", sha256.Sum256([]byte(source+"-cut-one")))
		baselines[source] = initial
		cp.Sources = append(cp.Sources, storeSourceCheckpoint{Source: source, Sequence: 1,
			ObservedMs: now.UnixMilli(), PreviousSHA: initial, RetainedSHA: cut})
	}
	v, err := NewStoreCheckpointVerifier(binding, public, baselines)
	if err != nil {
		t.Fatal(err)
	}
	return v, private, cp, challenge
}

func signStoreCheckpoint(t *testing.T, checkpoint storeCheckpoint, key ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	raw, err := json.Marshal(checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ed25519.Sign(key, raw)
}

func TestStoreCheckpointVerifierAcceptsTheEightHourStoreLease(t *testing.T) {
	_, key, checkpoint, challenge := storeCheckpointFixture(t)
	baselines := make(map[string]string)
	for _, source := range checkpoint.Sources {
		baselines[source.Source] = source.PreviousSHA
	}
	now := time.Now()
	checkpoint.Binding.ExpiresUnixMs = now.Add(8 * time.Hour).UnixMilli()
	public := key.Public().(ed25519.PublicKey)
	verifier, err := NewStoreCheckpointVerifier(checkpoint.Binding, public, baselines)
	if err != nil {
		t.Fatal(err)
	}
	raw, signed := signStoreCheckpoint(t, checkpoint, key)
	if err := verifier.verifyAt(checkpoint.Host, challenge, raw, signed, now); err != nil {
		t.Fatal(err)
	}
	if verifier.binding.ExpiresUnixMs != checkpoint.Binding.ExpiresUnixMs {
		t.Fatal("the verifier replaced the original Store expiry")
	}
	checkpoint.Binding.ExpiresUnixMs = now.Add(8*time.Hour + time.Minute).UnixMilli()
	if _, err := NewStoreCheckpointVerifier(checkpoint.Binding, public, baselines); err == nil {
		t.Fatal("an expiry above eight hours was accepted")
	}
}

func TestStoreCheckpointVerifierAcceptsOnlyTheCurrentAuthenticatedChain(t *testing.T) {
	v, key, checkpoint, challenge := storeCheckpointFixture(t)
	now := time.UnixMilli(checkpoint.IssuedMs)
	raw, signature := signStoreCheckpoint(t, checkpoint, key)
	if err := v.verifyAt(checkpoint.Host, challenge, raw, signature, now); err != nil {
		t.Fatal(err)
	}
	challenge[0]++
	checkpoint.Challenge = hex.EncodeToString(challenge[:])
	checkpoint.IssuedMs += 300
	for index, source := range checkpoint.Sources {
		checkpoint.Sources[index] = storeSourceCheckpoint{Source: source.Source, Sequence: 2,
			ObservedMs: checkpoint.IssuedMs, PreviousSHA: source.RetainedSHA,
			RetainedSHA: fmt.Sprintf("%x", sha256.Sum256([]byte(source.Source+"-cut-two")))}
	}
	raw, signature = signStoreCheckpoint(t, checkpoint, key)
	now = now.Add(300 * time.Millisecond)
	if err := v.verifyAt(checkpoint.Host, challenge, raw, signature, now); err != nil {
		t.Fatal(err)
	}
	if err := v.verifyAt(checkpoint.Host, challenge, raw, signature, now); err == nil {
		t.Fatal("replayed cut accepted")
	}
}

func TestStoreCheckpointVerifierRefusesGapsChangesAndStaleSources(t *testing.T) {
	for name, mutate := range map[string]func(*storeCheckpoint){
		"foreign archive":    func(p *storeCheckpoint) { p.Binding.ArchiveSHA256 = strings.Repeat("f", 64) },
		"foreign collector":  func(p *storeCheckpoint) { p.Binding.CollectorSHA256 = strings.Repeat("f", 64) },
		"foreign lease":      func(p *storeCheckpoint) { p.Binding.ExpiresUnixMs++ },
		"foreign challenge":  func(p *storeCheckpoint) { p.Challenge = strings.Repeat("f", 64) },
		"foreign lifetime":   func(p *storeCheckpoint) { p.Host.CreatedTime = "01abc00000000001" },
		"missing ETW":        func(p *storeCheckpoint) { p.Sources = p.Sources[:3] },
		"sequence gap":       func(p *storeCheckpoint) { p.Sources[0].Sequence++ },
		"loss":               func(p *storeCheckpoint) { p.Sources[1].Loss = 1 },
		"stale source":       func(p *storeCheckpoint) { p.Sources[2].ObservedMs -= 750 },
		"future source":      func(p *storeCheckpoint) { p.Sources[2].ObservedMs++ },
		"wrong starting cut": func(p *storeCheckpoint) { p.Sources[3].PreviousSHA = p.Sources[0].PreviousSHA },
		"shared source cut":  func(p *storeCheckpoint) { p.Sources[3].RetainedSHA = p.Sources[0].RetainedSHA },
	} {
		t.Run(name, func(t *testing.T) {
			v, key, checkpoint, challenge := storeCheckpointFixture(t)
			now, host := time.UnixMilli(checkpoint.IssuedMs), checkpoint.Host
			good, sig := signStoreCheckpoint(t, checkpoint, key)
			mutate(&checkpoint)
			changed, changedSig := signStoreCheckpoint(t, checkpoint, key)
			if err := v.verifyAt(host, challenge, changed, changedSig, now); err == nil {
				t.Fatal("unsafe checkpoint accepted")
			}
			if err := v.verifyAt(host, challenge, good, sig, now); err == nil {
				t.Fatal("recovered an invalidated observation run")
			}
		})
	}
}

func TestStoreCheckpointVerifierRequiresThePinnedEd25519PublicKey(t *testing.T) {
	v, private, checkpoint, challenge := storeCheckpointFixture(t)
	public := private.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(der))
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err = StoreReviewerKey(pubPEM, pin); err != nil {
		t.Fatal(err)
	}
	if _, err = StoreReviewerKey(pubPEM, strings.Repeat("f", 64)); err == nil {
		t.Fatal("wrong key pin accepted")
	}
	_, foreign, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, sig := signStoreCheckpoint(t, checkpoint, foreign)
	if err = v.verifyAt(checkpoint.Host, challenge, raw, sig, time.UnixMilli(checkpoint.IssuedMs)); err == nil {
		t.Fatal("foreign signer accepted")
	}
}
