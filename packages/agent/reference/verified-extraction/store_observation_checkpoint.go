//go:build reviewedrecoveryexperiment

package verifiedextraction

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"regexp"
	"time"
)

const storeCheckpointSchema = "certops-adcs-store-observation-checkpoint-v1"
const storeCheckpointMaxAge = 750 * time.Millisecond
const storeObservationMaxLease = 8 * time.Hour

var storeID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var storeFileTime = regexp.MustCompile(`^[0-7][a-f0-9]{15}$`)
var storeSources = [...]string{"ca", "cng", "etw", "security"}

// StoreObservationBinding comes from the independently approved lab selection.
// The baseline hashes identify the retained starting points of the four sources.
type StoreObservationBinding struct {
	ArchiveSHA256     string `json:"archiveSha256"`
	CollectorSHA256   string `json:"collectorSha256"`
	PreparationSHA256 string `json:"preparationSha256"`
	ObservationRunID  string `json:"observationRunId"`
	CaptureID         string `json:"captureId"`
	ExpiresUnixMs     int64  `json:"expiresUnixMs"`
}

type StoreObservationHost struct {
	PID         uint32 `json:"pid"`
	CreatedTime string `json:"createdFileTime"`
}

type storeSourceCheckpoint struct {
	Source      string `json:"source"`
	Sequence    uint64 `json:"sequence"`
	ObservedMs  int64  `json:"observedUnixMs"`
	PreviousSHA string `json:"previousSha256"`
	RetainedSHA string `json:"retainedSha256"`
	Loss        uint64 `json:"lostRecords"`
}

type storeCheckpoint struct {
	Schema    string                  `json:"schema"`
	Binding   StoreObservationBinding `json:"binding"`
	Host      StoreObservationHost    `json:"host"`
	Challenge string                  `json:"challenge"`
	IssuedMs  int64                   `json:"issuedUnixMs"`
	Sources   []storeSourceCheckpoint `json:"sources"`
}

// StoreCheckpointVerifier is single-use for one pipe connection. The first
// missing or invalid checkpoint ends that connection permanently.
type StoreCheckpointVerifier struct {
	binding  StoreObservationBinding
	key      ed25519.PublicKey
	deadline time.Time
	previous [4]storeSourceCheckpoint
	host     StoreObservationHost
	seq      uint64
	closed   bool
}

func NewStoreCheckpointVerifier(binding StoreObservationBinding, key ed25519.PublicKey, baselines map[string]string) (*StoreCheckpointVerifier, error) {
	now := time.Now()
	remaining := time.UnixMilli(binding.ExpiresUnixMs).Sub(now)
	if remaining <= 0 || remaining > storeObservationMaxLease || !digest.MatchString(binding.ArchiveSHA256) ||
		!digest.MatchString(binding.CollectorSHA256) || !digest.MatchString(binding.PreparationSHA256) ||
		!storeID.MatchString(binding.ObservationRunID) || !storeID.MatchString(binding.CaptureID) ||
		len(key) != ed25519.PublicKeySize || len(baselines) != len(storeSources) {
		return nil, errors.New("exact Store lease, sources and reviewer key required")
	}
	v := &StoreCheckpointVerifier{binding: binding, key: bytes.Clone(key), deadline: now.Add(remaining)}
	seen := make(map[string]bool, len(storeSources))
	for i, name := range storeSources {
		value := baselines[name]
		if !digest.MatchString(value) || seen[value] {
			return nil, errors.New("distinct retained source baselines required")
		}
		seen[value] = true
		v.previous[i].RetainedSHA = value
	}
	return v, nil
}

// Verify authenticates the exact checkpoint bytes for the current challenge.
// Only the protected reader of the original streams may sign the checkpoint.
func (v *StoreCheckpointVerifier) Verify(host StoreObservationHost, challenge [32]byte, raw, signature []byte) error {
	return v.verifyAt(host, challenge, raw, signature, time.Now())
}

func (v *StoreCheckpointVerifier) verifyAt(host StoreObservationHost, challenge [32]byte, raw, signature []byte, now time.Time) (err error) {
	defer func() {
		if err != nil {
			v.closed = true
		}
	}()
	if v.closed || !now.Before(v.deadline) || now.UnixMilli() >= v.binding.ExpiresUnixMs ||
		host.PID == 0 || !storeFileTime.MatchString(host.CreatedTime) || host.CreatedTime == "0000000000000000" ||
		(v.seq != 0 && v.host != host) || len(raw) == 0 || len(raw) > 8192 || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(v.key, raw, signature) {
		return errors.New("Store observation checkpoint authority or binding refused")
	}
	tokens := json.NewDecoder(bytes.NewReader(raw))
	if checkJSONValue(tokens, 0) != nil {
		return errors.New("invalid Store checkpoint encoding")
	}
	if _, tail := tokens.Token(); tail != io.EOF {
		return errors.New("data follows the Store checkpoint")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var checkpoint storeCheckpoint
	if decoder.Decode(&checkpoint) != nil || checkpoint.Schema != storeCheckpointSchema ||
		checkpoint.Binding != v.binding || checkpoint.Host != host || checkpoint.Challenge != hex.EncodeToString(challenge[:]) ||
		checkpoint.IssuedMs > now.UnixMilli() || checkpoint.IssuedMs <= now.Add(-storeCheckpointMaxAge).UnixMilli() ||
		len(checkpoint.Sources) != len(storeSources) {
		return errors.New("current Store challenge and original source scope required")
	}
	seen := make(map[string]bool, len(storeSources))
	var next [4]storeSourceCheckpoint
	for i, source := range checkpoint.Sources {
		prior := v.previous[i]
		if source.Source != storeSources[i] || source.Sequence != v.seq+1 || source.PreviousSHA != prior.RetainedSHA ||
			!digest.MatchString(source.RetainedSHA) || source.RetainedSHA == prior.RetainedSHA || seen[source.RetainedSHA] ||
			source.Loss != 0 || source.ObservedMs <= prior.ObservedMs || source.ObservedMs > checkpoint.IssuedMs ||
			source.ObservedMs <= now.Add(-storeCheckpointMaxAge).UnixMilli() {
			return errors.New("independent Store observation source lost continuity")
		}
		seen[source.RetainedSHA] = true
		next[i] = source
	}
	v.host, v.seq, v.previous = host, v.seq+1, next
	return nil
}

// StoreReviewerKey pins the runtime reader's key without exposing private key material.
func StoreReviewerKey(keyPEM []byte, expectedSHA256 string) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(keyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("one Store runtime reviewer public key required")
	}
	sum := sha256.Sum256(block.Bytes)
	if hex.EncodeToString(sum[:]) != expectedSHA256 {
		return nil, errors.New("Store runtime reviewer key differs from its approved pin")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, errors.New("Store runtime reviewer key must be Ed25519")
	}
	return key, nil
}
