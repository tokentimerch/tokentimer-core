//go:build reviewedrecoveryexperiment && storequalificationcontrol

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	store "tokentimer-verified-extraction"
)

var storeInstallationSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

type storeInstallationSelection struct {
	Type           string   `json:"type"`
	RequestSHA256  string   `json:"requestSha256"`
	Launcher       string   `json:"launcher"`
	Archive        string   `json:"archive"`
	Manifest       string   `json:"manifest"`
	SBOM           string   `json:"sbom"`
	ArchiveSHA256  string   `json:"archiveSha256"`
	LauncherSHA256 string   `json:"launcherSha256"`
	ManifestSHA256 string   `json:"manifestSha256"`
	SBOMSHA256     string   `json:"sbomSha256"`
	Args           []string `json:"args"`
	ExpiresUnixMs  int64    `json:"expiresUnixMs"`
}

type storeInstallationAction struct {
	Type              string `json:"type"`
	TransactionSHA256 string `json:"transactionSha256"`
}

type storeInstallationFrame struct {
	Type              string                              `json:"type"`
	RequestSHA256     string                              `json:"requestSha256"`
	TransactionSHA256 string                              `json:"transactionSha256"`
	StateSHA256       string                              `json:"stateSha256,omitempty"`
	DrainageSHA256    string                              `json:"drainageSha256,omitempty"`
	Publication       *store.StorePublicationParentResult `json:"publication,omitempty"`
}

func runStoreInstallationWire(input io.Reader, output io.Writer) error {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 16384)
	var selected storeInstallationSelection
	if err := readFrame(scanner, &selected); err != nil {
		return err
	}
	now := time.Now()
	remaining := time.UnixMilli(selected.ExpiresUnixMs).Sub(now)
	if selected.Type != "open" || !storeInstallationSHA256.MatchString(selected.RequestSHA256) ||
		remaining <= 0 || remaining > 4*time.Hour {
		return errors.New("original Store installation selection required")
	}
	if err := store.CheckStoreObservationArguments(selected.Args); err != nil {
		return err
	}
	lease, revoke := context.WithDeadline(context.Background(), now.Add(remaining))
	defer revoke()
	media, release, err := store.HoldStoreInstallationMedia(lease, store.StorePublicationMedia{
		Launcher: selected.Launcher, Archive: selected.Archive, Manifest: selected.Manifest,
		SBOM: selected.SBOM, ArchiveSHA256: selected.ArchiveSHA256,
	}, selected.LauncherSHA256, selected.ManifestSHA256, selected.SBOMSHA256)
	if err != nil {
		return err
	}
	defer release()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	transaction := hex.EncodeToString(nonce[:])
	base := storeInstallationFrame{RequestSHA256: selected.RequestSHA256, TransactionSHA256: transaction}
	encoder := json.NewEncoder(output)
	emit := func(kind, state, drainage string, publication *store.StorePublicationParentResult) error {
		frame := base
		frame.Type, frame.StateSHA256, frame.DrainageSHA256, frame.Publication = kind, state, drainage, publication
		return encoder.Encode(frame)
	}
	state, err := store.ReadStoreInstallationFreshState(lease)
	if err != nil {
		return err
	}
	if err := emit("before", state, "", nil); err != nil {
		return err
	}
	actions := make(chan storeInstallationAction)
	stopInput := make(chan struct{})
	defer close(stopInput)
	go func() {
		defer close(actions)
		for {
			var action storeInstallationAction
			if err := readFrame(scanner, &action); err != nil || action.TransactionSHA256 != transaction {
				return
			}
			select {
			case actions <- action:
			case <-stopInput:
				return
			}
		}
	}()
	select {
	case action := <-actions:
		if action.Type != "invoke" {
			return errors.New("original Store installation invocation required")
		}
	case <-lease.Done():
		return lease.Err()
	}
	if err := lease.Err(); err != nil {
		return err
	}
	type completion struct {
		publication store.StorePublicationParentResult
		err         error
	}
	completed := make(chan completion, 1)
	go func() {
		publication, err := store.SuperviseStorePublication(lease, media, selected.Args)
		completed <- completion{publication, err}
	}()
	var outcome completion
	select {
	case outcome = <-completed:
	case <-actions:
		// Only the already launched native owner can reconcile its operation.
		revoke()
		outcome = <-completed
	case <-lease.Done():
		outcome = <-completed
	}
	publication := outcome.publication
	if publication.Restored != nil || (publication.LauncherPID == 0 && !errors.Is(outcome.err, store.ErrExecutionRecoveryPending)) {
		raw, err := json.Marshal(publication)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(raw)
		drainage := hex.EncodeToString(digest[:])
		if err := emit("drained", "", drainage, &publication); err != nil {
			return err
		}
		readback, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		select {
		case action := <-actions:
			if action.Type != "read-after" {
				return errors.New("original Store rollback readback required")
			}
		case <-readback.Done():
			return readback.Err()
		}
		after, err := store.ReadStoreInstallationFreshState(readback)
		if err != nil || after != state {
			return errors.Join(err, errors.New("the original Store installation baseline was not restored"))
		}
		return emit("after", after, drainage, nil)
	}
	if outcome.err != nil || publication.Prepared == nil || publication.Tree == nil || lease.Err() != nil {
		return errors.Join(outcome.err, lease.Err(), store.ErrExecutionRecoveryPending)
	}
	if err := emit("prepared", "", "", &publication); err != nil {
		return err
	}
	select {
	case action := <-actions:
		if action.Type != "cleanup" {
			return errors.New("original retained Store installation cleanup was not authorized")
		}
	case <-lease.Done():
		return lease.Err()
	}
	cleanup, cancel := context.WithTimeout(lease, 10*time.Second)
	defer cancel()
	after, err := store.RestoreStoreInstallationTree(cleanup, publication, selected.Args)
	if err != nil || after != state {
		return errors.Join(err, errors.New("the original published Store installation state was not restored"))
	}
	return emit("cleaned", after, "", nil)
}
