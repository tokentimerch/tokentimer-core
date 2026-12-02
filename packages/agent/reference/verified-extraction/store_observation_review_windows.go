//go:build windows

package verifiedextraction

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Reacquire the original install mutex after the staging Job has drained.
// Both original quarantine markers remain held, intact and unmodified.
func (s *StoreFreshPreparationSlot) completeObservationRollback(ctx context.Context, prepared *Prepared, scratch *PrivateStaging, intent ExecutionIntent, args []string, leaseOpen func() bool) (err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mutex, err := lockInstall(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlockInstall(mutex)) }()

	s.mu.Lock()
	defer s.mu.Unlock()
	checkLease := func() error { return checkStorePreparationLease(ctx, leaseOpen) }
	if err := checkLease(); err != nil {
		return err
	}
	if err := s.recheckAbsenceLocked(ctx); err != nil {
		return err
	}
	markers, err := holdOriginalStoreMarkers(s.parent, prepared.staging, scratch, intent)
	if err != nil {
		return err
	}
	defer func() {
		for _, h := range markers {
			err = errors.Join(err, windows.CloseHandle(h))
		}
	}()
	for _, root := range []string{legacyInstallRoot, filepath.Join(s.parent, bundledInstallDirectory)} {
		if err := assertNoUpgradeJournal(root); err != nil {
			return err
		}
	}

	source := filepath.Join(scratch.Root(), storeObservationStageName)
	target := filepath.Join(s.parent, freshStoreService)
	manifest := prepared.Manifest()
	staged, err := holdVerifiedStoreStage(source, scratch.policy, manifest, intent, args, 0)
	if err != nil {
		return err
	}
	expected := staged.receipt
	staged.close()
	transfer, err := openStoreStageTransfer(source, target, expected.RootIdentity, scratch.policy)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, transfer.close()) }()

	openOriginal := func(path string) (*heldStoreStage, error) {
		current, err := holdVerifiedStoreStage(path, scratch.policy, manifest, intent, args, transfer.handle)
		if err != nil {
			return nil, err
		}
		if current.receipt != expected {
			current.close()
			return nil, errors.New("the receipt differs from the original staged installation")
		}
		return current, nil
	}
	return runStoreObservationRollback(checkLease, func() error {
		if err := s.recheckAbsenceLocked(ctx); err != nil {
			return err
		}
		if err := checkLease(); err != nil {
			return err
		}
		return transfer.activate()
	}, func() (bool, error) {
		if err := requireFreshStorePathAbsentInParent(scratch.Root(), storeObservationStageName); err != nil {
			return false, err
		}
		active, err := openOriginal(target)
		if err != nil {
			return false, err
		}
		defer active.close()
		return s.rehearseStoreSCMRollbackLocked(ctx, active, checkLease)
	}, func() error {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.recheckServiceAbsenceLocked(cleanup); err != nil {
			return err
		}
		if err := transfer.restore(); err != nil {
			return err
		}
		restored, err := openOriginal(source)
		if err != nil {
			return err
		}
		defer restored.close()
		return s.recheckAbsenceLocked(cleanup)
	})
}

// A cancelled lease forbids new work. It never authorizes abandoning an
// in-flight SCM operation or returning files from an unsettled one.
func runStoreObservationRollback(checkLease func() error, activate func() error, registerAndRemove func() (bool, error), restore func() error) error {
	if err := checkLease(); err != nil {
		return err
	}
	if err := activate(); err != nil {
		return errors.Join(ErrExecutionRecoveryPending, fmt.Errorf("activate original Store stage: %w", err))
	}
	scopeErr := checkLease()
	settled := true
	if scopeErr == nil {
		settled, scopeErr = registerAndRemove()
	}
	if !settled {
		return errors.Join(ErrExecutionRecoveryPending, scopeErr)
	}
	if err := restore(); err != nil {
		return errors.Join(ErrExecutionRecoveryPending, scopeErr, fmt.Errorf("restore the original Store stage: %w", err))
	}
	return errors.Join(scopeErr, checkLease())
}

func holdOriginalStoreMarkers(parent string, payload, scratch *PrivateStaging, expected ExecutionIntent) (result []windows.Handle, err error) {
	if payload == nil || scratch == nil || payload == scratch || payload.identity == scratch.identity ||
		!stringsEqualPath(payload.parent, parent) || !stringsEqualPath(scratch.parent, parent) ||
		expected.StageName != filepath.Base(payload.path) {
		return nil, ErrExecutionRecoveryPending
	}
	markers := make([]windows.Handle, 0, 2)
	defer func() {
		if err != nil {
			for _, h := range markers {
				windows.CloseHandle(h)
			}
		}
	}()
	for _, stage := range []*PrivateStaging{payload, scratch} {
		h, err := holdOriginalStoreMarker(stage, expected)
		if err != nil {
			return nil, err
		}
		markers = append(markers, h)
	}

	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil, ErrExecutionRecoveryPending
	}
	matched := 0
	for _, entry := range entries {
		name := strings.ToLower(entry.Name())
		if !strings.HasPrefix(name, "tokentimer-staging-") || !strings.HasSuffix(name, ".intent") {
			continue
		}
		if !strings.EqualFold(entry.Name(), filepath.Base(payload.path)+".intent") &&
			!strings.EqualFold(entry.Name(), filepath.Base(scratch.path)+".intent") {
			return nil, ErrExecutionRecoveryPending
		}
		matched++
	}
	if matched != 2 {
		return nil, ErrExecutionRecoveryPending
	}
	return markers, nil
}

func holdOriginalStoreMarker(stage *PrivateStaging, expected ExecutionIntent) (windows.Handle, error) {
	stage.intentMu.Lock()
	defer stage.intentMu.Unlock()
	if !stage.freshOwned || !stage.intentFlushed || stage.ancestors == nil || stage.staging == nil || stage.payload == nil ||
		!filepath.IsAbs(stage.path) || !stringsEqualPath(filepath.Dir(stage.path), stage.parent) ||
		!stageNamePattern.MatchString(filepath.Base(stage.path)) {
		return 0, ErrExecutionRecoveryPending
	}
	path, err := windows.UTF16PtrFromString(stage.path + ".intent")
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, ErrExecutionRecoveryPending
	}
	got, err := inspectQuarantineHandle(stage, h)
	if err != nil || got.Transaction != expected.Transaction || got.ArchiveSHA256 != expected.ArchiveSHA256 ||
		got.PreviousSCMSHA256 != expected.PreviousSCMSHA256 || subtle.ConstantTimeCompare([]byte(got.Secret), []byte(expected.Secret)) != 1 {
		windows.CloseHandle(h)
		return 0, ErrExecutionRecoveryPending
	}
	return h, nil
}
