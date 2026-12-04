//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
	"tokentimer-verified-extraction/bootstraplock"
)

// These fixtures move only temporary benign files. The registration
// substitute is in-process and makes no calls to SCM or service processes.
func TestStoreReviewActivatesAndRestoresTheOriginalNTFSDirectory(t *testing.T) {
	for _, scenario := range []string{"complete", "cancel after activation", "unsettled registration", "target collision"} {
		t.Run(scenario, func(t *testing.T) {
			f := newReleaseFixture(t, strings.Repeat("a", 32))
			parent := filepath.Join(f.parent, "review-scratch")
			source := filepath.Join(parent, "stage")
			target := filepath.Join(f.parent, "review-target")
			for _, dir := range []string{parent, source} {
				if err := createRestrictedDirectory(dir, f.sddl); err != nil {
					t.Fatal(err)
				}
			}
			const benign = "original stage fixture"
			const leaf = "fixture.txt"
			if err := os.WriteFile(filepath.Join(source, leaf), []byte(benign), 0600); err != nil {
				t.Fatal(err)
			}
			identity, err := storeStageDirectoryIdentity(source)
			if err != nil {
				t.Fatal(err)
			}
			parents, err := bootstraplock.LockAncestors(parent, f.parentPolicy)
			if err != nil {
				t.Fatal(err)
			}
			defer parents.Close()
			transfer, err := openStoreStageTransfer(source, target, identity, f.parentPolicy)
			if err != nil {
				t.Fatal(err)
			}
			defer transfer.close()
			checkOriginal := func(root string) {
				t.Helper()
				locks, err := bootstraplock.LockProtectedTreeWithOriginalRoot(root, f.parentPolicy, syscall.Handle(transfer.handle))
				if err != nil {
					t.Fatal(err)
				}
				defer locks.Close()
				if got, err := storeStageDirectoryIdentity(root); err != nil || got != identity {
					t.Fatalf("wrong directory identity: %q %v", got, err)
				}
				file := filepath.Join(root, leaf)
				if got, err := os.ReadFile(file); err != nil || string(got) != benign {
					t.Fatalf("stage bytes changed: %q %v", got, err)
				}
				if !locks.ContainsFile(file) {
					t.Fatal("stage file handle was not retained")
				}
				if err := os.WriteFile(file, []byte("replacement"), 0600); err == nil {
					t.Fatal("the original file can be changed while held")
				}
			}
			if err := os.Rename(source, source+"-different"); err == nil {
				t.Fatal("another handle moved the original directory")
			}
			if scenario == "target collision" {
				if err := os.Mkdir(target, 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			touched, restored := false, false
			err = runStoreObservationRollback(ctx.Err, func() error {
				err := transfer.activate()
				if scenario == "cancel after activation" && err == nil {
					cancel()
				}
				return err
			}, func() (bool, error) {
				touched = true
				checkOriginal(target)
				if scenario == "unsettled registration" {
					return false, errors.New("fixture SCM result is unresolved")
				}
				return true, nil
			}, func() error {
				restored = true
				if err := transfer.restore(); err != nil {
					return err
				}
				checkOriginal(source)
				return requireFreshStorePathAbsentInParent(f.parent, "review-target")
			})
			switch scenario {
			case "complete":
				if err != nil || !touched || !restored {
					t.Fatalf("the complete review did not restore: %v", err)
				}
			case "cancel after activation":
				if !errors.Is(err, context.Canceled) || touched || !restored {
					t.Fatalf("lease loss started registration or skipped restoration: %v", err)
				}
			case "unsettled registration":
				if !errors.Is(err, ErrExecutionRecoveryPending) || !touched || restored {
					t.Fatalf("an unresolved registration released the active tree: %v", err)
				}
				checkOriginal(target)
			case "target collision":
				if !errors.Is(err, ErrExecutionRecoveryPending) || touched || restored {
					t.Fatalf("an existing target was adopted: %v", err)
				}
				checkOriginal(source)
			}
		})
	}
}

func TestStoreReviewHoldsOnlyThePairedExecutionIntents(t *testing.T) {
	f := newReleaseFixture(t, strings.Repeat("a", 32))
	stage := func(c string) *PrivateStaging {
		t.Helper()
		dir := filepath.Join(f.parent, "TokenTimer-Staging-"+strings.Repeat(c, 32))
		if err := createRestrictedDirectory(dir, f.sddl); err != nil {
			t.Fatal(err)
		}
		id, err := getDirectoryIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		// Unlike production, this fixture owns the temporary parent and its
		// test-only DACL, so it supplies stand-ins for the stage guard fields.
		return &PrivateStaging{path: dir, parent: f.parent, identity: id, freshOwned: true,
			policy: f.stagePolicy, ancestors: &bootstraplock.Locks{}, staging: &bootstraplock.Locks{}, payload: &bootstraplock.Locks{}}
	}
	payload, scratch := stage("c"), stage("d")
	expected, err := payload.beginExecutionIntent(fixtureArchive, fixtureSCM, f.sddl, defaultIntentIO())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scratch.beginExecutionIntentForTransaction(fixtureArchive, fixtureSCM, f.sddl, expected.Transaction, expected.Secret, defaultIntentIO()); err != nil {
		t.Fatal(err)
	}
	// newReleaseFixture also provisions an unrelated marker pair, which
	// must block this transaction while it exists.
	if marks, err := holdOriginalStoreMarkers(f.parent, payload, scratch, expected); !errors.Is(err, ErrExecutionRecoveryPending) || len(marks) != 0 {
		t.Fatalf("unrelated markers admitted: %v", err)
	}
	for _, prior := range f.stages {
		if err := os.Remove(prior + ".intent"); err != nil {
			t.Fatal(err)
		}
	}
	marks, err := holdOriginalStoreMarkers(f.parent, payload, scratch, expected)
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range marks {
		defer windows.CloseHandle(handle)
	}
	if len(marks) != 2 {
		t.Fatal("the two original markers were not retained")
	}
	if err := os.WriteFile(scratch.path+".intent", []byte("replacement"), 0600); err == nil {
		t.Fatal("native marker hold permits rewriting")
	}
}
