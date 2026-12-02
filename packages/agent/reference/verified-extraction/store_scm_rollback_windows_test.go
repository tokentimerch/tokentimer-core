//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"tokentimer-verified-extraction/bootstraplock"
)

// The fixtures exercise the lifecycle with substitutes for SCM calls. They
// never make service RPCs or issue preparation or rollback evidence.
type storeSCMRollbackFixture struct {
	events                         []string
	verifyErr, deleteErr, closeErr error
}

func (f *storeSCMRollbackFixture) verifyDisabled() error {
	f.events = append(f.events, "verify original")
	return f.verifyErr
}
func (f *storeSCMRollbackFixture) markForDeletion() error {
	f.events = append(f.events, "delete original")
	return f.deleteErr
}
func (f *storeSCMRollbackFixture) close() error {
	f.events = append(f.events, "close original")
	return f.closeErr
}

func TestFreshStoreSCMRollbackUsesOnlyTheOriginalHandle(t *testing.T) {
	block := errors.New("fixture refusal")
	for _, test := range []struct {
		name                                         string
		before, create, verify, delete, close, after error
		want                                         []string
	}{
		{name: "success", want: []string{"absent", "lease", "create", "verify original", "delete original", "close original", "absent", "lease"}},
		{name: "occupied", before: block, want: []string{"absent"}},
		{name: "ambiguous create", create: block, want: []string{"absent", "lease", "create", "absent"}},
		{name: "changed configuration", verify: block, want: []string{"absent", "lease", "create", "verify original", "close original", "absent", "lease"}},
		{name: "delete failed", delete: block, want: []string{"absent", "lease", "create", "verify original", "delete original", "close original", "absent", "lease"}},
		{name: "close failed", close: block, want: []string{"absent", "lease", "create", "verify original", "delete original", "close original", "absent", "lease"}},
		{name: "still visible after deletion", after: block, want: []string{"absent", "lease", "create", "verify original", "delete original", "close original", "absent", "lease"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := &storeSCMRollbackFixture{verifyErr: test.verify, deleteErr: test.delete, closeErr: test.close}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			checks := 0
			settled, err := runStoreSCMRollback(ctx, func(observation context.Context) error {
				if _, ok := observation.Deadline(); !ok || observation.Err() != nil {
					t.Fatal("missing rollback readback budget")
				}
				fixture.events = append(fixture.events, "absent")
				checks++
				if checks == 1 {
					return test.before
				}
				return test.after
			}, func() error {
				fixture.events = append(fixture.events, "lease")
				return nil
			}, func() (ownedStoreService, error) {
				fixture.events = append(fixture.events, "create")
				if test.create != nil {
					return nil, test.create
				}
				return fixture, nil
			})
			if test.name == "success" && err != nil || test.name != "success" && !errors.Is(err, block) {
				t.Fatalf("incorrect rollback result: %v", err)
			}
			if settled != (test.name == "success" || test.name == "occupied") {
				t.Fatalf("incorrect terminal state: %t", settled)
			}
			if !reflect.DeepEqual(fixture.events, test.want) {
				t.Fatalf("unexpected operations: %v, want %v", fixture.events, test.want)
			}
		})
	}
}

func TestFreshStoreSCMRollbackDoesNotAbandonAnInFlightCreateOnLeaseLoss(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	fixture := &storeSCMRollbackFixture{}
	entered, settle := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	checkLease := func() error { return checkStorePreparationLease(ctx, func() bool { return true }) }
	go func() {
		finished <- runStoreObservationRollback(checkLease, func() error {
			fixture.events = append(fixture.events, "activate")
			return nil
		}, func() (bool, error) {
			return runStoreSCMRollback(ctx, func(c context.Context) error {
				fixture.events = append(fixture.events, "absent")
				return c.Err()
			}, checkLease, func() (ownedStoreService, error) {
				fixture.events = append(fixture.events, "create")
				close(entered)
				<-settle
				return fixture, nil
			})
		}, func() error {
			fixture.events = append(fixture.events, "restore")
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("create was never entered: %v", err)
	case <-ctx.Done():
		t.Fatal("fixture did not enter the synchronous create")
	}
	cancel()
	select {
	case err := <-finished:
		t.Fatalf("lost the original in-flight operation: %v", err)
	default:
	}
	close(settle)
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("late cancellation accepted: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("rollback did not settle")
	}
	want := []string{"activate", "absent", "create", "verify original", "delete original", "close original", "absent", "restore"}
	if !reflect.DeepEqual(fixture.events, want) {
		t.Fatalf("late cancellation did not drain the original service: %v", fixture.events)
	}
}

func TestFreshStoreSCMCommandRequiresTheHeldInstallation(t *testing.T) {
	f := newReleaseFixture(t, strings.Repeat("a", 32))
	root := filepath.Join(f.parent, freshStoreService)
	app := filepath.Join(root, "app")
	bin := filepath.Join(app, "bin")
	runtimeParent := filepath.Join(app, "runtime")
	runtimeDir := filepath.Join(runtimeParent, runtime.GOARCH)
	for _, d := range []string{app, bin, runtimeParent, runtimeDir} {
		if err := createRestrictedDirectory(d, f.sddl); err != nil {
			t.Fatal(err)
		}
	}
	host := filepath.Join(bin, "tokentimer-agent-host-"+runtime.GOARCH+".exe")
	node := filepath.Join(runtimeDir, "node.exe")
	entry := filepath.Join(bin, "tokentimer-agent.js")
	for _, path := range []string{host, node, entry} {
		if err := os.WriteFile(path, []byte("benign command-binding fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	locks, err := bootstraplock.LockProtectedTree(root, f.parentPolicy)
	if err != nil {
		t.Fatal(err)
	}
	stage := &heldStoreStage{root: root, architecture: runtime.GOARCH, origin: "https://fixture.invalid", locks: locks}
	defer locks.Close()
	cmd, err := disabledStoreServiceCommand(root, stage)
	want := "\"" + host + "\" --prepared-server-url \"https://fixture.invalid\" \"" + node + "\" \"" + entry + "\""
	if err != nil || cmd != want {
		t.Fatalf("the held Store command is incorrect: %v %q", err, cmd)
	}
	if _, err := disabledStoreServiceCommand(filepath.Join(f.parent, storeObservationStageName), stage); err == nil {
		t.Fatal("a different installation path was accepted")
	}
	if err := os.WriteFile(node, []byte("replacement"), 0600); err == nil {
		t.Fatal("the original staged runtime can be changed while held")
	}
	stage.close()
	if _, err := disabledStoreServiceCommand(root, stage); err == nil {
		t.Fatal("a closed stage was accepted")
	}
}
