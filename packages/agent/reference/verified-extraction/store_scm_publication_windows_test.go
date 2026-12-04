//go:build windows && amd64 && reviewedrecoveryexperiment && storequalificationcontrol

package verifiedextraction

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These handles model SCM call ordering without touching a local service.
type storePublicationFixture struct {
	events                 []string
	verifyErr, markErr     error
	closeErr, readAfterErr error
}

func (f *storePublicationFixture) verifyDisabled() error {
	f.events = append(f.events, "verify original")
	return f.verifyErr
}

func (f *storePublicationFixture) markForDeletion() error {
	f.events = append(f.events, "mark original")
	return f.markErr
}

func (f *storePublicationFixture) close() error {
	f.events = append(f.events, "close original")
	return f.closeErr
}

func publicationFixtureIntent(t *testing.T) ExecutionIntent {
	t.Helper()
	sha, err := digestSCMValue(struct{ Absent bool }{true})
	if err != nil {
		t.Fatal(err)
	}
	return ExecutionIntent{
		SchemaVersion: 1, Phase: "execution-intent", StageName: "TokenTimer-Staging-" + strings.Repeat("a", 32),
		Transaction: strings.Repeat("b", 32), ArchiveSHA256: strings.Repeat("c", 64), PreviousSCMSHA256: sha,
	}
}

func (f *storePublicationFixture) read(t *testing.T, intent ExecutionIntent) func(context.Context) (string, error) {
	t.Helper()
	return func(ctx context.Context) (string, error) {
		if len(f.events) == 0 {
			f.events = append(f.events, "read before")
			return intent.PreviousSCMSHA256, ctx.Err()
		}
		f.events = append(f.events, "read after")
		if _, present := ctx.Deadline(); !present || ctx.Err() != nil {
			t.Error("restoration readback must have an independent live deadline")
		}
		return intent.PreviousSCMSHA256, f.readAfterErr
	}
}

func TestStorePublicationPreservesOriginalHandleUntilLateWithdrawal(t *testing.T) {
	intent := publicationFixtureIntent(t)
	f := &storePublicationFixture{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	owner, readback, err := beginStoreServicePublication(ctx, intent, f.read(t, intent), func() (storePublicationHandle, error) {
		f.events = append(f.events, "create")
		return f, nil
	})
	if err != nil || owner == nil || readback != (storePublicationRollbackReadback{}) {
		t.Fatalf("unexpected live publication: owner=%v, readback=%+v, err=%v", owner != nil, readback, err)
	}
	if want := []string{"read before", "create", "verify original"}; !reflect.DeepEqual(f.events, want) {
		t.Fatalf("original handle closed or mutated before acceptance: %v", f.events)
	}
	cancel()
	readback, err = owner.rollback()
	want := storePublicationRollbackReadback{intent.Transaction, intent.ArchiveSHA256, intent.PreviousSCMSHA256}
	if err != nil || readback != want {
		t.Fatalf("late withdrawal did not restore the exact transaction: readback=%+v, err=%v", readback, err)
	}
	wantEvents := []string{"read before", "create", "verify original", "verify original", "mark original", "close original", "read after"}
	if !reflect.DeepEqual(f.events, wantEvents) {
		t.Fatalf("compensation order differs: %v", f.events)
	}
	if _, err := owner.rollback(); err == nil || !reflect.DeepEqual(f.events, wantEvents) {
		t.Fatal("a repeated rollback used the consumed original service handle")
	}
}

func TestStorePublicationDrainsOriginalHandleWhenLeaseEndsDuringCreate(t *testing.T) {
	intent := publicationFixtureIntent(t)
	f := &storePublicationFixture{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, settle := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-settle:
		default:
			close(settle)
		}
	})
	type result struct {
		owner    *storeServicePublication
		readback storePublicationRollbackReadback
		err      error
	}
	done := make(chan result, 1)
	go func() {
		owner, receipt, err := beginStoreServicePublication(ctx, intent, f.read(t, intent), func() (storePublicationHandle, error) {
			f.events = append(f.events, "create")
			close(entered)
			<-settle
			return f, nil
		})
		done <- result{owner, receipt, err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("the fixture did not enter CreateService")
	}
	cancel()
	select {
	case <-done:
		t.Fatal("lease loss abandoned an in-flight service creation")
	case <-time.After(20 * time.Millisecond):
	}
	close(settle)
	select {
	case got := <-done:
		want := storePublicationRollbackReadback{intent.Transaction, intent.ArchiveSHA256, intent.PreviousSCMSHA256}
		if got.owner != nil || got.readback != want || !errors.Is(got.err, context.Canceled) {
			t.Fatalf("in-flight withdrawal was not observed and rolled back: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("the original service rollback failed to settle")
	}
}

func TestStorePublicationSuppressesReadbackWithoutOriginalGenerationAndRestoredBaseline(t *testing.T) {
	refused := errors.New("fixture refusal")
	for _, scenario := range []string{"baseline", "missing handle", "changed configuration", "mark failed", "close failed", "readback failed"} {
		t.Run(scenario, func(t *testing.T) {
			intent := publicationFixtureIntent(t)
			f := &storePublicationFixture{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			read := f.read(t, intent)
			if scenario == "baseline" {
				read = func(context.Context) (string, error) { return strings.Repeat("e", 64), nil }
			}
			owner, readback, err := beginStoreServicePublication(ctx, intent, read, func() (storePublicationHandle, error) {
				f.events = append(f.events, "create")
				if scenario == "missing handle" {
					return nil, refused
				}
				if scenario == "changed configuration" {
					f.verifyErr = refused
				}
				return f, nil
			})
			if owner != nil {
				switch scenario {
				case "mark failed":
					f.markErr = refused
				case "close failed":
					f.closeErr = refused
				case "readback failed":
					f.readAfterErr = refused
				}
				readback, err = owner.rollback()
			}
			if err == nil || readback != (storePublicationRollbackReadback{}) {
				t.Fatalf("unproven publication accepted: readback=%+v, err=%v", readback, err)
			}
			switch scenario {
			case "baseline":
				if len(f.events) != 0 {
					t.Fatalf("different original baseline reached create: %v", f.events)
				}
			case "missing handle":
				if !reflect.DeepEqual(f.events, []string{"read before", "create"}) {
					t.Fatalf("ambiguous create used another service generation: %v", f.events)
				}
			case "changed configuration":
				if !reflect.DeepEqual(f.events, []string{"read before", "create", "verify original", "close original"}) {
					t.Fatalf("changed original service was mutated: %v", f.events)
				}
			default:
				if !errors.Is(err, ErrExecutionRecoveryPending) {
					t.Fatalf("lost unproven recovery state: %v", err)
				}
			}
		})
	}
}
