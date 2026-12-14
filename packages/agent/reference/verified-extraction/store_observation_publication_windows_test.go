//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestStorePublicationCommitsOrRestoresOriginalActorAndStage(t *testing.T) {
	for _, scenario := range []struct {
		name string
		want []string
	}{
		{"success", []string{"activate", "absent", "create", "verify original", "bind", "read binding", "accept", "verify original", "read binding", "close original"}},
		{"withdrawal during create", []string{"activate", "absent", "create", "verify original", "verify original", "delete original", "close original", "absent", "restore stage"}},
		{"withdrawal after readiness", []string{"activate", "absent", "create", "verify original", "bind", "read binding", "accept", "verify original", "delete original", "close original", "absent", "restore stage"}},
		{"lost owner", []string{"activate", "absent", "create"}},
		{"restore unproven", []string{"activate", "absent", "create", "verify original", "bind", "read binding", "accept", "verify original", "delete original", "close original", "absent"}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			owner := &storeSCMRollbackFixture{}
			events := &owner.events
			record := func(m string) { *events = append(*events, m) }
			absences := 0
			err := runStoreObservationTransaction(ctx.Err, func() error {
				record("activate")
				return nil
			}, func() (bool, bool, error) {
				return runStoreSCMPublication(ctx, func(readback context.Context) error {
					record("absent")
					absences++
					if readback.Err() != nil {
						t.Fatal("rollback inherited the ended lease")
					}
					if absences > 1 && scenario.name == "restore unproven" {
						return errors.New("fixture service is still visible")
					}
					return nil
				}, ctx.Err, func() (ownedStoreService, error) {
					record("create")
					if scenario.name == "withdrawal during create" {
						cancel()
					}
					if scenario.name == "lost owner" {
						return nil, errors.New("fixture native creation refused")
					}
					return owner, nil
				}, func() error {
					record("bind")
					return nil
				}, func() error {
					record("read binding")
					return nil
				}, func() error {
					record("accept")
					if scenario.name == "withdrawal after readiness" || scenario.name == "restore unproven" {
						cancel()
					}
					return nil
				})
			}, func() error {
				record("restore stage")
				return nil
			})
			if (err == nil) != (scenario.name == "success") {
				t.Fatalf("invalid publication result: %v", err)
			}
			if errors.Is(err, ErrExecutionRecoveryPending) != (scenario.name == "lost owner" || scenario.name == "restore unproven") {
				t.Fatalf("invalid reconciliation status: %v", err)
			}
			if !slices.Equal(*events, scenario.want) {
				t.Fatalf("operations differed: %v, want %v", *events, scenario.want)
			}
		})
	}
}
