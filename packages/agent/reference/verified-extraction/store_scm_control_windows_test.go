//go:build windows && amd64 && reviewedrecoveryexperiment && storequalificationcontrol

package verifiedextraction

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestStoreScmRefusesCancelledOrRepeatedStartBeforeNativeOperations(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	controller := &StoreScmControl{}
	if err := controller.EnableAndStart(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled start did not refuse: %v", err)
	}
	controller.enableAttempted = true
	err := controller.EnableAndStart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "single-use") {
		t.Fatalf("repeated start did not refuse: %v", err)
	}
}

func TestStoreScmDisableRequiresOriginalHostBeforeNativeOperations(t *testing.T) {
	controller := &StoreScmControl{}
	if err := controller.DisableAfterLoss(StoreObservationHost{PID: 100, CreatedTime: "01deadbeef123456"}); err == nil {
		t.Fatal("disable after loss accepted an unbound host")
	}
}
