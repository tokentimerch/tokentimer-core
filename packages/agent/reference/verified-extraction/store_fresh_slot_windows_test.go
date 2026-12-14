//go:build windows

package verifiedextraction

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestFreshStoreSlotChecksTheHeldFilesystemNamespace(t *testing.T) {
	anchor := filepath.Join(t.TempDir(), "original")
	if err := os.Mkdir(anchor, 0700); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(filepath.Dir(anchor), "replaced")
	handle, err := holdFreshStoreParent(anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if handle != 0 {
			windows.CloseHandle(handle)
		}
	}()
	if err := requireFreshStorePathAbsent(anchor); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(anchor, moved); err == nil {
		t.Fatal("the original namespace could be replaced during the native readback")
	}
	ownedChild := filepath.Join(anchor, freshStoreService)
	if err := os.Mkdir(ownedChild, 0700); err != nil {
		t.Fatal(err)
	}
	if err := requireFreshStorePathAbsent(anchor); err == nil {
		t.Fatal("a newly occupied install root was reported absent")
	}
	if err := os.Remove(ownedChild); err != nil {
		t.Fatal(err)
	}
	if err := requireFreshStorePathAbsent(anchor); err != nil {
		t.Fatal(err)
	}
	if err := windows.CloseHandle(handle); err != nil {
		t.Fatal(err)
	}
	handle = 0
	if err := os.Rename(anchor, moved); err != nil {
		t.Fatal(err)
	}
	if err := requireFreshStorePathAbsent(anchor); err == nil {
		t.Fatal("a missing parent was accepted as proof that the slot was absent")
	}
}

func TestFreshStoreSlotRefusesReservedGenerationsAndClosedScope(t *testing.T) {
	for _, name := range []string{freshStoreService, "tokentimeragent-0123", "TOKENTIMERAGENT-test"} {
		if !reservedFreshStoreService([]string{"unrelated", name}) {
			t.Fatalf("reserved generation escaped the namespace check: %s", name)
		}
	}
	if reservedFreshStoreService([]string{"other", "TokenTimerAgentHelper", "TokenTimer-Agent"}) {
		t.Fatal("unrelated names were classified as occupying the Store slot")
	}
	slot := &StoreFreshPreparationSlot{}
	slot.Close()
	slot.Close()
	if err := slot.RecheckAbsence(context.Background()); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed native namespace accepted: %v", err)
	}
}
