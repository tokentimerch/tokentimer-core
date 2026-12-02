//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestStorePreparationLeaseInputsBindNoEnrollment(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	expiry := strconv.FormatInt(now.Add(time.Hour).UnixMilli(), 10)
	args := []string{"--api-url", "https://calibration.example.test", "--workspace-id",
		"00000000-0000-0000-0000-000000000001", "--prepare-for-observation", strings.Repeat("a", 32)}
	expiresAt, control, err := storePreparationLeaseInputs(now, expiry, "7", args, "")
	if err != nil || expiresAt.Sub(now) != time.Hour || control != windows.Handle(7) {
		t.Fatalf("exact Store preparation inputs were refused: %v", err)
	}

	for name, change := range map[string]struct{ expiry, handle string }{
		"unbounded":    {strconv.FormatInt(now.Add(4*time.Hour+time.Millisecond).UnixMilli(), 10), "7"},
		"expired":      {strconv.FormatInt(now.UnixMilli(), 10), "7"},
		"noncanonical": {"+" + expiry, "7"},
		"no pipe":      {expiry, ""},
		"invalid pipe": {expiry, strconv.FormatUint(uint64(windows.InvalidHandle), 10)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := storePreparationLeaseInputs(now, change.expiry, change.handle, args, ""); err == nil {
				t.Fatal("invalid Store preparation lease accepted")
			}
		})
	}
	for index, value := range map[int]string{0: "--uninstall", 1: "https://calibration.example.test/path", 2: "--bootstrap-token", 3: "missing", 4: "--prepare-only", 5: strings.Repeat("A", 32)} {
		t.Run(value, func(t *testing.T) {
			invalid := append([]string(nil), args...)
			invalid[index] = value
			if _, _, err := storePreparationLeaseInputs(now, expiry, "7", invalid, ""); err == nil {
				t.Fatal("alternate Store preparation arguments accepted")
			}
		})
	}
	if _, _, err := storePreparationLeaseInputs(now, expiry, "7", args, "unexpected"); err == nil {
		t.Fatal("bootstrap token enabled in no-enrollment preparation")
	}
}

func newStorePreparationTestPipe(t *testing.T, nonblocking bool) (windows.Handle, windows.Handle) {
	return newStoreControlTestPipe(t, nonblocking, false)
}

func newStoreControlTestPipe(t *testing.T, nonblocking, duplex bool) (windows.Handle, windows.Handle) {
	t.Helper()
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString("\\\\.\\pipe\\tt-store-preparation-test-" + hex.EncodeToString(random[:]))
	if err != nil {
		t.Fatal(err)
	}
	mode := uint32(windows.PIPE_REJECT_REMOTE_CLIENTS)
	if nonblocking {
		mode |= windows.PIPE_NOWAIT
	}
	access, clientAccess, outgoing := uint32(windows.PIPE_ACCESS_INBOUND), uint32(windows.GENERIC_WRITE), uint32(0)
	if duplex {
		access, clientAccess, outgoing = windows.PIPE_ACCESS_DUPLEX, windows.GENERIC_READ|windows.GENERIC_WRITE, storePublicationFrameLimit
	}
	read, err := windows.CreateNamedPipe(name, access|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		mode, 1, outgoing, storePublicationFrameLimit, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	write, err := windows.CreateFile(name, clientAccess, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		windows.CloseHandle(read)
		t.Fatal(err)
	}
	if err := windows.ConnectNamedPipe(read, nil); err != nil && err != windows.ERROR_PIPE_CONNECTED {
		windows.CloseHandle(read)
		windows.CloseHandle(write)
		t.Fatal(err)
	}
	return read, write
}

func TestStorePreparationLeaseCancelsOnOriginalPipeLoss(t *testing.T) {
	for _, cause := range []string{"writer closed", "unexpected byte", "expiry"} {
		t.Run(cause, func(t *testing.T) {
			read, write := newStorePreparationTestPipe(t, true)
			defer func() {
				if write != 0 {
					windows.CloseHandle(write)
				}
			}()
			now := time.Now()
			expiresAt := now.Add(10 * time.Second)
			expected := context.Canceled
			if cause == "expiry" {
				expiresAt = now.Add(250 * time.Millisecond)
				expected = context.DeadlineExceeded
			}
			ctx, checkControl, closeControl, err := startStorePreparationLease(context.Background(), expiresAt, read)
			if err != nil {
				windows.CloseHandle(read)
				t.Fatal(err)
			}
			defer closeControl()
			if !checkControl() || ctx.Err() != nil {
				t.Fatal("an original open control pipe did not arm the lease")
			}
			switch cause {
			case "writer closed":
				if err := windows.CloseHandle(write); err != nil {
					t.Fatal(err)
				}
				write = 0
			case "unexpected byte":
				var written uint32
				if err := windows.WriteFile(write, []byte{1}, &written, nil); err != nil || written != 1 {
					t.Fatalf("fixture write did not complete: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				if !errors.Is(ctx.Err(), expected) {
					t.Fatalf("lease stopped for %v, expected %v", ctx.Err(), expected)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("original Store preparation lease stayed armed")
			}
			if checkControl() {
				t.Fatal("a revoked pipe reopened admission")
			}
		})
	}
}

func TestStorePreparationLeaseRejectsClosedPipeAndFile(t *testing.T) {
	read, write := newStorePreparationTestPipe(t, true)
	if err := windows.CloseHandle(write); err != nil {
		windows.CloseHandle(read)
		t.Fatal(err)
	}
	defer windows.CloseHandle(read)
	if _, _, stop, err := startStorePreparationLease(context.Background(), time.Now().Add(time.Second), read); err == nil {
		stop()
		t.Fatal("an already closed control writer armed the lease")
	}

	file, err := windows.CreateFile(windows.StringToUTF16Ptr(t.TempDir()+"\\ordinary.txt"),
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(file)
	if _, _, stop, err := startStorePreparationLease(context.Background(), time.Now().Add(time.Second), file); err == nil {
		stop()
		t.Fatal("a file was admitted as a control pipe")
	}
}

func TestStorePreparationLeaseRejectsBlockingPipe(t *testing.T) {
	read, write := newStorePreparationTestPipe(t, false)
	defer windows.CloseHandle(write)
	if _, _, stop, err := startStorePreparationLease(context.Background(), time.Now().Add(time.Second), read); err == nil {
		stop()
		t.Fatal("a blocking pipe was admitted")
	}
	windows.CloseHandle(read)
}

func TestStorePreparationLeaseConcurrentReadersCannotReadmitAfterOneByte(t *testing.T) {
	read, write := newStorePreparationTestPipe(t, true)
	defer windows.CloseHandle(write)
	ctx, checkControl, closeControl, err := startStorePreparationLease(context.Background(), time.Now().Add(5*time.Second), read)
	if err != nil {
		windows.CloseHandle(read)
		t.Fatal(err)
	}
	defer closeControl()

	var written uint32
	if err := windows.WriteFile(write, []byte{1}, &written, nil); err != nil || written != 1 {
		t.Fatalf("fixture write did not complete: %v", err)
	}
	results := make(chan bool, 16)
	for i := 0; i < cap(results); i++ {
		go func() { results <- checkControl() }()
	}
	for i := 0; i < cap(results); i++ {
		if <-results {
			t.Fatal("a concurrent checkpoint readmitted the revoked control channel")
		}
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("the revoked channel did not cancel the job: %v", ctx.Err())
	}
}
