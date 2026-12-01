//go:build windows && amd64 && reviewedrecoveryexperiment

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const storePipeResponseBudget = 400 * time.Millisecond

// ServeStoreObservation accepts the exact SCM service from an independently
// armed installed-media witness. Only an authenticated fresh checkpoint can
// authorize the signed host's challenge. It never starts or controls SCM.
func (w *StoreMediaWitness) ServeStoreObservation(v *StoreCheckpointVerifier, publisherPin string, ready func() error,
	checkpoint func(context.Context, StoreObservationHost, [32]byte) ([]byte, []byte, error)) error {
	if w.service == nil || w.files == nil || w.armed == 0 || v == nil || v.closed || v.seq != 0 ||
		v.binding.ArchiveSHA256 != w.archiveSHA256 || v.binding.ObservationRunID != w.runID || ready == nil || checkpoint == nil {
		return errors.New("live Store observation needs the exact armed installation and reviewer")
	}
	defer func() { v.closed = true }()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("independent LocalSystem collector required")
	}
	image, err := os.Executable()
	if err != nil {
		return err
	}
	pointer, err := windows.UTF16PtrFromString(image)
	if err != nil || filepath.Base(image) != "store-collector.exe" {
		return errors.New("approved Store collector executable required")
	}
	imageFile, err := lockSignedFile(pointer)
	if err != nil {
		return err
	}
	defer imageFile.Close()
	if err = verifyStoreArchive(imageFile, v.binding.CollectorSHA256); err != nil {
		return errors.New("running collector differs from the independently sealed image")
	}
	if err = nativeAuthenticodePrototype(image, publisherPin); err != nil {
		return errors.New("running Store collector Authenticode policy failed")
	}
	pipeName, err := windows.UTF16PtrFromString(`\\.\pipe\TokenTimerObservation-` + w.runID)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)")
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	pipe, err := windows.CreateNamedPipe(pipeName,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 32, 32, 0, &attributes)
	if err != nil {
		return fmt.Errorf("create isolated Store observation pipe: %w", err)
	}
	defer windows.CloseHandle(pipe)
	if err = ready(); err != nil {
		return err
	}
	if err = connectStoreObservationPipe(pipe, v.deadline); err != nil {
		return err
	}
	var pid uint32
	if err = windows.GetNamedPipeClientProcessId(pipe, &pid); err != nil || pid == 0 || pid == windows.GetCurrentProcessId() {
		return errors.New("independent Store service pipe client required")
	}
	client, err := openSystemProcess(pid, filepath.Join(w.app, "bin", "tokentimer-agent-host-amd64.exe"))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(client)
	created, err := processCreationTime(client)
	if err != nil || created <= w.armed {
		return errors.New("original Store service client must start after media arming")
	}
	host := StoreObservationHost{PID: pid, CreatedTime: fmt.Sprintf("%016x", created)}
	assertClient := func() error {
		status, queryErr := w.service.Query()
		state, waitErr := windows.WaitForSingleObject(client, 0)
		var current uint32
		clientErr := windows.GetNamedPipeClientProcessId(pipe, &current)
		if queryErr != nil || waitErr != nil || clientErr != nil || current != pid || status.ProcessId != pid ||
			(status.State != svc.StartPending && status.State != svc.Running) || state != uint32(windows.WAIT_TIMEOUT) {
			return errors.New("original SCM pipe client no longer owns the observation challenge")
		}
		return nil
	}
	config, err := w.service.Config()
	if err != nil || config.StartType != windows.SERVICE_DEMAND_START || config.BinaryPathName != w.command {
		return errors.New("installed Store service configuration changed after arming")
	}
	if err = checkStoreNoRecovery(w.service); err != nil {
		return err
	}
	if err = checkStoreRunBinding(w.runID); err != nil {
		return err
	}
	var duplicate windows.Handle
	if err = windows.DuplicateHandle(windows.CurrentProcess(), pipe, windows.CurrentProcess(), &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return err
	}
	stream := os.NewFile(uintptr(duplicate), "Store-observation")
	if stream == nil {
		windows.CloseHandle(duplicate)
		return errors.New("Store observation stream unavailable")
	}
	defer stream.Close()
	return serveStoreChallenges(stream, v, host, assertClient, checkpoint)
}

func connectStoreObservationPipe(pipe windows.Handle, deadline time.Time) error {
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return errors.New("Store observation deadline elapsed")
	}
	if remaining > 45*time.Second {
		remaining = 45 * time.Second
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	overlapped := windows.Overlapped{HEvent: event}
	switch err = windows.ConnectNamedPipe(pipe, &overlapped); err {
	case nil, windows.ERROR_PIPE_CONNECTED:
		return nil
	case windows.ERROR_IO_PENDING:
		outcome, waitErr := windows.WaitForSingleObject(event, uint32(remaining.Milliseconds()))
		if waitErr != nil || outcome != windows.WAIT_OBJECT_0 {
			_ = windows.CancelIoEx(pipe, &overlapped)
			var done uint32
			_ = windows.GetOverlappedResult(pipe, &overlapped, &done, true)
			return errors.New("original Store client did not connect in the protected interval")
		}
		var done uint32
		return windows.GetOverlappedResult(pipe, &overlapped, &done, false)
	default:
		return err
	}
}

type storeChallengeStream interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

func serveStoreChallenges(stream storeChallengeStream, verifier *StoreCheckpointVerifier, host StoreObservationHost,
	assertClient func() error, checkpoint func(context.Context, StoreObservationHost, [32]byte) ([]byte, []byte, error)) error {
	for {
		var challenge [32]byte
		idle := time.Now().Add(2500 * time.Millisecond)
		if verifier.deadline.Before(idle) {
			idle = verifier.deadline
		}
		if err := stream.SetDeadline(idle); err != nil {
			return err
		}
		if _, err := io.ReadFull(stream, challenge[:1]); err != nil {
			return err
		}
		deadline := time.Now().Add(storePipeResponseBudget)
		if verifier.deadline.Before(deadline) {
			deadline = verifier.deadline
		}
		if err := stream.SetDeadline(deadline); err != nil {
			return err
		}
		if _, err := io.ReadFull(stream, challenge[1:]); err != nil {
			return err
		}
		if err := assertClient(); err != nil {
			return err
		}
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		raw, signature, err := checkpoint(ctx, host, challenge)
		if expired := ctx.Err(); err == nil && expired != nil {
			err = expired
		}
		cancel()
		if err != nil {
			return err
		}
		if err = verifier.Verify(host, challenge, raw, signature); err != nil {
			return err
		}
		if err = assertClient(); err != nil {
			return err
		}
		if n, err := stream.Write(challenge[:]); err != nil || n != len(challenge) {
			return errors.New("Store observation challenge delivery failed")
		}
	}
}
