//go:build windows

package main

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const storePreparationLeaseMax = 4 * time.Hour

var (
	storePreparationWorkspace = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
	storePreparationRun       = regexp.MustCompile("^[0-9a-f]{32}$")
)

func storePreparationLeaseInputs(now time.Time, expiry, handle string, args []string, bootstrapToken string) (time.Time, windows.Handle, error) {
	refuse := errors.New("an original live Store preparation lease and a separate inherited control pipe are required")
	millis, err := strconv.ParseInt(expiry, 10, 64)
	if err != nil || strconv.FormatInt(millis, 10) != expiry {
		return time.Time{}, 0, refuse
	}
	expiresAt := time.UnixMilli(millis)
	if remaining := expiresAt.Sub(now); remaining <= 0 || remaining > storePreparationLeaseMax {
		return time.Time{}, 0, refuse
	}
	raw, err := strconv.ParseUint(handle, 10, strconv.IntSize)
	control := windows.Handle(raw)
	if err != nil || strconv.FormatUint(raw, 10) != handle || control == 0 || control == windows.InvalidHandle {
		return time.Time{}, 0, refuse
	}
	if bootstrapToken != "" || len(args) != 6 || args[0] != "--api-url" ||
		args[2] != "--workspace-id" || !storePreparationWorkspace.MatchString(args[3]) ||
		args[4] != "--prepare-for-observation" || !storePreparationRun.MatchString(args[5]) {
		return time.Time{}, 0, errors.New("the supervised launcher only prepares the fresh Store service without enrollment")
	}
	origin, err := url.Parse(args[1])
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.String() != args[1] {
		return time.Time{}, 0, errors.New("a bare HTTPS origin is required for supervised Store preparation")
	}
	return expiresAt, control, nil
}

func startStorePreparationLease(parent context.Context, expiresAt time.Time, control windows.Handle) (context.Context, func() bool, func(), error) {
	if err := parent.Err(); err != nil {
		return nil, nil, nil, err
	}
	for _, stream := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		handle, _ := windows.GetStdHandle(stream)
		if handle == control {
			return nil, nil, nil, errors.New("the Store preparation control pipe must be separate from standard streams")
		}
	}

	// The original supervisor supplies a connected, dedicated, inbound server
	// end in nonblocking byte mode. Never read a pipe that could block here.
	var pipeType, mode uint32
	if err := windows.GetNamedPipeInfo(control, &pipeType, nil, nil, nil); err != nil || pipeType&(windows.PIPE_SERVER_END|windows.PIPE_TYPE_MESSAGE) != windows.PIPE_SERVER_END {
		return nil, nil, nil, errors.New("the original local Store preparation pipe server is required")
	}
	if err := windows.GetNamedPipeHandleState(control, &mode, nil, nil, nil, nil, 0); err != nil || mode != windows.PIPE_NOWAIT {
		return nil, nil, nil, errors.New("the Store preparation control pipe must be in nonblocking byte mode")
	}
	if err := windows.SetHandleInformation(control, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, nil, nil, errors.New("the Store preparation control pipe cannot be isolated from the installer child")
	}

	ctx, cancel := context.WithDeadline(parent, expiresAt)
	var readLock sync.Mutex
	open := func() bool {
		readLock.Lock()
		defer readLock.Unlock()
		if ctx.Err() != nil {
			return false
		}
		var byteRead [1]byte
		var count uint32
		err := windows.ReadFile(control, byteRead[:], &count, nil)
		if err != windows.ERROR_NO_DATA || count != 0 {
			// The pipe is empty while authorized. Disconnect, a byte, or any
			// other error is terminal, including when a checkpoint sees it.
			cancel()
			return false
		}
		return ctx.Err() == nil
	}
	if !open() {
		return nil, nil, nil, errors.New("the original Store preparation control pipe is unavailable")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		poll := time.NewTicker(25 * time.Millisecond)
		defer poll.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				if !open() {
					return
				}
			}
		}
	}()
	return ctx, open, sync.OnceFunc(func() {
		cancel()
		<-done
		readLock.Lock()
		defer readLock.Unlock()
		windows.CloseHandle(control)
	}), nil
}
