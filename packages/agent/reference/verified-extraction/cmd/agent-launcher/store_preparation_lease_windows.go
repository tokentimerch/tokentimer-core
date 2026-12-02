//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	verified "tokentimer-verified-extraction"
)

const storePreparationLeaseMax = 4 * time.Hour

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
	if bootstrapToken != "" {
		return time.Time{}, 0, errors.New("the supervised launcher only stages fresh Store media without enrollment")
	}
	if err := verified.CheckStoreObservationArguments(args); err != nil {
		return time.Time{}, 0, err
	}
	return expiresAt, control, nil
}

func startStorePreparationLease(parent context.Context, expiresAt time.Time, control windows.Handle) (context.Context, func() bool, func(), error) {
	lease, err := startStorePreparationPipe(parent, expiresAt, control, false)
	if err != nil {
		return nil, nil, nil, err
	}
	return lease.ctx, lease.open, lease.close, nil
}

const storePublicationFrameLimit = 1024

type storePreparationPipe struct {
	ctx          context.Context
	cancel       context.CancelFunc
	handle       windows.Handle
	done         chan struct{}
	mu           sync.Mutex
	closeOnce    sync.Once
	publication  bool
	writeDamaged bool
	expected     []byte
	accepted     chan struct{}
	closed       bool
}

func startStorePreparationPipe(parent context.Context, expiresAt time.Time, control windows.Handle, publication bool) (*storePreparationPipe, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	for _, stream := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		handle, _ := windows.GetStdHandle(stream)
		if handle == control {
			return nil, errors.New("the Store preparation control pipe must be separate from standard streams")
		}
	}

	// The original supervisor supplies a connected, dedicated server end in
	// nonblocking byte mode. Publication additionally requires duplex access.
	var pipeType, mode uint32
	if err := windows.GetNamedPipeInfo(control, &pipeType, nil, nil, nil); err != nil || pipeType&(windows.PIPE_SERVER_END|windows.PIPE_TYPE_MESSAGE) != windows.PIPE_SERVER_END {
		return nil, errors.New("the original local Store preparation pipe server is required")
	}
	if err := windows.GetNamedPipeHandleState(control, &mode, nil, nil, nil, nil, 0); err != nil || mode != windows.PIPE_NOWAIT {
		return nil, errors.New("the Store preparation control pipe must be in nonblocking byte mode")
	}
	if err := windows.SetHandleInformation(control, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		return nil, errors.New("the Store preparation control pipe cannot be isolated from the installer child")
	}

	ctx, cancel := context.WithDeadline(parent, expiresAt)
	pipe := &storePreparationPipe{ctx: ctx, cancel: cancel, handle: control, done: make(chan struct{}), publication: publication}
	if !pipe.open() {
		return nil, errors.New("the original Store preparation control pipe is unavailable")
	}
	if publication {
		// Check that a bounded write is possible before the first installer action.
		if err := pipe.write([]byte("{\"type\":\"storePublicationControl\",\"version\":1}\n")); err != nil {
			cancel()
			return nil, err
		}
	}
	go func() {
		defer close(pipe.done)
		poll := time.NewTicker(25 * time.Millisecond)
		defer poll.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poll.C:
				if !pipe.open() {
					return
				}
			}
		}
	}()
	return pipe, nil
}

func (p *storePreparationPipe) open() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return false
	}
	var incoming [storePublicationFrameLimit]byte
	var count uint32
	err := windows.ReadFile(p.handle, incoming[:], &count, nil)
	if err == windows.ERROR_NO_DATA && count == 0 {
		return p.ctx.Err() == nil
	}
	// Only the canonical acceptance for the current native prepared frame is
	// legal. A disconnect, a mismatched byte or any extra data withdraws it.
	if err != nil || count == 0 || count > uint32(len(p.expected)) ||
		!bytes.Equal(incoming[:count], p.expected[:count]) {
		p.cancel()
		return false
	}
	p.expected = p.expected[count:]
	if len(p.expected) == 0 {
		close(p.accepted)
	}
	return p.ctx.Err() == nil
}

func (p *storePreparationPipe) write(frame []byte) error {
	if p.closed || p.writeDamaged || len(frame) == 0 || len(frame) > storePublicationFrameLimit {
		return errors.New("the bounded Store publication control output is unavailable")
	}
	// PIPE_NOWAIT may write a prefix on pressure. The peer must discard an
	// incomplete frame. Never block or append a later frame to that prefix.
	var count uint32
	if err := windows.WriteFile(p.handle, frame, &count, nil); err != nil || count != uint32(len(frame)) {
		p.writeDamaged = true
		return errors.New("the original Store publication control frame was not written in full")
	}
	return nil
}

func (p *storePreparationPipe) report(frame verified.StorePublicationFrame) error {
	bytes, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	wire := append(bytes, '\n')
	switch frame.Type {
	case "restored":
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.write(wire)
	case "prepared":
		return p.accept(wire, frame)
	default:
		return errors.New("unknown Store publication state")
	}
}

func (p *storePreparationPipe) accept(wire []byte, frame verified.StorePublicationFrame) error {
	frame.Type = "accept"
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if !p.open() {
		return errors.New("the original Store publication control was withdrawn")
	}
	p.mu.Lock()
	if !p.publication || p.accepted != nil || p.ctx.Err() != nil {
		p.mu.Unlock()
		return errors.New("the original Store publication is unavailable for acceptance")
	}
	accepted := make(chan struct{})
	p.expected = append(raw, '\n')
	p.accepted = accepted
	if err := p.write(wire); err != nil {
		p.cancel()
		p.mu.Unlock()
		return err
	}
	p.mu.Unlock()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-accepted:
		if !p.open() {
			return errors.New("the original Store publication control was withdrawn")
		}
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	case <-timer.C:
		p.cancel()
		return errors.New("the original Store publication acceptance timed out")
	}
}

func (p *storePreparationPipe) close() {
	p.closeOnce.Do(func() {
		p.cancel()
		<-p.done
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closed = true
		windows.CloseHandle(p.handle)
	})
}
