//go:build windows

package main

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	evtSubscribeStartAfterBookmark = 3
	evtRenderEventXML              = 1
	evtRenderBookmark              = 2
	errorNoMoreItems               = 259
	errorTimeout                   = 1460
	errorInsufficientBuffer        = 122
	errorInvalidOperation          = 4317
)

var (
	wevtapi      = syscall.NewLazyDLL("wevtapi.dll")
	evtCreate    = wevtapi.NewProc("EvtCreateBookmark")
	evtSubscribe = wevtapi.NewProc("EvtSubscribe")
	evtNext      = wevtapi.NewProc("EvtNext")
	evtRender    = wevtapi.NewProc("EvtRender")
	evtUpdate    = wevtapi.NewProc("EvtUpdateBookmark")
	evtClose     = wevtapi.NewProc("EvtClose")
	kernel32     = syscall.NewLazyDLL("kernel32.dll")
	createEvent  = kernel32.NewProc("CreateEventW")
	waitObject   = kernel32.NewProc("WaitForSingleObject")
	resetEvent   = kernel32.NewProc("ResetEvent")
	closeHandle  = kernel32.NewProc("CloseHandle")
)

type securityLog struct {
	requests chan context.Context
	results  chan observedResult
	done     chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
}

type observedResult struct {
	event observedEvent
	err   error
}

func (log *securityLog) Start(bookmarkXML string) error {
	log.requests = make(chan context.Context)
	log.results = make(chan observedResult, 1)
	log.done = make(chan struct{})
	log.ctx, log.cancel = context.WithCancel(context.Background())
	ready := make(chan error, 1)
	go log.pull(bookmarkXML, ready)
	return <-ready
}

func (log *securityLog) pull(bookmarkXML string, ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(log.done)
	// A subscription with neither a signal nor a callback is rejected.
	signal, err := createSubscribeSignal()
	if err != nil {
		ready <- err
		return
	}
	defer closeSubscribeSignal(signal)
	bookmark, err := evtCreateBookmark(bookmarkXML)
	if err != nil {
		ready <- err
		return
	}
	defer evtCloseHandle(bookmark)
	subscription, err := evtPull(bookmark, signal)
	if err != nil {
		ready <- err
		return
	}
	defer evtCloseHandle(subscription)
	ready <- nil
	for {
		select {
		case <-log.ctx.Done():
			return
		case req, ok := <-log.requests:
			if !ok {
				return
			}
			event, pullErr := waitEvent(req, log.ctx, subscription, bookmark, signal)
			select {
			case log.results <- observedResult{event: event, err: pullErr}:
			case <-log.ctx.Done():
				return
			}
		}
	}
}

func waitEvent(ctx, stop context.Context, subscription, bookmark, signal syscall.Handle) (observedEvent, error) {
	for {
		if err := ctx.Err(); err != nil {
			return observedEvent{}, err
		}
		if err := stop.Err(); err != nil {
			return observedEvent{}, err
		}
		// EvtNext does not wait reliably for this identity. A non-zero timeout
		// returns ERROR_INVALID_OPERATION while the subscription is empty.
		waitObject.Call(uintptr(signal), 200)
		resetEvent.Call(uintptr(signal))
		event, err := evtPullOne(subscription)
		if err != nil {
			if errors.Is(err, errNoEvent) {
				continue
			}
			return observedEvent{}, err
		}
		raw, renderErr := evtRenderText(event, evtRenderEventXML)
		if renderErr == nil {
			if updateErr := evtUpdateBookmark(bookmark, event); updateErr != nil {
				renderErr = updateErr
			}
		}
		var rendered string
		if renderErr == nil {
			rendered, renderErr = evtRenderText(bookmark, evtRenderBookmark)
		}
		evtCloseHandle(event)
		if renderErr != nil {
			return observedEvent{}, renderErr
		}
		return observedEvent{Bookmark: rendered, RawXML: raw}, nil
	}
}

func (log *securityLog) Next(ctx context.Context) (observedEvent, error) {
	select {
	case <-ctx.Done():
		return observedEvent{}, ctx.Err()
	case <-log.ctx.Done():
		return observedEvent{}, log.ctx.Err()
	case log.requests <- ctx:
	}
	select {
	case <-ctx.Done():
		return observedEvent{}, ctx.Err()
	case <-log.ctx.Done():
		return observedEvent{}, log.ctx.Err()
	case result := <-log.results:
		return result.event, result.err
	}
}

func (log *securityLog) Close() error {
	if log.cancel != nil {
		log.cancel()
		<-log.done
	}
	return nil
}

var errNoEvent = errors.New("no security event")

func evtCreateBookmark(xml string) (syscall.Handle, error) {
	text, err := syscall.UTF16PtrFromString(xml)
	if err != nil {
		return 0, err
	}
	handle, _, callErr := evtCreate.Call(uintptr(unsafe.Pointer(text)))
	if handle == 0 {
		return 0, callError(callErr)
	}
	return syscall.Handle(handle), nil
}

func createSubscribeSignal() (syscall.Handle, error) {
	handle, _, callErr := createEvent.Call(0, 1, 0, 0)
	if handle == 0 {
		return 0, callError(callErr)
	}
	return syscall.Handle(handle), nil
}

func closeSubscribeSignal(handle syscall.Handle) {
	if handle != 0 {
		closeHandle.Call(uintptr(handle))
	}
}

func evtPull(bookmark, signal syscall.Handle) (syscall.Handle, error) {
	channel, _ := syscall.UTF16PtrFromString("Security")
	query, _ := syscall.UTF16PtrFromString("*[System[(EventID=4688 or EventID=5061)]]")
	handle, _, callErr := evtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(query)),
		uintptr(bookmark), 0, 0, evtSubscribeStartAfterBookmark)
	if handle == 0 {
		return 0, callError(callErr)
	}
	return syscall.Handle(handle), nil
}

func evtPullOne(subscription syscall.Handle) (syscall.Handle, error) {
	var event syscall.Handle
	var returned uint32
	ok, _, callErr := evtNext.Call(uintptr(subscription), 1, uintptr(unsafe.Pointer(&event)), 0, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 || returned != 1 || event == 0 {
		errno, _ := callErr.(syscall.Errno)
		if errno == errorNoMoreItems || errno == errorTimeout || errno == errorInvalidOperation || errno == 0 {
			return 0, errNoEvent
		}
		return 0, callError(callErr)
	}
	return event, nil
}

func evtRenderText(handle syscall.Handle, flags uintptr) (string, error) {
	var used, count uint32
	evtRender.Call(0, uintptr(handle), flags, 0, 0, uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if used < 2 || used > 1<<20 || used%2 != 0 {
		return "", errors.New("event render size invalid")
	}
	buffer := make([]uint16, used/2)
	ok, _, callErr := evtRender.Call(0, uintptr(handle), flags, uintptr(used), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if ok == 0 {
		errno, _ := callErr.(syscall.Errno)
		if errno == errorInsufficientBuffer {
			return "", errors.New("event render size changed")
		}
		return "", callError(callErr)
	}
	size := used / 2
	if size == 0 || size > uint32(len(buffer)) {
		return "", errors.New("event render size invalid")
	}
	return syscall.UTF16ToString(buffer[:size]), nil
}

func evtUpdateBookmark(bookmark, event syscall.Handle) error {
	ok, _, callErr := evtUpdate.Call(uintptr(bookmark), uintptr(event))
	if ok == 0 {
		return callError(callErr)
	}
	return nil
}

func evtCloseHandle(handle syscall.Handle) {
	if handle != 0 {
		evtClose.Call(uintptr(handle))
	}
}

func callError(err error) error {
	if err == nil || err == syscall.Errno(0) {
		return errors.New("security log call failed")
	}
	return err
}
