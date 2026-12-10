//go:build windows && !etwprotocol

package main

import (
	"context"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestEtwStructLayout(t *testing.T) {
	if layoutOK() {
		return
	}
	t.Fatalf("header %d event %d logfile %d session %d", unsafe.Sizeof(eventTraceHeader{}), unsafe.Sizeof(eventTrace{}), unsafe.Sizeof(traceLogfileHeader{}), unsafe.Sizeof(eventTraceLogfile{}))
}

func TestStoppedSessionReadsRetainedStatistics(t *testing.T) {
	session := &etwSession{
		stopped: true, terminalReady: true, handle: 99,
		terminal: traceHealth{Mode: realtimeNoPerCPU, EventsLost: 7, LogBuffersLost: 1, RealTimeBuffersLost: 2},
	}
	health, err := session.query()
	if err != nil || health != session.terminal {
		t.Fatalf("health %+v err %v", health, err)
	}
	unread := &etwSession{stopped: true, handle: 99}
	if _, err = unread.query(); err == nil {
		t.Fatal("missing terminal statistics were accepted")
	}
}

func TestStopOriginalRejectsAnUnusableSession(t *testing.T) {
	for _, session := range []*etwSession{{}, {processSet: true, handle: 5}, {stopped: true, handle: 5}} {
		if _, err := session.stopOriginal(); err == nil || session.stopping || (session.stopped && session.handle == 0) {
			t.Fatal("unusable session was stopped as a new collection")
		}
	}
}

func TestAwaitDeliveryAcceptsOnlyAPostStopSuccess(t *testing.T) {
	done := make(chan struct{})
	close(done)
	cancelled := &etwSession{processDone: done, stopped: true, terminalReady: true, processAfterStop: true, processStatus: syscall.Errno(1223)}
	if err := cancelled.awaitDelivery(context.Background()); err == nil {
		t.Fatal("cancelled ProcessTrace was accepted")
	}
	early := &etwSession{processDone: done, stopped: true, terminalReady: true}
	if err := early.awaitDelivery(context.Background()); err == nil {
		t.Fatal("ProcessTrace that ended before the stop was accepted")
	}
	ready := &etwSession{processDone: done, stopped: true, terminalReady: true, processAfterStop: true}
	if err := ready.awaitDelivery(context.Background()); err != nil {
		t.Fatal(err)
	}
	waiting := &etwSession{processDone: make(chan struct{}), stopped: true, terminalReady: true, processAfterStop: true}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := waiting.awaitDelivery(ctx); err == nil {
		t.Fatal("timeout completed the proof")
	}
	idle := &etwSession{processDone: done}
	if err := idle.awaitDelivery(context.Background()); err == nil {
		t.Fatal("delivery was accepted before the session stopped")
	}
}
