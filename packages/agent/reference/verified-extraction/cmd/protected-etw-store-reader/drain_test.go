package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestDrainWaitsForDeliveryAfter100ms(t *testing.T) {
	var mu sync.Mutex
	current := drainSample{FlushDone: true}
	wake := make(chan struct{}, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		mu.Lock()
		current.Busy = true
		current.Events = 1
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		current.Busy = false
		current.Seen = true
		mu.Unlock()
		wake <- struct{}{}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := time.Now()
	count, err := waitForDrain(ctx, func() drainSample {
		mu.Lock()
		defer mu.Unlock()
		return current
	}, wake)
	if err != nil || count != 1 || time.Since(started) < 150*time.Millisecond {
		t.Fatalf("count %d err %v after %s", count, err, time.Since(started))
	}
}

type splitDelivery struct {
	mu           sync.Mutex
	signal       drainSample
	events       []startupEvent
	failed       bool
	health       traceHealth
	stopErr      error
	entered      chan struct{}
	release      chan struct{}
	awaitEntered chan struct{}
	process      chan error
	stopped      bool
	stops        int
}

func (s *splitDelivery) stopOriginal() (traceHealth, error) {
	if s.entered != nil {
		close(s.entered)
	}
	if s.release != nil {
		<-s.release
	}
	if s.stopErr != nil {
		return traceHealth{}, s.stopErr
	}
	s.mu.Lock()
	s.stopped = true
	s.stops++
	health := s.health
	s.mu.Unlock()
	return health, nil
}

func (s *splitDelivery) awaitDelivery(ctx context.Context) error {
	if s.awaitEntered != nil {
		close(s.awaitEntered)
	}
	select {
	case <-ctx.Done():
		return errors.New("original ETW drain was not observed")
	case err := <-s.process:
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		if !stopped || err != nil {
			return errors.New("original ETW drain was not observed")
		}
		return nil
	}
}

func (s *splitDelivery) delivered() ([]startupEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]startupEvent(nil), s.events...), s.failed
}

func (s *splitDelivery) sample() drainSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signal
}

func (s *splitDelivery) completeFlush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.signal.Busy || s.signal.FlushDone {
		return errors.New("flush did not overlap the callback that started before it")
	}
	s.signal.FlushDone = true
	return nil
}

func (s *splitDelivery) finishPreFlushCallback(event startupEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.signal.Busy || !s.signal.FlushDone {
		return errors.New("callback was not running across the flush")
	}
	s.events = append(s.events, event)
	s.signal.Busy = false
	s.signal.Seen = true
	s.signal.Events = len(s.events)
	return nil
}

func (s *splitDelivery) deliverAnother(event startupEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
	s.signal.Events = len(s.events)
	s.signal.Seen = true
}

var _ terminalSource = (*splitDelivery)(nil)

func TestFinalReceiptWaitsForPreFlushCallbackAndDelayedSecondBuffer(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	anchor := traceAnchor{ObservationRunID: "ab", SessionGUID: "6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a", AfterOrdinal: "0", Computer: "member"}
	source := &splitDelivery{
		signal:       drainSample{Busy: true},
		health:       traceHealth{Mode: realtimeNoPerCPU},
		entered:      make(chan struct{}),
		release:      make(chan struct{}),
		awaitEntered: make(chan struct{}),
		process:      make(chan error, 1),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(source.release) }) }
	var processOnce sync.Once
	finish := func(processErr error) { processOnce.Do(func() { source.process <- processErr }) }
	defer release()
	defer finish(errors.New("cancelled"))

	client, server := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan error, 1)
	go func() {
		done <- serveProcessTrace(context.Background(), server, private, anchor, func(lossFileTime string) ([]byte, error) {
			if lossFileTime == "" {
				return nil, errors.New("loss filetime required")
			}
			return terminalWindow(context.Background(), anchor, source)
		})
	}()
	if err = writeLine(client, map[string]any{
		"kind": "final", "binding": map[string]string{"observationRunId": "ab"}, "nonce": "22", "lossFileTime": "01dc000000000000",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-source.entered:
	case <-time.After(time.Second):
		t.Fatal("terminal cut did not stop the original session")
	}
	if err = source.completeFlush(); err != nil {
		t.Fatal(err)
	}
	first := startupEvent{ID: 1, Fields: startupFields{PID: 40}}
	if err = source.finishPreFlushCallback(first); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	count, err := waitForDrain(ctx, source.sample, nil)
	if err != nil || count != 1 {
		t.Fatalf("flush signal count %d err %v", count, err)
	}
	expectNoReceiptYet(t, client, done, "between the pre-flush callback and the delayed second buffer")
	release()
	select {
	case <-source.awaitEntered:
	case <-time.After(time.Second):
		t.Fatal("terminal cut did not wait for ProcessTrace")
	}
	expectNoReceiptYet(t, client, done, "after the flush signal became true and before the delayed buffer")
	source.deliverAnother(startupEvent{ID: 1, Fields: startupFields{PID: 41}})
	expectNoReceiptYet(t, client, done, "after the delayed buffer and before ProcessTrace returned")
	received := make(chan signedFrame, 1)
	failedRead := make(chan error, 1)
	go func() {
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var frame signedFrame
		if err := json.NewDecoder(bufio.NewReader(client)).Decode(&frame); err != nil {
			failedRead <- err
			return
		}
		received <- frame
	}()
	finish(nil)
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("final receipt was not produced after ProcessTrace returned")
	}
	var frame signedFrame
	select {
	case frame = <-received:
	case err = <-failedRead:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("final receipt was not readable")
	}
	if source.stops != 1 || !source.stopped {
		t.Fatalf("stops %d stopped %v", source.stops, source.stopped)
	}
	raw, err := base64.StdEncoding.DecodeString(frame.ReceiptBase64)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(frame.SignatureBase64)
	if err != nil || !ed25519.Verify(public, raw, sig) {
		t.Fatal("final receipt signature rejected")
	}
	var receipt traceReceipt
	if err = json.Unmarshal(raw, &receipt); err != nil || receipt.Kind != "final" || receipt.LossFileTime != "01dc000000000000" || receipt.WindowSHA256 == "" {
		t.Fatalf("receipt %s", raw)
	}
	windowBytes, err := base64.StdEncoding.DecodeString(frame.WindowBase64)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(windowBytes)
	if hexEncode(sum[:]) != receipt.WindowSHA256 {
		t.Fatal("receipt is not bound to the event window")
	}
	var window struct {
		FinalDrainProven bool   `json:"finalDrainProven"`
		ThroughOrdinal   string `json:"throughOrdinal"`
		Events           []struct {
			RecordID string `json:"recordId"`
			Fields   struct {
				PID int `json:"pid"`
			} `json:"fields"`
		} `json:"events"`
		Loss struct {
			Events          int `json:"events"`
			LogBuffers      int `json:"logBuffers"`
			RealtimeBuffers int `json:"realtimeBuffers"`
		} `json:"loss"`
	}
	if err = json.Unmarshal(windowBytes, &window); err != nil {
		t.Fatal(err)
	}
	if !window.FinalDrainProven || window.ThroughOrdinal != "2" || len(window.Events) != 2 {
		t.Fatalf("window %+v", window)
	}
	if window.Events[0].RecordID != "1" || window.Events[0].Fields.PID != 40 || window.Events[1].RecordID != "2" || window.Events[1].Fields.PID != 41 {
		t.Fatalf("events %+v", window.Events)
	}
	if window.Loss.Events != 0 || window.Loss.LogBuffers != 0 || window.Loss.RealtimeBuffers != 0 {
		t.Fatalf("loss %+v", window.Loss)
	}
}

func expectNoReceiptYet(t *testing.T, conn net.Conn, done <-chan error, when string) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	n, err := conn.Read(one[:])
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 || err == nil {
		t.Fatalf("receipt produced %s", when)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Fatalf("receipt probe %s: %v", when, err)
	}
	select {
	case serveErr := <-done:
		t.Fatalf("proof finished %s: %v", when, serveErr)
	default:
	}
}

func TestTerminalCutLeavesTheProofIncomplete(t *testing.T) {
	cases := []struct {
		name string
		ctx  time.Duration
		edit func(*splitDelivery)
		want string
	}{
		{
			name: "stop failed",
			edit: func(s *splitDelivery) {
				s.stopErr = errors.New("original ETW drain was not observed")
			},
			want: "original ETW drain was not observed",
		},
		{
			name: "delivery timed out",
			ctx:  80 * time.Millisecond,
			want: "original ETW drain was not observed",
		},
		{
			name: "process trace cancelled",
			edit: func(s *splitDelivery) { s.process <- errors.New("cancelled") },
			want: "original ETW drain was not observed",
		},
		{
			name: "retained statistics report loss",
			edit: func(s *splitDelivery) {
				s.health.EventsLost = 1
				s.events = []startupEvent{{ID: 1, Fields: startupFields{PID: 40}}}
				s.process <- nil
			},
			want: "original ETW capture reported loss",
		},
		{
			name: "event list empty",
			edit: func(s *splitDelivery) { s.process <- nil },
			want: "original ETW final window is empty",
		},
		{
			name: "event list failed",
			edit: func(s *splitDelivery) {
				s.failed = true
				s.events = []startupEvent{{ID: 1, Fields: startupFields{PID: 40}}}
				s.process <- nil
			},
			want: "original ETW final window is incomplete",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			anchor := traceAnchor{ObservationRunID: "ab", SessionGUID: "6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a", AfterOrdinal: "0", Computer: "member"}
			source := &splitDelivery{health: traceHealth{Mode: realtimeNoPerCPU}, process: make(chan error, 1)}
			if tc.edit != nil {
				tc.edit(source)
			}
			ctx := context.Background()
			cancel := func() {}
			if tc.ctx > 0 {
				ctx, cancel = context.WithTimeout(context.Background(), tc.ctx)
			}
			defer cancel()
			client, server := net.Pipe()
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			frames := make(chan signedFrame, 1)
			go func() {
				var frame signedFrame
				if json.NewDecoder(bufio.NewReader(client)).Decode(&frame) == nil {
					frames <- frame
				} else {
					frames <- signedFrame{}
				}
			}()
			done := make(chan error, 1)
			go func() {
				done <- serveProcessTrace(context.Background(), server, private, anchor, func(lossFileTime string) ([]byte, error) {
					if lossFileTime == "" {
						return nil, errors.New("loss filetime required")
					}
					return terminalWindow(ctx, anchor, source)
				})
			}()
			if err = writeLine(client, map[string]any{
				"kind": "final", "binding": map[string]string{"observationRunId": "ab"}, "nonce": "22", "lossFileTime": "01dc000000000000",
			}); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("terminal cut hung")
			}
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err %v", err)
			}
			select {
			case frame := <-frames:
				if frame.SignatureBase64 != "" {
					t.Fatal("signed a receipt for an incomplete proof")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("reader did not finish")
			}
		})
	}
}
