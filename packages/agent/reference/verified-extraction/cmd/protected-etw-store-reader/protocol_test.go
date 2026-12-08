package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestProcessTraceArmSignature(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if spkiSHA256(public) == "" {
		t.Fatal("missing spki")
	}
	anchor := traceAnchor{ObservationRunID: "ab", SessionGUID: "6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a", AfterOrdinal: "0", Computer: "member.lab.certops.test"}
	binding := []byte(`{"observationRunId":"ab","captureId":"cd"}`)
	frame, err := signTrace("arm", binding, "11", anchor, private, nil, "")
	if err != nil || frame.WindowBase64 != "" {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(frame.ReceiptBase64)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(frame.SignatureBase64)
	if err != nil || !ed25519.Verify(public, raw, sig) {
		t.Fatal("arm signature rejected")
	}
	var receipt traceReceipt
	if err = json.Unmarshal(raw, &receipt); err != nil || receipt.Kind != "arm" || receipt.Nonce != "11" || string(receipt.Binding) != string(binding) {
		t.Fatalf("receipt %s", raw)
	}
}

func TestProcessTraceArmRoundTrip(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	anchor := traceAnchor{ObservationRunID: "ab", SessionGUID: "6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a", AfterOrdinal: "0", Computer: "member"}
	done := make(chan error, 1)
	go func() {
		done <- serveProcessTrace(context.Background(), server, private, anchor, nil)
	}()
	if err = writeLine(client, map[string]any{
		"scope": traceScope, "kind": "arm", "binding": map[string]string{"observationRunId": "ab"}, "nonce": "22",
	}); err != nil {
		t.Fatal(err)
	}
	var frame signedFrame
	if err = json.NewDecoder(bufio.NewReader(client)).Decode(&frame); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(frame.ReceiptBase64)
	sig, _ := base64.StdEncoding.DecodeString(frame.SignatureBase64)
	if !ed25519.Verify(public, raw, sig) {
		t.Fatal("pipe arm signature rejected")
	}
	client.Close()
	if err = <-done; err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestLossBindUsesTheInspectedProcess(t *testing.T) {
	client, server := net.Pipe()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	inspect := fakeInspector{view: processView{PID: 40, FiletimeHex: "0123456789abcdef", ParentPID: 12, SID: "S-1-5-18"}}
	done := make(chan error, 1)
	go func() { done <- serveLoss(context.Background(), server, inspect) }()
	reader := bufio.NewReader(client)
	request := map[string]any{"scope": actorScope, "kind": "bindLoss", "pid": 40, "brokerPid": 12, "createdFileTime": "0123456789abcdef", "lifetimeId": "aa", "nonce": "bb"}
	if err := writeLine(client, request); err != nil {
		t.Fatal(err)
	}
	var bound map[string]any
	if err := json.NewDecoder(reader).Decode(&bound); err != nil || bound["kind"] != "bound" || bound["pid"] != float64(40) {
		t.Fatalf("bound %+v %v", bound, err)
	}
	client.Close()
	<-done
}

func TestArmHoldsTheProcessBeforeAnnouncingIt(t *testing.T) {
	client, server := net.Pipe()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	inspect := &gateInspector{
		fakeInspector: fakeInspector{view: processView{PID: 40, FiletimeHex: "0123456789abcdef", ParentPID: 12}},
		held:          make(chan struct{}),
		release:       make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- serveLoss(context.Background(), server, inspect) }()
	reader := bufio.NewReader(client)
	request := map[string]any{"scope": actorScope, "kind": "bindLoss", "pid": 40, "brokerPid": 12, "createdFileTime": "0123456789abcdef", "lifetimeId": "aa", "nonce": "bb"}
	if err := writeLine(client, request); err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(reader)
	var bound map[string]any
	if err := decoder.Decode(&bound); err != nil || bound["kind"] != "bound" {
		t.Fatalf("bound %+v %v", bound, err)
	}
	if err := writeLine(client, map[string]any{"scope": actorScope, "kind": "arm", "lifetimeId": "aa", "nonce": "bb"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inspect.held:
	case <-time.After(time.Second):
		t.Fatal("process was not held")
	}
	announced := make(chan map[string]any, 1)
	go func() {
		var message map[string]any
		if err := decoder.Decode(&message); err == nil {
			announced <- message
		}
	}()
	select {
	case message := <-announced:
		t.Fatalf("armed before the hold completed: %+v", message)
	case <-time.After(80 * time.Millisecond):
	}
	close(inspect.release)
	select {
	case message := <-announced:
		if message["kind"] != "armed" {
			t.Fatalf("armed %+v", message)
		}
	case <-time.After(time.Second):
		t.Fatal("armed was not announced after the hold")
	}
	client.Close()
	<-done
}

type gateInspector struct {
	fakeInspector
	held    chan struct{}
	release chan struct{}
}

func (gate *gateInspector) Hold(pid int) (processHold, error) {
	close(gate.held)
	<-gate.release
	return gate.fakeInspector.Hold(pid)
}

type fakeInspector struct {
	view processView
}

func (fake fakeInspector) Inspect(pid int) (processView, error) {
	if pid != fake.view.PID {
		return processView{}, errors.New("missing")
	}
	return fake.view, nil
}

func (fake fakeInspector) Hold(pid int) (processHold, error) {
	view, err := fake.Inspect(pid)
	if err != nil {
		return nil, err
	}
	return fakeHold{view: view}, nil
}

type fakeHold struct{ view processView }

func (hold fakeHold) Identity() (processView, error) { return hold.view, nil }
func (hold fakeHold) Wait(context.Context) (string, error) {
	return "01dc000000000000", nil
}
func (hold fakeHold) Close() {}

func TestSpkiIsStable(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(spkiSHA256(public)) != sha256.Size*2 {
		t.Fatal(spkiSHA256(public))
	}
}
