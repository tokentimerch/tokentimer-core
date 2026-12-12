package main

import (
	"encoding/json"
	"testing"
)

func TestStartupEnvelopePreservesTheChallenge(t *testing.T) {
	challenge := json.RawMessage(`{"scope":"adcs-store-original-scm-process-start-v1","vmId":"6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a","pid":40,"nonce":"abc"}`)
	event := startupEvent{
		Provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", Computer: "member", ID: 1, RecordID: "1",
		Fields: startupFields{CreatedFileTime: "0123456789abcdef", Image: `C:\svc.exe`, ParentPID: 4, ParentProcessSequence: "2", PID: 40, ProcessSequence: "9"},
	}
	raw, err := startupEnvelope(challenge, event)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err = json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["scope"] != "adcs-store-original-scm-process-start-v1" || parsed["matchedStarts"] != float64(1) || parsed["lostEvents"] != float64(0) {
		t.Fatalf("%s", raw)
	}
	fields := parsed["event"].(map[string]any)["fields"].(map[string]any)
	if fields["pid"] != float64(40) || fields["createdFileTime"] != "0123456789abcdef" {
		t.Fatalf("%s", raw)
	}
}

func TestFinalWindowUsesCaptureOrder(t *testing.T) {
	anchor := traceAnchor{SessionGUID: "6f9619ff-8b86-4d01-b42d-9c0d1c2e3f4a", AfterOrdinal: "0", Computer: "member"}
	raw, err := buildFinalWindow(anchor, []startupEvent{{ID: 1}, {ID: 1}})
	if err != nil {
		t.Fatal(err)
	}
	var window map[string]any
	if err = json.Unmarshal(raw, &window); err != nil {
		t.Fatal(err)
	}
	if window["throughOrdinal"] != "2" || window["finalDrainProven"] != true || window["afterOrdinal"] != "0" {
		t.Fatalf("%s", raw)
	}
	events := window["events"].([]any)
	if events[0].(map[string]any)["recordId"] != "1" || events[1].(map[string]any)["recordId"] != "2" {
		t.Fatalf("%s", raw)
	}
	loss := window["loss"].(map[string]any)
	if loss["events"] != float64(0) || loss["logBuffers"] != float64(0) || loss["realtimeBuffers"] != float64(0) {
		t.Fatalf("%s", raw)
	}
}

func TestNativeWitnessRejectsLoss(t *testing.T) {
	_, err := nativeWitness(nativeWindow{Scope: "native-etw-window-v1", Binding: json.RawMessage(`{"RunID":"ab"}`), Sequence: 1, Nonce: "abc",
		Sample: nativeSample{Mode: 0x10000100, EventsLost: 1}})
	if err == nil {
		t.Fatal("loss was accepted")
	}
}
