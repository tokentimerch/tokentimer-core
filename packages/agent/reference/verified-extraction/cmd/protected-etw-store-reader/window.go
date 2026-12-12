package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
)

func marshalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

type startupFields struct {
	CreatedFileTime       string `json:"createdFileTime"`
	Image                 string `json:"image"`
	ParentPID             int    `json:"parentPid"`
	ParentProcessSequence string `json:"parentProcessSequence"`
	PID                   int    `json:"pid"`
	ProcessSequence       string `json:"processSequence"`
}

type startupEvent struct {
	Provider string        `json:"provider"`
	Computer string        `json:"computer"`
	ID       int           `json:"id"`
	RecordID string        `json:"recordId"`
	Fields   startupFields `json:"fields"`
}

type nativeSample struct {
	RunID               string `json:"RunID"`
	SessionName         string `json:"SessionName"`
	SessionGUID         string `json:"SessionGUID"`
	Mode                uint32 `json:"Mode"`
	EventsLost          uint32 `json:"EventsLost"`
	LogBuffersLost      uint32 `json:"LogBuffersLost"`
	RealTimeBuffersLost uint32 `json:"RealTimeBuffersLost"`
	QueryStarted        string `json:"QueryStarted"`
	QueryCompleted      string `json:"QueryCompleted"`
}

type nativeWindow struct {
	Sample   nativeSample    `json:"Sample"`
	Scope    string          `json:"Scope"`
	Binding  json.RawMessage `json:"Binding"`
	Sequence uint32          `json:"Sequence"`
	Nonce    string          `json:"Nonce"`
}

func startupEnvelope(challenge json.RawMessage, event startupEvent) ([]byte, error) {
	if len(challenge) < 2 || challenge[0] != '{' || challenge[len(challenge)-1] != '}' || !json.Valid(challenge) {
		return nil, errors.New("startup challenge invalid")
	}
	encoded, err := marshalJSON(event)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(challenge)+len(encoded)+96)
	out = append(out, challenge[:len(challenge)-1]...)
	out = append(out, []byte(`,"event":`)...)
	out = append(out, encoded...)
	out = append(out, []byte(`,"matchedStarts":1,"lostEvents":0,"lostLogBuffers":0,"lostRealtimeBuffers":0}`)...)
	if !json.Valid(out) {
		return nil, errors.New("startup envelope invalid")
	}
	return out, nil
}

func buildFinalWindow(anchor traceAnchor, events []startupEvent) ([]byte, error) {
	if anchor.AfterOrdinal != "0" || anchor.SessionGUID == "" || anchor.Computer == "" || len(events) == 0 {
		return nil, errors.New("original ETW final window is empty")
	}
	delivered := make([]startupEvent, len(events))
	for i, event := range events {
		event.RecordID = strconv.Itoa(i + 1)
		delivered[i] = event
	}
	payload := struct {
		AfterOrdinal     string         `json:"afterOrdinal"`
		Computer         string         `json:"computer"`
		Events           []startupEvent `json:"events"`
		FinalDrainProven bool           `json:"finalDrainProven"`
		Loss             struct {
			Events          int `json:"events"`
			LogBuffers      int `json:"logBuffers"`
			RealtimeBuffers int `json:"realtimeBuffers"`
		} `json:"loss"`
		SessionGUID    string `json:"sessionGuid"`
		ThroughOrdinal string `json:"throughOrdinal"`
	}{
		AfterOrdinal: "0", Computer: anchor.Computer, Events: delivered, FinalDrainProven: true,
		SessionGUID: anchor.SessionGUID, ThroughOrdinal: strconv.Itoa(len(delivered)),
	}
	return marshalJSON(payload)
}

func nativeWitness(request nativeWindow) ([]byte, error) {
	if request.Scope != "native-etw-window-v1" || len(request.Binding) == 0 || request.Sequence == 0 || request.Nonce == "" {
		return nil, errors.New("native ETW witness request invalid")
	}
	if request.Sample.EventsLost != 0 || request.Sample.LogBuffersLost != 0 || request.Sample.RealTimeBuffersLost != 0 {
		return nil, errors.New("original ETW capture reported loss")
	}
	if request.Sample.Mode&0x10000100 != 0x10000100 {
		return nil, errors.New("original ETW session is not realtime")
	}
	return marshalJSON(request)
}
