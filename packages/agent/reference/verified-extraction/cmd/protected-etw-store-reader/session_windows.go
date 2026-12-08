//go:build windows && !etwprotocol

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

var observationID = regexp.MustCompile(`^[a-f0-9]{32}$`)

type actorConfig struct {
	Binding          json.RawMessage `json:"binding"`
	EtwBinding       json.RawMessage `json:"etwBinding"`
	Computer         string          `json:"computer"`
	EtwSpkiSha256    string          `json:"etwSpkiSha256"`
	ExpectedEtwImage string          `json:"expectedEtwImage"`
}

type readerSession struct {
	key       ed25519.PrivateKey
	config    actorConfig
	runID     string
	anchor    traceAnchor
	services  processView
	etw       *etwSession
	conns     map[string]io.ReadWriteCloser
	retention io.ReadWriteCloser
	retained  *bufio.Reader
	retMu     sync.Mutex
}

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) != 3 || args[1] != "--stdio" || !strings.HasPrefix(args[2], "--config-sha256=") {
		return 2
	}
	expected, err := hex.DecodeString(strings.TrimPrefix(args[2], "--config-sha256="))
	if err != nil || len(expected) != sha256.Size {
		return 2
	}
	line, err := bufio.NewReader(stdin).ReadBytes('\n')
	if err != nil {
		return 1
	}
	var opening struct {
		Scope         string `json:"scope"`
		Configuration string `json:"configuration"`
		SignerSeed    string `json:"signerSeed"`
	}
	if json.Unmarshal(bytesTrim(line), &opening) != nil || opening.Scope != actorScope {
		return 1
	}
	configBytes, err := base64.StdEncoding.DecodeString(opening.Configuration)
	if err != nil {
		return 1
	}
	sum := sha256.Sum256(configBytes)
	if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
		return 1
	}
	seed, err := base64.StdEncoding.DecodeString(opening.SignerSeed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return 1
	}
	key := ed25519.NewKeyFromSeed(seed)
	for i := range seed {
		seed[i] = 0
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	if spkiSHA256(key.Public().(ed25519.PublicKey)) != openingSpki(configBytes) {
		return 1
	}
	session, err := newReaderSession(key, configBytes)
	if err != nil {
		return 1
	}
	defer session.etw.stop()
	if err = session.ready(stdout); err != nil {
		return 1
	}
	if err = session.serve(); err != nil {
		return 1
	}
	return 0
}

func openingSpki(config []byte) string {
	var parsed struct {
		EtwSpkiSha256 string `json:"etwSpkiSha256"`
	}
	if json.Unmarshal(config, &parsed) != nil {
		return ""
	}
	return parsed.EtwSpkiSha256
}

func newReaderSession(key ed25519.PrivateKey, configBytes []byte) (*readerSession, error) {
	var config actorConfig
	if json.Unmarshal(configBytes, &config) != nil || config.Computer == "" || config.ExpectedEtwImage == "" {
		return nil, errors.New("actor config invalid")
	}
	var binding struct {
		ObservationRunID string `json:"observationRunId"`
	}
	if json.Unmarshal(config.Binding, &binding) != nil || !observationID.MatchString(binding.ObservationRunID) {
		return nil, errors.New("actor binding invalid")
	}
	services, err := findProcessByImage("services.exe")
	if err != nil || services.SID != "S-1-5-18" || len(services.ImageSHA256) != 64 {
		return nil, errors.New("original Services process is unavailable")
	}
	etw, err := openEtwSession("TokenTimer-NamedADCS-"+binding.ObservationRunID, config.Computer)
	if err != nil {
		return nil, err
	}
	return &readerSession{
		key: key, config: config, runID: binding.ObservationRunID, services: services, etw: etw,
		anchor: traceAnchor{ObservationRunID: binding.ObservationRunID, SessionGUID: etw.id, AfterOrdinal: "0", Computer: config.Computer},
	}, nil
}

func (session *readerSession) ready(stdout io.Writer) error {
	pipes := make(map[string]string, 5)
	listeners := make(map[string]windows.Handle, 5)
	for _, role := range []string{"checkpoint", "loss", "processTrace", "retention", "startup"} {
		suffix, err := pipeSuffix()
		if err != nil {
			return err
		}
		handle, err := createPipe(`\\.\pipe\` + suffix)
		if err != nil {
			return err
		}
		listeners[role] = handle
		pipes[role] = `\\.\pipe\` + suffix
	}
	if err := writeLine(stdout, readyMessage{
		Scope: actorScope, Kind: "ready", Binding: session.config.Binding, EtwBinding: session.config.EtwBinding,
		Computer: session.config.Computer, EtwSpkiSha256: session.config.EtwSpkiSha256,
		SessionGUID: session.etw.id, Pipes: pipes, Services: session.services,
	}); err != nil {
		return err
	}
	session.conns = make(map[string]io.ReadWriteCloser, len(listeners))
	for role, handle := range listeners {
		conn, err := acceptPipe(handle)
		if err != nil {
			return err
		}
		session.conns[role] = conn
	}
	session.retention = session.conns["retention"]
	session.retained = bufio.NewReader(session.retention)
	return nil
}

type readyMessage struct {
	Scope         string            `json:"scope"`
	Kind          string            `json:"kind"`
	Binding       json.RawMessage   `json:"binding"`
	EtwBinding    json.RawMessage   `json:"etwBinding"`
	Computer      string            `json:"computer"`
	EtwSpkiSha256 string            `json:"etwSpkiSha256"`
	SessionGUID   string            `json:"sessionGuid"`
	Pipes         map[string]string `json:"pipes"`
	Services      processView       `json:"services"`
}

func (session *readerSession) serve() error {
	traceDone := make(chan error, 1)
	go func() {
		traceDone <- serveProcessTrace(context.Background(), session.conns["processTrace"], session.key, session.anchor, session.finalWindow)
	}()
	go serveLoss(context.Background(), session.conns["loss"], windowsProcesses{})
	go session.serveStartup(session.conns["startup"])
	go session.serveCheckpoint(session.conns["checkpoint"])
	return <-traceDone
}

func (session *readerSession) finalWindow(string) ([]byte, error) {
	if err := session.etw.flush(); err != nil {
		return nil, errors.New("original ETW flush failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := waitForDrain(ctx, session.etw.drainSample, session.etw.notify); err != nil {
		return nil, err
	}
	health, err := session.etw.query()
	if err != nil || health.EventsLost != 0 || health.LogBuffersLost != 0 || health.RealTimeBuffersLost != 0 || health.Mode&realtimeNoPerCPU != realtimeNoPerCPU {
		return nil, errors.New("original ETW capture reported loss")
	}
	session.etw.mu.Lock()
	failed := session.etw.failed
	events := append([]startupEvent(nil), session.etw.events...)
	session.etw.mu.Unlock()
	if failed {
		return nil, errors.New("original ETW final window is incomplete")
	}
	return buildFinalWindow(session.anchor, events)
}

func (session *readerSession) serveStartup(conn io.ReadWriteCloser) error {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		fields, raw, err := readLine(reader)
		if err != nil {
			return err
		}
		kind, _ := fields["kind"].(string)
		switch kind {
		case "readHandles":
			if err = session.replyHandles(conn, fields); err != nil {
				return err
			}
		case "bindService":
			if err = session.replyStartup(conn, fields, raw); err != nil {
				return err
			}
		default:
			return errors.New("unexpected startup command")
		}
	}
}

func (session *readerSession) replyHandles(conn io.Writer, fields map[string]any) error {
	pid, ok := whole(fields["pid"])
	created, _ := fields["createdFileTime"].(string)
	if !ok || created == "" {
		return errors.New("original process PID differs")
	}
	host, err := windowsProcesses{}.Inspect(pid)
	if err != nil || host.FiletimeHex != created {
		return errors.New("original process creation FILETIME differs")
	}
	return writeLine(conn, map[string]any{"scope": actorScope, "kind": "handles", "scm": session.services, "host": host})
}

func (session *readerSession) replyStartup(conn io.Writer, fields map[string]any, raw json.RawMessage) error {
	pid, ok := whole(fields["pid"])
	created, _ := fields["createdFileTime"].(string)
	if !ok || created == "" {
		return errors.New("original process PID differs")
	}
	var challenge struct {
		ParentPID int `json:"parentPid"`
	}
	if json.Unmarshal(mustRaw(raw, "challenge"), &challenge) != nil || challenge.ParentPID <= 0 {
		return errors.New("original process PID differs")
	}
	event, err := session.etw.waitMatch(pid, challenge.ParentPID, created, session.config.ExpectedEtwImage)
	if err != nil {
		return err
	}
	envelope, err := startupEnvelope(json.RawMessage(mustRaw(raw, "challenge")), event)
	if err != nil {
		return err
	}
	health, err := session.etw.query()
	if err != nil || health.EventsLost != 0 || health.LogBuffersLost != 0 || health.RealTimeBuffersLost != 0 {
		return errors.New("original ETW capture reported loss")
	}
	signature := ed25519.Sign(session.key, envelope)
	stored, err := json.Marshal(struct {
		Bytes     string `json:"bytes"`
		Signature string `json:"signature"`
	}{base64.StdEncoding.EncodeToString(envelope), base64.StdEncoding.EncodeToString(signature)})
	if err != nil {
		return err
	}
	receiptID, err := session.retain("startup", stored)
	if err != nil {
		return err
	}
	return writeLine(conn, map[string]string{
		"bytes": base64.StdEncoding.EncodeToString(envelope), "signature": base64.StdEncoding.EncodeToString(signature),
		"retainedReceiptId": receiptID,
	})
}

func (session *readerSession) serveCheckpoint(conn io.ReadWriteCloser) error {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		_, raw, err := readLine(reader)
		if err != nil {
			return err
		}
		var request struct {
			Binding  json.RawMessage `json:"Binding"`
			Sequence uint32          `json:"Sequence"`
			Nonce    string          `json:"Nonce"`
		}
		if json.Unmarshal(raw, &request) != nil {
			return errors.New("native ETW witness request invalid")
		}
		started := time.Now().UTC()
		health, err := session.etw.query()
		completed := time.Now().UTC()
		if err != nil || completed.Sub(started) > 750*time.Millisecond {
			return errors.New("original native ETW collection time is invalid")
		}
		witness, err := nativeWitness(nativeWindow{
			Scope: "native-etw-window-v1", Binding: request.Binding, Sequence: request.Sequence, Nonce: request.Nonce,
			Sample: nativeSample{
				RunID: session.runID, SessionName: "TokenTimer-NamedADCS-" + session.runID, SessionGUID: session.etw.id,
				Mode: health.Mode, EventsLost: health.EventsLost, LogBuffersLost: health.LogBuffersLost, RealTimeBuffersLost: health.RealTimeBuffersLost,
				QueryStarted: started.Format("2006-01-02T15:04:05.000Z"), QueryCompleted: completed.Format("2006-01-02T15:04:05.000Z"),
			},
		})
		if err != nil {
			return err
		}
		if err = writeLine(conn, struct {
			Bytes     string `json:"bytes"`
			Signature string `json:"signature"`
		}{base64.StdEncoding.EncodeToString(witness), base64.StdEncoding.EncodeToString(ed25519.Sign(session.key, witness))}); err != nil {
			return err
		}
	}
}

func (session *readerSession) retain(kind string, payload []byte) (string, error) {
	sum := sha256.Sum256(payload)
	session.retMu.Lock()
	defer session.retMu.Unlock()
	if err := writeLine(session.retention, map[string]string{
		"scope": actorScope, "kind": kind, "bytes": base64.StdEncoding.EncodeToString(payload), "contentSha256": hex.EncodeToString(sum[:]),
	}); err != nil {
		return "", err
	}
	fields, _, err := readLine(session.retained)
	if err != nil {
		return "", err
	}
	receiptID, _ := fields["receiptId"].(string)
	if len(receiptID) != 64 {
		return "", errors.New("retention receipt invalid")
	}
	return receiptID, nil
}

func (session *etwSession) waitMatch(pid, parent int, created, image string) (startupEvent, error) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if event, ok := session.match(pid, parent, created, image); ok {
			return event, nil
		}
		session.mu.Lock()
		failed := session.failed
		session.mu.Unlock()
		if failed {
			return startupEvent{}, errors.New("original ETW event could not be decoded")
		}
		if time.Now().After(deadline) {
			return startupEvent{}, errors.New("original ETW start was not observed")
		}
		select {
		case <-session.notify:
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func pipeSuffix() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "tt" + hex.EncodeToString(buf[:]), nil
}

func createPipe(name string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	return windows.CreateNamedPipe(path, windows.PIPE_ACCESS_DUPLEX, windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 64*1024, 64*1024, 0, nil)
}

func acceptPipe(handle windows.Handle) (io.ReadWriteCloser, error) {
	err := windows.ConnectNamedPipe(handle, nil)
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		windows.CloseHandle(handle)
		return nil, err
	}
	return os.NewFile(uintptr(handle), "pipe"), nil
}

func bytesTrim(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line
}
