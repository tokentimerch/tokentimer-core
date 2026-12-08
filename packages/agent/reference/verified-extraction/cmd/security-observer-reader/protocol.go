package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const observerScope = "protected-security-observer-process-v1"

type startupProfile struct {
	Nonce      string `json:"Nonce"`
	ProbeImage string `json:"ProbeImage"`
	Before     string `json:"ProbeCommandBeforeNonce"`
	After      string `json:"ProbeCommandAfterNonce"`
	CNG        bool   `json:"CNGCheckpointProbes"`
}

type openRequest struct {
	Scope          string         `json:"scope"`
	Kind           string         `json:"kind"`
	LifetimeID     string         `json:"lifetimeId"`
	RoleSID        string         `json:"roleSid"`
	Computer       string         `json:"computer"`
	CertreqImage   string         `json:"certreqImage"`
	Baseline       string         `json:"baseline"`
	Floor          string         `json:"floor"`
	StartupProfile startupProfile `json:"startupProfile"`
	LeaseExpiry    string         `json:"leaseExpiryUtc"`
}

type observedEvent struct {
	Bookmark string
	RawXML   string
	Record   *securityRecord
}

type eventSource interface {
	Start(bookmarkXML string) error
	Next(context.Context) (observedEvent, error)
	Close() error
}

type checkpoint struct {
	RecordID       string `json:"recordId"`
	EventID        int    `json:"eventId"`
	BookmarkSHA256 string `json:"bookmarkSha256"`
	EventSHA256    string `json:"eventSha256"`
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func runObserver(ctx context.Context, in io.Reader, out io.Writer, source eventSource, pid int) error {
	commands := make(chan map[string]any, 8)
	readErr := make(chan error, 1)
	go readCommands(in, commands, readErr)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-readErr:
		return err
	case command := <-commands:
		opened, err := decodeOpen(command)
		if err != nil {
			return err
		}
		if err = source.Start(opened.Baseline); err != nil {
			return err
		}
		defer source.Close()
		if err = writeMessage(out, opened.LifetimeID, "armed", map[string]any{
			"pid": pid, "roleSid": opened.RoleSID, "floor": opened.Floor,
		}); err != nil {
			return err
		}
		return serve(ctx, out, source, commands, readErr, opened)
	}
}

func readCommands(in io.Reader, commands chan<- map[string]any, readErr chan<- error) {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		var command map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &command); err != nil {
			readErr <- errors.New("security command invalid")
			return
		}
		commands <- command
	}
	if err := scanner.Err(); err != nil {
		readErr <- err
		return
	}
	readErr <- io.EOF
}

func decodeOpen(command map[string]any) (openRequest, error) {
	raw, err := json.Marshal(command)
	if err != nil {
		return openRequest{}, errors.New("security open invalid")
	}
	var opened openRequest
	if err = json.Unmarshal(raw, &opened); err != nil {
		return openRequest{}, errors.New("security open invalid")
	}
	if opened.Scope != observerScope || opened.Kind != "open" || !hexID(opened.LifetimeID, 32) {
		return openRequest{}, errors.New("security open invalid")
	}
	if opened.RoleSID == "" || !strings.HasPrefix(opened.RoleSID, "S-1-") || opened.Computer == "" || opened.CertreqImage == "" {
		return openRequest{}, errors.New("security open invalid")
	}
	recordID, err := bookmarkRecordID(opened.Baseline)
	if err != nil || opened.Floor != recordID {
		return openRequest{}, errors.New("security bookmark differs from its floor")
	}
	if !hexID(opened.StartupProfile.Nonce, 32) && !hexID(opened.StartupProfile.Nonce, 64) {
		return openRequest{}, errors.New("security startup nonce invalid")
	}
	if opened.StartupProfile.ProbeImage == "" {
		return openRequest{}, errors.New("security probe image required")
	}
	expires, err := time.Parse(time.RFC3339Nano, opened.LeaseExpiry)
	if err != nil || !expires.After(time.Now()) {
		return openRequest{}, errors.New("security lease expired")
	}
	return opened, nil
}

func hexID(value string, size int) bool {
	if len(value) != size {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func serve(ctx context.Context, out io.Writer, source eventSource, commands <-chan map[string]any, readErr <-chan error, opened openRequest) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	incoming := make(chan observedEvent, 8)
	eventErr := make(chan error, 1)
	go func() {
		for {
			event, err := source.Next(ctx)
			if err != nil {
				eventErr <- err
				return
			}
			incoming <- event
		}
	}()
	var (
		queue      []observedEvent
		pending    *inflight
		sequence   int
		lastID     = opened.Floor
		ending     *checkpoint
		awaiting   bool
		probeNonce string
		probeCNG   bool
		probeReply *checkpoint
	)
	for {
		var next <-chan observedEvent
		if pending == nil {
			next = incoming
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			if errors.Is(err, io.EOF) {
				return errors.New("security reader closed before drain")
			}
			return err
		case err := <-eventErr:
			if errors.Is(err, context.Canceled) {
				continue
			}
			return err
		case event := <-next:
			queue = append(queue, event)
		case command := <-commands:
			kind, _ := command["kind"].(string)
			switch kind {
			case "retained":
				if pending == nil || !ackMatches(command, sequence, pending.digest) {
					return errors.New("security retention ack differs")
				}
				if ending == nil && matchesStartup(pending.record, opened) {
					copyCheckpoint := pending.checkpoint
					ending = &copyCheckpoint
				}
				if probeNonce != "" && probeReply == nil && matchesProbe(pending.record, probeNonce, probeCNG, opened) {
					copyCheckpoint := pending.checkpoint
					probeReply = &copyCheckpoint
				}
				lastID = pending.record.RecordID
				pending = nil
				if awaiting && ending != nil {
					awaiting = false
					if err := writeMessage(out, opened.LifetimeID, "startup", checkpointPayload(*ending)); err != nil {
						return err
					}
				}
				if probeReply != nil && probeNonce != "" {
					payload := checkpointPayload(*probeReply)
					payload["nonce"] = probeNonce
					probeNonce = ""
					probeReply = nil
					if err := writeMessage(out, opened.LifetimeID, "probe", payload); err != nil {
						return err
					}
				}
			case "await-startup":
				if ending == nil {
					awaiting = true
					break
				}
				if err := writeMessage(out, opened.LifetimeID, "startup", checkpointPayload(*ending)); err != nil {
					return err
				}
			case "require-cursor":
				if ending == nil || command["recordId"] != ending.RecordID || command["bookmarkSha256"] != ending.BookmarkSHA256 {
					return errors.New("security cursor differs")
				}
				if err := writeMessage(out, opened.LifetimeID, "cursor", map[string]any{
					"recordId": ending.RecordID, "bookmarkSha256": ending.BookmarkSHA256,
				}); err != nil {
					return err
				}
			case "read-probe", "read-cng-probe":
				nonce, _ := command["nonce"].(string)
				after, _ := command["after"].(string)
				if after != lastID || (!hexID(nonce, 32) && !hexID(nonce, 64)) {
					return errors.New("security probe request differs")
				}
				if (kind == "read-cng-probe") != opened.StartupProfile.CNG {
					return errors.New("security probe source differs")
				}
				probeNonce = nonce
				probeCNG = kind == "read-cng-probe"
				probeReply = nil
				if err := writeMessage(out, opened.LifetimeID, "probe-armed", map[string]any{"nonce": nonce, "after": after}); err != nil {
					return err
				}
			case "stop":
				cancel()
				return writeMessage(out, opened.LifetimeID, "drained", map[string]any{"last": lastID})
			default:
				return errors.New("unexpected security command")
			}
		}
		if pending == nil && len(queue) > 0 {
			event := queue[0]
			queue = queue[1:]
			record, err := parseSecurityEvent(event.RawXML, opened.Computer)
			if err != nil {
				return err
			}
			if event.Record != nil && event.Record.RecordID != record.RecordID {
				return errors.New("security delivery changed")
			}
			body, err := marshalDelivery(event.Bookmark, event.RawXML, record)
			if err != nil {
				return err
			}
			sequence++
			pending = &inflight{digest: digest(string(body)), record: record, checkpoint: checkpoint{
				RecordID: record.RecordID, EventID: record.ID, BookmarkSHA256: digest(event.Bookmark), EventSHA256: digest(event.RawXML),
			}}
			if err = writeMessage(out, opened.LifetimeID, "retain", map[string]any{
				"sequence": sequence, "deliverySha256": pending.digest, "delivery": base64.StdEncoding.EncodeToString(body),
			}); err != nil {
				return err
			}
		}
	}
}

type inflight struct {
	digest     string
	record     *securityRecord
	checkpoint checkpoint
}

func ackMatches(command map[string]any, sequence int, delivery string) bool {
	receipt, _ := command["receiptId"].(string)
	seen, _ := command["deliverySha256"].(string)
	got, ok := command["sequence"].(float64)
	return ok && int(got) == sequence && seen == delivery && hexID(receipt, 64)
}

func matchesStartup(record *securityRecord, opened openRequest) bool {
	return matchesProbe(record, opened.StartupProfile.Nonce, false, opened)
}

func matchesProbe(record *securityRecord, nonce string, cng bool, opened openRequest) bool {
	if record == nil || record.Fields["SubjectUserSid"] != "S-1-5-18" {
		return false
	}
	if cng {
		return record.ID == 5061 && strings.Contains(record.Fields["KeyName"], nonce)
	}
	command := opened.StartupProfile.Before + nonce + opened.StartupProfile.After
	return record.ID == 4688 && record.Fields["CommandLine"] == command &&
		strings.EqualFold(record.Fields["NewProcessName"], opened.StartupProfile.ProbeImage)
}

func checkpointPayload(item checkpoint) map[string]any {
	return map[string]any{
		"recordId": item.RecordID, "eventId": item.EventID,
		"bookmarkSha256": item.BookmarkSHA256, "eventSha256": item.EventSHA256,
	}
}

func writeMessage(out io.Writer, lifetimeID, kind string, payload map[string]any) error {
	message := map[string]any{"scope": observerScope, "kind": kind, "lifetimeId": lifetimeID}
	for key, value := range payload {
		message[key] = value
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s\n", encoded)
	return err
}
