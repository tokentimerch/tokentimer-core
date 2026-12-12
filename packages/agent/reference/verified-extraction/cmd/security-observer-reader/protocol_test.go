package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func TestObserverRetainsTheStartupWindowAndOneProbe(t *testing.T) {
	nonce := strings.Repeat("a", 32)
	probe := strings.Repeat("b", 32)
	image := `C:\Windows\System32\cmd.exe`
	before := `"` + image + `" /d /q /c rem tokentimer-observation-`
	source := &scriptSource{events: make(chan observedEvent)}
	input, write := io.Pipe()
	read, output := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- runObserver(context.Background(), input, output, source, 4242)
	}()
	replies := bufio.NewReader(read)
	send := func(message map[string]any) {
		t.Helper()
		encoded, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprintf(write, "%s\n", encoded); err != nil {
			t.Fatal(err)
		}
	}
	next := func() map[string]any {
		t.Helper()
		line, err := replies.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var message map[string]any
		if err = json.Unmarshal(line, &message); err != nil {
			t.Fatal(err)
		}
		return message
	}
	ack := func(message map[string]any) {
		t.Helper()
		send(map[string]any{"kind": "retained", "sequence": message["sequence"], "deliverySha256": message["deliverySha256"], "receiptId": strings.Repeat("c", 64)})
	}
	send(map[string]any{
		"scope": observerScope, "kind": "open", "lifetimeId": strings.Repeat("d", 32),
		"roleSid": "S-1-5-21-1-2-3-4", "computer": "member.lab.certops.test",
		"certreqImage": image, "baseline": `<BookmarkList><Bookmark Channel="Security" RecordId="90" IsCurrent="true"/></BookmarkList>`,
		"floor": "90", "leaseExpiryUtc": time.Now().Add(time.Hour).Format(time.RFC3339Nano),
		"startupProfile": map[string]any{"Nonce": nonce, "ProbeImage": image, "ProbeCommandBeforeNonce": before, "ProbeCommandAfterNonce": ""},
	})
	armed := next()
	if armed["kind"] != "armed" || armed["pid"] != float64(4242) || armed["floor"] != "90" {
		t.Fatalf("armed %+v", armed)
	}
	emit := func(id int, recordID, command, key, operation, code, keywords string) {
		t.Helper()
		source.events <- observedEvent{Bookmark: "bookmark " + recordID, RawXML: eventXML(id, recordID, command, key, operation, code, keywords)}
	}
	emit(5061, "91", "", "tokentimer-audit-calibration-"+nonce, "%%2480", "0x80090016", "0x8010000000000000")
	ack(next())
	emit(5061, "93", "", "tokentimer-audit-calibration-"+nonce, "%%2481", "0x0", "0x8020000000000000")
	ack(next())
	emit(4688, "95", before+nonce, "", "", "", "0x8020000000000000")
	retained := next()
	ack(retained)
	send(map[string]any{"kind": "await-startup"})
	startup := next()
	if startup["kind"] != "startup" || startup["recordId"] != "95" || startup["eventId"] != float64(4688) {
		t.Fatalf("startup %+v", startup)
	}
	send(map[string]any{"kind": "require-cursor", "recordId": "95", "bookmarkSha256": startup["bookmarkSha256"]})
	cursor := next()
	if cursor["kind"] != "cursor" || cursor["recordId"] != "95" {
		t.Fatalf("cursor %+v", cursor)
	}
	send(map[string]any{"kind": "read-probe", "nonce": probe, "after": "95"})
	armedProbe := next()
	if armedProbe["kind"] != "probe-armed" || armedProbe["nonce"] != probe || armedProbe["after"] != "95" {
		t.Fatalf("probe arm %+v", armedProbe)
	}
	emit(4688, "96", before+probe, "", "", "", "0x8020000000000000")
	ack(next())
	seen := next()
	if seen["kind"] != "probe" || seen["recordId"] != "96" || seen["nonce"] != probe {
		t.Fatalf("probe %+v", seen)
	}
	send(map[string]any{"kind": "stop"})
	drained := next()
	if drained["kind"] != "drained" || drained["last"] != "96" {
		t.Fatalf("drained %+v", drained)
	}
	write.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func eventXML(id int, recordID, command, key, operation, code, keywords string) string {
	data := ""
	if command != "" {
		data = fmt.Sprintf(`<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="NewProcessName">C:\Windows\System32\cmd.exe</Data><Data Name="CommandLine">%s</Data>`, command)
	} else {
		data = fmt.Sprintf(`<Data Name="SubjectUserSid">S-1-5-18</Data><Data Name="ProviderName">Microsoft Software Key Storage Provider</Data><Data Name="KeyName">%s</Data><Data Name="KeyType">%%%%2499</Data><Data Name="Operation">%s</Data><Data Name="ReturnCode">%s</Data><Data Name="AlgorithmName">RSA</Data>`, key, operation, code)
	}
	return fmt.Sprintf(`<Event><System><Provider Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}"/><EventID>%d</EventID><Keywords>%s</Keywords><TimeCreated SystemTime="2026-12-08T00:00:00.0000000Z"/><EventRecordID>%s</EventRecordID><Channel>Security</Channel><Computer>member.lab.certops.test</Computer></System><EventData>%s</EventData></Event>`, id, keywords, recordID, data)
}

type scriptSource struct {
	events chan observedEvent
}

func (source *scriptSource) Start(bookmark string) error {
	_, err := bookmarkRecordID(bookmark)
	return err
}

func (source *scriptSource) Next(ctx context.Context) (observedEvent, error) {
	select {
	case <-ctx.Done():
		return observedEvent{}, ctx.Err()
	case event := <-source.events:
		return event, nil
	}
}

func (source *scriptSource) Close() error { return nil }
