//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	verified "tokentimer-verified-extraction"
)

func readStorePublicationTestFrame(t *testing.T, peer windows.Handle) []byte {
	t.Helper()
	mode := uint32(windows.PIPE_NOWAIT)
	if err := windows.SetNamedPipeHandleState(peer, &mode, nil, nil); err != nil {
		t.Fatal(err)
	}
	var frame []byte
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		var raw [storePublicationFrameLimit]byte
		var n uint32
		err := windows.ReadFile(peer, raw[:], &n, nil)
		if err == windows.ERROR_NO_DATA {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		frame = append(frame, raw[:n]...)
		if len(frame) > storePublicationFrameLimit {
			t.Fatal("oversize publication test frame")
		}
		if bytes.HasSuffix(frame, []byte{'\n'}) {
			return frame
		}
	}
	t.Fatal("publication protocol frame was not observed")
	return nil
}

func storePublicationFixtureFrame() verified.StorePublicationFrame {
	return verified.StorePublicationFrame{Type: "prepared", Transaction: strings.Repeat("a", 32),
		ArchiveSHA256: strings.Repeat("b", 64), ObservationRunID: strings.Repeat("c", 32),
		RootIdentity: "12:3456", ConfigSHA256: strings.Repeat("d", 64), PreviousSCMSHA256: strings.Repeat("e", 64)}
}

func TestStorePublicationPipeRequiresDuplexBeforeStaging(t *testing.T) {
	server, peer := newStorePreparationTestPipe(t, true)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(peer)
	if _, err := startStorePreparationPipe(context.Background(), time.Now().Add(time.Second), server, true); err == nil {
		t.Fatal("an inbound-only pipe could start Store publication")
	}
}

func TestStorePublicationPipeBindsAcceptanceAndRestoredReadback(t *testing.T) {
	for _, state := range []string{"matching", "another run", "peer stops reading"} {
		t.Run(state, func(t *testing.T) {
			server, peer := newStoreControlTestPipe(t, true, true)
			defer func() {
				if peer != 0 {
					windows.CloseHandle(peer)
				}
			}()
			pipe, err := startStorePreparationPipe(context.Background(), time.Now().Add(3*time.Second), server, true)
			if err != nil {
				windows.CloseHandle(server)
				t.Fatal(err)
			}
			defer pipe.close()
			if hello := string(readStorePublicationTestFrame(t, peer)); hello != "{\"type\":\"storePublicationControl\",\"version\":1}\n" {
				t.Fatalf("unexpected publication handshake %q", hello)
			}
			frame := storePublicationFixtureFrame()
			finished := make(chan error, 1)
			go func() { finished <- pipe.report(frame) }()
			var prepared verified.StorePublicationFrame
			if err := json.Unmarshal(readStorePublicationTestFrame(t, peer), &prepared); err != nil || prepared != frame {
				t.Fatalf("wrong prepared frame: %+v %v", prepared, err)
			}
			if state == "peer stops reading" {
				windows.CloseHandle(peer)
				peer = 0
			} else {
				ack := prepared
				ack.Type = "accept"
				if state != "matching" {
					ack.ObservationRunID = strings.Repeat("f", 32)
				}
				raw, err := json.Marshal(ack)
				if err != nil {
					t.Fatal(err)
				}
				raw = append(raw, '\n')
				// Byte-mode reception is deliberately independent of write boundaries.
				for _, part := range [][]byte{raw[:31], raw[31:]} {
					var n uint32
					if err := windows.WriteFile(peer, part, &n, nil); err != nil || n != uint32(len(part)) {
						t.Fatalf("test acceptance write failed: %v", err)
					}
				}
			}
			select {
			case err = <-finished:
			case <-time.After(2 * time.Second):
				t.Fatal("publication acceptance did not finish within the fixture deadline")
			}
			if state == "matching" {
				if err != nil || !pipe.open() {
					t.Fatalf("exact native acceptance was rejected: %v", err)
				}
				return
			}
			if err == nil || pipe.open() {
				t.Fatal("lost or mismatched acceptance was admitted")
			}
			frame.Type = "restored"
			err = pipe.report(frame)
			if peer == 0 {
				if err == nil {
					t.Fatal("a lost endpoint accepted a terminal rollback frame")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var restored verified.StorePublicationFrame
			if err := json.Unmarshal(readStorePublicationTestFrame(t, peer), &restored); err != nil || restored != frame {
				t.Fatalf("wrong terminal readback: %+v %v", restored, err)
			}
		})
	}
}
