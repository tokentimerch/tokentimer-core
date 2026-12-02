//go:build windows && amd64

package verifiedextraction

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func parentFixtureFrame() StorePublicationFrame {
	return StorePublicationFrame{Type: "prepared", Transaction: strings.Repeat("a", 32), ArchiveSHA256: strings.Repeat("b", 64),
		ObservationRunID: strings.Repeat("c", 32), RootIdentity: "12:3456", ConfigSHA256: strings.Repeat("d", 64),
		PreviousSCMSHA256: strings.Repeat("e", 64), ScratchStageName: "TokenTimer-Staging-" + strings.Repeat("f", 32)}
}

// This subprocess exercises real inherited pipe ownership. Its prepared and
// restored frames are fixtures and it never calls a service or the installer.
func TestStorePublicationParentFixtureChild(t *testing.T) {
	input := os.Getenv("TT_STORE_PARENT_FIXTURE_PIPE")
	if input == "" {
		return
	}
	raw, err := strconv.ParseUint(input, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	pipe := &storePublicationParentPeer{handle: windows.Handle(raw)}
	defer windows.CloseHandle(pipe.handle)
	if err := pipe.send([]byte("{\"type\":\"storePublicationControl\",\"version\":1}\n")); err != nil {
		t.Fatal(err)
	}
	frame := parentFixtureFrame()
	written, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := pipe.send(append(written, '\n')); err != nil {
		t.Fatal(err)
	}
	ack := frame
	ack.Type = "accept"
	accepted, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	accepted = append(accepted, '\n')
	var inputBytes []byte
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		var buffer [storePublicationParentFrameLimit]byte
		var n uint32
		err := windows.ReadFile(pipe.handle, buffer[:], &n, nil)
		if err == windows.ERROR_NO_DATA {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		inputBytes = append(inputBytes, buffer[:n]...)
		if bytes.HasPrefix(inputBytes, accepted) && len(inputBytes) >= len(accepted) {
			if os.Getenv("TT_STORE_PARENT_FIXTURE_OUTCOME") == "success" {
				return
			}
			if err := os.WriteFile(os.Getenv("TT_STORE_PARENT_FIXTURE_ACK"), []byte("observed"), 0600); err != nil {
				t.Fatal(err)
			}
			inputBytes = inputBytes[len(accepted):]
		}
		if bytes.Equal(inputBytes, []byte{'!'}) {
			switch os.Getenv("TT_STORE_PARENT_FIXTURE_OUTCOME") {
			case "committed":
				// The peer lost consent after the native commit boundary.
				return
			case "restored", "different restoration", "readback refused":
				frame.Type = "restored"
				if os.Getenv("TT_STORE_PARENT_FIXTURE_OUTCOME") == "different restoration" {
					frame.RootIdentity = "12:7890"
				}
				output, err := json.Marshal(frame)
				if err != nil {
					t.Fatal(err)
				}
				if err := pipe.send(append(output, '\n')); err != nil {
					t.Fatal(err)
				}
				// A real owner exits nonzero after restoration.
				os.Exit(1)
			}
		}
	}
	t.Fatal("fixture never received acceptance or withdrawal")
}

func TestStorePublicationParentAwaitsOriginalChildAndDistinguishesLateWithdrawal(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"success", "committed", "restored", "different restoration", "readback refused"} {
		t.Run(state, func(t *testing.T) {
			server, peer, err := openStorePublicationParentPipe(token.User.Sid)
			if err != nil {
				t.Fatal(err)
			}
			defer windows.CloseHandle(peer.handle)
			ackPath := filepath.Join(t.TempDir(), "acceptance-observed")
			cmd := exec.Command(exe, "-test.run=^TestStorePublicationParentFixtureChild$")
			cmd.Env = append(os.Environ(), "TT_STORE_PARENT_FIXTURE_PIPE="+strconv.FormatUint(uint64(server), 10),
				"TT_STORE_PARENT_FIXTURE_OUTCOME="+state, "TT_STORE_PARENT_FIXTURE_ACK="+ackPath)
			exit, err := startStorePublicationParentChild(cmd, server)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if state == "committed" || state == "restored" || state == "different restoration" {
				go func() {
					tick := time.NewTicker(2 * time.Millisecond)
					defer tick.Stop()
					for {
						if _, err := os.Stat(ackPath); err == nil {
							cancel()
							return
						}
						select {
						case <-ctx.Done():
							return
						case <-tick.C:
						}
					}
				}()
			}
			expected := parentFixtureFrame()
			var reads []string
			result, runErr := driveStorePublicationParent(ctx, peer, exit, expected.ArchiveSHA256, expected.ObservationRunID,
				func(readCtx context.Context, frame StorePublicationFrame) error {
					if readCtx.Err() != nil {
						t.Error("a native decision used an expired readback lifetime")
					}
					reads = append(reads, frame.Type)
					if state == "readback refused" && frame.Type == "prepared" {
						return errors.New("independent fixture readback refused")
					}
					return nil
				})
			if result.LauncherPID != cmd.Process.Pid {
				t.Fatal("result did not name the inherited endpoint's original process")
			}
			switch state {
			case "success":
				if runErr != nil || result.Prepared == nil || *result.Prepared != expected || result.Restored != nil || !slices.Equal(reads, []string{"prepared"}) {
					t.Fatalf("unexpected successful result: %+v, %v, %v", result, runErr, reads)
				}
			case "restored", "readback refused":
				if runErr == nil || errors.Is(runErr, ErrExecutionRecoveryPending) || result.Prepared != nil || result.Restored == nil ||
					!slices.Equal(reads, []string{"prepared", "restored"}) {
					t.Fatalf("verified restoration was not retained: %+v, %v, %v", result, runErr, reads)
				}
			default:
				if !errors.Is(runErr, ErrExecutionRecoveryPending) || result.Prepared != nil || result.Restored != nil ||
					!slices.Equal(reads, []string{"prepared"}) {
					t.Fatalf("ambiguous withdrawal was admitted: %+v, %v, %v", result, runErr, reads)
				}
			}
		})
	}
}
