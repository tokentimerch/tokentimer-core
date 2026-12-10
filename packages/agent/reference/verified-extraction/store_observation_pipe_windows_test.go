//go:build windows && amd64 && reviewedrecoveryexperiment

package verifiedextraction

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestStoreObservationPipeRepliesOnlyWhileOriginalSourcesAreContinuous(t *testing.T) {
	verifier, key, checkpoint, challenge := storeCheckpointFixture(t)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	finished := make(chan error, 1)
	checkpoint.IssuedMs -= 10
	for i := range checkpoint.Sources {
		checkpoint.Sources[i].ObservedMs = checkpoint.IssuedMs
	}
	first, firstSignature := signStoreCheckpoint(t, checkpoint, key)
	secondChallenge := challenge
	secondChallenge[0]++
	checkpoint.Challenge = hex.EncodeToString(secondChallenge[:])
	checkpoint.IssuedMs++
	for i, source := range checkpoint.Sources {
		checkpoint.Sources[i] = storeSourceCheckpoint{Source: source.Source, Sequence: 2,
			ObservedMs: checkpoint.IssuedMs, PreviousSHA: source.RetainedSHA,
			RetainedSHA: fmt.Sprintf("%x", sha256.Sum256([]byte(source.Source+"-pipe-cut-two")))}
	}
	checkpoint.Sources[1].Loss = 1
	second, secondSignature := signStoreCheckpoint(t, checkpoint, key)
	go func() {
		defer server.Close()
		calls := 0
		finished <- serveStoreChallenges(server, verifier, checkpoint.Host, func() error { return nil },
			func(_ context.Context, _ StoreObservationHost, _ [32]byte) ([]byte, []byte, error) {
				calls++
				if calls == 1 {
					return first, firstSignature, nil
				}
				return second, secondSignature, nil
			})
	}()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(challenge[:]); err != nil {
		t.Fatal(err)
	}
	var reply [32]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply != challenge {
		t.Fatalf("fresh signature did not authorize the original challenge: %v", err)
	}
	if _, err := client.Write(secondChallenge[:]); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(reply[:]); n != 0 || err == nil {
		t.Fatal("invalidated observation received an acknowledgement")
	}
	if err := <-finished; err == nil {
		t.Fatal("invalid observer did not revoke the connection")
	}
}

func TestStoreObservationPipeDoesNotEchoAfterCheckpointDeadline(t *testing.T) {
	verifier, key, checkpoint, challenge := storeCheckpointFixture(t)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	finished := make(chan error, 1)
	raw, signature := signStoreCheckpoint(t, checkpoint, key)
	go func() {
		defer server.Close()
		finished <- serveStoreChallenges(server, verifier, checkpoint.Host, func() error { return nil },
			func(ctx context.Context, _ StoreObservationHost, _ [32]byte) ([]byte, []byte, error) {
				<-ctx.Done()
				return raw, signature, nil
			})
	}()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(challenge[:]); err != nil {
		t.Fatal(err)
	}
	var reply [32]byte
	if n, err := client.Read(reply[:]); n != 0 || err == nil {
		t.Fatal("late checkpoint received an acknowledgement")
	}
	if err := <-finished; err != context.DeadlineExceeded {
		t.Fatalf("expected expiry of the checkpoint deadline, got %v", err)
	}
}

func TestStoreObservationPipeUsesDeadlinesOnNativeOverlappedPipe(t *testing.T) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(`\\.\pipe\TokenTimerStoreFixture-` + hex.EncodeToString(random[:]))
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 32, 32, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := os.NewFile(uintptr(handle), "Store-native-test")
	defer server.Close()
	connected := make(chan error, 1)
	go func() { connected <- connectStoreObservationPipe(handle, time.Now().Add(2*time.Second)) }()
	clientHandle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	client := os.NewFile(uintptr(clientHandle), "Store-native-test-client")
	defer client.Close()
	if err := <-connected; err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(25 * time.Millisecond)
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var probe [1]byte
	if _, err := server.Read(probe[:]); !os.IsTimeout(err) {
		t.Fatalf("unresponsive native peer did not time out: %v", err)
	}
}
