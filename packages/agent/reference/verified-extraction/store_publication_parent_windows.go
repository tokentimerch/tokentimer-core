//go:build windows && amd64

package verifiedextraction

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const storePublicationParentFrameLimit = 1024
const storePublicationParentCleanup = 45 * time.Second

// StorePublicationMedia comes from the protected runner's admitted media
// custody. AssertHeld checks retained handles for those exact four paths.
type StorePublicationMedia struct {
	Launcher, Manifest, Archive, SBOM string
	ArchiveSHA256                     string
	AssertHeld                        func() error
}

// StorePublicationParentResult carries a prepared or restored native frame
// only after the corresponding independent checks and original process exit.
type StorePublicationParentResult struct {
	LauncherPID int                            `json:"launcherPid"`
	Prepared    *StorePublicationFrame         `json:"prepared,omitempty"`
	Restored    *StorePublicationFrame         `json:"restored,omitempty"`
	Tree        *StorePublicationTreeReference `json:"tree,omitempty"`
}

// SuperviseStorePublication runs the separately signed qualification launcher.
// The original protected runner must keep its admitted media custody alive.
func SuperviseStorePublication(ctx context.Context, media StorePublicationMedia, args []string) (StorePublicationParentResult, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if os.Getenv("CERTOPS_ADCS_DISPOSABLE_LAB") != "1" || err != nil || token.User.Sid == nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return StorePublicationParentResult{}, errors.New("the original disposable Store publication parent must be LocalSystem")
	}
	if err := CheckStoreObservationArguments(args); err != nil {
		return StorePublicationParentResult{}, err
	}
	args = append([]string(nil), args...)
	expires, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || time.Until(expires) > 4*time.Hour || media.AssertHeld == nil || !digest.MatchString(media.ArchiveSHA256) {
		return StorePublicationParentResult{}, errors.New("an admitted original Store publication lease and held media are required")
	}
	for _, p := range []string{media.Launcher, media.Manifest, media.Archive, media.SBOM} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(filepath.VolumeName(p)) != 2 {
			return StorePublicationParentResult{}, errors.New("publication media must use the exact held local absolute paths")
		}
	}
	if err := media.AssertHeld(); err != nil {
		return StorePublicationParentResult{}, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return StorePublicationParentResult{}, err
	}
	server, peer, err := openStorePublicationParentPipe(token.User.Sid)
	if err != nil {
		return StorePublicationParentResult{}, err
	}
	defer windows.CloseHandle(peer.handle)
	flags := []string{"-manifest", media.Manifest, "-archive", media.Archive, "-sbom", media.SBOM,
		"-observation-lease-expires-unix-ms", strconv.FormatInt(expires.UnixMilli(), 10),
		"-observation-lease-control-handle", strconv.FormatUint(uint64(server), 10), "--"}
	cmd := exec.Command(media.Launcher, append(flags, args...)...)
	cmd.Dir = system
	cmd.Env = []string{"CERTOPS_ADCS_DISPOSABLE_LAB=1", "SystemRoot=" + filepath.Dir(system), "WINDIR=" + filepath.Dir(system), "PATH=" + system}
	if err := errors.Join(ctx.Err(), media.AssertHeld()); err != nil {
		windows.CloseHandle(server)
		return StorePublicationParentResult{}, err
	}
	exit, err := startStorePublicationParentChild(cmd, server)
	if err != nil {
		return StorePublicationParentResult{}, err
	}
	readback := storePublicationParentReadback{args: args}
	result, err := driveStorePublicationParent(ctx, peer, exit, media.ArchiveSHA256, args[5], func(ctx context.Context, frame StorePublicationFrame) error {
		if err := media.AssertHeld(); err != nil {
			return err
		}
		return readback.read(ctx, frame)
	})
	if result.Prepared != nil {
		result.Tree = readback.tree
	}
	return result, err
}

type storePublicationParentPeer struct {
	handle  windows.Handle
	pending []byte
}

func openStorePublicationParentPipe(sid *windows.SID) (windows.Handle, *storePublicationParentPeer, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return 0, nil, err
	}
	name := windows.StringToUTF16Ptr(`\\.\pipe\tt-store-publication-` + hex.EncodeToString(nonce[:]))
	dacl, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + sid.String() + ")")
	if err != nil {
		return 0, nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: dacl}
	server, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_NOWAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, &sa)
	if err != nil {
		return 0, nil, err
	}
	peer, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		windows.CloseHandle(server)
		return 0, nil, err
	}
	connect := windows.ConnectNamedPipe(server, nil)
	if connect == windows.ERROR_PIPE_CONNECTED {
		connect = nil
	}
	mode := uint32(windows.PIPE_NOWAIT)
	if err := errors.Join(connect, windows.SetNamedPipeHandleState(peer, &mode, nil, nil)); err != nil {
		windows.CloseHandle(peer)
		windows.CloseHandle(server)
		return 0, nil, err
	}
	return server, &storePublicationParentPeer{handle: peer}, nil
}

type storePublicationParentExit struct {
	pid  int
	done chan struct{}
	err  error
}

func startStorePublicationParentChild(cmd *exec.Cmd, server windows.Handle) (*storePublicationParentExit, error) {
	if err := windows.SetHandleInformation(server, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		windows.CloseHandle(server)
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(server)}}
	err := cmd.Start()
	// The child must be the only remaining holder of the server endpoint.
	closeErr := windows.CloseHandle(server)
	if err != nil {
		return nil, errors.Join(err, closeErr)
	}
	exit := &storePublicationParentExit{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		exit.err = cmd.Wait()
		close(exit.done)
	}()
	if closeErr != nil {
		return nil, errors.Join(ErrExecutionRecoveryPending, closeErr)
	}
	return exit, nil
}

func (p *storePublicationParentPeer) send(data []byte) error {
	var n uint32
	if err := windows.WriteFile(p.handle, data, &n, nil); err != nil || int(n) != len(data) {
		return errors.New("the original Store publication parent could not write the complete frame")
	}
	return nil
}

func (p *storePublicationParentPeer) frame(ctx context.Context, exit *storePublicationParentExit) ([]byte, error) {
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if boundary := bytes.IndexByte(p.pending, '\n'); boundary >= 0 {
			if boundary == 0 || boundary >= storePublicationParentFrameLimit {
				return nil, errors.New("invalid bounded Store publication frame")
			}
			frame := p.pending[:boundary]
			p.pending = p.pending[boundary+1:]
			return frame, nil
		}
		if len(p.pending) >= storePublicationParentFrameLimit {
			return nil, errors.New("the Store publication frame exceeded the transport bound")
		}
		var buffer [storePublicationParentFrameLimit]byte
		var n uint32
		err := windows.ReadFile(p.handle, buffer[:], &n, nil)
		if err == nil && n != 0 {
			p.pending = append(p.pending, buffer[:n]...)
			continue
		}
		if err != windows.ERROR_NO_DATA {
			return nil, errors.Join(io.EOF, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-exit.done:
			return nil, io.EOF
		case <-tick.C:
		}
	}
}

func parseStorePublicationParentFrame(raw []byte, archive, run string) (StorePublicationFrame, error) {
	var frame StorePublicationFrame
	if err := json.Unmarshal(raw, &frame); err != nil {
		return frame, err
	}
	canonical, err := json.Marshal(frame)
	if err != nil || !bytes.Equal(canonical, raw) ||
		(frame.Type != "prepared" && frame.Type != "restored") ||
		frame.ArchiveSHA256 != archive || frame.ObservationRunID != run ||
		!stageNamePattern.MatchString("TokenTimer-Staging-"+frame.Transaction) ||
		!stageNamePattern.MatchString(frame.ScratchStageName) ||
		!digest.MatchString(frame.ConfigSHA256) || !digest.MatchString(frame.PreviousSCMSHA256) {
		return StorePublicationFrame{}, errors.New("unexpected or unrelated Store publication frame")
	}
	return frame, nil
}

func driveStorePublicationParent(ctx context.Context, peer *storePublicationParentPeer, exit *storePublicationParentExit,
	archive, run string, readback func(context.Context, StorePublicationFrame) error) (result StorePublicationParentResult, err error) {
	result.LauncherPID = exit.pid
	var prepared, restored StorePublicationFrame
	read := func(ctx context.Context) (StorePublicationFrame, error) {
		raw, err := peer.frame(ctx, exit)
		if err != nil {
			return StorePublicationFrame{}, err
		}
		return parseStorePublicationParentFrame(raw, archive, run)
	}
	hello, err := peer.frame(ctx, exit)
	if err == nil && string(hello) != "{\"type\":\"storePublicationControl\",\"version\":1}" {
		err = errors.New("the signed Store publication control protocol did not greet")
	}
	if err == nil {
		prepared, err = read(ctx)
		if err == nil && prepared.Type == "restored" {
			restored, prepared = prepared, StorePublicationFrame{}
			err = errors.New("the native Store owner withdrew before acceptance")
		}
	}
	if err == nil {
		err = readback(ctx, prepared)
	}
	if err == nil {
		accept := prepared
		accept.Type = "accept"
		raw, marshal := json.Marshal(accept)
		if err = errors.Join(marshal, ctx.Err()); err == nil {
			err = peer.send(append(raw, '\n'))
		}
	}
	if err == nil {
		select {
		case <-exit.done:
			// Read the current lifetime again even when both select cases are
			// ready. Exit 0 concurrent with withdrawal has no clean disposition.
			if err = errors.Join(exit.err, ctx.Err()); err == nil {
				result.Prepared = &prepared
				return result, nil
			}
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	// Keep the peer open for the exact native restoration frame. The
	// non-canonical byte withdraws consent and never impersonates acceptance.
	_ = peer.send([]byte{'!'})
	cleanup, cancel := context.WithTimeout(context.Background(), storePublicationParentCleanup)
	defer cancel()
	if restored.Type == "" {
		restored, _ = read(cleanup)
	}
	select {
	case <-exit.done:
		if exit.err != nil && restored.Type == "restored" {
			original := restored
			original.Type = "prepared"
			if prepared.Type == "" || prepared == original {
				if readErr := readback(cleanup, restored); readErr == nil && cleanup.Err() == nil {
					result.Restored = &restored
					return result, err
				}
			}
		}
	case <-cleanup.Done():
		err = errors.Join(err, cleanup.Err())
	}
	return result, errors.Join(err, ErrExecutionRecoveryPending)
}
