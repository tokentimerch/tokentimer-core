//go:build windows && amd64 && reviewedrecoveryexperiment

package verifiedextraction

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"tokentimer-verified-extraction/bootstraplock"
)

// StoreMediaWitness retains the signed installation and the original process
// handles. Its caller owns the isolated service lifecycle and must hold the
// witness through containment and the independent process-exit check.
type StoreMediaWitness struct {
	files         io.Closer
	service       *mgr.Service
	app           string
	command       string
	archiveSHA256 string
	runID         string
	armed         uint64
	host, worker  windows.Handle
	receiptHold   bool
	receiptHeld   bool
	bound         StoreMediaProcessPair
}

type StoreMediaProcessPair struct {
	ArchiveSHA256  string `json:"archiveSha256"`
	ObservationRun string `json:"observationRunId"`
	ArmedFileTime  string `json:"armedFileTime"`
	HostPID        uint32 `json:"hostPid"`
	HostFileTime   string `json:"hostCreatedFileTime"`
	WorkerPID      uint32 `json:"workerPid"`
	WorkerFileTime string `json:"workerCreatedFileTime"`
}

var storeRunID = regexp.MustCompile(`^[a-f0-9]{32}$`)

const adcsReceiptRecoverySource = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21"

type StoreMediaProcessExits struct {
	StoreMediaProcessPair
	HostExitFileTime   string `json:"hostExitFileTime"`
	WorkerExitFileTime string `json:"workerExitFileTime"`
}

func verifyStoreArchive(r io.Reader, expected string) error {
	if r == nil || !digest.MatchString(expected) {
		return fmt.Errorf("approved archive and digest required")
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(r, maxArchiveBytes+1))
	if err != nil || size == 0 || size > maxArchiveBytes || hex.EncodeToString(hash.Sum(nil)) != expected {
		return fmt.Errorf("approved archive bytes differ")
	}
	return nil
}

// ArmStoreInstalledMedia uses independently approved custody pins to lock and
// measure the complete installed payload before the exact SCM service starts.
// It opens SCM for query access and never changes or starts the service.
func ArmStoreInstalledMedia(c Candidate, archiveSHA256, preparedOrigin, observationRunID string) (_ *StoreMediaWitness, err error) {
	receiptHold := c.SourceCommit == adcsReceiptRecoverySource
	if (!receiptHold && c.SourceCommit != "12f570fdc8fc617c821a422ae0e189f916ba46c2") ||
		c.Architecture != "amd64" || !storeRunID.MatchString(observationRunID) {
		return nil, fmt.Errorf("reviewed Store checkpoint candidate required")
	}
	witness, err := armStoreInstalledMedia(c, archiveSHA256, preparedOrigin, observationRunID)
	if err == nil {
		witness.receiptHold = receiptHold
	}
	return witness, err
}

func armStoreInstalledMedia(c Candidate, archiveSHA256, preparedOrigin, observationRunID string) (_ *StoreMediaWitness, err error) {
	if err = verifyStoreArchive(c.Archive, archiveSHA256); err != nil {
		return nil, err
	}
	trusted := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true,
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true}
	verify, err := authenticatedInstalledVerifier(c, bootstraplock.Policy{Owners: trusted, Writers: trusted}, true)
	if err != nil {
		return nil, err
	}
	programFiles, err := nativeProgramFiles()
	if err != nil {
		return nil, err
	}
	witness := &StoreMediaWitness{app: filepath.Join(programFiles, "TokenTimerAgent", "app"), archiveSHA256: archiveSHA256, runID: observationRunID}
	defer func() {
		if err != nil {
			witness.Close()
		}
	}()
	witness.files, err = verify(witness.app, archiveSHA256)
	if err != nil {
		return nil, err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	handle, err := windows.OpenService(manager, windows.StringToUTF16Ptr("TokenTimerAgent"),
		windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return nil, err
	}
	witness.service = &mgr.Service{Name: "TokenTimerAgent", Handle: handle}
	config, err := witness.service.Config()
	if err != nil {
		return nil, err
	}
	if err = verifyStoreServiceConfig(config, witness.app, preparedOrigin); err != nil {
		return nil, err
	}
	if config.StartType != windows.SERVICE_DISABLED {
		return nil, fmt.Errorf("service must be disabled before arming")
	}
	if err = checkStoreNoRecovery(witness.service); err != nil {
		return nil, err
	}
	if err = checkStoreRunBinding(witness.runID); err != nil {
		return nil, err
	}
	status, err := witness.service.Query()
	if err != nil || status.State != svc.Stopped || status.ProcessId != 0 {
		return nil, fmt.Errorf("service must be stopped with no process before arming")
	}
	if err = windows.LoadGetSystemTimePreciseAsFileTime(); err != nil {
		return nil, err
	}
	var now windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&now)
	witness.armed = uint64(now.HighDateTime)<<32 | uint64(now.LowDateTime)
	witness.command = config.BinaryPathName
	return witness, nil
}

func checkStoreRunBinding(expected string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\TokenTimerAgent`, registry.QUERY_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	environment, _, err := key.GetStringsValue("Environment")
	if err != nil {
		return err
	}
	return verifyStoreRunBinding(environment, expected)
}

func verifyStoreRunBinding(environment []string, expected string) error {
	const name = "TOKENTIMER_AGENT_HOST_OBSERVATION_RUN"
	match := 0
	for _, entry := range environment {
		key, value, found := strings.Cut(entry, "=")
		if strings.EqualFold(key, name) {
			if !found || value != expected {
				return fmt.Errorf("service observation run differs")
			}
			match++
		}
		if strings.EqualFold(key, "NODE_OPTIONS") || strings.EqualFold(key, "NODE_PATH") {
			return fmt.Errorf("service runtime preload overrides are prohibited")
		}
	}
	if match != 1 {
		return fmt.Errorf("exactly one service observation run binding is required")
	}
	return nil
}

func checkStoreNoRecovery(service *mgr.Service) error {
	actions, err := service.RecoveryActions()
	if err != nil {
		return err
	}
	for _, action := range actions {
		if action.Type != mgr.NoAction {
			return fmt.Errorf("automatic service recovery is not permitted in the Store trial")
		}
	}
	return nil
}

func verifyStoreServiceConfig(config mgr.Config, app, preparedOrigin string) error {
	if config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || !strings.EqualFold(config.ServiceStartName, "LocalSystem") {
		return fmt.Errorf("expected an own-process LocalSystem service")
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) < 3 || !strings.EqualFold(args[0], filepath.Join(app, "bin", "tokentimer-agent-host-amd64.exe")) {
		return fmt.Errorf("service command has a foreign host image")
	}
	args = args[1:]
	if preparedOrigin != "" {
		origin, err := url.Parse(preparedOrigin)
		if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
			origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
			len(args) < 4 || args[0] != "--prepared-server-url" || args[1] != preparedOrigin {
			return fmt.Errorf("service command has a foreign prepared controller")
		}
		args = args[2:]
	}
	if !strings.EqualFold(args[0], filepath.Join(app, "runtime", "amd64", "node.exe")) ||
		!strings.EqualFold(args[len(args)-1], filepath.Join(app, "bin", "tokentimer-agent.js")) {
		return fmt.Errorf("service command has a foreign runtime or entrypoint")
	}
	for _, flag := range args[1 : len(args)-1] {
		switch flag {
		case "--use-system-ca", "--no-use-system-ca", "--use-bundled-ca", "--use-openssl-ca":
		default:
			return fmt.Errorf("unreviewed runtime argument")
		}
	}
	return nil
}

// Bind reads the running SCM process and its sole original child. Both native
// image handles must refer to LocalSystem lifetimes created after arming.
func (w *StoreMediaWitness) Bind() (StoreMediaProcessPair, error) {
	var pair StoreMediaProcessPair
	if w.service == nil || w.files == nil || w.host != 0 {
		return pair, fmt.Errorf("an unused armed Store witness is required")
	}
	config, err := w.service.Config()
	if err != nil || config.StartType != windows.SERVICE_DEMAND_START || config.BinaryPathName != w.command || config.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		!strings.EqualFold(config.ServiceStartName, "LocalSystem") {
		return pair, fmt.Errorf("service configuration changed after measurement")
	}
	if err = checkStoreNoRecovery(w.service); err != nil {
		return pair, err
	}
	if err = checkStoreRunBinding(w.runID); err != nil {
		return pair, err
	}
	status, err := w.service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId == 0 {
		return pair, fmt.Errorf("exact running service unavailable")
	}
	host, worker, err := captureServiceProcesses(status.ProcessId, w.app)
	if err != nil {
		return pair, err
	}
	defer func() {
		if w.host == 0 {
			windows.CloseHandle(worker)
			windows.CloseHandle(host)
		}
	}()
	hostCreated, hostErr := processCreationTime(host)
	workerCreated, workerErr := processCreationTime(worker)
	workerPID, pidErr := windows.GetProcessId(worker)
	current, queryErr := w.service.Query()
	if hostErr != nil || workerErr != nil || pidErr != nil || !storeCreationMatches(w.armed, hostCreated, workerCreated) ||
		queryErr != nil || current.State != svc.Running || current.ProcessId != status.ProcessId {
		return pair, fmt.Errorf("installed service process lifetimes differ from the armed run")
	}
	w.host, w.worker = host, worker
	w.bound = StoreMediaProcessPair{ArchiveSHA256: w.archiveSHA256, ObservationRun: w.runID, ArmedFileTime: fmt.Sprintf("%016x", w.armed),
		HostPID: status.ProcessId, HostFileTime: fmt.Sprintf("%016x", hostCreated),
		WorkerPID: workerPID, WorkerFileTime: fmt.Sprintf("%016x", workerCreated)}
	return w.bound, nil
}

func storeCreationMatches(armed, host, worker uint64) bool {
	return armed != 0 && host > armed && worker >= host
}

var suspendStoreWorker = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSuspendProcess")

// Hold only the original measured worker. The SCM host stays live to record
// admission and to terminate its job on observation loss. Never resume it.
func (w *StoreMediaWitness) HoldOriginalStoreReceipt() error {
	if !w.receiptHold || w.receiptHeld {
		return fmt.Errorf("unused original AD CS receipt hold required")
	}
	if err := w.checkOriginalReceiptPair(); err != nil {
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, w.bound.WorkerPID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	created, err := processCreationTime(h)
	if err != nil || fmt.Sprintf("%016x", created) != w.bound.WorkerFileTime {
		return fmt.Errorf("receipt hold found another worker lifetime")
	}
	if err := suspendStoreProcessHandle(h); err != nil {
		return err
	}
	w.receiptHeld = true
	return w.ConfirmOriginalStoreReceiptHold()
}

func suspendStoreProcessHandle(h windows.Handle) error {
	if err := suspendStoreWorker.Find(); err != nil {
		return err
	}
	if status, _, _ := suspendStoreWorker.Call(uintptr(h)); status != 0 {
		return fmt.Errorf("native Store receipt hold refused: NTSTATUS %#x", uint32(status))
	}
	return nil
}

func (w *StoreMediaWitness) ConfirmOriginalStoreReceiptHold() error {
	if !w.receiptHeld {
		return fmt.Errorf("original Store receipt is not held")
	}
	return w.checkOriginalReceiptPair()
}

func (w *StoreMediaWitness) checkOriginalReceiptPair() error {
	if w.service == nil || w.host == 0 || w.worker == 0 {
		return fmt.Errorf("original bound Store pair required")
	}
	status, err := w.service.Query()
	if err != nil || status.State != svc.Running || status.ProcessId != w.bound.HostPID {
		return fmt.Errorf("original Store host is not running")
	}
	for _, h := range []windows.Handle{w.host, w.worker} {
		if state, err := windows.WaitForSingleObject(h, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			return fmt.Errorf("original Store process lifetime ended")
		}
	}
	return checkStoreRunBinding(w.runID)
}

// ReadStopped waits for the original process handles while the controller owns
// cancellation. The result is two original exits and a disabled SCM service.
// A separate ETW readback must prove exit of every original descendant.
func (w *StoreMediaWitness) ReadStopped(ctx context.Context, lossFileTime uint64) (StoreMediaProcessExits, error) {
	var result StoreMediaProcessExits
	if w.service == nil || w.host == 0 || w.worker == 0 || lossFileTime <= w.armed {
		return result, fmt.Errorf("bound original processes and observation loss are required")
	}
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		host, e1 := windows.WaitForSingleObject(w.host, 0)
		worker, e2 := windows.WaitForSingleObject(w.worker, 0)
		state, e3 := w.service.Query()
		if e1 != nil || e2 != nil || e3 != nil || (state.ProcessId != 0 && state.ProcessId != w.bound.HostPID) {
			return result, fmt.Errorf("original service drainage identity changed")
		}
		if host == windows.WAIT_OBJECT_0 && worker == windows.WAIT_OBJECT_0 && state.State == svc.Stopped && state.ProcessId == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-poll.C:
		}
	}
	config, err := w.service.Config()
	if err != nil || config.StartType != windows.SERVICE_DISABLED || config.BinaryPathName != w.command {
		return result, fmt.Errorf("original service is not disabled after interruption")
	}
	if err = checkStoreNoRecovery(w.service); err != nil {
		return result, err
	}
	if err = checkStoreRunBinding(w.runID); err != nil {
		return result, err
	}
	var hostExit, workerExit string
	for _, process := range []struct {
		handle  windows.Handle
		created string
		output  *string
	}{{w.host, w.bound.HostFileTime, &hostExit}, {w.worker, w.bound.WorkerFileTime, &workerExit}} {
		var creation, exit, kernel, user windows.Filetime
		if err = windows.GetProcessTimes(process.handle, &creation, &exit, &kernel, &user); err != nil {
			return result, err
		}
		created := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
		exited := uint64(exit.HighDateTime)<<32 | uint64(exit.LowDateTime)
		if fmt.Sprintf("%016x", created) != process.created || exited < lossFileTime || created >= lossFileTime {
			return result, fmt.Errorf("original process exit does not follow the observation loss")
		}
		*process.output = fmt.Sprintf("%016x", exited)
	}
	state, err := w.service.Query()
	if err != nil || state.State != svc.Stopped || state.ProcessId != 0 {
		return result, fmt.Errorf("service did not remain quiescent through the original exit readback")
	}
	return StoreMediaProcessExits{StoreMediaProcessPair: w.bound, HostExitFileTime: hostExit, WorkerExitFileTime: workerExit}, nil
}

func (w *StoreMediaWitness) Close() {
	if w.worker != 0 {
		windows.CloseHandle(w.worker)
		w.worker = 0
	}
	if w.host != 0 {
		windows.CloseHandle(w.host)
		w.host = 0
	}
	if w.service != nil {
		w.service.Close()
		w.service = nil
	}
	if w.files != nil {
		w.files.Close()
		w.files = nil
	}
}
