//go:build windows

package verifiedextraction

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"tokentimer-verified-extraction/bootstraplock"
)

const storeObservationStageName = "store-observation-stage"
const storeObservationStageLimit = 4096

var storeObservationWorkspace = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

// CheckStoreObservationArguments limits the lease to the fresh bundled path.
// The signed installer additionally checks the product's normalized origin.
func CheckStoreObservationArguments(args []string) error {
	if len(args) != 6 || args[0] != "--api-url" ||
		args[2] != "--workspace-id" || !storeObservationWorkspace.MatchString(args[3]) ||
		args[4] != "--prepare-for-observation" || !stageNamePattern.MatchString("TokenTimer-Staging-"+args[5]) {
		return errors.New("the supervised launcher only stages fresh Store media without enrollment")
	}
	origin, err := url.Parse(args[1])
	if len(args[1]) > 512 || err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.String() != args[1] {
		return errors.New("a bare HTTPS origin is required for supervised Store preparation")
	}
	return nil
}

// StageObservation runs only the media staging phase beneath the original
// native install transaction. The launcher supplies its deadline and live
// control pipe check. A verified receipt never authorizes service registration
// or release of the original quarantine.
func (s *StoreFreshPreparationSlot) StageObservation(ctx context.Context, candidate Candidate, args []string, leaseOpen func() bool) (RunResult, error) {
	return s.stageObservation(ctx, candidate, args, leaseOpen, nil)
}

// RehearseObservationRollback is the separately linked review path. It
// restores the original staged directory to quarantine when native
// rollback settles and does not produce a preparation admission.
func (s *StoreFreshPreparationSlot) RehearseObservationRollback(ctx context.Context, candidate Candidate, args []string, leaseOpen func() bool) (RunResult, error) {
	return s.stageObservation(ctx, candidate, args, leaseOpen, func(prepared *Prepared, scratch *PrivateStaging, intent ExecutionIntent) error {
		return s.completeObservation(ctx, prepared, scratch, intent, args, leaseOpen, nil)
	})
}

// PublishObservation is reserved for the separately linked qualification launcher.
// report must accept prepared only after the protected peer admits this exact
// transaction. A restored frame is emitted after the original stage is reread.
func (s *StoreFreshPreparationSlot) PublishObservation(ctx context.Context, candidate Candidate, args []string, leaseOpen func() bool, report func(StorePublicationFrame) error) (RunResult, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if runtime.GOARCH != "amd64" || err != nil || token.User.Sid == nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) || report == nil {
		return RunResult{}, errors.New("the protected Store publication requires the original native LocalSystem owner")
	}
	return s.stageObservation(ctx, candidate, args, leaseOpen, func(prepared *Prepared, scratch *PrivateStaging, intent ExecutionIntent) error {
		return s.completeObservation(ctx, prepared, scratch, intent, args, leaseOpen, report)
	})
}

func (s *StoreFreshPreparationSlot) stageObservation(ctx context.Context, candidate Candidate, args []string, leaseOpen func() bool,
	complete func(*Prepared, *PrivateStaging, ExecutionIntent) error) (RunResult, error) {
	if err := CheckStoreObservationArguments(args); err != nil {
		return RunResult{}, err
	}
	checkLease := func() error { return checkStorePreparationLease(ctx, leaseOpen) }
	if err := checkLease(); err != nil {
		return RunResult{}, err
	}
	d := nativeExecutionDependencies()
	d.scmDigest = func() (string, error) {
		if err := s.RecheckAbsence(ctx); err != nil {
			return "", err
		}
		return digestSCMValue(struct{ Absent bool }{true})
	}
	d.invoke = func(ctx context.Context, installer, scratch string, args []string, token, transaction, secret string, beforeResume func() error) error {
		return invokeInstallerScoped(ctx, installer, scratch, args, token, transaction, secret, func() error {
			if err := checkLease(); err != nil {
				return err
			}
			return beforeResume()
		}, true)
	}
	d.verifyStagedObservation = func(p preparedForRun, scratch scratchForRun, intent ExecutionIntent) error {
		if err := checkLease(); err != nil {
			return err
		}
		ownedScratch := scratch.(*PrivateStaging)
		prepared := p.(*Prepared)
		if complete != nil {
			return complete(prepared, ownedScratch, intent)
		}
		if err := verifyStoreStage(ownedScratch.Root(), ownedScratch.policy, prepared.Manifest(), intent, args); err != nil {
			return err
		}
		if err := s.RecheckAbsence(ctx); err != nil {
			return err
		}
		return checkLease()
	}
	return runCandidate(ctx, candidate, args, "", d)
}

func checkStorePreparationLease(ctx context.Context, leaseOpen func() bool) error {
	deadline, ok := ctx.Deadline()
	if !ok || deadline.IsZero() || ctx.Err() != nil || leaseOpen == nil || !leaseOpen() {
		return errors.Join(errors.New("the original Store preparation lease ended"), ctx.Err())
	}
	return nil
}

type storeObservationStageReceipt struct {
	SchemaVersion      int                   `json:"schemaVersion"`
	Transaction        string                `json:"transaction"`
	ArchiveSHA256      string                `json:"archiveSha256"`
	ObservationRunID   string                `json:"observationRunId"`
	RootIdentity       string                `json:"rootIdentity"`
	AppIdentity        string                `json:"appIdentity"`
	PackageFingerprint string                `json:"packageFingerprint"`
	ConfigSHA256       string                `json:"configSha256"`
	PublicationTrust   storePublicationTrust `json:"publicationTrust"`
}

type storePublicationTrust struct {
	Recorded           bool   `json:"recorded"`
	NodeArguments      string `json:"nodeArguments"`
	MachineOptions     string `json:"machineOptions"`
	HasMachineOptions  bool   `json:"hasMachineOptions"`
	MachineSystemCA    string `json:"machineSystemCa"`
	HasMachineSystemCA bool   `json:"hasMachineSystemCa"`
}

type storeObservationStageConfig struct {
	ServerURL          string `json:"serverUrl"`
	WorkspaceID        string `json:"workspaceId"`
	ObservedRevocation struct {
		Enabled        bool     `json:"enabled"`
		AllowedOrigins []string `json:"allowedOrigins"`
	} `json:"observedRevocation"`
}

func readStoreStageJSON(path string, out any) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errors.New("open protected Store stage file")
	}
	file := os.NewFile(uintptr(handle), "Store stage file")
	if file == nil {
		windows.CloseHandle(handle)
		return nil, errors.New("read protected Store stage file")
	}
	defer file.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
		info.NumberOfLinks != 1 || info.FileSizeHigh != 0 || info.FileSizeLow == 0 || info.FileSizeLow > storeObservationStageLimit {
		return nil, errors.New("invalid protected Store stage file")
	}
	data, err := io.ReadAll(io.LimitReader(file, storeObservationStageLimit+1))
	if err != nil || len(data) != int(info.FileSizeLow) || !json.Valid(data) {
		return nil, errors.New("invalid Store stage JSON")
	}
	if err := checkJSONValue(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return nil, errors.New("invalid Store stage JSON fields")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return nil, errors.New("unsupported Store stage JSON")
	}
	return data, nil
}

func storeStageDirectoryIdentity(path string) (string, error) {
	id, err := getDirectoryIdentityShared(path, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil || id.indexHigh == 0 && id.indexLow == 0 {
		return "", errors.New("protected Store stage directory identity unavailable")
	}
	return fmt.Sprintf("%d:%d", id.volume, uint64(id.indexHigh)<<32|uint64(id.indexLow)), nil
}

func verifyStoreStage(scratch string, policy bootstraplock.Policy, manifest Manifest, intent ExecutionIntent, args []string) error {
	stage, err := holdVerifiedStoreStage(filepath.Join(scratch, storeObservationStageName), policy, manifest, intent, args, 0)
	if err != nil {
		return err
	}
	stage.close()
	return nil
}

// heldStoreStage keeps the filesystem authority alive until the owning
// supervisor releases it. The fields only come from native stage readback.
type heldStoreStage struct {
	root         string
	receipt      storeObservationStageReceipt
	architecture string
	origin       string
	locks        *bootstraplock.Locks
}

func (stage *heldStoreStage) close() {
	if stage.locks != nil {
		stage.locks.Close()
		stage.locks = nil
	}
}

func holdVerifiedStoreStage(root string, policy bootstraplock.Policy, manifest Manifest, intent ExecutionIntent, args []string, original windows.Handle) (*heldStoreStage, error) {
	if err := CheckStoreObservationArguments(args); err != nil {
		return nil, err
	}
	var locks *bootstraplock.Locks
	var err error
	if original == 0 {
		locks, err = bootstraplock.LockProtectedTree(root, policy)
	} else {
		locks, err = bootstraplock.LockProtectedTreeWithOriginalRoot(root, policy, syscall.Handle(original))
	}
	if err != nil {
		return nil, fmt.Errorf("protected Store stage tree unavailable: %w", err)
	}
	var receipt storeObservationStageReceipt
	if err := verifyLockedStoreStage(root, manifest, intent, args, &receipt); err != nil {
		locks.Close()
		return nil, err
	}
	return &heldStoreStage{root: root, receipt: receipt, architecture: manifest.Architecture, origin: args[1], locks: locks}, nil
}

func verifyLockedStoreStage(root string, manifest Manifest, intent ExecutionIntent, args []string, receipt *storeObservationStageReceipt) error {
	if _, err := readStoreStageJSON(filepath.Join(root, "receipt.json"), receipt); err != nil {
		return err
	}
	if receipt.SchemaVersion != 1 || receipt.Transaction != intent.Transaction || receipt.ArchiveSHA256 != intent.ArchiveSHA256 ||
		receipt.ArchiveSHA256 != manifest.Archive.SHA256 || receipt.ObservationRunID != args[5] ||
		!digest.MatchString(receipt.PackageFingerprint) || !digest.MatchString(receipt.ConfigSHA256) {
		return errors.New("Store stage receipt differs from the original observation transaction")
	}
	app := filepath.Join(root, "app")
	for _, expected := range []struct{ path, identity string }{{root, receipt.RootIdentity}, {app, receipt.AppIdentity}} {
		observed, err := storeStageDirectoryIdentity(expected.path)
		if err != nil || observed != expected.identity {
			return errors.New("Store stage directory identity changed")
		}
	}
	state := filepath.Join(root, "state")
	entries, err := os.ReadDir(state)
	if err != nil {
		return errors.New("the protected Store stage state directory is unavailable")
	}
	for _, entry := range entries {
		if entry.Name() != "config.json" && (entry.Name() != "acme" || !entry.IsDir()) {
			return errors.New("unexpected state in the protected Store stage")
		}
	}

	var config storeObservationStageConfig
	data, err := readStoreStageJSON(filepath.Join(state, "config.json"), &config)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != receipt.ConfigSHA256 || config.ServerURL != args[1] || config.WorkspaceID != args[3] ||
		!config.ObservedRevocation.Enabled || config.ObservedRevocation.AllowedOrigins == nil || len(config.ObservedRevocation.AllowedOrigins) != 0 {
		return errors.New("Store stage configuration differs from the observation transaction")
	}

	appManifest := manifest
	appManifest.Files = make([]Entry, 0, len(manifest.Files)+1)
	records := make([]string, 0, len(manifest.Files))
	directories := make(map[string]bool)
	for _, entry := range manifest.Files {
		name, err := canonical(entry.Path, false)
		if err != nil {
			return err
		}
		// The stock installer omits these directory trees during its copy.
		parts := strings.Split(name, "/")
		excluded := false
		for _, part := range parts[:len(parts)-1] {
			if strings.EqualFold(part, "node_modules") || strings.EqualFold(part, ".git") {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		appManifest.Files = append(appManifest.Files, entry)
		relative := filepath.FromSlash(name)
		records = append(records, "F\t"+relative+"\t"+strings.ToUpper(entry.SHA256))
		for dir := filepath.Dir(relative); dir != "."; dir = filepath.Dir(dir) {
			directories[dir] = true
		}
	}
	for directory := range directories {
		records = append(records, "D\t"+directory)
	}
	// The stock seal uses Ordinal sorting and Windows separators. Manifest
	// path segments are ASCII, so Go's byte ordering gives the same result.
	sort.Strings(records)
	fingerprint := sha256.Sum256([]byte(strings.Join(records, "\n")))
	if hex.EncodeToString(fingerprint[:]) != receipt.PackageFingerprint {
		return errors.New("the Store stage seal differs from the signed copied inventory")
	}
	seal := strings.ToUpper(receipt.PackageFingerprint)
	sealSum := sha256.Sum256([]byte(seal))
	appManifest.Files = append(appManifest.Files, Entry{
		Path: "package/.tokentimer-install-sha256", Size: int64(len(seal)), SHA256: hex.EncodeToString(sealSum[:]),
	})
	return verifyLockedInstalledApp(app, appManifest, false)
}
