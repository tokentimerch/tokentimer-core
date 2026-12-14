//go:build windows && amd64 && reviewedrecoveryexperiment && storequalificationcontrol

package verifiedextraction

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"golang.org/x/sys/windows"
	"tokentimer-verified-extraction/bootstraplock"
)

func storeInstallationOwner() error {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if os.Getenv("CERTOPS_ADCS_DISPOSABLE_LAB") != "1" || err != nil ||
		token.User.Sid == nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("the original disposable Store installation actor must be LocalSystem")
	}
	return nil
}

// HoldStoreInstallationMedia verifies the four admitted byte streams while
// retaining their native handles. The private PowerShell guard independently
// checks Authenticode identity and retains its own handles.
func HoldStoreInstallationMedia(ctx context.Context, media StorePublicationMedia,
	launcherSHA256, manifestSHA256, sbomSHA256 string) (StorePublicationMedia, func(), error) {
	if err := storeInstallationOwner(); err != nil {
		return media, nil, err
	}
	dir := filepath.Dir(media.Archive)
	names := []string{media.Launcher, media.Archive, media.Manifest, media.SBOM}
	hashes := []string{launcherSHA256, media.ArchiveSHA256, manifestSHA256, sbomSHA256}
	for i, name := range names {
		if filepath.Dir(name) != dir || !filepath.IsAbs(name) || filepath.Clean(name) != name || !digest.MatchString(hashes[i]) {
			return media, nil, errors.New("the original four admitted Store media paths and digests are required")
		}
	}
	if err := ctx.Err(); err != nil {
		return media, nil, err
	}
	protection, err := bootstraplock.LockProtectedTree(dir, storePublicationAncestorPolicy())
	if err != nil {
		return media, nil, err
	}
	for i, name := range names {
		if !protection.ContainsFile(name) {
			protection.Close()
			return media, nil, errors.New("an original Store media handle was not held")
		}
		file, err := os.Open(name)
		if err != nil {
			protection.Close()
			return media, nil, err
		}
		sum := sha256.New()
		_, readErr := io.Copy(sum, file)
		if err := errors.Join(readErr, file.Close(), ctx.Err()); err != nil || hex.EncodeToString(sum.Sum(nil)) != hashes[i] {
			protection.Close()
			return media, nil, errors.Join(err, errors.New("the original held Store media bytes differ from admission"))
		}
	}
	media.AssertHeld = func() error {
		for _, name := range names {
			if !protection.ContainsFile(name) {
				return errors.New("the original Store installation media custody was lost")
			}
		}
		return nil
	}
	return media, protection.Close, nil
}

// ReadStoreInstallationFreshState measures the native fresh namespaces.
// Protected audit stages may remain in quarantine after rollback.
func ReadStoreInstallationFreshState(ctx context.Context) (string, error) {
	if err := storeInstallationOwner(); err != nil {
		return "", err
	}
	slot, err := HoldStoreFreshPreparationSlot(ctx)
	if err != nil {
		return "", err
	}
	defer slot.Close()
	return digestSCMValue(struct {
		Scope                       string
		Service, Registry, App, Old bool
	}{"protected-store-fresh-namespace-v1", false, false, false, false})
}

// RestoreStoreInstallationTree moves the exact published root back into its
// original scratch stage after SCM retirement and independent drainage.
// Neither a service stop nor recursive deletion is used.
func RestoreStoreInstallationTree(ctx context.Context, result StorePublicationParentResult, args []string) (state string, err error) {
	if err := storeInstallationOwner(); err != nil {
		return "", err
	}
	if result.Prepared == nil || result.Tree == nil || result.Restored != nil || result.LauncherPID <= 0 {
		return "", errors.New("the original admitted Store publication is required for restoration")
	}
	if err := CheckStoreObservationArguments(args); err != nil {
		return "", err
	}
	frame, tree := *result.Prepared, result.Tree
	if frame.Type != "prepared" || frame.ObservationRunID != args[5] || !stageNamePattern.MatchString(frame.ScratchStageName) {
		return "", errors.New("the original Store installation scratch stage is required")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mutex, err := lockInstall(ctx)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, unlockInstall(mutex)) }()
	parent, err := nativeProgramFiles()
	if err != nil {
		return "", err
	}
	source := filepath.Join(parent, freshStoreService)
	if !stringsEqualPath(source, tree.ActivePath) {
		return "", errors.New("the original active Store path changed")
	}
	ancestors, err := bootstraplock.LockAncestors(parent, storePublicationAncestorPolicy())
	if err != nil {
		return "", err
	}
	defer ancestors.Close()
	if err := requireFreshStorePathAbsent(legacyStoreParent); err != nil {
		return "", err
	}
	intents, err := readStorePublicationIntents(parent)
	if err != nil {
		return "", err
	}
	pair, err := summarizeQuarantinePair(intents)
	if err != nil || !slices.Equal(pair, tree.Markers) {
		return "", errors.New("the original Store intent identities changed")
	}
	for _, intent := range intents {
		if intent.Transaction != frame.Transaction || intent.ArchiveSHA256 != frame.ArchiveSHA256 ||
			intent.PreviousSCMSHA256 != frame.PreviousSCMSHA256 {
			return "", errors.New("the original Store execution intent changed")
		}
	}
	scratchIndex := slices.IndexFunc(pair, func(m QuarantineRecord) bool { return m.StageName == frame.ScratchStageName })
	if scratchIndex < 0 {
		return "", errors.New("the original Store scratch stage changed")
	}
	if scm, err := readFreshStoreServicePublication(ctx); err != nil || scm != frame.PreviousSCMSHA256 {
		return "", errors.Join(err, errors.New("original Store service retirement is not verified"))
	}
	scratch := filepath.Join(parent, frame.ScratchStageName)
	scratchHandle, err := lockQuarantineDirectory(scratch, storePublicationStagePolicy())
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(scratchHandle)
	originalScratch := pair[scratchIndex]
	var scratchInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(scratchHandle, &scratchInfo); err != nil ||
		scratchInfo.VolumeSerialNumber != originalScratch.Volume ||
		scratchInfo.FileIndexHigh != originalScratch.IndexHigh || scratchInfo.FileIndexLow != originalScratch.IndexLow {
		return "", errors.Join(err, errors.New("the native Store scratch directory identity changed"))
	}
	transfer, err := openStoreStageTransfer(source, filepath.Join(scratch, storeObservationStageName), tree.RootIdentity, storePublicationStagePolicy())
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, transfer.close()) }()
	stage, err := readStorePublicationParentStage(source, frame, args)
	if err != nil || stage.AppIdentity != tree.AppIdentity || stage.RootIdentity != tree.RootIdentity {
		return "", errors.Join(err, errors.New("the original published Store tree changed"))
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := transfer.activate(); err != nil {
		return "", err
	}
	frame.Type = "restored"
	readback := storePublicationParentReadback{args: args, tree: tree}
	if err := readback.read(ctx, frame); err != nil {
		return "", err
	}
	return ReadStoreInstallationFreshState(ctx)
}
