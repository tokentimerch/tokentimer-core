//go:build windows && amd64 && reviewedrecoveryexperiment && storequalificationcontrol

package verifiedextraction

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const storePublicationServiceName = "TokenTimerAgent"
const storePublicationDisplayName = "TokenTimer CertOps Agent"

type storePublicationHandle interface {
	verifyDisabled() error
	markForDeletion() error
	close() error
}

// This readback covers only the original SCM and service-registry generation.
// The caller retains the original staging and independent process evidence.
type storePublicationRollbackReadback struct {
	Transaction   string `json:"transaction"`
	ArchiveSHA256 string `json:"archiveSha256"`
	SCMSHA256     string `json:"scmSha256"`
}

type storeServicePublication struct {
	original storePublicationHandle
	intent   ExecutionIntent
	read     func(context.Context) (string, error)
}

// The qualification launcher supplies its already verified execution intent,
// holds the installation mutex and original stages, and invokes this only
// after the original staging Job settles. Keep the returned handle until the
// protected publication decision, including across a late withdrawal.
func beginOwnedStoreServicePublication(ctx context.Context, intent ExecutionIntent, command, origin string) (*storeServicePublication, storePublicationRollbackReadback, error) {
	token, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || token.User.Sid == nil || !token.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return nil, storePublicationRollbackReadback{}, errors.New("the original Store publication operator must be LocalSystem")
	}
	root, err := nativeProgramFiles()
	if err != nil {
		return nil, storePublicationRollbackReadback{}, err
	}
	app := filepath.Join(root, storePublicationServiceName, "app")
	expected := mgr.Config{BinaryPathName: command, ServiceStartName: "LocalSystem", ServiceType: windows.SERVICE_WIN32_OWN_PROCESS}
	if origin == "" {
		return nil, storePublicationRollbackReadback{}, errors.New("an admitted Store publication origin is required")
	}
	if err := verifyStoreServiceConfig(expected, app, origin); err != nil {
		return nil, storePublicationRollbackReadback{}, err
	}
	return beginStoreServicePublication(ctx, intent, readFreshStoreServicePublication,
		func() (storePublicationHandle, error) { return createStorePublicationService(command) })
}

func beginStoreServicePublication(ctx context.Context, intent ExecutionIntent, read func(context.Context) (string, error), create func() (storePublicationHandle, error)) (*storeServicePublication, storePublicationRollbackReadback, error) {
	empty := storePublicationRollbackReadback{}
	if err := ctx.Err(); err != nil {
		return nil, empty, err
	}
	if intent.SchemaVersion != 1 || intent.Phase != "execution-intent" ||
		!stageNamePattern.MatchString(intent.StageName) || !stageNamePattern.MatchString("TokenTimer-Staging-"+intent.Transaction) ||
		!digest.MatchString(intent.ArchiveSHA256) || !digest.MatchString(intent.PreviousSCMSHA256) {
		return nil, empty, errors.New("original Store execution intent required for publication")
	}
	before, err := read(ctx)
	if err != nil {
		return nil, empty, err
	}
	if before != intent.PreviousSCMSHA256 {
		return nil, empty, errors.New("the Store publication baseline differs from the original execution intent")
	}
	if err := ctx.Err(); err != nil {
		return nil, empty, err
	}
	// Do not race a native CreateService operation against cancellation.
	// Wait for the returned generation even if the lease expires during RPC.
	original, err := create()
	if original == nil {
		return nil, empty, errors.Join(ErrExecutionRecoveryPending, err,
			errors.New("Store publication returned no original service handle"))
	}
	owner := &storeServicePublication{original: original, intent: intent, read: read}
	if verifyErr := original.verifyDisabled(); verifyErr != nil {
		return nil, empty, errors.Join(ErrExecutionRecoveryPending, err, verifyErr, original.close())
	}
	if err := errors.Join(err, ctx.Err()); err != nil {
		readback, rollbackErr := owner.rollback()
		return nil, readback, errors.Join(err, rollbackErr)
	}
	return owner, empty, nil
}

// A single launcher actor serializes publication and compensation. Only the
// handle returned by CreateService can remove that generation, including
// on withdrawal after disabled readiness but before protected acceptance.
func (s *storeServicePublication) rollback() (storePublicationRollbackReadback, error) {
	empty := storePublicationRollbackReadback{}
	if s.original == nil {
		return empty, errors.New("the original Store publication handle was already consumed")
	}
	original := s.original
	s.original = nil
	verified := original.verifyDisabled()
	var marked error
	if verified == nil {
		marked = original.markForDeletion()
	}
	if err := errors.Join(verified, marked, original.close()); err != nil {
		return empty, errors.Join(ErrExecutionRecoveryPending, err)
	}
	// DeleteService only marks the original generation. It has to disappear
	// from both namespaces after closing the retained handle.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	after, err := s.read(ctx)
	if err != nil || ctx.Err() != nil || after != s.intent.PreviousSCMSHA256 {
		return empty, errors.Join(ErrExecutionRecoveryPending, err, ctx.Err(),
			errors.New("the original Store service baseline was not restored"))
	}
	return storePublicationRollbackReadback{
		Transaction: s.intent.Transaction, ArchiveSHA256: s.intent.ArchiveSHA256, SCMSHA256: after,
	}, nil
}

func readFreshStoreServicePublication(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return "", err
	}
	defer windows.CloseServiceHandle(manager)
	name := windows.StringToUTF16Ptr(storePublicationServiceName)
	service, err := windows.OpenService(manager, name, windows.SERVICE_QUERY_CONFIG)
	if err == nil {
		windows.CloseServiceHandle(service)
		return "", errors.New("the reserved Store service is present")
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "", err
	}
	scm := mgr.Mgr{Handle: manager}
	names, err := scm.ListServices()
	if err != nil || hasStorePublicationService(names) {
		return "", errors.Join(err, errors.New("the Store SCM namespace is not empty"))
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services`, registry.READ)
	if err != nil {
		return "", err
	}
	defer key.Close()
	names, err = key.ReadSubKeyNames(-1)
	if err != nil || hasStorePublicationService(names) {
		return "", errors.Join(err, errors.New("the Store service registry namespace is not empty"))
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return digestSCMValue(struct{ Absent bool }{true})
}

func hasStorePublicationService(names []string) bool {
	for _, name := range names {
		name = strings.ToLower(name)
		if name == "tokentimeragent" || strings.HasPrefix(name, "tokentimeragent-") {
			return true
		}
	}
	return false
}

type nativeStorePublicationService struct {
	handle  windows.Handle
	command string
}

func createStorePublicationService(command string) (storePublicationHandle, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return nil, err
	}
	defer windows.CloseServiceHandle(manager)
	image, err := windows.UTF16PtrFromString(command)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateService(manager, windows.StringToUTF16Ptr(storePublicationServiceName),
		windows.StringToUTF16Ptr(storePublicationDisplayName), windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|windows.DELETE,
		windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DISABLED, windows.SERVICE_ERROR_NORMAL, image,
		nil, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return &nativeStorePublicationService{handle: handle, command: command}, nil
}

func (s *nativeStorePublicationService) verifyDisabled() error {
	original := mgr.Service{Handle: s.handle}
	cfg, err := original.Config()
	if err != nil {
		return err
	}
	if cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || cfg.StartType != windows.SERVICE_DISABLED ||
		cfg.ErrorControl != windows.SERVICE_ERROR_NORMAL || cfg.BinaryPathName != s.command ||
		cfg.DisplayName != storePublicationDisplayName || cfg.DelayedAutoStart || cfg.LoadOrderGroup != "" ||
		len(cfg.Dependencies) != 0 || !strings.EqualFold(cfg.ServiceStartName, "LocalSystem") {
		return errors.New("the original disabled Store registration changed")
	}
	if err := checkStoreNoRecovery(&original); err != nil {
		return err
	}
	status, err := original.Query()
	if err != nil {
		return err
	}
	if status.State != svc.Stopped {
		return errors.New("the original disabled Store service is not stopped")
	}
	return nil
}

func (s *nativeStorePublicationService) markForDeletion() error {
	return windows.DeleteService(s.handle)
}

func (s *nativeStorePublicationService) close() error {
	return windows.CloseServiceHandle(s.handle)
}
