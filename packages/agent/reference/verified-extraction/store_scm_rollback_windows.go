//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const storeServiceDisplayName = "TokenTimer CertOps Agent"

type ownedStoreService interface {
	verifyDisabled() error
	markForDeletion() error
	close() error
}

// rehearseStoreSCMRollback is the native SCM component. Its caller must be
// the owner of the original preparation transaction, with the install guard
// held and the verified tree already activated under its original identity.
// The stage-only launcher never activates the tree or calls this method.
func (s *StoreFreshPreparationSlot) rehearseStoreSCMRollback(ctx context.Context, stage *heldStoreStage, leaseOpen func() bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ancestors == nil || s.legacy == 0 || s.manager == nil || s.services == 0 {
		return errors.New("the original Store preparation slot is closed")
	}
	checkLease := func() error { return checkStorePreparationLease(ctx, leaseOpen) }
	if err := checkLease(); err != nil {
		return err
	}
	if err := requireFreshStorePathAbsent(legacyStoreParent); err != nil {
		return err
	}
	command, err := disabledStoreServiceCommand(filepath.Join(s.parent, freshStoreService), stage)
	if err != nil {
		return err
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		return fmt.Errorf("open the local SCM for fresh Store registration: %w", err)
	}
	defer windows.CloseServiceHandle(manager)
	return runStoreSCMRollback(ctx, s.recheckServiceAbsenceLocked, checkLease, func() (ownedStoreService, error) {
		return createDisabledStoreService(manager, command)
	})
}

func disabledStoreServiceCommand(root string, stage *heldStoreStage) (string, error) {
	if stage == nil || stage.locks == nil || !filepath.IsAbs(root) ||
		!stringsEqualPath(root, stage.root) || strings.ContainsAny(root, "\"\x00\r\n") ||
		stage.architecture != runtime.GOARCH || (stage.architecture != "amd64" && stage.architecture != "arm64") {
		return "", errors.New("the original verified Store tree is not held at its installation path")
	}
	app := filepath.Join(root, "app")
	host := filepath.Join(app, "bin", "tokentimer-agent-host-"+stage.architecture+".exe")
	node := filepath.Join(app, "runtime", stage.architecture, "node.exe")
	entry := filepath.Join(app, "bin", "tokentimer-agent.js")
	if !stage.locks.ContainsFile(host) || !stage.locks.ContainsFile(node) || !stage.locks.ContainsFile(entry) {
		return "", errors.New("the exact Store service host, Node runtime and entrypoint are not held")
	}
	// This is a registration and immediate rollback only. It never writes the
	// environment or starts the service; the admitted runner owns that step.
	return fmt.Sprintf("\"%s\" --prepared-server-url \"%s\" \"%s\" \"%s\"", host, stage.origin, node, entry), nil
}

// runStoreSCMRollback synchronizes all SCM writes in the caller. Once a
// create begins, the caller must wait for it to settle, even after lease loss.
// A returned SCM handle is the only authority to delete the new generation.
func runStoreSCMRollback(ctx context.Context, absent func(context.Context) error, checkLease func() error, create func() (ownedStoreService, error)) error {
	if err := absent(ctx); err != nil {
		return err
	}
	if err := checkLease(); err != nil {
		return err
	}
	original, err := create()
	if original == nil {
		// Even an ambiguous RPC failure must never cause a name-based delete.
		return errors.Join(errors.New("Store registration returned no original service handle"), err, storeServiceRollbackReadback(absent))
	}

	observed := original.verifyDisabled()
	var deletion error
	if observed == nil {
		deletion = original.markForDeletion()
	}
	closed := original.close()
	// DeleteService marks for deletion. It is only terminal after closing
	// our original handle and reading absence in both reserved namespaces.
	readback := storeServiceRollbackReadback(absent)
	return errors.Join(err, observed, deletion, closed, readback, checkLease())
}

func storeServiceRollbackReadback(absent func(context.Context) error) error {
	cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return absent(cleanup)
}

type nativeOwnedStoreService struct {
	handle  windows.Handle
	command string
}

func createDisabledStoreService(manager windows.Handle, command string) (ownedStoreService, error) {
	name, err := windows.UTF16PtrFromString(freshStoreService)
	if err != nil {
		return nil, err
	}
	display, err := windows.UTF16PtrFromString(storeServiceDisplayName)
	if err != nil {
		return nil, err
	}
	image, err := windows.UTF16PtrFromString(command)
	if err != nil {
		return nil, err
	}
	original, err := windows.CreateService(manager, name, display,
		windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS|windows.DELETE,
		windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DISABLED, windows.SERVICE_ERROR_NORMAL,
		image, nil, nil, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create the disabled Store service: %w", err)
	}
	return &nativeOwnedStoreService{handle: original, command: command}, nil
}

func (service *nativeOwnedStoreService) verifyDisabled() error {
	original := mgr.Service{Handle: service.handle}
	cfg, err := original.Config()
	if err != nil {
		return fmt.Errorf("read configuration from original Store service handle: %w", err)
	}
	if cfg.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS || cfg.StartType != windows.SERVICE_DISABLED ||
		cfg.ErrorControl != windows.SERVICE_ERROR_NORMAL || cfg.BinaryPathName != service.command ||
		cfg.DisplayName != storeServiceDisplayName || cfg.DelayedAutoStart ||
		(!strings.EqualFold(cfg.ServiceStartName, "LocalSystem") && !strings.EqualFold(cfg.ServiceStartName, "NT AUTHORITY\\SYSTEM")) ||
		cfg.LoadOrderGroup != "" || len(cfg.Dependencies) != 0 {
		return errors.New("the original Store service configuration changed")
	}
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service.handle, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return fmt.Errorf("read status from original Store service handle: %w", err)
	}
	// SCM's stopped state does not provide an authoritative process ID.
	if status.CurrentState != windows.SERVICE_STOPPED {
		return errors.New("the original disabled Store service is not stopped")
	}
	return nil
}

func (service *nativeOwnedStoreService) markForDeletion() error {
	if err := windows.DeleteService(service.handle); err != nil {
		return fmt.Errorf("delete the original Store service: %w", err)
	}
	return nil
}

func (service *nativeOwnedStoreService) close() error {
	if err := windows.CloseServiceHandle(service.handle); err != nil {
		return fmt.Errorf("close the original Store service handle: %w", err)
	}
	return nil
}
