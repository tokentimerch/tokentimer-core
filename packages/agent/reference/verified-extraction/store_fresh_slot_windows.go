//go:build windows

package verifiedextraction

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
	"tokentimer-verified-extraction/bootstraplock"
)

const freshStoreService = "TokenTimerAgent"
const legacyStoreParent = "C:\\ProgramData"

// StoreFreshPreparationSlot retains the native read-side boundary for the
// bundled and legacy install locations and the reserved Windows services.
// Callers require a separate terminal check for writers before using an
// absence measurement to release protected execution intents.
type StoreFreshPreparationSlot struct {
	mu        sync.Mutex
	parent    string
	ancestors *bootstraplock.Locks
	legacy    windows.Handle
	manager   *mgr.Mgr
	services  registry.Key
}

// HoldStoreFreshPreparationSlot refuses an occupied slot before the reviewed
// supervisor can start preparation. It opens only query/read handles.
func HoldStoreFreshPreparationSlot(ctx context.Context) (_ *StoreFreshPreparationSlot, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parent, err := nativeProgramFiles()
	if err != nil {
		return nil, err
	}
	trustedInstaller, _, _, err := windows.LookupSID("", "NT SERVICE\\TrustedInstaller")
	if err != nil {
		return nil, fmt.Errorf("TrustedInstaller SID unavailable: %w", err)
	}
	trusted := map[string]bool{"S-1-5-18": true, "S-1-5-32-544": true, trustedInstaller.String(): true}
	ancestors, err := bootstraplock.LockAncestors(parent, bootstraplock.Policy{Owners: trusted, Writers: trusted})
	if err != nil {
		return nil, fmt.Errorf("hold the original Program Files namespace: %w", err)
	}
	slot := &StoreFreshPreparationSlot{parent: parent, ancestors: ancestors}
	defer func() {
		if err != nil {
			slot.Close()
		}
	}()
	slot.legacy, err = holdFreshStoreParent(legacyStoreParent)
	if err != nil {
		return nil, fmt.Errorf("hold the original legacy installation namespace: %w", err)
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, fmt.Errorf("open the original SCM for query: %w", err)
	}
	slot.manager = &mgr.Mgr{Handle: manager}
	slot.services, err = registry.OpenKey(registry.LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, fmt.Errorf("open the original service registry parent for query: %w", err)
	}
	if err := slot.RecheckAbsence(ctx); err != nil {
		return nil, err
	}
	return slot, nil
}

func holdFreshStoreParent(parent string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return 0, err
	}
	handle, err := windows.CreateFile(path, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	var identity windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &identity); err != nil {
		windows.CloseHandle(handle)
		return 0, err
	}
	if identity.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
		windows.CloseHandle(handle)
		return 0, errors.New("the legacy parent is not a regular directory")
	}
	return handle, nil
}

func requireFreshStorePathAbsent(parent string) error {
	return requireFreshStorePathAbsentInParent(parent, freshStoreService)
}

func requireFreshStorePathAbsentInParent(parent, name string) error {
	leaf, err := windows.UTF16PtrFromString(filepath.Join(parent, name))
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(leaf, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the native install slot is unreadable: %w", err)
	}
	windows.CloseHandle(handle)
	return errors.New("an entry occupies the native install slot")
}

func reservedFreshStoreService(names []string) bool {
	for _, name := range names {
		lower := strings.ToLower(name)
		if lower == "tokentimeragent" || strings.HasPrefix(lower, "tokentimeragent-") {
			return true
		}
	}
	return false
}

// RecheckAbsence reopens the same OS namespaces. Marked-for-delete, denied,
// links, and any remaining service generation all fail the observation.
func (s *StoreFreshPreparationSlot) RecheckAbsence(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recheckAbsenceLocked(ctx)
}

func (s *StoreFreshPreparationSlot) recheckAbsenceLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ancestors == nil || s.legacy == 0 || s.manager == nil || s.services == 0 {
		return errors.New("the original Store preparation slot is closed")
	}
	for _, parent := range []string{s.parent, legacyStoreParent} {
		if err := requireFreshStorePathAbsent(parent); err != nil {
			return err
		}
	}
	return s.recheckServiceAbsenceLocked(ctx)
}

// Requires the original slot mutex and its retained SCM and registry handles.
func (s *StoreFreshPreparationSlot) recheckServiceAbsenceLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(freshStoreService)
	if err != nil {
		return err
	}
	original, err := windows.OpenService(s.manager.Handle, name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
	if err == nil {
		windows.CloseServiceHandle(original)
		return errors.New("the Store service remains present")
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return fmt.Errorf("Store SCM absence is unverified: %w", err)
	}
	names, err := s.manager.ListServices()
	if err != nil || reservedFreshStoreService(names) {
		return errors.New("the reserved Store SCM namespace is not proven empty")
	}
	names, err = s.services.ReadSubKeyNames(-1)
	if err != nil || reservedFreshStoreService(names) {
		return errors.New("the reserved Store service registry namespace is not proven empty")
	}
	return ctx.Err()
}

func (s *StoreFreshPreparationSlot) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.services != 0 {
		s.services.Close()
		s.services = 0
	}
	if s.manager != nil {
		s.manager.Disconnect()
		s.manager = nil
	}
	if s.legacy != 0 {
		windows.CloseHandle(s.legacy)
		s.legacy = 0
	}
	if s.ancestors != nil {
		s.ancestors.Close()
		s.ancestors = nil
	}
}
