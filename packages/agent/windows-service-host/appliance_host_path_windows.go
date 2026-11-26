//go:build windows

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func approvedApplianceInstallRoot(executable, programFiles, architecture string) (string, bool) {
	volume := filepath.VolumeName(executable)
	if filepath.Clean(executable) != executable || !filepath.IsAbs(executable) || len(volume) != 2 ||
		volume[1] != ':' || architecture != "amd64" && architecture != "arm64" {
		return "", false
	}
	for _, root := range []string{`C:\ProgramData\TokenTimerAgent`, filepath.Join(programFiles, "TokenTimerAgent")} {
		if strings.EqualFold(executable, filepath.Join(root, "app", "bin", "tokentimer-agent-host-"+architecture+".exe")) {
			return root, true
		}
	}
	return "", false
}

func protectedApplianceHostACL(handle windows.Handle, trusted map[string]bool, mask uint32, protectedRoot bool) bool {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.IsValid() || !trusted[owner.String()] {
		return false
	}
	flags, _, err := sd.Control()
	if err != nil || protectedRoot && flags&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(dacl, i, &ace) != nil || ace == nil || ace.Header.AceSize < 16 {
			return false
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || uint32(ace.Mask)&mask == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() || !trusted[sid.String()] {
			return false
		}
	}
	return true
}

func matchesApplianceHostPath(handle windows.Handle, expected string, directory bool) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(handle, &info) != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory || !directory && info.NumberOfLinks != 1 {
		return false
	}
	buf := make([]uint16, 32768)
	length, err := windows.GetFinalPathNameByHandle(handle, &buf[0], uint32(len(buf)), 0)
	return err == nil && length > 0 && length < uint32(len(buf)) &&
		strings.EqualFold(windows.UTF16ToString(buf[:length]), `\\?\`+expected)
}

func openApplianceHostComponent(component string, directory bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(`\\?\` + component)
	if err != nil {
		return 0, err
	}
	share := uint32(windows.FILE_SHARE_READ)
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.GENERIC_READ)
	if directory {
		share |= windows.FILE_SHARE_WRITE
		access = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES | windows.FILE_TRAVERSE
	}
	// Opening only metadata would not reserve read/delete sharing.
	return windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// Hold every component without FILE_SHARE_DELETE through the ledger request.
// A protected package and verified installation root are the trust anchor.
func attestInstalledApplianceHost() (func(), error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, applianceLedgerUnavailable
	}
	programFiles, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return nil, applianceLedgerUnavailable
	}
	root, ok := approvedApplianceInstallRoot(executable, programFiles, runtime.GOARCH)
	if !ok {
		return nil, applianceLedgerUnavailable
	}
	var components []string
	for current := executable; ; current = filepath.Dir(current) {
		components = append(components, current)
		if current == filepath.Dir(current) {
			break
		}
	}
	slices.Reverse(components)
	trusted := installedLedgerPrincipals()
	handles := make([]windows.Handle, 0, len(components))
	release := func() {
		for i := len(handles) - 1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}
	atPackage := false
	for i, component := range components {
		isRoot := strings.EqualFold(component, root)
		atPackage = atPackage || isRoot
		directory := i != len(components)-1
		handle, err := openApplianceHostComponent(component, directory)
		if err != nil {
			release()
			return nil, applianceLedgerUnavailable
		}
		handles = append(handles, handle)
		mask := uint32(0x500d0040) // ancestor deletion and ACL/owner changes
		if atPackage {
			mask = 0x500d0156 // package mutations, including write attributes or file contents
		}
		if !matchesApplianceHostPath(handle, component, directory) || !protectedApplianceHostACL(handle, trusted, mask, isRoot) {
			release()
			return nil, applianceLedgerUnavailable
		}
	}
	return release, nil
}
