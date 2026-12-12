//go:build windows

package verifiedextraction

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"tokentimer-verified-extraction/bootstraplock"
)

// storeStageTransfer owns the original staged directory from before activation
// until verified restoration or retained quarantine. Both parents must be held
// by the caller. The move is same-volume and may never overwrite a path.
type storeStageTransfer struct {
	handle windows.Handle
	source string
	target string
}

func openStoreStageTransfer(source, target, expectedIdentity string, policy bootstraplock.Policy) (_ *storeStageTransfer, err error) {
	if !filepath.IsAbs(source) || !filepath.IsAbs(target) || stringsEqualPath(source, target) ||
		!strings.EqualFold(filepath.VolumeName(source), filepath.VolumeName(target)) {
		return nil, errors.New("invalid same-volume Store activation paths")
	}
	path, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("hold the original staged directory: %w", err)
	}
	defer func() {
		if err != nil {
			windows.CloseHandle(handle)
		}
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY ||
		info.FileIndexHigh == 0 && info.FileIndexLow == 0 ||
		fmt.Sprintf("%d:%d", info.VolumeSerialNumber, uint64(info.FileIndexHigh)<<32|uint64(info.FileIndexLow)) != expectedIdentity {
		return nil, errors.New("the held directory differs from the read-back Store stage")
	}
	if err := policy.ValidateHandle(syscall.Handle(handle), false); err != nil {
		return nil, fmt.Errorf("the original Store stage ACL changed: %w", err)
	}
	var fileSystem [16]uint16
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, nil, &fileSystem[0], uint32(len(fileSystem))); err != nil ||
		windows.UTF16ToString(fileSystem[:]) != "NTFS" {
		return nil, errors.New("the Store stage is not on a measured NTFS volume")
	}
	return &storeStageTransfer{handle: handle, source: source, target: target}, nil
}

func (t *storeStageTransfer) activate() error { return renameOpenFile(t.handle, t.target) }
func (t *storeStageTransfer) restore() error  { return renameOpenFile(t.handle, t.source) }

func (t *storeStageTransfer) close() error {
	return windows.CloseHandle(t.handle)
}
