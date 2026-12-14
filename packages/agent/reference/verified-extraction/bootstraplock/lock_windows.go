//go:build windows

// Package bootstraplock provides experimental NTFS path locks.
// Authentication and ACL validation are required independently.
package bootstraplock

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	fileReadAttributes    = 0x80
	fileReadData          = 0x01
	readControl           = 0x00020000
	fileShareRead         = 1
	fileShareWrite        = 2
	fileShareDelete       = 4
	openExisting          = 3
	flagOpenReparsePoint  = 0x00200000
	flagBackupSemantics   = 0x02000000
	attributeReparsePoint = 0x400
	attributeDirectory    = 0x10
)

type Locks struct {
	handles []syscall.Handle
	files   map[string]bool
}

// LockAncestors holds each component, including the requested directory, against
// replacement while checking the security descriptor on the opened handle.
// The supplied policy must originate outside the untrusted package.
func LockAncestors(root string, policy Policy) (_ *Locks, err error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("path must be absolute")
	}
	root = filepath.Clean(root)
	l := &Locks{files: make(map[string]bool)}
	defer func() {
		if err != nil {
			l.Close()
		}
	}()
	var ancestors []string
	for p := root; ; p = filepath.Dir(p) {
		ancestors = append(ancestors, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		// The final directory contains newly created protected stages and must
		// exclude untrusted child creation, unlike its higher ancestors.
		ancestor := i != 0
		if err = l.open(ancestors[i], true, func(h syscall.Handle) error { return policy.ValidateHandle(h, ancestor) }); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func (l *Locks) Close() {
	for i := len(l.handles) - 1; i >= 0; i-- {
		_ = syscall.CloseHandle(l.handles[i])
	}
	l.handles = nil
}

// ContainsFile reports whether the path is held by this lock set. The owner
// must serialize the check with Close.
func (l *Locks) ContainsFile(path string) bool {
	return l != nil && len(l.handles) != 0 && l.files[strings.ToLower(filepath.Clean(path))]
}

func (l *Locks) open(name string, directory bool, validate func(syscall.Handle) error) error {
	return l.openShared(name, directory, false, validate)
}

func (l *Locks) openShared(name string, directory, shareDelete bool, validate func(syscall.Handle) error) error {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	share := uint32(fileShareRead)
	if directory {
		share |= fileShareWrite
	}
	if shareDelete {
		share |= fileShareDelete
	}
	access := uint32(fileReadAttributes | fileReadData)
	if validate != nil {
		access |= readControl
	}
	h, err := syscall.CreateFile(p, access, share, nil, openExisting, flagOpenReparsePoint|flagBackupSemantics, 0)
	if err != nil {
		return fmt.Errorf("lock %s: %w", name, err)
	}
	var info syscall.ByHandleFileInformation
	if err = syscall.GetFileInformationByHandle(h, &info); err != nil {
		_ = syscall.CloseHandle(h)
		return err
	}
	if info.FileAttributes&attributeReparsePoint != 0 {
		_ = syscall.CloseHandle(h)
		return fmt.Errorf("reparse point refused: %s", name)
	}
	if (info.FileAttributes&attributeDirectory != 0) != directory {
		_ = syscall.CloseHandle(h)
		return fmt.Errorf("unexpected file type: %s", name)
	}
	if validate != nil {
		if err = validate(h); err != nil {
			_ = syscall.CloseHandle(h)
			return fmt.Errorf("security descriptor %s: %w", name, err)
		}
	}
	l.handles = append(l.handles, h)
	if !directory {
		l.files[strings.ToLower(filepath.Clean(name))] = true
	}
	return nil
}

// LockTree holds each ancestor and every currently enumerated bundle entry
// without FILE_SHARE_DELETE. Files are also opened without FILE_SHARE_WRITE.
// The caller must independently authenticate the helper and payload and
// establish that all directories are protected against untrusted creation,
// ACL changes and writes. Enumeration is not an authenticated inventory.
// LockProtectedTree verifies owner and DACL on the actual locked handles.
// It does not authenticate the caller, helper, or bundle; a trusted launcher
// must authenticate and extract the payload before calling it.
func LockProtectedTree(root string, policy Policy) (*Locks, error) {
	return lockTree(root, &policy)
}

// LockProtectedTreeWithOriginalRoot permits an additional reader of the
// original root while the owner holds a DELETE-capable handle denying delete
// sharing. The supplied handle remains owned by the caller and must outlive
// the returned locks. Only the extra root reader shares delete access.
func LockProtectedTreeWithOriginalRoot(root string, policy Policy, original syscall.Handle) (*Locks, error) {
	if original == 0 || original == syscall.InvalidHandle {
		return nil, fmt.Errorf("original tree root is unavailable")
	}
	return lockTreeWithOriginalRoot(root, &policy, original)
}

func lockTree(root string, policy *Policy) (*Locks, error) {
	return lockTreeWithOriginalRoot(root, policy, 0)
}

func lockTreeWithOriginalRoot(root string, policy *Policy, original syscall.Handle) (_ *Locks, err error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("bundle path must be absolute")
	}
	root = filepath.Clean(root)
	l := &Locks{files: make(map[string]bool)}
	defer func() {
		if err != nil {
			l.Close()
		}
	}()
	var ancestors []string
	for p := root; ; p = filepath.Dir(p) {
		ancestors = append(ancestors, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
	}
	for i := len(ancestors) - 1; i >= 0; i-- {
		if i == 0 && original != 0 {
			if err = l.openShared(ancestors[i], true, true, func(h syscall.Handle) error {
				var a, b syscall.ByHandleFileInformation
				if syscall.GetFileInformationByHandle(original, &a) != nil || syscall.GetFileInformationByHandle(h, &b) != nil ||
					a.VolumeSerialNumber != b.VolumeSerialNumber || a.FileIndexHigh != b.FileIndexHigh || a.FileIndexLow != b.FileIndexLow {
					return fmt.Errorf("the root differs from the original held directory")
				}
				return policy.ValidateHandle(h, false)
			}); err != nil {
				return nil, err
			}
			continue
		}
		var validate func(syscall.Handle) error
		if policy != nil {
			ancestor := i != 0
			validate = func(h syscall.Handle) error { return policy.ValidateHandle(h, ancestor) }
		}
		if err = l.open(ancestors[i], true, validate); err != nil {
			return nil, err
		}
	}
	lockEntry := func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.EqualFold(name, root) {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("link refused: %s", name)
		}
		var validate func(syscall.Handle) error
		if policy != nil {
			validate = func(h syscall.Handle) error { return policy.ValidateHandle(h, false) }
		}
		return l.open(name, d.IsDir(), validate)
	}
	if original == 0 {
		if err = filepath.WalkDir(root, lockEntry); err != nil {
			return nil, err
		}
		return l, nil
	}

	// The usual path-based directory reader does not share DELETE. Read
	// the retained root itself, then walk each protected child path.
	children, err := readOriginalRoot(root, original)
	if err != nil {
		return nil, err
	}
	for _, child := range children {
		if err = filepath.WalkDir(filepath.Join(root, child.Name()), lockEntry); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func readOriginalRoot(root string, original syscall.Handle) ([]os.DirEntry, error) {
	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var duplicate syscall.Handle
	if err := syscall.DuplicateHandle(proc, original, proc, &duplicate, 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(duplicate), root)
	if file == nil {
		syscall.CloseHandle(duplicate)
		return nil, fmt.Errorf("read the original held root")
	}
	defer file.Close()
	return file.ReadDir(-1)
}
