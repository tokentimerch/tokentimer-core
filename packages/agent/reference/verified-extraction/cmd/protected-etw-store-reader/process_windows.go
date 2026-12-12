//go:build windows && !etwprotocol

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func filetimeDecimal(value windows.Filetime) string {
	ticks := uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
	return decimal(ticks)
}

func filetimeHex(value windows.Filetime) string {
	ticks := uint64(value.HighDateTime)<<32 | uint64(value.LowDateTime)
	return hexFixed(ticks)
}

func decimal(value uint64) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for value > 0 {
		i--
		digits[i] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[i:])
}

func hexFixed(value uint64) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 16)
	for i := 15; i >= 0; i-- {
		out[i] = digits[value&0xf]
		value >>= 4
	}
	return string(out)
}

type windowsProcesses struct{}

func (windowsProcesses) Inspect(pid int) (processView, error) {
	if pid <= 0 {
		return processView{}, errors.New("process id required")
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return processView{}, err
	}
	defer windows.CloseHandle(handle)
	var created, exited, kernel, user windows.Filetime
	if err = windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		return processView{}, err
	}
	image, err := processImage(handle)
	if err != nil {
		return processView{}, err
	}
	sum, err := hashFile(image)
	if err != nil {
		return processView{}, err
	}
	sid, err := processSID(handle)
	if err != nil {
		return processView{}, err
	}
	parent, err := parentPID(uint32(pid))
	if err != nil {
		return processView{}, err
	}
	return processView{PID: pid, CreatedFiletime: filetimeDecimal(created), FiletimeHex: filetimeHex(created), SID: sid, ImageSHA256: sum, ParentPID: parent, Image: image}, nil
}

type heldProcess struct{ handle windows.Handle }

func (windowsProcesses) Hold(pid int) (processHold, error) {
	if pid <= 0 {
		return nil, errors.New("process id required")
	}
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	return &heldProcess{handle: handle}, nil
}

func (held *heldProcess) Close() {
	if held.handle != 0 {
		windows.CloseHandle(held.handle)
		held.handle = 0
	}
}

func (held *heldProcess) Identity() (processView, error) {
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(held.handle, &created, &exited, &kernel, &user); err != nil {
		return processView{}, err
	}
	image, err := processImage(held.handle)
	if err != nil {
		return processView{}, err
	}
	sum, err := hashFile(image)
	if err != nil {
		return processView{}, err
	}
	sid, err := processSID(held.handle)
	if err != nil {
		return processView{}, err
	}
	rawPID, err := windows.GetProcessId(held.handle)
	if err != nil || rawPID == 0 {
		return processView{}, errors.New("process id required")
	}
	pid := int(rawPID)
	if err != nil {
		return processView{}, err
	}
	parent, err := parentPID(uint32(pid))
	if err != nil {
		return processView{}, err
	}
	return processView{PID: pid, CreatedFiletime: filetimeDecimal(created), FiletimeHex: filetimeHex(created), SID: sid, ImageSHA256: sum, ParentPID: parent, Image: image}, nil
}

func (held *heldProcess) Wait(ctx context.Context) (string, error) {
	defer held.Close()
	handle := held.handle
	var err error
	done := make(chan error, 1)
	go func() {
		status, waitErr := windows.WaitForSingleObject(handle, windows.INFINITE)
		if waitErr != nil {
			done <- waitErr
			return
		}
		if status != windows.WAIT_OBJECT_0 {
			done <- errors.New("process wait failed")
			return
		}
		done <- nil
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case err = <-done:
		if err != nil {
			return "", err
		}
	}
	var created, exited, kernel, user windows.Filetime
	if err = windows.GetProcessTimes(handle, &created, &exited, &kernel, &user); err != nil {
		return "", err
	}
	stamp := filetimeHex(exited)
	if stamp[0] > '7' {
		return "", errors.New("process exit filetime is outside the original range")
	}
	return stamp, nil
}

func processImage(handle windows.Handle) (string, error) {
	size := uint32(syscall.MAX_PATH)
	buf := make([]uint16, size)
	err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

func processSID(handle windows.Handle) (string, error) {
	var token windows.Token
	err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token)
	if err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

func parentPID(pid uint32) (int, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return 0, err
	}
	for {
		if entry.ProcessID == pid {
			return int(entry.ParentProcessID), nil
		}
		if err = windows.Process32Next(snap, &entry); err != nil {
			return 0, err
		}
	}
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	sum := sha256.New()
	if _, err = io.Copy(sum, file); err != nil {
		return "", err
	}
	return hexEncode(sum.Sum(nil)), nil
}

func currentProcess() (processView, error) {
	return windowsProcesses{}.Inspect(os.Getpid())
}

func findProcessByImage(suffix string) (processView, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return processView{}, err
	}
	defer windows.CloseHandle(snap)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err = windows.Process32First(snap, &entry); err != nil {
		return processView{}, err
	}
	needle := strings.ToLower(suffix)
	for {
		name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if name == needle {
			return windowsProcesses{}.Inspect(int(entry.ProcessID))
		}
		if err = windows.Process32Next(snap, &entry); err != nil {
			return processView{}, err
		}
	}
}
