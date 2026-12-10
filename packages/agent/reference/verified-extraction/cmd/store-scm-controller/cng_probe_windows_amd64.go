//go:build reviewedrecoveryexperiment && storequalificationcontrol

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const machineKeyOpen = 0x20 | 0x40 // NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG
const missingKeyset = 0x80090016

var cngStartupNonce = regexp.MustCompile("^[a-f0-9]{32}$")
var cngCutNonce = regexp.MustCompile("^[a-f0-9]{64}$")

func openMachineProbe(input io.ReadCloser, output io.Writer) error {
	if os.Getenv("CERTOPS_ADCS_DISPOSABLE_LAB") != "1" {
		return errors.New("disposable Store member required")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || user.User.Sid == nil || !user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return errors.New("original LocalSystem probe identity required")
	}
	reader := bufio.NewScanner(input)
	reader.Buffer(make([]byte, 512), 2048)
	var selection struct {
		StartupNonce  string `json:"startupNonce"`
		ExpiresUnixMs int64  `json:"expiresUnixMs"`
	}
	if err := readFrame(reader, &selection); err != nil {
		return err
	}
	remaining := time.Until(time.UnixMilli(selection.ExpiresUnixMs))
	if !cngStartupNonce.MatchString(selection.StartupNonce) || remaining <= 0 || remaining > 4*time.Hour {
		return errors.New("original probe lease required")
	}
	deadline := time.Now().Add(remaining)
	timer := time.AfterFunc(remaining, func() { _ = input.Close() })
	defer timer.Stop()

	ncrypt := windows.NewLazySystemDLL("ncrypt.dll")
	openProvider := ncrypt.NewProc("NCryptOpenStorageProvider")
	openKey := ncrypt.NewProc("NCryptOpenKey")
	free := ncrypt.NewProc("NCryptFreeObject")
	create := ncrypt.NewProc("NCryptCreatePersistedKey")
	finalize := ncrypt.NewProc("NCryptFinalizeKey")
	remove := ncrypt.NewProc("NCryptDeleteKey")
	for _, proc := range []*windows.LazyProc{openProvider, openKey, free, create, finalize, remove} {
		if err := proc.Find(); err != nil {
			return err
		}
	}
	providerName := windows.StringToUTF16Ptr("Microsoft Software Key Storage Provider")
	var provider uintptr
	status, _, _ := openProvider.Call(uintptr(unsafe.Pointer(&provider)), uintptr(unsafe.Pointer(providerName)), 0)
	if uint32(status) != 0 || provider == 0 {
		return fmt.Errorf("machine Software KSP unavailable: %08x", uint32(status))
	}
	defer free.Call(provider)

	writer := json.NewEncoder(output)
	if err := writer.Encode(map[string]any{"type": "ready", "pid": os.Getpid()}); err != nil {
		return err
	}
	seen := make(map[string]bool)
	started := false
	for {
		var request struct {
			Nonce   string `json:"nonce"`
			Startup bool   `json:"startup,omitempty"`
		}
		if err := readFrame(reader, &request); err != nil {
			if errors.Is(err, io.EOF) && time.Now().Before(deadline) {
				return nil
			}
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("original machine CNG probe lease expired")
		}
		if request.Startup {
			if started || request.Nonce != selection.StartupNonce {
				return errors.New("original one-time machine audit startup nonce required")
			}
			started = true
			name := "tokentimer-audit-calibration-" + selection.StartupNonce
			if err := exerciseMachineAuditStartup(provider, name, openKey, free, create, finalize, remove); err != nil {
				return err
			}
			if err := writer.Encode(map[string]string{"type": "startup-exercised", "nonce": request.Nonce, "keyName": name}); err != nil {
				return err
			}
			continue
		}
		if !cngCutNonce.MatchString(request.Nonce) || seen[request.Nonce] || len(seen) >= 2048 {
			return errors.New("fresh bounded machine probe nonce required")
		}
		seen[request.Nonce] = true
		name := "tokentimer-audit-calibration-" + selection.StartupNonce + "-" + request.Nonce
		var key uintptr
		keyName := windows.StringToUTF16Ptr(name)
		status, _, _ := openKey.Call(provider, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(keyName)), 0, machineKeyOpen)
		if key != 0 {
			free.Call(key)
			return errors.New("the named calibration probe resolved an existing key")
		}
		if uint32(status) != missingKeyset || !time.Now().Before(deadline) {
			return fmt.Errorf("the named machine Open did not prove absence: %08x", uint32(status))
		}
		if err := writer.Encode(map[string]string{"type": "opened-absent", "nonce": request.Nonce, "keyName": name}); err != nil {
			return err
		}
	}
}

// Exercise exactly one temporary machine key before the service starts. The
// audit readers independently verify the resulting named Open and Create.
func exerciseMachineAuditStartup(provider uintptr, name string, open, free, create, finalize, remove *windows.LazyProc) (err error) {
	keyName := windows.StringToUTF16Ptr(name)
	var key uintptr
	status, _, _ := open.Call(provider, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(keyName)), 0, machineKeyOpen)
	if key != 0 {
		free.Call(key)
		return errors.New("the original calibration startup key already exists")
	}
	if uint32(status) != missingKeyset {
		return fmt.Errorf("startup key absence is unproven: %08x", uint32(status))
	}
	algorithm := windows.StringToUTF16Ptr("ECDSA_P256")
	status, _, _ = create.Call(provider, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(algorithm)),
		uintptr(unsafe.Pointer(keyName)), 0, machineKeyOpen)
	if uint32(status) != 0 || key == 0 {
		return fmt.Errorf("temporary startup key could not be created: %08x", uint32(status))
	}
	defer func() {
		status, _, _ := remove.Call(key, 0)
		if uint32(status) != 0 {
			free.Call(key)
			err = errors.Join(err, fmt.Errorf("temporary startup key cleanup is unproven: %08x", uint32(status)))
		}
	}()
	status, _, _ = finalize.Call(key, 0x40)
	if uint32(status) != 0 {
		return fmt.Errorf("temporary startup key could not be finalized: %08x", uint32(status))
	}
	return nil
}
