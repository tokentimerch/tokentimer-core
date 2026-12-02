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
	for _, proc := range []*windows.LazyProc{openProvider, openKey, free} {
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
	for {
		var request struct {
			Nonce string `json:"nonce"`
		}
		if err := readFrame(reader, &request); err != nil {
			if errors.Is(err, io.EOF) && time.Now().Before(deadline) {
				return nil
			}
			return err
		}
		if !time.Now().Before(deadline) || !cngCutNonce.MatchString(request.Nonce) || seen[request.Nonce] || len(seen) >= 2048 {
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
