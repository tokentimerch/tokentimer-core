//go:build windows && reviewedrecoveryexperiment

package verifiedextraction

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	storeCNGMachineKey = 0x20
	storeCNGSilent     = 0x40
	storeCNGKeySpec    = 0xffffffff
	storeCNGPublicInfo = 8 // X509_PUBLIC_KEY_INFO
	storeCNGX509       = 1 // X509_ASN_ENCODING
)

var (
	storeCNGDLL      = windows.NewLazySystemDLL("ncrypt.dll")
	storeCNGCrypt32  = windows.NewLazySystemDLL("crypt32.dll")
	storeCNGOpen     = storeCNGDLL.NewProc("NCryptOpenStorageProvider")
	storeCNGCreate   = storeCNGDLL.NewProc("NCryptCreatePersistedKey")
	storeCNGSet      = storeCNGDLL.NewProc("NCryptSetProperty")
	storeCNGFinalize = storeCNGDLL.NewProc("NCryptFinalizeKey")
	storeCNGFree     = storeCNGDLL.NewProc("NCryptFreeObject")
	storeCNGDelete   = storeCNGDLL.NewProc("NCryptDeleteKey")
	storeCNGExport   = storeCNGCrypt32.NewProc("CryptExportPublicKeyInfo")
	storeCNGEncode   = storeCNGCrypt32.NewProc("CryptEncodeObjectEx")
)

// ProduceStoreNamedCNGCalls runs in the original authorized key-generating
// process. buildCSR creates a signed PKCS#10 using the exact existing named key.
// The runner independently binds the process image, CSR and audit to the lease.
func ProduceStoreNamedCNGCalls(ctx context.Context, scope StoreNamedCNGGenerationScope, rsaBits uint32,
	callKey ed25519.PublicKey, buildCSR, signCalls func(context.Context, []byte) ([]byte, error),
) (StoreNamedCNGGenerationScope, []byte, []byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var birth, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &birth, &exit, &kernel, &user); err != nil {
		return scope, nil, nil, err
	}
	expiry := time.UnixMilli(scope.Binding.ExpiresUnixMs)
	after, afterErr := strconv.ParseUint(scope.AfterRecordID, 10, 64)
	if remaining := time.Until(expiry); remaining <= 0 || remaining > 4*time.Hour ||
		scope.Caller.PID != windows.GetCurrentProcessId() || scope.Caller.CreatedTime != formatStoreCNGFileTime(birth) ||
		!digest.MatchString(scope.Binding.ArchiveSHA256) || !digest.MatchString(scope.Binding.CollectorSHA256) ||
		!digest.MatchString(scope.Binding.PreparationSHA256) || !storeID.MatchString(scope.Binding.ObservationRunID) ||
		!storeID.MatchString(scope.Binding.CaptureID) || !storeNamedCNGComputer.MatchString(scope.Computer) ||
		!storeNamedCNGLogon.MatchString(scope.LogonID) || afterErr != nil || after == 0 ||
		strconv.FormatUint(after, 10) != scope.AfterRecordID ||
		!digest.MatchString(scope.CallerImage) || !digest.MatchString(scope.Challenge) ||
		!digest.MatchString(scope.PreviousSHA) || !storeID.MatchString(scope.LifetimeID) || scope.Sequence == 0 ||
		scope.CSRKeySHA != "" || len(callKey) != ed25519.PublicKeySize || buildCSR == nil || signCalls == nil {
		return scope, nil, nil, errors.New("original named CNG caller and live scope required")
	}
	if err := requireStoreCNGCallerToken(scope.LogonID); err != nil {
		return scope, nil, nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	var raw, signature []byte
	observedScope := scope
	err := withStoreNamedCNGKey(ctx, scope.ContainerName, scope.Algorithm, rsaBits, true, func(calls storeNamedCNGCalls) error {
		csrBytes, err := buildCSR(ctx, bytes.Clone(calls.PublicDER))
		if err != nil {
			return err
		}
		if len(csrBytes) > 32<<10 {
			return errors.New("named CNG CSR exceeds its allowed size")
		}
		csr, err := x509.ParseCertificateRequest(csrBytes)
		if err != nil || csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubjectPublicKeyInfo, calls.PublicDER) {
			return errors.New("the CSR does not prove possession of the observed named CNG key")
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		publicSHA := sha256.Sum256(calls.PublicDER)
		observedScope.CSRKeySHA = hex.EncodeToString(publicSHA[:])
		calls.Scope = observedScope
		calls.Schema = "certops-adcs-store-named-cng-calls-v1"
		raw, err = json.Marshal(calls)
		if err != nil {
			return err
		}
		signature, err = signCalls(ctx, bytes.Clone(raw))
		if err != nil || !ed25519.Verify(callKey, raw, signature) {
			return errors.New("original named CNG call signer failed")
		}
		return ctx.Err()
	})
	if err != nil {
		return scope, nil, nil, err
	}
	return observedScope, raw, signature, nil
}

func requireStoreCNGCallerToken(logonID string) error {
	var thread windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &thread)
	if err == nil {
		thread.Close()
	}
	if !errors.Is(err, windows.ERROR_NO_TOKEN) {
		return errors.New("original named CNG caller may not impersonate another token")
	}
	token := windows.GetCurrentProcessToken()
	account, err := token.GetTokenUser()
	if err != nil || account == nil || account.User.Sid == nil || account.User.Sid.String() != storeCNGSystemSID {
		return errors.New("original machine CNG caller must run as LocalSystem")
	}
	// TOKEN_STATISTICS starts with TokenId and AuthenticationId, both LUIDs.
	var statistics [128]byte
	var size uint32
	err = windows.GetTokenInformation(token, windows.TokenStatistics, &statistics[0], uint32(len(statistics)), &size)
	if err != nil || size < 16 || fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(statistics[8:16])) != logonID {
		return errors.New("original named CNG caller logon differs")
	}
	return nil
}

// machine keeps the original key for enrollment and established journal cleanup.
// The current-user path is solely for disposable native tests.
func withStoreNamedCNGKey(ctx context.Context, name, algorithm string, rsaBits uint32, machine bool,
	complete func(storeNamedCNGCalls) error,
) (err error) {
	if !storeNamedCNGContainer.MatchString(name) || !validStoreNamedCNGAlgorithm(algorithm, rsaBits) {
		return errors.New("invalid named CNG key parameters")
	}
	if err = windows.LoadGetSystemTimePreciseAsFileTime(); err != nil {
		return err
	}
	var handleMaterial [40]byte
	if _, err = rand.Read(handleMaterial[:32]); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	var provider, key uintptr
	status, _, _ := storeCNGOpen.Call(uintptr(unsafe.Pointer(&provider)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(storeCNGSoftwareProvider))), 0)
	if err = storeCNGError("NCryptOpenStorageProvider", status); err != nil {
		return err
	}
	defer storeCNGFree.Call(provider)
	flags := uint32(storeCNGSilent)
	if machine {
		flags |= storeCNGMachineKey
	}
	created := storeNamedCNGCall{API: "NCryptCreatePersistedKey", Started: storeCNGNow()}
	status, _, _ = storeCNGCreate.Call(provider, uintptr(unsafe.Pointer(&key)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(algorithm))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))), 0, uintptr(flags))
	created.Completed, created.Status = storeCNGNow(), fmt.Sprintf("%08x", uint32(status))
	if err = storeCNGError(created.API, status); err != nil {
		return err
	}
	finalized := false
	handoff := false
	defer func() {
		if finalized && (!machine || !handoff) {
			status, _, _ := storeCNGDelete.Call(key, 0)
			if status == 0 {
				return // NCryptDeleteKey released the handle.
			}
			err = errors.Join(err, storeCNGError("NCryptDeleteKey", status))
		}
		storeCNGFree.Call(key)
	}()
	if rsaBits != 0 {
		if err = setStoreCNGNumber(key, "Length", rsaBits); err != nil {
			return err
		}
	}
	if err = setStoreCNGNumber(key, "Export Policy", 0); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	binary.LittleEndian.PutUint64(handleMaterial[32:], uint64(key))
	handleSHA := sha256.Sum256(handleMaterial[:])
	created.HandleSHA = hex.EncodeToString(handleSHA[:])
	final := storeNamedCNGCall{API: "NCryptFinalizeKey", HandleSHA: created.HandleSHA, Started: storeCNGNow()}
	status, _, _ = storeCNGFinalize.Call(key, storeCNGSilent)
	final.Completed, final.Status = storeCNGNow(), fmt.Sprintf("%08x", uint32(status))
	if err = storeCNGError(final.API, status); err != nil {
		return err
	}
	finalized = true
	publicDER, err := storeCNGPublicDER(key)
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	handoff = true
	return complete(storeNamedCNGCalls{Create: created, Finalize: final, Flags: flags, PublicDER: publicDER})
}

func validStoreNamedCNGAlgorithm(algorithm string, rsaBits uint32) bool {
	if algorithm == "RSA" {
		return rsaBits == 2048 || rsaBits == 3072 || rsaBits == 4096
	}
	return rsaBits == 0 && (algorithm == "ECDSA_P256" || algorithm == "ECDSA_P384")
}

func setStoreCNGNumber(handle uintptr, property string, value uint32) error {
	status, _, _ := storeCNGSet.Call(handle, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(property))),
		uintptr(unsafe.Pointer(&value)), unsafe.Sizeof(value), 0)
	return storeCNGError("NCryptSetProperty", status)
}

func storeCNGPublicDER(handle uintptr) ([]byte, error) {
	const maxBytes = 4096
	var n uint32
	ok, _, err := storeCNGExport.Call(handle, storeCNGKeySpec, storeCNGX509, 0, uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return nil, err
	}
	if n == 0 || n > maxBytes {
		return nil, errors.New("invalid named CNG public key information size")
	}
	info := make([]byte, n)
	ok, _, err = storeCNGExport.Call(handle, storeCNGKeySpec, storeCNGX509, uintptr(unsafe.Pointer(&info[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return nil, err
	}
	n = maxBytes
	encoded := make([]byte, n)
	ok, _, err = storeCNGEncode.Call(storeCNGX509, storeCNGPublicInfo, uintptr(unsafe.Pointer(&info[0])), 0, 0,
		uintptr(unsafe.Pointer(&encoded[0])), uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return nil, err
	}
	return encoded[:n], nil
}

func formatStoreCNGFileTime(value windows.Filetime) string {
	return fmt.Sprintf("%08x%08x", value.HighDateTime, value.LowDateTime)
}

func storeCNGNow() string {
	var value windows.Filetime
	windows.GetSystemTimePreciseAsFileTime(&value)
	return formatStoreCNGFileTime(value)
}

func storeCNGError(api string, status uintptr) error {
	if status == 0 {
		return nil
	}
	return fmt.Errorf("%s returned %08x", api, uint32(status))
}
