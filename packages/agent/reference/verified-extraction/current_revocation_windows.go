//go:build windows

package verifiedextraction

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type currentRevocationMode uint8

const (
	currentRevocationCacheOnly currentRevocationMode = iota + 1
	currentRevocationOnline
)

const (
	verifyCertificateContext       = 1    // CERT_CONTEXT_REVOCATION_TYPE
	verifyRevocationCacheOnly      = 0x02 // CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION
	verifyRevocationBounded        = 0x04 // CERT_VERIFY_REV_ACCUMULATIVE_TIMEOUT_FLAG
	chainCacheOnly                 = 0x00000004
	chainDisableRootAutoUpdate     = 0x00000100
	chainDisableAIA                = 0x00002000
	chainRevocationBounded         = 0x08000000
	chainRevocationExcludeRoot     = 0x40000000
	chainRevocationCacheOnly       = 0x80000000
	currentRevocationOnlineTimeout = 25 * time.Second
)

var certVerifyCurrentRevocation = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertVerifyRevocation")

// These structures mirror the Windows SDK layouts, including the optional
// CERT_REVOCATION_PARA fields for the URL budget and an independent OCSP signer.
type currentRevocationParameters struct {
	size                 uint32
	issuer               *windows.CertContext
	numCertStores        uint32
	certStores           *windows.Handle
	crlStore             windows.Handle
	timeToUse            *windows.Filetime
	urlTimeout           uint32
	checkFreshness       int32
	freshness            uint32
	currentTime          *windows.Filetime
	crlInfo              uintptr
	cacheResync          *windows.Filetime
	independentOCSPChain *currentRevocationChainParameters
}

type currentRevocationChainParameters struct {
	size            uint32
	engine          windows.Handle
	additionalStore windows.Handle
	flags           uint32
	urlTimeout      uint32
	currentTime     *windows.Filetime
	cacheResync     *windows.Filetime
	maxURLBytes     uint32
}

type currentRevocationStatus struct {
	size         uint32
	index        uint32
	err          uint32
	reason       uint32
	hasFreshness int32
	freshness    uint32
}

// verifyCurrentChainRevocation accepts a live chain already authenticated at
// RFC 3161 time by the caller. It checks current revocation for the same exact
// certificate/issuer pairs, excluding their trusted root. No chain rebuild at
// current time is performed, so expiration of the already verified leaf
// cannot replace or bypass the current revocation check.
func verifyCurrentChainRevocation(chain *windows.CertChainContext, engine, store windows.Handle, mode currentRevocationMode) error {
	if mode != currentRevocationCacheOnly && mode != currentRevocationOnline {
		return fmt.Errorf("current revocation mode is required")
	}
	if chain == nil || chain.TrustStatus.ErrorStatus != 0 || chain.ChainCount != 1 || chain.Chains == nil {
		return fmt.Errorf("an authenticated single chain is required for current revocation")
	}
	simple := *chain.Chains
	if simple == nil || simple.TrustStatus.ErrorStatus != 0 || simple.Elements == nil || simple.NumElements < 2 || simple.NumElements > 100 {
		return fmt.Errorf("invalid authenticated chain for current revocation")
	}
	elements := unsafe.Slice(simple.Elements, int(simple.NumElements))
	for _, element := range elements {
		if element == nil || element.CertContext == nil {
			return fmt.Errorf("invalid authenticated certificate for current revocation")
		}
	}
	if err := certVerifyCurrentRevocation.Find(); err != nil {
		return err
	}

	now := time.Now()
	currentTime := windows.NsecToFiletime(now.UnixNano())
	deadline := now.Add(currentRevocationOnlineTimeout)
	for i, element := range elements[:len(elements)-1] {
		cert, issuer := element.CertContext, elements[i+1].CertContext
		err := checkCurrentCertificateRevocation(cert, issuer, engine, store, &currentTime, verifyRevocationCacheOnly, 0)
		// Only missing cached evidence can authorize retrieval. A known revoked
		// or unknown-to-the-issuer certificate always terminates verification.
		if mode == currentRevocationOnline &&
			(errors.Is(err, windows.Errno(windows.CRYPT_E_REVOCATION_OFFLINE)) || errors.Is(err, windows.Errno(windows.CRYPT_E_NO_REVOCATION_CHECK))) {
			budget := time.Until(deadline).Milliseconds()
			if budget <= 0 {
				return fmt.Errorf("current revocation retrieval deadline elapsed")
			}
			if err = checkCurrentCertificateRevocation(cert, issuer, engine, store, &currentTime, verifyRevocationBounded, uint32(budget)); err == nil {
				if !time.Now().Before(deadline) {
					return fmt.Errorf("current revocation retrieval deadline elapsed")
				}
				err = checkCurrentCertificateRevocation(cert, issuer, engine, store, &currentTime, verifyRevocationCacheOnly, 0)
			}
		}
		if err != nil {
			return fmt.Errorf("current revocation for chain element %d: %w", i, err)
		}
	}
	return nil
}

func checkCurrentCertificateRevocation(cert, issuer *windows.CertContext, engine, store windows.Handle, currentTime *windows.Filetime, flags, timeout uint32) error {
	ocspChain := currentRevocationChainParameters{
		engine: engine, additionalStore: store, currentTime: currentTime, urlTimeout: timeout,
		flags: chainRevocationExcludeRoot | chainDisableRootAutoUpdate | chainDisableAIA,
	}
	ocspChain.size = uint32(unsafe.Sizeof(ocspChain))
	if flags == verifyRevocationCacheOnly {
		ocspChain.flags |= chainCacheOnly | chainRevocationCacheOnly
	} else {
		ocspChain.flags |= chainRevocationBounded
	}
	params := currentRevocationParameters{
		issuer: issuer, crlStore: store, timeToUse: currentTime, currentTime: currentTime,
		urlTimeout: timeout, independentOCSPChain: &ocspChain,
	}
	params.size = uint32(unsafe.Sizeof(params))
	contexts := [1]*windows.CertContext{cert}
	status := currentRevocationStatus{size: uint32(unsafe.Sizeof(currentRevocationStatus{}))}
	result, _, callError := certVerifyCurrentRevocation.Call(
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING, verifyCertificateContext, uintptr(len(contexts)),
		uintptr(unsafe.Pointer(&contexts[0])), uintptr(flags),
		uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&status)),
	)
	runtime.KeepAlive(contexts)
	runtime.KeepAlive(params)
	if result != 0 && status.err == 0 {
		return nil
	}
	if status.err != 0 {
		return windows.Errno(status.err)
	}
	return fmt.Errorf("CertVerifyRevocation did not attest a valid status: %w", callError)
}
