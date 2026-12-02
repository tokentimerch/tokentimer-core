//go:build windows && reviewedrecoveryexperiment

package verifiedextraction

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestStockNamedCNGCallsAndCSR(t *testing.T) {
	// This uses only the current user's Software KSP and REQUEST store. The
	// name is random, and the same observed key is deleted on return.
	for _, spec := range []struct {
		algorithm string
		rsaBits   uint32
	}{{"RSA", 2048}, {"ECDSA_P256", 0}, {"ECDSA_P384", 0}} {
		t.Run(spec.algorithm, func(t *testing.T) {
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				t.Fatal(err)
			}
			keyName := fmt.Sprintf("tokentimer-enr-%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
			ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
			defer stop()
			err := withStoreNamedCNGKey(ctx, keyName, spec.algorithm, spec.rsaBits, false, func(calls storeNamedCNGCalls) error {
				created, finalized := calls.Create, calls.Finalize
				if created.Status != "00000000" || finalized.Status != "00000000" ||
					created.HandleSHA != finalized.HandleSHA || !digest.MatchString(created.HandleSHA) ||
					created.Completed < created.Started || finalized.Started < created.Completed ||
					finalized.Completed < finalized.Started {
					return errors.New("the stock native calls did not return an ordered same-handle pair")
				}
				duplicateErr := withStoreNamedCNGKey(ctx, keyName, spec.algorithm, spec.rsaBits, false,
					func(storeNamedCNGCalls) error { return errors.New("duplicate reached completion") })
				if duplicateErr == nil || !strings.Contains(duplicateErr.Error(), "8009000f") {
					return fmt.Errorf("stock KSP must refuse duplicate named generation: %v", duplicateErr)
				}
				defer func() {
					n, cleanErr := removeStoreCNGTestRequests(calls.PublicDER)
					if cleanErr != nil {
						t.Errorf("could not remove the exact disposable pending request: %v", cleanErr)
					} else if n != 1 {
						t.Errorf("expected one pending request from certreq, cleaned %d", n)
					}
				}()
				der, err := stockCSRForExistingCNGKey(ctx, t.TempDir(), keyName)
				if err != nil {
					return err
				}
				csr, err := x509.ParseCertificateRequest(der)
				if err != nil || csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubjectPublicKeyInfo, calls.PublicDER) {
					return errors.New("the original key and signed certreq CSR have different public bytes")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func stockCSRForExistingCNGKey(ctx context.Context, dir, name string) ([]byte, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	infPath := filepath.Join(dir, "request.inf")
	reqPath := filepath.Join(dir, "request.req")
	inf := strings.Join([]string{"[Version]", `Signature="$Windows NT$"`, "", "[NewRequest]",
		`Subject = "CN=tokentimer-cng-fixture.example.invalid"`, "MachineKeySet = FALSE",
		"UseExistingKeySet = TRUE", `ProviderName = "Microsoft Software Key Storage Provider"`,
		`KeyContainer = "` + name + `"`, "ProviderType = 0", "Silent = TRUE", "RequestType = PKCS10", "HashAlgorithm = SHA256", "",
	}, "\r\n")
	if err = os.WriteFile(infPath, []byte(inf), 0600); err != nil {
		return nil, err
	}
	if output, err := exec.CommandContext(ctx, filepath.Join(system, "certreq.exe"), "-q", "-user", "-new", infPath, reqPath).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("certreq did not use the existing CNG key: %w (%s)", err, output)
	}
	csr, err := os.ReadFile(reqPath)
	if err != nil {
		return nil, err
	}
	block, rest := pem.Decode(csr)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("unexpected certreq CSR framing")
	}
	return block.Bytes, nil
}

func removeStoreCNGTestRequests(publicDER []byte) (int, error) {
	reqStore, err := windows.CertOpenSystemStore(0, windows.StringToUTF16Ptr("REQUEST"))
	if err != nil {
		return 0, err
	}
	defer windows.CertCloseStore(reqStore, 0)
	var cursor *windows.CertContext
	var owned []*windows.CertContext
	for {
		cursor, err = windows.CertEnumCertificatesInStore(reqStore, cursor)
		if cursor == nil {
			break
		}
		cert, parseErr := x509.ParseCertificate(unsafe.Slice(cursor.EncodedCert, cursor.Length))
		if parseErr == nil && cert.Subject.CommonName == "tokentimer-cng-fixture.example.invalid" &&
			bytes.Equal(cert.RawSubjectPublicKeyInfo, publicDER) {
			owned = append(owned, windows.CertDuplicateCertificateContext(cursor))
		}
	}
	if errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) {
		err = nil
	}
	for _, request := range owned {
		err = errors.Join(err, windows.CertDeleteCertificateFromStore(request))
	}
	return len(owned), err
}
