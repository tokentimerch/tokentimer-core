//go:build windows

package verifiedextraction

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func expiredSigningIdentity(t *testing.T, identity testIdentity, now time.Time, crlURL string) testIdentity {
	t.Helper()
	leaf, err := x509.ParseCertificate(identity.cert)
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotBefore = now.Add(-50 * time.Minute)
	leaf.NotAfter = now.Add(-10 * time.Minute)
	leaf.CRLDistributionPoints = []string{crlURL}
	// Reissuing a parsed certificate normally regenerates the EKU extension.
	// The RFC 3161 signer fixture requires the original critical EKU.
	for _, extension := range leaf.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			leaf.ExtraExtensions = append(leaf.ExtraExtensions, extension)
			break
		}
	}
	identity.cert, err = x509.CreateCertificate(rand.Reader, leaf, identity.ca, &identity.key.PublicKey, identity.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func currentRevocationCRL(t *testing.T, issuer testIdentity, now, revokedAt time.Time, revokedSerial int64, stale bool) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(10), ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(time.Hour)}
	if stale {
		list.NextUpdate = now.Add(-time.Hour)
	}
	if !revokedAt.IsZero() {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(revokedSerial), RevocationTime: revokedAt}}
	}
	crl, err := x509.CreateRevocationList(rand.Reader, list, issuer.ca, issuer.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// Build a chain at a past time in an isolated root store. Only the test setup
// separates path authentication from revocation, so failure cases can pass
// missing or revoked material to the independent current-status check.
func currentRevocationHistoricalChain(t *testing.T, leafDER []byte, fixture experimentalChainContext, stamp time.Time, chainLength uint32) *windows.CertChainContext {
	t.Helper()
	leaf, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &leafDER[0], uint32(len(leafDER)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CertFreeCertificateContext(leaf) })
	at := windows.NsecToFiletime(stamp.UnixNano())
	params := windows.CertChainPara{Size: uint32(unsafe.Sizeof(windows.CertChainPara{}))}
	var chain *windows.CertChainContext
	if err = windows.CertGetCertificateChain(fixture.engine, leaf, &at, fixture.store, &params, chainCacheOnly, 0, &chain); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CertFreeCertificateChain(chain) })
	if chain == nil || chain.TrustStatus.ErrorStatus != 0 || chain.ChainCount != 1 ||
		chain.Chains == nil || *chain.Chains == nil || (*chain.Chains).NumElements != chainLength {
		t.Fatal("expected the full trusted private chain at signing time")
	}
	return chain
}

func TestCurrentRevocationAfterSigningLeafExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	stamp := now.Add(-30 * time.Minute)
	for _, tc := range []struct {
		role      string
		timestamp bool
	}{
		{"publisher", false},
		{"timestamp signer", true},
	} {
		t.Run(tc.role, func(t *testing.T) {
			identity := expiredSigningIdentity(t, testIdentityCreate(t, tc.timestamp), now, "http://example.invalid/test.crl")
			valid := currentRevocationCRL(t, identity, now, time.Time{}, 0, false)
			revoked := currentRevocationCRL(t, identity, now, now.Add(-20*time.Minute), 2, false)
			stale := currentRevocationCRL(t, identity, now, time.Time{}, 0, true)
			foreign := currentRevocationCRL(t, testIdentityCreate(t, tc.timestamp), now, time.Time{}, 0, false)
			for _, row := range []struct {
				name    string
				crl     []byte
				accept  bool
				revoked bool
			}{
				{"valid evidence with expired leaf", valid, true, false},
				{"revoked after signing", revoked, false, true},
				{"missing CRL", nil, false, false},
				{"stale CRL", stale, false, false},
				{"CRL from a different issuer", foreign, false, false},
			} {
				t.Run(row.name, func(t *testing.T) {
					fixture := testPrivateEngine(t, identity.root, row.crl)
					chain := currentRevocationHistoricalChain(t, identity.cert, fixture, stamp, 2)
					err := verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationCacheOnly)
					if (err == nil) != row.accept {
						t.Fatalf("unexpected current revocation verdict: %v", err)
					}
					if row.revoked && !errors.Is(err, windows.Errno(windows.CRYPT_E_REVOKED)) {
						t.Fatalf("Windows did not identify the revoked certificate: %v", err)
					}
				})
			}
		})
	}
}

func TestCurrentRevocationChecksTheIntermediateAndExcludesTheRoot(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	root := testIdentityCreate(t, false)
	intermediate := root
	var err error
	intermediate.caKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Current Revocation Fixture Intermediate"},
		NotBefore: now.Add(-55 * time.Minute), NotAfter: now.Add(30 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		CRLDistributionPoints: []string{"http://example.invalid/intermediate.crl"},
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, root.ca, &intermediate.caKey.PublicKey, root.caKey)
	if err != nil {
		t.Fatal(err)
	}
	intermediate.ca, err = x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := expiredSigningIdentity(t, intermediate, now, "http://example.invalid/leaf.crl")
	leafCRL := currentRevocationCRL(t, intermediate, now, time.Time{}, 0, false)
	for _, row := range []struct {
		name      string
		revokedAt time.Time
	}{
		{"both non-root certificates checked", time.Time{}},
		{"revoked intermediate denied online", now.Add(-20 * time.Minute)},
	} {
		t.Run(row.name, func(t *testing.T) {
			rootCRL := currentRevocationCRL(t, root, now, row.revokedAt, 3, false)
			fixture := testPrivateEngine(t, root.root, rootCRL)
			result, _, err := experimentalCertAddEncoded.Call(uintptr(fixture.store), windows.X509_ASN_ENCODING,
				uintptr(unsafe.Pointer(&issuerDER[0])), uintptr(len(issuerDER)), windows.CERT_STORE_ADD_ALWAYS, 0)
			runtime.KeepAlive(issuerDER)
			if result == 0 {
				t.Fatal(err)
			}
			result, _, err = certAddCRL.Call(uintptr(fixture.store), windows.X509_ASN_ENCODING,
				uintptr(unsafe.Pointer(&leafCRL[0])), uintptr(len(leafCRL)), windows.CERT_STORE_ADD_ALWAYS, 0)
			runtime.KeepAlive(leafCRL)
			if result == 0 {
				t.Fatal(err)
			}
			chain := currentRevocationHistoricalChain(t, leaf.cert, fixture, now.Add(-30*time.Minute), 3)
			if row.revokedAt.IsZero() {
				if err := verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationCacheOnly); err != nil {
					t.Fatal(err)
				}
				return
			}
			err = verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationOnline)
			if !errors.Is(err, windows.Errno(windows.CRYPT_E_REVOKED)) || !strings.Contains(err.Error(), "element 1") {
				t.Fatalf("expected Windows to deny the revoked intermediate: %v", err)
			}
		})
	}
}

func TestCurrentRevocationOnlineRetrievesAndRechecksTheCachedCRL(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	identity := testIdentityCreate(t, false)
	crl := currentRevocationCRL(t, identity, now, time.Time{}, 0, false)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	crlPath := "/" + hex.EncodeToString(nonce[:]) + ".crl"
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != crlPath {
			http.NotFound(w, r)
			return
		}
		reads.Add(1)
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(crl)
	}))
	t.Cleanup(server.Close)
	crlURL := server.URL + crlPath
	t.Cleanup(func() {
		if reads.Load() == 0 {
			return
		}
		systemDir, err := windows.GetSystemDirectory()
		if err != nil {
			t.Error(err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// Remove only the URL generated for this test from the user's URL cache.
		output, err := exec.CommandContext(ctx, filepath.Join(systemDir, "certutil.exe"), "-URLCache", crlURL, "delete").CombinedOutput()
		if err != nil {
			t.Errorf("cleanup of the exact fixture URL failed: %v (%s)", err, output)
		}
	})

	identity = expiredSigningIdentity(t, identity, now, crlURL)
	fixture := testPrivateEngine(t, identity.root, nil)
	chain := currentRevocationHistoricalChain(t, identity.cert, fixture, now.Add(-30*time.Minute), 2)
	if err := verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationCacheOnly); err == nil || reads.Load() != 0 {
		t.Fatalf("cache-only check used or accepted an uncached CRL: %v, %d requests", err, reads.Load())
	}
	if err := verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationOnline); err != nil {
		t.Fatalf("Windows could not fetch and recheck the test CRL: %v (%d requests)", err, reads.Load())
	}
	seen := reads.Load()
	if seen < 1 {
		t.Fatal("the online check did not retrieve the unique test CRL")
	}
	server.Close()
	if err := verifyCurrentChainRevocation(chain, fixture.engine, fixture.store, currentRevocationCacheOnly); err != nil || reads.Load() != seen {
		t.Fatalf("the cached CRL was not sufficient after closing the server: %v, %d requests", err, reads.Load())
	}
}

func TestCurrentRevocationRejectsMissingAuthenticatedContext(t *testing.T) {
	for _, mode := range []currentRevocationMode{0, currentRevocationCacheOnly, currentRevocationOnline} {
		if err := verifyCurrentChainRevocation(nil, 0, 0, mode); err == nil {
			t.Fatal("missing authenticated chain was accepted")
		}
	}
}
