//go:build windows && azurecmsqualify

package verifiedextraction

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func qualificationCMSAt(t *testing.T, payload []byte, publisher, tsa testIdentity, stampTime time.Time) ([]byte, AzureCMSQualificationPolicy) {
	t.Helper()
	_, signature := testCMS(t, payload, testDataOID, publisher, nil, false)
	imprint := sha256.Sum256(signature)
	algorithm := testSeq(t, testOID(t, 2, 16, 840, 1, 101, 3, 4, 2, 1), []byte{5, 0})
	clock, err := asn1.MarshalWithParams(stampTime, "generalized")
	if err != nil {
		t.Fatal(err)
	}
	info := testSeq(t, testDER(t, 1), testOID(t, 1, 2, 3, 4), testSeq(t, algorithm, testDER(t, imprint[:])), testDER(t, 99), clock)
	token, _ := testCMS(t, info, testTSTOID, tsa, nil, true)
	cms, _ := testCMS(t, payload, testDataOID, publisher, token, false)
	pubHash := sha256.Sum256(publisher.root)
	tsaHash := sha256.Sum256(tsa.root)
	contentHash := sha256.Sum256(payload)
	policy := AzureCMSQualificationPolicy{hex.EncodeToString(pubHash[:]), hex.EncodeToString(tsaHash[:]), "1.3.6.1.4.1.311.97.123.456.789", hex.EncodeToString(contentHash[:])}
	return cms, policy
}

func TestAzureManifestQualificationPrivatePKI(t *testing.T) {
	publisher := testIdentityCreate(t, false)
	tsa := testIdentityCreate(t, true)
	payload := []byte(`{"fixture":true}`)
	cms, policy := qualificationCMSAt(t, payload, publisher, tsa, time.Now().UTC().Truncate(time.Second))
	pubContext := testPrivateEngine(t, publisher.root, testCRL(t, publisher, false))
	tsaContext := testPrivateEngine(t, tsa.root, testCRL(t, tsa, false))
	if err := qualifyAzureCMSWithContexts(cms, payload, policy, pubContext, tsaContext); err != nil {
		t.Fatalf("valid signed manifest: %v", err)
	}
	bad := policy
	bad.ProfileEKU = ""
	if err := qualifyAzureCMSWithContexts(cms, payload, bad, pubContext, tsaContext); err == nil {
		t.Fatal("missing independent policy accepted")
	}
	bad = policy
	bad.ExpectedManifestSHA256 = policy.TimestampIssuerSHA256
	if err := qualifyAzureCMSWithContexts(cms, payload, bad, pubContext, tsaContext); err == nil {
		t.Fatal("wrong expected digest accepted")
	}
	different := []byte(`{"fixture":false}`)
	differentHash := sha256.Sum256(different)
	bad = policy
	bad.ExpectedManifestSHA256 = hex.EncodeToString(differentHash[:])
	if err := qualifyAzureCMSWithContexts(cms, different, bad, pubContext, tsaContext); err == nil {
		t.Fatal("different verified content accepted")
	}
	revoked := testPrivateEngine(t, publisher.root, testCRL(t, publisher, true))
	if err := qualifyAzureCMSWithContexts(cms, payload, policy, revoked, tsaContext); err == nil {
		t.Fatal("revoked publisher accepted")
	}
}

func TestAzureManifestQualificationRejectsRevocationAfterTimestamp(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	stamp := now.Add(-30 * time.Minute)
	revokedAt := now.Add(-20 * time.Minute)
	publisher := expiredSigningIdentity(t, testIdentityCreate(t, false), now, "http://example.invalid/publisher.crl")
	tsa := expiredSigningIdentity(t, testIdentityCreate(t, true), now, "http://example.invalid/timestamp.crl")
	payload := []byte(`{"fixture":true}`)
	cms, policy := qualificationCMSAt(t, payload, publisher, tsa, stamp)
	goodPublisher := testPrivateEngine(t, publisher.root, currentRevocationCRL(t, publisher, now, time.Time{}, 0, false))
	goodTSA := testPrivateEngine(t, tsa.root, currentRevocationCRL(t, tsa, now, time.Time{}, 0, false))
	if err := qualifyAzureCMSWithContexts(cms, payload, policy, goodPublisher, goodTSA); err != nil {
		t.Fatalf("authentic CMS with expired, currently non-revoked signers: %v", err)
	}
	historicalPolicy := azureCMSExperimentalPolicy{policy.PublisherIssuerSHA256, policy.TimestampIssuerSHA256, policy.ProfileEKU}
	for _, tc := range []struct {
		role           string
		publisher, tsa experimentalChainContext
	}{
		{"publisher", testPrivateEngine(t, publisher.root, currentRevocationCRL(t, publisher, now, revokedAt, 2, false)), goodTSA},
		{"timestamp", goodPublisher, testPrivateEngine(t, tsa.root, currentRevocationCRL(t, tsa, now, revokedAt, 2, false))},
	} {
		t.Run(tc.role, func(t *testing.T) {
			if _, err := verifyAzureCMSExperimentalWithContexts(cms, historicalPolicy, tc.publisher, tc.tsa); err != nil {
				t.Fatalf("the historical control did not reach current revocation coverage: %v", err)
			}
			err := qualifyAzureCMSWithContexts(cms, payload, policy, tc.publisher, tc.tsa)
			if !errors.Is(err, windows.Errno(windows.CRYPT_E_REVOKED)) ||
				!strings.Contains(err.Error(), tc.role+" chain: current revocation") {
				t.Fatalf("qualification did not deny the signer revoked after signing: %v", err)
			}
		})
	}
}
