package revocation

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

type testPKI struct {
	now               time.Time
	rootKey, interKey *ecdsa.PrivateKey
	root, inter       *x509.Certificate
}

func newTestPKI(t *testing.T, interCRL ...string) *testPKI {
	t.Helper()
	p := &testPKI{now: time.Now().UTC().Truncate(time.Second), rootKey: newKey(t), interKey: newKey(t)}
	usage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	p.root = p.issue(t, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: usage, SubjectKeyId: []byte{1}}, nil, p.rootKey, p.rootKey)
	p.inter = p.issue(t, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Example Issuing CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: usage, SubjectKeyId: []byte{2}, CRLDistributionPoints: interCRL}, p.root, p.interKey, p.rootKey)
	return p
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (p *testPKI) issue(t *testing.T, template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	template.NotBefore, template.NotAfter = p.now.Add(-time.Hour), p.now.Add(24*time.Hour)
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func (p *testPKI) leaf(t *testing.T, ocspURLs, crlURLs []string) *x509.Certificate {
	t.Helper()
	return p.issue(t, &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "app.example.test"}, OCSPServer: ocspURLs, CRLDistributionPoints: crlURLs}, p.inter, newKey(t), p.interKey)
}

func (p *testPKI) crl(t *testing.T, issuer *x509.Certificate, key crypto.Signer, until time.Time, revoked *big.Int, extensions ...pkix.Extension) []byte {
	t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(5), ThisUpdate: p.now.Add(-time.Hour), NextUpdate: until, ExtraExtensions: extensions}
	if revoked != nil {
		list.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: revoked, RevocationTime: p.now.Add(-time.Minute)}}
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (p *testPKI) ocsp(t *testing.T, status int, until time.Time) []byte {
	t.Helper()
	response := ocsp.Response{Status: status, SerialNumber: big.NewInt(42), ThisUpdate: p.now.Add(-time.Hour), NextUpdate: until}
	if status == ocsp.Revoked {
		response.RevokedAt = p.now.Add(-time.Minute)
	}
	der, err := ocsp.CreateResponse(p.inter, p.inter, response, p.interKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// policyFetcher enforces the real allowlist decision, then serves fixtures.
func policyFetcher(t *testing.T, responses map[string]any) statusFetcher {
	return func(_ context.Context, raw string, allowed []string, _ []byte, _ []*x509.Certificate) ([]byte, error) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, because(ReasonUnsupportedFormat, "invalid responder URL")
		}
		if !originAllowed(u, allowed) {
			return nil, because(ReasonOriginNotAllowed, "responder origin not allowed")
		}
		switch value := responses[raw].(type) {
		case []byte:
			return value, nil
		case error:
			return nil, value
		}
		t.Errorf("unexpected contact with %s", raw)
		return nil, fmt.Errorf("unexpected")
	}
}

func TestReasonsDistinguishEachUnresolvedCheck(t *testing.T) {
	const crlURL, ocspURL = "http://crl.example.test/issuing.crl", "http://ocsp.example.test/"
	const interURL = "http://crl.example.test/root.crl"
	p := newTestPKI(t, interURL)
	fresh, stale := p.now.Add(time.Hour), p.now.Add(-time.Second)
	rootCRL := p.crl(t, p.root, p.rootKey, fresh, nil)
	good := p.crl(t, p.inter, p.interKey, fresh, nil)
	other := newTestPKI(t)
	critical := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00}}
	both := []string{"http://crl.example.test", "http://ocsp.example.test"}
	down := because(ReasonResponderUnreachable, "down")
	for _, tc := range []struct {
		name      string
		ocsp, crl []string
		allowed   []string
		responses map[string]any
		verdict   string
		reason    string
	}{
		{"good", nil, []string{crlURL}, both, map[string]any{crlURL: good}, "good", ""},
		{"revoked", nil, []string{crlURL}, both, map[string]any{crlURL: p.crl(t, p.inter, p.interKey, fresh, big.NewInt(42))}, "revoked", ""},
		{"nothing approved", []string{ocspURL}, []string{crlURL}, nil, nil, "unknown", ReasonOriginNotAllowed},
		{"one origin approved and unreachable", []string{ocspURL}, []string{crlURL}, []string{"http://ocsp.example.test"}, map[string]any{ocspURL: down}, "unknown", ReasonResponderUnreachable},
		{"stale CRL", nil, []string{crlURL}, both, map[string]any{crlURL: p.crl(t, p.inter, p.interKey, stale, nil)}, "unknown", ReasonResponseStale},
		{"stale OCSP", []string{ocspURL}, nil, both, map[string]any{ocspURL: p.ocsp(t, ocsp.Good, stale)}, "unknown", ReasonResponseStale},
		{"OCSP unknown", []string{ocspURL}, nil, both, map[string]any{ocspURL: p.ocsp(t, ocsp.Unknown, fresh)}, "unknown", ReasonResponderUnknownStatus},
		{"wrong signer", nil, []string{crlURL}, both, map[string]any{crlURL: other.crl(t, other.inter, other.interKey, fresh, nil)}, "unknown", ReasonResponseInvalid},
		{"malformed", nil, []string{crlURL}, both, map[string]any{crlURL: []byte("not a CRL")}, "unknown", ReasonResponseInvalid},
		{"restricted CRL", nil, []string{crlURL}, both, map[string]any{crlURL: p.crl(t, p.inter, p.interKey, fresh, nil, critical)}, "unknown", ReasonUnsupportedFormat},
		{"LDAP only", nil, []string{"ldap:///CN=Issuing?certificateRevocationList"}, both, nil, "unknown", ReasonUnsupportedFormat},
		{"no address", nil, nil, both, nil, "unknown", ReasonNoEndpointPublished},
		{"OCSP fallback to CRL", []string{ocspURL}, []string{crlURL}, both, map[string]any{ocspURL: down, crlURL: good}, "good", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			responses := map[string]any{interURL: rootCRL}
			for key, value := range tc.responses {
				responses[key] = value
			}
			chain := []*x509.Certificate{p.leaf(t, tc.ocsp, tc.crl), p.inter, p.root}
			got := checkChain(context.Background(), chain, tc.allowed, nil, p.now, policyFetcher(t, responses))
			if got.Verdict != tc.verdict || got.Reason != tc.reason {
				t.Fatalf("got %s/%q, want %s/%q", got.Verdict, got.Reason, tc.verdict, tc.reason)
			}
			if got.Verdict == "unknown" && got.Reason == "" {
				t.Fatal("an unresolved check must explain itself")
			}
		})
	}
}

func TestReportShowsApprovalAndOutcomeForTheWholeChain(t *testing.T) {
	const interURL = "http://root.example.test/root.crl"
	p := newTestPKI(t, interURL)
	leaf := p.leaf(t, []string{"http://ocsp.example.test/"}, []string{"ldap:///CN=Issuing,DC=example?certificateRevocationList", "http://crl.example.test:80/issuing.crl?token=abc"})
	responses := map[string]any{"http://crl.example.test:80/issuing.crl?token=abc": p.crl(t, p.inter, p.interKey, p.now.Add(time.Hour), nil)}
	got := checkChain(context.Background(), []*x509.Certificate{leaf, p.inter, p.root}, []string{"http://crl.example.test"}, nil, p.now, policyFetcher(t, responses))
	if got.Verdict != "unknown" || got.Reason != ReasonOriginNotAllowed {
		t.Fatalf("an unchecked issuer must not become good: %+v", got)
	}
	want := []Endpoint{
		{URL: "http://ocsp.example.test/", Origin: "http://ocsp.example.test", Kind: "ocsp", Source: "leaf", CA: "Example Issuing CA", Approval: ApprovalNotApproved, Outcome: ReasonOriginNotAllowed},
		{URL: "ldap:///CN=Issuing,DC=example", Kind: "crl", Source: "leaf", CA: "Example Issuing CA", Approval: ApprovalUnsupported, Outcome: ReasonUnsupportedFormat},
		{URL: "http://crl.example.test:80/issuing.crl", Origin: "http://crl.example.test", Kind: "crl", Source: "leaf", CA: "Example Issuing CA", Approval: ApprovalApproved, Outcome: OutcomeAnswered},
		{URL: interURL, Origin: "http://root.example.test", Kind: "crl", Source: "issuer", CA: "Example Root CA", Approval: ApprovalNotApproved, Outcome: ReasonOriginNotAllowed},
	}
	if len(got.Endpoints) != len(want) || got.EndpointCount != len(want) {
		t.Fatalf("got %d endpoints: %+v", len(got.Endpoints), got.Endpoints)
	}
	for i := range want {
		if got.Endpoints[i] != want[i] {
			t.Errorf("endpoint %d\n got %+v\nwant %+v", i, got.Endpoints[i], want[i])
		}
	}
}

func TestBlockedDeltaIsReportedSeparatelyFromItsBase(t *testing.T) {
	const baseURL, deltaURL = "http://crl.example.test/base.crl", "http://delta.example.test/delta.crl"
	p := newTestPKI(t)
	name := asn1.RawValue{Class: 2, Tag: 6, Bytes: []byte(deltaURL)}
	nameDER, err := asn1.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(class, tag int, body []byte) []byte {
		der, err := asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: body})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	freshest := pkix.Extension{Id: freshestCRLOID, Value: wrap(0, 16, wrap(0, 16, wrap(2, 0, wrap(2, 0, nameDER))))}
	responses := map[string]any{baseURL: p.crl(t, p.root, p.rootKey, p.now.Add(time.Hour), nil, freshest)}
	leaf := p.issue(t, &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "app"}, CRLDistributionPoints: []string{baseURL}}, p.root, newKey(t), p.rootKey)
	got := checkChain(context.Background(), []*x509.Certificate{leaf, p.root}, []string{"http://crl.example.test"}, nil, p.now, policyFetcher(t, responses))
	if got.Verdict != "unknown" || got.Reason != ReasonOriginNotAllowed || len(got.Endpoints) != 2 {
		t.Fatalf("got %+v", got)
	}
	if base, delta := got.Endpoints[0], got.Endpoints[1]; base.Outcome != OutcomeAnswered || delta.Kind != "delta_crl" || delta.Outcome != ReasonOriginNotAllowed || delta.Origin != "http://delta.example.test" {
		t.Fatalf("got %+v", got.Endpoints)
	}
}

func TestDescribeEndpointsIsLocalAndBounded(t *testing.T) {
	p := newTestPKI(t, "http://root.example.test/root.crl")
	many := []string{"http://user:secret@pki.example.test/a.crl", "http://pki.example.test/" + strings.Repeat("a", 900)}
	for i := 0; i < 20; i++ {
		many = append(many, fmt.Sprintf("http://h%d.example.test/x.crl", i))
	}
	endpoints, total := DescribeEndpoints(p.leaf(t, nil, many), []*x509.Certificate{p.root, p.inter}, []string{"http://h1.example.test/"})
	if len(endpoints) != maxReportedEndpoints || total != len(many)+1 {
		t.Fatalf("got %d of %d", len(endpoints), total)
	}
	if endpoints[0].Approval != ApprovalUnsupported || strings.Contains(endpoints[0].URL, "secret") {
		t.Fatalf("credentials must not be reported or approvable: %+v", endpoints[0])
	}
	if len(endpoints[1].URL) != maxReportedURL || endpoints[3].Approval != ApprovalApproved {
		t.Fatalf("got %+v", endpoints[1:4])
	}
	for _, endpoint := range endpoints {
		if endpoint.Outcome != OutcomeNotContacted {
			t.Fatalf("inspection claimed a contact: %+v", endpoint)
		}
	}
	endpoints, _ = DescribeEndpoints(p.leaf(t, nil, nil), []*x509.Certificate{p.inter}, nil)
	if len(endpoints) != 1 || endpoints[0].Source != "issuer" || endpoints[0].CA != "Example Root CA" {
		t.Fatalf("issuer address missing: %+v", endpoints)
	}
}

func TestOriginApprovalIsExact(t *testing.T) {
	for _, tc := range []struct {
		raw, approved string
		want          bool
	}{
		{"http://pki.example.test/a.crl", "http://pki.example.test", true},
		{"http://PKI.example.test:80/a.crl", "http://pki.example.test/", true},
		{"https://pki.example.test/a", "https://pki.example.test:443", true},
		{"http://[fd00::1]:8080/a", "http://[fd00::1]:8080", true},
		{"https://pki.example.test/a", "http://pki.example.test", false},
		{"http://pki.example.test:8080/a", "http://pki.example.test", false},
		{"http://a.pki.example.test/", "http://pki.example.test", false},
		{"http://pki.example.test.evil.test/", "http://pki.example.test", false},
		{"http://u:p@pki.example.test/", "http://pki.example.test", false},
		{"http://pki.example.test/", "http://pki.example.test/path", false},
		{"http://pki.example.test/", "http://u@pki.example.test", false},
		{"http://pki.example.test/", "*", false},
		{"ldap://pki.example.test/", "ldap://pki.example.test", false},
	} {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := originAllowed(u, []string{tc.approved}); got != tc.want {
			t.Errorf("%s with %s: got %v", tc.raw, tc.approved, got)
		}
	}
}

func TestLoopbackStaysDeniedAfterApproval(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer server.Close()
	_, err := FetchPublicStatus(context.Background(), server.URL, []string{server.URL}, nil, nil)
	if err == nil || reasonFor(err) != ReasonResponderAddressDenied || hits.Load() != 0 {
		t.Fatalf("got %v after %d requests", err, hits.Load())
	}
}

// Loopback is always refused, so real transport failures need the same
// caller-selected private interface as TestNetworkCRLAndOCSP.
func TestNetworkFailureReasons(t *testing.T) {
	ip := os.Getenv("CERTOPS_REVOCATION_TEST_IP")
	if ip == "" {
		t.Skip("set CERTOPS_REVOCATION_TEST_IP to a private test interface")
	}
	if parsed := net.ParseIP(ip); parsed == nil || !parsed.IsPrivate() {
		t.Fatal("test interface must be a private IP")
	}
	start := func(secure bool, handler http.HandlerFunc) string {
		listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		_ = server.Listener.Close()
		server.Listener = listener
		if secure {
			server.StartTLS()
		} else {
			server.Start()
		}
		t.Cleanup(server.Close)
		return server.URL
	}
	var untouched atomic.Int32
	target := start(false, func(http.ResponseWriter, *http.Request) { untouched.Add(1) })
	redirect := start(false, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) })
	oversized := start(false, func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for i := 0; i < 9; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	missing := start(false, http.NotFound)
	untrusted := start(true, func(http.ResponseWriter, *http.Request) { untouched.Add(1) })
	closed, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	offline := "http://" + closed.Addr().String()
	_ = closed.Close()
	root := newTestPKI(t).root
	for _, tc := range []struct {
		name, url string
		allowed   []string
		want      string
	}{
		{"redirect to an approved origin", redirect, []string{redirect, target}, ReasonResponderRedirected},
		{"not approved", target, []string{redirect}, ReasonOriginNotAllowed},
		{"oversized", oversized, []string{oversized}, ReasonResponseTooLarge},
		{"HTTP error", missing, []string{missing}, ReasonResponderHTTPError},
		{"untrusted TLS", untrusted, []string{untrusted}, ReasonResponderTLSUntrusted},
		{"offline", offline, []string{offline}, ReasonResponderUnreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := FetchPublicStatus(context.Background(), tc.url, tc.allowed, nil, []*x509.Certificate{root})
			if err == nil || body != nil || reasonFor(err) != tc.want {
				t.Fatalf("got %v (%s), want %s", err, reasonFor(err), tc.want)
			}
		})
	}
	if untouched.Load() != 0 {
		t.Fatal("a refused destination received a request")
	}
}

func TestLongHostsStayUnlistedAndUnapproved(t *testing.T) {
	host := strings.Repeat("a", 254)
	endpoint := describe("http://"+host+"/ca.crl", "crl", "leaf", "Example CA", []string{"http://" + host})
	if endpoint.Origin != "" || endpoint.Approval != ApprovalUnsupported || len(endpoint.URL) > maxReportedURL {
		t.Fatalf("unexpected endpoint: %+v", endpoint)
	}
	if kept := describe("http://"+host[:253]+"/ca.crl", "crl", "leaf", "Example CA", nil); kept.Origin != "http://"+host[:253] {
		t.Fatalf("unexpected origin: %q", kept.Origin)
	}
	if got := limitBytes("ab\u00e9", 3); got != "ab" {
		t.Fatalf("cut inside a character: %q", got)
	}
}
