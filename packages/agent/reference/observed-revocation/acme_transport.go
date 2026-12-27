package revocation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

type ACMEResult string

const (
	ACMEPreSendFailure ACMEResult = "pre_send_failure"
	ACMEOutcomeUnknown ACMEResult = "outcome_unknown"
	ACMEAccepted       ACMEResult = "ca_accepted"
	ACMERejected       ACMEResult = "ca_rejected"
)

type ACMERequest struct {
	DirectoryURL   string
	AccountKID     string
	AccountKey     crypto.Signer
	CertificateDER []byte
	Reason         int
	Roots          *x509.CertPool
	BeforeSend     func() error
}

func acmeOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("invalid HTTPS URL")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return strings.ToLower(net.JoinHostPort(u.Hostname(), port)), nil
}

// maxACMEPosts bounds the revocation POSTs of one request. Only an
// authenticated badNonce answer allows another POST, after a fresh nonce.
const (
	maxACMEPosts       = 3
	acmeRetryDelay     = 100 * time.Millisecond
	acmeErrorPrefix    = "urn:ietf:params:acme:error:"
	acmeBadNonceType   = acmeErrorPrefix + "badNonce"
	acmeAlreadyRevoked = acmeErrorPrefix + "alreadyRevoked"
)

type acmeAnswer int

const (
	answerNone acmeAnswer = iota
	answerPending
	answerBadNonce
	answerRejected
	answerOther
)

type acmeGuard struct {
	base    http.RoundTripper
	origin  string
	revoke  string
	before  func() error
	mu      sync.Mutex
	posts   int
	answer  acmeAnswer
	status  int
	problem string
}

func (g *acmeGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	origin, err := acmeOrigin(r.URL.String())
	if err != nil || origin != g.origin {
		return nil, errors.New("ACME origin refused")
	}
	if r.Method != http.MethodPost {
		return g.base.RoundTrip(r)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.revoke == "" || r.URL.String() != g.revoke || g.posts >= maxACMEPosts || (g.posts > 0 && g.answer != answerBadNonce) {
		return nil, errors.New("ACME POST refused")
	}
	if err := g.before(); err != nil {
		return nil, errors.New("ACME send authorization failed")
	}
	// The authorization can outlast the deadline. Then nothing is sent.
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	g.posts++
	g.answer = answerPending
	res, err := g.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	g.answer, g.problem = classifyResponse(res)
	g.status = res.StatusCode
	return res, nil
}

// retryDelay grants the library one retry only for a POST answered with an
// authenticated badNonce; every other retry stays refused.
func (g *acmeGuard) retryDelay(r *http.Request) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r.Method == http.MethodPost && g.answer == answerBadNonce && g.posts < maxACMEPosts {
		return acmeRetryDelay
	}
	return 0
}

// classifyResponse reads the problem document from the transport, because the
// library takes StatusCode from the body when it carries a status field.
func classifyResponse(res *http.Response) (acmeAnswer, string) {
	if res.StatusCode < 400 || res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests {
		return answerOther, ""
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(data))
	if err != nil || len(data) > limit {
		return answerOther, ""
	}
	var problem struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &problem) != nil || !strings.HasPrefix(problem.Type, acmeErrorPrefix) {
		return answerOther, ""
	}
	if problem.Type == acmeBadNonceType {
		return answerBadNonce, problem.Type
	}
	return answerRejected, problem.Type
}

// RevokeACME requires BeforeSend to durably record possible submission and
// recheck authority before returning nil. It makes at most three revocation
// POSTs: a later POST follows only an authenticated badNonce, after a fresh authorization.
func RevokeACME(ctx context.Context, req ACMERequest) ACMEResult { return revokeACME(ctx, req, false) }

func revokeACME(ctx context.Context, req ACMERequest, allowLoopback bool) ACMEResult {
	origin, err := acmeOrigin(req.DirectoryURL)
	if err != nil || req.AccountKey == nil || req.AccountKID == "" || req.BeforeSend == nil || req.Roots == nil {
		return ACMEPreSendFailure
	}
	if _, err := x509.ParseCertificate(req.CertificateDER); err != nil {
		return ACMEPreSendFailure
	}
	kidOrigin, err := acmeOrigin(req.AccountKID)
	if err != nil || kidOrigin != origin {
		return ACMEPreSendFailure
	}
	u, _ := url.Parse(req.DirectoryURL)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return ACMEPreSendFailure
	}
	transport := acmeTransport(ips, u.Port(), req.Roots, allowLoopback)
	if transport == nil {
		return ACMEPreSendFailure
	}
	defer transport.CloseIdleConnections()
	guard := &acmeGuard{base: transport, origin: origin, before: req.BeforeSend}
	client := &acme.Client{Key: req.AccountKey, KID: acme.KeyID(req.AccountKID), DirectoryURL: req.DirectoryURL, HTTPClient: &http.Client{Transport: guard, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, RetryBackoff: func(_ int, r *http.Request, _ *http.Response) time.Duration { return guard.retryDelay(r) }}
	directory, err := client.Discover(ctx)
	if err != nil {
		return ACMEPreSendFailure
	}
	endpointOrigin, err := acmeOrigin(directory.RevokeURL)
	if err != nil || endpointOrigin != origin {
		return ACMEPreSendFailure
	}
	guard.revoke = directory.RevokeURL
	err = client.RevokeCert(ctx, nil, req.CertificateDER, acme.CRLReasonCode(req.Reason))
	guard.mu.Lock()
	posts, answer, status, problem := guard.posts, guard.answer, guard.status, guard.problem
	guard.mu.Unlock()
	if posts == 0 {
		return ACMEPreSendFailure
	}
	// The ACME library returns nil for alreadyRevoked; both require independent status verification.
	if err == nil && (status == http.StatusOK || problem == acmeAlreadyRevoked) {
		return ACMEAccepted
	}
	// Every POST answered with an authenticated rejection is a proven refusal.
	if answer == answerBadNonce || answer == answerRejected {
		return ACMERejected
	}
	return ACMEOutcomeUnknown
}

// The CA endpoint must be public. The separate status reader can use private PKI.
var reservedCAAddresses = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var caIPv6Unicast = netip.MustParsePrefix("2000::/3")

func acmeTransport(ips []netip.Addr, port string, roots *x509.CertPool, allowLoopback bool) *http.Transport {
	if len(ips) == 0 {
		return nil
	}
	for _, raw := range ips {
		ip := raw.Unmap()
		if allowLoopback && ip.IsLoopback() {
			continue
		}
		if raw.Zone() != "" || !safeResponderIP(ip) || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !caIPv6Unicast.Contains(ip)) {
			return nil
		}
		for _, block := range reservedCAAddresses {
			if block.Contains(ip) {
				return nil
			}
		}
	}
	if port == "" {
		port = "443"
	}
	return &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var last error
		for _, ip := range ips {
			var d net.Dialer
			c, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if e == nil {
				return c, nil
			}
			last = e
		}
		return nil, last
	}}
}
