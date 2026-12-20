package revocation

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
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

type acmeGuard struct {
	base   http.RoundTripper
	origin string
	revoke string
	before func() error
	mu     sync.Mutex
	sent   bool
	status int
}

func (g *acmeGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	origin, err := acmeOrigin(r.URL.String())
	if err != nil || origin != g.origin {
		return nil, errors.New("ACME origin refused")
	}
	if r.Method == http.MethodPost {
		g.mu.Lock()
		if g.revoke == "" || r.URL.String() != g.revoke || g.sent {
			g.mu.Unlock()
			return nil, errors.New("ACME POST refused")
		}
		if err := g.before(); err != nil {
			g.mu.Unlock()
			return nil, errors.New("ACME send authorization failed")
		}
		g.sent = true
		g.mu.Unlock()
	}
	res, err := g.base.RoundTrip(r)
	if res != nil && r.Method == http.MethodPost {
		g.mu.Lock()
		g.status = res.StatusCode
		g.mu.Unlock()
	}
	return res, err
}

// RevokeACME requires BeforeSend to durably record possible submission and
// recheck authority before returning nil. It makes at most one revocation POST.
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
	for _, ip := range ips {
		if !safeResponderIP(ip) && !(allowLoopback && ip.IsLoopback()) {
			return ACMEPreSendFailure
		}
		if ip.IsPrivate() && !(allowLoopback && ip.IsLoopback()) {
			return ACMEPreSendFailure
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: req.Roots}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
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
	defer transport.CloseIdleConnections()
	guard := &acmeGuard{base: transport, origin: origin, before: req.BeforeSend}
	client := &acme.Client{Key: req.AccountKey, KID: acme.KeyID(req.AccountKID), DirectoryURL: req.DirectoryURL, HTTPClient: &http.Client{Transport: guard, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, RetryBackoff: func(int, *http.Request, *http.Response) time.Duration { return 0 }}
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
	sent, status := guard.sent, guard.status
	guard.mu.Unlock()
	if !sent {
		return ACMEPreSendFailure
	}
	// The ACME library returns nil for alreadyRevoked (HTTP 400) as well as
	// a successful response; both require independent status verification.
	if err == nil && (status == http.StatusOK || status == http.StatusBadRequest) {
		return ACMEAccepted
	}
	var acmeErr *acme.Error
	if errors.As(err, &acmeErr) && status >= 400 && status < 500 && status != 429 {
		return ACMERejected
	}
	return ACMEOutcomeUnknown
}
