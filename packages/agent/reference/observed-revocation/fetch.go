package revocation

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// FetchPublicStatus allows only explicitly configured origins. DNS is resolved
// once, checked, and the connection is pinned to that result. Redirects and
// environment proxies are disabled. Signatures must be verified separately.
func FetchPublicStatus(ctx context.Context, raw string, allowedOrigins []string, post []byte, tlsRoots []*x509.Certificate) ([]byte, error) {
	return FetchPublicStatusWithDistrust(ctx, raw, allowedOrigins, post, tlsRoots, nil)
}

var errDistrustedResponder = errors.New("HTTPS responder certificate chain explicitly distrusted")

func statusTLSConfig(pool *x509.CertPool, denied map[[sha1.Size]byte]bool) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, VerifyConnection: func(state tls.ConnectionState) error {
		for _, chain := range state.VerifiedChains {
			allowed := len(chain) > 0
			for _, cert := range chain {
				if cert == nil || denied[sha1.Sum(cert.Raw)] {
					allowed = false
					break
				}
			}
			if allowed {
				return nil
			}
		}
		return errDistrustedResponder
	}}
}

// FetchPublicStatusWithDistrust preserves normal TLS verification and refuses
// explicitly distrusted certificates in every eligible responder chain.
func FetchPublicStatusWithDistrust(ctx context.Context, raw string, allowedOrigins []string, post []byte, tlsRoots []*x509.Certificate, denied map[[sha1.Size]byte]bool) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, because(ReasonUnsupportedFormat, "invalid responder URL")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if !originAllowed(u, allowedOrigins) {
		return nil, because(ReasonOriginNotAllowed, "responder origin not allowed")
	}
	// A non-system pool prevents platform chain builders from fetching AIA or
	// revocation URLs outside this module's egress policy during TLS setup.
	var pool *x509.CertPool
	if u.Scheme == "https" {
		if len(tlsRoots) == 0 {
			return nil, because(ReasonResponderTLSUntrusted, "HTTPS trust anchors unavailable")
		}
		pool = x509.NewCertPool()
		for _, root := range tlsRoots {
			if root == nil {
				return nil, because(ReasonResponderTLSUntrusted, "invalid HTTPS trust anchor")
			}
			pool.AddCert(root)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return nil, because(ReasonResponderUnreachable, "responder DNS unavailable")
	}
	for _, ip := range ips {
		if !safeResponderIP(ip) {
			return nil, because(ReasonResponderAddressDenied, "responder resolves to denied address")
		}
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: statusTLSConfig(pool, denied), DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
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
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	method := http.MethodGet
	var body io.Reader
	if post != nil {
		method = http.MethodPost
		body = bytes.NewReader(post)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if post != nil {
		req.Header.Set("Content-Type", "application/ocsp-request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, because(transportReason(err), "responder request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, because(ReasonResponderRedirected, "responder returned HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, because(ReasonResponderHTTPError, "responder returned HTTP %d", resp.StatusCode)
	}
	const maxBytes = 8 << 20
	result, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, because(ReasonResponderUnreachable, "responder response interrupted: %w", err)
	}
	if len(result) > maxBytes {
		return nil, because(ReasonResponseTooLarge, "response too large")
	}
	return result, nil
}

// Cloud metadata services outside the link-local ranges. Other private
// addresses stay available because internal PKI servers use them.
var metadataAddresses = map[netip.Addr]bool{
	netip.MustParseAddr("fd00:ec2::254"):   true, // AWS
	netip.MustParseAddr("fd20:ce::254"):    true, // Google Cloud
	netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud
	netip.MustParseAddr("168.63.129.16"):   true, // Azure platform
}

func safeResponderIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	return ip.IsValid() && !metadataAddresses[ip] && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && ip.String() != "255.255.255.255"
}
