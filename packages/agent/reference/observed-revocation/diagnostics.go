package revocation

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"
)

// Reason codes explain why a check did not reach a verdict. They are part of
// the public contract in packages/contracts/certops/observed-revocation-reasons.json:
// add new codes there, and never rename or reuse an existing one.
const (
	ReasonOriginNotAllowed       = "origin_not_allowed"
	ReasonResponderUnreachable   = "responder_unreachable"
	ReasonResponderAddressDenied = "responder_address_denied"
	ReasonResponderRedirected    = "responder_redirected"
	ReasonResponderHTTPError     = "responder_http_error"
	ReasonResponderTLSUntrusted  = "responder_tls_untrusted"
	ReasonResponseTooLarge       = "response_too_large"
	ReasonResponseStale          = "response_stale"
	ReasonResponseInvalid        = "response_invalid"
	ReasonResponderUnknownStatus = "responder_unknown_status"
	ReasonUnsupportedFormat      = "unsupported_format"
	ReasonNoEndpointPublished    = "no_endpoint_published"
	ReasonChainUntrusted         = "chain_untrusted"
	ReasonChainUnavailable       = "chain_unavailable"
	ReasonChainAmbiguous         = "chain_ambiguous"
	ReasonTrustLimitsExceeded    = "trust_limits_exceeded"
)

// Endpoint outcomes that are not failure reasons.
const (
	OutcomeAnswered     = "answered"
	OutcomeNotContacted = "not_contacted"
)

const (
	ApprovalApproved    = "approved"
	ApprovalNotApproved = "not_approved"
	ApprovalUnsupported = "unsupported"
)

const (
	maxReportedEndpoints = 16
	maxReportedURL       = 512
	maxReportedCA        = 128
	maxHostLength        = 253
	maxEndpointsPerKind  = 8
)

// Endpoint is an address advertised by a certificate or CRL. Reporting it
// never implies that it was contacted; Outcome records whether it was.
type Endpoint struct {
	URL      string `json:"url"`
	Origin   string `json:"origin,omitempty"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	CA       string `json:"ca,omitempty"`
	Approval string `json:"approval"`
	Outcome  string `json:"outcome"`
}

type reasonError struct {
	reason   string
	endpoint string
	err      error
}

func (e *reasonError) Error() string { return e.err.Error() }
func (e *reasonError) Unwrap() error { return e.err }

func because(reason, format string, args ...any) error {
	return &reasonError{reason: reason, err: fmt.Errorf(format, args...)}
}

// atEndpoint attributes a failure to the delta CRL that caused it.
func atEndpoint(endpoint string, err error) error {
	return &reasonError{reason: reasonFor(err), endpoint: endpoint, err: err}
}

// reasonFor treats an unclassified verification error as an invalid response,
// never as evidence about the certificate.
func reasonFor(err error) string {
	var classified *reasonError
	if errors.As(err, &classified) {
		return classified.reason
	}
	return ReasonResponseInvalid
}

func transportReason(err error) string {
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	if errors.As(err, &verification) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.Is(err, errDistrustedResponder) {
		return ReasonResponderTLSUntrusted
	}
	return ReasonResponderUnreachable
}

// canonicalOrigin returns the comparison form used by the allowlist, with an
// explicit port, and the display form an operator enters in the configuration.
func canonicalOrigin(u *url.URL) (key, display string, ok bool) {
	if u == nil || u.User != nil || u.Hostname() == "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	defaultPort := map[string]string{"http": "80", "https": "443"}[scheme]
	if defaultPort == "" {
		return "", "", false
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" {
		port = defaultPort
	}
	key = scheme + "://" + net.JoinHostPort(host, port)
	display = key
	if port == defaultPort {
		display = strings.TrimSuffix(key, ":"+port)
	}
	return key, display, true
}

// originAllowed is the only allowlist decision. The report and the network
// layer share it so a displayed approval cannot differ from the enforced one.
func originAllowed(u *url.URL, allowedOrigins []string) bool {
	origin, _, ok := canonicalOrigin(u)
	if !ok {
		return false
	}
	for _, candidate := range allowedOrigins {
		a, err := url.Parse(candidate)
		if err != nil || a.RawQuery != "" || a.Fragment != "" || (a.Path != "" && a.Path != "/") {
			continue
		}
		if allowed, _, ok := canonicalOrigin(a); ok && allowed == origin {
			return true
		}
	}
	return false
}

// limitBytes keeps the encoded report small whatever the characters are.
func limitBytes(value string, max int) string {
	value = strings.ToValidUTF8(value, "")
	if len(value) <= max {
		return value
	}
	for max > 0 && !utf8.RuneStart(value[max]) {
		max--
	}
	return value[:max]
}

func limit(value string, max int) string {
	runes := []rune(strings.ToValidUTF8(value, ""))
	if len(runes) > max {
		runes = runes[:max]
	}
	return string(runes)
}

// describe drops credentials, query and fragment. The certificate remains the
// source of the full address; operators approve origins, not paths.
func describe(raw, kind, source, ca string, allowed []string) Endpoint {
	endpoint := Endpoint{Kind: kind, Source: source, CA: limit(ca, maxReportedCA), Approval: ApprovalUnsupported, Outcome: OutcomeNotContacted}
	u, err := url.Parse(raw)
	if err != nil {
		endpoint.URL = "invalid address"
		return endpoint
	}
	// A longer host cannot be resolved. Reporting it could exceed the size the
	// agent accepts from this helper, and so discard the verdict.
	if _, origin, ok := canonicalOrigin(u); ok && u.Fragment == "" && len(u.Hostname()) <= maxHostLength {
		endpoint.Origin = origin
		endpoint.Approval = ApprovalNotApproved
		if originAllowed(u, allowed) {
			endpoint.Approval = ApprovalApproved
		}
	}
	shown := *u
	shown.User, shown.RawQuery, shown.ForceQuery, shown.Fragment, shown.RawFragment = nil, "", false, "", ""
	endpoint.URL = limitBytes(shown.String(), maxReportedURL)
	return endpoint
}

func authorityName(cert *x509.Certificate) string {
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	return strings.Join(cert.Issuer.Organization, ", ")
}

// diagnosis collects what one check learned. It never influences a verdict.
type diagnosis struct {
	allowed   []string
	endpoints []Endpoint
	index     map[string]int
	total     int
}

func newDiagnosis(allowed []string) *diagnosis {
	return &diagnosis{allowed: allowed, index: make(map[string]int)}
}

func (d *diagnosis) add(raw, kind, source, ca string) int {
	key := source + "\x00" + ca + "\x00" + kind + "\x00" + raw
	if at, ok := d.index[key]; ok {
		return at
	}
	d.total++
	if len(d.endpoints) >= maxReportedEndpoints {
		d.index[key] = -1
		return -1
	}
	d.endpoints = append(d.endpoints, describe(raw, kind, source, ca, d.allowed))
	d.index[key] = len(d.endpoints) - 1
	return d.index[key]
}

// subject scopes a diagnosis to one certificate of the chain. A nil subject is
// valid and records nothing, so verification never depends on reporting.
type subject struct {
	report   *diagnosis
	source   string
	ca       string
	failures []string
}

func (d *diagnosis) subject(cert *x509.Certificate, source string) *subject {
	s := &subject{report: d, source: source, ca: authorityName(cert)}
	for _, endpoint := range cert.OCSPServer {
		d.add(endpoint, "ocsp", source, s.ca)
	}
	for _, endpoint := range cert.CRLDistributionPoints {
		d.add(endpoint, "crl", source, s.ca)
	}
	if urls, _, err := deltaURLs(cert.Extensions); err == nil {
		for _, endpoint := range urls {
			d.add(endpoint, "delta_crl", source, s.ca)
		}
	}
	return s
}

func (s *subject) responder(cert *x509.Certificate) *subject {
	if s == nil {
		return nil
	}
	return s.report.subject(cert, "ocsp_responder")
}

func (s *subject) outcome(kind, endpoint, outcome string) {
	if s == nil {
		return
	}
	if at := s.report.add(endpoint, kind, s.source, s.ca); at >= 0 {
		s.report.endpoints[at].Outcome = outcome
	}
}

func (s *subject) answered(kind, endpoint string) { s.outcome(kind, endpoint, OutcomeAnswered) }

func (s *subject) failed(kind, endpoint string, err error) {
	if s == nil {
		return
	}
	reason := reasonFor(err)
	s.failures = append(s.failures, reason)
	var classified *reasonError
	if errors.As(err, &classified) && classified.endpoint != "" {
		// The base CRL was usable; its delta is what needs attention.
		s.answered(kind, endpoint)
		kind, endpoint = "delta_crl", classified.endpoint
	}
	s.outcome(kind, endpoint, reason)
}

// reason prefers a failure at an approved responder, because that is what the
// operator already chose to rely on, then a missing approval, then a format
// this agent cannot use.
func (s *subject) reason(ctx context.Context) string {
	blocked, unsupported := false, false
	for _, failure := range s.failures {
		switch failure {
		case ReasonOriginNotAllowed:
			blocked = true
		case ReasonUnsupportedFormat:
			unsupported = true
		default:
			return failure
		}
	}
	switch {
	case blocked:
		return ReasonOriginNotAllowed
	case unsupported:
		return ReasonUnsupportedFormat
	case ctx.Err() != nil:
		return ReasonResponderUnreachable
	}
	return ReasonNoEndpointPublished
}

func chainSource(position int) string {
	if position == 0 {
		return "leaf"
	}
	return "issuer"
}

// DescribeEndpoints lists the addresses advertised by an observed certificate
// and the issuers available locally. It never contacts any of them and does
// not establish trust: a listed address still needs operator approval.
func DescribeEndpoints(leaf *x509.Certificate, candidates []*x509.Certificate, allowedOrigins []string) ([]Endpoint, int) {
	report := newDiagnosis(allowedOrigins)
	current := leaf
	for position := 0; current != nil && position < 9; position++ {
		if bytes.Equal(current.RawIssuer, current.RawSubject) {
			break
		}
		report.subject(current, chainSource(position))
		var next *x509.Certificate
		for _, candidate := range candidates {
			if candidate != nil && bytes.Equal(candidate.RawSubject, current.RawIssuer) && current.CheckSignatureFrom(candidate) == nil {
				next = candidate
				break
			}
		}
		current = next
	}
	return report.endpoints, report.total
}
