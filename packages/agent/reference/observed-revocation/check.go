package revocation

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/ocsp"
)

type ChainResult struct {
	Verdict                        string
	CheckedAt                      time.Time
	ValidUntil                     time.Time
	Detail                         string
	RevokedIssuerFingerprintSha256 string
	// Reason is a stable code, set only when no verdict was reached.
	Reason        string
	Endpoints     []Endpoint
	EndpointCount int
}

// CheckChain checks each non-root certificate on an already validated chain.
// Missing, invalid, unsupported or unauthorized revocation data stays unknown.
func CheckChain(ctx context.Context, chain []*x509.Certificate, allowedOrigins []string, tlsRoots []*x509.Certificate, now time.Time) ChainResult {
	return checkChain(ctx, chain, allowedOrigins, tlsRoots, now, FetchPublicStatus)
}

func CheckChainWithDistrust(ctx context.Context, chain []*x509.Certificate, allowedOrigins []string, tlsRoots []*x509.Certificate, denied map[[sha1.Size]byte]bool, now time.Time) ChainResult {
	return checkChain(ctx, chain, allowedOrigins, tlsRoots, now, func(ctx context.Context, endpoint string, allowed []string, post []byte, roots []*x509.Certificate) ([]byte, error) {
		return FetchPublicStatusWithDistrust(ctx, endpoint, allowed, post, roots, denied)
	})
}

type statusFetcher func(context.Context, string, []string, []byte, []*x509.Certificate) ([]byte, error)

func checkChain(ctx context.Context, chain []*x509.Certificate, allowedOrigins []string, tlsRoots []*x509.Certificate, now time.Time, fetch statusFetcher) (result ChainResult) {
	result = ChainResult{Verdict: "unknown", CheckedAt: now}
	if len(chain) < 2 || len(chain) > 10 || now.IsZero() {
		result.Detail = "validated chain unavailable"
		result.Reason = ReasonChainUnavailable
		return result
	}
	report := newDiagnosis(allowedOrigins)
	subjects := make([]*subject, len(chain)-1)
	for i, cert := range chain[:len(chain)-1] {
		if cert != nil {
			subjects[i] = report.subject(cert, chainSource(i))
		}
	}
	defer func() { result.Endpoints, result.EndpointCount = report.endpoints, report.total }()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var expiry time.Time
	unknown := false
	for i := 0; i < len(chain)-1; i++ {
		cert, issuer := chain[i], chain[i+1]
		if cert == nil || issuer == nil {
			result.Detail = "chain certificate missing"
			result.Reason = ReasonChainUnavailable
			return result
		}
		if err := cert.CheckSignatureFrom(issuer); err != nil {
			result.Detail = "chain signature invalid"
			result.Reason = ReasonChainUntrusted
			return result
		}
		verdict, until := checkCertificate(ctx, cert, issuer, allowedOrigins, tlsRoots, now, fetch, subjects[i])
		if verdict == "revoked" {
			result.Reason = ""
			if i == 0 {
				result.Verdict = "revoked"
			} else {
				result.Verdict = "issuer_revoked"
				fingerprint := sha256.Sum256(cert.Raw)
				result.RevokedIssuerFingerprintSha256 = hex.EncodeToString(fingerprint[:])
			}
			result.ValidUntil = until
			return result
		}
		if verdict != "good" {
			unknown = true
			if result.Reason == "" {
				result.Reason = subjects[i].reason(ctx)
			}
			continue
		}
		if expiry.IsZero() || until.Before(expiry) {
			expiry = until
		}
	}
	if unknown {
		result.Detail = "revocation data unavailable or unsupported"
		return result
	}
	result.Verdict = "good"
	result.ValidUntil = expiry
	return result
}

func checkCertificate(ctx context.Context, cert, issuer *x509.Certificate, allowed []string, tlsRoots []*x509.Certificate, now time.Time, fetch statusFetcher, report *subject) (string, time.Time) {
	request, err := ocsp.CreateRequest(cert, issuer, nil)
	if err == nil {
		for i, endpoint := range cert.OCSPServer {
			if i >= maxEndpointsPerKind || ctx.Err() != nil {
				break
			}
			der, err := fetch(ctx, endpoint, allowed, request, tlsRoots)
			if err != nil {
				report.failed("ocsp", endpoint, err)
				continue
			}
			var delegate *subject
			delegateRevoked := false
			verdict, until, err := CheckOCSP(der, cert, issuer, now, func(responder *x509.Certificate) (string, time.Time) {
				delegate = report.responder(responder)
				status, until := checkCRL(ctx, responder, issuer, allowed, tlsRoots, now, fetch, delegate)
				delegateRevoked = status == "revoked"
				return status, until
			})
			if err == nil && verdict != "unknown" {
				report.answered("ocsp", endpoint)
				return verdict, until
			}
			if errors.Is(err, errResponderUnverified) && delegate != nil && !delegateRevoked {
				// The responder answered; its own certificate is what could
				// not be checked, so report the cause of that nested check.
				err = because(delegate.reason(ctx), "delegated responder: %w", err)
			}
			report.failed("ocsp", endpoint, err)
		}
	}
	return checkCRL(ctx, cert, issuer, allowed, tlsRoots, now, fetch, report)
}

func checkCRL(ctx context.Context, cert, issuer *x509.Certificate, allowed []string, tlsRoots []*x509.Certificate, now time.Time, fetch statusFetcher, report *subject) (string, time.Time) {
	complete := fullCRLDistributionPoints(cert)
	for i, endpoint := range cert.CRLDistributionPoints {
		if i >= maxEndpointsPerKind || ctx.Err() != nil {
			break
		}
		der, err := fetch(ctx, endpoint, allowed, nil, tlsRoots)
		if err != nil {
			report.failed("crl", endpoint, err)
			continue
		}
		verdict, until, err := checkBaseAndDelta(ctx, der, cert, issuer, allowed, tlsRoots, now, complete, func(ctx context.Context, delta string, allowed []string, post []byte, roots []*x509.Certificate) ([]byte, error) {
			body, err := fetch(ctx, delta, allowed, post, roots)
			if err == nil {
				report.answered("delta_crl", delta)
			}
			return body, err
		})
		if err == nil && verdict != "unknown" {
			report.answered("crl", endpoint)
			return verdict, until
		}
		report.failed("crl", endpoint, err)
	}
	return "unknown", time.Time{}
}

// Go exposes CRL URLs but not distribution-point reason masks or CRL issuers.
// A CRL can establish good only when every point uses the simple full-name
// form with no restricted reasons or alternate issuer. Unknown tags fail safe.
func fullCRLDistributionPoints(cert *x509.Certificate) bool {
	if cert == nil || len(cert.CRLDistributionPoints) == 0 {
		return false
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			continue
		}
		var sequence asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &sequence); err != nil || len(rest) != 0 || sequence.Tag != asn1.TagSequence {
			return false
		}
		data := sequence.Bytes
		points := 0
		for len(data) > 0 {
			var point asn1.RawValue
			var err error
			data, err = asn1.Unmarshal(data, &point)
			if err != nil || point.Tag != asn1.TagSequence || !point.IsCompound {
				return false
			}
			fields := point.Bytes
			count := 0
			for len(fields) > 0 {
				var field asn1.RawValue
				fields, err = asn1.Unmarshal(fields, &field)
				if err != nil || field.Class != asn1.ClassContextSpecific || field.Tag != 0 || !field.IsCompound {
					return false
				}
				var name asn1.RawValue
				if rest, e := asn1.Unmarshal(field.Bytes, &name); e != nil || len(rest) != 0 || name.Class != asn1.ClassContextSpecific || name.Tag != 0 || !name.IsCompound {
					return false
				}
				count++
			}
			if count != 1 {
				return false
			}
			points++
		}
		return points > 0
	}
	return false
}
