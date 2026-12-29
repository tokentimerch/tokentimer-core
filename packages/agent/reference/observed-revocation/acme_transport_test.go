package revocation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestACMEDirectPublicTransport(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	transport := acmeTransport([]netip.Addr{public, netip.MustParseAddr("2606:4700:4700::1111")}, "", nil, false)
	if transport == nil || transport.Proxy != nil {
		t.Fatal("a public CA requires a direct transport without a proxy")
	}
	for _, address := range []string{
		"127.0.0.1", "::1", "192.168.1.1", "10.0.0.2", "172.17.0.3", "fd00::1",
		"169.254.169.254", "168.63.129.16", "100.64.0.2", "100.127.255.255",
		"198.19.0.1", "240.0.0.1", "::ffff:100.64.0.1", "64:ff9b::1", "64:ff9b:1::1",
		"2002::1", "2001::1", "2001:db8::1", "192.0.2.2", "3fff::2",
	} {
		if acmeTransport([]netip.Addr{public, netip.MustParseAddr(address)}, "443", nil, false) != nil {
			t.Errorf("accepted mixed DNS answers containing %s", address)
		}
	}
}

func TestACMEGuardRequiresDirectoryOrigin(t *testing.T) {
	guard := &acmeGuard{origin: "ca.example:443"}
	r := httptest.NewRequest(http.MethodGet, "https://other.example/directory", nil)
	if _, err := guard.RoundTrip(r); err == nil || err.Error() != "ACME origin refused" {
		t.Fatalf("unexpected origin decision: %v", err)
	}
}

func TestACMETransport(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mode  string
		want  ACMEResult
		posts int32
	}{
		{"accepted", "ok", ACMEAccepted, 1},
		{"already revoked", "already", ACMEAccepted, 1},
		{"redirect", "redirect", ACMEPreSendFailure, 0},
		{"hook denied", "hook", ACMEPreSendFailure, 0},
		{"deadline passed during authorization", "expired", ACMEPreSendFailure, 0},
		{"lost response", "lost", ACMEOutcomeUnknown, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var server *httptest.Server
			var posts, redirects atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/other":
					redirects.Add(1)
					fallthrough
				case "/directory":
					if tc.mode == "redirect" && r.URL.Path == "/directory" {
						http.Redirect(w, r, "/other", http.StatusFound)
						return
					}
					fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"revokeCert":%q}`, server.URL+"/nonce", server.URL+"/account", server.URL+"/order", server.URL+"/revoke")
				case "/nonce":
					w.Header().Set("Replay-Nonce", "dGVzdG5vbmNl")
					w.WriteHeader(http.StatusNoContent)
				case "/revoke":
					posts.Add(1)
					var jws struct {
						Protected string `json:"protected"`
					}
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
						return
					}
					protected, err := base64.RawURLEncoding.DecodeString(jws.Protected)
					if err != nil {
						t.Error(err)
						return
					}
					var header struct {
						KID string `json:"kid"`
					}
					if err := json.Unmarshal(protected, &header); err != nil || header.KID != server.URL+"/account/1" {
						t.Errorf("wrong account KID: %q, %v", header.KID, err)
					}
					switch tc.mode {
					case "lost":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
					case "already":
						w.Header().Set("Content-Type", "application/problem+json")
						w.WriteHeader(http.StatusBadRequest)
						fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:alreadyRevoked"}`)
					default:
						w.WriteHeader(http.StatusOK)
					}
				default:
					http.NotFound(w, r)
				}
			})
			server = httptest.NewTLSServer(handler)
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hook := func() error {
				if tc.mode == "hook" {
					return errors.New("denied")
				}
				if tc.mode == "expired" {
					cancel()
				}
				return nil
			}
			result := revokeACME(ctx, ACMERequest{DirectoryURL: server.URL + "/directory", AccountKID: server.URL + "/account/1", AccountKey: key, CertificateDER: server.Certificate().Raw, Roots: roots, BeforeSend: hook}, true)
			if redirects.Load() != 0 {
				t.Fatal("followed a directory redirect")
			}
			if result != tc.want || posts.Load() != tc.posts {
				t.Fatalf("result=%s posts=%d, want %s/%d", result, posts.Load(), tc.want, tc.posts)
			}
		})
	}
}

type scriptedReply struct {
	code   int
	body   string
	hijack bool
}

func TestACMEPostPolicy(t *testing.T) {
	const unauthorized = `{"type":"urn:ietf:params:acme:error:unauthorized"}`
	const badNonce = `{"type":"urn:ietf:params:acme:error:badNonce"}`
	ok := scriptedReply{code: http.StatusOK}
	bad := scriptedReply{code: http.StatusBadRequest, body: badNonce}
	for _, tc := range []struct {
		name     string
		replies  []scriptedReply
		refuseAt int32
		want     ACMEResult
		posts    int32
	}{
		{"non-ACME 4xx", []scriptedReply{{code: http.StatusForbidden, body: "<html>no</html>"}}, 0, ACMEOutcomeUnknown, 1},
		{"ACME 4xx", []scriptedReply{{code: http.StatusForbidden, body: unauthorized}}, 0, ACMERejected, 1},
		{"ACME 429", []scriptedReply{{code: http.StatusTooManyRequests, body: unauthorized}}, 0, ACMEOutcomeUnknown, 1},
		{"HTTP 429 despite badNonce", []scriptedReply{{code: http.StatusTooManyRequests, body: badNonce}, ok}, 0, ACMEOutcomeUnknown, 1},
		{"HTTP 429 after badNonce", []scriptedReply{bad, {code: http.StatusTooManyRequests, body: badNonce}, ok}, 0, ACMEOutcomeUnknown, 2},
		{"HTTP 429 despite alreadyRevoked", []scriptedReply{{code: http.StatusTooManyRequests, body: `{"type":"urn:ietf:params:acme:error:alreadyRevoked"}`}}, 0, ACMEOutcomeUnknown, 1},
		{"server error", []scriptedReply{{code: http.StatusServiceUnavailable}}, 0, ACMEOutcomeUnknown, 1},
		{"badNonce then success", []scriptedReply{bad, ok}, 0, ACMEAccepted, 2},
		{"badNonce three times", []scriptedReply{bad, bad, bad}, 0, ACMERejected, 3},
		{"badNonce then lost reply", []scriptedReply{bad, {hijack: true}}, 0, ACMEOutcomeUnknown, 2},
		{"badNonce then unauthorized", []scriptedReply{bad, {code: http.StatusForbidden, body: unauthorized}}, 0, ACMERejected, 2},
		{"authorization refused at second POST", []scriptedReply{bad, ok}, 2, ACMERejected, 1},
		{"authorization refused at third POST", []scriptedReply{bad, bad, ok}, 3, ACMERejected, 2},
		{"authorization refused before first POST", []scriptedReply{ok}, 1, ACMEPreSendFailure, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			var server *httptest.Server
			var posts atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/directory":
					fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"revokeCert":%q}`, server.URL+"/nonce", server.URL+"/account", server.URL+"/order", server.URL+"/revoke")
				case "/nonce":
					w.Header().Set("Replay-Nonce", "dGVzdG5vbmNl")
					w.WriteHeader(http.StatusNoContent)
				case "/revoke":
					n := int(posts.Add(1))
					reply := ok
					if n <= len(tc.replies) {
						reply = tc.replies[n-1]
					}
					if reply.hijack {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close()
						return
					}
					if reply.body != "" {
						w.Header().Set("Content-Type", "application/problem+json")
					}
					w.WriteHeader(reply.code)
					fmt.Fprint(w, reply.body)
				default:
					http.NotFound(w, r)
				}
			})
			server = httptest.NewTLSServer(handler)
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			var calls atomic.Int32
			hook := func() error {
				if n := calls.Add(1); tc.refuseAt != 0 && n == tc.refuseAt {
					return errors.New("denied")
				}
				return nil
			}
			result := revokeACME(context.Background(), ACMERequest{DirectoryURL: server.URL + "/directory", AccountKID: server.URL + "/account/1", AccountKey: key, CertificateDER: server.Certificate().Raw, Roots: roots, BeforeSend: hook}, true)
			if result != tc.want || posts.Load() != tc.posts {
				t.Fatalf("result=%s posts=%d, want %s/%d", result, posts.Load(), tc.want, tc.posts)
			}
		})
	}
}
