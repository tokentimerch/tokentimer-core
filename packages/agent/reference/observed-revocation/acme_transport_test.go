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
	"sync/atomic"
	"testing"
)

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
		{"lost response", "lost", ACMEOutcomeUnknown, 1},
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
					if tc.mode == "redirect" {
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
			hook := func() error {
				if tc.mode == "hook" {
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
