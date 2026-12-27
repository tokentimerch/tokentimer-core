package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMissingTrustIsUnknownNotInvalid(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(request{Leaf: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(bytes.NewReader(input), &out, now); err != nil {
		t.Fatal(err)
	}
	var result response
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Verdict != "unknown" || result.ChainStatus != "unknown" || result.Detail != "trust anchors unavailable" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestExplicitDistrustOnLeafAndSelectedChain(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	encode := func(raw []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	issue := func(tpl, parent *x509.Certificate, key, parentKey *ecdsa.PrivateKey) (*x509.Certificate, string) {
		raw, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cert, encode(raw)
	}
	ca := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rootKey := newKey()
	root, rootPEM := issue(ca(101, "root"), ca(101, "root"), rootKey, rootKey)
	interKey := newKey()
	inter, interPEM := issue(ca(102, "intermediate"), root, interKey, rootKey)
	leafKey := newKey()
	leaf, leafPEM := issue(&x509.Certificate{SerialNumber: big.NewInt(103), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}, inter, leafKey, interKey)
	check := func(req request) response {
		t.Helper()
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err = run(bytes.NewReader(data), &buf, now); err != nil {
			t.Fatal(err)
		}
		var out response
		if err = json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		denied *x509.Certificate
		detail string
	}{
		{"leaf", leaf, "certificate explicitly distrusted"}, {"observed intermediate", inter, "certificate chain explicitly distrusted"}, {"root", root, "certificate chain explicitly distrusted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha1.Sum(tc.denied.Raw)
			out := check(request{Leaf: leafPEM, Roots: []string{rootPEM}, Intermediates: []string{interPEM}, DeniedFingerprints: []string{hex.EncodeToString(sum[:])}})
			if out.Verdict != "unknown" || out.ChainStatus != "invalid" || out.Detail != tc.detail {
				t.Fatalf("unexpected result: %+v", out)
			}
		})
	}
	rootKeyB := newKey()
	rootB, rootPEMB := issue(ca(104, "other root"), ca(104, "other root"), rootKeyB, rootKeyB)
	_, alternatePEM := issue(ca(105, "intermediate"), rootB, interKey, rootKeyB)
	deniedIntermediate := sha1.Sum(inter.Raw)
	alt := check(request{Leaf: leafPEM, Roots: []string{rootPEM, rootPEMB}, Intermediates: []string{interPEM, alternatePEM}, DeniedFingerprints: []string{hex.EncodeToString(deniedIntermediate[:])}})
	if alt.ChainStatus != "valid" || alt.Verdict != "unknown" || alt.Detail != "revocation data unavailable or unsupported" {
		t.Fatalf("valid alternate chain was not selected: %+v", alt)
	}
}

func TestRejectsPrivateMaterialAndUnknownFields(t *testing.T) {
	if _, err := parseCertificate("-----BEGIN PRIVATE " + "KEY-----\nMAA=\n-----END PRIVATE " + "KEY-----\n"); err == nil {
		t.Fatal("accepted private material")
	}
	if err := run(bytes.NewBufferString(`{"unexpected":true}`), &bytes.Buffer{}, time.Now()); err == nil {
		t.Fatal("accepted unknown field")
	}
}

func TestUnsupportedSystemTrustDoesNotPoisonValidExplicitTrust(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	unsupportedDER := append([]byte(nil), rootDER...)
	serialOffset := bytes.Index(unsupportedDER, []byte{0x02, 0x01, 0x0a})
	if serialOffset < 0 {
		t.Fatal("fixture serial not found")
	}
	unsupportedDER[serialOffset+2] = 0x8a // Node/OpenSSL accepts this encoding; Go rejects a negative serial.
	if _, err := x509.ParseCertificate(unsupportedDER); err == nil {
		t.Fatal("unsupported system certificate unexpectedly parsed")
	}
	unsupportedPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: unsupportedDER}))
	tests := []struct {
		name          string
		req           request
		chain, detail string
	}{
		{"bad system root and intermediate", request{Leaf: leafPEM, Roots: []string{rootPEM}, SystemRoots: []string{unsupportedPEM}, SystemIntermediates: []string{unsupportedPEM}}, "valid", "revocation data unavailable or unsupported"},
		{"mixed system roots", request{Leaf: leafPEM, SystemRoots: []string{unsupportedPEM, rootPEM}}, "valid", "revocation data unavailable or unsupported"},
		{"bad explicit root", request{Leaf: leafPEM, Roots: []string{rootPEM, "unsupported"}}, "unknown", "invalid trust anchor"},
		{"bad explicit intermediate", request{Leaf: leafPEM, Roots: []string{rootPEM}, Intermediates: []string{"unsupported"}}, "unknown", "invalid intermediate"},
		{"only unsupported system root", request{Leaf: leafPEM, SystemRoots: []string{"unsupported"}}, "unknown", "trust anchors unavailable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input, err := json.Marshal(tc.req)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := run(bytes.NewReader(input), &out, now); err != nil {
				t.Fatal(err)
			}
			var result response
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Verdict != "unknown" || result.ChainStatus != tc.chain || result.Detail != tc.detail {
				t.Fatalf("unexpected result: %+v", result)
			}
		})
	}
}

func TestInspectListsAddressesWithoutTrustOrVerdict(t *testing.T) {
	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "app"}, Issuer: pkix.Name{CommonName: "app"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), CRLDistributionPoints: []string{"http://pki.example.test/a.crl"}}
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}, IsCA: true, BasicConstraintsValid: true, NotBefore: template.NotBefore, NotAfter: template.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for _, mode := range []string{"inspect", ""} {
		input, _ := json.Marshal(map[string]any{"leaf": leaf, "mode": mode, "allowedOrigins": []string{"http://pki.example.test"}, "intermediates": []string{"unreadable"}})
		var output bytes.Buffer
		if err := run(bytes.NewReader(input), &output, now); err != nil {
			t.Fatal(err)
		}
		var got response
		if err := json.Unmarshal(output.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Verdict != "unknown" || got.ValidUntil != nil || len(got.Endpoints) != 1 || got.Endpoints[0].Outcome != "not_contacted" || got.Endpoints[0].CA != "Example CA" || got.Endpoints[0].Approval != "approved" {
			t.Fatalf("mode %q: %+v", mode, got)
		}
		if want := map[string]string{"inspect": "", "": "chain_unavailable"}[mode]; got.Reason != want {
			t.Fatalf("mode %q: reason %q", mode, got.Reason)
		}
	}
	if err := run(strings.NewReader(`{"leaf":"","mode":"fetch"}`), &bytes.Buffer{}, now); err == nil {
		t.Fatal("accepted an unknown mode")
	}
}

func TestInspectReportsTheIssuerWithoutResolvingApprovedOrigins(t *testing.T) {
	var resolved atomic.Bool
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		resolved.Store(true)
		return nil, errors.New("inspection must stay local")
	}}
	t.Cleanup(func() { net.DefaultResolver = previous })

	now := time.Now().UTC().Truncate(time.Second)
	issue := func(n int64, name, origin string, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true}
		if name != "leaf" {
			tpl.IsCA, tpl.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
		}
		if origin != "" {
			tpl.CRLDistributionPoints = []string{origin + "/current.crl"}
		}
		if parent == nil {
			parent, signer = tpl, key
		}
		raw, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	}
	const leafOrigin, issuerOrigin = "http://leaf.example.test", "http://issuer.example.test"
	root, rootKey, rootPEM := issue(1, "root", "", nil, nil)
	issuer, issuerKey, issuerPEM := issue(2, "issuer", issuerOrigin, root, rootKey)
	_, _, leafPEM := issue(3, "leaf", leafOrigin, issuer, issuerKey)
	for _, group := range []string{"intermediates", "systemIntermediates"} {
		input, err := json.Marshal(map[string]any{"mode": "inspect", "leaf": leafPEM, group: []string{issuerPEM}, "roots": []string{rootPEM}, "allowedOrigins": []string{leafOrigin, issuerOrigin}})
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := run(bytes.NewReader(input), &output, now); err != nil {
			t.Fatal(err)
		}
		var got response
		if err := json.Unmarshal(output.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if resolved.Load() || got.Reason != "" || got.ChainStatus != "unknown" || len(got.Endpoints) != 2 {
			t.Fatalf("%s: DNS lookup %t, result %+v", group, resolved.Load(), got)
		}
		want := map[string]string{leafOrigin: "leaf", issuerOrigin: "issuer"}
		for _, item := range got.Endpoints {
			if item.Source != want[item.Origin] || item.Approval != "approved" || item.Outcome != "not_contacted" {
				t.Fatalf("unexpected endpoint: %+v", item)
			}
			delete(want, item.Origin)
		}
		if len(want) > 0 {
			t.Fatalf("missing endpoints: %v", want)
		}
	}
}

func TestAmbiguousChainAndReportSize(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	issue := func(serial int64, name string, isCA bool, parent *x509.Certificate, key, signer *ecdsa.PrivateKey, crls []string) (*x509.Certificate, string) {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, CRLDistributionPoints: crls}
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
		return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	check := func(req request) (response, int) {
		t.Helper()
		input, _ := json.Marshal(req)
		var output bytes.Buffer
		if err := run(bytes.NewReader(input), &output, now); err != nil {
			t.Fatal(err)
		}
		size := output.Len()
		var got response
		if err := json.Unmarshal(output.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got, size
	}
	oldKey, newRootKey, leafKey := newKey(), newKey(), newKey()
	oldRoot, oldRootPEM := issue(1, "Old Root", true, nil, oldKey, oldKey, nil)
	newRoot, newRootPEM := issue(2, "New Root", true, nil, newRootKey, newRootKey, nil)
	_, crossPEM := issue(3, "New Root", true, oldRoot, newRootKey, oldKey, nil)
	_, leafPEM := issue(4, "app", false, newRoot, leafKey, newRootKey, nil)
	got, _ := check(request{Leaf: leafPEM, Roots: []string{oldRootPEM, newRootPEM}, Intermediates: []string{crossPEM}})
	if got.Verdict != "unknown" || got.Reason != "chain_ambiguous" || got.EndpointCount == nil || *got.EndpointCount != 0 {
		t.Fatalf("cross-signed chain: %+v", got)
	}
	if got, _ = check(request{Leaf: leafPEM, Roots: make([]string, 513)}); got.Reason != "trust_limits_exceeded" {
		t.Fatalf("too much trust material: %+v", got)
	}
	// An unreadable certificate advertises an unknown number of addresses.
	if got, _ = check(request{Leaf: "unreadable", Mode: "inspect"}); got.EndpointCount != nil {
		t.Fatalf("unreadable certificate: %+v", got)
	}

	// The agent refuses a larger response and would lose the verdict with it.
	const agentLimit = 64 * 1024
	for _, filler := range []string{"a", "&", "%20", "\""} {
		var crls []string
		for i := 0; i < 20; i++ {
			crls = append(crls, "http://"+string(rune('a'+i))+strings.Repeat("h", 252)+"/"+strings.Repeat(filler, 14000), "http://"+string(rune('a'+i))+strings.Repeat("h", 14000)+"/")
		}
		parent, _ := issue(5, strings.Repeat("\u2028", 60), true, nil, newRootKey, newRootKey, nil)
		_, longPEM := issue(6, "app", false, parent, leafKey, newRootKey, crls)
		got, size := check(request{Leaf: longPEM, Mode: "inspect"})
		if got.EndpointCount == nil || *got.EndpointCount != 40 || size > agentLimit {
			t.Fatalf("filler %q: %d bytes, count %v", filler, size, got.EndpointCount)
		}
	}
}
