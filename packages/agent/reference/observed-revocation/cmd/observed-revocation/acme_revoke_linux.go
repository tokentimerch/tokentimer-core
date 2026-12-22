package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/go-jose/go-jose/v4"

	revocation "tokentimer-observed-revocation"
)

type acmeCommand struct {
	AccountDirectory  string `json:"accountDirectory"`
	AccountID         string `json:"accountId"`
	AccountURI        string `json:"accountUri"`
	DirectoryURL      string `json:"directoryUrl"`
	ApprovedOrigin    string `json:"approvedOrigin"`
	CertificatePEM    string `json:"certificatePem"`
	CertificateSHA256 string `json:"certificateSha256"`
	IssuerPEM         string `json:"issuerPem"`
	IssuerSHA256      string `json:"issuerSha256"`
	Reason            *int   `json:"reason"`
}

var certbotID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func owned(info os.FileInfo, forbidden os.FileMode) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&forbidden == 0
}

func readAccountFile(root *os.Root, name string, forbidden os.FileMode) ([]byte, error) {
	const limit = 32 << 10
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || !owned(before, forbidden) {
		return nil, errors.New("unsafe Certbot account file")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() || !owned(info, forbidden) ||
		info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Size() < 1 || info.Size() > limit {
		return nil, errors.New("unsafe Certbot account file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	after, statErr := root.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(info, after) || !owned(after, forbidden) ||
		after.ModTime() != info.ModTime() || int64(len(data)) != info.Size() {
		clear(data)
		return nil, errors.New("could not read Certbot account file")
	}
	return data, nil
}

func loadCertbotSigner(directory, id, accountURI string) (crypto.Signer, error) {
	if !certbotID.MatchString(id) || !filepath.IsAbs(directory) || filepath.Base(directory) != id {
		return nil, errors.New("invalid Certbot account directory")
	}
	if resolved, err := filepath.EvalSymlinks(directory); err != nil || resolved != directory {
		return nil, errors.New("Certbot account directory must be a real local directory")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || !owned(info, 0o022) {
		return nil, errors.New("unsafe Certbot account directory")
	}
	registration, err := readAccountFile(root, "regr.json", 0o022)
	var record struct {
		URI string `json:"uri"`
	}
	if err != nil || json.Unmarshal(registration, &record) != nil || record.URI != accountURI || record.URI == "" {
		return nil, errors.New("Certbot registration disagrees with issuing account")
	}
	keyData, err := readAccountFile(root, "private_key.json", 0o077)
	if err != nil {
		return nil, err
	}
	defer clear(keyData)
	var jwk jose.JSONWebKey
	if json.Unmarshal(keyData, &jwk) != nil || !jwk.Valid() || jwk.IsPublic() {
		return nil, errors.New("invalid Certbot account key")
	}
	switch key := jwk.Key.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() >= 2048 && key.Validate() == nil {
			return key, nil
		}
	case *ecdsa.PrivateKey:
		if bits := key.Curve.Params().BitSize; bits == 256 || bits == 384 || bits == 521 {
			return key, nil
		}
	}
	return nil, errors.New("unsupported Certbot account key")
}

func origin(raw string, originOnly bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("invalid CA origin")
	}
	if originOnly && (u.Path != "" || u.RawQuery != "" || u.ForceQuery) {
		return "", errors.New("invalid approved CA origin")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

func decodeLine(sc *bufio.Scanner, dest any) error {
	if !sc.Scan() {
		return errors.New("missing revocation protocol line")
	}
	decoder := json.NewDecoder(bytes.NewReader(sc.Bytes()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return err
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("trailing revocation protocol input")
	}
	return nil
}

func fingerprint(cert *x509.Certificate) string {
	digest := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(digest[:])
}

func runACME(reader io.Reader, writer io.Writer) error {
	sc := bufio.NewScanner(reader)
	sc.Buffer(make([]byte, 4096), 128<<10)
	var req acmeCommand
	if err := decodeLine(sc, &req); err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	finish := func(status revocation.ACMEResult) error {
		return encoder.Encode(struct {
			Status revocation.ACMEResult `json:"status"`
		}{status})
	}
	approved, err := origin(req.ApprovedOrigin, true)
	directoryOrigin, directoryErr := origin(req.DirectoryURL, false)
	if err != nil || directoryErr != nil || approved != directoryOrigin || req.Reason == nil {
		return finish(revocation.ACMEPreSendFailure)
	}
	switch *req.Reason {
	case 0, 1, 3, 4, 5:
	default:
		return finish(revocation.ACMEPreSendFailure)
	}
	leaf, err := parseCertificate(req.CertificatePEM)
	issuer, issuerErr := parseCertificate(req.IssuerPEM)
	if err != nil || issuerErr != nil || fingerprint(leaf) != req.CertificateSHA256 ||
		fingerprint(issuer) != req.IssuerSHA256 || leaf.CheckSignatureFrom(issuer) != nil {
		return finish(revocation.ACMEPreSendFailure)
	}
	signer, err := loadCertbotSigner(req.AccountDirectory, req.AccountID, req.AccountURI)
	if err != nil {
		return finish(revocation.ACMEPreSendFailure)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return finish(revocation.ACMEPreSendFailure)
	}
	status := revocation.RevokeACME(context.Background(), revocation.ACMERequest{
		DirectoryURL: req.DirectoryURL, AccountKID: req.AccountURI, AccountKey: signer,
		CertificateDER: leaf.Raw, Roots: roots, Reason: *req.Reason,
		BeforeSend: func() error {
			if err := encoder.Encode(map[string]string{"stage": "before_send"}); err != nil {
				return err
			}
			var approval struct {
				Authorized bool `json:"authorized"`
			}
			if err := decodeLine(sc, &approval); err != nil || !approval.Authorized {
				return errors.New("ACME send refused by the agent")
			}
			return nil
		},
	})
	return finish(status)
}
