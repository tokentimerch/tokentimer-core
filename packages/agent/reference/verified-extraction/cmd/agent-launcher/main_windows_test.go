//go:build windows

package main

import (
	"crypto/sha256"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestTrustPolicyIsReleaseBoundAndFailsClosed(t *testing.T) {
	p := trustPolicy{publisher: strings.Repeat("a", 64), runtimePublisher: strings.Repeat("b", 64), installer: strings.Repeat("c", 64), commit: strings.Repeat("d", 40), version: "0.18.2", architecture: runtime.GOARCH}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*trustPolicy){
		"publisher":         func(p *trustPolicy) { p.publisher = "" },
		"runtime publisher": func(p *trustPolicy) { p.runtimePublisher = strings.Repeat("A", 64) },
		"installer":         func(p *trustPolicy) { p.installer = "" },
		"commit":            func(p *trustPolicy) { p.commit = "" },
		"version":           func(p *trustPolicy) { p.version = "latest" },
		"architecture":      func(p *trustPolicy) { p.architecture = "x86" },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			if q.validate() == nil {
				t.Fatal("incomplete policy accepted")
			}
		})
	}
	if (trustPolicy{}).validate() == nil {
		t.Fatal("empty build policy accepted")
	}
}

func TestQualificationLauncherPinsTheExactArchiveAndCMS(t *testing.T) {
	const name = "tokentimer-agent-0.21.0-rc.2-windows-amd64-qualification-"
	cms := []byte("fixture for the protected signed inventory")
	p := trustPolicy{publisher: strings.Repeat("a", 64), runtimePublisher: strings.Repeat("b", 64),
		installer: strings.Repeat("c", 64), commit: strings.Repeat("d", 40), version: "0.21.0-rc.2", architecture: runtime.GOARCH}
	if err := p.verifyQualificationArchive("tokentimer-agent-0.21.0-rc.2-windows-amd64.tgz", cms); err != nil {
		t.Fatal(err)
	}
	if p.verifyQualificationArchive(name+"acme-store.tgz", cms) == nil {
		t.Fatal("unbound launcher accepted an opt-in archive")
	}
	p.archiveName = name + "adcs-proof-only.tgz"
	if p.validate() == nil {
		t.Fatal("missing CMS pin was accepted")
	}
	p.manifestSHA256 = fmt.Sprintf("%x", sha256.Sum256(cms))
	if runtime.GOARCH != "amd64" {
		if p.validate() == nil {
			t.Fatal("non-amd64 opt-in launcher was accepted")
		}
		return
	}
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	if err := p.verifyQualificationArchive(p.archiveName, cms); err != nil {
		t.Fatal(err)
	}
	if p.verifyQualificationArchive(name+"acme-store.tgz", cms) == nil ||
		p.verifyQualificationArchive(p.archiveName, []byte("wrong authenticated package")) == nil {
		t.Fatal("qualification launcher accepted a substituted archive or CMS")
	}
	p.archiveName = "tokentimer-agent-0.21.0-windows-amd64-qualification-adcs-proof-only.tgz"
	if p.validate() == nil {
		t.Fatal("archive of another version accepted")
	}
}
