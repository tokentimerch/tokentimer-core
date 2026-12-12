//go:build reviewedrecoveryexperiment && reviewediisobservation

package verifiedextraction

import (
	"strings"
	"testing"
)

func TestSignedIISMediaRejectsUnreviewedSelectionBeforeArming(t *testing.T) {
	candidate := Candidate{
		SourceCommit: iisMediaSource, Version: "0.21.0-rc.2", Architecture: "amd64",
		ArchiveName: iisArchiveName, SBOMName: iisSBOMName, PublisherPin: iisPublisherSHA256,
		RuntimePublisherPin: iisRuntimePublisherSHA256, InstallerSHA256: iisInstallerSHA256,
	}
	run := strings.Repeat("a", 32)
	if err := requireSignedIISMedia(candidate, iisArchiveSHA256, iisPrivateOrigin, run); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Candidate){
		"historical source":      func(c *Candidate) { c.SourceCommit = "12f570fdc8fc617c821a422ae0e189f916ba46c2" },
		"calibration source":     func(c *Candidate) { c.SourceCommit = "40a91d891bd0453b1dd2a26971f5a2039cb24940" },
		"foreign architecture":   func(c *Candidate) { c.Architecture = "arm64" },
		"foreign version":        func(c *Candidate) { c.Version = "0.20.0" },
		"foreign archive":        func(c *Candidate) { c.ArchiveName = "another.tgz" },
		"foreign SBOM":           func(c *Candidate) { c.SBOMName = "another.cdx.json" },
		"foreign signer":         func(c *Candidate) { c.PublisherPin = strings.Repeat("1", 64) },
		"foreign runtime signer": func(c *Candidate) { c.RuntimePublisherPin = strings.Repeat("2", 64) },
		"foreign installer":      func(c *Candidate) { c.InstallerSHA256 = strings.Repeat("3", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := candidate
			change(&changed)
			if err := requireSignedIISMedia(changed, iisArchiveSHA256, iisPrivateOrigin, run); err == nil {
				t.Fatal("unreviewed IIS candidate accepted")
			}
		})
	}
	for _, binding := range [][3]string{
		{strings.Repeat("b", 64), iisPrivateOrigin, run},
		{iisArchiveSHA256, "https://10.64.0.7", run},
		{iisArchiveSHA256, iisPrivateOrigin, strings.Repeat("A", 32)},
	} {
		if err := requireSignedIISMedia(candidate, binding[0], binding[1], binding[2]); err == nil {
			t.Fatal("unreviewed IIS binding accepted")
		}
	}
	if witness, err := ArmSignedIISInstalledMedia(candidate, iisArchiveSHA256, iisPrivateOrigin, run); witness != nil || err == nil {
		t.Fatal("admission without the actual signed archive armed a witness")
	}
	if witness, err := ArmStoreInstalledMedia(candidate, iisArchiveSHA256, iisPrivateOrigin, run); witness != nil || err == nil ||
		err.Error() != "reviewed Store checkpoint candidate required" {
		t.Fatal("default Store path did not keep its original candidate restriction")
	}
}
