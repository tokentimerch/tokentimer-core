//go:build windows

package verifiedextraction

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"tokentimer-verified-extraction/bootstraplock"
)

// lockVerifiedInstalledApp accepts only a manifest already authenticated with
// independent release policy. Its returned locks must remain held until every
// subsequent recovery operation is complete. Directory handles do not prevent
// a privileged actor from creating new children: callers must independently
// stop and review those actors and enforce the supplied ACL policy.
func lockVerifiedInstalledApp(app string, manifest Manifest, policy bootstraplock.Policy) (_ *bootstraplock.Locks, err error) {
	return lockInstalledAppTree(app, manifest, policy, false)
}

const installerFingerprint = ".tokentimer-install-sha256"

func lockInstalledAppTree(app string, manifest Manifest, policy bootstraplock.Policy, requireInstallerFingerprint bool) (*bootstraplock.Locks, error) {
	locks, err := bootstraplock.LockProtectedTree(app, policy)
	if err != nil {
		return nil, fmt.Errorf("active application tree is not protected")
	}
	if err := verifyLockedInstalledApp(app, manifest, requireInstallerFingerprint); err != nil {
		locks.Close()
		return nil, err
	}
	return locks, nil
}

// The caller keeps the original application tree locked while it is read.
func verifyLockedInstalledApp(app string, manifest Manifest, requireInstallerFingerprint bool) error {
	if len(manifest.Files) == 0 || len(manifest.Files) > maxFiles {
		return fmt.Errorf("invalid signed inventory")
	}
	expected := map[string]Entry{}
	directories := map[string]bool{".": true}
	for _, entry := range manifest.Files {
		name, e := canonical(entry.Path, false)
		if e != nil || !digest.MatchString(entry.SHA256) || entry.Size < 0 || entry.Size > maxFileBytes {
			return fmt.Errorf("invalid signed inventory")
		}
		name = filepath.FromSlash(name)
		key := strings.ToLower(name)
		if requireInstallerFingerprint && key == installerFingerprint {
			return fmt.Errorf("installer fingerprint cannot be an archive member")
		}
		if _, exists := expected[key]; exists {
			return fmt.Errorf("duplicate signed inventory path")
		}
		expected[key] = entry
		for d := filepath.Dir(name); d != "."; d = filepath.Dir(d) {
			directories[strings.ToLower(d)] = true
		}
	}
	seen := map[string]bool{}
	var records []string
	err := filepath.WalkDir(app, func(path string, item fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("application entry unavailable")
		}
		rel, e := filepath.Rel(app, path)
		if e != nil {
			return fmt.Errorf("application path unavailable")
		}
		key := strings.ToLower(rel)
		if item.IsDir() {
			if !directories[key] {
				return fmt.Errorf("unexpected application directory")
			}
			if requireInstallerFingerprint && rel != "." {
				records = append(records, "D\t"+rel)
			}
			return nil
		}
		if item.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("linked application entry")
		}
		if requireInstallerFingerprint && rel == installerFingerprint {
			return nil
		}
		entry, ok := expected[key]
		if !ok || seen[key] {
			return fmt.Errorf("unexpected application file")
		}
		seen[key] = true
		f, e := os.Open(path)
		if e != nil {
			return fmt.Errorf("application file unavailable")
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !info.Mode().IsRegular() || info.Size() != entry.Size {
			return fmt.Errorf("application size mismatch")
		}
		h := sha256.New()
		if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != entry.SHA256 {
			return fmt.Errorf("application digest mismatch")
		}
		if requireInstallerFingerprint {
			records = append(records, "F\t"+rel+"\t"+strings.ToUpper(entry.SHA256))
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(seen) != len(expected) {
		return fmt.Errorf("signed application file missing")
	}
	if requireInstallerFingerprint {
		return verifyInstallerFingerprint(app, records)
	}
	return nil
}

// Match the installer format while the application and marker are locked.
// Every file included in the fingerprint has already matched signed bytes.
func verifyInstallerFingerprint(app string, records []string) error {
	file, err := os.Open(filepath.Join(app, installerFingerprint))
	if err != nil {
		return fmt.Errorf("installed application fingerprint unavailable")
	}
	defer file.Close()
	actual, err := io.ReadAll(io.LimitReader(file, 65))
	sort.Strings(records)
	expected := sha256.Sum256([]byte(strings.Join(records, "\n")))
	if err != nil || string(actual) != strings.ToUpper(hex.EncodeToString(expected[:])) {
		return fmt.Errorf("installed application fingerprint differs")
	}
	return nil
}

type installedAppLock struct{ locks *bootstraplock.Locks }

func (l *installedAppLock) Close() error { l.locks.Close(); return nil }

// authenticatedActiveVerifier never accepts a manifest or release selection
// from the journal. Candidate policy is supplied by the authenticated caller.
func authenticatedActiveVerifier(c Candidate, policy bootstraplock.Policy) (func(string, string) (io.Closer, error), error) {
	return authenticatedInstalledVerifier(c, policy, false)
}

func authenticatedInstalledVerifier(c Candidate, policy bootstraplock.Policy, requireInstallerFingerprint bool) (func(string, string) (io.Closer, error), error) {
	content, err := VerifyCMS(c.CMS, c.PublisherPin)
	if err != nil {
		return nil, fmt.Errorf("signed application manifest rejected")
	}
	manifest, err := ParseManifest(content, c.SourceCommit, c.Version, c.Architecture, c.ArchiveName, c.SBOMName, c.SBOM)
	if err != nil {
		return nil, fmt.Errorf("signed application manifest rejected")
	}
	if err = requireQualifiedInstaller(manifest, c.InstallerSHA256); err != nil {
		return nil, fmt.Errorf("qualified installer mismatch")
	}
	if !digest.MatchString(c.RuntimePublisherPin) {
		return nil, fmt.Errorf("independent runtime publisher pin required")
	}
	return func(app, archiveSHA256 string) (io.Closer, error) {
		if manifest.Archive.SHA256 != archiveSHA256 {
			return nil, fmt.Errorf("signed archive does not match retained intent")
		}
		locks, err := lockInstalledAppTree(app, manifest, policy, requireInstallerFingerprint)
		if err != nil {
			return nil, err
		}
		if err = verifyAuthenticode(app, manifest.Files, manifest.Architecture, c.PublisherPin, c.RuntimePublisherPin); err != nil {
			locks.Close()
			return nil, fmt.Errorf("active application signatures rejected")
		}
		return &installedAppLock{locks}, nil
	}, nil
}
