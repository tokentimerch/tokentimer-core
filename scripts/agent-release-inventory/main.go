// Command agent-release-inventory creates an unsigned, deterministic inventory
// of the actual Windows agent release archive and its supplied SBOM. A separate
// trusted signing step must authenticate the resulting bytes before use. The
// caller must provide protected staging, source provenance, full SBOM schema
// validation and complete dependency/license coverage; this tool establishes
// only the minimum binary coverage and byte bindings below.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
)

const maxArchiveBytes = 128 << 20
const maxExpandedBytes = 256 << 20
const maxFiles = 20000
const qualificationManifest = "package/src/capabilities/qualified-capabilities.json"
const generatedQualification = "package/src/capabilities/qualified-capabilities.generated.js"

var sourcePattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`)
var segmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type artifact struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}
type entry struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type inventory struct {
	SchemaVersion int      `json:"schemaVersion"`
	SourceCommit  string   `json:"sourceCommit"`
	Version       string   `json:"version"`
	Architecture  string   `json:"architecture"`
	Archive       artifact `json:"archive"`
	SBOM          artifact `json:"sbom"`
	Files         []entry  `json:"files"`
}

type qualificationPolicy struct {
	profile            string
	capabilitiesSHA256 string
}

func (policy qualificationPolicy) archiveSuffix(arch string) (string, error) {
	if policy == (qualificationPolicy{}) {
		return "", nil
	}
	if (policy.profile != "adcs-proof-only" && policy.profile != "acme-store") ||
		arch != "amd64" || !digestPattern.MatchString(policy.capabilitiesSHA256) {
		return "", errors.New("Store qualification requires a reviewed amd64 profile and capability digest")
	}
	return "-qualification-" + policy.profile, nil
}

func (policy qualificationPolicy) verifyCapabilities(files []entry) error {
	if policy.profile == "" {
		return nil
	}
	var manifestSHA, generatedSHA string
	for _, file := range files {
		if file.Size > 0 {
			switch file.Path {
			case qualificationManifest:
				manifestSHA = file.SHA256
			case generatedQualification:
				generatedSHA = file.SHA256
			}
		}
	}
	if manifestSHA == "" || generatedSHA == "" ||
		checksum([]byte(manifestSHA+"\n"+generatedSHA+"\n")) != policy.capabilitiesSHA256 {
		return errors.New("archive capability files differ from the reviewed qualification digest")
	}
	return nil
}

type sbomHash struct {
	Alg           string `json:"alg"`
	Content       string `json:"content"`
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}
type sbomItem struct {
	Name             string            `json:"name"`
	SPDXID           string            `json:"SPDXID"`
	Hashes           []sbomHash        `json:"hashes"`
	Checksums        []sbomHash        `json:"checksums"`
	Licenses         []json.RawMessage `json:"licenses"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	LicenseConcluded string            `json:"licenseConcluded"`
}

// These checks establish minimum binary coverage, not complete SBOM schema or
// dependency coverage. The release pipeline must validate both separately.
func verifySBOMCoverage(items []sbomItem, files []entry, arch string) error {
	covered := map[string][]string{}
	nodeCovered := false
	var nodeHash string
	for _, f := range files {
		if f.Path == "package/runtime/"+arch+"/node.exe" {
			nodeHash = f.SHA256
		}
	}
	if nodeHash == "" {
		return errors.New("archive is missing its architecture-specific Node runtime")
	}
	for _, item := range items {
		declared := strings.TrimSpace(item.LicenseDeclared)
		concluded := strings.TrimSpace(item.LicenseConcluded)
		license := (declared != "" && declared != "NOASSERTION" && declared != "NONE") || (concluded != "" && concluded != "NOASSERTION" && concluded != "NONE")
		for _, raw := range item.Licenses {
			var value struct {
				License struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
				Expression string `json:"expression"`
			}
			if json.Unmarshal(raw, &value) == nil && (strings.TrimSpace(value.License.ID) != "" || strings.TrimSpace(value.License.Name) != "" || strings.TrimSpace(value.Expression) != "") {
				license = true
			}
		}
		for _, h := range append(append([]sbomHash{}, item.Hashes...), item.Checksums...) {
			algorithm, digest := h.Alg, h.Content
			if h.Algorithm != "" || h.ChecksumValue != "" {
				if h.Alg != "" || h.Content != "" {
					continue
				}
				algorithm, digest = h.Algorithm, h.ChecksumValue
			}
			algorithm = strings.ToUpper(strings.ReplaceAll(algorithm, "-", ""))
			if algorithm != "SHA256" || !regexp.MustCompile(`^[a-fA-F0-9]{64}$`).MatchString(digest) {
				continue
			}
			digest = strings.ToLower(digest)
			covered[digest] = append(covered[digest], strings.ToLower(item.Name))
			if digest == nodeHash && strings.Contains(strings.ToLower(item.Name), "node") && license {
				nodeCovered = true
			}
		}
	}
	if !nodeCovered {
		return errors.New("SBOM lacks Node runtime digest and license")
	}
	for _, f := range files {
		if strings.HasSuffix(strings.ToLower(f.Path), ".exe") {
			base := strings.TrimSuffix(strings.ToLower(path.Base(f.Path)), ".exe")
			base = strings.TrimSuffix(strings.TrimSuffix(base, "-amd64"), "-arm64")
			found := false
			for _, name := range covered[f.SHA256] {
				if strings.Contains(name, base) || (base == "tokentimer-agent-host" && strings.Contains(name, "windows-service-host")) {
					found = true
				}
			}
			if !found {
				return fmt.Errorf("SBOM lacks packaged executable identity and digest: %s", f.Path)
			}
		}
	}
	return nil
}

// Require the core files of both architecture packages before binding the SBOM.
// This inventory is for the current bundled Windows preflight. Historical
// generic tarballs are verified separately against their own source manifest.
func verifyRequiredFiles(files []entry, arch string) error {
	required := []string{
		"package/package.json", "package/LICENSE", "package/README.md",
		"package/bin/tokentimer-agent.js", "package/src/index.js",
		"package/scripts/install-agent.ps1", "package/src/acme/windows-command.ps1",
		"package/src/windows-material/connector.ps1",
		"package/src/windows-cert-store/find-predecessor.ps1",
		"package/src/windows-cert-store/inspect-pending-request.ps1",
		"package/src/windows-cert-store/inspect-store.ps1",
		"package/runtime/LICENSE",
		"package/runtime/manifest.json", "package/runtime/" + arch + "/node.exe",
	}
	for _, target := range []string{"amd64", "arm64"} {
		for _, family := range []string{"tokentimer-agent-host", "tokentimer-adcs-chain", "tokentimer-adcs-cmc", "tokentimer-observed-revocation-windows"} {
			required = append(required, "package/bin/"+family+"-"+target+".exe")
		}
	}
	present := make(map[string]int64, len(files))
	for _, file := range files {
		present[file.Path] = file.Size
	}
	for _, name := range required {
		if present[name] <= 0 {
			return fmt.Errorf("required package file missing or empty: %s", name)
		}
	}
	return nil
}

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Windows treats case, reserved DOS names, ADS syntax and trailing periods
// specially. Reject ambiguous names before the manifest reaches an extractor.
func cleanName(name string, directory bool) (string, error) {
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	if len(name) == 0 || len(name) > 1024 || strings.Contains(name, "\\") || strings.HasPrefix(name, "/") {
		return "", errors.New("invalid archive path")
	}
	parts := strings.Split(name, "/")
	if parts[0] != "package" {
		return "", errors.New("archive entry outside package")
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 255 || !segmentPattern.MatchString(part) || strings.HasSuffix(part, ".") || part == "." || part == ".." {
			return "", errors.New("ambiguous archive component")
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" ||
			regexp.MustCompile(`^(COM|LPT)[1-9]$`).MatchString(base) {
			return "", errors.New("reserved Windows archive component")
		}
	}
	if len(parts) == 1 && !directory {
		return "", errors.New("package root is not a file")
	}
	return name, nil
}

func listFiles(compressed []byte) ([]entry, error) {
	input := bytes.NewReader(compressed)
	zr, err := gzip.NewReader(input)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	zr.Multistream(false)
	tr := tar.NewReader(zr)
	seen := map[string]byte{}
	files := []entry{}
	var expanded int64
	var entries int
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		entries++
		if entries > maxFiles {
			return nil, errors.New("archive entry limit exceeded")
		}
		isDir := h.Typeflag == tar.TypeDir
		if !isDir && h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			return nil, fmt.Errorf("unsupported archive entry type %d", h.Typeflag)
		}
		name, err := cleanName(h.Name, isDir)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", h.Name, err)
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("duplicate archive path: %s", name)
		}
		seen[key] = h.Typeflag
		if isDir {
			if h.Size != 0 {
				return nil, errors.New("nonempty directory entry")
			}
			continue
		}
		if h.Size < 0 || h.Size > maxExpandedBytes-expanded || len(files) >= maxFiles {
			return nil, errors.New("archive content limit exceeded")
		}
		expanded += h.Size
		digest := sha256.New()
		n, err := io.Copy(digest, tr)
		if err != nil || n != h.Size {
			return nil, errors.New("truncated archive entry")
		}
		files = append(files, entry{Path: name, SHA256: hex.EncodeToString(digest.Sum(nil)), Size: n})
	}
	trailing, err := io.ReadAll(io.LimitReader(zr, 1<<20))
	if err != nil {
		return nil, err
	}
	for _, b := range trailing {
		if b != 0 {
			return nil, errors.New("unexpected trailing archive data")
		}
	}
	if len(trailing) == 1<<20 || input.Len() != 0 {
		return nil, errors.New("trailing compressed data")
	}
	if len(files) == 0 {
		return nil, errors.New("archive has no files")
	}
	for _, f := range files {
		for parent := path.Dir(f.Path); parent != "."; parent = path.Dir(parent) {
			if kind, ok := seen[strings.ToLower(parent)]; ok && kind != tar.TypeDir {
				return nil, fmt.Errorf("file is also parent directory: %s", parent)
			}
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func build(archiveName string, compressed, sbom []byte, sbomName, version, arch, source string, qualification qualificationPolicy) (inventory, error) {
	if !sourcePattern.MatchString(source) || !versionPattern.MatchString(version) || (arch != "amd64" && arch != "arm64") {
		return inventory{}, errors.New("invalid candidate metadata")
	}
	suffix, err := qualification.archiveSuffix(arch)
	if err != nil {
		return inventory{}, err
	}
	expected := fmt.Sprintf("tokentimer-agent-%s-windows-%s%s.tgz", version, arch, suffix)
	if archiveName != expected || path.Base(sbomName) != sbomName || !segmentPattern.MatchString(sbomName) || len(sbomName) > 255 {
		return inventory{}, errors.New("invalid artifact name")
	}
	if len(compressed) == 0 || len(compressed) > maxArchiveBytes || len(sbom) == 0 || len(sbom) > 16<<20 {
		return inventory{}, errors.New("artifact size invalid")
	}
	var sbomMetadata struct {
		SPDXVersion       string     `json:"spdxVersion"`
		SPDXID            string     `json:"SPDXID"`
		DocumentNamespace string     `json:"documentNamespace"`
		Packages          []sbomItem `json:"packages"`
		Files             []sbomItem `json:"files"`
		BOMFormat         string     `json:"bomFormat"`
		SpecVersion       string     `json:"specVersion"`
		Version           int        `json:"version"`
		Components        []sbomItem `json:"components"`
	}
	if err := json.Unmarshal(sbom, &sbomMetadata); err != nil {
		return inventory{}, errors.New("invalid SPDX or CycloneDX SBOM")
	}
	switch {
	case sbomMetadata.BOMFormat == "CycloneDX":
		if (sbomMetadata.SpecVersion != "1.4" && sbomMetadata.SpecVersion != "1.5" && sbomMetadata.SpecVersion != "1.6") || sbomMetadata.Version < 1 || len(sbomMetadata.Components) == 0 {
			return inventory{}, errors.New("incomplete CycloneDX SBOM")
		}
		for _, component := range sbomMetadata.Components {
			if strings.TrimSpace(component.Name) == "" {
				return inventory{}, errors.New("unnamed CycloneDX component")
			}
		}
	case sbomMetadata.SPDXVersion == "SPDX-2.3":
		if sbomMetadata.SPDXID != "SPDXRef-DOCUMENT" || sbomMetadata.DocumentNamespace == "" || len(sbomMetadata.Packages) == 0 {
			return inventory{}, errors.New("incomplete SPDX SBOM")
		}
		for _, pkg := range sbomMetadata.Packages {
			if strings.TrimSpace(pkg.Name) == "" || !strings.HasPrefix(pkg.SPDXID, "SPDXRef-") {
				return inventory{}, errors.New("invalid SPDX package")
			}
		}
	default:
		return inventory{}, errors.New("invalid SPDX or CycloneDX SBOM")
	}
	files, err := listFiles(compressed)
	if err != nil {
		return inventory{}, err
	}
	if err := qualification.verifyCapabilities(files); err != nil {
		return inventory{}, err
	}
	if err := verifyRequiredFiles(files, arch); err != nil {
		return inventory{}, err
	}
	items := append(append(sbomMetadata.Packages, sbomMetadata.Files...), sbomMetadata.Components...)
	if err := verifySBOMCoverage(items, files, arch); err != nil {
		return inventory{}, err
	}
	return inventory{
		SchemaVersion: 1, SourceCommit: source, Version: version, Architecture: arch,
		Archive: artifact{Name: archiveName, SHA256: checksum(compressed)},
		SBOM:    artifact{Name: sbomName, SHA256: checksum(sbom)}, Files: files,
	}, nil
}

func main() {
	archive := flag.String("archive", "", "Windows agent .tgz")
	sbom := flag.String("sbom", "", "SPDX or CycloneDX JSON SBOM")
	version := flag.String("version", "", "agent release version")
	arch := flag.String("architecture", "", "amd64 or arm64")
	source := flag.String("source-commit", "", "full source commit SHA")
	profile := flag.String("qualification-profile", "", "reviewed Store qualification profile")
	capabilities := flag.String("qualification-capabilities-sha256", "", "capability file digest from the reviewed native package check")
	output := flag.String("out", "", "new inventory output file")
	flag.Parse()
	if err := run(*archive, *sbom, *version, *arch, *source, *output, qualificationPolicy{*profile, *capabilities}); err != nil {
		fmt.Fprintln(os.Stderr, "agent-release-inventory:", err)
		os.Exit(1)
	}
}

func run(archive, sbom, version, arch, source, output string, qualification qualificationPolicy) error {
	if archive == "" || sbom == "" || output == "" {
		return errors.New("archive, sbom and out are required")
	}
	readInput := func(input string, limit int64) ([]byte, error) {
		before, err := os.Lstat(input)
		if err != nil {
			return nil, err
		}
		if !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > limit {
			return nil, errors.New("input size or type invalid")
		}
		f, err := os.Open(input)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
			return nil, errors.New("input changed before open")
		}
		data, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, err
		}
		after, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if int64(len(data)) != opened.Size() || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
			return nil, errors.New("input changed during read")
		}
		return data, nil
	}
	a, err := readInput(archive, maxArchiveBytes)
	if err != nil {
		return err
	}
	b, err := readInput(sbom, 16<<20)
	if err != nil {
		return err
	}
	v, err := build(path.Base(strings.ReplaceAll(archive, "\\", "/")), a, b, path.Base(strings.ReplaceAll(sbom, "\\", "/")), version, arch, source, qualification)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(encoded); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
