//go:build windows

// This command is not wired into releases. Before execution an independent
// trusted bootstrap or enforced App Control policy must authenticate the
// executable and its publisher; self-verification is not a trust boundary.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	verified "tokentimer-verified-extraction"
)

// The release signing build must set all policy fields before signing this
// executable. They are intentionally not command-line inputs and are never
// read from the downloaded manifest, archive or adjacent files.
var (
	trustedPublisherSHA256   string
	trustedRuntimeSHA256     string
	qualifiedInstallerSHA256 string
	qualifiedSourceCommit    string
	qualifiedVersion         string
	qualifiedArchitecture    string
	qualifiedArchiveName     string
	qualifiedManifestSHA256  string
	// Set only for the separately reviewed and signed Store preparation build.
	storePreparationLeaseBuild string
)

type trustPolicy struct {
	publisher, runtimePublisher, installer, commit, version, architecture string
	archiveName, manifestSHA256                                           string
}

func currentTrustPolicy() trustPolicy {
	return trustPolicy{trustedPublisherSHA256, trustedRuntimeSHA256, qualifiedInstallerSHA256,
		qualifiedSourceCommit, qualifiedVersion, qualifiedArchitecture, qualifiedArchiveName, qualifiedManifestSHA256}
}
func (p trustPolicy) validate() error {
	hash := regexp.MustCompile(`^[a-f0-9]{64}$`)
	commit := regexp.MustCompile(`^[a-f0-9]{40}$`)
	version := regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$`)
	if !hash.MatchString(p.publisher) || !hash.MatchString(p.runtimePublisher) || !hash.MatchString(p.installer) || !commit.MatchString(p.commit) || !version.MatchString(p.version) || (p.architecture != "amd64" && p.architecture != "arm64") || p.architecture != runtime.GOARCH {
		return fmt.Errorf("launcher lacks a valid release-bound trust policy")
	}
	if p.archiveName != "" || p.manifestSHA256 != "" {
		stem := "tokentimer-agent-" + p.version + "-windows-amd64-qualification-"
		if p.architecture != "amd64" || !hash.MatchString(p.manifestSHA256) ||
			(p.archiveName != stem+"adcs-proof-only.tgz" && p.archiveName != stem+"acme-store.tgz") {
			return errors.New("launcher lacks the exact qualification archive and CMS pins")
		}
	}
	return nil
}

func (p trustPolicy) verifyQualificationArchive(archiveName string, cms []byte) error {
	if p.archiveName == "" {
		if strings.Contains(archiveName, "-qualification-") {
			return errors.New("qualification archives require a dedicated launcher")
		}
		return nil
	}
	if archiveName != p.archiveName || fmt.Sprintf("%x", sha256.Sum256(cms)) != p.manifestSHA256 {
		return errors.New("qualification archive or CMS differs from this exact launcher")
	}
	return nil
}

func bounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || int64(len(b)) > limit {
		return nil, fmt.Errorf("invalid input size")
	}
	return b, nil
}
func main() {
	inspect := flag.Bool("inspect-quarantine", false, "inspect retained staging without changing it")
	inspectUpgrade := flag.Bool("inspect-upgrade-recovery", false, "inspect protected upgrade recovery without changing it")
	inspectSCM := flag.Bool("inspect-scm-recovery", false, "inspect current service failure actions without changing them")
	release := flag.String("release-quarantine-transaction", "", "unavailable until queued SCM actions can be excluded")
	acknowledge := flag.Bool("acknowledge-external-actors-stopped", false, "confirm that an operator stopped and reviewed all external actors")
	manifestPath := flag.String("manifest", "", "encapsulated signed CMS manifest")
	archivePath := flag.String("archive", "", "agent archive")
	sbomPath := flag.String("sbom", "", "SBOM")
	observationExpiry := flag.String("observation-lease-expires-unix-ms", "", "original Store preparation lease expiry")
	observationControl := flag.String("observation-lease-control-handle", "", "dedicated inherited Store preparation control pipe")
	flag.Parse()
	leaseRequested := false
	flag.Visit(func(option *flag.Flag) {
		if option.Name == "observation-lease-expires-unix-ms" || option.Name == "observation-lease-control-handle" {
			leaseRequested = true
		}
	})
	publicationBuild := storePreparationLeaseBuild == "qualification-native-publication"
	if storePreparationLeaseBuild != "" && storePreparationLeaseBuild != "true" && storePreparationLeaseBuild != "review-native-rollback" && !publicationBuild {
		fmt.Fprintln(os.Stderr, "invalid build policy for Store preparation")
		os.Exit(2)
	}
	if publicationBuild && os.Getenv("CERTOPS_ADCS_DISPOSABLE_LAB") != "1" {
		fmt.Fprintln(os.Stderr, "the owned disposable Store member is required for publication")
		os.Exit(2)
	}
	leaseBuild := storePreparationLeaseBuild != ""
	reviewRollback := storePreparationLeaseBuild == "review-native-rollback"
	if leaseRequested && (!leaseBuild || *inspect || *inspectUpgrade || *inspectSCM || *release != "" || *acknowledge) {
		fmt.Fprintln(os.Stderr, "Store preparation lease control is reserved for the separately signed preparation path")
		os.Exit(2)
	}
	if leaseBuild && (*release != "" || *acknowledge) {
		fmt.Fprintln(os.Stderr, "the supervised launcher cannot release quarantine")
		os.Exit(2)
	}
	policy := currentTrustPolicy()
	if err := policy.validate(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *release != "" || *acknowledge {
		if *inspect || *inspectUpgrade || *inspectSCM || *manifestPath != "" || *archivePath != "" || *sbomPath != "" || len(flag.Args()) != 0 {
			fmt.Fprintln(os.Stderr, "quarantine release does not accept package or installer arguments")
			os.Exit(2)
		}
		archive, err := verified.ReleaseQuarantineAfterOperatorReview(context.Background(), *release, *acknowledge)
		if err != nil {
			fmt.Fprintln(os.Stderr, "quarantine release refused:", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stdout, "Reviewed markers archived as", archive, "; staging directories remain in place.")
		return
	}
	if *inspectSCM {
		if *inspect || *inspectUpgrade || *manifestPath != "" || *archivePath != "" || *sbomPath != "" || len(flag.Args()) != 0 {
			fmt.Fprintln(os.Stderr, "inspection does not accept package or installer arguments")
			os.Exit(2)
		}
		report, err := verified.InspectServiceRecovery()
		if err != nil {
			fmt.Fprintln(os.Stderr, "service recovery inspection failed:", err)
			os.Exit(1)
		}
		if json.NewEncoder(os.Stdout).Encode(report) != nil {
			fmt.Fprintln(os.Stderr, "service recovery report could not be written")
			os.Exit(1)
		}
		return
	}
	if *inspectUpgrade {
		if *inspect || *manifestPath != "" || *archivePath != "" || *sbomPath != "" || len(flag.Args()) != 0 {
			fmt.Fprintln(os.Stderr, "inspection does not accept package or installer arguments")
			os.Exit(2)
		}
		report, err := verified.InspectUpgradeRecovery(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, "upgrade inspection failed:", err)
			os.Exit(1)
		}
		if json.NewEncoder(os.Stdout).Encode(report) != nil {
			fmt.Fprintln(os.Stderr, "upgrade report could not be written")
			os.Exit(1)
		}
		return
	}
	if *inspect {
		if *manifestPath != "" || *archivePath != "" || *sbomPath != "" || len(flag.Args()) != 0 {
			fmt.Fprintln(os.Stderr, "inspection does not accept package or installer arguments")
			os.Exit(2)
		}
		records, err := verified.InspectQuarantine(context.Background())
		if err != nil {
			fmt.Fprintln(os.Stderr, "quarantine inspection failed:", err)
			os.Exit(1)
		}
		if err := json.NewEncoder(os.Stdout).Encode(records); err != nil {
			fmt.Fprintln(os.Stderr, "quarantine report could not be written")
			os.Exit(1)
		}
		return
	}
	if *manifestPath == "" || *archivePath == "" || *sbomPath == "" {
		fmt.Fprintln(os.Stderr, "signed manifest, archive and SBOM are required")
		os.Exit(2)
	}
	cms, err := bounded(*manifestPath, 8<<20)
	if err != nil {
		fmt.Fprintln(os.Stderr, "manifest read failed")
		os.Exit(1)
	}
	archiveName := filepath.Base(*archivePath)
	if err := policy.verifyQualificationArchive(archiveName, cms); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	bootstrapToken := os.Getenv("TOKENTIMER_AGENT_BOOTSTRAP_TOKEN")
	var leaseOpen func() bool
	var freshSlot *verified.StoreFreshPreparationSlot
	var publication *storePreparationPipe
	if leaseBuild {
		if !leaseRequested {
			fmt.Fprintln(os.Stderr, "the original Store preparation lease is required")
			os.Exit(2)
		}
		expiresAt, pipe, err := storePreparationLeaseInputs(time.Now(), *observationExpiry, *observationControl, flag.Args(), bootstrapToken)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		control, err := startStorePreparationPipe(ctx, expiresAt, pipe, publicationBuild)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer control.close()
		leaseOpen = control.open
		ctx = control.ctx
		if publicationBuild {
			publication = control
		}
		freshSlot, err = verified.HoldStoreFreshPreparationSlot(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Store fresh slot refused:", err)
			os.Exit(1)
		}
		defer freshSlot.Close()
	}
	sbom, err := bounded(*sbomPath, 16<<20)
	if err != nil {
		fmt.Fprintln(os.Stderr, "SBOM read failed")
		os.Exit(1)
	}
	archive, err := os.Open(*archivePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "archive open failed")
		os.Exit(1)
	}
	defer archive.Close()
	candidate := verified.Candidate{CMS: cms, PublisherPin: policy.publisher, RuntimePublisherPin: policy.runtimePublisher, InstallerSHA256: policy.installer, SourceCommit: policy.commit, Version: policy.version, Architecture: policy.architecture, ArchiveName: archiveName, Archive: archive, SBOMName: filepath.Base(*sbomPath), SBOM: sbom}
	// Installer flags follow --; the bootstrap token is read from a protected
	// environment variable or prompted by the existing installer, never logged.
	if leaseOpen != nil && (ctx.Err() != nil || !leaseOpen()) {
		fmt.Fprintln(os.Stderr, "the original Store preparation lease ended")
		os.Exit(1)
	}
	if freshSlot != nil {
		if err := freshSlot.RecheckAbsence(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "Store slot changed before invocation:", err)
			os.Exit(1)
		}
	}
	var result verified.RunResult
	if publication != nil {
		result, err = freshSlot.PublishObservation(ctx, candidate, flag.Args(), leaseOpen, publication.report)
		publication.close()
		if err == nil && result.InstallerErr == nil && !result.ObservationStageRecorded {
			err = errors.New("the original Store publication disposition was not recorded")
		}
		if err != nil || result.InstallerErr != nil {
			fmt.Fprintln(os.Stderr, "Protected Store publication did not complete:", errors.Join(err, result.InstallerErr))
			os.Exit(1)
		}
		// Acceptance was decided while holding the original registration. The
		// peer checks the prepared frame and this exit, after which it may
		// observe the disabled service. Both quarantine markers are retained.
		return
	} else if reviewRollback {
		result, err = freshSlot.RehearseObservationRollback(ctx, candidate, flag.Args(), leaseOpen)
	} else if freshSlot != nil {
		result, err = freshSlot.StageObservation(ctx, candidate, flag.Args(), leaseOpen)
	} else {
		result, err = verified.RunCandidate(ctx, candidate, flag.Args(), bootstrapToken)
	}
	if freshSlot != nil && (err != nil || result.InstallerErr != nil || ctx.Err() != nil || !leaseOpen()) {
		readback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		readErr := freshSlot.RecheckAbsence(readback)
		cancel()
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "Store slot readback requires reconciliation:", readErr)
		} else {
			fmt.Fprintln(os.Stderr, "Store slot absence observed; installer actors and protected staging still require reconciliation.")
		}
	}
	if result.CleanupPending {
		fmt.Fprintln(os.Stderr, "Protected staging retained; operator reconciliation is required.")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent installation failed:", err)
		os.Exit(1)
	}
	if result.InstallerErr != nil {
		fmt.Fprintln(os.Stderr, "agent installation failed:", result.InstallerErr)
		os.Exit(1)
	}
	if leaseOpen != nil && (ctx.Err() != nil || !leaseOpen()) {
		fmt.Fprintln(os.Stderr, "the original Store preparation lease ended")
		os.Exit(1)
	}
	if freshSlot != nil {
		if !result.ObservationStageRecorded {
			fmt.Fprintln(os.Stderr, "The private Store observation stage was not verified.")
			os.Exit(1)
		}
		if reviewRollback {
			fmt.Fprintln(os.Stderr, "Store rollback rehearsal ended; protected staging requires operator reconciliation.")
		} else {
			fmt.Fprintln(os.Stderr, "Store observation stage recorded privately; service registration is pending review.")
		}
		// Existing install callers must never interpret staging as registration.
		os.Exit(3)
	}
}
