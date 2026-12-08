//go:build windows && amd64 && reviewedrecoveryexperiment && !reviewediisobservation

package verifiedextraction

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestStoreWitnessAcceptsAdmittedProductSource(t *testing.T) {
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte("test archive")))
	run := strings.Repeat("a", 32)

	// Admitted product source passes the source gate and fails on missing archive bytes,
	// whereas an unreviewed commit fails closed at the source gate.
	admitted := Candidate{SourceCommit: admittedProductStoreSource, Architecture: "amd64"}
	if _, err := ArmStoreCollectorInstalledMedia(admitted, sha, "", run); err == nil || err.Error() == "reviewed Store checkpoint candidate required" {
		t.Fatalf("admitted product source rejected at source gate: %v", err)
	}

	unreviewed := Candidate{SourceCommit: strings.Repeat("0", 40), Architecture: "amd64"}
	if _, err := ArmStoreCollectorInstalledMedia(unreviewed, sha, "", run); err == nil || err.Error() != "reviewed Store checkpoint candidate required" {
		t.Fatalf("unreviewed source was not rejected at source gate: %v", err)
	}

	badArch := Candidate{SourceCommit: admittedProductStoreSource, Architecture: "arm64"}
	if _, err := ArmStoreCollectorInstalledMedia(badArch, sha, "", run); err == nil || err.Error() != "reviewed Store checkpoint candidate required" {
		t.Fatalf("wrong architecture was not rejected: %v", err)
	}
}
