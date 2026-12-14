//go:build windows && amd64 && reviewedrecoveryexperiment

package verifiedextraction

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestStoreMediaWitnessRequiresExactApprovedArchive(t *testing.T) {
	contents := "test archive"
	sha := fmt.Sprintf("%x", sha256.Sum256([]byte(contents)))
	if err := verifyStoreArchive(strings.NewReader(contents), sha); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{"", contents + "trailing bytes", "other archive"} {
		if err := verifyStoreArchive(strings.NewReader(other), sha); err == nil {
			t.Fatal("substituted archive accepted")
		}
	}
	candidate := Candidate{SourceCommit: "12f570fdc8fc617c821a422ae0e189f916ba46c2", Architecture: "amd64"}
	if witness, err := ArmStoreInstalledMedia(candidate, sha, "", strings.Repeat("a", 32)); witness != nil || err == nil {
		t.Fatal("armed without approved archive bytes")
	}
}

func TestStoreMediaWitnessAdmitsOnlyReviewedRecoveryAndCheckpointSources(t *testing.T) {
	run := strings.Repeat("a", 32)
	sha := strings.Repeat("b", 64)
	for _, source := range []string{
		"4d73f8d5459ce76fa7a3611d403b0a223ca8d3ac",
		"0000000000000000000000000000000000000000",
		"40a91d891bd0453b1dd2a26971f5a2039cb24940",
	} {
		witness, err := ArmStoreInstalledMedia(Candidate{SourceCommit: source, Architecture: "amd64"}, sha, "", run)
		if witness != nil || err == nil || err.Error() != "reviewed Store checkpoint candidate required" {
			t.Fatalf("historical or foreign source %s admitted: %v", source, err)
		}
	}
	for _, source := range []string{adcsReceiptRecoverySource, "12f570fdc8fc617c821a422ae0e189f916ba46c2"} {
		witness, err := ArmStoreInstalledMedia(Candidate{SourceCommit: source, Architecture: "amd64"}, sha, "", run)
		if witness != nil || err == nil || err.Error() == "reviewed Store checkpoint candidate required" {
			t.Fatalf("reviewed source %s blocked at the candidate gate: %v", source, err)
		}
	}
	if adcsReceiptRecoverySource != "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21" {
		t.Fatal("AD CS receipt-hold source drifted from the reviewed product media")
	}
}

func TestStoreMediaWitnessAcceptsOnlyExactInstalledServiceCommand(t *testing.T) {
	app := `C:\Program Files\TokenTimerAgent\app`
	const origin = "https://controller.lab.certops.test:8443"
	host := filepath.Join(app, "bin", "tokentimer-agent-host-amd64.exe")
	node := filepath.Join(app, "runtime", "amd64", "node.exe")
	entry := filepath.Join(app, "bin", "tokentimer-agent.js")
	verify := func(args []string, origin, startName string) error {
		return verifyStoreServiceConfig(mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
			ServiceStartName: startName, BinaryPathName: windows.ComposeCommandLine(args)}, app, origin)
	}
	if err := verify([]string{host, node, entry}, "", "LocalSystem"); err != nil {
		t.Fatal(err)
	}
	good := []string{host, "--prepared-server-url", origin, node, "--use-system-ca", entry}
	if err := verify(good, origin, "LocalSystem"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{node, node, entry}, {host, `C:\other\node.exe`, entry}, {host, node, `C:\other\tokentimer-agent.js`},
		{host, "--prepared-server-url", "https://other.invalid", node, entry},
		{host, "--prepared-server-url", origin, node, "--require", "loader.js", entry},
		{host, "--prepared-server-url", origin, node, entry, "--other"},
	} {
		if err := verify(args, origin, "LocalSystem"); err == nil {
			t.Fatal("foreign service launch accepted")
		}
	}
	if err := verify(good, origin, "LocalService"); err == nil {
		t.Fatal("foreign service account accepted")
	}
}

func TestStoreMediaWitnessRejectsStaleRunsAndUnboundExits(t *testing.T) {
	run := strings.Repeat("a", 32)
	binding := "TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=" + run
	if err := verifyStoreRunBinding([]string{binding}, run); err != nil {
		t.Fatal(err)
	}
	for _, entries := range [][]string{nil, {binding, binding}, {binding, "Node_Options=--require stale.js"},
		{binding, "NODE_PATH=other"}, {"TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=" + strings.Repeat("b", 32)}} {
		if err := verifyStoreRunBinding(entries, run); err == nil {
			t.Fatal("unsafe service environment accepted")
		}
	}
	if !storeCreationMatches(10, 11, 12) || storeCreationMatches(10, 10, 12) || storeCreationMatches(10, 13, 12) {
		t.Fatal("creation lifetime ordering differs")
	}
	witness := &StoreMediaWitness{}
	if _, err := witness.Bind(); err == nil {
		t.Fatal("unarmed witness bound")
	}
	if _, err := witness.ReadStopped(context.Background(), 12); err == nil {
		t.Fatal("unbound exits accepted")
	}
	if witness.HoldOriginalStoreReceipt() == nil || witness.ConfirmOriginalStoreReceiptHold() == nil {
		t.Fatal("unbound receipt hold accepted")
	}
}

func TestStoreWitnessNativeHoldStopsOwnedChild(t *testing.T) {
	const childEnv = "TT_STORE_NATIVE_HOLD_TEST_CHILD=1"
	if os.Getenv("TT_STORE_NATIVE_HOLD_TEST_CHILD") == "1" {
		_, _ = os.Stdout.Write([]byte{'r'})
		var input [1]byte
		if _, err := io.ReadFull(os.Stdin, input[:]); err == nil {
			_, _ = os.Stdout.Write(input[:])
		}
		os.Exit(0)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStoreWitnessNativeHoldStopsOwnedChild$")
	cmd.Env = append(os.Environ(), childEnv)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	var ready [1]byte
	if _, err := io.ReadFull(output, ready[:]); err != nil || ready[0] != 'r' {
		t.Fatalf("owned child not ready: %v", err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SUSPEND_RESUME|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := suspendStoreProcessHandle(h); err != nil {
		t.Fatal(err)
	}
	if _, err := input.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	returned := make(chan error, 1)
	go func() {
		var response [1]byte
		_, err := io.ReadFull(output, response[:])
		returned <- err
	}()
	select {
	case err := <-returned:
		t.Fatalf("held child ran or exited before interruption: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if state, err := windows.WaitForSingleObject(h, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("held child is not live: %d, %v", state, err)
	}
}

func TestStoreMediaWitnessRequiresInstallerFingerprintOfMeasuredFiles(t *testing.T) {
	app := t.TempDir()
	file := filepath.Join(app, installerFingerprint)
	records := []string{"F\tbin\\tokentimer-agent.js\t" + strings.Repeat("A", 64), "D\tbin"}
	want := fmt.Sprintf("%X", sha256.Sum256([]byte("D\tbin\n"+records[0])))
	if err := verifyInstallerFingerprint(app, records); err == nil {
		t.Fatal("missing installer fingerprint accepted")
	}
	for _, value := range []string{want + "\n", strings.ToLower(want), strings.Repeat("F", 64), want} {
		if err := os.WriteFile(file, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := verifyInstallerFingerprint(app, records); (err == nil) != (value == want) {
			t.Fatalf("installer fingerprint validation differs: %v", err)
		}
	}
}

func TestStoreMediaWitnessLocksInstalledFingerprintWithPayload(t *testing.T) {
	fixture := newReleaseFixture(t, strings.Repeat("f", 32))
	app := filepath.Join(filepath.Dir(filepath.Dir(fixture.journal)), "app")
	if err := createRestrictedDirectory(app, fixture.sddl); err != nil {
		t.Fatal(err)
	}
	content := []byte("approved entrypoint")
	sum := sha256.Sum256(content)
	entry := Entry{Path: "package/agent.js", SHA256: fmt.Sprintf("%x", sum), Size: int64(len(content))}
	manifest := Manifest{Files: []Entry{entry}}
	if err := os.WriteFile(filepath.Join(app, "agent.js"), content, 0600); err != nil {
		t.Fatal(err)
	}
	seal := filepath.Join(app, installerFingerprint)
	writeSeal := func(value string) {
		t.Helper()
		if err := os.WriteFile(seal, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeSeal(strings.Repeat("0", 64))
	if locks, err := lockInstalledAppTree(app, manifest, fixture.parentPolicy, true); err == nil {
		locks.Close()
		t.Fatal("forged installer fingerprint accepted")
	}
	writeSeal(fmt.Sprintf("%X", sha256.Sum256([]byte("F\tagent.js\t"+strings.ToUpper(entry.SHA256)))))
	locks, err := lockInstalledAppTree(app, manifest, fixture.parentPolicy, true)
	if err != nil {
		t.Fatal(err)
	}
	defer locks.Close()
	if err := os.WriteFile(seal, []byte("replaced"), 0600); err == nil {
		t.Fatal("attested fingerprint allowed replacement")
	}
	locks.Close()
	if strict, err := lockVerifiedInstalledApp(app, manifest, fixture.parentPolicy); err == nil {
		strict.Close()
		t.Fatal("the existing upgrade verifier accepted an unexpected file")
	}
}
