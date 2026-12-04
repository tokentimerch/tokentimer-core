//go:build windows

package verifiedextraction

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreObservationStageRefusesUnavailableLease(t *testing.T) {
	args := []string{"--api-url", "https://fixture.invalid", "--workspace-id", "01234567-0123-4567-89ab-0123456789ab", "--prepare-for-observation", strings.Repeat("a", 32)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// Invalid/unavailable lease must refuse before extraction or slot lookup.
	slot := &StoreFreshPreparationSlot{}
	for _, c := range []struct {
		ctx  context.Context
		open func() bool
	}{{context.Background(), func() bool { return true }}, {ctx, nil}, {ctx, func() bool { return false }}} {
		r, err := slot.StageObservation(c.ctx, Candidate{}, args, c.open)
		if err == nil || !strings.Contains(err.Error(), "lease ended") || r != (RunResult{}) {
			t.Fatalf("unavailable lease reached staging: %+v %v", r, err)
		}
	}
}

func TestStoreStageReadbackVerifiesOriginalBytesAndIdentity(t *testing.T) {
	f := newReleaseFixture(t, strings.Repeat("a", 32))
	root := filepath.Join(f.parent, storeObservationStageName)
	app := filepath.Join(root, "app")
	state := filepath.Join(root, "state")
	for _, dir := range []string{root, app, state} {
		if err := createRestrictedDirectory(dir, f.sddl); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	digestOf := func(data []byte) string {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	args := []string{"--api-url", "https://fixture.invalid", "--workspace-id", "01234567-0123-4567-89ab-0123456789ab", "--prepare-for-observation", strings.Repeat("b", 32)}
	intent := ExecutionIntent{Transaction: f.txn, ArchiveSHA256: fixtureArchive}
	appFile := filepath.Join(app, "agent.js")
	appBytes := []byte("protected package fixture")
	write(appFile, appBytes)
	manifest := Manifest{Archive: Artifact{SHA256: fixtureArchive}, Files: []Entry{
		{Path: "package/agent.js", Size: int64(len(appBytes)), SHA256: digestOf(appBytes)},
	}}

	rootID, err := storeStageDirectoryIdentity(root)
	if err != nil {
		t.Fatal(err)
	}
	appID, err := storeStageDirectoryIdentity(app)
	if err != nil {
		t.Fatal(err)
	}
	config := []byte(`{"serverUrl":"https://fixture.invalid","workspaceId":"01234567-0123-4567-89ab-0123456789ab","observedRevocation":{"enabled":true,"allowedOrigins":[]}}`)
	configPath := filepath.Join(state, "config.json")
	write(configPath, config)
	baseline := storeObservationStageReceipt{
		SchemaVersion: 1, Transaction: intent.Transaction, ArchiveSHA256: intent.ArchiveSHA256,
		ObservationRunID: args[5], RootIdentity: rootID, AppIdentity: appID,
		PackageFingerprint: digestOf([]byte("F\tagent.js\t" + strings.ToUpper(digestOf(appBytes)))), ConfigSHA256: digestOf(config),
	}
	receiptPath := filepath.Join(root, "receipt.json")
	writeReceipt := func(receipt storeObservationStageReceipt) {
		t.Helper()
		data, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		write(receiptPath, data)
	}
	writeReceipt(baseline)
	write(filepath.Join(app, ".tokentimer-install-sha256"), []byte(strings.ToUpper(baseline.PackageFingerprint)))

	check := func(want string) {
		t.Helper()
		err := verifyStoreStage(f.parent, f.parentPolicy, manifest, intent, args)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("expected readback error %q, got %v", want, err)
		}
	}
	check("")
	stale := baseline
	stale.PackageFingerprint = strings.Repeat("e", 64)
	writeReceipt(stale)
	check("seal differs from the signed copied inventory")
	stale = baseline
	stale.ObservationRunID = strings.Repeat("d", 32)
	writeReceipt(stale)
	check("original observation transaction")
	stale = baseline
	stale.AppIdentity = rootID
	writeReceipt(stale)
	check("directory identity changed")

	altered := []byte(strings.Replace(string(config), "fixture.invalid", "another.invalid", 1))
	stale = baseline
	stale.ConfigSHA256 = digestOf(altered)
	writeReceipt(stale)
	write(configPath, altered)
	check("configuration differs")
	writeReceipt(baseline)
	write(configPath, config)
	write(appFile, []byte(strings.Repeat("x", len(appBytes))))
	check("application digest mismatch")
	write(appFile, appBytes)
	unexpected := filepath.Join(state, "bootstrap.env")
	write(unexpected, []byte("fixture"))
	check("unexpected state")
	if err := os.Remove(unexpected); err != nil {
		t.Fatal(err)
	}
	check("")

	link := filepath.Join(f.parent, "other.json")
	if err := os.Link(receiptPath, link); err != nil {
		t.Fatal(err)
	}
	check("invalid protected Store stage file")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(f.parent, "held-stage-readback")
	transfer, err := openStoreStageTransfer(root, target, rootID, f.parentPolicy)
	if err != nil {
		t.Fatal(err)
	}
	defer transfer.close()
	if err := transfer.activate(); err != nil {
		t.Fatal(err)
	}
	verifyOriginal := func(path string) {
		t.Helper()
		stage, err := holdVerifiedStoreStage(path, f.parentPolicy, manifest, intent, args, transfer.handle)
		if err != nil {
			t.Fatal(err)
		}
		defer stage.close()
		if stage.receipt != baseline {
			t.Fatal("receipt changed during the handle-bound transfer")
		}
	}
	verifyOriginal(target)
	if err := transfer.restore(); err != nil {
		t.Fatal(err)
	}
	verifyOriginal(root)
}

func TestStoreStageInvocationUsesGuardedArgumentsAndEnvironment(t *testing.T) {
	t.Setenv("TOKENTIMER_AGENT_STORE_STAGE_TRANSACTION", "ambient-untrusted")
	t.Setenv("TOKENTIMER_AGENT_BOOTSTRAP_TOKEN", "ambient-untrusted")
	root := t.TempDir()
	installer := filepath.Join(root, "stage-fixture.ps1")
	source := `$ErrorActionPreference='Stop'
if ($args.Count -ne 1 -or $args[0] -cne '--store-observation-stage-only') { exit 70 }
if ($env:TOKENTIMER_AGENT_STORE_STAGE_TRANSACTION -cne ('a' * 32)) { exit 71 }
if ($env:TOKENTIMER_AGENT_BOOTSTRAP_TOKEN) { exit 72 }
if ([Console]::In.Read() -ne -1) { exit 73 }
`
	if err := os.WriteFile(installer, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := invokeInstallerScoped(ctx, installer, root, nil, "", strings.Repeat("a", 32), strings.Repeat("b", 64), nil, true); err != nil {
		t.Fatal(err)
	}
}
