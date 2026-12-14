//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const fixtureApplianceKey = "TT_TEST_APPLIANCE_LEDGER_HKCU"

var applianceFixtureName = regexp.MustCompile(`^TokenTimerApplianceLedgerTest-[a-f0-9]{32}$`)

func applianceFixtureACL() (map[string]bool, string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", err
	}
	sid := user.User.Sid.String()
	trusted := map[string]bool{sid: true, "S-1-5-18": true, "S-1-5-32-544": true}
	return trusted, applianceLedgerSDDL + "(A;;KA;;;" + sid + ")", nil
}

// The Go test executable serves the identical request/ledger implementation
// against a test-owned HKCU key. The packaged host has no HKCU command or override.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == applianceLedgerCommand {
		name := os.Getenv(fixtureApplianceKey)
		if !applianceFixtureName.MatchString(name) {
			os.Exit(1)
		}
		trusted, sddl, err := applianceFixtureACL()
		if err != nil {
			os.Exit(1)
		}
		key, err := openApplianceKey(registry.CURRENT_USER, name, registry.QUERY_VALUE|registry.CREATE_SUB_KEY|windows.READ_CONTROL)
		if err != nil {
			os.Exit(1)
		}
		err = runApplianceLedger(key, trusted, sddl, os.Stdin, os.Stdout)
		key.Close()
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func newApplianceFixture(t *testing.T) (string, registry.Key, map[string]bool, string) {
	t.Helper()
	trusted, sddl, err := applianceFixtureACL()
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	name := "TokenTimerApplianceLedgerTest-" + hex.EncodeToString(nonce)
	key, existed, err := registry.CreateKey(registry.CURRENT_USER, name, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil || existed {
		t.Fatalf("create private fixture: %v (already existed %v)", err, existed)
	}
	t.Cleanup(func() {
		children, err := key.ReadSubKeyNames(-1)
		if err == nil {
			for _, child := range children {
				if !strings.HasPrefix(child, "Owner-") && !strings.HasPrefix(child, "Intent-") &&
					!strings.HasPrefix(child, "Checkpoint-") && !strings.HasPrefix(child, "Exclusion-") {
					t.Errorf("unexpected fixture key %s", child)
					continue
				}
				if err := registry.DeleteKey(key, child); err != nil {
					t.Errorf("remove fixture record: %v", err)
				}
			}
		}
		key.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, name); err != nil {
			t.Errorf("remove fixture root: %v", err)
		}
	})
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetSecurityInfo(windows.Handle(key), windows.SE_REGISTRY_KEY,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	return name, key, trusted, sddl
}

func applianceFixtureRecords(t *testing.T) ([]byte, []byte) {
	t.Helper()
	record := applianceLedgerRecord{
		Version: 1, WorkspaceID: "11111111-2222-4333-8444-555555555555", JobID: "execution-job",
		OwnerClaimID: "execution-claim", OperationID: strings.Repeat("a", 64), MutationDomainSHA256: strings.Repeat("b", 64),
	}
	owner, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	record.OwnerJobID, record.JobID, record.AgentID, record.PlanSHA256 =
		record.JobID, "", "fixture-agent", strings.Repeat("c", 64)
	intent, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return append(owner, '\n'), append(intent, '\n')
}

func TestApplianceLedgerExclusiveReadbackAndTamperRefusal(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	owner, intent := applianceFixtureRecords(t)
	for _, check := range []struct {
		cmd    string
		body   []byte
		status string
	}{
		{"probe", nil, "ready"},
		{"read", owner, ""},
		{"write", owner, "created"},
		{"write", owner, "held"},
		{"read", owner, "verified"},
		{"read", bytes.Replace(owner, []byte("execution-claim"), []byte("different-claim"), 1), ""},
		{"write", intent, "created"},
		{"read", intent, "verified"},
		{"write", append([]byte(" "), intent...), ""},
	} {
		input, err := json.Marshal(applianceLedgerRequest{Command: check.cmd, Record: base64.StdEncoding.EncodeToString(check.body)})
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runApplianceLedger(key, trusted, sddl, bytes.NewReader(input), &output)
		if check.status == "" {
			if err == nil || output.Len() != 0 {
				t.Fatalf("%s should refuse", check.cmd)
			}
		} else if err != nil || output.String() != "{\"status\":\""+check.status+"\"}\n" {
			t.Fatalf("%s should report %s: %v", check.cmd, check.status, err)
		}
	}
}

func TestApplianceLedgerReadIntentForOwnerRequiresDurableCustody(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	owner, intent := applianceFixtureRecords(t)
	var locator applianceLedgerRecord
	if err := json.Unmarshal(intent, &locator); err != nil {
		t.Fatal(err)
	}
	locator.PlanSHA256 = ""
	contents, err := json.Marshal(locator)
	if err != nil {
		t.Fatal(err)
	}
	contents = append(contents, '\n')
	lookup := func(data []byte, want bool) {
		t.Helper()
		input, err := json.Marshal(applianceLedgerRequest{
			Command: "intent-read-for-owner", Record: base64.StdEncoding.EncodeToString(data),
		})
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runApplianceLedger(key, trusted, sddl, bytes.NewReader(input), &output)
		if !want {
			if !errors.Is(err, applianceLedgerUnavailable) || output.Len() != 0 {
				t.Fatalf("lookup failed to refuse without a reply: %v", err)
			}
			return
		}
		var reply map[string]string
		if err != nil || json.Unmarshal(output.Bytes(), &reply) != nil || len(reply) != 2 ||
			reply["status"] != "intent-found" || reply["intent"] != base64.StdEncoding.EncodeToString(intent) {
			t.Fatalf("lookup did not return the exact durable intent: %v", err)
		}
	}
	seed := func(data []byte) {
		t.Helper()
		name, err := applianceRecordKey(data)
		if err != nil {
			t.Fatal(err)
		}
		created, err := createApplianceRecord(key, trusted, sddl, name, data)
		if err != nil || !created {
			t.Fatalf("lookup must have left the uninitialized record absent: %v", err)
		}
	}
	lookup(contents, false)
	seed(intent)
	lookup(contents, false)
	seed(owner)
	lookup(contents, true)
	lookup(bytes.Replace(contents, []byte("fixture-agent"), []byte("other-agent"), 1), false)
	lookup(bytes.Replace(contents, []byte("execution-claim"), []byte("other-claim"), 1), false)
	lookup(append([]byte(" "), contents...), false)
	lookup(intent, false)
}

func TestApplianceLedgerOnlyOneWriterAndPartialStateFences(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	owner, intent := applianceFixtureRecords(t)
	ownerName, err := applianceRecordKey(owner)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan bool, 2)
	errs := make(chan error, 2)
	var workers sync.WaitGroup
	for _, record := range [][]byte{owner, bytes.Replace(owner, []byte("execution-claim"), []byte("different-claim"), 1)} {
		workers.Add(1)
		go func(data []byte) {
			defer workers.Done()
			<-start
			created, err := createApplianceRecord(key, trusted, sddl, ownerName, data)
			results <- created
			errs <- err
		}(record)
	}
	close(start)
	workers.Wait()
	if first, second := <-results, <-results; first == second || <-errs != nil || <-errs != nil {
		t.Fatal("exclusive acquisition should have one winner")
	}
	intentName, err := applianceRecordKey(intent)
	if err != nil {
		t.Fatal(err)
	}
	partial, existed, err := registry.CreateKey(key, intentName, registry.ALL_ACCESS|registry.WOW64_64KEY)
	if err != nil || existed {
		t.Fatalf("simulate partial write: %v", err)
	}
	partial.Close()
	if created, err := createApplianceRecord(key, trusted, sddl, intentName, intent); created || err != nil {
		t.Fatalf("partial intent must remain held: %v", err)
	}
	if readApplianceRecord(key, trusted, intentName, intent) == nil {
		t.Fatal("partial key never confirms the intent")
	}
}

func TestApplianceLedgerNodeInterop(t *testing.T) {
	name, _, _, _ := newApplianceFixture(t)
	t.Setenv(fixtureApplianceKey, name)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	module, err := filepath.Abs("../src/deployment-destinations/ownership.js")
	if err != nil {
		t.Fatal(err)
	}
	const script = `
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const [module, stateDir, exe] = process.argv.slice(1);
const storage = require(module);
const windowsLedger = storage.createWindowsApplianceLedger(exe);
assert.equal(storage.hasProtectedDeploymentDestinationState(stateDir), false);
assert.equal(storage.hasProtectedDeploymentDestinationState(stateDir, {}), false);
assert.equal(storage.hasProtectedDeploymentDestinationState(stateDir, windowsLedger), true);
const workspaceId = "11111111-2222-4333-8444-555555555555";
const operation = Object.freeze({ version: 1, operationId: "a".repeat(64),
  mutationDomainSha256: "b".repeat(64), ownerClaimId: "execution-claim" });
const intent = Object.freeze({ ...operation, workspaceId, ownerJobId: "execution-job",
  agentId: "fixture-agent", planSha256: "c".repeat(64) });
const target = { stateDir, workspaceId, jobId: intent.ownerJobId, operation, windowsLedger };
assert.equal(storage.holdDestinationOwnership(target), true);
assert.equal(storage.holdDestinationOwnership(target), false);
assert.equal(storage.hasDestinationOwnership({ ...target, observation: intent }), true);
assert.equal(storage.hasDestinationOwnership({ ...target, observation: { ...intent, ownerClaimId: "altered" } }), false);
assert.equal(storage.persistDestinationExecutionIntent(stateDir, intent, windowsLedger), true);
assert.equal(storage.persistDestinationExecutionIntent(stateDir, intent, windowsLedger), false);
assert.deepEqual(storage.readDestinationExecutionIntent(stateDir, intent, windowsLedger), intent);
const { planSha256: storedPlanSha256, ...locator } = intent;
const recovered = windowsLedger.readExecutionIntentForOwner(stateDir, locator);
assert.deepEqual(recovered, intent);
assert.equal(Object.isFrozen(recovered), true);
assert.throws(() => windowsLedger.readExecutionIntentForOwner(stateDir, {
  ...locator, planSha256: storedPlanSha256,
}), { code: "destination_execution_ownership_unavailable" });
assert.throws(() => windowsLedger.readExecutionIntentForOwner(stateDir, {
  ...locator, mutationDomainSha256: "d".repeat(64),
}), { code: "destination_execution_ownership_unavailable" });
assert.equal(storage.readDestinationExecutionIntent(stateDir, { ...intent, planSha256: "d".repeat(64) }, windowsLedger), null);
const history = [];
let previousSha256 = "";
for (let sequence = 1; sequence <= 32; sequence += 1) {
  const json = JSON.stringify({ sequence, padding: "" });
  const bytes = Buffer.from(json.replace('""', '"' + "x".repeat(16 * 1024 - json.length) + '"'));
  assert.equal(bytes.length, 16 * 1024);
  windowsLedger.appendCheckpoint(stateDir, intent, { sequence, previousSha256, bytes });
  history.push(bytes);
  previousSha256 = createHash("sha256").update(bytes).digest("hex");
}
assert.deepEqual(windowsLedger.readCheckpoints(stateDir, recovered), history);
assert.throws(() => windowsLedger.appendCheckpoint(stateDir, intent, {
  sequence: 33, previousSha256, bytes: history.at(-1),
}), { code: "destination_execution_ownership_unavailable" });
`
	cmd := exec.Command(nodeExe(t), "-e", script, module, t.TempDir(), exe)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Node/native ledger interop: %v\n%s", err, output)
	}
}

func TestApplianceLedgerSignedWindowsAgentInterop(t *testing.T) {
	name, _, _, _ := newApplianceFixture(t)
	t.Setenv(fixtureApplianceKey, name)
	brokerExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := filepath.Abs("testdata/appliance-ledger-signed-fixture.js")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nodeExe(t), fixture, t.TempDir(), brokerExe)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("signed Windows agent ledger fixture: %v\n%s", err, output)
	}
}

func TestApplianceLedgerExternalCheckpointFixture(t *testing.T) {
	fixture := os.Getenv("TT_TEST_APPLIANCE_CHECKPOINT_FIXTURE")
	if fixture == "" {
		t.Skip("configure an explicit trusted local checkpoint fixture")
	}
	if !filepath.IsAbs(fixture) {
		t.Fatal("checkpoint fixture path must be absolute")
	}
	name, _, _, _ := newApplianceFixture(t)
	t.Setenv(fixtureApplianceKey, name)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentDir, err := filepath.Abs("../src")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TT_TEST_APPLIANCE_LEDGER_PATH", exe)
	t.Setenv("TT_TEST_APPLIANCE_STATE_DIR", t.TempDir())
	t.Setenv("TT_TEST_APPLIANCE_AGENT_SOURCE", agentDir)
	args := []string{"--test"}
	if pattern := os.Getenv("TT_TEST_APPLIANCE_CHECKPOINT_PATTERN"); pattern != "" {
		args = append(args, "--test-name-pattern", pattern, "--test-timeout=55000")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nodeExe(t), append(args, fixture)...)
	cmd.WaitDelay = 3 * time.Second
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("external checkpoint fixture: %v\n%s", err, output)
	}
}

func TestApplianceLedgerProvisioningPreservesExistingKeyAndRefusesUntrustedOwner(t *testing.T) {
	_, parent, trusted, sddl := newApplianceFixture(t)
	child := "Intent-" + strings.Repeat("a", 64)
	const access = registry.QUERY_VALUE | registry.SET_VALUE | windows.READ_CONTROL
	if key, err := ensureApplianceKey(parent, child, access, trusted, sddl, true, false); err == nil {
		key.Close()
		t.Fatal("lookup must not provision a missing key")
	}
	key, err := ensureApplianceKey(parent, child, access, trusted, sddl, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.SetStringValue("FixtureWitness", "preserve"); err != nil {
		key.Close()
		t.Fatal(err)
	}
	key.Close()
	key, err = ensureApplianceKey(parent, child, access, trusted, sddl, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	if witness, _, err := key.GetStringValue("FixtureWitness"); err != nil || witness != "preserve" {
		t.Fatalf("repeated provisioning changed existing contents: %v", err)
	}
	if validateApplianceKey(key, map[string]bool{}, true) == nil {
		t.Fatal("an untrusted owner must be rejected")
	}
}

func TestApplianceLedgerInstalledHostPathPolicy(t *testing.T) {
	const programFiles = `D:\Program Files`
	for _, candidate := range []struct {
		path string
		root string
	}{
		{`C:\ProgramData\TokenTimerAgent\app\bin\tokentimer-agent-host-amd64.exe`, `C:\ProgramData\TokenTimerAgent`},
		{`D:\Program Files\TokenTimerAgent\app\bin\tokentimer-agent-host-amd64.exe`, `D:\Program Files\TokenTimerAgent`},
		{`C:\Temp\tokentimer-agent-host-amd64.exe`, ""},
		{`D:\Program Files\TokenTimerAgent\stage\..\app\bin\tokentimer-agent-host-amd64.exe`, ""},
		{`\\example.invalid\share\TokenTimerAgent\app\bin\tokentimer-agent-host-amd64.exe`, ""},
		{`D:\Program Files\TokenTimerAgent\app\bin\tokentimer-agent-host-arm64.exe`, ""},
	} {
		got, ok := approvedApplianceInstallRoot(candidate.path, programFiles, "amd64")
		if got != candidate.root || ok != (candidate.root != "") {
			t.Fatalf("unexpected location decision for %s", candidate.path)
		}
	}
}

func TestApplianceLedgerInstalledPathHandleRejectsHardlinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "fixture.exe")
	if err := os.WriteFile(target, []byte("path-only fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(path string, directory, expected bool) {
		t.Helper()
		name, err := windows.UTF16PtrFromString(`\\?\` + path)
		if err != nil {
			t.Fatal(err)
		}
		handle, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ, nil,
			windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(handle)
		if matchesApplianceHostPath(handle, path, directory) != expected {
			t.Fatal("unexpected installed path handle decision")
		}
	}
	check(filepath.VolumeName(root)+`\`, true, true)
	check(root, true, true)
	check(target, false, true)
	if err := os.Link(target, filepath.Join(root, "alias.exe")); err != nil {
		t.Fatal(err)
	}
	check(target, false, false)
}

func TestApplianceLedgerPinnedDirectoryBlocksRename(t *testing.T) {
	root := t.TempDir()
	stage := filepath.Join(root, "active")
	alternate := filepath.Join(root, "renamed")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	handle, err := openApplianceHostComponent(stage, true)
	if err != nil {
		t.Fatal(err)
	}
	renameErr := os.Rename(stage, alternate)
	windows.CloseHandle(handle)
	if renameErr == nil {
		t.Fatal("directory could be renamed while its identity was pinned")
	}
	if err := os.Rename(stage, alternate); err != nil {
		t.Fatalf("directory should be renameable after release: %v", err)
	}
}

func TestApplianceLedgerCheckpointChainFailsClosed(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	owner, intent := applianceFixtureRecords(t)
	run := func(request applianceLedgerRequest) (string, error) {
		wire, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runApplianceLedger(key, trusted, sddl, bytes.NewReader(wire), &out)
		return out.String(), err
	}
	encoded := base64.StdEncoding.EncodeToString
	read := applianceLedgerRequest{Command: "checkpoint-read", Record: encoded(intent)}
	first := []byte(`{"stage":"import_intent"}`)
	appendFirst := applianceLedgerRequest{Command: "checkpoint-append", Record: read.Record,
		Sequence: 1, Checkpoint: encoded(first)}
	if _, err := run(appendFirst); err == nil {
		t.Fatal("checkpoint accepted without its durable owner and intent")
	}
	for _, record := range [][]byte{owner, intent} {
		if _, err := run(applianceLedgerRequest{Command: "write", Record: encoded(record)}); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := run(read); err != nil || out != "{\"status\":\"checkpoint-series\",\"checkpoints\":[]}\n" {
		t.Fatalf("empty history refused: %v", err)
	}
	second := applianceLedgerRequest{Command: "checkpoint-append", Record: read.Record,
		Sequence: 2, PreviousSHA256: checkpointSHA256(first), Checkpoint: encoded([]byte(`{"stage":"import_verified"}`))}
	if _, err := run(second); err == nil {
		t.Fatal("checkpoint accepted with a missing predecessor")
	}
	if _, err := run(appendFirst); err != nil {
		t.Fatal(err)
	}
	if _, err := run(appendFirst); err == nil {
		t.Fatal("checkpoint replay accepted")
	}
	badPrevious := second
	badPrevious.PreviousSHA256 = strings.Repeat("a", 64)
	if _, err := run(badPrevious); err == nil {
		t.Fatal("checkpoint accepted with a different predecessor")
	}
	if _, err := run(second); err != nil {
		t.Fatal(err)
	}
	var view struct {
		Status      string
		Checkpoints []string
	}
	output, err := run(read)
	if err != nil || json.Unmarshal([]byte(output), &view) != nil || view.Status != "checkpoint-series" ||
		len(view.Checkpoints) != 2 || view.Checkpoints[0] != appendFirst.Checkpoint || view.Checkpoints[1] != second.Checkpoint {
		t.Fatalf("unexpected recovery history: %v", err)
	}
	foreign := read
	foreign.Record = encoded(bytes.Replace(intent, []byte("execution-claim"), []byte("different-claim"), 1))
	if _, err := run(foreign); err == nil {
		t.Fatal("foreign intent read returned protected data")
	}
	hole, _, err := createApplianceKey(key, sddl, checkpointKey(strings.Repeat("a", 64), 4), registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	hole.Close()
	if _, err := run(read); err == nil {
		t.Fatal("partial/gapped checkpoint state was treated as clean history")
	}
}

func TestApplianceLedgerVendorExclusionSpansIndependentDomains(t *testing.T) {
	_, key, trusted, sddl := newApplianceFixture(t)
	owner, intent := applianceFixtureRecords(t)
	encode := base64.StdEncoding.EncodeToString
	run := func(request applianceLedgerRequest) error {
		wire, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return runApplianceLedger(key, trusted, sddl, bytes.NewReader(wire), io.Discard)
	}
	seed := func(owner, intent []byte) {
		t.Helper()
		for _, rec := range [][]byte{owner, intent} {
			if err := run(applianceLedgerRequest{Command: "write", Record: encode(rec)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	first := applianceLedgerRequest{Command: "vendor-exclusion-acquire", Record: encode(intent),
		DestinationKind: "fixture-appliance", ApplianceSHA256: strings.Repeat("5", 64), OriginSHA256: strings.Repeat("6", 64)}
	if run(first) == nil {
		t.Fatal("unowned intent acquired aliases")
	}
	seed(owner, intent)
	if err := run(first); err != nil {
		t.Fatal(err)
	}
	if run(first) == nil {
		t.Fatal("alias acquisition replay succeeded")
	}
	assertion := first
	assertion.Command = "vendor-exclusion-assert"
	if err := run(assertion); err != nil {
		t.Fatal(err)
	}
	changeOwner := func(bytesIn []byte) []byte {
		data := bytes.Replace(bytesIn, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("d", 64)), 1)
		return bytes.Replace(data, []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("e", 64)), 1)
	}
	other := changeOwner(intent)
	seed(changeOwner(owner), other)
	second := first
	second.Record = encode(other)
	second.ApplianceSHA256 = strings.Repeat("7", 64)
	if run(second) == nil {
		t.Fatal("different Core mutation domain acquired the same origin")
	}
	second.ApplianceSHA256 = first.ApplianceSHA256
	second.OriginSHA256 = strings.Repeat("8", 64)
	if run(second) == nil {
		t.Fatal("different Core mutation domain acquired the same appliance")
	}
	second.ApplianceSHA256 = strings.Repeat("7", 64)
	partial := "Exclusion-Origin-" + checkpointSHA256([]byte(second.DestinationKind+"\n"+second.OriginSHA256))
	handle, _, err := createApplianceKey(key, sddl, partial, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	handle.Close()
	if run(second) == nil {
		t.Fatal("partial prior reservation did not fence acquisition")
	}
	second.Command = "vendor-exclusion-assert"
	if run(second) == nil {
		t.Fatal("partial reservation was reported as a complete hold")
	}
}
