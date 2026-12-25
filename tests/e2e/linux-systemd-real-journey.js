/**
 * Qualification: installed systemd lifecycle and write-path sandbox
 *
 * Use trusted-main certops-linux-systemd.yml on fresh Ubuntu 22.04/24.04 with migrated
 * API/Postgres, root, GITHUB_ACTIONS=true, CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST=1,
 * CERTOPS_PROTOCOL_DISPOSABLE_STACK=1 and live systemd. Refuse existing account/group,
 * install/unit/drop-in/polkit state. Real install-agent.sh consumes one actual token;
 * check registration, bootstrap.env removal, private config/credentials, nonroot UID and
 * soft/hard core limits in /proc/MainPID/limits. Candidate-Node ExecStart drop-in keeps
 * product sandbox/restart policy. Same service requires installed discovery sidecar. The
 * installer grants one owned /var/lib write-path. Benign ExecStartPre under unit
 * identity/mount namespace writes allowed path but gets EROFS on mode 0777 peer; host
 * runuser must independently write both. systemctl must show ProtectSystem=strict, exact
 * ReadWritePaths/no peer grant. This fixture probe is not an agent certificate write.
 * linux-systemd-writepath.json binds exact paths/receipt/probe+fixture hashes. Real
 * restart preserves credential/advances authenticated heartbeat; measured SIGKILL must
 * recover with new authenticated PID. retireAgent must yield exit86 and suppress restart
 * for more than two real restart intervals. Product uninstall removes app/ unit but
 * preserves state; fixture removes only its own preserved resources. A root-owned
 * mode-0600 receipt precedes installation; independent always cleanup validates source
 * hash, uninstalls and deletes exact owned paths/account/group ONLY after service/cgroup
 * drain. Unknown discovery/config restoration preserves host and DB state. Upload
 * sanitized execution/writepath reports, never tokens, state, environment/raw journals.
 * This lifecycle lane does not qualify certificates, browser, released package or ARM64.
 */
// Shared execution, evidence and cleanup policy: .github/maintainers/certops/e2e-qualification.md.
/**
 * Installed Linux agent journey, invoked through certops-linux-systemd.js on an owned VM.
 * Exercise the shipped installer, actual systemd identity/sandbox, restart recovery and
 * retirement. Unit/process ownership receipts constrain destructive cleanup; the host
 * must satisfy the explicit disposable GitHub-hosted qualification prerequisites. */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");

const UNIT = "tokentimer-agent.service";
const ROOT = "/opt/tokentimer-agent";
const USER = "tokentimer-agent";
const UNIT_FILE = `/etc/systemd/system/${UNIT}`;
const DROPINS = `${UNIT_FILE}.d`;
const POLKIT = "/etc/polkit-1/rules.d/50-tokentimer-agent.rules";
function systemdFailureDiagnostic(action, result, inspect = spawnSync) {
  if (!["start", "stop", "restart"].includes(action)) return undefined;
  const states = { ActiveState: ["active", "inactive", "failed", "activating", "deactivating", "reloading"], SubState: ["running", "dead", "failed", "start", "stop", "auto-restart"], Result: ["success", "exit-code", "signal", "timeout", "start-limit-hit", "resources", "protocol"] };
  const info = { action, exitCode: Number.isInteger(result.status) && result.status >= 0 && result.status <= 255 ? result.status : null, signal: ["SIGTERM", "SIGKILL", "SIGINT"].includes(result.signal) ? result.signal : null, timedOut: result.error?.code === "ETIMEDOUT" };
  for (const [property, allowed] of Object.entries(states)) {
    let probe;
    try { probe = inspect("systemctl", ["show", UNIT, `--property=${property}`, "--value"], { encoding: "utf8", timeout: 5000 }); }
    catch { probe = {}; }
    const value = typeof probe.stdout === "string" ? probe.stdout.trim() : "";
    info[property] = probe.status === 0 && allowed.includes(value) ? value : "other";
  }
  return info;
}
function command(file, args, options = {}) {
  const result = spawnSync(file, args, { encoding: "utf8", timeout: 60000, ...options });
  if (result.status !== 0 && file === "systemctl" && args[1] === UNIT) {
    const error = new Error("Owned systemd operation failed");
    error.systemdDiagnostic = systemdFailureDiagnostic(args[0], result);
    if (error.systemdDiagnostic) throw error;
  }
  assert.equal(result.status, 0, `${file} failed (${result.status}); diagnostics withheld to protect agent credentials`);
  return result.stdout.trim();
}
function readOwnedCgroup() {
  const members = `/sys/fs/cgroup/system.slice/${UNIT}/cgroup.procs`;
  try { return fs.readFileSync(members, "utf8").trim(); }
  catch (error) { if (error.code === "ENOENT") return ""; throw error; }
}
function assertServiceDrained(mainPid, readCgroup = readOwnedCgroup) {
  assert.equal(mainPid(), 0, "Never remove state while the owned service still runs");
  assert.equal(readCgroup(), "", "Preserve state while the owned systemd cgroup has processes");
}
function uninstallVaultAgent({ installer, run = command, mainPid, readCgroup }) {
  run("systemctl", ["stop", UNIT]);
  assertServiceDrained(mainPid, readCgroup);
  run("sh", [installer, "--uninstall"]);
}
const ROW_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
async function resolveInstalledAgentRowId({ pool, workspaceId, agentId }) {
  const result = await pool.query("SELECT id FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId]);
  assert.equal(result.rows.length, 1, "Installed agent identity must resolve uniquely in its workspace");
  assert.match(result.rows[0].id, ROW_UUID, "Installed agent row ID must be a UUID");
  return result.rows[0].id;
}
async function retireInstalledAgent({ pool, workspaceId, agentId, agentRowId, userId, retireAgent }) {
  const client = await pool.connect();
  let active = false;
  try {
    await client.query("BEGIN"); active = true;
    const result = await client.query("SELECT id FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 FOR UPDATE", [workspaceId, agentId]);
    assert.equal(result.rows.length, 1, "Installed agent identity must resolve uniquely in its workspace");
    const rowId = result.rows[0].id;
    assert.match(rowId, ROW_UUID, "Installed agent row ID must be a UUID");
    assert.equal(rowId, agentRowId, "Installed agent row identity changed");
    const retired = await retireAgent({ client, workspaceId, agentId: rowId, retiredBy: userId, reason: "disposable installer qualification" });
    assert.equal(retired.retiredNow, true, "Installed agent was not newly retired");
    assert.ok(retired.agent && retired.agent.id === rowId && retired.agent.agentId === agentId && retired.agent.status === "retired", "Retired agent identity mismatch");
    await client.query("COMMIT"); active = false;
  } catch (error) {
    if (active) {
      try { await client.query("ROLLBACK"); }
      catch (rollbackError) { throw new AggregateError([error, rollbackError], "Installed agent retirement rollback failed"); }
    }
    throw error;
  } finally { client.release(); }
}
function assertInstallIdentityResolved(installAttempted, agentId, agentRowId) {
  assert.ok(!installAttempted || (agentId && typeof agentRowId === "string" && ROW_UUID.test(agentRowId)), "Installed agent identity is unresolved; preserve ownership receipt");
}
async function cleanupInstalledAgent({ pool, workspaceId, agentId, agentRowId, discoveryResources, vaultWorkspace = false }) {
  const client = await pool.connect();
  let active = false;
  try {
    await client.query("BEGIN"); active = true;
    const agent = await client.query("SELECT id FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 FOR UPDATE", [workspaceId, agentId]);
    assert.equal(agent.rows.length, 1, "Owned agent identity must resolve uniquely for cleanup");
    const rowId = agent.rows[0].id;
    assert.match(rowId, ROW_UUID, "Owned agent row ID must be a UUID");
    assert.equal(rowId, agentRowId, "Owned agent row identity changed");
    for (const resource of discoveryResources) {
      const proof = resource.ownedConsumer();
      assert.ok(proof && typeof proof.path === "string" && path.isAbsolute(proof.path) && /^[a-f0-9]{64}$/.test(proof.fingerprint) && typeof proof.hostname === "string" && proof.hostname.length > 0 && ROW_UUID.test(proof.id) && /^[a-f0-9]{64}$/.test(proof.serviceKey), "Owned discovery consumer proof is incomplete");
      const params = [workspaceId, rowId, proof.path, proof.fingerprint, proof.hostname, proof.serviceKey, proof.id];
      const consumer = await client.query("SELECT d.id FROM certops_discovered_consumers d WHERE d.workspace_id=$1 AND d.agent_id=$2 AND d.source_kind='filesystem' AND d.service_identity=$3 AND d.material_location=$3 AND d.observed_fingerprint_sha256=$4 AND d.target_host=$5 AND d.service_key=$6 AND d.id=$7 FOR UPDATE", params);
      assert.equal(consumer.rows.length, 1, "Owned discovery consumer must resolve uniquely for cleanup");
      assert.equal(consumer.rows[0].id, proof.id, "Owned discovery consumer identity changed");
      const removed = await client.query("DELETE FROM certops_discovered_consumers d WHERE d.workspace_id=$1 AND d.agent_id=$2 AND d.source_kind='filesystem' AND d.service_identity=$3 AND d.material_location=$3 AND d.observed_fingerprint_sha256=$4 AND d.target_host=$5 AND d.service_key=$6 AND d.id=$7 RETURNING d.id", params);
      assert.equal(removed.rows.length, 1, "Owned discovery consumer changed during cleanup");
      assert.equal(removed.rows[0].id, proof.id, "Removed discovery consumer identity changed");
    }
    if (vaultWorkspace) {
      const { deleteWorkspaces } = require("../../apps/api/services/workspaceDeletion");
      assert.equal(await deleteWorkspaces(client, [workspaceId]), 1, "Owned Vault workspace changed during cleanup");
      const remaining = await client.query("SELECT 1 FROM certops_agents WHERE workspace_id=$1 AND id=$2", [workspaceId, rowId]);
      assert.equal(remaining.rows.length, 0, "Owned Vault agent survived workspace cleanup");
    } else {
      const removedAgent = await client.query("DELETE FROM certops_agents WHERE workspace_id=$1 AND id=$2 AND agent_id=$3 RETURNING id", [workspaceId, rowId, agentId]);
      assert.equal(removedAgent.rows.length, 1, "Owned agent changed during cleanup");
    }
    await client.query("COMMIT"); active = false;
    return rowId;
  } catch (error) {
    if (active) {
      try { await client.query("ROLLBACK"); }
      catch (rollbackError) { throw new AggregateError([error, rollbackError], "Owned agent cleanup rollback failed"); }
    }
    throw error;
  } finally { client.release(); }
}
async function waitFor(predicate, description, timeout = 70000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = await predicate();
    if (value) return value;
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`Timed out: ${description}`);
}
function serviceProperty(name) {
  const result = spawnSync("systemctl", ["show", UNIT, `--property=${name}`, "--value"], { encoding: "utf8", timeout: 10000 });
  if (result.status !== 0) {
    const absent = spawnSync("systemctl", ["show", UNIT, "--property=LoadState", "--value"], { encoding: "utf8", timeout: 10000 });
    assert.equal(absent.stdout.trim(), "not-found", "systemd property query failed for an existing unit");
  }
  return result.stdout.trim();
}
function mainPid() { return Number(serviceProperty("MainPID")); }
function digest(file) { return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex"); }
function assertCoreDumpLimits(limits) {
  assert.match(limits, /^Max core file size[ \t]+0[ \t]+0[ \t]+bytes[ \t]*$/m);
}
// Report only fixed-shape comparisons, never raw /proc content or numeric UIDs.
function uidDiagnostic(status, expectedUid, mainPidUnchanged, options = {}) {
  const match = typeof status === "string" && status.match(/^Uid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]*$/m);
  const parsed = Boolean(match) && Number.isSafeInteger(expectedUid) && expectedUid > 0;
  const expected = String(expectedUid);
  const booleanOrNull = (value) => typeof value === "boolean" ? value : null;
  return {
    phase: ["initial", "restart", "crash-recovery"].includes(options.phase) ? options.phase : null,
    uidRowParsed: parsed,
    realMatches: parsed ? match[1] === expected : null,
    effectiveMatches: parsed ? match[2] === expected : null,
    savedMatches: parsed ? match[3] === expected : null,
    filesystemMatches: parsed ? match[4] === expected : null,
    mainPidUnchanged: typeof mainPidUnchanged === "boolean" ? mainPidUnchanged : null,
    realIsRoot: parsed ? match[1] === "0" : null,
    effectiveIsRoot: parsed ? match[2] === "0" : null,
    savedIsRoot: parsed ? match[3] === "0" : null,
    filesystemIsRoot: parsed ? match[4] === "0" : null,
    executableMatches: booleanOrNull(options.executableMatches),
    birthUnchanged: booleanOrNull(options.birthUnchanged),
    serviceState: ["active", "activating", "deactivating", "inactive", "failed", "reloading"].includes(options.serviceState) ? options.serviceState : null,
  };
}
function processBirth(pid) {
  try { const raw = fs.readFileSync(`/proc/${pid}/stat`, "utf8"); const end = raw.lastIndexOf(")"); const fields = raw.slice(end + 1).trim().split(/\s+/); return end >= 0 && /^\d+$/.test(fields[19] || "") ? fields[19] : null; }
  catch { return null; }
}

// Type=simple announces MainPID before systemd finishes sandbox/credential
// setup and exec. Readiness waits only for exec; UID assertions still run once
// the actual candidate Node process is observed, including if it is root.
function executedMainPid(expectedExecutable, {
  readMainPid = mainPid,
  readBirth = processBirth,
  readExecutable = (pid) => fs.realpathSync(`/proc/${pid}/exe`),
} = {}) {
  const pid = readMainPid();
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    const birth = readBirth(pid);
    if (!birth || readExecutable(pid) !== expectedExecutable) return false;
    if (readMainPid() !== pid || readBirth(pid) !== birth ||
        readExecutable(pid) !== expectedExecutable) return false;
    return pid;
  } catch (error) {
    if (["ENOENT", "ESRCH"].includes(error.code)) return false;
    throw error;
  }
}

module.exports = async function qualifyLinuxSystemd({ pool, baseUrl, workspaceId, userId, createBootstrap, repoRoot, vaultCleanup = null }) {
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0, "installer qualification requires root on a disposable hosted runner");
  require("../../scripts/certops-linux-systemd-ownership").validateHostedEnvironment(process.env);
  assert.equal(process.env.CERTOPS_LINUX_SYSTEMD_DISPOSABLE_HOST, "1");
  assert.equal(process.env.CERTOPS_PROTOCOL_DISPOSABLE_STACK, "1");
  assert.ok(process.env.RUNNER_TEMP && fs.existsSync(process.env.RUNNER_TEMP));
  assert.equal(new URL(baseUrl).hostname, "127.0.0.1");
  for (const target of [ROOT, UNIT_FILE, DROPINS, POLKIT]) {
    assert.equal(fs.lstatSync(target,{throwIfNoEntry:false}), undefined, `Refuse pre-existing ${target}, including dangling symlinks`);
  }
  assert.equal(spawnSync("getent", ["passwd", USER]).status, 2, "refuse an existing agent account");
  assert.equal(spawnSync("getent", ["group", USER]).status, 2, "refuse an existing agent group");
  assert.equal(serviceProperty("LoadState"), "not-found", "refuse any existing vendor/unit configuration");
  const manager = spawnSync("systemctl", ["is-system-running", "--wait"], { encoding: "utf8", timeout: 60000 });
  if (manager.error || manager.signal) {
    const code = manager.error?.code === "ETIMEDOUT" ? "SYSTEMD_TIMEOUT" : "SYSTEMD_PROBE_FAILED";
    throw Object.assign(new Error("The systemd readiness probe did not complete"), { code });
  }
  const managerState = manager.stdout?.trim();
  if (!["running", "degraded"].includes(managerState)) {
    const state = ["initializing", "starting", "maintenance", "stopping", "offline", "unknown"].includes(managerState)
      ? managerState.toUpperCase() : "UNRECOGNIZED_STATE";
    throw Object.assign(new Error("A live systemd manager is required"), { code: `SYSTEMD_${state}` });
  }
  const installer = path.join(repoRoot, "packages/agent/scripts/install-agent.sh");
  const published = process.env.CERTOPS_LINUX_PUBLISHED_INPUTS ? require("../../scripts/certops-linux-published-package").loadManifest(process.env.CERTOPS_LINUX_PUBLISHED_INPUTS) : null;
  assert.ok(!vaultCleanup || !published);
  const firstInstaller = vaultCleanup ? path.join(vaultCleanup.directory, "scripts/install-agent.sh") :
    published ? path.join(published.baseline.directory,"scripts/install-agent.sh") : installer;
  if (vaultCleanup) assert.equal(digest(firstInstaller), digest(installer));
  const nodeBinary = fs.realpathSync(process.execPath);
  assert.equal(nodeBinary.includes("\n") || nodeBinary.includes('"'), false);
  const stateDir = `${ROOT}/state`;
  const credential = `${stateDir}/credential`;
  const ownershipReceipt = path.join(process.env.RUNNER_TEMP, "certops-linux-systemd-owned.json");
  assert.equal(fs.lstatSync(ownershipReceipt,{throwIfNoEntry:false}), undefined, "refuse any existing cleanup receipt, including dangling symlinks");
  const runId=crypto.randomBytes(5).toString("hex");const writeRoot=`/var/lib/tokentimer-qualification-${runId}`;
  const writeFixture={runId,root:writeRoot,allowed:writeRoot+"/allowed",denied:writeRoot+"/denied",probe:writeRoot+"/write-probe.js",probeSha256:digest(path.join(repoRoot,"tests/e2e/helpers/linux-systemd-write-probe.js"))};
  require("../../scripts/certops-linux-systemd-ownership").validateWriteFixture(writeFixture);assert.equal(fs.lstatSync(writeRoot,{throwIfNoEntry:false}),undefined);
  const writeGate=require("../../packages/agent/scripts/host-gate").createHostGate({suite:"linux-systemd-writepath",strict:true,debugDetail:false,evidenceLevel:"real-host",reportPath:path.join(repoRoot,"qualification-results/linux-systemd-writepath.json"),fixtureSource:{file:"tests/e2e/linux-systemd-real-journey.js",sha256:digest(__filename)},requiredCapabilities:["linux","systemd"],probeCapabilities:()=>({linux:{available:process.platform==="linux"},systemd:{available:["running","degraded"].includes(managerState),evidence:"native systemctl is-system-running"}})});
  let owned = false, ownershipHandle, ownershipVerified = false;
  let agentId, agentRowId, installAttempted = false;
  let primaryError;
  let vaultProof;
  const vaultFixture = vaultCleanup ? { sessions: [], revokeToken: null } : null;
  const cleanupErrors = [];
  const installedDiscovery=require("./helpers/certops-linux-installed-discovery");
  const discoveryResources=[];
  const dbOwnership=require("../../scripts/certops-linux-systemd-db-ownership");
  const ownershipPlan={root:ROOT,unit:UNIT,user:USER,installer,fixtureSha256:digest(__filename),writeFixture,installedDiscoveryRequired:true,installedDiscoveryNonce:crypto.randomBytes(32).toString("hex"),installedDiscoveryCompletion:installedDiscovery.completionPath(process.env.RUNNER_TEMP)};
  for(const file of [installedDiscovery.prePath(process.env.RUNNER_TEMP),installedDiscovery.completionPath(process.env.RUNNER_TEMP),installedDiscovery.guardPath(process.env.RUNNER_TEMP)])assert.equal(fs.lstatSync(file,{throwIfNoEntry:false}),undefined,"Refuse a prior installed-discovery ownership marker");
  try {
    dbOwnership.preparePre(ownershipPlan, process.env.RUNNER_TEMP, workspaceId);
    installedDiscovery.preparePreDiscovery(ownershipPlan, process.env.RUNNER_TEMP);
    // Register ownership before installation can partially create files/user.
    require("../../scripts/certops-linux-systemd-ownership").claimOwnershipReceipt(ownershipReceipt, ownershipPlan);
    owned = true;
    ownershipHandle=require("../../scripts/certops-linux-systemd-ownership").captureOwnershipReceipt(ownershipReceipt);
    assert.ok(ownershipHandle.original.equals(Buffer.from(JSON.stringify(ownershipPlan))), "Ownership receipt does not match the run");
    ownershipVerified = true;
    if (!vaultCleanup) await writeGate.preflight();
    fs.mkdirSync(writeRoot,{mode:0o755});fs.mkdirSync(writeFixture.allowed,{mode:0o777});fs.mkdirSync(writeFixture.denied,{mode:0o777});fs.chmodSync(writeFixture.allowed,0o777);fs.chmodSync(writeFixture.denied,0o777);
    fs.copyFileSync(path.join(repoRoot,"tests/e2e/helpers/linux-systemd-write-probe.js"),writeFixture.probe);fs.chmodSync(writeFixture.probe,0o644);
    fs.mkdirSync(DROPINS, { mode: 0o755 });
    // The service runs the exact candidate Node binary even when /usr/bin/node
    // on the image differs from actions/setup-node. ProtectHome remains intact.
    const preStart = vaultCleanup ? "" : `ExecStartPre="${nodeBinary}" "${writeFixture.probe}" "${writeFixture.allowed}" "${writeFixture.denied}"\n`;
    fs.writeFileSync(`${DROPINS}/99-qualification.conf`, `[Service]\n${preStart}ExecStart=\nExecStart="${nodeBinary}" ${ROOT}/app/bin/tokentimer-agent.js\n`, { mode: 0o644 });
    const { plaintextToken } = await createBootstrap();
    dbOwnership.start(ownershipPlan, process.env.RUNNER_TEMP);
    installAttempted = true;
    command("sh", [firstInstaller, "--api-url", baseUrl, "--workspace-id", workspaceId,
      "--allow-insecure-local-http", "--no-trust-store", "--write-path", writeFixture.allowed], {
      env: { ...process.env, PATH: `${path.dirname(nodeBinary)}:/usr/sbin:/usr/bin:/sbin:/bin`,
        TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: plaintextToken },
    });
    await waitFor(() => fs.existsSync(credential) &&
      !fs.existsSync(`${stateDir}/bootstrap.env`), "real registration and bootstrap token removal");
    const config = JSON.parse(fs.readFileSync(`${stateDir}/config.json`, "utf8"));
    agentId = config.agentId;
    assert.ok(agentId, "registration must persist the actual generated identity");
    agentRowId = await resolveInstalledAgentRowId({ pool, workspaceId, agentId });
    const account = command("getent", ["passwd", USER]).split(":");
    const uid = Number(account[2]);
    const gid = Number(account[3]);
    assert.ok(uid > 0);
    const checkPermissions = (file, mode) => {
      const stat = fs.statSync(file);
      assert.equal(stat.uid, uid);
      assert.equal(stat.gid, gid);
      assert.equal(stat.mode & 0o777, mode);
    };
    checkPermissions(stateDir, 0o700);
    checkPermissions(`${stateDir}/config.json`, 0o600);
    checkPermissions(credential, 0o600);
    assert.equal(config.serverUrl, baseUrl);
    assert.equal(config.workspaceId, workspaceId);
    const identity = async (afterBootstrapRestart = true, phase = null) => {
      const pid = await waitFor(() => executedMainPid(nodeBinary),
        "installed service executes candidate Node", 10000);
      assert.ok(pid > 0);
      const birth = processBirth(pid);
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      try {
        assert.match(status, new RegExp(`^Uid:\\s+${uid}\\s+${uid}\\s+${uid}\\s+${uid}$`, "m"));
      } catch (error) {
        let stable = null, executableMatches = null, serviceState = null;
        try { stable = mainPid() === pid; } catch {}
        try { executableMatches = fs.realpathSync(`/proc/${pid}/exe`) === nodeBinary; } catch {}
        try { serviceState = serviceProperty("ActiveState"); } catch {}
        const after = processBirth(pid);
        writeGate.report.nativeUidDiagnostic = uidDiagnostic(status, uid, stable, {phase, executableMatches, serviceState, birthUnchanged: birth && after ? birth === after : null});
        throw error;
      }
      assertCoreDumpLimits(fs.readFileSync(`/proc/${pid}/limits`, "utf8"));
      assert.equal(fs.realpathSync(`/proc/${pid}/exe`), nodeBinary);
      if (afterBootstrapRestart) assert.equal(fs.readFileSync(`/proc/${pid}/environ`).includes(Buffer.from("TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=")), false);
      return pid;
    };
    const firstPid = await identity(false, "initial");
    const originalCredential = digest(credential);
    const lastSeen = async () => (await pool.query(
      "SELECT last_seen_at FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [workspaceId, agentId],
    )).rows[0]?.last_seen_at;
    await waitFor(async () => await lastSeen(), "authenticated API registration");
    if (vaultCleanup) {
      require("../../scripts/certops-linux-published-package").verifyTree(`${ROOT}/app`, vaultCleanup.fileInventory, { installed: true });
      const qualify = vaultCleanup.staging ? require("./helpers/linux-material-staging-restart") : require("./helpers/linux-vault-cleanup-restart");
      vaultProof = await qualify({
        pool, workspaceId, agentId, agentRowId, baseUrl, command, identity, mainPid, waitFor, stateDir, writeFixture, uid, gid, vaultFixture,
      });
      require("../../scripts/certops-linux-published-package").verifyTree(`${ROOT}/app`, vaultCleanup.fileInventory, { installed: true });
    } else {
      const waitStartWindow = () => installedDiscovery.waitForStartWindow({ serviceProperty, checkProcess: async () => {
        const pid = await identity(false);
        return { pid, birth: processBirth(pid) };
      } });
      const waitPublishedWindow = async () => {
        if (published) await waitStartWindow();
      };
      const beforeRestart = await lastSeen();
      fs.chmodSync(writeFixture.allowed,0o777);fs.chmodSync(writeFixture.denied,0o777);
      command("runuser",["-u",USER,"--",nodeBinary,writeFixture.probe,writeFixture.allowed,writeFixture.denied,"dac"]);
      // Require this restart's actual ExecStartPre evidence rather than a result
      // left by initial installation before the independent host DAC proof.
      fs.unlinkSync(writeFixture.allowed+"/result.json");
      await waitPublishedWindow();
      command("systemctl", ["restart", UNIT]);
      await waitFor(() => mainPid() > 0 && mainPid() !== firstPid, "service restart creates a fresh process");
      await identity(true, "restart");
      await writeGate.scenario("linux-systemd-native-writepath-allowed-peer-erofs",async()=>{
        assert.equal(serviceProperty("ProtectSystem"),"strict");const writable=serviceProperty("ReadWritePaths");assert.ok(writable.split(/\s+/).includes(writeFixture.allowed));assert.equal(writable.split(/\s+/).includes(writeFixture.denied),false);
        assert.equal(fs.statSync(writeFixture.allowed).mode&0o777,0o777);assert.equal(fs.statSync(writeFixture.denied).mode&0o777,0o777);
        assert.equal(digest(writeFixture.probe),writeFixture.probeSha256);
        const preStart=serviceProperty("ExecStartPre");assert.ok(preStart.includes(nodeBinary)&&preStart.includes(writeFixture.probe));
        const resultStat=fs.lstatSync(writeFixture.allowed+"/result.json");assert.equal(resultStat.isFile(),true);assert.equal(resultStat.uid,uid);assert.equal(resultStat.mode&0o777,0o600);
        const native=JSON.parse(fs.readFileSync(writeFixture.allowed+"/result.json","utf8"));assert.equal(native.uid,uid);assert.equal(native.allowedWrite,true);assert.equal(native.deniedCode,"EROFS");assert.equal(native.deniedMarkerAbsent,true);assert.equal(fs.existsSync(writeFixture.denied+"/denied-marker"),false);
        writeGate.report.nativeWritePath={service:UNIT,installerWritePath:true,mainExecutableCandidate:true,probe:"bounded ExecStartPre Node fixture",probeSha256:writeFixture.probeSha256,samePeerDacMode:"0777",nonRootUid:uid,allowedWrite:true,deniedError:"EROFS",hostDacWriteVerified:true,freshExecStartPreEvidence:true};
      });
      await waitFor(async () => Date.parse(await lastSeen()) > Date.parse(beforeRestart), "fresh authenticated heartbeat after restart");
      assert.equal(digest(credential), originalCredential, "restart must reuse the stored credential");
      const beforeCrash = mainPid();
      const seenBeforeCrash = await lastSeen();
      await waitPublishedWindow();
      process.kill(beforeCrash, "SIGKILL");
      await waitFor(() => mainPid() > 0 && mainPid() !== beforeCrash, "actual systemd crash recovery");
      await identity(true, "crash-recovery");
      await waitFor(async () => Date.parse(await lastSeen()) > Date.parse(seenBeforeCrash), "recovered service authenticates again");
      assert.equal(digest(credential), originalCredential);
      if(published) await require("./helpers/linux-systemd-published-upgrade").qualifyPublishedUpgrade({published,pool,workspaceId,userId,agentId,baseUrl,repoRoot,nodeBinary,writeFixture,command,waitFor,mainPid,identity,lastSeen,createBootstrap,uid,gid,waitPublishedWindow});
      else {
        // Installation, restart, crash recovery and reapplication start the service
        // six times. With quick heartbeats, systemd refuses the sixth within 10 seconds.
        await waitStartWindow();
        await require("./helpers/linux-systemd-reapply").qualifyReapply({pool,workspaceId,agentId,baseUrl,repoRoot,installer,nodeBinary,writeFixture,command,waitFor,mainPid,serviceProperty,identity,lastSeen,createBootstrap,uid,gid});
      }
      await installedDiscovery.qualifyInstalledDiscovery({pool,workspaceId,agentId,agentRowId,baseUrl,repoRoot,writeFixture,uid,gid,command,waitFor,mainPid,identity,serviceProperty,registerResource:resource=>discoveryResources.push(resource)});
      installedDiscovery.assertCompletion(ownershipPlan,process.env.RUNNER_TEMP);
      const { retireAgent } = require("../../apps/api/services/certops/agentRegistry");
      await retireInstalledAgent({ pool, workspaceId, agentId, agentRowId, userId, retireAgent });
      await waitFor(() => mainPid() === 0, "actual API retirement stops the installed service");
      assert.equal(serviceProperty("ExecMainStatus"), "86");
      assert.equal(serviceProperty("Result"), "success");
      const restarts = serviceProperty("NRestarts");
      // More than two production RestartSec=5 intervals proves exit86 suppression.
      await new Promise((resolve) => setTimeout(resolve, 11000));
      assert.equal(mainPid(), 0);
      assert.equal(serviceProperty("NRestarts"), restarts);
      installedDiscovery.assertCompletion(ownershipPlan,process.env.RUNNER_TEMP);
      command("sh", [installer, "--uninstall"]);
      assert.equal(fs.existsSync(UNIT_FILE), false);
      assert.equal(fs.existsSync(`${ROOT}/app`), false);
      assert.equal(serviceProperty("LoadState"), "not-found");
      assert.equal(digest(credential), originalCredential, "product uninstall intentionally preserves state");
      checkPermissions(stateDir, 0o700);
    }
  } catch (error) { primaryError = error; }
  finally {
    let discoverySafe=true, discoveryState;
    let hostDrained=false,hostRemoved=false,dbProof;
    if(owned)try{assert.ok(ownershipVerified && ownershipHandle,"Ownership receipt was not validated");ownershipHandle.assertUnchanged();for(const resource of discoveryResources)resource.assertCleanupSafe();discoveryState=installedDiscovery.assertCleanupSafe(ownershipPlan,process.env.RUNNER_TEMP);}catch(error){cleanupErrors.push(error);discoverySafe=false;}
    if (owned && discoverySafe) {
      const clean = (action) => { try { action(); } catch (error) { cleanupErrors.push(error); } };
      clean(() => {
        require("../../scripts/certops-linux-systemd-ownership").assertNoSymlinkTargets([ROOT, UNIT_FILE, DROPINS, POLKIT, writeFixture.root]);
        if (vaultCleanup && installAttempted) uninstallVaultAgent({ installer, mainPid });
        else command("sh", [installer, "--uninstall"]);
      });
      if(!cleanupErrors.length)clean(() => {
        assertServiceDrained(mainPid);
        hostDrained=true;
      });
      if(hostDrained&&!cleanupErrors.length) {
        try {
          assertInstallIdentityResolved(installAttempted, agentId, agentRowId);
          if (installAttempted) {
            if (vaultCleanup) {
              ownershipHandle.assertUnchanged();
              dbOwnership.assertActive(ownershipPlan, process.env.RUNNER_TEMP);
            }
            await cleanupInstalledAgent({ pool, workspaceId, agentId, agentRowId, discoveryResources, vaultWorkspace: Boolean(vaultCleanup) });
            if (vaultFixture) {
              for (const session of vaultFixture.sessions.reverse()) await session.cleanup();
              await vaultFixture.revokeToken?.();
            }
            dbOwnership.markDone(ownershipPlan, process.env.RUNNER_TEMP, { workspaceId, agentRowId, agentId });
          }
          dbProof = dbOwnership.assertSafe(ownershipPlan, process.env.RUNNER_TEMP);
        } catch (error) { cleanupErrors.push(error); }
      }
      if(hostDrained&&!cleanupErrors.length)clean(() => {
        for (const target of [ROOT, DROPINS,writeFixture.root]) {
          assert.equal(fs.lstatSync(target, { throwIfNoEntry: false })?.isSymbolicLink() || false, false);
          fs.rmSync(target, { recursive: true, force: true });
        }
      });
      if(hostDrained&&!cleanupErrors.length)clean(() => command("systemctl", ["daemon-reload"]));
      if(hostDrained&&!cleanupErrors.length)clean(() => {
        if (spawnSync("getent", ["passwd", USER]).status === 0) command("userdel", [USER]);
        if (spawnSync("getent", ["group", USER]).status === 0) command("groupdel", [USER]);
      });
      if(hostDrained&&!cleanupErrors.length)clean(() => {
        for (const target of [ROOT, UNIT_FILE, DROPINS, POLKIT,writeFixture.root]) assert.equal(fs.existsSync(target), false);
        assert.equal(spawnSync("getent", ["passwd", USER]).status, 2);
        assert.equal(serviceProperty("LoadState"), "not-found");
      });
      hostRemoved=hostDrained&&cleanupErrors.length===0;
    }
    if (hostRemoved && cleanupErrors.length === 0) {
      try { ownershipHandle.assertUnchanged(); installedDiscovery.removePreDiscovery(ownershipPlan, process.env.RUNNER_TEMP, discoveryState); dbOwnership.remove(ownershipPlan, process.env.RUNNER_TEMP, dbProof); require("../../scripts/certops-linux-systemd-ownership").removeOwnershipReceipt(ownershipReceipt,ownershipHandle); }
      catch (error) { cleanupErrors.push(error); }
    }
  }
  if (ownershipHandle) ownershipHandle.close();
  if (vaultCleanup) {
    if (primaryError || cleanupErrors.length) {
      throw new AggregateError([...(primaryError ? [primaryError] : []), ...cleanupErrors], "Installed Vault cleanup or host teardown failed");
    }
    assert.ok(vaultProof);
    return { ...vaultProof, installedTreeVerified: true };
  }
  if (primaryError) await writeGate.recordFailure(primaryError);
  try{await writeGate.scenario("linux-systemd-native-writepath-owned-cleanup",async()=>{assert.equal(cleanupErrors.length,0);assert.equal(fs.existsSync(writeFixture.root),false);assert.equal(fs.existsSync(DROPINS),false);assert.equal(mainPid(),0);});await writeGate.finish({requiredScenarios:["linux-systemd-native-writepath-allowed-peer-erofs","linux-systemd-native-writepath-owned-cleanup"]});}catch(error){cleanupErrors.push(error);}
  if (cleanupErrors.length) throw new AggregateError(primaryError ? [primaryError, ...cleanupErrors] : cleanupErrors,
    "Linux installer qualification or owned cleanup failed", { cause: primaryError });
  if (primaryError) throw primaryError;
};
module.exports.assertInstallIdentityResolved = assertInstallIdentityResolved;
module.exports.resolveInstalledAgentRowId = resolveInstalledAgentRowId;
module.exports.cleanupInstalledAgent = cleanupInstalledAgent;
module.exports.uninstallVaultAgent = uninstallVaultAgent;
module.exports.retireInstalledAgent = retireInstalledAgent;
module.exports.assertCoreDumpLimits = assertCoreDumpLimits;
module.exports.uidDiagnostic = uidDiagnostic;
module.exports.executedMainPid = executedMainPid;

module.exports.systemdFailureDiagnostic = systemdFailureDiagnostic;
