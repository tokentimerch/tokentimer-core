"use strict";
// Disposable hosted VM only. Operator requests use the lab API. Never log
// credentials, job bodies, shell output, PEM data, or private fixture paths.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const tls = require("node:tls");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const ownership = require("../../../scripts/certops-linux-systemd-ownership.js");
const { env } = process;
const unit = "tokentimer-agent.service", account = "tokentimer-agent";
const stateDir = "/opt/tokentimer-agent/state", configPath = stateDir + "/config.json";
const dropIn = "/etc/systemd/system/" + unit + ".d";
const output = "/etc/tokentimer/certificates";
const apiAddress = "https://127.0.0.1:58443", vaultAddress = "https://127.0.0.1:58200";
const installer = path.resolve("packages/agent/scripts/install-agent.sh");
const vaultTokenDir = "/run/tokentimer-vault";
let phase = "host checks";
function step(label) { phase = label; console.log("RSA service test — " + label); }
function run(bin, args, options = {}) {
  const child = spawnSync(bin, args, { encoding: "utf8", timeout: 60000, ...options });
  assert.equal(child.status, 0, bin + " failed");
  return child.stdout.trim();
}
function assertHost() {
  ownership.validateHostedEnvironment(env);
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0);
  assert.equal(fs.readFileSync("/proc/1/comm", "utf8").trim(), "systemd");
  assert.equal(env.GITHUB_EVENT_NAME, "push");
  assert.equal(env.GITHUB_REPOSITORY, "tokentimerch/tokentimer-core");
  assert.equal(env.GITHUB_REF, "refs/heads/test/rsa-service-linux-024");
  assert.equal(env.TT_UX_PROJECT, "tt-rsa-" + env.GITHUB_RUN_ID + "-" + env.GITHUB_RUN_ATTEMPT);
  assert.match(env.TT_UX_PROJECT, /^tt-rsa-\d+-\d+$/);
  assert.match(env.GITHUB_SHA, /^[a-f0-9]{40}$/);
  assert.equal(env.TT_UX_RSA_SERVICE, "1");
  assert.equal(env.TT_WILDCARD_UX_OUTPUT, path.join(env.RUNNER_TEMP, "tt-rsa-lab"));
  assert.match(process.execPath, /^\/[a-zA-Z0-9._/-]+$/);
  const targets = ["/opt/tokentimer-agent", "/etc/systemd/system/" + unit, dropIn,
    "/etc/polkit-1/rules.d/50-tokentimer-agent.rules", "/etc/tokentimer", vaultTokenDir];
  ownership.assertNoSymlinkTargets(targets);
  for (const p of targets) assert.ok(!fs.lstatSync(p, { throwIfNoEntry: false }));
  for (const db of ["passwd", "group"]) assert.equal(spawnSync("getent", [db, account]).status, 2);
  const installed = spawnSync("systemctl", ["show", unit, "-p", "LoadState", "--value"], { encoding: "utf8" });
  assert.equal(installed.stdout.trim(), "not-found");
}
function customerPem(file) {
  const args = ["ps", "--no-trunc", "-q", "--filter", "label=com.docker.compose.project=" + env.TT_UX_PROJECT,
    "--filter", "label=com.docker.compose.service=customers"];
  const id = run("docker", args);
  assert.match(id, /^[0-9a-f]{64}$/);
  const ports = JSON.parse(run("docker", ["inspect", "-f", "{{json .NetworkSettings.Ports}}", id]));
  for (const [inside, port] of [["18443/tcp", "58443"], ["18200/tcp", "58200"]])
    assert.deepEqual(ports[inside], [{ HostIp: "127.0.0.1", HostPort: port }]);
  const pem = run("docker", ["exec", id, "cat", "/lab/" + file]);
  return new crypto.X509Certificate(pem).toString();
}
function property(name) { return run("systemctl", ["show", unit, "-p", name, "--value"]); }
function privateFile(file, value, owner) {
  const fd = fs.openSync(file, "wx", 0o600);
  try { fs.writeFileSync(fd, value); fs.fchownSync(fd, owner.uid, owner.gid); }
  finally { fs.closeSync(fd); }
}
async function tlsCheck(cert, key, root, names, fingerprint) {
  const server = tls.createServer({ cert, key }, socket => socket.end());
  await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  try {
    for (const name of names) {
      const actual = await new Promise((resolve, reject) => {
        const client = tls.connect({ host: "127.0.0.1", port: server.address().port, servername: name, ca: root }, () => {
          resolve(client.authorized && client.getPeerCertificate().fingerprint256);
          client.end();
        });
        client.setTimeout(5000, () => client.destroy(new Error("TLS timeout")));
        client.on("error", reject);
      });
      assert.equal(actual, fingerprint);
    }
  } finally { server.close(); }
}
async function main() {
  assertHost();
  const { state, openSession, setup, preparePublication, owner, api, group, versions, job, customer,
    approve, terminal, wait, certificateSans, rollout, converge } = require("./journey.cjs").context;
  const model = await import("../../../apps/dashboard/src/components/onboarding/materialSetupModel.js");
  const { buildVaultPolicies } = await import("../../../apps/dashboard/src/components/onboarding/certopsConfig.js");
  step("independent operator sessions and issuer enrollment");
  await openSession();
  await setup();
  step("issue an approved RSA certificate through Pebble DNS-01");
  await preparePublication();
  assert.equal((await job(state.issueJob)).status, "pending_approval");
  await approve(state.issueJob);
  const issued = await terminal(state.issueJob);
  assert.equal(issued.operation, "issue");
  const { workspaceId, groupId } = state;
  const versionId = issued.payload.publication.materialVersionId;
  const published = (await versions()).find(v => v.id === versionId && v.state === "published");
  assert.ok(published);
  assert.equal(Number(published.provider_version), 1);
  const facts = await customer("facts", "issuer", { certificateId: state.certificateId });
  assert.equal(facts.orders.length, 1);
  assert.equal(facts.canonicalMode, "600");
  assert.equal(facts.canonicalPublicKeySha256, facts.orders[0].publicKeySha256);
  step("read the actual guide summary and verify publication precedence");
  const summary = async () => (await owner.request("/api/v1/workspaces/" + workspaceId +
    "/onboarding/certops/summary")).summary.certops.distribution.items.find(g => g.id === groupId);
  const g = await summary();
  assert.equal(g.publication.materialVersionId, versionId);
  const input = model.publishedCertificateInput({ names: ["different.wildcard.test"], zone: "wildcard.test" }, g);
  assert.equal(input.keyAlgorithm, "rsa");
  assert.deepEqual([...input.names].sort(), [...certificateSans].sort());
  const readCa = customerPem("transport.crt"), root = customerPem("issuer-root.pem");
  const vault = require("./azure-operator-review/native-openbao-transport.cjs").requestPinned;
  const request = (target, body, token = "ux-lab-only-vault-token") =>
    vault({ address: vaultAddress, ca: readCa, method: "POST", target: "/v1/" + target, token, body });
  const policy = buildVaultPolicies({ workspaceId, groupId }).consumer;
  assert.equal((await request("sys/policies/acl/installed-reader", { policy })).status, 204);
  const token = (await request("auth/token/create", {
    policies: ["installed-reader"], no_default_policy: true, ttl: "15m",
  })).data?.auth?.client_token;
  assert.ok(token);
  let enrolled, owned = false;
  try {
    step("install and enroll the candidate as a native service");
    const boot = await owner.request(api() + "/agent-bootstrap-tokens", "POST",
      { name: "Installed Linux consumer", expiresAt: new Date(Date.now() + 300000).toISOString() }, 201);
    assert.ok(/^ttboot_[A-Za-z0-9_-]+$/.test(boot.plaintextToken));
    const caFile = path.join(env.RUNNER_TEMP, "tt-rsa-transport.pem");
    fs.writeFileSync(caFile, readCa, { flag: "wx", mode: 0o600 });
    fs.mkdirSync(dropIn, { mode: 0o755 });
    const override = "[Service]\nExecStart=\nExecStart=\"" + process.execPath +
      "\" /opt/tokentimer-agent/app/bin/tokentimer-agent.js\n";
    fs.writeFileSync(dropIn + "/99-qualification.conf", override, { flag: "wx", mode: 0o644 });
    owned = true;
    const args = [installer, "--api-url", apiAddress, "--workspace-id", workspaceId,
      "--ca-bundle", caFile, "--no-trust-store", "--write-path", output];
    const opts = { env: { PATH: path.dirname(process.execPath) + ":/usr/sbin:/usr/bin:/sbin:/bin",
      TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: boot.plaintextToken } };
    run("bash", [...args, "--dry-run"], opts);
    run("bash", args, opts);
    const findAgent = async () => {
      if (!fs.existsSync(stateDir + "/credential") || fs.existsSync(stateDir + "/bootstrap.env")) return null;
      const wire = JSON.parse(fs.readFileSync(configPath)).agentId;
      return wire && (await owner.request(api() + "/agents")).items.find(a => a.agentId === wire);
    };
    enrolled = await wait("first heartbeat", findAgent);
    assert.equal(property("User"), account);
    assert.ok(property("ReadWritePaths").includes(output));
    const bindingId = crypto.randomUUID();
    const generated = model.materialConfigs({ ...input, setup: model.materialSetup({ chosenAgentId: g.issuerAgentId, groupId }),
      address: vaultAddress, caFile: stateDir + "/ca-bundle.pem", workspaceId, groupId,
      issuerAgentId: state.agents.issuer.agentId, consumerAgentId: enrolled.agentId,
      consumerBindingId: bindingId, consumerDeliveryMode: "files" });
    assert.ok(generated.ok);
    const consumer = generated.consumer;
    const store = consumer.materialStores.customer, target = consumer.materialBindings[bindingId].target;
    assert.equal(store.groups[groupId].keyAlgorithm, "rsa");
    assert.equal(store.tokenFile, vaultTokenDir + "/consumer-token");
    assert.equal(target.certPath, output + "/fullchain.pem");
    assert.equal(target.keyPath, output + "/privkey.pem");
    assert.equal((await request("secret/data/" + store.groups[groupId].prefix + "/bundles/" +
      crypto.randomUUID(), { data: { check: true } }, token)).status, 403);

    const mode = dryRun => ({ ...consumer, execution: { ...consumer.execution, dryRun } });
    const configure = async dryRun => {
      run("systemctl", ["stop", unit]);
      const original = JSON.parse(fs.readFileSync(configPath));
      const st = fs.lstatSync(configPath);
      assert.ok(st.isFile() && st.uid > 0 && (st.mode & 0o777) === 0o600);
      assert.ok(original.agentId === enrolled.agentId && original.serverUrl === apiAddress &&
        original.workspaceId === workspaceId && original.caBundlePath === store.caFile);
      if (dryRun) {
        fs.mkdirSync(vaultTokenDir, { mode: 0o755 });
        privateFile(store.tokenFile, token + "\n", st);
      }
      privateFile(configPath + ".next", JSON.stringify({ ...original, ...mode(dryRun),
        heartbeatIntervalMs: 2500, pollIntervalMs: 2000 }) + "\n", st);
      fs.renameSync(configPath + ".next", configPath);
      const started = Date.now();
      run("systemctl", ["start", unit]);
      await wait("new heartbeat", async () => Date.parse((await findAgent())?.lastSeenAt) > started);
      const pid = Number(property("MainPID"));
      assert.ok(pid > 1 && property("ActiveState") === "active");
      assert.equal(fs.realpathSync("/proc/" + pid + "/exe"), fs.realpathSync(process.execPath));
      assert.equal(fs.statSync("/proc/" + pid).uid, st.uid);
    };
    step("signed dry run with the generated files-only configuration");
    assert.equal(consumer.execution.dryRun, true);
    await configure(true);
    const preview = await owner.request(api() + "/jobs", "POST", {
      operation: "noop", mode: "dry_run", assignedAgentId: enrolled.id, requiresApproval: true,
    }, 201);
    assert.equal((await job(preview.job.id)).status, "pending_approval");
    await approve(preview.job.id);
    await wait("signed preview", async () => {
      const row = await job(preview.job.id);
      assert.ok(!["failed", "rejected", "blocked", "cancelled", "succeeded"].includes(row.status));
      return row.status === "dry_run_complete";
    });
    assert.ok(!fs.existsSync(target.certPath) && !fs.existsSync(target.keyPath));
    step("enable real execution and bind the enrolled consumer");
    await configure(false);
    const binding = await owner.request(group() + "/consumers/" + bindingId, "PUT", {
      agentId: enrolled.id, deploymentProfileRef: "certificate-files", profileRevision: 1, required: true,
      wave: 0, verificationPolicy: "installed", freshnessSeconds: 3600, state: "active",
    });
    assert.equal(binding.authorization_revision, 1);
    step("request and independently approve the exact material version");
    const requestJob = await rollout("installed-rsa", versionId);
    assert.equal((await job(requestJob.id)).status, "pending_approval");
    assert.ok(!fs.existsSync(target.certPath) && !fs.existsSync(target.keyPath));
    await approve(requestJob.id);
    await terminal(requestJob.id);
    step("verify installation, ledger and service evidence");
    const rows = await converge([bindingId]);
    const evidence = rows.find(row => row.binding_id === bindingId);
    assert.equal(evidence.observed_material_version_id, versionId);
    await wait("guide recognizes installed version", async () => (await summary())?.completed === true);
    const cert = fs.readFileSync(target.certPath), key = fs.readFileSync(target.keyPath);
    const leaf = new crypto.X509Certificate(cert);
    assert.equal(leaf.publicKey.asymmetricKeyType, "rsa");
    assert.equal(leaf.publicKey.asymmetricKeyDetails.modulusLength, 2048);
    const spki = leaf.publicKey.export({ type: "spki", format: "der" });
    assert.equal(crypto.createHash("sha256").update(spki).digest("hex"), facts.orders[0].publicKeySha256);
    assert.equal(leaf.fingerprint256.replaceAll(":", "").toLowerCase(), published.fingerprint_sha256);
    assert.equal(leaf.checkPrivateKey(crypto.createPrivateKey(key)), true);
    const keyStat = fs.lstatSync(target.keyPath);
    assert.ok(keyStat.isFile() && keyStat.uid === fs.statSync(configPath).uid);
    assert.equal(keyStat.mode & 0o777, 0o600);
    const journal = JSON.parse(fs.readFileSync(stateDir + "/material-bindings/" + bindingId + ".json"));
    assert.equal(journal.uncertain, false);
    assert.equal(property("ActiveState"), "active");
    step("test an independent local TLS listener for both approved names");
    await tlsCheck(cert, key, root, certificateSans, leaf.fingerprint256);
    return { sha: env.GITHUB_SHA, node: process.version, kernel: require("node:os").release(),
      issuer: state.issueJob, preview: preview.job.id, approval: requestJob.id, version: versionId,
      sha256: published.fingerprint_sha256, dns: certificateSans, key: "rsa-2048", ownerMode: "0600",
      service: unit, installed: true, verifiedTls: true, readOnlyVault: true, sourceInstallation: true };
  } finally {
    try {
      if (owned && fs.existsSync("/etc/systemd/system/" + unit)) {
        assert.equal(property("FragmentPath"), "/etc/systemd/system/" + unit);
        assert.equal(property("User"), account);
        run("bash", [installer, "--uninstall"]);
      }
    } finally {
      try { assert.equal((await request("auth/token/revoke", { token })).status, 204); }
      finally { if (enrolled) await owner.request(api() + "/agents/" + enrolled.id + "/retire", "POST", {}); }
    }
  }
}
main().then(receipt => console.log("RSA service passed", JSON.stringify(receipt))).catch(error => {
  const trace = (error.stack || "").split("\n").filter(line => /^\s+at /.test(line))
    .map(line => line.match(/(?:rsa-service|journey|native-openbao-transport)\.cjs:\d+:\d+/)?.[0]).filter(Boolean);
  console.error("RSA service failed in " + phase, trace.join(" "));
  process.exitCode = 1;
});
