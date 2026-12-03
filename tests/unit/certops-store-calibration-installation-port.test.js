"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { test } = require("node:test");
const { openStoreCalibrationInstallationPort } = require("../../infra/certops-adcs/store-calibration-installation-port.cjs");
const { prepareStoreCalibrationInstallation } = require("../../infra/certops-adcs/store-calibration-member.cjs");

// Ordinary Node child processes exercise the wire. These fixture replies do
// not attest Windows installation, appraisal of media or SCM recovery.
const fixtureSource = `
  const assert = require("node:assert/strict");
  const lines = require("node:readline").createInterface({ input: process.stdin });
  const scenario = process.argv[1];
  const originalExpiry = Number(process.argv[2]);
  const transactionSha256 = "1".repeat(64);
  const stateSha256 = "2".repeat(64);
  const drainageSha256 = "3".repeat(64);
  let selected;
  let phase = "initial";
  const write = (type, rest) => process.stdout.write(JSON.stringify({
    type, requestSha256: selected.requestSha256, transactionSha256, ...rest
  }) + "\\n");
  lines.on("line", line => {
    const action = JSON.parse(line);
    if (phase === "initial") {
      assert.equal(action.type, "open");
      const now = Date.now();
      if (originalExpiry > now + 4 * 60 * 60 * 1000) {
        assert.ok(action.expiresUnixMs > now && action.expiresUnixMs <= now + 4 * 60 * 60 * 1000);
      } else {
        assert.equal(action.expiresUnixMs, originalExpiry);
      }
      assert.equal(action.archive, "C:\\\\Private media\\\\agent.tgz");
      assert.deepEqual(action.args, ["--api-url", "https://10.64.0.6", "--workspace-id",
        "11111111-1111-4111-8111-111111111111", "--prepare-for-observation", "d".repeat(32)]);
      selected = action;
      phase = "opened";
      write("before", { stateSha256 });
      return;
    }
    assert.equal(action.transactionSha256, transactionSha256);
    const scope = { archiveSha256: selected.archiveSha256, observationRunId: selected.args[5] };
    if (action.type === "invoke") {
      assert.equal(phase, "opened");
      phase = "invoked";
      process.send("invoked");
      if (scenario === "prepared") write("prepared", { publication: {
        launcherPid: 42, prepared: { type: "prepared", ...scope, rootIdentity: "1:2" },
        tree: { activePath: "C:\\\\Program Files\\\\TokenTimerAgent",
          serviceCommand: "admitted service fixture", rootIdentity: "1:2", appIdentity: "1:3",
          markers: [{ stageName: "owned payload" }, { stageName: "owned scratch" }] }
      }});
      return;
    }
    if (action.type === "cleanup") {
      assert.equal(scenario, "prepared");
      assert.equal(phase, "invoked");
      write("cleaned", { stateSha256 });
      lines.close();
      process.stdin.destroy();
      process.disconnect();
      return;
    }
    if (action.type === "cancel") {
      assert.notEqual(scenario, "prepared");
      assert.equal(phase, "invoked");
      phase = "drained";
      write("drained", { drainageSha256, publication: { launcherPid: 42, restored: { type: "restored", ...scope } } });
      return;
    }
    assert.equal(action.type, "read-after");
    assert.equal(phase, "drained");
    write("after", { stateSha256: scenario === "altered" ? "4".repeat(64) : stateSha256, drainageSha256 });
    lines.close();
    process.stdin.destroy();
    process.disconnect();
  });
`;

function fixture(t, scenario, leaseMs = 30000) {
  const binding = Object.freeze({
    archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + leaseMs,
  });
  const controller = new AbortController();
  const invoked = Promise.withResolvers();
  const launchGuard = () => spawn(process.execPath, ["-e",
    'console.log(JSON.stringify({type:"held"}));process.stdin.resume();'], { stdio: ["pipe", "pipe", "ignore"] });
  const launchInstallation = () => {
    const child = spawn(process.execPath, ["-e", fixtureSource, scenario, String(binding.expiresUnixMs)],
      { stdio: ["pipe", "pipe", "ignore", "ipc"] });
    child.once("message", message => { assert.equal(message, "invoked"); invoked.resolve(); });
    return child;
  };
  const port = openStoreCalibrationInstallationPort({ binding, launchGuard, launchInstallation, signal: controller.signal });
  t.after(() => port.release());
  const script = path.resolve(__dirname, "../../infra/certops-adcs/install-store-calibration-agent.ps1");
  const request = { command: "pwsh.exe", binding, signal: controller.signal, args: [
    "-NoProfile", "-NonInteractive", "-File", script,
    "-Launcher", "C:\\Private media\\launcher.exe", "-Archive", "C:\\Private media\\agent.tgz",
    "-Manifest", "C:\\Private media\\agent.inventory.json.p7", "-Sbom", "C:\\Private media\\agent.cdx.json",
    "-MediaSha256", binding.archiveSha256, "-LauncherSha256", "5".repeat(64),
    "-ManifestSha256", "6".repeat(64), "-SbomSha256", "7".repeat(64), "-PublisherLeafSha256", "8".repeat(64),
    "-ApiOrigin", "https://10.64.0.6", "-WorkspaceId", "11111111-1111-4111-8111-111111111111",
    "-ObservationRunId", binding.observationRunId, "-ExpiresAt", new Date(binding.expiresUnixMs).toISOString(),
  ] };
  return { port, request, controller, invoked: invoked.promise };
}

test("installation port returns the observed tree and verifies the fresh state after cleanup", async t => {
  const { port, request } = fixture(t, "prepared", 8 * 60 * 60 * 1000);
  await prepareStoreCalibrationInstallation(port.installationSupervisor, request);
  assert.equal(port.readPublishedTree().appIdentity, "1:3");
  assert.ok(Object.isFrozen(port.readPublishedTree().markers));
  await port.cleanupPublished({ signal: request.signal });
});

test("installation cancellation waits for terminal drainage and an independent fresh state frame", async t => {
  for (const scenario of ["restored", "altered"]) await t.test(scenario, async t => {
    const { port, request, controller, invoked } = fixture(t, scenario);
    const finished = prepareStoreCalibrationInstallation(port.installationSupervisor, request);
    const failure = assert.rejects(finished, scenario === "restored" ?
      /supervisor verified rollback/ : /original member rollback could not be verified/);
    await invoked;
    controller.abort();
    await failure;
    assert.throws(() => port.readPublishedTree(), /publication was not verified/);
  });
});
