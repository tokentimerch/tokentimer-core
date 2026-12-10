"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { PROTECTED_PACKAGE, readGitHubMetadata, publicCalibrationCustodyBase64, verifyMediaPreflight,
  verifyStagedMedia } = require("./certops-adcs-store-media-preflight");

const candidate = "a".repeat(40);
const workflow = "b".repeat(40);
const newerWorkflow = "c".repeat(40);
const now = Date.parse("2030-01-01T00:00:00Z");
const artifactHash = (digit) => "sha256:" + digit.repeat(64);
const packagePath = ".github/workflows/windows-agent-signing-pilot.yml";
const launcherPath = ".github/workflows/windows-agent-launcher-signing-pilot.yml";

test("CLI requests only signed commit identity when the full response exceeds the buffer", () => {
  const commit = { sha: candidate, commit: { verification: { verified: false } } };
  const oversized = JSON.stringify({ ...commit, files: [{ patch: "x".repeat(300 * 1024) }] });
  const read = readGitHubMetadata("commits/" + candidate, (command, args, options) => {
    assert.equal(command, "gh");
    assert.equal(options.maxBuffer, 256 * 1024);
    assert.ok(Buffer.byteLength(oversized) > options.maxBuffer);
    assert.deepEqual(args, ["api", "--hostname", "github.com", "--method", "GET", "repos/tokentimerch/tokentimer-core/commits/" + candidate,
      "--jq", "{sha,commit:{verification:{verified:.commit.verification.verified}}}"]);
    return JSON.stringify(commit);
  });
  assert.deepEqual(read, commit);
});

test("CLI keeps full metadata and the existing buffer for signing workflow lookups", () => {
  const endpoint = "actions/runs/42/attempts/1";
  const response = { id: 42, run_attempt: 1, event: "workflow_dispatch" };
  assert.deepEqual(readGitHubMetadata(endpoint, (command, args, options) => {
    assert.equal(command, "gh");
    assert.deepEqual(args, ["api", "--hostname", "github.com", "--method", "GET", "repos/tokentimerch/tokentimer-core/" + endpoint]);
    assert.equal(options.maxBuffer, 256 * 1024);
    return JSON.stringify(response);
  }), response);
});

function fixture({ source = candidate, packageWorkflow = workflow, launcherWorkflow = packageWorkflow } = {}) {
  const receipt = {
    channel: "windows-amd64-fresh-install-lab-only", sourceCommit: source,
    ...(launcherWorkflow === packageWorkflow ? { workflowCommit: packageWorkflow } : {
      packageWorkflowCommit: packageWorkflow, launcherWorkflowCommit: launcherWorkflow,
    }),
    policySha256: "c".repeat(64), issuerSha256: "1".repeat(64),
    packagePublisherLeafSha256: "2".repeat(64), launcherPublisherLeafSha256: "2".repeat(64),
    packageOfflinePublisherNotAfterUtc: "2030-01-02T00:00:00.0000000Z",
    packageRun: "100", packageAttempt: "2", packageArtifactId: "300", packageArtifactDigest: artifactHash("d"),
    packageSha256: "e".repeat(64), packageReceiptSha256: "f".repeat(64),
    launcherRun: "200", launcherAttempt: "1", launcherArtifactId: "400", launcherArtifactDigest: artifactHash("a"),
    launcherSha256: "b".repeat(64), launcherReceiptSha256: "c".repeat(64),
  };
  const responses = new Map();
  for (const sha of [source, packageWorkflow, launcherWorkflow]) {
    responses.set("commits/" + sha, { sha, commit: { verification: { verified: true } } });
  }
  for (const [path, sha] of [[packagePath, packageWorkflow], [launcherPath, launcherWorkflow]]) {
    responses.set("contents/" + path + "?ref=" + sha,
      { encoding: "base64", content: Buffer.from("env:\n  PILOT_SOURCE: '" + source + "'\n").toString("base64") });
  }
  const job = { head_repository: { full_name: "tokentimerch/tokentimer-core" }, head_branch: "main",
    event: "workflow_dispatch", status: "completed", conclusion: "success" };
  responses.set("actions/runs/100/attempts/2", { ...job, head_sha: packageWorkflow, id: 100, run_attempt: 2, path: packagePath });
  responses.set("actions/runs/200/attempts/1", { ...job, head_sha: launcherWorkflow, id: 200, run_attempt: 1,
    path: launcherPath + "@refs/heads/main" });
  responses.set("actions/artifacts/300", { id: 300, workflow_run: { id: 100 },
    name: "windows-amd64-pilot-sealed-2", expired: false, expires_at: "2030-01-02T00:00:00Z", digest: receipt.packageArtifactDigest });
  responses.set("actions/artifacts/400", { id: 400, workflow_run: { id: 200 },
    name: "windows-amd64-launcher-sealed-1", expired: false, expires_at: "2030-01-02T00:00:00Z", digest: receipt.launcherArtifactDigest });
  function verify({ approvedDigest, expectedSource = source, expectedWorkflow = packageWorkflow, expectedLauncherWorkflow, standardIisVersion } = {}) {
    const raw = Buffer.from(JSON.stringify(receipt));
    return verifyMediaPreflight(raw, { receiptSha256: approvedDigest ?? createHash("sha256").update(raw).digest("hex"),
      expectedSource, expectedWorkflow, expectedLauncherWorkflow, standardIisVersion, read: (path) => responses.get(path), now });
  }
  return { verify, receipt, responses };
}

test("exports only the exact public custody metadata and refuses duplicate or private fields", () => {
  const { receipt } = fixture();
  const approvedHash = raw => createHash("sha256").update(raw).digest("hex");
  const raw = Buffer.from(JSON.stringify(receipt, null, 2) + "\n");
  assert.equal(publicCalibrationCustodyBase64(raw, approvedHash(raw), now), raw.toString("base64"));
  const extra = Buffer.from(JSON.stringify({ ...receipt, privateNote: "private fixture value" }));
  const duplicate = Buffer.from('{"channel":"private fixture value",' + JSON.stringify(receipt).slice(1));
  for (const unsuitable of [extra, duplicate]) {
    assert.throws(() => publicCalibrationCustodyBase64(unsuitable, approvedHash(unsuitable), now),
      { message: "The approved custody receipt is unsafe for public calibration dispatch" });
  }
  assert.throws(() => publicCalibrationCustodyBase64(raw, "0".repeat(64), now), /unsafe for public/);
});

test("verifies the reviewed calibration workflow bytes and refuses changes on either signing route", () => {
  const source = "40a91d891bd0453b1dd2a26971f5a2039cb24940";
  const pins = require("../infra/certops-adcs/store-noiis-controller-pins.json");
  const reviewed = pins[source].calibrationSigningWorkflows;
  const { verify, responses } = fixture({
    source, packageWorkflow: reviewed.package.commit, launcherWorkflow: reviewed.launcher.commit,
  });
  const workflows = [[packagePath, reviewed.package], [launcherPath, reviewed.launcher]];
  for (const [workflowPath, pin] of workflows) {
    const root = path.join(__dirname, "..");
    const present = spawnSync("git", ["cat-file", "-e", pin.commit + "^{commit}"], { cwd: root });
    if (present.status !== 0) {
      const fetched = spawnSync("git", ["fetch", "--depth", "1", "origin", pin.commit], {
        cwd: root, encoding: "utf8", timeout: 120000,
      });
      assert.equal(fetched.status, 0, fetched.stderr || fetched.error?.message);
    }
    const bytes = execFileSync("git", ["show", pin.commit + ":" + workflowPath], { cwd: root });
    const endpoint = "contents/" + workflowPath + "?ref=" + pin.commit;
    responses.set(endpoint, { encoding: "base64", content: bytes.toString("base64") });
    assert.equal(createHash("sha256").update(bytes).digest("hex"), pin.sha256);
  }
  const verifyReviewed = () => verify({ expectedLauncherWorkflow: reviewed.launcher.commit });
  assert.equal(verifyReviewed().launcherWorkflowCommit, reviewed.launcher.commit);
  for (const [workflowPath, pin] of workflows) {
    const response = responses.get("contents/" + workflowPath + "?ref=" + pin.commit);
    const original = response.content;
    response.content = Buffer.concat([Buffer.from(original, "base64"), Buffer.from("\n")]).toString("base64");
    assert.throws(verifyReviewed, /Store calibration signing workflow differs from the reviewed route/);
    response.content = original;
  }
});

test("independently verifies exact protected package and launcher coordinates as metadata only", () => {
  const { verify, receipt } = fixture();
  const output = verify();
  assert.equal(output.scope, "adcs-named-store-media-metadata");
  assert.equal(output.workflowCommit, workflow);
  assert.equal(output.packageWorkflowCommit, workflow);
  assert.equal(output.launcherWorkflowCommit, workflow);
  assert.equal(output.package.attempt, "2");
  assert.equal(output.launcher.sha256, receipt.launcherSha256);
  assert.equal(output.policySha256, receipt.policySha256);
  assert.equal(output.qualified, undefined);
});

test("refuses an unpinned, expired or unsigned custody receipt", () => {
  const { verify, receipt, responses } = fixture();
  assert.throws(() => verify({ approvedDigest: "0".repeat(64) }), /digest mismatch/);
  assert.throws(() => verify({ expectedSource: "0".repeat(40) }), /differs from the reviewed candidate/);
  assert.throws(() => verify({ expectedWorkflow: "0".repeat(40) }), /differs from the reviewed main commit/);
  responses.get("commits/" + candidate).commit.verification.verified = false;
  assert.throws(() => verify(), /did not verify/);
  receipt.packageOfflinePublisherNotAfterUtc = "2029-12-31T00:00:00Z";
  assert.throws(() => verify(), /expired/);
});

test("refuses a sealed package or launcher outside GitHub retention", () => {
  for (const id of ["300", "400"]) {
    const { verify, responses } = fixture();
    const route = "actions/artifacts/" + id;
    const artifact = responses.get(route);
    for (const changed of [
      { expired: true },
      { expires_at: undefined },
      { expires_at: "tomorrow" },
      { expires_at: "2030-01-01T00:00:00Z" },
    ]) {
      responses.set(route, { ...artifact, ...changed });
      assert.throws(() => verify(), /no valid retention deadline/);
    }
  }
});

test("accepts the product expression and the candidate's matching agent source", () => {
  const product = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
  const candidateCommit = "79febee43b605785aea76bdaa16ec203bbd9d19b";
  const { verify, responses } = fixture({ source: product, packageWorkflow: workflow, launcherWorkflow: newerWorkflow });
  const expression = "env:\n  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && " +
    "'40a91d891bd0453b1dd2a26971f5a2039cb24940' || '" + product + "' }}\n";
  for (const [file, sha] of [[packagePath, workflow], [launcherPath, newerWorkflow]]) {
    responses.set("contents/" + file + "?ref=" + sha,
      { encoding: "base64", content: Buffer.from(expression).toString("base64") });
  }
  responses.set("commits/" + candidateCommit, { sha: candidateCommit, commit: { verification: { verified: true } } });
  assert.equal(verify({ expectedSource: candidateCommit, expectedLauncherWorkflow: newerWorkflow }).sourceCommit, product);
  const forged = expression.replace(product, "0".repeat(40));
  responses.set("contents/" + packagePath + "?ref=" + workflow,
    { encoding: "base64", content: Buffer.from(forged).toString("base64") });
  assert.throws(() => verify({ expectedSource: candidateCommit, expectedLauncherWorkflow: newerWorkflow }), /did not pin/);
});

test("keeps non-IIS Store verification off the IIS product renewal pin when sharing the package workflow commit", () => {
  const product = "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21";
  const sharedPackageWorkflow = "db5d14b3b48a6905268ce306741c2b993a217cc6";
  const { verify, responses } = fixture({ source: product, packageWorkflow: sharedPackageWorkflow, launcherWorkflow: newerWorkflow });
  const expression = "env:\n  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && " +
    "'40a91d891bd0453b1dd2a26971f5a2039cb24940' || '" + product + "' }}\n";
  for (const [file, sha] of [[packagePath, sharedPackageWorkflow], [launcherPath, newerWorkflow]]) {
    responses.set("contents/" + file + "?ref=" + sha,
      { encoding: "base64", content: Buffer.from(expression).toString("base64") });
  }
  const output = verify({ expectedWorkflow: sharedPackageWorkflow, expectedLauncherWorkflow: newerWorkflow });
  assert.equal(output.sourceCommit, product);
  assert.equal(output.packageWorkflowCommit, sharedPackageWorkflow);
  assert.throws(() => verify({
    expectedWorkflow: sharedPackageWorkflow, expectedLauncherWorkflow: newerWorkflow, standardIisVersion: "0.21.0-rc.2",
  }), /IIS renewal differs/);
});

test("refuses a wrong source pin, plausible alternate run and mismatching artifact", () => {
  const { verify, receipt, responses } = fixture();
  receipt.launcherPublisherLeafSha256 = "3".repeat(64);
  assert.throws(() => verify(), /Launcher publisher differs/);
  receipt.launcherPublisherLeafSha256 = receipt.packagePublisherLeafSha256;
  const pinned = responses.get("contents/" + launcherPath + "?ref=" + workflow);
  const original = pinned.content;
  pinned.content = Buffer.from("env:\n  PILOT_SOURCE: '" + "0".repeat(40) + "'\n").toString("base64");
  assert.throws(() => verify(), /did not pin/);
  pinned.content = original;
  const run = responses.get("actions/runs/100/attempts/2");
  run.run_attempt = 3;
  assert.throws(() => verify(), /protected signing attempt/);
  run.run_attempt = 2;
  run.head_branch = "feature";
  assert.throws(() => verify(), /protected signing attempt/);
  run.head_branch = "main";
  responses.get("actions/artifacts/400").digest = artifactHash("0");
  assert.throws(() => verify(), /independently pinned receipt/);
});

test("verifies each protected attempt and workflow file at its separately reviewed commit", () => {
  const { verify, responses } = fixture({ launcherWorkflow: newerWorkflow });
  const reviewed = { expectedLauncherWorkflow: newerWorkflow };
  const output = verify(reviewed);
  assert.equal(output.packageWorkflowCommit, workflow);
  assert.equal(output.launcherWorkflowCommit, newerWorkflow);
  assert.equal(output.workflowCommit, undefined);

  for (const [path, otherCommit] of [
    ["actions/runs/100/attempts/2", newerWorkflow],
    ["actions/runs/200/attempts/1", workflow],
  ]) {
    const run = responses.get(path);
    const exactCommit = run.head_sha;
    run.head_sha = otherCommit;
    assert.throws(() => verify(reviewed), /protected signing attempt/);
    run.head_sha = exactCommit;
  }
  responses.get("commits/" + newerWorkflow).commit.verification.verified = false;
  assert.throws(() => verify(reviewed), /did not verify/);
});

test("refuses partial, ambiguous or independently unapproved workflow commits", () => {
  const { verify, receipt } = fixture({ launcherWorkflow: newerWorkflow });
  const reviewed = { expectedLauncherWorkflow: newerWorkflow };
  assert.throws(() => verify(), /launcher signing workflow differs/);
  assert.throws(() => verify({ ...reviewed, expectedWorkflow: newerWorkflow }), /package signing workflow differs/);
  receipt.workflowCommit = workflow;
  assert.throws(() => verify(reviewed), /either a shared workflow commit or separate/);
  delete receipt.workflowCommit;
  delete receipt.launcherWorkflowCommit;
  assert.throws(() => verify(reviewed), /launcher signing workflow must be an exact commit/);
});

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function stagedFixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "store-staging-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const { receipt } = fixture({ launcherWorkflow: newerWorkflow });
  receipt.packageOfflinePublisherNotAfterUtc = new Date(Math.max(now, Date.now()) + 24 * 60 * 60 * 1000).toISOString();
  const packageStage = path.join(dir, "package");
  const launcherStage = path.join(dir, "launcher");
  fs.mkdirSync(packageStage);
  fs.mkdirSync(launcherStage);
  const packageReceiptPath = path.join(packageStage, "receipt.json");
  const launcherReceiptPath = path.join(launcherStage, "receipt.json");
  const stem = "tokentimer-agent-0.20.0-windows-amd64";
  const archive = stem + ".tgz";
  const launcher = "tokentimer-agent-launcher.exe";
  const launcherPath = path.join(launcherStage, launcher);
  const cms = path.join(packageStage, stem + ".inventory.json.p7");
  const sbom = path.join(packageStage, stem + ".cdx.json");
  const policyPath = path.join(packageStage, "launcher-policy.json");
  const create = (file, contents) => {
    fs.writeFileSync(file, contents);
    return sha256(contents);
  };
  receipt.packageSha256 = create(path.join(packageStage, archive), "fixture archive");
  receipt.launcherSha256 = create(launcherPath, "fixture launcher");
  receipt.policySha256 = create(policyPath, "fixture policy");
  const pkg = {
    sourceCommit: candidate, workflowCommit: workflow, runId: receipt.packageRun, runAttempt: receipt.packageAttempt,
    architecture: "amd64", disposition: "lab-only", launcherRequiredBeforeInstallation: true, archive,
    archiveSha256: receipt.packageSha256, launcherPolicySha256: receipt.policySha256,
    cmsSha256: create(cms, "fixture cms"), sbomSha256: create(sbom, "fixture sbom"), encryptedHandoffSha256: "4".repeat(64),
  };
  const signedLauncher = {
    sourceCommit: candidate, workflowCommit: newerWorkflow, runId: receipt.launcherRun, runAttempt: receipt.launcherAttempt,
    architecture: "amd64", disposition: "lab-only", launcher, signedLauncherSha256: receipt.launcherSha256,
    packageWorkflowCommit: workflow, packageRunId: receipt.packageRun, packageRunAttempt: receipt.packageAttempt,
    packageArtifactId: receipt.packageArtifactId, launcherPolicySha256: receipt.policySha256, encryptedHandoffSha256: "5".repeat(64),
  };
  const custody = path.join(dir, "approved.json");
  const pins = { packageReceiptPath, launcherReceiptPath, packageStage, launcherPath };
  function pinReceipts() {
    receipt.packageReceiptSha256 = create(packageReceiptPath, JSON.stringify(pkg));
    receipt.launcherReceiptSha256 = create(launcherReceiptPath, JSON.stringify(signedLauncher));
    const bytes = Buffer.from(JSON.stringify(receipt));
    fs.writeFileSync(custody, bytes);
    return bytes;
  }
  const verify = (bytes = fs.readFileSync(custody), options) => verifyStagedMedia(bytes, { receiptSha256: sha256(bytes), ...pins, now, ...options });
  pinReceipts();
  return { custody, pins, receipt, pkg, signedLauncher, pinReceipts, verify, cms, sbom, policyPath };
}

test("staged mode locally checks exact signed producer receipts and launcher input hashes", (t) => {
  const { custody, pins, receipt, verify } = stagedFixture(t);
  const output = verify();
  assert.equal(output.scope, "adcs-named-store-staged-bytes");
  assert.equal(output.packageSha256, receipt.packageSha256);
  assert.equal(output.launcherSha256, receipt.launcherSha256);
  assert.equal(output.qualified, undefined);
  const cli = spawnSync(process.execPath, [
    path.resolve(__dirname, "certops-adcs-store-media-preflight.js"), "--staged", custody, output.custodyReceiptSha256,
    pins.packageReceiptPath, pins.launcherReceiptPath, pins.packageStage, pins.launcherPath,
  ], { env: { PATH: "" }, encoding: "utf8", timeout: 10000, windowsHide: true });
  assert.equal(cli.status, 0, cli.stderr);
  assert.deepEqual(JSON.parse(cli.stdout), output);
});

test("staged mode refuses another package and unapproved official receipt bytes", (t) => {
  const f = stagedFixture(t);
  const approved = fs.readFileSync(f.custody);
  assert.throws(() => f.verify(approved, { receiptSha256: "0".repeat(64) }), /Custody receipt digest mismatch/);
  f.signedLauncher.packageArtifactId = "301";
  assert.throws(() => f.verify(f.pinReceipts()), /does not bind the approved exact package/);
  assert.throws(() => f.verify(approved), /Launcher receipt digest mismatch/);
  f.signedLauncher.packageArtifactId = f.receipt.packageArtifactId;
  f.pkg.archive = "other.tgz";
  assert.throws(() => f.verify(f.pinReceipts()), /differs from the approved signed package/);
});

test("calibration binds 0.21 media to the native publication launcher and rejects the historical pair", (t) => {
  const fixture = stagedFixture(t);
  const options = { requireCalibrationPublication: true };
  assert.throws(() => fixture.verify(undefined, options), /requires a signed 0\.21/);
  const stem = "tokentimer-agent-0.21.0-rc.2-windows-amd64-qualification-adcs-proof-only";
  for (const suffix of [".tgz", ".cdx.json", ".inventory.json.p7"]) {
    fs.renameSync(path.join(fixture.pins.packageStage, PROTECTED_PACKAGE + suffix), path.join(fixture.pins.packageStage, stem + suffix));
  }
  fixture.pkg.archive = stem + ".tgz";
  fixture.pinReceipts();
  assert.throws(() => fixture.verify(undefined, options), /requires the signed launcher/);
  fixture.signedLauncher.launcherMode = "store-preparation";
  assert.throws(() => fixture.verify(fixture.pinReceipts(), options), /requires the signed launcher/);
  fixture.signedLauncher.launcherMode = "store-calibration-publication";
  const verified = fixture.verify(fixture.pinReceipts(), options);
  assert.equal(verified.launcherSha256, fixture.receipt.launcherSha256);
  assert.equal(verified.archiveStem, stem);
  assert.equal(verified.packageVersion, "0.21.0-rc.2");
});

test("staged mode refuses changed launcher inputs, package policy and an unbounded receipt", (t) => {
  const f = stagedFixture(t);
  for (const file of [f.cms, f.sbom, f.policyPath, f.pins.launcherPath]) {
    const original = fs.readFileSync(file);
    fs.writeFileSync(file, "changed");
    assert.throws(() => f.verify(), /Staged digest mismatch/);
    fs.writeFileSync(file, original);
  }
  fs.writeFileSync(f.pins.packageReceiptPath, Buffer.alloc(16385));
  assert.throws(() => f.verify(), /bounded regular staged file/);
});
