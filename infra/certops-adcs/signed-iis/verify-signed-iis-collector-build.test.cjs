"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { spawnSync } = require("node:child_process");
const { verifyCollectorBuild, verifyCollectorCommits } = require("./verify-signed-iis-collector-build.cjs");
const { verifySignedIisObserverCollector, IIS_OBSERVER_ARTIFACT_ID } = require("./verify-signed-iis-observer-collector.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const commit = n => String(n).repeat(40);
const digest = n => String(n).repeat(64);

function fixture(source = commit(1), workflow = commit(2)) {
  const pin = { collectorSourceCommit: source, signingWorkflowCommit: workflow, mediaSource: commit(3),
    runId: "101", runAttempt: "1", archiveSha256: digest(4), unsignedPeSha256: digest(5),
    binarySha256: digest(6), publisherLeafSha256: digest(7) };
  const build = { scope: "windows-signed-iis-collector-build-v1", sourceCommit: source, workflowCommit: workflow,
    runId: pin.runId, runAttempt: pin.runAttempt, productSourceCommit: pin.mediaSource,
    productArchiveSha256: pin.archiveSha256, unsignedPeSha256: pin.unsignedPeSha256,
    signedPeSha256: pin.binarySha256, publisherLeafSha256: pin.publisherLeafSha256 };
  const bytes = wire(build);
  pin.buildSha256 = hash(bytes);
  return { pin, build, bytes };
}

test("synthetic builds require exact separate or equal source and workflow pins", () => {
  for (const value of [fixture(), fixture(commit(1), commit(1))]) verifyCollectorBuild(value.bytes, value.pin);
  const { pin, build, bytes } = fixture();
  assert.throws(() => verifyCollectorBuild(Buffer.from("different"), pin));
  for (const edit of [
    { sourceCommit: pin.signingWorkflowCommit }, { workflowCommit: pin.collectorSourceCommit },
    { runAttempt: "2" }, { productArchiveSha256: digest(8) }, { unsignedPeSha256: digest(9) }, { unexpected: true },
  ]) {
    const changed = wire({ ...build, ...edit });
    assert.throws(() => verifyCollectorBuild(changed, { ...pin, buildSha256: hash(changed) }));
  }
  assert.throws(() => verifyCollectorBuild(bytes, { ...pin, collectorSourceCommit: undefined }));
});

test("unchanged workflow receipt producer round-trips the historical equal-commit shape", t => {
  const { pin } = fixture(commit(1), commit(1));
  const workflow = readFileSync(join(__dirname, "../../../.github/workflows/windows-store-collector-signing.yml"), "utf8");
  const receipt = workflow.match(/\$build = \[ordered\]@\{[\s\S]*?\} \| ConvertTo-Json -Compress/);
  assert.ok(receipt);
  const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", receipt[0] + "; [Console]::Out.Write($build)"], {
    env: { ...process.env, GITHUB_SHA: pin.collectorSourceCommit, GITHUB_WORKFLOW_SHA: pin.signingWorkflowCommit,
      GITHUB_RUN_ID: pin.runId, GITHUB_RUN_ATTEMPT: pin.runAttempt, REVIEWED_IIS_PRODUCT_SOURCE: pin.mediaSource,
      REVIEWED_IIS_PRODUCT_ARCHIVE_SHA256: pin.archiveSha256, STORE_UNSIGNED_BUILD: pin.unsignedPeSha256,
      STORE_COLLECTOR_SHA256: pin.binarySha256, STORE_COLLECTOR_PUBLISHER: pin.publisherLeafSha256 },
    timeout: 10000,
  });
  if (result.error?.code === "ENOENT") return t.skip("PowerShell is unavailable");
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr.toString());
  verifyCollectorBuild(result.stdout, { ...pin, buildSha256: hash(result.stdout) });
});

test("both synthetic commit signatures are required", () => {
  const { pin } = fixture();
  const reads = [];
  const read = route => {
    reads.push(route);
    return { sha: route.slice("commits/".length), commit: { verification: { verified: true } } };
  };
  verifyCollectorCommits(read, pin);
  assert.deepEqual(reads, ["commits/" + pin.signingWorkflowCommit, "commits/" + pin.collectorSourceCommit]);
  assert.throws(() => verifyCollectorCommits(() => null, pin));
  assert.throws(() => verifyCollectorCommits(route => ({ ...read(route), commit: { verification: { verified: false } } }), pin));
  assert.throws(() => verifyCollectorCommits(route => ({ ...read(route), sha: commit(9) }), pin));
});

test("production retains the historical artifact and refuses synthetic evidence", () => {
  assert.equal(IIS_OBSERVER_ARTIFACT_ID, "15844306767");
  assert.throws(() => verifySignedIisObserverCollector({ zip: Buffer.from("synthetic"), windowsProof: Buffer.from("synthetic") },
    { media: {}, read: () => { throw new Error("unexpected metadata read"); }, repoId: "99", now: Date.now() }),
  /pinned to different product media/);
});
