"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");

const COMMIT = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;

function verifyCollectorCommits(read, pin) {
  for (const sha of new Set([pin.signingWorkflowCommit, pin.collectorSourceCommit])) {
    assert.match(sha, COMMIT);
    const commit = read("commits/" + sha);
    assert.ok(commit?.sha === sha && commit.commit?.verification?.verified === true,
      "IIS collector workflow or source commit is unverified");
  }
}

function verifyCollectorBuild(bytes, pin) {
  for (const value of [pin.signingWorkflowCommit, pin.collectorSourceCommit, pin.mediaSource]) assert.match(value, COMMIT);
  for (const value of [pin.buildSha256, pin.archiveSha256, pin.unsignedPeSha256, pin.binarySha256, pin.publisherLeafSha256]) {
    assert.match(value, DIGEST);
  }
  for (const value of [pin.runId, pin.runAttempt]) assert.match(value, ID);
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 8192);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), pin.buildSha256);
  const build = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.deepEqual(build, {
    scope: "windows-signed-iis-collector-build-v1",
    sourceCommit: pin.collectorSourceCommit,
    workflowCommit: pin.signingWorkflowCommit,
    runId: pin.runId,
    runAttempt: pin.runAttempt,
    productSourceCommit: pin.mediaSource,
    productArchiveSha256: pin.archiveSha256,
    unsignedPeSha256: pin.unsignedPeSha256,
    signedPeSha256: pin.binarySha256,
    publisherLeafSha256: pin.publisherLeafSha256,
  });
}

module.exports = { verifyCollectorBuild, verifyCollectorCommits };
