"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { parseAnnotation, assertProducer, assertArtifact, assertReceipt } = require("./check-agent-signing-handoff.cjs");
const { verifyCurrentTag } = require("./check-release-provenance.cjs");
const { OWNED } = require("./windows-signing-targets.cjs");

const sourceSha = "a".repeat(40);
const sha256 = "b".repeat(64);
const repository = { full_name: "tokentimerch/tokentimer-core" };
const identity = {
  runId: "81", attempt: "2", artifactId: "302", digest: `sha256:${sha256}`, sourceSha, repositoryId: "932",
  name: "agent-signed-release-attempt-2", version: "0.21.0-rc.2", archive: "tokentimer-agent-0.21.0-rc.2.tgz",
  archiveSha256: sha256,
};

test("the exact producer and digest must be pinned by one release tag annotation", () => {
  const line = `Windows-Agent-Artifact: 81/2/302 sha256:${sha256}`;
  assert.deepEqual(parseAnnotation(`object ...\n\nRelease\n${line}\n`), {
    runId: "81", attempt: "2", artifactId: "302", digest: `sha256:${sha256}`,
  });
  assert.throws(() => parseAnnotation("Release"), /annotated release tag/);
  assert.throws(() => parseAnnotation(`${line}\n${line}`), /annotated release tag/);
  assert.throws(() => parseAnnotation("Windows-Agent-Artifact: 81/2/302"), /annotated release tag/);
});

test("replacing the annotated tag with the same source commit blocks publication", () => {
  const env = {
    GITHUB_REPOSITORY: repository.full_name, GITHUB_REF: "refs/tags/v0.21.0-rc.2",
    EXPECTED_RELEASE_COMMIT: sourceSha, EXPECTED_RELEASE_TAG_OBJECT: "c".repeat(40),
  };
  const gh = ([, endpoint]) => endpoint.includes("/commits/") ? sourceSha :
    JSON.stringify({ object: { type: "tag", sha: "d".repeat(40) } });
  assert.throws(() => verifyCurrentTag(env, gh), /tag object changed/);
});

test("producer admission rejects a pilot, failed, mismatched or forked attempt", () => {
  const run = {
    id: 81, run_attempt: 2, head_sha: sourceSha, head_branch: "main", event: "workflow_dispatch",
    path: ".github/workflows/windows-agent-release-signing.yml", repository, head_repository: repository,
    status: "completed", conclusion: "success",
  };
  assert.doesNotThrow(() => assertProducer(run, identity));
  for (const patch of [
    { head_sha: "c".repeat(40) }, { run_attempt: 1 }, { path: ".github/workflows/windows-agent-signing-pilot.yml" },
    { head_repository: { full_name: "fork/tokentimer-core" } }, { conclusion: "failure" }, { head_branch: "review" },
  ]) assert.throws(() => assertProducer({ ...run, ...patch }, identity), /protected workflow attempt/);
});

test("artifact admission rejects an incorrect attempt, artifact ID, source or checksum", () => {
  const artifact = {
    id: 302, name: identity.name, digest: identity.digest, expired: false,
    workflow_run: { id: 81, head_sha: sourceSha, head_branch: "main", repository_id: 932, head_repository_id: 932 },
  };
  assert.doesNotThrow(() => assertArtifact(artifact, identity));
  for (const patch of [
    { id: 303 }, { name: "agent-signed-release-attempt-1" }, { name: "agent-signed-iis-qualification-attempt-2" },
    { digest: `sha256:${"e".repeat(64)}` }, { expired: true },
    { workflow_run: { ...artifact.workflow_run, id: 82 } },
    { workflow_run: { ...artifact.workflow_run, head_sha: "c".repeat(40) } },
  ]) assert.throws(() => assertArtifact({ ...artifact, ...patch }, identity), /expected handoff/);
});

test("release rejects incomplete, untrusted or mismatched verification receipts", () => {
  const receipt = {
    schemaVersion: 1, status: "passed", sourceSha, version: identity.version, runId: identity.runId,
    runAttempt: identity.attempt, archive: identity.archive, archiveSha256: sha256, signedArtifactId: "310",
    signedArtifactDigest: identity.digest, profileEku: "1.3.6.1.4.1.311.97.123.456.789", issuerSha256: sha256,
    architectures: ["amd64", "arm64"], fileDigest: "SHA256", timestampProtocol: "RFC3161", timestampDigest: "SHA256",
    files: [...OWNED, "src/windows-material/store-connector.ps1"].map(path => ({
      path, architecture: /-(amd64|arm64)\.exe$/.exec(path)?.[1] || null, sha256, publisher: "Fixture",
      publisherSha256: sha256, timestamp: "2026-11-29T17:00:00Z", timestampSignerSha256: sha256,
    })),
  };
  assert.doesNotThrow(() => assertReceipt(receipt, identity));
  for (const patch of [
    { sourceSha: "c".repeat(40) }, { archiveSha256: "d".repeat(64) }, { runAttempt: "1" }, { timestampProtocol: "legacy" },
    { architectures: ["amd64"] }, { files: receipt.files.slice(1) }, { files: receipt.files.slice(0, -1) },
    { files: [{ ...receipt.files[0], timestamp: null }, ...receipt.files.slice(1)] },
  ]) assert.throws(() => assertReceipt({ ...receipt, ...patch }, identity));
});
