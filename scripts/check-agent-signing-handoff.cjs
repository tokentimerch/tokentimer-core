"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { ownedSigningTargets } = require("./windows-signing-targets.cjs");
const { releaseVersion } = require("./check-release-provenance.cjs");
const { sha256File } = require("../packages/agent/scripts/pack-release.js");
const { digest: sha256, readGenericArchive } = require("../packages/agent/scripts/windows-runtime-package.js");
const { version } = require("../packages/agent/package.json");
const qualifiedCapabilities = require("../packages/agent/src/capabilities/qualified-capabilities.json");

const repo = "tokentimerch/tokentimer-core";
const workflow = ".github/workflows/windows-agent-release-signing.yml";
const idPattern = /^[1-9][0-9]*$/;
const digestPattern = /^[a-f0-9]{64}$/;
const transportPattern = /^sha256:[a-f0-9]{64}$/;
const architectures = ["amd64", "arm64"];
const inventoryName = archive => archive.replace(/\.tgz$/, ".inventory.json");
const verifyScript = "verify-agent.ps1";
const signatureBlock = /^\r\n# SIG # Begin signature block\r\n(?:# [A-Za-z0-9+/=]+\r\n)+# SIG # End signature block\r\n$/;

function parseAnnotation(message) {
  const lines = message.split(/\r?\n/).filter(line => line.startsWith("Windows-Agent-Artifact:"));
  const fields = /^Windows-Agent-Artifact: ([1-9][0-9]*)\/([1-9][0-9]*)\/([1-9][0-9]*) (sha256:[a-f0-9]{64})$/.exec(lines[0]);
  if (lines.length !== 1 || !fields) throw new Error("The annotated release tag must pin the verified Windows agent artifact.");
  const [, runId, attempt, artifactId, digest] = fields;
  return { runId, attempt, artifactId, digest };
}

function assertProducer(run, identity) {
  assert.ok(String(run?.id) === identity.runId && String(run.run_attempt) === identity.attempt &&
    run.head_sha === identity.sourceSha && run.head_branch === "main" && run.path === workflow &&
    run.repository?.full_name === repo && run.head_repository?.full_name === repo &&
    run.event === "workflow_dispatch" && run.status === "completed" && run.conclusion === "success",
  "Windows agent producer must be the successful protected workflow attempt on the exact release commit");
}

function assertArtifact(artifact, identity) {
  assert.ok(String(artifact?.id) === identity.artifactId && artifact.name === identity.name &&
    artifact.digest === identity.digest && artifact.expired === false &&
    String(artifact.workflow_run?.id) === identity.runId && artifact.workflow_run?.head_sha === identity.sourceSha &&
    artifact.workflow_run?.head_branch === "main" && artifact.workflow_run?.repository_id === artifact.workflow_run?.head_repository_id &&
    String(artifact.workflow_run?.repository_id) === identity.repositoryId,
  "Agent artifact ID, digest, producer run, attempt or source differs from the expected handoff");
}

function assertReceipt(receipt, identity) {
  assert.ok(receipt?.schemaVersion === 1 && receipt.status === "passed" && receipt.sourceSha === identity.sourceSha &&
    receipt.version === identity.version && receipt.runId === identity.runId && receipt.runAttempt === identity.attempt &&
    receipt.archive === identity.archive && receipt.archiveSha256 === identity.archiveSha256 &&
    idPattern.test(receipt.signedArtifactId) && transportPattern.test(receipt.signedArtifactDigest) &&
    typeof receipt.profileEku === "string" && digestPattern.test(receipt.issuerSha256) &&
    receipt.fileDigest === "SHA256" && receipt.timestampProtocol === "RFC3161" && receipt.timestampDigest === "SHA256",
  "Windows Authenticode receipt differs from the expected archive, source or producer attempt");
  assert.deepEqual(receipt.architectures, architectures, "Windows receipt must cover both executable architectures");
  const targets = ownedSigningTargets(qualifiedCapabilities);
  assert.ok(Array.isArray(receipt.files) && receipt.files.length === targets.length, "Incomplete Windows signature inventory");
  for (const [index, file] of receipt.files.entries()) {
    const target = targets[index];
    const architecture = target.endsWith(".exe") ? target.match(/-(amd64|arm64)\.exe$/)[1] : null;
    assert.ok(file.path === target && file.architecture === architecture && digestPattern.test(file.sha256) &&
      digestPattern.test(file.publisherSha256) && typeof file.publisher === "string" && file.publisher &&
      digestPattern.test(file.timestampSignerSha256) && Number.isFinite(Date.parse(file.timestamp)),
    `Invalid signature evidence for ${target}`);
  }
}

// The verification job checked the signature. This binds its result to the exact
// files, and the signed inventory to every file of the archive.
function assertInventory(directory, receipt, { archive, archiveSha256, sourceSha, version }) {
  const name = inventoryName(archive);
  for (const [field, file] of [["inventory", name], ["inventorySignature", `${name}.p7`]]) {
    assert.ok(fs.existsSync(path.join(directory, file)), `The release requires ${file}`);
    assert.deepEqual(receipt[field], { name: file, sha256: sha256File(path.join(directory, file)) },
      `${file} differs from the verification receipt`);
  }
  assert.ok(digestPattern.test(receipt.inventoryPublisherSha256) &&
    receipt.files.every(file => file.publisherSha256 === receipt.inventoryPublisherSha256),
  "The files and the inventory must share one publisher certificate");
  const files = [...readGenericArchive(fs.readFileSync(path.join(directory, archive)))]
    .map(([file, bytes]) => ({ path: file, sha256: sha256(bytes), size: bytes.length }))
    .sort((a, b) => (a.path < b.path ? -1 : 1));
  const expected = { schemaVersion: 1, sourceCommit: sourceSha, version, architecture: "generic",
    archive: { name: archive, sha256: archiveSha256 }, files };
  assert.ok(fs.readFileSync(path.join(directory, name), "utf8") === `${JSON.stringify(expected, null, 2)}\n`,
    "The signed inventory differs from the archive");
}

// Administrators run this script before they trust the package. It must be the
// reviewed script of this commit, signed with the certificate of the package.
function assertVerifyScript(directory, receipt) {
  const file = path.join(directory, verifyScript);
  assert.ok(fs.existsSync(file), `The release requires ${verifyScript}`);
  assert.deepEqual(receipt.verifyScript,
    { name: verifyScript, sha256: sha256File(file), publisherSha256: receipt.inventoryPublisherSha256 },
    `${verifyScript} differs from the verification receipt`);
  const source = fs.readFileSync(path.join(__dirname, verifyScript));
  const signed = fs.readFileSync(file);
  assert.ok(signed.subarray(0, source.length).equals(source) && signatureBlock.test(signed.toString("latin1", source.length)),
    `${verifyScript} differs from the reviewed script`);
}

// The qualification archive has the same name, version and publisher as a release.
// A signed inventory would let it pass the published check.
function assertNoInventory(directory, receipt, { archive }) {
  const name = inventoryName(archive);
  assert.ok([name, `${name}.p7`, verifyScript].every(file => !fs.existsSync(path.join(directory, file))) &&
    !Object.keys(receipt).some(field => field.startsWith("inventory")),
  "A qualification archive must not have a release inventory");
}

function query(endpoint) {
  return JSON.parse(execFileSync("gh", ["api", `repos/${repo}/${endpoint}`], {
    encoding: "utf8", timeout: 60_000,
  }));
}

function output(fields) {
  fs.appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(fields).map(([key, value]) => `${key}=${value}\n`).join(""));
}

function main([operation, directory]) {
  const env = process.env;
  const sourceSha = env.EXPECTED_RELEASE_COMMIT || env.GITHUB_SHA;
  assert.ok(env.GITHUB_REPOSITORY === repo && /^[a-f0-9]{40}$/.test(sourceSha) &&
    idPattern.test(env.GITHUB_REPOSITORY_ID), "Core signing source is required");
  const archive = `tokentimer-agent-${version}.tgz`;
  const repositoryId = env.GITHUB_REPOSITORY_ID;
  if (operation === "resolve") {
    assert.ok(releaseVersion(env.GITHUB_REF), "Invalid release tag");
    const tagVersion = env.GITHUB_REF.slice("refs/tags/v".length);
    const dryRun = !version.includes("-") && tagVersion.startsWith(`${version}-beta.`);
    assert.ok(tagVersion === version || dryRun, "The release tag and signed agent package version differ");
    const tag = execFileSync("git", ["rev-parse", "--verify", env.GITHUB_REF], { encoding: "utf8" }).trim();
    assert.equal(tag, env.EXPECTED_RELEASE_TAG_OBJECT, "The release tag object changed after provenance verification");
    const message = execFileSync("git", ["cat-file", "tag", tag], { encoding: "utf8" });
    const identity = { ...parseAnnotation(message), sourceSha, repositoryId };
    assertProducer(query(`actions/runs/${identity.runId}/attempts/${identity.attempt}`), identity);
    assertArtifact(query(`actions/artifacts/${identity.artifactId}`),
      { ...identity, name: `agent-signed-release-attempt-${identity.attempt}` });
    output({ "artifact-id": identity.artifactId, "run-id": identity.runId, "run-attempt": identity.attempt });
  } else if (operation === "resolve-qualification") {
    assert.equal(env.GITHUB_REF, "refs/heads/main", "Qualification must use trusted main");
    assert.equal(sourceSha, env.GITHUB_SHA, "Qualification must use the checked-out commit");
    assert.equal(sourceSha, env.CERTOPS_LINUX_UPGRADE_CANDIDATE_SHA, "Unexpected qualification commit");
    assert.match(env.CERTOPS_LINUX_UPGRADE_ARCHIVE_SHA256 || "", digestPattern, "Expected independent archive digest");
    const identity = {
      ...parseAnnotation(`Windows-Agent-Artifact: ${env.TT_QUALIFICATION_ARTIFACT || ""}`),
      sourceSha, repositoryId,
    };
    assertProducer(query(`actions/runs/${identity.runId}/attempts/${identity.attempt}`), identity);
    assertArtifact(query(`actions/artifacts/${identity.artifactId}`),
      { ...identity, name: `agent-signed-release-attempt-${identity.attempt}` });
    output({ "artifact-id": identity.artifactId, "run-id": identity.runId, "run-attempt": identity.attempt });
  } else if (operation === "transfer") {
    const { GITHUB_RUN_ID: runId, GITHUB_RUN_ATTEMPT: attempt, TT_ARTIFACT_ID: artifactId, TT_ARTIFACT_DIGEST: digest,
      TT_ARTIFACT_STAGE: stage } = env;
    assert.ok([runId, attempt, artifactId].every(id => idPattern.test(id)) && transportPattern.test(digest) &&
      ["unsigned", "signed"].includes(stage), "Invalid signing transfer identity");
    assertArtifact(query(`actions/artifacts/${artifactId}`),
      { runId, artifactId, digest, sourceSha, repositoryId, name: `agent-${stage}-attempt-${attempt}` });
  } else if (operation === "receipt") {
    const archiveSha256 = sha256File(path.join(directory, archive));
    const checksum = fs.readFileSync(path.join(directory, archive + ".sha256"), "utf8");
    assert.equal(checksum, `${archiveSha256}  ${archive}\n`, "Final agent checksum differs from the archive");
    const receipt = JSON.parse(fs.readFileSync(path.join(directory, "windows-authenticode.json"), "utf8"));
    const identity = { sourceSha, version, archive, archiveSha256,
      runId: env.TT_PRODUCER_RUN, attempt: env.TT_PRODUCER_ATTEMPT };
    assertReceipt(receipt, identity);
    const profile = env.TT_PACKAGE_PROFILE || "release";
    assert.ok(["release", "windows-material-iis-qualification"].includes(profile), "Unknown Windows agent package profile");
    if (profile === "release") {
      assertInventory(directory, receipt, identity);
      assertVerifyScript(directory, receipt);
    } else assertNoInventory(directory, receipt, identity);
    output({ "archive-sha256": archiveSha256, ...(profile === "release" ? {
      "inventory-sha256": receipt.inventory.sha256, "inventory-signature-sha256": receipt.inventorySignature.sha256,
      "verify-script-sha256": receipt.verifyScript.sha256,
    } : {}) });
  } else {
    throw new Error("Expected resolve, resolve-qualification, transfer or receipt");
  }
}

if (require.main === module) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { parseAnnotation, assertProducer, assertArtifact, assertReceipt, assertInventory, assertVerifyScript, assertNoInventory };
