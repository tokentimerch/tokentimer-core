"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { parseAnnotation, assertProducer, assertArtifact, assertReceipt, assertInventory, assertVerifyScript, assertNoInventory } =
  require("./check-agent-signing-handoff.cjs");
const { digest, writeDeterministicArchive } = require("../packages/agent/scripts/windows-runtime-package.js");
const { version } = require("../packages/agent/package.json");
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

function receiptFor(identity) {
  return {
    schemaVersion: 1, status: "passed", sourceSha, version: identity.version, runId: identity.runId,
    runAttempt: identity.attempt, archive: identity.archive, archiveSha256: identity.archiveSha256, signedArtifactId: "310",
    signedArtifactDigest: identity.digest, profileEku: "1.3.6.1.4.1.311.97.123.456.789", issuerSha256: sha256,
    architectures: ["amd64", "arm64"], fileDigest: "SHA256", timestampProtocol: "RFC3161", timestampDigest: "SHA256",
    files: [...OWNED, "src/windows-material/store-connector.ps1"].map(path => ({
      path, architecture: /-(amd64|arm64)\.exe$/.exec(path)?.[1] || null, sha256, publisher: "Fixture",
      publisherSha256: sha256, timestamp: "2026-11-29T17:00:00Z", timestampSignerSha256: sha256,
    })),
  };
}

test("release rejects incomplete, untrusted or mismatched verification receipts", () => {
  const receipt = receiptFor(identity);
  assert.doesNotThrow(() => assertReceipt(receipt, identity));
  for (const patch of [
    { sourceSha: "c".repeat(40) }, { archiveSha256: "d".repeat(64) }, { runAttempt: "1" }, { timestampProtocol: "legacy" },
    { architectures: ["amd64"] }, { files: receipt.files.slice(1) }, { files: receipt.files.slice(0, -1) },
    { files: [{ ...receipt.files[0], timestamp: null }, ...receipt.files.slice(1)] },
  ]) assert.throws(() => assertReceipt({ ...receipt, ...patch }, identity));
});

test("the release requires an inventory of the exact archive, bound to its verification receipt", t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-generic-inventory-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const name = identity.archive.replace(".tgz", ".inventory.json");
  const contents = new Map([
    ["package/package.json", Buffer.from("{}")], ["package/src/index.js", Buffer.from("original")],
  ]);
  const write = (file, bytes) => fs.writeFileSync(path.join(directory, file), bytes);
  const release = { ...identity };
  let receipt;
  // Everything except the signature can be recomputed, so only the packaged bytes differ.
  function describe({ listed = contents, packaged = contents, patch = {} } = {}) {
    const archive = writeDeterministicArchive(packaged);
    write(identity.archive, archive);
    release.archiveSha256 = digest(archive);
    write(name, `${JSON.stringify({
      schemaVersion: 1, sourceCommit: sourceSha, version: identity.version, architecture: "generic",
      archive: { name: identity.archive, sha256: release.archiveSha256 },
      files: [...listed].map(([file, bytes]) => ({ path: file, sha256: digest(bytes), size: bytes.length })), ...patch,
    }, null, 2)}\n`);
    write(`${name}.p7`, "signature");
    receipt = {
      inventory: { name, sha256: digest(fs.readFileSync(path.join(directory, name))) },
      inventorySignature: { name: `${name}.p7`, sha256: digest("signature") },
      inventoryPublisherSha256: sha256, files: [{ publisherSha256: sha256 }],
    };
  }
  const check = () => assertInventory(directory, receipt, release);
  describe();
  assert.doesNotThrow(check);
  assert.throws(() => assertNoInventory(directory, {}, release), /must not have a release inventory/);

  const changed = new Map(contents).set("package/src/index.js", Buffer.from("modified"));
  const added = new Map(contents).set("package/src/added.js", Buffer.from("added"));
  for (const options of [
    { packaged: changed }, { packaged: added }, { listed: added }, { patch: { version: "0.21.0" } },
    { patch: { sourceCommit: "c".repeat(40) } }, { patch: { architecture: "amd64" } },
  ]) {
    describe(options);
    assert.throws(check, /signed inventory differs from the archive/);
  }

  describe();
  receipt.files.push({ publisherSha256: "d".repeat(64) });
  assert.throws(check, /share one publisher certificate/);
  describe();
  write(`${name}.p7`, "another signature");
  assert.throws(check, /differs from the verification receipt/);
  for (const file of [`${name}.p7`, name]) {
    describe();
    fs.rmSync(path.join(directory, file));
    assert.throws(check, /The release requires/);
  }
  fs.rmSync(path.join(directory, `${name}.p7`), { force: true });
  assert.doesNotThrow(() => assertNoInventory(directory, {}, release));
  assert.throws(() => assertNoInventory(directory, receipt, release), /must not have a release inventory/);
});

const reviewedScript = fs.readFileSync(path.join(__dirname, "verify-agent.ps1"));
const signatureBlock = "\r\n# SIG # Begin signature block\r\n# MIIFixture+/=\r\n# SIG # End signature block\r\n";
const signedScript = Buffer.concat([reviewedScript, Buffer.from(signatureBlock)]);

test("the release requires the reviewed verification script, signed by the publisher of the package", t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-verify-script-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = path.join(directory, "verify-agent.ps1");
  const check = (bytes, patch = {}) => () => {
    fs.writeFileSync(file, bytes);
    assertVerifyScript(directory, { inventoryPublisherSha256: sha256,
      verifyScript: { name: "verify-agent.ps1", sha256: digest(bytes), publisherSha256: sha256, ...patch } });
  };
  assert.doesNotThrow(check(signedScript));
  const modified = Buffer.from(signedScript);
  modified[reviewedScript.indexOf("Checks a downloaded")] = "c".charCodeAt(0);
  assert.notDeepEqual(modified, signedScript);
  assert.throws(check(modified), /differs from the reviewed script/);
  assert.throws(() => assertNoInventory(directory, {}, identity), /must not have a release inventory/);
  for (const patch of [{ sha256: "c".repeat(64) }, { publisherSha256: "d".repeat(64) }]) {
    assert.throws(check(signedScript, patch), /differs from the verification receipt/);
  }
  assert.throws(() => assertVerifyScript(directory, { inventoryPublisherSha256: sha256 }), /differs from the verification receipt/);
  for (const bytes of [
    reviewedScript, Buffer.from(signatureBlock), Buffer.concat([Buffer.from("# changed\n"), signedScript]),
    Buffer.concat([reviewedScript, Buffer.from("# changed\n"), Buffer.from(signatureBlock)]),
    Buffer.concat([signedScript, Buffer.from("# changed\r\n")]),
  ]) assert.throws(check(bytes), /differs from the reviewed script/);
  fs.rmSync(file);
  assert.throws(() => assertVerifyScript(directory, {}), /The release requires verify-agent\.ps1/);
});

test("the release command fails without the signed files and returns their digests", t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-release-inventory-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const name = `tokentimer-agent-${version}`;
  const write = (file, bytes) => fs.writeFileSync(path.join(directory, file), bytes);
  const contents = Buffer.from("{}");
  const archive = writeDeterministicArchive(new Map([["package/package.json", contents]]));
  const release = { ...identity, version, archive: `${name}.tgz`, archiveSha256: digest(archive) };
  const inventory = `${JSON.stringify({
    schemaVersion: 1, sourceCommit: sourceSha, version, architecture: "generic",
    archive: { name: release.archive, sha256: release.archiveSha256 },
    files: [{ path: "package/package.json", sha256: digest(contents), size: contents.length }],
  }, null, 2)}\n`;
  write(release.archive, archive);
  write(`${release.archive}.sha256`, `${release.archiveSha256}  ${release.archive}\n`);
  write(`${name}.inventory.json`, inventory);
  write(`${name}.inventory.json.p7`, "signature");
  write("verify-agent.ps1", signedScript);
  write("windows-authenticode.json", JSON.stringify({
    ...receiptFor(release), inventoryPublisherSha256: sha256,
    inventory: { name: `${name}.inventory.json`, sha256: digest(inventory) },
    inventorySignature: { name: `${name}.inventory.json.p7`, sha256: digest("signature") },
    verifyScript: { name: "verify-agent.ps1", sha256: digest(signedScript), publisherSha256: sha256 },
  }));
  const run = profile => {
    write("outputs", "");
    const result = spawnSync(process.execPath, [path.join(__dirname, "check-agent-signing-handoff.cjs"), "receipt", directory], {
      encoding: "utf8", env: { ...process.env, GITHUB_REPOSITORY: repository.full_name, GITHUB_REPOSITORY_ID: "932",
        EXPECTED_RELEASE_COMMIT: sourceSha, TT_PRODUCER_RUN: identity.runId, TT_PRODUCER_ATTEMPT: identity.attempt,
        TT_PACKAGE_PROFILE: profile, GITHUB_OUTPUT: path.join(directory, "outputs") },
    });
    return { ...result, outputs: fs.readFileSync(path.join(directory, "outputs"), "utf8") };
  };
  const accepted = run("");
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.equal(accepted.outputs, `archive-sha256=${release.archiveSha256}\ninventory-sha256=${digest(inventory)}\n` +
    `inventory-signature-sha256=${digest("signature")}\nverify-script-sha256=${digest(signedScript)}\n`);
  assert.match(run("windows-material-iis-qualification").stderr, /must not have a release inventory/);
  assert.match(run("other").stderr, /Unknown Windows agent package profile/);
  for (const file of ["verify-agent.ps1", `${name}.inventory.json.p7`]) {
    fs.rmSync(path.join(directory, file));
    const refused = run("");
    assert.equal(refused.status, 1);
    assert.ok(refused.stderr.includes(`The release requires ${file}`), refused.stderr);
    assert.equal(refused.outputs, "");
  }
});
