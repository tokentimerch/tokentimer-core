"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { execFileSync, spawnSync } = require("node:child_process");
const { existsSync, mkdtempSync, rmdirSync, unlinkSync, writeFileSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const {
  verifyCollectorSubmission, verifyCollectorArtifact, verifyCollectorArchive, signApprovedCollectorReview,
} = require("../infra/certops-adcs/store-collector-review.cjs");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pem = key => key.export({ format: "pem", type: "spki" });
const source = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const json = value => Buffer.from(JSON.stringify(value));
const now = Date.parse("2026-11-30T16:50:00Z");
const prepared = {
  scope: "store-preparation-inputs-only", mediaSource: source, prepareRunId: "20", prepareAttempt: "1",
  prepareWorkflowSha: "a".repeat(40), expiresAt: "2026-11-30T20:00:00Z",
  memberVmId: "11111111-1111-1111-1111-111111111111",
  registrationDigest: "b".repeat(64), preparationDigest: "c".repeat(64), custodyDigest: "d".repeat(64),
  controller: { sourceCommit: source, apiImageId: `sha256:${"e".repeat(64)}`, apiContainerId: "f".repeat(64) },
};
const exe = Buffer.from("MZ software fixture, never executed");
const readback = {
  sha256: hash(exe), publisher: "Software fixture", publisherSha256: "1".repeat(64),
  timestamp: "2026-11-30T16:15:00.0000000Z", timestampSignerSha256: "2".repeat(64),
};

function submission() {
  return {
    schema: "certops-adcs-store-collector-submission-v1", observedAt: "2026-11-30T16:30:00.000Z",
    preparation: {
      sourceCommit: source, workflowCommit: prepared.prepareWorkflowSha, runId: prepared.prepareRunId,
      attempt: prepared.prepareAttempt, expiresAt: prepared.expiresAt, memberVmIdSha256: hash(prepared.memberVmId),
      registrationSha256: prepared.registrationDigest, preparationSha256: prepared.preparationDigest,
      mediaReceiptSha256: prepared.custodyDigest, apiImageId: prepared.controller.apiImageId,
      apiContainerId: prepared.controller.apiContainerId,
    },
    collector: {
      sourceCommit: "4".repeat(40), signingWorkflowCommit: "4".repeat(40),
      runId: "30", runAttempt: "2", artifactId: "40", artifactZipSha256: "5".repeat(64),
      binarySha256: hash(exe), authenticodeReadbackSha256: hash(json(readback)),
      publisherLeafSha256: readback.publisherSha256, principalSid: "S-1-5-18", procedureSha256: "6".repeat(64),
    },
  };
}

function signed(review = submission()) {
  const bytes = json(review);
  return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64"),
    publicKey: pem(publicKey), prepared, now };
}

test("read-only review binds a separately signed collector submission to the measured source, container and lease", () => {
  const review = submission();
  assert.deepEqual(verifyCollectorSubmission(signed(review)), { ...review.collector, observed: Date.parse(review.observedAt) });
});

test("collector review rejects a substituted key, altered signed bytes, dead lease and different preparation", () => {
  for (const overrides of [
    { publicKey: undefined }, { publicKey: pem(generateKeyPairSync("ed25519").publicKey) },
    { receiptBase64: signed().receiptBase64 + "\n" }, { now: Date.parse(prepared.expiresAt) },
    { prepared: { ...prepared, prepareAttempt: "2" } },
    { prepared: { ...prepared, custodyDigest: "0".repeat(64) } },
    { prepared: { ...prepared, controller: { ...prepared.controller, apiContainerId: "0".repeat(64) } } },
  ]) assert.throws(() => verifyCollectorSubmission({ ...signed(), ...overrides }));
  const changed = submission();
  changed.collector.procedureSha256 = "0".repeat(64);
  assert.throws(() => verifyCollectorSubmission({ ...signed(), receiptBase64: signed(changed).receiptBase64 }));
});

test("even a signed collector receipt cannot authorise a guest action or an unrelated principal", () => {
  for (const mutate of [
    value => { value.runNative = true; },
    value => { value.collector.command = "fixture"; },
    value => { value.collector.principalSid = "S-1-5-19"; },
    value => { value.collector.sourceCommit = source; },
    value => { delete value.collector.authenticodeReadbackSha256; },
    value => { value.observedAt = "2026-11-30T15:59:59.000Z"; },
    value => { value.observedAt = "2026-11-30T16:59:59.000Z"; },
  ]) {
    const review = submission();
    mutate(review);
    assert.throws(() => verifyCollectorSubmission(signed(review)));
  }
});

test("archived bytes must come from the exact successful signing run attempt", () => {
  const collector = verifyCollectorSubmission(signed());
  const repo = { id: 10 };
  const run = {
    id: 30, run_attempt: 2, head_sha: collector.signingWorkflowCommit, head_branch: "main",
    path: ".github/workflows/windows-store-collector-signing.yml", event: "workflow_dispatch",
    repository: repo, head_repository: repo, status: "completed", conclusion: "success",
    run_started_at: "2026-11-30T16:05:00Z", updated_at: "2026-11-30T16:20:00Z",
  };
  const artifact = {
    id: 40, digest: `sha256:${collector.artifactZipSha256}`, expired: false, expires_at: prepared.expiresAt,
    name: "certops-store-collector-signed-attempt-2",
    created_at: "2026-11-30T16:17:00Z",
    workflow_run: { id: run.id, repository_id: repo.id, head_repository_id: repo.id, head_sha: run.head_sha },
  };
  assert.doesNotThrow(() => verifyCollectorArtifact(artifact, run, collector, "10", now));
  for (const changed of [
    { created_at: "2026-11-30T16:04:59Z" }, { expired: true }, { id: 41 }, { digest: "fixture" },
    { name: "certops-store-collector-signer-output-attempt-2" },
    { workflow_run: { ...artifact.workflow_run, head_repository_id: 11 } },
  ]) assert.throws(() => verifyCollectorArtifact({ ...artifact, ...changed }, run, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, { ...run, run_attempt: 1 }, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, { ...run, conclusion: "failure" }, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, { ...run, path: "lookalike.yml" }, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, run, { ...collector, sourceCommit: "3".repeat(40) }, "10", now));
});

test("collector archive refuses additional payloads, changed bytes and readback for another signature", () => {
  const collector = verifyCollectorSubmission(signed());
  const files = new Map([["store-collector.exe", exe], ["authenticode.json", json(readback)]]);
  assert.doesNotThrow(() => verifyCollectorArchive(files, collector));
  for (const entry of [["second.exe", exe], ["store-collector.exe", Buffer.from("MZ changed")],
    ["authenticode.json", json({ ...readback, publisherSha256: "0".repeat(64) })]]) {
    assert.throws(() => verifyCollectorArchive(new Map([...files, entry]), collector));
  }
  const otherLeaf = json({ ...readback, publisherSha256: "0".repeat(64) });
  assert.throws(() => verifyCollectorArchive(new Map([...files, ["authenticode.json", otherLeaf]]),
    { ...collector, authenticodeReadbackSha256: hash(otherLeaf) }));
});

test("custodian signs only the approved public receipt bytes for a live lease with the expected Ed25519 identity", () => {
  const receipt = json(submission());
  const key = privateKey.export({ format: "der", type: "pkcs8" });
  try {
    const options = { receipt, expectedReceiptSha256: hash(receipt), privateKeyDer: key, publicKey: pem(publicKey),
      expectedKeySha256: hash(publicKey.export({ format: "der", type: "spki" })), now };
    const outcome = signApprovedCollectorReview(options);
    assert.deepEqual(verifyCollectorSubmission({ ...outcome, publicKey: options.publicKey, prepared, now }),
      verifyCollectorSubmission(signed()));
    for (const change of [{ expectedReceiptSha256: "0".repeat(64) }, { expectedKeySha256: "0".repeat(64) },
      { now: Date.parse(prepared.expiresAt) }, { receipt: Buffer.concat([receipt, Buffer.from("\n")]) }]) {
      assert.throws(() => signApprovedCollectorReview({ ...options, ...change }));
    }
    const other = generateKeyPairSync("ed25519").privateKey.export({ format: "der", type: "pkcs8" });
    try {
      assert.throws(() => signApprovedCollectorReview({ ...options, privateKeyDer: other }));
    } finally { other.fill(0); }
  } finally { key.fill(0); }
});

test("Windows DPAPI signer reopens a disposable custodian key and packages a verifiable signature", {
  skip: process.platform !== "win32",
}, t => {
  const directory = mkdtempSync(join(tmpdir(), "store-review-dpapi-"));
  const custody = join(directory, "custody.json");
  const weakCustody = join(directory, "weak-custody.json");
  const receiptPath = join(directory, "receipt.json");
  t.after(() => {
    for (const file of [custody, weakCustody, receiptPath]) if (existsSync(file)) unlinkSync(file);
    rmdirSync(directory);
  });
  const review = submission();
  review.observedAt = new Date(Date.now() - 1000).toISOString();
  review.preparation.expiresAt = new Date(Date.now() + 600000).toISOString();
  const receipt = json(review);
  writeFileSync(receiptPath, receipt);
  const approvedKey = hash(publicKey.export({ format: "der", type: "spki" }));
  const protection = String.raw`
$ErrorActionPreference='Stop'
$entry=[Console]::In.ReadToEnd() | ConvertFrom-Json
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
Set-Acl -LiteralPath $entry.directory -AclObject $acl
function Initialize-CustodyFile([string]$Path, [switch]$AllowOtherReaders) {
  [IO.File]::Open($Path,[IO.FileMode]::CreateNew).Dispose()
  # A new file takes its owner from the process token, which can be a group.
  $fileAcl=[Security.AccessControl.FileSecurity]::new()
  $fileAcl.SetOwner($sid)
  $fileAcl.SetAccessRuleProtection($true,$false)
  $fileAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
  if ($AllowOtherReaders) {
    $everyone=[Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $fileAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($everyone,'Read','Allow'))
  }
  Set-Acl -LiteralPath $Path -AclObject $fileAcl
}
Initialize-CustodyFile $entry.custody
Initialize-CustodyFile $entry.weakCustody -AllowOtherReaders
$privateBytes=[Convert]::FromBase64String($entry.privateDer)
try {
  $entropy=[Text.Encoding]::UTF8.GetBytes('tokentimerch/tokentimer-core/certops-adcs-lab/CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY/v1')
  $cipher=[Security.Cryptography.ProtectedData]::Protect($privateBytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  $record=@{schema='tokentimer-collector-custody-key-v1';custodian='tokentimerch';repository='tokentimerch/tokentimer-core';
    environment='certops-adcs-lab';variable='CERTOPS_ADCS_COLLECTOR_REVIEW_PUBLIC_KEY';encryption='Windows DPAPI CurrentUser';
    spkiSha256=$entry.approvedKey;publicPem=$entry.publicPem;encryptedPkcs8Base64=[Convert]::ToBase64String($cipher)}
  [IO.File]::WriteAllText($entry.custody,($record | ConvertTo-Json -Compress))
} finally { [Security.Cryptography.CryptographicOperations]::ZeroMemory($privateBytes) }
`;
  const ephemeralDer = privateKey.export({ format: "der", type: "pkcs8" });
  try {
    execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", protection], {
      input: JSON.stringify({ directory, custody, weakCustody, publicPem: pem(publicKey), approvedKey,
        privateDer: ephemeralDer.toString("base64") }), timeout: 15000, windowsHide: true,
    });
  } finally { ephemeralDer.fill(0); }
  const signer = ["-NoProfile", "-NonInteractive", "-File",
    join(__dirname, "sign-store-collector-review.ps1"), "-Receipt", receiptPath, "-ApprovedReceiptSha256", hash(receipt),
    "-ApprovedKeySha256", approvedKey, "-CustodyRecord"];
  const output = execFileSync("pwsh", [...signer, custody], { timeout: 20000, windowsHide: true });
  const input = JSON.parse(output);
  assert.ok(Buffer.from(input.receiptBase64, "base64").equals(receipt));
  assert.equal(verifyCollectorSubmission({ ...input, publicKey: pem(publicKey),
    prepared: { ...prepared, expiresAt: review.preparation.expiresAt } }).procedureSha256, review.collector.procedureSha256);
  const refused = spawnSync("pwsh", [...signer, weakCustody], { encoding: "utf8", timeout: 20000, windowsHide: true });
  assert.ifError(refused.error);
  assert.equal(refused.status, 1);
  assert.equal(refused.stdout, "");
  assert.match(refused.stderr, /Custody key file access must be restricted to the current Windows user/);
});
