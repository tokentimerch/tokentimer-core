"use strict";

// Publication lock for the Windows amd64 agent package with bundled Node.js.
// The lock is closed unless the signed candidate and the qualification record
// describe the same bytes. Authenticode publisher trust, the certificate chain
// and RFC 3161 time are checked on Windows by the signing workflow. This script
// checks digests, schemas, identities and the inventory CMS content and signer.

const { execFileSync, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { ownedSigningTargets } = require("./windows-signing-targets.cjs");
const { releaseVersion } = require("./check-release-provenance.cjs");
const { RUNTIMES, VERSION: NODE_VERSION } = require("../packages/agent/scripts/windows-runtime-package.js");
const { version } = require("../packages/agent/package.json");

const repo = "tokentimerch/tokentimer-core";
const signingWorkflow = ".github/workflows/windows-agent-bundled-signing.yml";
const qualificationWorkflow = ".github/workflows/windows-agent-bundled-qualification.yml";
const storeConnector = "src/windows-material/store-connector.ps1";
const manifestPath = "package/src/capabilities/qualified-capabilities.json";
const idPattern = /^[1-9][0-9]*$/;
const digestPattern = /^[a-f0-9]{64}$/;
const commitPattern = /^[a-f0-9]{40}$/;
const transportPattern = /^sha256:[a-f0-9]{64}$/;
const identityPattern = /^([1-9][0-9]*)\/([1-9][0-9]*)\/([1-9][0-9]*) (sha256:[a-f0-9]{64})$/;

const SYSTEMS = Object.freeze({ "windows-server-2019": 17763, "windows-server-2022": 20348, "windows-server-2025": 26100 });
const ARCHIVE_ROLES = Object.freeze(["archive", "checksum", "sbom", "inventory", "inventorySignature"]);
const ROLES = Object.freeze([...ARCHIVE_ROLES, "receipt"]);
const CHECKS = Object.freeze(["signatures", "noSystemNode", "refusals", "freshInstall", "serviceRunning", "bundledRuntime",
  "heartbeat", "discovery", "pathUnchanged", "restart", "repair", "uninstall"]);
const LIMITS = Object.freeze({ archive: 128 << 20, checksum: 1024, sbom: 16 << 20, inventory: 16 << 20,
  inventorySignature: 1 << 20, receipt: 1 << 20, record: 4 << 20, report: 1 << 20 });
const RECEIPT_KEYS = ["schemaVersion", "kind", "status", "sourceSha", "version", "architecture", "nodeVersion", "runId",
  "runAttempt", "profileEku", "issuerSha256", "fileDigest", "timestampProtocol", "timestampDigest", "assets", "files",
  "runtime", "inventoryPublisherSha256"];
const SIGNED_FILE_KEYS = ["path", "sha256", "publisher", "publisherSha256", "timestampSignerSha256", "timestamp"];
const RUNTIME_KEYS = ["path", "sha256", "publisherSha256"];
const REPORT_KEYS = ["schemaVersion", "kind", "status", "signed", "system", "build", "sourceSha", "version",
  "architecture", "assets", "checks"];
const RECORD_KEYS = ["schemaVersion", "kind", "status", "scope", "sourceSha", "version", "architecture", "signedArtifact",
  "assets", "reports"];
const SIGNED_ARTIFACT_KEYS = ["runId", "runAttempt", "artifactId", "digest"];

function ensure(condition, message) {
  if (!condition) throw new Error(message);
}

function sha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function fileNames(v = version) {
  const base = `tokentimer-agent-${v}-windows-amd64`;
  const archive = `${base}.tgz`;
  return Object.freeze({
    archive,
    checksum: `${archive}.sha256`,
    sbom: `${base}.cdx.json`,
    inventory: `${base}.inventory.json`,
    inventorySignature: `${base}.inventory.json.p7`,
    receipt: "windows-bundle-authenticode.json",
  });
}

function assertKeys(value, keys, label) {
  ensure(value && typeof value === "object" && !Array.isArray(value), `${label} must be a JSON object`);
  const expected = [...keys].sort();
  const actual = Object.keys(value).sort();
  ensure(actual.length === expected.length && actual.every((key, index) => key === expected[index]),
    `${label} keys must be exactly: ${expected.join(", ")}`);
}

function parseJson(bytes, label) {
  try {
    return JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
}

function readBounded(file, label, limit) {
  const info = fs.lstatSync(file);
  ensure(info.isFile() && !info.isSymbolicLink(), `${label} must be a regular file`);
  ensure(info.size > 0 && info.size <= limit, `${label} size is outside its bound`);
  return fs.readFileSync(file);
}

function assertRealDirectory(dir, label) {
  const info = fs.lstatSync(dir, { throwIfNoEntry: false });
  ensure(info && info.isDirectory() && !info.isSymbolicLink(), `${label} must be a real directory`);
}

function assertExactEntries(dir, expectedNames, label) {
  const expected = [...expectedNames].sort();
  const actual = fs.readdirSync(dir).sort();
  ensure(actual.length === expected.length && actual.every((name, index) => name === expected[index]),
    `${label} must contain exactly: ${expected.join(", ")}`);
}

function expectedSourceSha(env) {
  const sha = env.EXPECTED_RELEASE_COMMIT || env.GITHUB_SHA;
  ensure(commitPattern.test(sha || ""), "A release commit is required for Windows bundle publication");
  return sha;
}

function signedIdentity(env) {
  const identity = {
    runId: env.TT_BUNDLE_RUN_ID, runAttempt: env.TT_BUNDLE_RUN_ATTEMPT,
    artifactId: env.TT_BUNDLE_ARTIFACT_ID, digest: env.TT_BUNDLE_ARTIFACT_DIGEST,
  };
  ensure(idPattern.test(identity.runId || "") && idPattern.test(identity.runAttempt || "") &&
    idPattern.test(identity.artifactId || "") && transportPattern.test(identity.digest || ""),
  "Signed bundle identity requires TT_BUNDLE_RUN_ID, TT_BUNDLE_RUN_ATTEMPT, TT_BUNDLE_ARTIFACT_ID and TT_BUNDLE_ARTIFACT_DIGEST");
  return identity;
}

const bundlePatterns = Object.freeze({
  "Windows-Bundle-Artifact": /^Windows-Bundle-Artifact: ([1-9][0-9]*)\/([1-9][0-9]*)\/([1-9][0-9]*) (sha256:[a-f0-9]{64})$/,
  "Windows-Bundle-Qualification": /^Windows-Bundle-Qualification: ([1-9][0-9]*)\/([1-9][0-9]*)\/([1-9][0-9]*) (sha256:[a-f0-9]{64})$/,
});

// The existing Windows-Agent-Artifact parser ignores these lines because it
// matches its own prefix only.
function parseBundleAnnotation(message) {
  const lines = message.split(/\r?\n/);
  const found = {};
  for (const prefix of Object.keys(bundlePatterns)) {
    const matches = lines.filter(line => line.startsWith(`${prefix}:`));
    ensure(matches.length <= 1, `The annotated release tag must contain at most one ${prefix} line`);
    found[prefix] = matches[0];
  }
  const artifactLine = found["Windows-Bundle-Artifact"];
  const qualificationLine = found["Windows-Bundle-Qualification"];
  if (!artifactLine && !qualificationLine) return { present: false };
  const identityOf = prefix => {
    const line = found[prefix];
    const fields = line === undefined ? null : bundlePatterns[prefix].exec(line);
    ensure(fields, `The annotated release tag must pin ${prefix} with <run>/<attempt>/<artifact id> sha256:<digest>`);
    const [, runId, attempt, artifactId, digest] = fields;
    return { runId, attempt, artifactId, digest };
  };
  return {
    present: true,
    signed: identityOf("Windows-Bundle-Artifact"),
    qualification: identityOf("Windows-Bundle-Qualification"),
  };
}

function assertProducer(run, identity) {
  ensure(String(run?.id) === identity.runId && String(run.run_attempt) === identity.attempt &&
    run.head_sha === identity.sourceSha && run.head_branch === "main" && run.path === identity.workflow &&
    run.repository?.full_name === repo && run.head_repository?.full_name === repo &&
    run.event === "workflow_dispatch" && run.status === "completed" && run.conclusion === "success",
  `${identity.role} producer must be the successful workflow_dispatch attempt of ${identity.workflow} on main at the exact release commit`);
}

function assertArtifact(artifact, identity) {
  ensure(String(artifact?.id) === identity.artifactId && artifact.name === identity.name &&
    artifact.digest === identity.digest && artifact.expired === false &&
    String(artifact.workflow_run?.id) === identity.runId && artifact.workflow_run?.head_sha === identity.sourceSha &&
    artifact.workflow_run?.head_branch === "main" &&
    artifact.workflow_run?.repository_id === artifact.workflow_run?.head_repository_id &&
    String(artifact.workflow_run?.repository_id) === identity.repositoryId,
  `${identity.role} artifact ID, name, digest, expiry or producer run differs from the expected identity`);
}

function query(endpoint) {
  return JSON.parse(execFileSync("gh", ["api", `repos/${repo}/${endpoint}`], { encoding: "utf8", timeout: 60_000 }));
}

function admit(identity, { sourceSha, repositoryId, gh }) {
  assertProducer(gh(`actions/runs/${identity.runId}/attempts/${identity.attempt}`), { ...identity, sourceSha });
  assertArtifact(gh(`actions/artifacts/${identity.artifactId}`), { ...identity, sourceSha, repositoryId });
}

// Resolves both bundle lines from the signed tag. Neither line means no lock.
function resolveBundle({ tagMessage, sourceSha, repositoryId, gh = query }) {
  const bundle = parseBundleAnnotation(tagMessage);
  if (!bundle.present) return { present: false };
  const signed = { ...bundle.signed, role: "Windows bundle signing", workflow: signingWorkflow,
    name: `windows-bundle-signed-attempt-${bundle.signed.attempt}` };
  const qualification = { ...bundle.qualification, role: "Windows bundle qualification", workflow: qualificationWorkflow,
    name: `windows-bundle-qualification-attempt-${bundle.qualification.attempt}` };
  admit(signed, { sourceSha, repositoryId, gh });
  admit(qualification, { sourceSha, repositoryId, gh });
  return { present: true, candidate: bundle.signed, qualification: bundle.qualification };
}

// Used by the qualification workflow on main; the candidate must be the current commit's signing attempt.
function resolveCandidate({ artifact, ref, sha, repository, repositoryId, gh = query }) {
  ensure(ref === "refs/heads/main", "Bundle qualification must use trusted main");
  ensure(repository === repo && idPattern.test(repositoryId || ""), "Bundle qualification requires the Core repository identity");
  ensure(commitPattern.test(sha || ""), "Bundle qualification requires the checked-out commit");
  const fields = identityPattern.exec(artifact || "");
  ensure(fields, "TT_BUNDLE_ARTIFACT must be <run>/<attempt>/<artifact id> sha256:<digest>");
  const [, runId, attempt, artifactId, digest] = fields;
  const identity = { runId, attempt, artifactId, digest, role: "Windows bundle signing", workflow: signingWorkflow,
    name: `windows-bundle-signed-attempt-${attempt}` };
  admit(identity, { sourceSha: sha, repositoryId, gh });
  return identity;
}

// GNU tar treats a drive letter as a remote host unless told otherwise.
function tarOptions() {
  return /GNU tar/.test(spawnSync("tar", ["--version"], { encoding: "utf8" }).stdout) ? ["--force-local"] : [];
}

function readArchiveMember(archive, member) {
  const result = spawnSync("tar", [...tarOptions(), "-xzOf", archive, member], { maxBuffer: 16 << 20, timeout: 120_000 });
  ensure(!result.error && result.status === 0 && result.stdout.length > 0,
    `Windows bundle archive does not contain ${member}`);
  return result.stdout;
}

function checkReceipt(receipt, { assets, names, expectedSource, signed }) {
  assertKeys(receipt, RECEIPT_KEYS, "Windows bundle receipt (receipt)");
  ensure(receipt.schemaVersion === 1 && receipt.kind === "windows-bundled-agent" && receipt.status === "passed",
    "Windows bundle receipt (receipt) must be a passed windows-bundled-agent record");
  ensure(commitPattern.test(receipt.sourceSha) && (!expectedSource || receipt.sourceSha === expectedSource),
    "Windows bundle receipt source commit differs from the release commit");
  ensure(receipt.version === version, `Windows bundle receipt version differs from the package version ${version}`);
  ensure(receipt.architecture === "amd64", "Windows bundle receipt architecture must be amd64");
  ensure(receipt.nodeVersion === NODE_VERSION, `Windows bundle receipt Node.js version must be ${NODE_VERSION}`);
  ensure(idPattern.test(receipt.runId) && idPattern.test(receipt.runAttempt), "Windows bundle receipt run identity is invalid");
  ensure(signed === undefined || (receipt.runId === signed.runId && receipt.runAttempt === signed.runAttempt),
    "Windows bundle receipt run or attempt differs from the signed artifact identity");
  ensure(typeof receipt.profileEku === "string" && receipt.profileEku.length > 0 && digestPattern.test(receipt.issuerSha256),
    "Windows bundle receipt signing profile pins are invalid");
  ensure(receipt.fileDigest === "SHA256" && receipt.timestampProtocol === "RFC3161" && receipt.timestampDigest === "SHA256",
    "Windows bundle receipt digest or timestamp profile is invalid");
  assertKeys(receipt.assets, ARCHIVE_ROLES, "Windows bundle receipt assets (receipt)");
  for (const role of ARCHIVE_ROLES) {
    const asset = receipt.assets[role];
    assertKeys(asset, ["name", "sha256"], `Windows bundle receipt asset ${role} (receipt)`);
    ensure(asset.name === names[role], `Windows bundle receipt names ${role} ${asset.name} where ${names[role]} is required`);
    ensure(asset.sha256 === assets[role], `Windows bundle receipt ${role} digest differs from the candidate file`);
  }
}

function checkBinding(dir, names, assets, receipt) {
  const python = process.env.TT_BUNDLE_PYTHON || "python3";
  const result = spawnSync(python, ["-I", path.join(__dirname, "windows-release-artifact-binding.py"),
    "--archive", path.join(dir, names.archive), "--sbom", path.join(dir, names.sbom),
    "--inventory", path.join(dir, names.inventory), "--version", version, "--architecture", "amd64",
    "--source-commit", receipt.sourceSha, "--archive-sha256", assets.archive],
  { encoding: "utf8", timeout: 120_000, maxBuffer: 1 << 20 });
  const detail = String(result.stderr || result.error?.message || "").trim().split("\n").pop();
  ensure(!result.error && result.status === 0, `Windows bundle inventory, SBOM or archive binding failed (inventory/sbom/archive): ${detail}`);
  ensure(result.stdout.trim() === assets.inventory, "Windows bundle inventory binding returned a different inventory digest");
}

// Verifies the embedded CMS signature, the exact content and the signer identity.
// Chain trust and expiry are not judged here: the tag may be created more than
// 72 hours after signing, and the signing workflow checks publisher and time.
function checkInventorySignature(signature, inventoryBytes, receipt) {
  const openssl = process.env.TT_BUNDLE_OPENSSL || "openssl";
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tt-bundle-cms-"));
  try {
    const sigPath = path.join(tmp, "inventory.p7");
    const contentPath = path.join(tmp, "content.bin");
    const signerPath = path.join(tmp, "signer.pem");
    fs.writeFileSync(sigPath, signature);
    const result = spawnSync(openssl, ["cms", "-verify", "-binary", "-inform", "DER", "-in", sigPath, "-noverify",
      "-out", contentPath, "-signer", signerPath], { encoding: "utf8", timeout: 60_000 });
    ensure(!result.error && result.status === 0,
      "Inventory signature (inventorySignature) is not a valid embedded CMS signature");
    ensure(fs.readFileSync(contentPath).equals(inventoryBytes),
      "Inventory signature (inventorySignature) does not contain exactly the inventory bytes");
    const certificates = [...fs.readFileSync(signerPath, "utf8")
      .matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)];
    ensure(certificates.length === 1, "Inventory signature (inventorySignature) must have exactly one signer");
    const signer = sha256(Buffer.from(certificates[0][1].replace(/\s+/g, ""), "base64"));
    ensure(signer === receipt.inventoryPublisherSha256,
      "Inventory signature (inventorySignature) is signed by a certificate other than the receipt publisher");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// Full candidate check: exact file set, digests, receipt, archive binding,
// signed targets, pinned runtime, one publisher and the inventory CMS.
function loadCandidate(dir, { expectedSourceSha: expectedSource, signed, pinnedRuntimeSha256 = RUNTIMES.amd64.sha256 } = {}) {
  assertRealDirectory(dir, "Candidate directory");
  const names = fileNames();
  const bytes = {};
  const assets = {};
  for (const role of ROLES) {
    const file = path.join(dir, names[role]);
    ensure(fs.lstatSync(file, { throwIfNoEntry: false }), `Candidate ${role} (${names[role]}) is missing`);
    bytes[role] = readBounded(file, `Candidate ${role}`, LIMITS[role]);
    assets[role] = sha256(bytes[role]);
  }
  assertExactEntries(dir, Object.values(names), "Candidate directory");
  ensure(bytes.checksum.toString("utf8") === `${assets.archive}  ${names.archive}\n`,
    "Candidate checksum (checksum) does not match the archive digest");
  const receipt = parseJson(bytes.receipt, "Windows bundle receipt (receipt)");
  checkReceipt(receipt, { assets, names, expectedSource, signed });
  const archive = path.join(dir, names.archive);
  checkBinding(dir, names, assets, receipt);
  const inventory = parseJson(bytes.inventory, "Inventory (inventory)");
  const byPath = new Map(inventory.files.map(file => [file.path, file]));
  const manifest = parseJson(readArchiveMember(archive, manifestPath), "Qualified capability manifest");
  const targets = ownedSigningTargets(manifest, byPath.has(`package/${storeConnector}`));

  ensure(Array.isArray(receipt.files) && receipt.files.length === targets.length,
    "Windows bundle receipt signed file list must match the packaged signing targets (receipt)");
  const publishers = new Set();
  receipt.files.forEach((file, index) => {
    const target = targets[index];
    assertKeys(file, SIGNED_FILE_KEYS, `Windows bundle receipt file ${target}`);
    ensure(file.path === target, `Windows bundle receipt lists ${file.path} where ${target} is required`);
    const entry = byPath.get(`package/${target}`);
    ensure(entry, `Windows bundle inventory lacks signed target ${target}`);
    ensure(file.sha256 === entry.sha256, `Signed file ${target} differs from its inventory digest`);
    ensure(typeof file.publisher === "string" && file.publisher.length > 0 && digestPattern.test(file.publisherSha256) &&
      digestPattern.test(file.timestampSignerSha256) && Number.isFinite(Date.parse(file.timestamp)),
    `Invalid signature evidence for ${target}`);
    publishers.add(file.publisherSha256);
  });

  assertKeys(receipt.runtime, RUNTIME_KEYS, "Windows bundle receipt runtime (receipt)");
  ensure(receipt.runtime.path === "runtime/amd64/node.exe" && digestPattern.test(receipt.runtime.publisherSha256),
    "Windows bundle receipt runtime path or publisher is invalid");
  const node = byPath.get("package/runtime/amd64/node.exe");
  ensure(node && node.sha256 === pinnedRuntimeSha256 && receipt.runtime.sha256 === pinnedRuntimeSha256,
    "Packaged node.exe differs from the pinned Node.js digest (runtime)");

  ensure(digestPattern.test(receipt.inventoryPublisherSha256), "Inventory publisher digest is invalid (inventory)");
  publishers.add(receipt.inventoryPublisherSha256);
  ensure(publishers.size === 1, "First-party signatures must come from one publisher certificate");

  checkInventorySignature(bytes.inventorySignature, bytes.inventory, receipt);
  return { sourceSha: receipt.sourceSha, version: receipt.version, assets };
}

function validateReport(report, context, label) {
  assertKeys(report, REPORT_KEYS, label);
  const { system } = report;
  ensure(Object.hasOwn(SYSTEMS, system), `${label}: unknown system ${system}`);
  const id = `${label} (${system})`;
  ensure(report.schemaVersion === 1 && report.kind === "windows-bundled-agent-acceptance" && report.status === "passed" &&
    report.signed === true, `${id} must be a passed signed acceptance run`);
  ensure(report.build === SYSTEMS[system], `${id} build must be ${SYSTEMS[system]}`);
  ensure(report.sourceSha === context.sourceSha && report.version === context.version && report.architecture === "amd64",
    `${id} source, version or architecture differs from the candidate`);
  assertKeys(report.assets, ROLES, `${id} assets`);
  for (const role of ROLES) {
    ensure(report.assets[role] === context.assets[role], `${id} digest for ${role} differs from the candidate`);
  }
  assertKeys(report.checks, CHECKS, `${id} checks`);
  for (const check of CHECKS) {
    ensure(report.checks[check] === true, `${id} check ${check} must be true`);
  }
  return { system };
}

// Returns the reports in canonical system order.
function validateReports(reports, context) {
  ensure(Array.isArray(reports), "Acceptance reports must be a list");
  const seen = new Map();
  for (const [index, report] of reports.entries()) {
    const { system } = validateReport(report, context, `Acceptance report ${index + 1}`);
    ensure(!seen.has(system), `Duplicate acceptance report for ${system}`);
    seen.set(system, report);
  }
  const ordered = Object.keys(SYSTEMS).map(system => {
    ensure(seen.has(system), `Missing acceptance report for ${system}`);
    return seen.get(system);
  });
  ensure(reports.length === ordered.length, "Windows bundle qualification must contain exactly three acceptance reports");
  return ordered;
}

function buildRecord({ candidate, signed, reports }) {
  return {
    schemaVersion: 1, kind: "windows-bundled-agent-qualification", status: "passed", scope: "fresh-install-amd64",
    sourceSha: candidate.sourceSha, version: candidate.version, architecture: "amd64",
    signedArtifact: { runId: signed.runId, runAttempt: signed.runAttempt, artifactId: signed.artifactId, digest: signed.digest },
    assets: { ...candidate.assets }, reports: validateReports(reports, candidate),
  };
}

function validateQualification(record, candidate, signed) {
  assertKeys(record, RECORD_KEYS, "Windows bundle qualification record");
  ensure(record.schemaVersion === 1 && record.kind === "windows-bundled-agent-qualification" && record.status === "passed" &&
    record.scope === "fresh-install-amd64", "Windows bundle qualification record must be a passed fresh-install amd64 record");
  ensure(record.sourceSha === candidate.sourceSha && record.version === candidate.version && record.architecture === "amd64",
    "Windows bundle qualification source, version or architecture differs from the candidate");
  assertKeys(record.signedArtifact, SIGNED_ARTIFACT_KEYS, "Windows bundle qualification signedArtifact");
  ensure(record.signedArtifact.runId === signed.runId && record.signedArtifact.runAttempt === signed.runAttempt &&
    record.signedArtifact.artifactId === signed.artifactId && record.signedArtifact.digest === signed.digest,
  "Windows bundle qualification is bound to a different signed artifact");
  assertKeys(record.assets, ROLES, "Windows bundle qualification assets");
  for (const role of ROLES) {
    ensure(record.assets[role] === candidate.assets[role], `Qualification digest for ${role} differs from the candidate`);
  }
  validateReports(record.reports, candidate);
}

function readReportsDirectory(dir) {
  assertRealDirectory(dir, "Acceptance reports directory");
  return fs.readdirSync(dir).sort().map(name => {
    ensure(name.endsWith(".json"), "Acceptance reports directory must contain only JSON report files");
    const bytes = readBounded(path.join(dir, name), `Acceptance report ${name}`, LIMITS.report);
    return parseJson(bytes, `Acceptance report ${name}`);
  });
}

// Step outputs consumed by the release workflow: one digest per candidate role plus the record.
function verificationFields(candidate, qualificationBytes) {
  const fields = { "source-sha": candidate.sourceSha, "qualification-sha256": sha256(qualificationBytes) };
  for (const [role, digest] of Object.entries(candidate.assets)) {
    fields[`${role.replace(/[A-Z]/g, letter => `-${letter.toLowerCase()}`)}-sha256`] = digest;
  }
  return fields;
}

function writeOutput(env, fields) {
  if (env.GITHUB_OUTPUT) {
    fs.appendFileSync(env.GITHUB_OUTPUT, Object.entries(fields).map(([key, value]) => `${key}=${value}\n`).join(""));
  }
}

function resolveFromRelease(env, git = (args) => execFileSync("git", args, { encoding: "utf8" }).trim()) {
  const sourceSha = expectedSourceSha(env);
  ensure(env.GITHUB_REPOSITORY === repo && idPattern.test(env.GITHUB_REPOSITORY_ID || ""), "Core signing source is required");
  ensure(releaseVersion(env.GITHUB_REF), "Invalid release tag");
  const tagVersion = env.GITHUB_REF.slice("refs/tags/v".length);
  const dryRun = !version.includes("-") && tagVersion.startsWith(`${version}-beta.`);
  ensure(tagVersion === version || dryRun, "The release tag and signed agent package version differ");
  const tag = git(["rev-parse", "--verify", env.GITHUB_REF]);
  ensure(tag === env.EXPECTED_RELEASE_TAG_OBJECT, "The release tag object changed after provenance verification");
  const bundle = resolveBundle({ tagMessage: git(["cat-file", "tag", tag]), sourceSha, repositoryId: env.GITHUB_REPOSITORY_ID });
  if (!bundle.present) return { present: "false" };
  return {
    present: "true",
    "candidate-run-id": bundle.candidate.runId, "candidate-run-attempt": bundle.candidate.attempt,
    "candidate-artifact-id": bundle.candidate.artifactId, "candidate-digest": bundle.candidate.digest,
    "qualification-run-id": bundle.qualification.runId, "qualification-run-attempt": bundle.qualification.attempt,
    "qualification-artifact-id": bundle.qualification.artifactId, "qualification-digest": bundle.qualification.digest,
  };
}

function parseOptions(args, allowed) {
  const options = {};
  for (let index = 0; index < args.length; index += 2) {
    const key = args[index];
    ensure(allowed.includes(key) && index + 1 < args.length && !options[key], `Unexpected or repeated argument ${key}`);
    options[key] = args[index + 1];
  }
  for (const key of allowed) ensure(options[key], `Missing required argument ${key}`);
  return options;
}

function main(argv, env = process.env) {
  const [operation, ...args] = argv;
  if (operation === "resolve") {
    const fields = resolveFromRelease(env);
    writeOutput(env, fields);
    console.log(JSON.stringify(fields));
  } else if (operation === "resolve-candidate") {
    const identity = resolveCandidate({ artifact: env.TT_BUNDLE_ARTIFACT, ref: env.GITHUB_REF, sha: env.GITHUB_SHA,
      repository: env.GITHUB_REPOSITORY, repositoryId: env.GITHUB_REPOSITORY_ID });
    const fields = { "run-id": identity.runId, "run-attempt": identity.attempt, "artifact-id": identity.artifactId,
      digest: identity.digest };
    writeOutput(env, fields);
    console.log(JSON.stringify(fields));
  } else if (operation === "verify") {
    ensure(args.length === 2, "Usage: verify CANDIDATE_DIR QUALIFICATION_DIR");
    const [candidateDir, qualificationDir] = args;
    const signed = signedIdentity(env);
    const candidate = loadCandidate(candidateDir, { expectedSourceSha: expectedSourceSha(env), signed });
    assertRealDirectory(qualificationDir, "Qualification directory");
    assertExactEntries(qualificationDir, ["windows-bundle-qualification.json"], "Qualification directory");
    const bytes = readBounded(path.join(qualificationDir, "windows-bundle-qualification.json"), "Qualification record", LIMITS.record);
    validateQualification(parseJson(bytes, "Windows bundle qualification record"), candidate, signed);
    const fields = verificationFields(candidate, bytes);
    writeOutput(env, fields);
    console.log(JSON.stringify({ status: "verified", version: candidate.version, assets: candidate.assets, ...fields }));
  } else if (operation === "record") {
    const options = parseOptions(args, ["--candidate", "--reports", "--out"]);
    const signed = signedIdentity(env);
    const candidate = loadCandidate(options["--candidate"], { signed });
    const record = buildRecord({ candidate, signed, reports: readReportsDirectory(options["--reports"]) });
    const bytes = Buffer.from(`${JSON.stringify(record, null, 2)}\n`);
    fs.writeFileSync(options["--out"], bytes, { flag: "wx" });
    console.log(JSON.stringify({ status: "recorded", sha256: sha256(bytes) }));
  } else if (operation === "report") {
    ensure(args.length === 3 && args[1] === "--candidate", "Usage: report FILE --candidate DIR");
    const candidate = loadCandidate(args[2]);
    const report = parseJson(readBounded(args[0], "Acceptance report", LIMITS.report), "Acceptance report");
    const { system } = validateReport(report, candidate, "Acceptance report");
    console.log(JSON.stringify({ status: "valid", system }));
  } else {
    throw new Error("Expected resolve, resolve-candidate, verify, record or report");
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

module.exports = {
  SYSTEMS, ROLES, CHECKS, fileNames, parseBundleAnnotation, resolveBundle, resolveCandidate,
  assertProducer, assertArtifact, loadCandidate, validateReport, validateReports, validateQualification,
  buildRecord, signedIdentity, resolveFromRelease, verificationFields,
};
