"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, before, test } = require("node:test");
const { spawnSync } = require("node:child_process");
const bundle = require("./check-windows-bundle-publication.cjs");
const { parseAnnotation } = require("./check-agent-signing-handoff.cjs");
const { OWNED } = require("./windows-signing-targets.cjs");
const { VERSION: NODE_VERSION } = require("../packages/agent/scripts/windows-runtime-package.js");
const { version } = require("../packages/agent/package.json");

const repo = "tokentimerch/tokentimer-core";
const sourceSha = "a".repeat(40);
const repositoryId = "932";
const signed = { runId: "81", runAttempt: "2", artifactId: "302", digest: `sha256:${"b".repeat(64)}` };
const qualificationIdentity = { runId: "91", attempt: "3", artifactId: "303", digest: `sha256:${"c".repeat(64)}` };
const nodeBytes = Buffer.from("fixture node.exe\n");
const pinned = crypto.createHash("sha256").update(nodeBytes).digest("hex");
const sha256 = bytes => crypto.createHash("sha256").update(bytes).digest("hex");
const names = bundle.fileNames();
const python = process.env.TT_BUNDLE_PYTHON || "python3";
const openssl = process.env.TT_BUNDLE_OPENSSL || "openssl";
const available = (command, args) => {
  const result = spawnSync(command, args, { encoding: "utf8" });
  return !result.error && result.status === 0;
};
const missingTools = [
  available(python, ["--version"]) ? null : "python3 (set TT_BUNDLE_PYTHON)",
  available(openssl, ["version"]) ? null : "openssl (set TT_BUNDLE_OPENSSL)",
].filter(Boolean);
// Fixture tests need both tools. Linux CI must run them, so they only skip locally.
const fixtureSkip = missingTools.length && !process.env.CI
  ? `local run lacks ${missingTools.join(" and ")}; the Linux CI job runs these tests` : false;

// GNU tar treats a drive letter as a remote host unless told otherwise.
function tarOptions() {
  return /GNU tar/.test(spawnSync("tar", ["--version"], { encoding: "utf8" }).stdout) ? ["--force-local"] : [];
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: "utf8", ...options });
  if (result.error || result.status !== 0) {
    throw new Error(`${command} failed: ${result.error?.message || result.stderr}`);
  }
  return result.stdout;
}

function pemCertificateDer(file) {
  const [, body] = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(fs.readFileSync(file, "utf8"));
  return Buffer.from(body.replace(/\s+/g, ""), "base64");
}

let root;
let signers;

// A throwaway CA issues the signing certificates. The expired one is still valid
// for signing with -noverify, which is what the release check relies on.
function makeSigners(dir) {
  fs.writeFileSync(path.join(dir, "index.txt"), "");
  fs.writeFileSync(path.join(dir, "serial"), "01\n");
  fs.writeFileSync(path.join(dir, "ca.cnf"), [
    "[ ca ]", "default_ca = CA_default", "[ CA_default ]", "dir = .", "database = ./index.txt", "new_certs_dir = .", "serial = ./serial",
    "certificate = ./ca.pem", "private_key = ./ca.key", "default_md = sha256", "unique_subject = no",
    "policy = policy_any", "[ policy_any ]", "commonName = supplied", "[ usr_cert ]", "basicConstraints = CA:FALSE",
    "keyUsage = digitalSignature", "extendedKeyUsage = codeSigning", "",
  ].join("\n"));
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
  run(openssl, ["req", "-x509", ...ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650",
    "-subj", "/CN=TokenTimer bundle test CA"], { cwd: dir });
  const issue = (name, startdate, enddate) => {
    run(openssl, ["req", "-new", ...ec, "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${name}`], { cwd: dir });
    run(openssl, ["ca", "-batch", "-config", "ca.cnf", "-in", `${name}.csr`, "-out", `${name}.pem`,
      "-startdate", startdate, "-enddate", enddate, "-notext", "-extensions", "usr_cert"], { cwd: dir });
    return { key: path.join(dir, `${name}.key`), pem: path.join(dir, `${name}.pem`) };
  };
  return {
    valid: issue("publisher", "20200101000000Z", "20400101000000Z"),
    expired: issue("expired", "20200101000000Z", "20200102000000Z"),
    other: issue("other", "20200101000000Z", "20400101000000Z"),
  };
}

// Builds a complete signed candidate with the exact contract file set.
function makeCandidate(dir, { signer = signers.valid, receiptSigner = signer, cmsContent, changeInventory, runtime = nodeBytes } = {}) {
  const stage = path.join(dir, "stage");
  const pkg = path.join(stage, "package");
  const files = new Map(OWNED.map(rel => [rel, Buffer.from(`fixture ${rel}\n`)]));
  files.set("runtime/amd64/node.exe", runtime);
  files.set("src/capabilities/qualified-capabilities.json", Buffer.from('{"qualified":[]}\n'));
  for (const [rel, bytes] of files) {
    const target = path.join(pkg, ...rel.split("/"));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
  }
  const candidateDir = path.join(dir, "candidate");
  fs.mkdirSync(candidateDir);
  const archive = path.join(candidateDir, names.archive);
  run("tar", [...tarOptions(), "-czf", archive, "-C", stage, "package"]);
  const archiveBytes = fs.readFileSync(archive);
  const sbom = Buffer.from('{"bomFormat":"CycloneDX","specVersion":"1.5"}\n');
  const inventoryFiles = [...files]
    .map(([rel, bytes]) => ({ path: `package/${rel}`, size: bytes.length, sha256: sha256(bytes) }))
    .sort((left, right) => left.path.localeCompare(right.path));
  if (changeInventory) changeInventory(inventoryFiles);
  const inventory = Buffer.from(`${JSON.stringify({
    schemaVersion: 1, sourceCommit: sourceSha, version, architecture: "amd64",
    archive: { name: names.archive, sha256: sha256(archiveBytes) },
    sbom: { name: names.sbom, sha256: sha256(sbom) }, files: inventoryFiles,
  }, null, 2)}\n`);
  const contentPath = path.join(dir, "cms-content.bin");
  fs.writeFileSync(contentPath, cmsContent ?? inventory);
  const p7 = path.join(dir, "inventory.p7");
  run(openssl, ["cms", "-sign", "-binary", "-nodetach", "-outform", "DER", "-in", contentPath,
    "-signer", signer.pem, "-inkey", signer.key, "-out", p7]);
  const signature = fs.readFileSync(p7);
  const checksum = Buffer.from(`${sha256(archiveBytes)}  ${names.archive}\n`);
  const publisher = sha256(pemCertificateDer(receiptSigner.pem));
  const digestOf = { archive: archiveBytes, checksum, sbom, inventory, inventorySignature: signature };
  const receipt = {
    schemaVersion: 1, kind: "windows-bundled-agent", status: "passed", sourceSha, version, architecture: "amd64",
    nodeVersion: NODE_VERSION, runId: signed.runId, runAttempt: signed.runAttempt,
    profileEku: "1.3.6.1.4.1.311.97.1.2.3", issuerSha256: sha256("issuer"), fileDigest: "SHA256",
    timestampProtocol: "RFC3161", timestampDigest: "SHA256",
    assets: Object.fromEntries(Object.entries(digestOf).map(([role, bytes]) => [role, {
      name: names[role], sha256: sha256(bytes),
    }])),
    files: OWNED.map(target => ({
      path: target, sha256: inventoryFiles.find(file => file.path === `package/${target}`).sha256,
      publisher: "TokenTimer Test Publisher", publisherSha256: publisher,
      timestampSignerSha256: sha256("timestamp"), timestamp: "2026-12-01T00:00:00Z",
    })),
    runtime: { path: "runtime/amd64/node.exe", sha256: sha256(runtime), publisherSha256: sha256("upstream") },
    inventoryPublisherSha256: publisher,
  };
  fs.writeFileSync(path.join(candidateDir, names.checksum), checksum);
  fs.writeFileSync(path.join(candidateDir, names.sbom), sbom);
  fs.writeFileSync(path.join(candidateDir, names.inventory), inventory);
  fs.writeFileSync(path.join(candidateDir, names.inventorySignature), signature);
  fs.writeFileSync(path.join(candidateDir, names.receipt), `${JSON.stringify(receipt, null, 2)}\n`);
  const assets = Object.fromEntries(bundle.ROLES.map(role => [role, sha256(role === "receipt"
    ? fs.readFileSync(path.join(candidateDir, names.receipt)) : digestOf[role])]));
  fs.rmSync(stage, { recursive: true, force: true });
  return { candidateDir, assets, receipt };
}

function clone(source) {
  const destination = fs.mkdtempSync(path.join(root, "clone-"));
  fs.cpSync(source, destination, { recursive: true });
  return destination;
}

function rewriteReceipt(dir, mutate) {
  const file = path.join(dir, names.receipt);
  const receipt = JSON.parse(fs.readFileSync(file, "utf8"));
  mutate(receipt);
  fs.writeFileSync(file, `${JSON.stringify(receipt, null, 2)}\n`);
}

function loadOptions(overrides = {}) {
  return { expectedSourceSha: sourceSha, signed, pinnedRuntimeSha256: pinned, ...overrides };
}

// The candidate context a qualification record is judged against.
function candidateContext(dir) {
  return bundle.loadCandidate(dir, loadOptions());
}

function reportFor(system, context) {
  return {
    schemaVersion: 1, kind: "windows-bundled-agent-acceptance", status: "passed", signed: true,
    system, build: bundle.SYSTEMS[system], sourceSha, version, architecture: "amd64",
    assets: { ...context.assets },
    checks: Object.fromEntries(bundle.CHECKS.map(check => [check, true])),
  };
}

function reports(context) {
  return Object.keys(bundle.SYSTEMS).map(system => reportFor(system, context));
}

function recordFor(context, list = reports(context)) {
  return bundle.buildRecord({ candidate: context, signed, reports: list });
}

before(() => {
  if (fixtureSkip) return;
  root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-bundle-fixture-"));
  signers = makeSigners(root);
});

after(() => {
  if (root) fs.rmSync(root, { recursive: true, force: true });
});

const bundleTag = (artifactRun = "81", attempt = "2", artifactId = "302", digest = signed.digest) => [
  "object 0000", "type commit", "tag v0.23.0", "", "Release",
  `Windows-Agent-Artifact: ${artifactRun}/${attempt}/${artifactId} ${digest}`,
].join("\n");

test("both bundle lines resolve and the existing Windows-Agent-Artifact parser still accepts the annotation", () => {
  const message = [bundleTag(), `Windows-Bundle-Artifact: 81/2/302 ${signed.digest}`,
    `Windows-Bundle-Qualification: 91/3/303 ${qualificationIdentity.digest}`].join("\n");
  assert.deepEqual(parseAnnotation(message), { runId: "81", attempt: "2", artifactId: "302", digest: signed.digest });
  assert.deepEqual(bundle.parseBundleAnnotation(message), {
    present: true,
    signed: { runId: "81", attempt: "2", artifactId: "302", digest: signed.digest },
    qualification: { runId: "91", attempt: "3", artifactId: "303", digest: qualificationIdentity.digest },
  });
});

test("a tag with neither bundle line is not locked and a tag with one line fails", () => {
  assert.deepEqual(bundle.parseBundleAnnotation(bundleTag()), { present: false });
  assert.throws(() => bundle.parseBundleAnnotation(`${bundleTag()}\nWindows-Bundle-Artifact: 81/2/302 ${signed.digest}`),
    /Windows-Bundle-Qualification/);
  assert.throws(() => bundle.parseBundleAnnotation(`${bundleTag()}\nWindows-Bundle-Qualification: 91/3/303 ${signed.digest}`),
    /Windows-Bundle-Artifact/);
});

test("duplicate or malformed bundle lines fail closed", () => {
  const line = `Windows-Bundle-Artifact: 81/2/302 ${signed.digest}`;
  const qualification = `Windows-Bundle-Qualification: 91/3/303 ${qualificationIdentity.digest}`;
  assert.throws(() => bundle.parseBundleAnnotation(`${line}\n${line}\n${qualification}`), /at most one Windows-Bundle-Artifact/);
  assert.throws(() => bundle.parseBundleAnnotation(`Windows-Bundle-Artifact: 81/2 ${signed.digest}\n${qualification}`),
    /pin Windows-Bundle-Artifact/);
  assert.throws(() => bundle.parseBundleAnnotation(`${line}\n${qualification.replace("sha256:", "sha1:")}`),
    /pin Windows-Bundle-Qualification/);
});

function fakeGithub({ runPatch = {}, artifactPatch = {}, qualificationRunPatch = {}, qualificationArtifactPatch = {} } = {}) {
  const runs = {
    81: { id: 81, run_attempt: 2, head_sha: sourceSha, head_branch: "main", path: ".github/workflows/windows-agent-bundled-signing.yml",
      repository: { full_name: repo }, head_repository: { full_name: repo }, event: "workflow_dispatch", status: "completed",
      conclusion: "success", ...runPatch },
    91: { id: 91, run_attempt: 3, head_sha: sourceSha, head_branch: "main", path: ".github/workflows/windows-agent-bundled-qualification.yml",
      repository: { full_name: repo }, head_repository: { full_name: repo }, event: "workflow_dispatch", status: "completed",
      conclusion: "success", ...qualificationRunPatch },
  };
  const artifact = (id, name, digest, runId, patch) => ({ id: Number(id), name, digest, expired: false,
    workflow_run: { id: Number(runId), head_sha: sourceSha, head_branch: "main", repository_id: Number(repositoryId),
      head_repository_id: Number(repositoryId) }, ...patch });
  const artifacts = {
    302: artifact(302, "windows-bundle-signed-attempt-2", signed.digest, 81, artifactPatch),
    303: artifact(303, "windows-bundle-qualification-attempt-3", qualificationIdentity.digest, 91, qualificationArtifactPatch),
  };
  return endpoint => {
    const attempt = /^actions\/runs\/(\d+)\/attempts\/(\d+)$/.exec(endpoint);
    if (attempt) return runs[attempt[1]];
    const found = /^actions\/artifacts\/(\d+)$/.exec(endpoint);
    if (found) return artifacts[found[1]];
    throw new Error(`unexpected endpoint ${endpoint}`);
  };
}

const bothLines = `${bundleTag()}\nWindows-Bundle-Artifact: 81/2/302 ${signed.digest}\n` +
  `Windows-Bundle-Qualification: 91/3/303 ${qualificationIdentity.digest}`;

test("resolve admits both producers on the exact commit and returns the ids for both downloads", () => {
  const result = bundle.resolveBundle({ tagMessage: bothLines, sourceSha, repositoryId, gh: fakeGithub() });
  assert.equal(result.present, true);
  assert.equal(result.candidate.artifactId, "302");
  assert.equal(result.qualification.artifactId, "303");
  assert.deepEqual(bundle.resolveBundle({ tagMessage: bundleTag(), sourceSha, repositoryId, gh: () => assert.fail("no lookup") }),
    { present: false });
});

test("resolve names the failing role for each producer or artifact defect", () => {
  const cases = [
    [{ runPatch: { path: ".github/workflows/windows-agent-bundled-qualification.yml" } }, /Windows bundle signing producer/],
    [{ runPatch: { event: "push" } }, /Windows bundle signing producer/],
    [{ runPatch: { head_branch: "feature" } }, /Windows bundle signing producer/],
    [{ artifactPatch: { workflow_run: { id: 81, head_sha: sourceSha, head_branch: "feature", repository_id: 932, head_repository_id: 932 } } },
      /Windows bundle signing artifact/],
    [{ runPatch: { run_attempt: 1 } }, /Windows bundle signing producer/],
    [{ runPatch: { head_sha: "c".repeat(40) } }, /Windows bundle signing producer/],
    [{ qualificationRunPatch: { path: ".github/workflows/windows-agent-bundled-signing.yml" } }, /Windows bundle qualification producer/],
    [{ qualificationRunPatch: { conclusion: "failure" } }, /Windows bundle qualification producer/],
    [{ artifactPatch: { name: "windows-bundle-signed-attempt-1" } }, /Windows bundle signing artifact/],
    [{ artifactPatch: { expired: true } }, /Windows bundle signing artifact/],
    [{ artifactPatch: { digest: `sha256:${"d".repeat(64)}` } }, /Windows bundle signing artifact/],
    [{ qualificationArtifactPatch: { name: "windows-bundle-signed-attempt-3" } }, /Windows bundle qualification artifact/],
    [{ qualificationArtifactPatch: { workflow_run: { id: 92, head_sha: sourceSha, head_branch: "main", repository_id: 932, head_repository_id: 932 } } },
      /Windows bundle qualification artifact/],
  ];
  for (const [patch, message] of cases) {
    assert.throws(() => bundle.resolveBundle({ tagMessage: bothLines, sourceSha, repositoryId, gh: fakeGithub(patch) }), message);
  }
});

test("resolve-candidate accepts only the signing attempt of the current commit on main", () => {
  const artifact = `81/2/302 ${signed.digest}`;
  const common = { artifact, ref: "refs/heads/main", sha: sourceSha, repository: repo, repositoryId, gh: fakeGithub() };
  assert.equal(bundle.resolveCandidate(common).artifactId, "302");
  assert.throws(() => bundle.resolveCandidate({ ...common, ref: "refs/heads/feature" }), /trusted main/);
  assert.throws(() => bundle.resolveCandidate({ ...common, artifact: "81/2 sha256:x" }), /TT_BUNDLE_ARTIFACT/);
  assert.throws(() => bundle.resolveCandidate({ ...common, sha: "c".repeat(40) }), /Windows bundle signing producer/);
});

test("resolve-from-release reads the tag object and reports no lock when neither line exists", () => {
  const env = { GITHUB_REPOSITORY: repo, GITHUB_REPOSITORY_ID: repositoryId, GITHUB_REF: `refs/tags/v${version}`,
    GITHUB_SHA: sourceSha, EXPECTED_RELEASE_COMMIT: sourceSha, EXPECTED_RELEASE_TAG_OBJECT: "t".repeat(40) };
  const git = args => args[0] === "rev-parse" ? "t".repeat(40) : bundleTag();
  assert.deepEqual(bundle.resolveFromRelease(env, git), { present: "false" });
  assert.throws(() => bundle.resolveFromRelease({ ...env, EXPECTED_RELEASE_TAG_OBJECT: "u".repeat(40) }, git),
    /tag object changed/);
});

test("the record reports are checked against the candidate and names of missing or incomplete reports fail", () => {
  const context = { sourceSha, version, assets: Object.fromEntries(bundle.ROLES.map(role => [role, "e".repeat(64)])) };
  const good = reports(context);
  assert.doesNotThrow(() => bundle.validateReports(good, context));
  assert.throws(() => bundle.validateReports(good.slice(0, 2), context), /Missing acceptance report for windows-server-2025/);
  assert.throws(() => bundle.validateReports([good[0], good[0], good[2]], context), /Duplicate acceptance report for windows-server-2019/);
  assert.throws(() => bundle.validateReports([...good, good[0]], context), /exactly three|Duplicate/);
  const report = (patch) => ({ ...good[1], ...patch });
  for (const [patch, message] of [
    [{ signed: false }, /passed signed acceptance run/],
    [{ build: 17764 }, /build must be 20348/],
    [{ checks: { ...good[1].checks, heartbeat: false } }, /check heartbeat must be true/],
    [{ checks: { ...good[1].checks, refusals: false } }, /check refusals must be true/],
    [{ checks: { ...good[1].checks, repair: "not-applicable" } }, /check repair must be true/],
    [{ checks: Object.fromEntries(Object.entries(good[1].checks).filter(([key]) => key !== "uninstall")) }, /checks keys must be exactly/],
    [{ route: "direct" }, /keys must be exactly/],
    [{ system: "windows-server-2031" }, /unknown system/],
  ]) {
    assert.throws(() => bundle.validateReports([good[0], report(patch), good[2]], context), message);
  }
  const wrongDigest = { ...good[1], assets: { ...good[1].assets, receipt: "f".repeat(64) } };
  assert.throws(() => bundle.validateReports([good[0], wrongDigest, good[2]], context), /digest for receipt differs/);
});

test("fixture: complete success, then the expired-certificate CMS and stray launcher cases", { skip: fixtureSkip }, () => {
  const dir = fs.mkdtempSync(path.join(root, "success-"));
  const { candidateDir } = makeCandidate(dir);
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  assert.equal(context.sourceSha, sourceSha);
  assert.deepEqual(Object.keys(context.assets), [...bundle.ROLES]);
  const record = recordFor(context);
  assert.doesNotThrow(() => bundle.validateQualification(record, context, signed));
  assert.equal(record.reports.length, 3);
});

test("an expired signing certificate still verifies the CMS content and signer identity", { skip: fixtureSkip }, () => {
  const dir = fs.mkdtempSync(path.join(root, "expired-"));
  const { candidateDir } = makeCandidate(dir, { signer: signers.expired });
  assert.doesNotThrow(() => bundle.loadCandidate(candidateDir, loadOptions()));
});

test("a stray launcher or any extra entry in the candidate is refused", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "stray-")));
  const launcher = clone(candidateDir);
  fs.writeFileSync(path.join(launcher, `tokentimer-agent-${version}-windows-amd64-launcher.exe`), "launcher");
  assert.throws(() => bundle.loadCandidate(launcher, loadOptions()), /Candidate directory must contain exactly/);
  const extra = clone(candidateDir);
  fs.mkdirSync(path.join(extra, "nested"));
  assert.throws(() => bundle.loadCandidate(extra, loadOptions()), /Candidate directory must contain exactly/);
});

test("each role is required, unchanged and bound by the qualification record", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "roles-")));
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  const expectedChange = {
    archive: /checksum|archive/, checksum: /checksum/, sbom: /SBOM|sbom/, inventory: /inventory/,
    inventorySignature: /inventorySignature/,
  };
  for (const role of bundle.ROLES) {
    const absent = clone(candidateDir);
    fs.rmSync(path.join(absent, names[role]));
    assert.throws(() => bundle.loadCandidate(absent, loadOptions()), new RegExp(`Candidate ${role} `), `absent ${role}`);

    if (role === "receipt") {
      const changed = clone(candidateDir);
      fs.appendFileSync(path.join(changed, names.receipt), " ");
      assert.doesNotThrow(() => bundle.loadCandidate(changed, loadOptions()), "whitespace-only receipt change");
      assert.throws(() => bundle.validateQualification(recordFor(context), { ...context, assets: {
        ...context.assets, receipt: sha256(fs.readFileSync(path.join(changed, names.receipt))) } }, signed),
      /Qualification digest for receipt differs/, "changed receipt against the record");
      continue;
    }
    const changed = clone(candidateDir);
    const file = path.join(changed, names[role]);
    const bytes = fs.readFileSync(file);
    bytes[bytes.length - 1] ^= 0x01;
    fs.writeFileSync(file, bytes);
    assert.throws(() => bundle.loadCandidate(changed, loadOptions()), expectedChange[role], `changed ${role}`);
  }
});

test("a digest that differs between the record and each candidate file is refused", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "digests-")));
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  for (const role of bundle.ROLES) {
    const record = recordFor(context);
    record.assets[role] = "f".repeat(64);
    assert.throws(() => bundle.validateQualification(record, context, signed), new RegExp(`Qualification digest for ${role} differs`));
  }
  const record = recordFor(context);
  record.signedArtifact.digest = `sha256:${"f".repeat(64)}`;
  assert.throws(() => bundle.validateQualification(record, context, signed), /bound to a different signed artifact/);
});

test("the qualification record must cover the same source, version and reports", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "record-")));
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  const record = recordFor(context);
  assert.throws(() => bundle.validateQualification({ ...record, sourceSha: "c".repeat(40) }, context, signed), /source, version/);
  assert.throws(() => bundle.validateQualification({ ...record, reports: record.reports.slice(0, 2) }, context, signed), /Missing acceptance report/);
  assert.throws(() => bundle.validateQualification({ ...record, extra: true }, context, signed), /keys must be exactly/);
  for (const field of ["runId", "runAttempt", "artifactId"]) {
    assert.throws(() => bundle.validateQualification({ ...record, signedArtifact: { ...record.signedArtifact, [field]: "99" } }, context, signed),
      /bound to a different signed artifact/, field);
  }
});

test("the run identity, pinned Node.js digest and source commit must match the lock", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "identity-")));
  assert.throws(() => bundle.loadCandidate(candidateDir, loadOptions({ signed: { ...signed, runId: "99" } })), /run or attempt differs/);
  assert.throws(() => bundle.loadCandidate(candidateDir, loadOptions({ expectedSourceSha: "c".repeat(40) })), /source commit differs/);
  assert.throws(() => bundle.loadCandidate(candidateDir, loadOptions({ pinnedRuntimeSha256: "0".repeat(64) })), /pinned Node.js digest/);
});

test("a signed inventory cannot replace the digest of a file without its own signature", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "binding-")), {
    changeInventory(files) {
      files.find(file => file.path === "package/src/capabilities/qualified-capabilities.json").sha256 = "d".repeat(64);
    },
  });
  assert.throws(() => bundle.loadCandidate(candidateDir, loadOptions()), /inventory, SBOM or archive binding failed/);
});

test("a wrong packaged node.exe is refused even when every digest matches", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "node-")), { runtime: Buffer.from("other node\n") });
  assert.throws(() => bundle.loadCandidate(candidateDir, loadOptions()), /pinned Node.js digest/);
});

test("receipt keys are exact and the signed file list and publisher must match", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "receipt-")));
  const copy = patch => {
    const dir = clone(candidateDir);
    rewriteReceipt(dir, patch);
    return dir;
  };
  assert.throws(() => bundle.loadCandidate(copy(r => { r.extra = 1; }), loadOptions()), /keys must be exactly/);
  assert.throws(() => bundle.loadCandidate(copy(r => { delete r.runtime; }), loadOptions()), /keys must be exactly/);
  assert.throws(() => bundle.loadCandidate(copy(r => { r.files.pop(); }), loadOptions()), /signed file list/);
  assert.throws(() => bundle.loadCandidate(copy(r => { r.files[0].path = "scripts/other.ps1"; }), loadOptions()), /lists scripts\/other.ps1/);
  assert.throws(() => bundle.loadCandidate(copy(r => { r.files[1].publisherSha256 = "d".repeat(64); }), loadOptions()),
    /one publisher certificate/);
  assert.throws(() => bundle.loadCandidate(copy(r => { r.assets.sbom.sha256 = "d".repeat(64); }), loadOptions()), /sbom digest differs/);
  assert.throws(() => bundle.loadCandidate(copy(r => { r.launcherSignature = {}; }), loadOptions()), /keys must be exactly/);
});

test("a CMS with other content or a different signer is refused", { skip: fixtureSkip }, () => {
  const other = makeCandidate(fs.mkdtempSync(path.join(root, "cms-content-")), { cmsContent: Buffer.from("other content\n") });
  assert.throws(() => bundle.loadCandidate(other.candidateDir, loadOptions()), /exactly the inventory bytes/);
  const foreign = makeCandidate(fs.mkdtempSync(path.join(root, "cms-signer-")), { signer: signers.other, receiptSigner: signers.valid });
  assert.throws(() => bundle.loadCandidate(foreign.candidateDir, loadOptions()), /other than the receipt publisher/);
});

test("a receipt whose inventory publisher differs from the file publisher is refused", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "publisher-")));
  const dir = clone(candidateDir);
  rewriteReceipt(dir, r => { r.inventoryPublisherSha256 = "d".repeat(64); });
  assert.throws(() => bundle.loadCandidate(dir, loadOptions()), /one publisher certificate|other than the receipt publisher|inventory/);
});

test("reports are validated in the candidate's own digests from disk", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "report-")));
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  assert.equal(bundle.validateReport(reportFor("windows-server-2022", context), context, "Acceptance report").system,
    "windows-server-2022");
  const stale = { ...reportFor("windows-server-2022", context), assets: { ...context.assets, archive: "f".repeat(64) } };
  assert.throws(() => bundle.validateReport(stale, context, "Acceptance report"), /digest for archive differs/);
});

test("verify emits one digest output per candidate role for the release workflow", { skip: fixtureSkip }, () => {
  const { candidateDir } = makeCandidate(fs.mkdtempSync(path.join(root, "outputs-")));
  const context = bundle.loadCandidate(candidateDir, loadOptions());
  const fields = bundle.verificationFields(context, Buffer.from("record"));
  assert.equal(fields["archive-sha256"], context.assets.archive);
  assert.equal(fields["checksum-sha256"], context.assets.checksum);
  assert.equal(fields["sbom-sha256"], context.assets.sbom);
  assert.equal(fields["inventory-sha256"], context.assets.inventory);
  assert.equal(fields["inventory-signature-sha256"], context.assets.inventorySignature);
  assert.equal(fields["receipt-sha256"], context.assets.receipt);
  assert.equal(fields["qualification-sha256"], sha256("record"));
  assert.equal(fields["source-sha"], sourceSha);
});

test("names: fixed file names follow the contract with six candidate roles", () => {
  assert.deepEqual(Object.keys(names), ["archive", "checksum", "sbom", "inventory", "inventorySignature", "receipt"]);
  assert.equal(names.inventorySignature, `tokentimer-agent-${version}-windows-amd64.inventory.json.p7`);
});
