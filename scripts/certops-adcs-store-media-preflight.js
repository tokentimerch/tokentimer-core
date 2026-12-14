"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const controllerPins = require("../infra/certops-adcs/store-noiis-controller-pins.json");
const { isAdmittedMainCandidate, admittedMainCandidate } = require("../infra/certops-adcs/store-admitted-main-candidate.cjs");

const REPOSITORY = "tokentimerch/tokentimer-core";
const RECEIPT_LIMIT = 16384;
const PROTECTED_PACKAGE = "tokentimer-agent-0.20.0-windows-amd64";
const LAUNCHER_FILENAME = "tokentimer-agent-launcher.exe";
const SHA = /^[a-f0-9]{40}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ARTIFACT_DIGEST = /^sha256:[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,18}$/;
const UTC_DEADLINE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z$/;
const SOURCES = Object.freeze({
  package: {
    workflow: ".github/workflows/windows-agent-signing-pilot.yml",
    artifact: "windows-amd64-pilot-sealed-",
  },
  launcher: {
    workflow: ".github/workflows/windows-agent-launcher-signing-pilot.yml",
    artifact: "windows-amd64-launcher-sealed-",
  },
});
// The original producer selects the standard IIS archive, and the reviewed
// launcher dispatch selects product-adcs-iis with this package and policy.
// Pin both signed outputs to those exact workflow bytes and original attempts.
const IIS_RENEWAL = Object.freeze({
  workflowCommit: "49e02c1a1ab96aa2a080e9126f79d7b172bfb0ff",
  sourceCommit: "8c3d67c11d145e80e6bf3de423acc79a2766c088",
  version: "0.21.0-rc.2",
  policySha256: "41d2e8dbca9a070cb6682849fe3e1e7c2f3689b671476bcf82370ddda3f94734",
  package: {
    workflowSha256: "101e97dbb92f61c92489ce8ea00f74b7b5c4ffd0dfd77e818046c5ac6053bf87",
    runId: "47304273760", attempt: "1", artifactId: "15826171507",
    artifactDigest: "sha256:a20dcb6ec7074c9045bd7e867de48a077c192ff536fc0d1ca1332ae39fff1363",
    sha256: "e5b721449372f6ccde05d28fb1de7a45ef814f1ac875e1dfb59e9367bce221f1",
    receiptSha256: "06febb5970e65acd9b02f3fa4fb073d7413aa19fa4a4f420bcb371b56ad5cbc0",
  },
  launcher: {
    workflowSha256: "d60987743241b2e5d2f4b0303841f34254172bf395b1f87e5819c1698a8ddc42",
    runId: "47306060739", attempt: "1", artifactId: "15826748467",
    artifactDigest: "sha256:b86600ffbe65000d5eb0d9b5e360e4bef980fa70fba714b6dc43453deff5e2d8",
    sha256: "ca75ba126a205023177b81c197239df95dc73c163bce6fe29ba8456aae72fb86",
    receiptSha256: "d805e1e5dcf1c4d3eca3091275c058e5a8324585614ef8d206d5541d5d4e7148",
  },
});

const IIS_PRODUCT_RENEWAL = Object.freeze({
  workflowCommit: "db5d14b3b48a6905268ce306741c2b993a217cc6",
  sourceCommit: "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21",
  version: "0.21.0-rc.2",
  policySha256: "cd4bf2b92000ba979753a4a9f1d733bc58a1f4a12f10855a5fec7a8dd26b35ab",
  issuerSha256: "bc309555fa42c563b8eebfb7117695c6bae89e4ba19c03cb721979a563a60929",
  leafSha256: "aafb6fac969cb0dd4d6dbe0c3659726a1aade6a0f03b8de55034f82acdb8d0be",
  package: {
    workflowSha256: "aced12fd0d6ede40ddc189ae652985441ec22806f74913c0995ed4bd341b9335",
    runId: "48161460313", attempt: "1", artifactId: "16219160362",
    artifactDigest: "sha256:74030a21812eed971ce888fafe0f2a9d43583f620f1b574fa7c20e02c8c1b81a",
    sha256: "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3",
    receiptSha256: "1cb998597c7e8cf336a6956510a3e2a0e2108d125576c7c75ebafdd549634a8a",
  },
  launcher: {
    workflowCommit: "fe49c37bec70f844f682daef764a1ef50f26e3ce",
    workflowSha256: "b92c8adc82dfc8f97a9eb3a04aba150d0699524de7d2d4036a780dae564886a9",
    runId: "48174172797", attempt: "1", artifactId: "16224176306",
    artifactDigest: "sha256:60fa7603006381882c7371484f10c1cd048cd96c1b0ec30478717a4e28c32283",
    sha256: "de2bdccc01bcb8d09a0bebd0e7516a992cf469cc3d4fe255638a9e4d0b8762f3",
    receiptSha256: "273815fef58add60e6ee9e8daf9957f8214300453c9d164054d2d1348ca95f7c",
  },
});

function hasIisRenewalCoordinates(type, receipt, renewal) {
  const pin = renewal[type];
  return receipt[type + "Run"] === pin.runId && receipt[type + "Attempt"] === pin.attempt &&
    receipt[type + "ArtifactId"] === pin.artifactId && receipt[type + "ArtifactDigest"] === pin.artifactDigest &&
    receipt[type + "Sha256"] === pin.sha256 && receipt[type + "ReceiptSha256"] === pin.receiptSha256;
}

function requireRenewedIisWorkflow(type, workflowBytes, receipt, version, renewal) {
  assert.ok(version === renewal.version && receipt.sourceCommit === renewal.sourceCommit &&
    receipt.policySha256 === renewal.policySha256 && receipt.packageWorkflowCommit === renewal.workflowCommit &&
    (!renewal.issuerSha256 || receipt.issuerSha256 === renewal.issuerSha256 &&
      receipt.packagePublisherLeafSha256 === renewal.leafSha256 && receipt.launcherPublisherLeafSha256 === renewal.leafSha256) &&
    hasIisRenewalCoordinates("package", receipt, renewal) && (type === "package" || hasIisRenewalCoordinates(type, receipt, renewal)) &&
    createHash("sha256").update(workflowBytes).digest("hex") === renewal[type].workflowSha256,
  "IIS renewal differs from the exact reviewed product-adcs-iis " + type + " run");
}

function requireVerifiedGitHubCommit(read, sha) {
  const commit = read("commits/" + sha);
  assert.ok(commit?.sha === sha && commit.commit?.verification?.verified === true,
    "GitHub did not verify an exact reviewed source or workflow commit");
}

function requireOfficialMedia(read, type, receipt, workflowCommit, now, { standardIisVersion, reviewedAcmeRoute }) {
  const source = SOURCES[type];
  const runId = receipt[type + "Run"];
  const attempt = receipt[type + "Attempt"];
  const artifactId = receipt[type + "ArtifactId"];
  const workflowPath = source.workflow;
  const workflow = read("contents/" + workflowPath + "?ref=" + workflowCommit);
  assert.ok(workflow?.encoding === "base64" && typeof workflow.content === "string",
    "Exact signing workflow cannot be read");
  const workflowBytes = Buffer.from(workflow.content, "base64");
  const iisRenewal = standardIisVersion === undefined ? undefined : [IIS_RENEWAL, IIS_PRODUCT_RENEWAL].find(renewal =>
    workflowCommit === renewal.workflowCommit || workflowCommit === renewal.launcher.workflowCommit);
  const reviewedCalibration = controllerPins[receipt.sourceCommit]?.calibrationSigningWorkflows?.[type];
  if (reviewedAcmeRoute) {
    assert.equal(createHash("sha256").update(workflowBytes).digest("hex"), reviewedAcmeRoute[type + "WorkflowSha256"],
      "ACME Store signing workflow differs from the reviewed route");
    const workflowText = new TextDecoder("utf-8", { fatal: true }).decode(workflowBytes);
    assert.match(workflowText, /^          - product-acme-store$/m);
    assert.deepEqual(workflowText.match(/^  PILOT_VERSION:.*$/gm),
      ["  PILOT_VERSION: '" + reviewedAcmeRoute.version + "'"]);
    const acmeSourceMatches = workflowText.match(/^  PILOT_SOURCE:.*$/gm);
    assert.ok(acmeSourceMatches?.length === 1 && (
      acmeSourceMatches[0] === "  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && '40a91d891bd0453b1dd2a26971f5a2039cb24940' || '" +
        receipt.sourceCommit + "' }}" ||
      acmeSourceMatches[0] === "  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && '40a91d891bd0453b1dd2a26971f5a2039cb24940' || " +
        "inputs.signing_route == 'product-acme-store' && '" + receipt.sourceCommit + "' || 'fa5bb7c94632d85caafa0fbdfd310c4de13b0e21' }}"
    ), "ACME Store signing workflow did not pin the exact reviewed source");
    assert.deepEqual(workflowText.match(/^  PILOT_QUALIFICATION_PROFILE:.*$/gm),
      ["  PILOT_QUALIFICATION_PROFILE: ${{ inputs.signing_route == 'product-adcs-proof-only' && 'adcs-proof-only' || " +
        "inputs.signing_route == 'product-acme-store' && 'acme-store' || 'adcs-iis' }}"]);
    if (type === "launcher") {
      assert.deepEqual(workflowText.match(/^  PILOT_LAUNCHER_MODE:.*$/gm), [
        "  PILOT_LAUNCHER_MODE: ${{ inputs.signing_route == 'calibration' && 'store-calibration-publication' || 'standard' }}",
      ]);
    } else {
      assert.deepEqual(workflowText.match(/^  PILOT_ACME_STORE_CAPABILITIES_SHA256:.*$/gm),
        ["  PILOT_ACME_STORE_CAPABILITIES_SHA256: '" + reviewedAcmeRoute.qualificationCapabilitiesSha256 + "'"]);
    }
  } else if (standardIisVersion === undefined && reviewedCalibration?.commit === workflowCommit) {
    assert.equal(createHash("sha256").update(workflowBytes).digest("hex"), reviewedCalibration.sha256,
      "Store calibration signing workflow differs from the reviewed route");
  } else if (iisRenewal) {
    requireRenewedIisWorkflow(type, workflowBytes, receipt, standardIisVersion, iisRenewal);
  } else {
    const workflowText = workflowBytes.toString("utf8");
    const literal = workflowText.match(/^  PILOT_SOURCE: '([a-f0-9]{40})'$/gm);
    const expressed = workflowText.match(/^  PILOT_SOURCE:.*$/gm);
    const productExpression = "  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && " +
      "'40a91d891bd0453b1dd2a26971f5a2039cb24940' || '" + receipt.sourceCommit + "' }}";
    const splitProductExpression = "  PILOT_SOURCE: ${{ inputs.signing_route == 'calibration' && " +
      "'40a91d891bd0453b1dd2a26971f5a2039cb24940' || inputs.signing_route == 'product-acme-store' && " +
      "'ef2efc77e0fa97904f7077c3352820f9dbfb986b' || '" + receipt.sourceCommit + "' }}";
    const pinnedLiteral = literal?.length === 1 && literal[0] === "  PILOT_SOURCE: '" + receipt.sourceCommit + "'";
    const pinnedExpression = expressed?.length === 1 &&
      (expressed[0] === productExpression || expressed[0] === splitProductExpression);
    assert.ok(pinnedLiteral || pinnedExpression, "Signing workflow did not pin the exact reviewed package source");
    if (standardIisVersion) {
      const requireLiteral = (name, value) => assert.deepEqual(
        workflowText.match(new RegExp("^  " + name + ":.*$", "gm")),
        ["  " + name + ": '" + value + "'"], "Signing workflow did not pin the required " + name);
      requireLiteral("PILOT_VERSION", standardIisVersion);
      requireLiteral("PILOT_QUALIFICATION_PROFILE", "adcs-iis");
      if (type === "launcher") requireLiteral("PILOT_LAUNCHER_MODE", "standard");
    }
  }

  const run = read("actions/runs/" + runId + "/attempts/" + attempt);
  assert.ok(String(run?.id) === runId && String(run?.run_attempt) === attempt &&
    run.head_repository?.full_name === REPOSITORY && run.head_sha === workflowCommit &&
    run.head_branch === "main" && run.event === "workflow_dispatch" &&
    run.status === "completed" && run.conclusion === "success" &&
    [workflowPath, workflowPath + "@refs/heads/main"].includes(run.path),
  "Expected a successful exact protected signing attempt on Core main");

  const artifact = read("actions/artifacts/" + artifactId);
  assert.ok(String(artifact?.id) === artifactId && String(artifact?.workflow_run?.id) === runId &&
    artifact.name === source.artifact + attempt && artifact.digest === receipt[type + "ArtifactDigest"],
  "Sealed artifact differs from the independently pinned receipt");
  assert.ok(artifact.expired === false && typeof artifact.expires_at === "string" &&
    UTC_DEADLINE.test(artifact.expires_at) && Date.parse(artifact.expires_at) > now,
  "Official sealed artifact has expired or has no valid retention deadline");
  return { runId, attempt, artifactId, artifactDigest: artifact.digest, sha256: receipt[type + "Sha256"],
    receiptSha256: receipt[type + "ReceiptSha256"] };
}

function parseApprovedReceipt(raw, receiptSha256, now) {
  assert.match(receiptSha256, SHA256);
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= RECEIPT_LIMIT,
    "A bounded custody receipt is required");
  assert.equal(createHash("sha256").update(raw).digest("hex"), receiptSha256, "Custody receipt digest mismatch");
  const receipt = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  assert.equal(receipt?.channel, "windows-amd64-fresh-install-lab-only");
  assert.match(receipt.sourceCommit, SHA);
  const hasSeparateWorkflowCommits = Object.hasOwn(receipt, "packageWorkflowCommit") ||
    Object.hasOwn(receipt, "launcherWorkflowCommit");
  assert.ok(!hasSeparateWorkflowCommits || !Object.hasOwn(receipt, "workflowCommit"),
    "Custody receipt must use either a shared workflow commit or separate package and launcher commits");
  const packageWorkflowCommit = hasSeparateWorkflowCommits ? receipt.packageWorkflowCommit : receipt.workflowCommit;
  const launcherWorkflowCommit = hasSeparateWorkflowCommits ? receipt.launcherWorkflowCommit : receipt.workflowCommit;
  assert.ok(typeof packageWorkflowCommit === "string" && SHA.test(packageWorkflowCommit), "Custody package signing workflow must be an exact commit");
  assert.ok(typeof launcherWorkflowCommit === "string" && SHA.test(launcherWorkflowCommit), "Custody launcher signing workflow must be an exact commit");
  for (const type of ["package", "launcher"]) {
    assert.match(receipt[type + "Run"], ID);
    assert.match(receipt[type + "Attempt"], ID);
    assert.match(receipt[type + "ArtifactId"], ID);
    assert.match(receipt[type + "ArtifactDigest"], ARTIFACT_DIGEST);
    assert.match(receipt[type + "Sha256"], SHA256);
    assert.match(receipt[type + "ReceiptSha256"], SHA256);
  }
  assert.match(receipt.policySha256, SHA256);
  assert.match(receipt.issuerSha256, SHA256);
  assert.match(receipt.packagePublisherLeafSha256, SHA256);
  assert.equal(receipt.launcherPublisherLeafSha256, receipt.packagePublisherLeafSha256,
    "Launcher publisher differs from the package policy binding");
  assert.match(receipt.packageOfflinePublisherNotAfterUtc, UTC_DEADLINE);
  assert.ok(Date.parse(receipt.packageOfflinePublisherNotAfterUtc) > now, "Offline publisher admission expired");
  return { ...receipt, packageWorkflowCommit, launcherWorkflowCommit };
}

// The receiver's public dispatch accepts only a pinned custody record with
// the known scalar metadata. Preserve the approved original bytes and reject
// duplicate keys or alternate JSON encodings that could hide extra content.
function publicCalibrationCustodyBase64(raw, receiptSha256, now = Date.now()) {
  try {
    parseApprovedReceipt(raw, receiptSha256, now);
    const document = new TextDecoder("utf-8", { fatal: true }).decode(raw);
    const receipt = JSON.parse(document);
    const allowed = new Set(["channel", "sourceCommit", "policySha256", "issuerSha256",
      "packagePublisherLeafSha256", "launcherPublisherLeafSha256", "packageOfflinePublisherNotAfterUtc",
      ...(Object.hasOwn(receipt, "workflowCommit") ? ["workflowCommit"] : ["packageWorkflowCommit", "launcherWorkflowCommit"])]);
    for (const type of ["package", "launcher"]) {
      for (const field of ["Run", "Attempt", "ArtifactId", "ArtifactDigest", "Sha256", "ReceiptSha256"]) {
        allowed.add(type + field);
      }
    }
    const fields = Object.keys(receipt);
    assert.ok(fields.length === allowed.size && fields.every(field => allowed.has(field)));
    const withoutWhitespace = document.replace(/"(?:\\.|[^"\\])*"|[ \r\n\t]+/g,
      token => token.startsWith('"') ? token : "");
    assert.equal(withoutWhitespace, JSON.stringify(receipt));
    return raw.toString("base64");
  } catch {
    throw new Error("The approved custody receipt is unsafe for public calibration dispatch");
  }
}

function verifyMediaPreflight(raw, {
  receiptSha256, expectedSource, expectedWorkflow: expectedPackageWorkflow,
  expectedLauncherWorkflow = expectedPackageWorkflow, read, now = Date.now(), standardIisVersion, reviewedAcmeRoute,
}) {
  assert.match(expectedSource, SHA);
  assert.match(expectedPackageWorkflow, SHA);
  assert.match(expectedLauncherWorkflow, SHA);
  assert.ok(!reviewedAcmeRoute || standardIisVersion === undefined, "Expected one reviewed signed-media profile");
  if (reviewedAcmeRoute) {
    assert.match(reviewedAcmeRoute.version, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
    for (const field of ["packageWorkflowSha256", "launcherWorkflowSha256", "qualificationCapabilitiesSha256"]) {
      assert.match(reviewedAcmeRoute[field], SHA256);
    }
  }
  const receipt = parseApprovedReceipt(raw, receiptSha256, now);
  const { packageWorkflowCommit, launcherWorkflowCommit } = receipt;
  const signedSource = isAdmittedMainCandidate(expectedSource)
    ? admittedMainCandidate().identities.productSource : expectedSource;
  assert.equal(receipt.sourceCommit, signedSource, "Signed media source differs from the reviewed candidate");
  assert.equal(packageWorkflowCommit, expectedPackageWorkflow,
    "Custody package signing workflow differs from the reviewed main commit");
  assert.equal(launcherWorkflowCommit, expectedLauncherWorkflow,
    "Custody launcher signing workflow differs from the reviewed main commit");
  requireVerifiedGitHubCommit(read, expectedSource);
  if (signedSource !== expectedSource) requireVerifiedGitHubCommit(read, signedSource);
  requireVerifiedGitHubCommit(read, packageWorkflowCommit);
  if (launcherWorkflowCommit !== packageWorkflowCommit) requireVerifiedGitHubCommit(read, launcherWorkflowCommit);
  return {
    scope: "adcs-named-store-media-metadata",
    sourceCommit: receipt.sourceCommit,
    ...(packageWorkflowCommit === launcherWorkflowCommit ? { workflowCommit: packageWorkflowCommit } : {}),
    packageWorkflowCommit,
    launcherWorkflowCommit,
    package: requireOfficialMedia(read, "package", receipt, packageWorkflowCommit, now, { standardIisVersion, reviewedAcmeRoute }),
    launcher: requireOfficialMedia(read, "launcher", receipt, launcherWorkflowCommit, now, { standardIisVersion, reviewedAcmeRoute }),
    policySha256: receipt.policySha256,
    issuerSha256: receipt.issuerSha256,
    publisherLeafSha256: receipt.packagePublisherLeafSha256,
    custodyReceiptSha256: receiptSha256,
    offlinePublisherNotAfterUtc: receipt.packageOfflinePublisherNotAfterUtc,
  };
}

function measureRegularFile(file, limit, retainBytes = false) {
  const entry = fs.lstatSync(file);
  assert.ok(entry.isFile() && entry.size > 0 && entry.size <= limit, "Expected a bounded regular staged file");
  const fd = fs.openSync(file, "r");
  try {
    const opened = fs.fstatSync(fd);
    assert.ok(opened.isFile() && opened.dev === entry.dev && opened.ino === entry.ino && opened.size === entry.size,
      "Staged file changed before measurement");
    const bytes = retainBytes ? Buffer.alloc(opened.size) : null;
    const buffer = Buffer.allocUnsafe(Math.min(65536, opened.size));
    const hash = createHash("sha256");
    let offset = 0;
    while (offset < opened.size) {
      const length = fs.readSync(fd, buffer, 0, Math.min(buffer.length, opened.size - offset), offset);
      assert.ok(length > 0, "Staged file changed during measurement");
      hash.update(buffer.subarray(0, length));
      if (bytes) buffer.copy(bytes, offset, 0, length);
      offset += length;
    }
    assert.equal(fs.readSync(fd, buffer, 0, 1, offset), 0, "Staged file changed during measurement");
    return { bytes, sha256: hash.digest("hex") };
  } finally {
    fs.closeSync(fd);
  }
}

function readOfficialReceipt(file, expectedSha256, label) {
  const { bytes, sha256 } = measureRegularFile(file, RECEIPT_LIMIT, true);
  assert.equal(sha256, expectedSha256, label + " receipt digest mismatch");
  const receipt = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.match(receipt?.encryptedHandoffSha256, SHA256, "Official outer sealed receipt required");
  return receipt;
}

function verifyStagedMedia(raw, { receiptSha256, packageReceiptPath, launcherReceiptPath, packageStage, launcherPath,
  requireCalibrationPublication = false, standardIisVersion, now = Date.now() }) {
  if (standardIisVersion !== undefined) {
    assert.equal(requireCalibrationPublication, false, "IIS requires the standard installation launcher");
    assert.match(standardIisVersion, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  }
  const approved = parseApprovedReceipt(raw, receiptSha256, now);
  const pkg = readOfficialReceipt(packageReceiptPath, approved.packageReceiptSha256, "Package");
  const launcher = readOfficialReceipt(launcherReceiptPath, approved.launcherReceiptSha256, "Launcher");

  const calibrationArchive = requireCalibrationPublication &&
    /^(tokentimer-agent-(0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?)-windows-amd64(?:-qualification-adcs-proof-only)?)\.tgz$/.exec(pkg.archive);
  if (requireCalibrationPublication) assert.ok(calibrationArchive, "The calibration requires a signed 0.21 Windows amd64 archive");
  const archiveStem = standardIisVersion
    ? "tokentimer-agent-" + standardIisVersion + "-windows-amd64"
    : calibrationArchive ? calibrationArchive[1] : PROTECTED_PACKAGE;
  const exactArchive = archiveStem + ".tgz";
  assert.ok(pkg.sourceCommit === approved.sourceCommit && pkg.workflowCommit === approved.packageWorkflowCommit &&
    pkg.runId === approved.packageRun && pkg.runAttempt === approved.packageAttempt &&
    pkg.architecture === "amd64" && pkg.disposition === "lab-only" && pkg.launcherRequiredBeforeInstallation === true &&
    pkg.archive === exactArchive && pkg.archiveSha256 === approved.packageSha256 &&
    pkg.launcherPolicySha256 === approved.policySha256, "Official package receipt differs from the approved signed package");
  assert.ok(launcher.sourceCommit === approved.sourceCommit && launcher.workflowCommit === approved.launcherWorkflowCommit &&
    launcher.runId === approved.launcherRun && launcher.runAttempt === approved.launcherAttempt &&
    launcher.architecture === "amd64" && launcher.disposition === "lab-only" && launcher.launcher === LAUNCHER_FILENAME &&
    launcher.signedLauncherSha256 === approved.launcherSha256 &&
    launcher.packageWorkflowCommit === approved.packageWorkflowCommit && launcher.packageRunId === approved.packageRun &&
    launcher.packageRunAttempt === approved.packageAttempt && launcher.packageArtifactId === approved.packageArtifactId &&
    launcher.launcherPolicySha256 === approved.policySha256, "Official launcher receipt does not bind the approved exact package");
  if (requireCalibrationPublication) {
    assert.equal(launcher.launcherMode, "store-calibration-publication",
      "The calibration requires the signed launcher with the original publication transaction");
  }
  if (standardIisVersion) {
    // For the standard pilot, neither official outer receipt adds opt-in fields.
    assert.ok(!Object.hasOwn(launcher, "launcherMode") &&
      !Object.hasOwn(launcher, "qualificationProfile") && !Object.hasOwn(pkg, "qualificationProfile"),
    "IIS requires the standard launcher and adcs-iis archive");
    assert.match(pkg.inventorySha256, SHA256);
  }
  assert.match(pkg.cmsSha256, SHA256);
  assert.match(pkg.sbomSha256, SHA256);
  assert.ok(fs.lstatSync(packageStage).isDirectory(), "Expected a regular package staging directory");
  assert.equal(path.basename(launcherPath), LAUNCHER_FILENAME, "Expected the official staged launcher filename");

  for (const [file, limit, expected] of [
    [path.join(packageStage, exactArchive), 128 << 20, approved.packageSha256],
    [path.join(packageStage, archiveStem + ".inventory.json.p7"), 8 << 20, pkg.cmsSha256],
    [path.join(packageStage, archiveStem + ".cdx.json"), 16 << 20, pkg.sbomSha256],
    ...(standardIisVersion ? [[path.join(packageStage, archiveStem + ".inventory.json"), 16 << 20, pkg.inventorySha256]] : []),
    [path.join(packageStage, "launcher-policy.json"), RECEIPT_LIMIT, approved.policySha256],
    [launcherPath, 32 << 20, approved.launcherSha256],
  ]) {
    assert.equal(measureRegularFile(file, limit).sha256, expected, "Staged digest mismatch for " + path.basename(file));
  }
  return { scope: "adcs-named-store-staged-bytes", sourceCommit: approved.sourceCommit, custodyReceiptSha256: receiptSha256,
    packageSha256: approved.packageSha256, launcherSha256: approved.launcherSha256, policySha256: approved.policySha256,
    cmsSha256: pkg.cmsSha256, sbomSha256: pkg.sbomSha256,
    ...(calibrationArchive && { archiveStem, packageVersion: calibrationArchive[2] }),
    ...(standardIisVersion && { archiveStem, inventorySha256: pkg.inventorySha256 }) };
}

function readGitHubMetadata(apiPath, invoke = execFileSync) {
  const args = ["api", "--hostname", "github.com", "--method", "GET", "repos/" + REPOSITORY + "/" + apiPath];
  if (apiPath.startsWith("commits/") && SHA.test(apiPath.slice("commits/".length))) {
    // Commit responses include diffs that can exceed the local metadata buffer.
    args.push("--jq", "{sha,commit:{verification:{verified:.commit.verification.verified}}}");
  }
  try {
    return JSON.parse(invoke("gh", args,
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 15000, maxBuffer: 256 * 1024 }));
  } catch {
    throw new Error("GitHub metadata could not be independently verified");
  }
}

function main(args) {
  if (args[0] === "--public-calibration-custody") {
    assert.equal(args.length, 3, "Expected --public-calibration-custody <receipt> <approved-sha256>");
    const { bytes } = measureRegularFile(args[1], RECEIPT_LIMIT, true);
    process.stdout.write(publicCalibrationCustodyBase64(bytes, args[2]) + "\n");
    return;
  }
  if (args[0] === "--staged") {
    assert.equal(args.length, 7,
      "Expected --staged <custody-receipt> <approved-receipt-sha256> <package-receipt> <launcher-receipt> <package-stage> <launcher-exe>");
    const [, file, receiptSha256, packageReceiptPath, launcherReceiptPath, packageStage, launcherPath] = args;
    const { bytes } = measureRegularFile(file, RECEIPT_LIMIT, true);
    const result = verifyStagedMedia(bytes, { receiptSha256, packageReceiptPath, launcherReceiptPath, packageStage, launcherPath });
    process.stdout.write(JSON.stringify(result) + "\n");
    return;
  }
  assert.ok(args.length === 4 || args.length === 5,
    "Expected custody receipt path, approved receipt SHA-256, signed candidate SHA, reviewed package workflow SHA and optional reviewed launcher workflow SHA");
  const [file, receiptSha256, expectedSource, expectedWorkflow, expectedLauncherWorkflow] = args;
  const { bytes } = measureRegularFile(file, RECEIPT_LIMIT, true);
  const result = verifyMediaPreflight(bytes, {
    receiptSha256, expectedSource, expectedWorkflow, expectedLauncherWorkflow, read: readGitHubMetadata,
  });
  process.stdout.write(JSON.stringify(result) + "\n");
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) { process.stderr.write("Named Store media preflight refused: " + error.message.split("\n")[0] + "\n"); process.exitCode = 1; }
}
module.exports = { PROTECTED_PACKAGE, readGitHubMetadata, publicCalibrationCustodyBase64, verifyMediaPreflight, verifyStagedMedia,
  measureRegularFile, parseApprovedReceipt, readOfficialReceipt };
