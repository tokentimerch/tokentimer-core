"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const index = require("./iis-provenance.json");

const root = path.resolve(__dirname, "../../..");
const read = file => fs.readFileSync(path.join(root, file), "utf8");

test("the IIS provenance index agrees with the enforced historical pins", () => {
  const product = index.iisProductMedia;
  const legacy = index.legacyIisMedia;
  const collector = index.pinnedIisCollector;
  const preflight = read("scripts/certops-adcs-store-media-preflight.js");
  const verifier = read("infra/certops-adcs/signed-iis/verify-signed-iis-observer-collector.cjs");
  const workflow = read(".github/workflows/windows-store-collector-signing.yml");
  const iisGo = read("packages/agent/reference/verified-extraction/store_installed_media_iis_windows_amd64.go");
  const storeGo = read("packages/agent/reference/verified-extraction/store_installed_media_windows.go");

  for (const value of [product.sourceCommit, product.packageWorkflowCommit, product.archiveSha256,
    product.launcherSha256, product.policySha256, product.publisherLeafSha256, product.publisherIssuerSha256,
    product.packageWorkflowSha256, product.launcherWorkflowSha256, legacy.sourceCommit, legacy.workflowCommit,
    legacy.archiveSha256, legacy.launcherSha256, legacy.policySha256,
    legacy.packageWorkflowSha256, legacy.launcherWorkflowSha256]) assert.ok(preflight.includes(value), value);
  const { signingWorkflowSha256, ...enforcedCollectorPins } = collector;
  assert.match(signingWorkflowSha256, /^[a-f0-9]{64}$/);
  for (const value of Object.values(enforcedCollectorPins)) assert.ok(verifier.includes(value), value);
  for (const value of [product.sourceCommit, product.archiveSha256, product.publisherLeafSha256,
    product.runtimePublisherSha256, product.installerSha256]) assert.ok(iisGo.includes(value), value);
  const candidate = index.candidateCollector;
  const activeUnsigned = collector.archiveSha256 === product.archiveSha256
    ? collector.unsignedPeSha256 : candidate.localUnsignedPeSha256;
  for (const value of [activeUnsigned, product.sourceCommit, product.archiveSha256]) {
    assert.ok(workflow.includes(value), value);
  }
  assert.ok(storeGo.includes(index.adcsStoreReceiptRecovery.sourceCommit));
  assert.equal(product.sourceCommit, index.adcsStoreReceiptRecovery.sourceCommit);
  assert.ok(read("infra/certops-adcs/run-store-adcs-recovery-member.cjs").includes(index.adcsStoreReceiptRecovery.sourceCommit));
  assert.notEqual(product.sourceCommit, legacy.sourceCommit);
  assert.notEqual(product.archiveSha256, legacy.archiveSha256);
  assert.equal(collector.mediaSource, product.sourceCommit);
  if (collector.archiveSha256 === product.archiveSha256) {
    assert.equal(collector.productPublisherLeafSha256, product.publisherLeafSha256);
    assert.equal(collector.productPublisherIssuerSha256, product.publisherIssuerSha256);
  }
  assert.match(collector.publisherLeafSha256, /^[a-f0-9]{64}$/);
  assert.match(collector.publisherIssuerSha256, /^[a-f0-9]{64}$/);
  assert.notEqual(collector.signingWorkflowCommit, product.sourceCommit);
});

test("a local candidate measurement cannot become the protected signer pin", () => {
  const candidate = index.candidateCollector;
  const pinned = index.pinnedIisCollector;
  assert.notEqual(candidate.reviewBaseCommit, pinned.signingWorkflowCommit);
  if (pinned.archiveSha256 === index.iisProductMedia.archiveSha256) {
    assert.equal(pinned.unsignedPeSha256, candidate.localUnsignedPeSha256);
  }
  assert.notEqual(candidate.localUnsignedPeSha256, pinned.binarySha256);
  assert.notEqual(candidate.localUnsignedPeSha256, pinned.buildSha256);
  assert.match(candidate.status, /Not independently reviewed, signed, published or admitted/);
  assert.match(read("infra/certops-adcs/signed-iis/verify-signed-iis-observer-collector.cjs"), /nativeAdmission: false/);
});

test("signing profile and Store collector observations do not claim admission", () => {
  const profile = index.signingProfileObservation;
  const store = index.candidateStoreCollector;
  assert.match(profile.workflowCommit, /^[a-f0-9]{40}$/);
  assert.match(profile.profileEku, /^1\.3\.6\.1\.4\.1\.311\.97\.(?:\d+\.){2,}\d+$/);
  assert.equal(profile.codeSigningEku, "1.3.6.1.5.5.7.3.3");
  assert.match(profile.status, /not proof/);
  assert.equal(store.sourceCommit, index.candidateCollector.sourceCommit);
  assert.equal(store.toolchain, index.candidateCollector.toolchain);
  assert.equal(store.buildTags, "reviewedrecoveryexperiment");
  assert.match(store.localUnsignedPeSha256, /^[a-f0-9]{64}$/);
  assert.match(store.status, /Not independently reviewed, signed, published or admitted/);
});
