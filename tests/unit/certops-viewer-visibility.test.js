"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const viewer = require("../../apps/api/services/certops/viewerVisibility");

describe("CertOps viewer visibility", () => {
  it("hides a field nobody listed, at any depth, and leaves the source alone", () => {
    const job = { status: "running", errorMessage: null, resultMetadata: {},
      payload: { action: "renew", unlisted: "value", target: { type: "nginx", unlisted: { host: "web-01" } } } };
    const before = structuredClone(job);
    const seen = viewer.jobForViewer(job);
    assert.deepEqual(seen.payload, { action: "renew", target: { type: "nginx" } });
    assert.equal(seen.topologyRedacted, true);
    assert.deepEqual(job, before);
  });

  it("refuses free text in a field that holds a code", () => {
    const metadata = { step: "reload web-01.example.com", outcome: "installed", errorCode: "AGENT_RESULT_FAILED" };
    assert.deepEqual(viewer.evidenceForViewer({ metadata }).metadata,
      { outcome: "installed", errorCode: "AGENT_RESULT_FAILED", topologyRedacted: true });
  });

  it("shows known progress labels and hides arbitrary executor labels", () => {
    const metadata = { step: "verify", stage: "reload" };
    assert.deepEqual(viewer.evidenceForViewer({ metadata }).metadata, metadata);
    const custom = { step: "host-01", stage: "custom-label", attempt: 1 };
    assert.deepEqual(viewer.jobLogEntryForViewer({ metadata: custom }).metadata,
      { attempt: 1, topologyRedacted: true });
  });

  it("marks hidden identity details, including previous locations, without changing the source", () => {
    const base = { sources: [], restartableSources: [], locations: [] };
    assert.equal(viewer.identityForViewer(base).topologyRedacted, undefined);
    for (const fields of [
      { keyReference: "private" },
      { sources: [{ sourceRef: "private" }] },
      { restartableSources: [{ sourceRef: "private" }] },
      { locations: [{ targetHostname: "private" }] },
      { locations: [{ previousObservations: [{ deploymentReference: "private" }] }] },
      { dependencies: [{ agentName: "private" }] },
      { observedRevocation: { detail: "private" } },
    ]) {
      const identity = { ...base, ...fields };
      const before = structuredClone(identity);
      const visible = viewer.identityForViewer(identity);
      assert.equal(visible.topologyRedacted, true, JSON.stringify(fields));
      assert.doesNotMatch(JSON.stringify(visible), /private/);
      assert.deepEqual(identity, before);
    }
  });

  it("uses the current public name when the matching observation is outside the returned locations", () => {
    const fp = "a".repeat(64);
    const historical = {
      commonName: "Earlier discovery label", fingerprintSha256: fp,
      subject: String.raw`O=Acme\, Incorporated`, subjectAltNames: [],
    };
    const identity = {
      commonName: "Acme, Incorporated", fingerprintSha256: fp, sources: [],
      locations: Array.from({ length: 20 }, (_, index) => ({
        source: "agent_filesystem", targetHostname: "fixture-" + index + ".example.test",
      })),
      certificateSnapshot: historical,
    };
    const visible = viewer.identityForViewer(identity);
    assert.equal(visible.certificateSnapshot.commonName, identity.commonName);
    assert.equal(historical.commonName, "Earlier discovery label");
    const manager = viewer.forRole({ authz: { workspaceRole: "workspace_manager" } }, identity, viewer.identityForViewer);
    assert.equal(manager.certificateSnapshot, historical);
    for (const override of [
      { fingerprintSha256: "b".repeat(64) },
      { fingerprintSha256: null },
      { subjectAltNames: ["present.example.test"] },
    ]) {
      const snapshot = { ...historical, ...override };
      assert.deepEqual(viewer.identityForViewer({ ...identity, certificateSnapshot: snapshot }).certificateSnapshot, snapshot);
    }
  });

  it("shows the deployment stages reported in the agent's file workflow", () => {
    for (const step of ["backup", "permissions", "read-existing", "read-key", "realpath", "realpath-policy"]) {
      assert.deepEqual(viewer.jobLogEntryForViewer({ metadata: { step } }).metadata, { step });
    }
  });

  it("keeps a certificate's own historic name when it also matches a host", () => {
    const identity = {
      commonName: "New label", fingerprintSha256: "b".repeat(64), sources: [],
      locations: [{ source: "agent_filesystem", targetHostname: "old.example.test" }],
      certificateSnapshot: { commonName: "old.example.test", fingerprintSha256: "b".repeat(64),
        subject: "CN=old.example.test" },
    };
    assert.deepEqual(viewer.identityForViewer(identity).certificateSnapshot, identity.certificateSnapshot);
  });

  it("removes all supported location keys from audit rows and nested changes", () => {
    const fields = [
      "agentId", "agentName", "binding", "bindingAddress", "boundAddress", "caConfig", "caEndpoint",
      "certPath", "certificateName", "clusterId", "commandRef", "declaredCommandProfileNames",
      "declaredTargetSelectors", "deployedCertPath", "deploymentReference", "detail", "dnsProvider",
      "dnsZone", "errorMessage", "filePath", "host", "hostname", "issuerRef", "keyLocality", "keyPath",
      "keyReference", "materialStoreRef", "namespace", "port", "previousBindingAddress", "reference",
      "secretName", "site", "sniHost", "sourceRef", "store", "targetHost", "windowsBindingPort",
      "windowsBindingSite", "windowsBindingSniHost", "windowsStore", "requestClusterId", "allowedCaConfigs",
    ];
    for (const key of fields) {
      const row = { [key]: "private", status: "done" };
      assert.deepEqual(viewer.auditMetadataForViewer({ ...row, changes: [row] }),
        { status: "done", changes: [{ status: "done" }], topologyRedacted: true }, key);
    }
  });

  it("shows why a revocation check has no result, without its address", () => {
    const shown = { observedRevocationVerdict: "unknown", observedRevocationReason: "responder_unreachable" };
    assert.deepEqual(viewer.evidenceForViewer({ metadata: shown }).metadata, shown);
    const metadata = { ...shown, observedRevocationDetail: "ocsp.corp.example refused", observedRevocationEndpoint1: '{"u":"http://ocsp.corp.example"}' };
    assert.deepEqual(viewer.evidenceForViewer({ metadata }).metadata, { ...shown, topologyRedacted: true });
  });

  const revocation = { certificateSha256: "aa".repeat(32), issuerSha256: "bb".repeat(32), reason: 4 };
  const revocationJob = { status: "failed", errorCode: "CA_REJECTED", errorMessage: "ca01.example.com refused",
    resultMetadata: { issuerRevocationSubmissionOutcome: "ca_rejected" },
    payload: { mode: "real", issuerRevocationReceiptJobId: "job-1", issuerRevocation: { ...revocation, agentId: "web-01",
      accountUri: "https://ca01.example.com/acct/1", directoryUrl: "https://ca01.example.com/directory", unlisted: "value" } } };

  it("shows a viewer which certificate a revocation is for, its state and its error code", () => {
    const seen = viewer.forRole({ authz: { workspaceRole: "viewer" } }, revocationJob, viewer.jobForViewer);
    assert.deepEqual(seen, { status: "failed", errorCode: "CA_REJECTED", errorMessage: null,
      resultMetadata: { issuerRevocationSubmissionOutcome: "ca_rejected" },
      payload: { mode: "real", issuerRevocation: revocation }, topologyRedacted: true });
  });

  it("shows a manager the whole revocation", () => {
    assert.equal(viewer.forRole({ authz: { workspaceRole: "workspace_manager" } }, revocationJob, viewer.jobForViewer), revocationJob);
  });

  it("adds no marker when nothing was hidden", () => {
    const entry = { message: "Agent reported result: succeeded", metadata: { attempt: 1, groups: [{ id: "g1", name: "On call" }] } };
    assert.deepEqual(viewer.jobLogEntryForViewer(entry), entry);
    const job = { status: "pending", errorMessage: null, payload: { action: "renew" }, resultMetadata: {}, claimedByControllerClusterId: null };
    assert.equal("topologyRedacted" in viewer.jobForViewer(job), false);
    const metadata = { operation: "renew" };
    assert.equal(viewer.auditMetadataForViewer(metadata), metadata);
  });

  it("filters for viewers only", () => {
    const records = [{ name: "web-01" }];
    const hide = () => ({ name: null });
    assert.deepEqual(viewer.forRole({ authz: { workspaceRole: "viewer" } }, records, hide), [{ name: null }]);
    assert.deepEqual(viewer.forRole({}, records, hide), [{ name: null }]);
    for (const workspaceRole of ["workspace_manager", "admin"]) {
      assert.equal(viewer.forRole({ authz: { workspaceRole } }, records, hide), records);
    }
    assert.equal(viewer.forRole({ isWorkerCall: true }, records, hide), records);
  });

  it("removes nested location fields from an audit row", () => {
    assert.deepEqual(
      viewer.auditMetadataForViewer({ jobId: "job-1", receipts: [{ agentId: "web-01", state: "done" }], webroot: "/srv" }, ["webroot"]),
      { jobId: "job-1", receipts: [{ state: "done" }], topologyRedacted: true },
    );
    assert.deepEqual(
      viewer.auditMetadataForViewer({
        reason: "cluster_mismatch", requestClusterId: "eu-prod", tokenClusterId: "eu-staging",
        issuerRef: { kind: "ClusterIssuer", name: "corp-ca" },
        updated: { keyCustody: "vault", keyLocality: "host:web-01", allowedCaConfigs: ["ca01\\Corp CA"] },
      }),
      { reason: "cluster_mismatch", updated: { keyCustody: "vault" }, topologyRedacted: true },
    );
  });
});
