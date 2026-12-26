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
