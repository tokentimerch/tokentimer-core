"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { createRequire } = require("node:module");
const { after, before, describe, it } = require("node:test");
const supertest = require("supertest");

Object.assign(process.env, { TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" });
const { createViewerWorkspace, pool } = require("./fixtures/certops-viewer-workspace");
const { requireAuth } = require("../../apps/api/middleware/auth");
const { loadWorkspace, requireWorkspaceMembership } = require("../../apps/api/services/rbac");
const { createAutomationToken } = require("../../apps/api/services/automationTokens");

const express = createRequire(require.resolve("../../apps/api/package.json"))("express");
const routers = ["workspaces", "certops", "certops-enrollments", "automation-tokens", "automation-renewals"].map((name) => require(`../../apps/api/routes/${name}`));
const MISSING = "00000000-0000-4000-8000-000000000000";
const namesIn = (response) => [...new Set(response.text.match(/zz-[a-z0-9-]+/g) || [])].sort();

describe("CertOps details by workspace role", () => {
  let app;
  let world;
  const read = (user, path) => supertest(app).get(path).query({ workspace_id: world.workspaceId })
    .set("X-Test-Session", String(world[user]));
  const certops = (user, path) => read(user, `/api/v1/workspaces/${world.workspaceId}/certops/${path}`);
  // Every read route of these routers, so that a new route is covered too.
  const readPaths = () => {
    const ids = { id: world.workspaceId, workspaceId: world.workspaceId, certId: world.certificateId, identityId: world.identityId,
      agentId: world.agentRowId, managedCertificateId: world.certificateId };
    const paths = routers.flatMap((router) => router.stack)
      .filter((layer) => layer.route?.methods.get)
      .flatMap((layer) => layer.route.path);
    return paths.flatMap((path) => [world.failedJobId, world.waitingJobId].map((jobId) =>
      path.replace(/:(\w+)/g, (_match, key) => ({ ...ids, jobId })[key] || MISSING)))
      .filter((path, index, all) => all.indexOf(path) === index);
  };

  before(async () => {
    world = await createViewerWorkspace();
    app = express();
    app.use((req, _res, next) => {
      req.user = { id: Number(req.get("X-Test-Session")), auth_method: "local" };
      req.isAuthenticated = () => true;
      next();
    });
    app.use("/api/v1/workspaces/:id", requireAuth, loadWorkspace, requireWorkspaceMembership);
    routers.forEach((router) => app.use(router));
  });
  after(() => pool.end());

  it("returns no agent, server or location name to a viewer on any read route", async () => {
    const readable = [];
    for (const path of readPaths()) {
      const response = await read("viewer", path);
      assert.ok(response.status < 500, `${path} answered ${response.status}`);
      assert.deepEqual(namesIn(response), [], path);
      if (response.status === 200) readable.push(path);
    }
    for (const end of ["/audit", "/jobs", "/log", "/evidence", "/certificates", "/certificate-identities", "/instances", "/targets"]) {
      assert.ok(readable.some((path) => path.endsWith(end)), `a viewer still reads ${end}`);
    }
  });

  it("keeps the names for managers and admins, without a marker", async () => {
    for (const user of ["manager", "owner"]) {
      for (const [path, name] of [
        ["jobs", "zz-error-text"], [`jobs/${world.failedJobId}`, "zz-cert-path"],
        [`jobs/${world.failedJobId}/log`, "zz-executor-text"], [`jobs/${world.failedJobId}/evidence`, "zz-summary"],
        ["certificates", "zz-uncovered-host"], [`certificates/${world.certificateId}`, "zz-agent-name"],
        [`certificates/${world.certificateId}/instances`, "zz-agent-host"], ["instances", "zz-target-name"],
        ["targets", "zz-target-url"], ["certificate-identities", "zz-deployment"],
      ]) {
        const response = await certops(user, path).expect(200);
        assert.ok(namesIn(response).includes(name), `${user} reads ${name} on ${path}`);
        assert.doesNotMatch(response.text, /topologyRedacted/, `${user} on ${path}`);
      }
      const audit = await read(user, "/api/v1/audit").expect(200);
      assert.ok(namesIn(audit).includes("zz-agent-host"));
      assert.doesNotMatch(audit.text, /topologyRedacted/);
    }
  });

  it("lets a viewer follow a failed job by its code, steps and people's messages", async () => {
    const { job } = (await certops("viewer", `jobs/${world.failedJobId}`).expect(200)).body;
    assert.equal(job.status, "failed");
    assert.equal(job.errorCode, "AGENT_RESULT_FAILED");
    assert.equal(job.errorMessage, null);
    assert.equal(job.topologyRedacted, true);
    assert.deepEqual(job.payload, {
      action: "renew", keyMode: "agent-local", sans: ["app.example.com"], keyAlgorithm: "ecdsa",
      target: { type: "windows-iis" }, deploymentTargets: [{ type: "nginx" }, { type: "domain" }],
    });
    assert.deepEqual(job.resultMetadata, { outcome: "installed", keyRotated: true });

    const { items } = (await certops("viewer", `jobs/${world.failedJobId}/log`).expect(200)).body;
    const entry = (type) => items.find((item) => item.eventType === type);
    assert.equal(entry("approval.granted").message, "Approved for tonight");
    assert.equal(entry("approval.granted").metadata.topologyRedacted, undefined);
    assert.equal(entry("job.progress").message, null);
    assert.deepEqual(entry("job.progress").metadata, { attempt: 2, topologyRedacted: true });
    assert.equal(entry("job.failed").message, null);
    assert.deepEqual(entry("job.failed").metadata,
      { errorCode: "AGENT_RESULT_FAILED", outcome: "installed", topologyRedacted: true });

    const evidence = (await certops("viewer", `jobs/${world.failedJobId}/evidence`).expect(200)).body.items[0];
    assert.equal(evidence.evidenceType, "validation.failed");
    assert.deepEqual(evidence.metadata, { step: "verify", exitCode: 1, fingerprintSha256: world.fingerprint,
      observedRevocationVerdict: "good", topologyRedacted: true });
  });

  it("explains a waiting job to a viewer without its stored error text", async () => {
    const { items } = (await certops("viewer", "jobs").expect(200)).body;
    const waiting = items.find((item) => item.id === world.waitingJobId);
    assert.equal(waiting.pendingReason.code, "iis_store_ownership_changed");
    assert.match(waiting.pendingReason.message, /^The assigned agent cannot currently claim/);
  });

  it("shows a viewer where a certificate stands, not on which server", async () => {
    const { certificate } = (await certops("viewer", `certificates/${world.certificateId}`).expect(200)).body;
    assert.equal(certificate.commonName, "app.example.com");
    assert.equal(certificate.observedRevocation.verdict, "good");
    assert.equal(certificate.observedRevocation.detail, null);
    assert.equal(certificate.sourceRef, null);
    assert.equal(certificate.topologyRedacted, true);
    assert.equal(certificate.renewalPathState, "healthy");
    assert.deepEqual(certificate.dependencies.map(({ agentName, hostname, online }) => ({ agentName, hostname, online })),
      [{ agentName: null, hostname: null, online: true }]);

    const list = (await certops("viewer", "certificates").expect(200)).body.items;
    const uncovered = list.find((item) => item.id === world.uncoveredCertificateId);
    assert.equal(uncovered.renewalPathReason, "no_execution_target");
    assert.equal(uncovered.renewalPathSummary,
      "No registered agent currently declares support for this certificate's deployment target.");

    const [instance] = (await certops("viewer", `certificates/${world.certificateId}/instances`).expect(200)).body.items;
    assert.equal(instance.locationKind, "filesystem");
    assert.equal(instance.status, "active");
    assert.equal(instance.agent.livenessState, "live");
    assert.equal(instance.agent.name, null);
    assert.equal(instance.target.targetType, "agent-host");
    assert.equal(instance.topologyRedacted, true);

    const [target] = (await certops("viewer", "targets").expect(200)).body.items;
    assert.equal(target.targetType, "agent-host");
    assert.equal(target.name, null);
    assert.equal(target.topologyRedacted, true);
  });

  it("keeps what happened in the audit feed of a viewer", async () => {
    const { items } = (await read("viewer", "/api/v1/audit").expect(200)).body;
    const metadata = (action) => items.find((item) => item.action === action).metadata;
    assert.deepEqual(metadata("CERTOPS_AGENT_RETIRED"), { reason: "Server replaced", force: false, topologyRedacted: true });
    assert.deepEqual(metadata("CERTOPS_AGENT_REGISTERED"), { agentVersion: "1.0.0", topologyRedacted: true });
    assert.equal(metadata("CERTOPS_JOB_FAILED").errorCode, "AGENT_RESULT_FAILED");
    assert.equal(metadata("CERTOPS_CERTIFICATE_ISSUED").commonName, "app.example.com");
  });

  it("shows a viewer the renewal an automation token asked for, without names", async () => {
    const { plaintextToken } = await createAutomationToken({ workspaceId: world.workspaceId, userId: world.manager,
      options: { name: "CI renewals", scopes: ["renew"], days: 1, track: false } });
    const machine = express().use(express.json(), require("../../apps/api/routes/automation-renewals"));
    const base = `/api/v1/workspaces/${world.workspaceId}/automation-renewals`;
    const send = async (path, body) => (await supertest(machine).post(`${base}/${path}`)
      .set("Authorization", `Bearer ${plaintextToken}`).send(body).expect(201)).body;
    const plan = await send("preview", { identityId: world.identityId });
    const request = await send("requests", { planId: plan.planId, planHash: plan.planHash, requestId: randomUUID() });
    await read("viewer", `${base}/requests/${request.requestRecordId}`).expect(401);

    const response = await read("viewer", "/api/v1/audit").expect(200);
    assert.deepEqual(namesIn(response), []);
    const rows = response.body.items.filter((item) => item.action.startsWith("AUTOMATION_"));
    assert.deepEqual(rows.map((row) => row.action).sort(),
      ["AUTOMATION_RENEWAL_PREVIEWED", "AUTOMATION_RENEWAL_REQUESTED", "AUTOMATION_TOKEN_CREATED"]);
    assert.equal(rows.find((row) => row.action === "AUTOMATION_RENEWAL_REQUESTED").metadata.job_id, request.jobId);
    assert.ok(namesIn(await certops("manager", `jobs/${request.jobId}`).expect(200)).length > 0);
    const job = await certops("viewer", `jobs/${request.jobId}`).expect(200);
    assert.deepEqual(namesIn(job), []);
    assert.equal(job.body.job.topologyRedacted, true);
  });
});
