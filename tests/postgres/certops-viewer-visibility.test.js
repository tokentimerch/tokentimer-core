"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { after, before, describe, it } = require("node:test");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");
const supertest = require("supertest");

Object.assign(process.env, { TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" });
const { createViewerWorkspace, pool } = require("./fixtures/certops-viewer-workspace");
const { requireAuth } = require("../../apps/api/middleware/auth");
const { loadWorkspace, requireWorkspaceMembership } = require("../../apps/api/services/rbac");
const { createAutomationToken } = require("../../apps/api/services/automationTokens");
const { bindAuthenticatedAgent } = require("../../apps/api/services/certops/agentCredentialFence");
const { persistAgentDiscoveryEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");

const apiRequire = createRequire(require.resolve("../../apps/api/package.json"));
const express = apiRequire("express");
const yaml = createRequire(apiRequire.resolve("swagger-jsdoc"))("yaml");
const spec = yaml.parse(readFileSync(require.resolve("../../packages/contracts/openapi/openapi.yaml"), "utf8"));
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

  it("uses the same role for job search, row count and pagination", async () => {
    for (const user of ["viewer", "manager", "owner"]) {
      for (const q of ["zz-agent-id", "zz-agent-host", "zz-agent-name", "zz-cert-path", "app.example.com", world.fingerprint]) {
        const { items, pagination } = (await certops(user, "jobs")
          .query({ q, limit: 1, canReadTopology: "true" }).expect(200)).body;
        const total = user === "viewer" && q.startsWith("zz-") ? 0 : 2;
        assert.equal(pagination.total, total, `${user} searching for ${q}`);
        assert.equal(items.length, Math.min(1, total));
        if (user === "viewer") assert.doesNotMatch(JSON.stringify(items), /zz-/);
      }
    }
  });

  it("marks identity rows and details when references are hidden", async () => {
    const list = (await certops("viewer", "certificate-identities").expect(200)).body;
    assert.equal(list.items.find((row) => row.identityId === world.identityId).topologyRedacted, true);
    const detail = (await certops("viewer", `certificate-identities/${world.identityId}`).expect(200)).body;
    assert.equal(detail.certificate.topologyRedacted, true);
  });

  for (const path of ["jobs", "jobs/{jobId}", "targets"]) {
    it(`matches the OpenAPI response for ${path} for both workspace roles`, async () => {
      const route = spec.paths[`/api/v1/workspaces/{id}/certops/${path}`].get;
      const schema = route.responses[200].content["application/json"].schema;
      const ajv = new Ajv({ allErrors: true, strict: false });
      addFormats(ajv);
      const validate = ajv.compile({ components: spec.components, ...schema });
      for (const user of ["viewer", "manager"]) {
        const { body } = await certops(user, path.replace("{jobId}", world.failedJobId)).expect(200);
        assert.ok(validate(body), `${user} ${JSON.stringify(validate.errors)}`);
      }
    });
  }

  it("orders certificates by values that the caller can see", async () => {
    const ids = [randomUUID(), randomUUID()].sort();
    for (const [index, id] of ids.entries()) {
      await pool.query(
        `INSERT INTO managed_certificates(id, workspace_id, status, source, key_mode, key_reference, source_ref, not_after)
         VALUES ($1, $2, 'active', 'manual', 'external-unknown', $3, $3, NOW() + INTERVAL '30 days')`,
        [id, world.workspaceId, index ? "zz-first" : "zz-last"],
      );
    }
    for (const sort of ["keyLocality", "certificate"]) {
      for (const user of ["viewer", "manager"]) {
        const { items } = (await certops(user, "certificates")
          .query({ sort, direction: "asc", canReadTopology: "true" }).expect(200)).body;
        const order = items.map((item) => item.id).filter((id) => ids.includes(id));
        assert.deepEqual(order, user === "viewer" ? ids : [...ids].reverse(), `${user} ${sort}`);
      }
    }
  });

  it("shows a viewer the renewal an automation token asked for, without names", async () => {
    const { plaintextToken } = await createAutomationToken({ workspaceId: world.workspaceId, userId: world.manager,
      options: { name: "CI renewals", scopes: ["renew"], days: 1, track: false } });
    const machine = express().use(express.json(), require("../../apps/api/routes/automation-renewals"));
    const base = `/api/v1/workspaces/${world.workspaceId}/automation-renewals`;
    const send = async (path, body, status = 201) => (await supertest(machine).post(`${base}/${path}`)
      .set("Authorization", `Bearer ${plaintextToken}`).send(body).expect(status)).body;
    const conflict = await send("preview", { identityId: world.identityId }, 409);
    assert.equal(conflict.code, "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS");
    assert.equal(Object.hasOwn(conflict, "jobId"), false);
    // Simulate the end of the owner's pending renewal before requesting a new one.
    const finished = await pool.query(
      "UPDATE certificate_jobs SET status = 'failed', completed_at = NOW() WHERE workspace_id = $1 AND id = $2 AND status = 'pending'",
      [world.workspaceId, world.waitingJobId],
    );
    assert.equal(finished.rowCount, 1);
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

  it("uses public labels on discovery and refreshes only unchanged, generated asset details", async () => {
    const { rows: [row] } = await pool.query("SELECT * FROM certops_agents WHERE id = $1", [world.agentRowId]);
    const agent = bindAuthenticatedAgent({
      id: row.id, agentId: row.agent_id, workspaceId: world.workspaceId,
    }, row.credential_hash);
    const host = "zz-original-host";
    const fingerprint = "b".repeat(64);
    const discover = async (sequence) => {
      const result = await persistAgentDiscoveryEvidenceBatch({
        dbPool: pool, agent, envelope: { sequence }, evidenceItems: [{
          evidenceId: randomUUID(), eventType: "certificate.observed",
          observedAt: new Date().toISOString(), fingerprintSha256: fingerprint,
          metadata: [
            { name: "targetHost", value: host }, { name: "filePath", value: "/zz-path/root.pem" },
            { name: "subject", value: "C=CH, O=Example Trust" },
            { name: "notAfter", value: "2038-01-01T00:00:00.000Z" },
          ],
        }],
      });
      return result.items[0].managedCertificateId;
    };
    const id = await discover(1);
    const readLabels = async () => (await pool.query(
      `SELECT mc.common_name, i.id AS identity_id, i.common_name AS identity_label, t.id AS token_id,
              t.name, t.domains, t.location, t.notes
       FROM managed_certificates mc JOIN tokens t ON t.id = mc.token_id AND t.workspace_id = mc.workspace_id
       JOIN certops_certificate_identities i ON i.workspace_id = mc.workspace_id AND i.fingerprint_sha256 = mc.fingerprint_sha256
       WHERE mc.workspace_id = $1 AND mc.id = $2`, [world.workspaceId, id],
    )).rows[0];
    const first = await readLabels();
    assert.equal(first.name, "Example Trust");
    assert.doesNotMatch(JSON.stringify(first), /zz-/);
    const seedOldLabels = async (name) => {
      await pool.query("UPDATE managed_certificates SET common_name = $1, name = $1 WHERE id = $2", [host, id]);
      await pool.query("UPDATE certops_certificate_identities SET common_name = $1 WHERE workspace_id = $2 AND fingerprint_sha256 = $3",
        [host, world.workspaceId, fingerprint]);
      await pool.query(
        `UPDATE certops_identity_detail_history
            SET certificate_details = jsonb_set(certificate_details, '{commonName}', to_jsonb($1::text))
          WHERE workspace_id = $2 AND identity_id = $3`,
        [host, world.workspaceId, first.identity_id],
      );
      await pool.query(
        "UPDATE tokens SET name = $1, domains = ARRAY[$2::text], location = $2, notes = $3 WHERE id = $4",
        [name, host, `${first.notes} Domains: ${host}.`, first.token_id],
      );
    };
    await seedOldLabels(host);
    assert.equal(await discover(2), id);
    assert.deepEqual(await readLabels(), first);
    const path = `certificate-identities/${first.identity_id}`;
    const detail = (await certops("viewer", path).expect(200)).body.certificate;
    assert.equal(detail.certificateSnapshot.commonName, first.name);
    assert.doesNotMatch(JSON.stringify(detail), /zz-/);
    const history = (await certops("manager", path).expect(200)).body.certificate;
    assert.equal(history.certificateSnapshot.commonName, host);
    await seedOldLabels("Operator label");
    assert.equal(await discover(3), id);
    assert.equal((await readLabels()).name, "Operator label");
  });
});
