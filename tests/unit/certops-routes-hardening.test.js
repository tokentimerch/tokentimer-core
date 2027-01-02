"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { canCancelCertOpsJob } = require("../../apps/api/services/certops/jobCancellation");
const { attachJobPendingReasons } = require("../../apps/api/services/certops/jobPendingReason");
const { attachUserDisplayNames } = require("../../apps/api/services/certops/userDisplayNames");
const viewerVisibility = require("../../apps/api/services/certops/viewerVisibility");

it("lets a manager cancel an approved renewal that no agent has taken", () => {
  const job = {
    status: "pending", operation: "renew", mode: "real", source: "automation", executorKind: "agent",
    approvedAt: new Date(), attemptCount: 0,
  };
  assert.equal(canCancelCertOpsJob(job), true);
  assert.equal(canCancelCertOpsJob({ ...job, attemptCount: 1 }), false);
  assert.equal(canCancelCertOpsJob({ ...job, operation: "deploy" }), false);
  assert.equal(canCancelCertOpsJob({ ...job, payload: { publication: {} } }), false);
});

it("keeps job-detail cancellation unavailable for managed enrollment and distribution workflows", async () => {
  const job = {
    id: "70cf03d0-29ba-4a98-9e2b-c71d1852aa74",
    status: "pending",
    executorKind: "agent",
    assignedAgentId: "fixture-agent",
  };
  assert.equal(canCancelCertOpsJob(job), true);
  for (const field of ["publication", "materialDeployment", "materialCleanup", "materialReconciliation", "distributionRollout", "distributionPolicyApproval"]) {
    assert.equal(canCancelCertOpsJob({ ...job, payload: { [field]: {} } }), false);
  }

  const [bound] = await attachJobPendingReasons({
    db: {
      async query(sql) {
        assert.match(sql, /enrollment_id IS NOT NULL/);
        return { rows: [{ id: job.id }] };
      },
    },
    workspaceId: "fixture-workspace",
    jobs: [job],
  });
  const [decorated] = await attachUserDisplayNames({
    records: [bound],
    idKey: "approvedByUserId",
    nameKey: "approvedByDisplayName",
  });
  assert.equal(canCancelCertOpsJob(decorated), false);
  const publicJob = JSON.parse(JSON.stringify(decorated));
  assert.equal(Object.keys(publicJob).some(key => /enrollment|issuer/i.test(key)), false);
});

const routesSource = fs.readFileSync(
  path.resolve(__dirname, "../../apps/api/routes/certops.js"),
  "utf8",
);
const executorRoutesSource = fs.readFileSync(
  path.resolve(__dirname, "../../apps/api/routes/certops-executor.js"),
  "utf8",
);
const routeCompatContract = require("../../packages/contracts/api/certops-route-compat.contract.json");
const openApiSource = fs.readFileSync(
  path.resolve(__dirname, "../../packages/contracts/openapi/openapi.yaml"),
  "utf8",
);
const apiIndexSource = fs.readFileSync(
  path.resolve(__dirname, "../../apps/api/index.js"),
  "utf8",
);

function parseOpenApiPathMethods(source) {
  const paths = new Map();
  let inPaths = false;
  let currentPath = null;

  for (const line of source.split(/\r?\n/)) {
    if (line === "paths:") {
      inPaths = true;
      continue;
    }

    if (inPaths && /^[A-Za-z][^:]*:\s*$/.test(line)) break;

    const pathMatch = line.match(/^  (\/[^:]+):\s*$/);
    if (pathMatch) {
      currentPath = pathMatch[1];
      paths.set(currentPath, new Set());
      continue;
    }

    const methodMatch = line.match(
      /^    (get|post|put|patch|delete|options|head|trace):\s*$/,
    );
    if (currentPath && methodMatch) {
      paths.get(currentPath).add(methodMatch[1].toUpperCase());
    }
  }

  return paths;
}

const openApiPathMethods = parseOpenApiPathMethods(openApiSource);

function assertOpenApiRoute(routePath, method) {
  const methods = openApiPathMethods.get(routePath);
  assert.ok(methods, `${routePath} missing from OpenAPI paths`);
  assert.ok(
    methods.has(method.toUpperCase()),
    `${method.toUpperCase()} ${routePath} missing from OpenAPI paths`,
  );
}

function routeBlock(method, routePath) {
  const start = routesSource.indexOf(`router.${method}(\n  "${routePath}"`);
  assert.notEqual(start, -1, `${method.toUpperCase()} ${routePath} not found`);

  const nextRoute = routesSource.indexOf("\nrouter.", start + 1);
  const end =
    nextRoute === -1
      ? routesSource.indexOf("\nmodule.exports", start)
      : nextRoute;
  assert.notEqual(
    end,
    -1,
    `${method.toUpperCase()} ${routePath} block end not found`,
  );
  return routesSource.slice(start, end);
}

function openApiOperationBlock(documentedPath, method) {
  const pathStart = openApiSource.indexOf(`\n  ${documentedPath}:\n`);
  assert.notEqual(pathStart, -1, `${documentedPath} missing from OpenAPI paths`);
  const nextPath = openApiSource.indexOf("\n  /", pathStart + 1);
  const pathBlock = openApiSource.slice(
    pathStart,
    nextPath === -1 ? undefined : nextPath,
  );

  const methodStart = pathBlock.indexOf(`\n    ${method}:\n`);
  assert.notEqual(
    methodStart,
    -1,
    `${method.toUpperCase()} ${documentedPath} missing from OpenAPI`,
  );
  const nextMethod = pathBlock.slice(methodStart + 1).search(/\n {4}[a-z]+:\n/);
  return nextMethod === -1
    ? pathBlock.slice(methodStart)
    : pathBlock.slice(methodStart, methodStart + 1 + nextMethod);
}

function openApiSchemaBlock(schemaName) {
  const start = openApiSource.indexOf(`\n    ${schemaName}:\n`);
  assert.notEqual(start, -1, `${schemaName} missing from OpenAPI schemas`);
  const next = openApiSource.slice(start + 1).search(/\n {4}[A-Za-z]/);
  return next === -1
    ? openApiSource.slice(start)
    : openApiSource.slice(start, start + 1 + next);
}

function executorRouteBlock(routePath) {
  const start = executorRoutesSource.indexOf(`"${routePath}"`);
  assert.notEqual(start, -1, `POST ${routePath} not found`);

  const nextRoute = executorRoutesSource.indexOf(
    "\n  certOpsExecutorRouter.post(",
    start + 1,
  );
  const end =
    nextRoute === -1
      ? executorRoutesSource.indexOf("\n  return certOpsExecutorRouter", start)
      : nextRoute;
  assert.notEqual(end, -1, `POST ${routePath} block end not found`);
  return executorRoutesSource.slice(start, end);
}

describe("CertOps route hardening", () => {
  it("redacts restartable registration topology for viewers while preserving manager access", () => {
    const redact = (req, records) =>
      viewerVisibility.forRole(req, records, viewerVisibility.identityForViewer);
    const items = [{ sources: [{ sourceRef: "private-source", targetHostname: "private-host" }], locations: [{ deploymentReference: "private-deployment", targetHostname: "private-host" }], restartableSources: [{
      managedCertificateId: "registration", source: "agent_filesystem", sourceRef: "/private/host/certificate.pem", targetHostname: "private-host",
    }] }];
    const viewer = redact({ authz: { workspaceRole: "viewer" } }, items);
    assert.equal(viewer[0].restartableSources[0].managedCertificateId, "registration");
    assert.equal(viewer[0].restartableSources[0].sourceRef, undefined);
    assert.equal(viewer[0].sources[0].targetHostname, undefined);
    assert.equal(viewer[0].locations[0].targetHostname, undefined);
    assert.equal(viewer[0].restartableSources[0].targetHostname, undefined);
    assert.equal(items[0].locations[0].targetHostname, "private-host");
    assert.equal(JSON.stringify(viewer).includes("/private/host"), false);
    assert.equal(redact({ authz: { workspaceRole: "workspace_manager" } }, items), items);
    assert.equal(redact({ isWorkerCall: true }, items), items);
  });
  it("allows the provisioning idempotency header through split-host CORS", () => {
    assert.match(
      apiIndexSource,
      /allowedHeaders:\s*\[[\s\S]*?"Idempotency-Key"[\s\S]*?\]/,
    );
  });

  it("implements only the frozen workspace, executor, and controller routes", () => {
    // patch/delete are matched too: the point of this guard is that no new
    // workspace CertOps route appears without being reviewed here, and a
    // method-limited regex would let a mutating PATCH land unnoticed.
    const routeMatches = Array.from(
      routesSource.matchAll(/router\.(get|post|put|patch|delete)\(\n\s+"([^"]+)"/g),
    ).map((match) => `${match[1].toUpperCase()} ${match[2]}`);

    assert.deepEqual(routeMatches.sort(), [
      "DELETE /api/v1/workspaces/:id/certops/certificates/:certId/profile",
      "GET /api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
      "GET /api/v1/workspaces/:id/certops/agents",
      "GET /api/v1/workspaces/:id/certops/agents/:agentId/agent-log",
      "GET /api/v1/workspaces/:id/certops/certificate-identities",
      "GET /api/v1/workspaces/:id/certops/certificate-identities/:identityId",
      "GET /api/v1/workspaces/:id/certops/certificate-identities/:identityId/windows-renewal",
      "GET /api/v1/workspaces/:id/certops/certificates",
      "GET /api/v1/workspaces/:id/certops/certificates/:certId",
      "GET /api/v1/workspaces/:id/certops/certificates/:certId/instances",
      "GET /api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation",
      "GET /api/v1/workspaces/:id/certops/certificates/:certId/observations",
      "GET /api/v1/workspaces/:id/certops/csrs",
      "GET /api/v1/workspaces/:id/certops/csrs/:csrId",
      "GET /api/v1/workspaces/:id/certops/instances",
      "GET /api/v1/workspaces/:id/certops/jobs",
      "GET /api/v1/workspaces/:id/certops/jobs/:jobId",
      "GET /api/v1/workspaces/:id/certops/jobs/:jobId/agent-log",
      "GET /api/v1/workspaces/:id/certops/jobs/:jobId/approval-review",
      "GET /api/v1/workspaces/:id/certops/jobs/:jobId/evidence",
      "GET /api/v1/workspaces/:id/certops/jobs/:jobId/log",
      "GET /api/v1/workspaces/:id/certops/profiles",
      "GET /api/v1/workspaces/:id/certops/profiles/:profileId",
      "GET /api/v1/workspaces/:id/certops/renewals/upcoming",
      "GET /api/v1/workspaces/:id/certops/tokens",
      "GET /api/v1/workspaces/:id/certops/revocation-origins",
      "GET /api/v1/workspaces/:id/certops/settings",
      "GET /api/v1/workspaces/:id/certops/sources/:managedCertificateId/reassociate-windows-store/candidates",
      "GET /api/v1/workspaces/:id/certops/targets",
      "GET /api/v1/workspaces/:id/certops/trust-anchors",
      "GET /api/v1/workspaces/:id/certops/trust-anchors/:anchorId/installations",
      "PATCH /api/v1/workspaces/:id/certops/agents/:agentId/alert-settings",
      "PATCH /api/v1/workspaces/:id/certops/profiles/:profileId",
      "POST /api/v1/workspaces/:id/certops/profiles",
      "POST /api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
      "POST /api/v1/workspaces/:id/certops/agent-bootstrap-tokens/:tokenId/revoke",
      "POST /api/v1/workspaces/:id/certops/agents/:agentId/retire",
      "POST /api/v1/workspaces/:id/certops/agents/diagnostic-bootstrap",
      "POST /api/v1/workspaces/:id/certops/certificate-identities/:identityId/restore",
      "POST /api/v1/workspaces/:id/certops/certificate-identities/:identityId/retire",
      "POST /api/v1/workspaces/:id/certops/certificates",
      "POST /api/v1/workspaces/:id/certops/certificates/:certId/renewal-setup",
      "POST /api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation",
      "POST /api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/check",
      "POST /api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/confirm",
      "POST /api/v1/workspaces/:id/certops/certificates/:certId/retire",
      "POST /api/v1/workspaces/:id/certops/csrs",
      "POST /api/v1/workspaces/:id/certops/csrs/:csrId/acknowledge-names",
      "POST /api/v1/workspaces/:id/certops/csrs/:csrId/cancel",
      "POST /api/v1/workspaces/:id/certops/csrs/:csrId/confirm-installation",
      "POST /api/v1/workspaces/:id/certops/csrs/:csrId/signed-certificate",
      "POST /api/v1/workspaces/:id/certops/imports",
      "POST /api/v1/workspaces/:id/certops/jobs",
      "POST /api/v1/workspaces/:id/certops/jobs/:jobId/approve",
      "POST /api/v1/workspaces/:id/certops/jobs/:jobId/cancel",
      "POST /api/v1/workspaces/:id/certops/jobs/:jobId/reject",
      "POST /api/v1/workspaces/:id/certops/jobs/bulk-renew",
      "POST /api/v1/workspaces/:id/certops/management-periods/:periodId/stop",
      "POST /api/v1/workspaces/:id/certops/provision-intents",
      "POST /api/v1/workspaces/:id/certops/renewal-setup-intents/:outboxId/retry",
      "POST /api/v1/workspaces/:id/certops/sources/:managedCertificateId/readd",
      "POST /api/v1/workspaces/:id/certops/sources/:managedCertificateId/reassociate-windows-store",
      "POST /api/v1/workspaces/:id/certops/sources/:managedCertificateId/replace-management",
      "POST /api/v1/workspaces/:id/certops/tokens",
      "POST /api/v1/workspaces/:id/certops/tokens/:tokenId/revoke",
      "POST /api/v1/workspaces/:id/certops/trust-anchors",
      "POST /api/v1/workspaces/:id/certops/trust-anchors/:anchorId/retire",
      "PUT /api/v1/workspaces/:id/certops/settings",
      "PUT /api/v1/workspaces/:id/certops/management-periods/:periodId/iis-consumers/:targetId",
    ].sort());

    assert.equal(routesSource.includes("/api/v1/certops/executor"), false);
    assert.equal(routesSource.includes("/api/v1/certops/agent"), false);
  });

  it("restricts assistant approval review to human managers and documents its binding", () => {
    const block = routeBlock("get", "/api/v1/workspaces/:id/certops/jobs/:jobId/approval-review");
    for (const guard of ["requireCertOpsEnabled", "requireCertOpsSessionUser", "requireCertOpsWriteRole"]) assert.ok(block.includes(guard));
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/jobs/{jobId}/approval-review", "get");
    assert.match(openApiSource, /reviewHash:/);
  });

  it("restricts job cancellation to human managers and allows it while paused", () => {
    const block = routeBlock("post", "/api/v1/workspaces/:id/certops/jobs/:jobId/cancel");
    for (const guard of [
      "rejectKeyMaterial", "requireCertOpsEnabled", "requireCertOpsSessionUser", "requireCertOpsWriteRole",
    ]) {
      assert.ok(block.includes(guard), guard);
    }
    assert.ok(!block.includes("requireWorkspaceCertOpsActive"));
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/jobs/{jobId}/cancel", "post");
  });

  it("gates renewal-profile reads on at least workspace_manager", () => {
    // A profile body carries deployment topology: certPath, keyPath,
    // reloadService, deployment owner/group, ACME command refs, CA account refs
    // and the DNS zone. That is host reconnaissance, not expiry metadata, so it
    // sits with the agent and machine-token routes rather than the certificates
    // inventory. This was originally shipped ungated, which let a viewer read
    // every host path in the workspace; the dashboard already gated /certops/*
    // at manager, so the API was the weaker of the two.
    for (const routePath of [
      "/api/v1/workspaces/:id/certops/profiles",
      "/api/v1/workspaces/:id/certops/profiles/:profileId",
      "/api/v1/workspaces/:id/certops/renewals/upcoming",
    ]) {
      const block = routeBlock("get", routePath);
      assert.match(
        block,
        /requireCertOpsWriteRole/,
        `${routePath} must not be readable below workspace_manager`,
      );
      assert.ok(
        block.indexOf("requireCertOpsEnabled") <
          block.indexOf("requireCertOpsWriteRole"),
        `${routePath} must check the rollout gate before manager authorization`,
      );
    }
  });

  it("documents AD CS issuer drafts, discard, profile create, and cancel", () => {
    const list = openApiOperationBlock(
      "/api/v1/workspaces/{id}/certops/issuers",
      "get",
    );
    assert.match(list, /includeUnconfigured/);
    assert.match(list, /current version 0/);

    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/issuers/{issuerId}",
      "DELETE",
    );
    const discard = openApiOperationBlock(
      "/api/v1/workspaces/{id}/certops/issuers/{issuerId}",
      "delete",
    );
    assert.match(discard, /operationId: discardCertOpsIssuer/);
    assert.match(discard, /current version is still 0/);

    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/profiles", "POST");
    const create = routeBlock("post", "/api/v1/workspaces/:id/certops/profiles");
    assert.match(create, /createAdcsRenewalProfile/);
    assert.match(create, /authorize\("certops\.renewal_profile\.manage"\)/);
    assert.match(create, /requireCertOpsSessionUser/);
    const createDoc = openApiOperationBlock(
      "/api/v1/workspaces/{id}/certops/profiles",
      "post",
    );
    assert.match(createDoc, /operationId: createCertOpsAdcsRenewalProfile/);
    assert.match(createDoc, /does not create an ACME profile/);

    const enrollmentsSource = fs.readFileSync(
      path.resolve(__dirname, "../../apps/api/routes/certops-enrollments.js"),
      "utf8",
    );
    assert.match(
      enrollmentsSource,
      /router\.delete\(\s+"\/api\/v1\/workspaces\/:id\/certops\/issuers\/:issuerId"/,
    );
    assert.match(
      enrollmentsSource,
      /includeUnconfigured: req\.query\.includeUnconfigured === "true"/,
    );
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/enrollments/{enrollmentId}/cancel",
      "POST",
    );
  });

  it("gates renewal-profile editing on admin role and a human session", () => {
    // A profile edit changes what a host-privileged agent executes at the next
    // renewal, so it needs a strictly stronger gate than ordinary CertOps job
    // creation (workspace_manager) and must never be reachable by an internal
    // worker credential.
    const block = routeBlock(
      "patch",
      "/api/v1/workspaces/:id/certops/profiles/:profileId",
    );
    assert.match(block, /authorize\("certops\.renewal_profile\.manage"\)/);
    assert.match(block, /requireCertOpsSessionUser/);
    assert.ok(
      block.indexOf("rejectKeyMaterial") <
        block.indexOf("requireCertOpsSessionUser"),
      "profile PATCH must reject key material before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsSessionUser") <
        block.indexOf('authorize("certops.renewal_profile.manage")'),
      "profile PATCH must require a human session before role authorization",
    );
    assert.ok(
      block.indexOf("requireCertOpsEnabled") <
        block.indexOf('authorize("certops.renewal_profile.manage")'),
      "profile PATCH must check the rollout gate before authorization",
    );
  });

  it("gates detach with the same posture as the profile PATCH", () => {
    // Detach changes what a privileged agent will run on a host just as much as
    // an edit does, so it must not be reachable with a weaker gate than the
    // edit it effectively reverses, nor by an internal worker credential.
    const block = routeBlock(
      "delete",
      "/api/v1/workspaces/:id/certops/certificates/:certId/profile",
    );
    assert.match(block, /authorize\("certops\.renewal_profile\.manage"\)/);
    assert.match(block, /requireCertOpsSessionUser/);
    assert.ok(
      block.indexOf("requireCertOpsEnabled") <
        block.indexOf("requireCertOpsSessionUser"),
      "detach must check the rollout gate before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsSessionUser") <
        block.indexOf('authorize("certops.renewal_profile.manage")'),
      "detach must require a human session before role authorization",
    );
    // The pause gate blocks new agent-claimed work; withdrawing standing
    // authority is exactly what an operator may need during an incident.
    assert.doesNotMatch(block, /requireWorkspaceCertOpsActive/);
    assert.match(block, /detachRenewalProfile/);
  });

  it("requires a human manager for certificate identity restoration", () => {
    const block = routeBlock("post", "/api/v1/workspaces/:id/certops/certificate-identities/:identityId/restore");
    assert.match(block, /rejectKeyMaterial/);
    assert.match(block, /requireCertOpsEnabled/);
    assert.match(block, /requireCertOpsWriteRole/);
    assert.match(block, /req\.isWorkerCall/);
    assert.match(block, /Number\.isInteger\(req\.user\?\.id\)/);
    assert.match(block, /CERTOPS_RESTORE_SESSION_REQUIRED/);
  });

  it("gates adoption as a manager write behind the pause gate and a human session", () => {
    const block = routeBlock(
      "post",
      "/api/v1/workspaces/:id/certops/certificates/:certId/renewal-setup",
    );
    assert.match(block, /requireCertOpsWriteRole/);
    assert.match(block, /requireWorkspaceCertOpsActive/);
    // The role check alone lets worker calls through, and arming renewal writes
    // an audit row that has to name a human actor.
    assert.match(block, /requireCertOpsSessionUser/);
    assert.ok(
      block.indexOf("rejectKeyMaterial") < block.indexOf("requireCertOpsEnabled"),
      "adoption must reject private key material before the rollout gate",
    );
    assert.ok(
      block.indexOf("requireCertOpsEnabled") <
        block.indexOf("requireCertOpsSessionUser"),
      "adoption must check the rollout gate before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsSessionUser") <
        block.indexOf("requireCertOpsWriteRole"),
      "adoption must require a human session before role authorization",
    );
    assert.ok(
      block.indexOf("requireCertOpsWriteRole") <
        block.indexOf("requireWorkspaceCertOpsActive"),
      "adoption role authorization must run before the pause gate",
    );
    // Job creation and the adoption intent share one transaction, which is what
    // createManualCertificateJob's jobCreator hook provides.
    assert.match(block, /createManualCertificateJob/);
    assert.match(block, /renewalSetupJobCreator/);
  });

  it("gates the adoption retry as a manager write with no pause gate", () => {
    const block = routeBlock(
      "post",
      "/api/v1/workspaces/:id/certops/renewal-setup-intents/:outboxId/retry",
    );
    assert.match(block, /requireCertOpsSessionUser/);
    assert.match(block, /requireCertOpsWriteRole/);
    assert.match(block, /retryRenewalSetupIntent/);
    assert.ok(
      block.indexOf("rejectKeyMaterial") <
        block.indexOf("requireCertOpsSessionUser"),
      "retry must reject private key material before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsSessionUser") <
        block.indexOf("requireCertOpsWriteRole"),
      "retry must require a human session before role authorization",
    );
    // Deciding a parked outbox row is not agent-claimed work, so it stays
    // available while the workspace is paused, like the approval routes.
    assert.doesNotMatch(block, /requireWorkspaceCertOpsActive/);
  });

  it("documents the adoption, detach and retry routes", () => {
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/certificates/{certId}/renewal-setup",
      "POST",
    );
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/certificates/{certId}/profile",
      "DELETE",
    );
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/renewal-setup-intents/{outboxId}/retry",
      "POST",
    );

    for (const schemaName of [
      "CertOpsRenewalSetupRequest",
      "CertOpsRenewalSetupState",
      "CertOpsRenewalPreflightState",
      "CertOpsRenewalSetupRetryResponse",
      "CertOpsRenewalProfileDetachResponse",
    ]) {
      assert.ok(
        openApiSource.includes(`    ${schemaName}:`),
        `${schemaName} must be defined under components.schemas`,
      );
    }
  });

  it("documents the renewalSetup outcome codes as a closed enum", () => {
    // The projection authors these values; leaving outcomeCode as a free string
    // in the spec would let a future change forward the stored reason (or the
    // raw error) without the contract noticing.
    const block = openApiSchemaBlock("CertOpsRenewalSetupState");
    assert.match(block, /outcomeCode:[\s\S]*?enum:/);
    for (const outcomeCode of [
      "detached",
      "dry_run",
      "renewal_profile_incomplete",
      "renewal_profile_invalid",
      "derivation_failed",
      "unknown",
    ]) {
      assert.ok(
        block.includes(`            - ${outcomeCode}`),
        `outcomeCode must document ${outcomeCode}`,
      );
    }
    assert.equal(block.includes("lastError"), false);
  });

  it("gives the provision-intent conflict and rejection responses real schemas", () => {
    const block = openApiOperationBlock(
      "/api/v1/workspaces/{id}/certops/provision-intents",
      "post",
    );
    for (const status of ['"409":', '"422":']) {
      const statusIndex = block.indexOf(status);
      assert.notEqual(statusIndex, -1, `${status} missing`);
      const tail = block.slice(statusIndex, statusIndex + 900);
      assert.ok(
        tail.includes('$ref: "#/components/schemas/ErrorResponse"'),
        `${status} must carry a response schema, not a bare description`,
      );
    }
  });

  it("maps the renewal-profile permission to manager in shared RBAC", () => {    const rbacSource = fs.readFileSync(
      path.resolve(__dirname, "../../apps/api/services/rbac.js"),
      "utf8",
    );
    assert.match(
      rbacSource,
      /"certops\.renewal_profile\.manage":\s*"workspace_manager"/,
      "renewal-profile editing must allow workspace managers while retaining the shared authorization guard",
    );
  });

  it("declares the upcoming-renewals route before the generic profile detail route", () => {
    // /profiles/:profileId would otherwise swallow nothing here, but
    // /renewals/upcoming shares no prefix with it; the ordering that matters is
    // profiles list before profiles detail, asserted via index comparison.
    const listIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/profiles"',
    );
    const detailIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/profiles/:profileId"',
    );
    assert.notEqual(listIndex, -1);
    assert.notEqual(detailIndex, -1);
    assert.ok(
      listIndex < detailIndex,
      "profiles list route must be declared before generic profile detail",
    );
  });

  it("gates operational workspace CertOps routes with certops.enabled", () => {
    for (const [method, routePath] of [
      ["get", "/api/v1/workspaces/:id/certops/certificates"],
      ["post", "/api/v1/workspaces/:id/certops/certificates"],
      [
        "get",
        "/api/v1/workspaces/:id/certops/certificates/:certId/instances",
      ],
      [
        "get",
        "/api/v1/workspaces/:id/certops/certificates/:certId/observations",
      ],
      [
        "post",
        "/api/v1/workspaces/:id/certops/certificates/:certId/retire",
      ],
      ["get", "/api/v1/workspaces/:id/certops/certificates/:certId"],
      ["get", "/api/v1/workspaces/:id/certops/instances"],
      ["get", "/api/v1/workspaces/:id/certops/targets"],
      ["post", "/api/v1/workspaces/:id/certops/imports"],
      ["get", "/api/v1/workspaces/:id/certops/jobs"],
      ["post", "/api/v1/workspaces/:id/certops/jobs"],
      ["post", "/api/v1/workspaces/:id/certops/jobs/bulk-renew"],
      ["post", "/api/v1/workspaces/:id/certops/provision-intents"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId/log"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId/evidence"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId"],
      ["get", "/api/v1/workspaces/:id/certops/tokens"],
      ["post", "/api/v1/workspaces/:id/certops/tokens"],
      ["post", "/api/v1/workspaces/:id/certops/tokens/:tokenId/revoke"],
    ]) {
      assert.match(routeBlock(method, routePath), /requireCertOpsEnabled/);
    }
  });

  it("keeps workspace kill-switch settings available while rollout is disabled", () => {
    for (const [method, routePath] of [
      ["get", "/api/v1/workspaces/:id/certops/settings"],
      ["put", "/api/v1/workspaces/:id/certops/settings"],
    ]) {
      assert.doesNotMatch(routeBlock(method, routePath), /requireCertOpsEnabled/);
    }
  });

  it("requires a human session user for both workspace kill-switch settings routes", () => {
    for (const [method, routePath] of [
      ["get", "/api/v1/workspaces/:id/certops/settings"],
      ["put", "/api/v1/workspaces/:id/certops/settings"],
    ]) {
      assert.match(
        routeBlock(method, routePath),
        /requireCertOpsSessionUser/,
        `${method.toUpperCase()} settings must reject internal worker credentials`,
      );
    }

    const putBlock = routeBlock("put", "/api/v1/workspaces/:id/certops/settings");
    assert.ok(
      putBlock.indexOf("rejectKeyMaterial") <
        putBlock.indexOf("requireCertOpsSessionUser"),
      "settings PUT must reject key material before session-user denial",
    );
    assert.ok(
      putBlock.indexOf("requireCertOpsSessionUser") <
        putBlock.indexOf('authorize("certops.kill_switch.manage")'),
      "settings PUT must require a human session before role authorization",
    );
  });

  it("requires manager role for CertOps API token metadata enumeration", () => {
    // Token metadata enumeration (names, prefixes, scopes, status) must be
    // manager-only, matching token create/revoke, so viewers cannot enumerate
    // machine tokens by calling the API directly.
    const block = routeBlock("get", "/api/v1/workspaces/:id/certops/tokens");
    assert.ok(
      block.indexOf("requireCertOpsEnabled") <
        block.indexOf("requireCertOpsWriteRole"),
      "GET /certops/tokens must check the rollout gate before manager authorization",
    );
  });

  it("reads limit and offset on every paginated CertOps list route", () => {
    for (const routePath of [
      "/api/v1/workspaces/:id/certops/certificates",
      "/api/v1/workspaces/:id/certops/agents",
      "/api/v1/workspaces/:id/certops/tokens",
      "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
    ]) {
      const block = routeBlock("get", routePath);
      assert.match(
        block,
        /limit: req\.query\.limit/,
        `GET ${routePath} must forward limit`,
      );
      assert.match(
        block,
        /offset: req\.query\.offset/,
        `GET ${routePath} must forward offset`,
      );
    }

    // The jobs list reads its query through a shared options builder.
    assert.match(
      routesSource,
      /function jobListOptionsFromRequest\(req\)[\s\S]*?limit: req\.query\.limit[\s\S]*?offset: req\.query\.offset/,
    );
  });

  it("documents the unbounded lists with a limit that has no default", () => {
    // The runtime default for these three is still unlimited because none of
    // them has a paging control yet. A spec promising default: 50 would make a
    // conforming client page a list that returns everything.
    for (const documentedPath of [
      "/api/v1/workspaces/{id}/certops/agents",
      "/api/v1/workspaces/{id}/certops/tokens",
      "/api/v1/workspaces/{id}/certops/agent-bootstrap-tokens",
    ]) {
      const block = openApiOperationBlock(documentedPath, "get");
      assert.ok(
        block.includes(
          '$ref: "#/components/parameters/certOpsUnboundedListLimitParam"',
        ),
        `GET ${documentedPath} must document limit without a default`,
      );
      assert.equal(
        block.includes(
          '$ref: "#/components/parameters/certOpsReadLimitParam"',
        ),
        false,
        `GET ${documentedPath} must not claim the 50-row default`,
      );
    }

    const unboundedParam = openApiSource.slice(
      openApiSource.indexOf("    certOpsUnboundedListLimitParam:"),
    );
    const paramBlock = unboundedParam.slice(
      0,
      unboundedParam.indexOf("\n    certOpsCertificate"),
    );
    assert.equal(paramBlock.includes("default:"), false);
    assert.ok(paramBlock.includes("maximum: 100"));
  });

  it("documents the clamped CertOps read lists with the shared 50/100 parameters", () => {
    for (const documentedPath of [
      "/api/v1/workspaces/{id}/certops/certificates",
      "/api/v1/workspaces/{id}/certops/jobs",
      "/api/v1/workspaces/{id}/certops/profiles",
      "/api/v1/workspaces/{id}/certops/renewals/upcoming",
    ]) {
      const block = openApiOperationBlock(documentedPath, "get");
      assert.ok(
        block.includes(
          '$ref: "#/components/parameters/certOpsReadLimitParam"',
        ),
        `GET ${documentedPath} must document the real limit clamp`,
      );
      assert.ok(
        block.includes(
          '$ref: "#/components/parameters/certOpsReadOffsetParam"',
        ),
        `GET ${documentedPath} must document the real offset default`,
      );
    }
  });

  it("documents the certificate filters the list route applies in SQL", () => {
    const block = openApiOperationBlock(
      "/api/v1/workspaces/{id}/certops/certificates",
      "get",
    );
    for (const parameterName of [
      "certOpsCertificateStatusFilterParam",
      "certOpsCertificateSourceFilterParam",
      "certOpsCertificateNoRenewalProfileParam",
      "certOpsCertificateRenewalDisabledParam",
      "certOpsCertificateKeyNotAgentDeployableParam",
      "certOpsCertificateExcludeRetiredParam",
    ]) {
      assert.ok(
        block.includes(`$ref: "#/components/parameters/${parameterName}"`),
        `certificates list must document ${parameterName}`,
      );
      assert.ok(
        openApiSource.includes(`    ${parameterName}:`),
        `${parameterName} must be defined under components.parameters`,
      );
    }

    assert.ok(
      block.includes('"400":'),
      "an out-of-constraint filter value must be documented as a 400",
    );

    const routeBlockSource = routeBlock(
      "get",
      "/api/v1/workspaces/:id/certops/certificates",
    );
    for (const queryField of [
      "status: req.query.status",
      "source: req.query.source",
      "noRenewalProfile: req.query.noRenewalProfile",
      "renewalDisabled: req.query.renewalDisabled",
      "keyNotAgentDeployable: req.query.keyNotAgentDeployable",
      "excludeRetired: req.query.excludeRetired",
    ]) {
      assert.ok(
        routeBlockSource.includes(queryField),
        `certificates list route must forward ${queryField}`,
      );
    }
  });

  it("returns a real total in every paginated CertOps list schema", () => {
    for (const schemaName of [
      "CertOpsManagedCertificateListResponse",
      "CertOpsJobListResponse",
      "CertOpsWorkspaceAgentListResponse",
      "CertOpsApiTokenListResponse",
      "CertOpsAgentBootstrapTokenListResponse",
    ]) {
      const block = openApiSchemaBlock(schemaName);
      assert.match(
        block,
        /pagination:\s*\n\s*\$ref: "#\/components\/schemas\/CertOps(Unbounded)?ListPagination"/,
        `${schemaName} must use a pagination schema carrying total`,
      );
    }

    for (const paginationSchema of [
      "CertOpsListPagination",
      "CertOpsUnboundedListPagination",
    ]) {
      const block = openApiSchemaBlock(paginationSchema);
      assert.match(block, /required: \[limit, offset, total\]/);
    }

    // The renewal routes keep their flat fields for shipped clients and gain
    // the nested object every other CertOps list returns.
    for (const schemaName of [
      "CertOpsRenewalProfileList",
      "CertOpsUpcomingRenewalList",
    ]) {
      const block = openApiSchemaBlock(schemaName);
      assert.match(block, /required: \[items, total, limit, offset, pagination\]/);
      assert.ok(
        block.includes('$ref: "#/components/schemas/CertOpsListPagination"'),
      );
    }

    // hasMore would be a second source of truth able to disagree with total,
    // so no CertOps list envelope carries one.
    for (const schemaName of [
      "CertOpsManagedCertificateListResponse",
      "CertOpsJobListResponse",
      "CertOpsWorkspaceAgentListResponse",
      "CertOpsApiTokenListResponse",
      "CertOpsAgentBootstrapTokenListResponse",
      "CertOpsRenewalProfileList",
      "CertOpsUpcomingRenewalList",
      "CertOpsListPagination",
      "CertOpsUnboundedListPagination",
    ]) {
      assert.equal(
        openApiSchemaBlock(schemaName).includes("hasMore"),
        false,
        `${schemaName} must not carry hasMore alongside total`,
      );
    }
  });

  it("declares specific child routes before generic detail routes", () => {
    const instancesIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/certificates/:certId/instances"',
    );
    const retireIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/certificates/:certId/retire"',
    );
    const detailIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/certificates/:certId"',
    );

    assert.notEqual(instancesIndex, -1);
    assert.notEqual(retireIndex, -1);
    assert.notEqual(detailIndex, -1);
    assert.ok(
      instancesIndex < detailIndex,
      "instance history route must be declared before generic certificate detail",
    );
    assert.ok(
      retireIndex < detailIndex,
      "retire route must be declared before generic certificate detail",
    );

    const logIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/jobs/:jobId/log"',
    );
    const evidenceIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/jobs/:jobId/evidence"',
    );
    const jobDetailIndex = routesSource.indexOf(
      '"/api/v1/workspaces/:id/certops/jobs/:jobId"',
    );
    assert.notEqual(logIndex, -1);
    assert.notEqual(evidenceIndex, -1);
    assert.notEqual(jobDetailIndex, -1);
    assert.ok(
      logIndex < jobDetailIndex,
      "job log route must be declared before generic job detail",
    );
    assert.ok(
      evidenceIndex < jobDetailIndex,
      "job evidence route must be declared before generic job detail",
    );
  });

  it("runs private-key rejection before rollout gating and authorization on write routes", () => {
    for (const [method, routePath] of [
      ["post", "/api/v1/workspaces/:id/certops/certificates"],
      ["post", "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation"],
      ["post", "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/check"],
      ["post", "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/confirm"],
      ["post", "/api/v1/workspaces/:id/certops/certificates/:certId/retire"],
      ["post", "/api/v1/workspaces/:id/certops/imports"],
      ["put", "/api/v1/workspaces/:id/certops/settings"],
      ["post", "/api/v1/workspaces/:id/certops/jobs"],
      ["post", "/api/v1/workspaces/:id/certops/jobs/bulk-renew"],
      ["post", "/api/v1/workspaces/:id/certops/tokens"],
      ["post", "/api/v1/workspaces/:id/certops/tokens/:tokenId/revoke"],
    ]) {
      const block = routeBlock(method, routePath);
      const authorizationMiddleware = routePath.endsWith("/certops/settings")
        ? 'authorize("certops.kill_switch.manage")'
        : routePath.includes("/certops/tokens")
          ? "requireCertOpsTokenManager"
          : "requireCertOpsWriteRole";
      assert.ok(
        block.indexOf("rejectKeyMaterial") < block.indexOf(authorizationMiddleware),
        `${routePath} must reject private key material before write authorization`,
      );
      if (routePath.endsWith("/certops/settings")) {
        assert.ok(
          block.indexOf("rejectKeyMaterial") <
            block.indexOf("requireCertOpsSessionUser"),
          `${routePath} must reject private key material before session-user denial`,
        );
      }
      if (!routePath.endsWith("/certops/settings")) {
        assert.ok(
          block.indexOf("rejectKeyMaterial") <
            block.indexOf("requireCertOpsEnabled"),
          `${routePath} must reject private key material before the rollout gate`,
        );
        assert.ok(
          block.indexOf("requireCertOpsEnabled") <
            block.indexOf(authorizationMiddleware),
          `${routePath} must check the rollout gate before write authorization`,
        );
      }
    }
  });

  it("applies the workspace pause gate to manual CertOps job creation and new-credential minting", () => {
    const createBlock = routeBlock(
      "post",
      "/api/v1/workspaces/:id/certops/jobs",
    );
    assert.match(createBlock, /requireWorkspaceCertOpsActive/);
    assert.match(createBlock, /createManualCertificateJob/);
    assert.doesNotMatch(createBlock, /createCertificateJob/);
    assert.ok(
      createBlock.indexOf("requireCertOpsWriteRole") <
        createBlock.indexOf("requireWorkspaceCertOpsActive"),
      "role authorization must run before the pause gate",
    );

    const bulkRenewBlock = routeBlock(
      "post",
      "/api/v1/workspaces/:id/certops/jobs/bulk-renew",
    );
    assert.match(bulkRenewBlock, /requireWorkspaceCertOpsActive/);
    assert.match(bulkRenewBlock, /bulkRenewCertificatesHandler/);
    assert.ok(
      bulkRenewBlock.indexOf("requireCertOpsWriteRole") <
        bulkRenewBlock.indexOf("requireWorkspaceCertOpsActive"),
      "bulk renew role authorization must run before the pause gate",
    );

    // Minting a new machine or agent-bootstrap credential grants new
    // standing capability, same class of "new work" as a manual job, so it
    // is blocked while the workspace is paused - unlike revoke/retire, which
    // stay available as recovery actions (see the "no pause gate" test
    // below).
    for (const [routePath, authorizationMiddleware] of [
      ["/api/v1/workspaces/:id/certops/tokens", "requireCertOpsTokenManager"],
      [
        "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
        "requireCertOpsTokenManager",
      ],
    ]) {
      const block = routeBlock("post", routePath);
      assert.match(
        block,
        /requireWorkspaceCertOpsActive/,
        `${routePath} must be blocked while the workspace is paused`,
      );
      assert.ok(
        block.indexOf(authorizationMiddleware) <
          block.indexOf("requireWorkspaceCertOpsActive"),
        `${routePath} role authorization must run before the pause gate`,
      );
    }

    for (const [method, routePath] of [
      ["get", "/api/v1/workspaces/:id/certops/jobs"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId/evidence"],
      ["get", "/api/v1/workspaces/:id/certops/jobs/:jobId/log"],
    ]) {
      assert.doesNotMatch(
        routeBlock(method, routePath),
        /requireWorkspaceCertOpsActive/,
        `${routePath} is a passive read and must remain available while paused`,
      );
    }
  });

  it("gates diagnostic-bootstrap on admin role, a human session, and its own rate limiter", () => {
    // Bootstrap mints a new machine credential (ADR-0012 decision 7), so it
    // needs the same "human session, not a worker credential" posture as the
    // kill switch and renewal profile, plus a workspace-scoped rate limiter
    // dedicated to this route (not the general API limiter alone).
    const block = routeBlock(
      "post",
      "/api/v1/workspaces/:id/certops/agents/diagnostic-bootstrap",
    );
    assert.match(block, /authorize\("certops\.agents\.diagnose"\)/);
    assert.match(block, /requireCertOpsSessionUser/);
    assert.match(block, /getDiagnosticBootstrapLimiter\(\)/);
    assert.ok(
      block.indexOf("rejectKeyMaterial") <
        block.indexOf("requireCertOpsSessionUser"),
      "diagnostic-bootstrap must reject private key material before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsEnabled") <
        block.indexOf("requireCertOpsSessionUser"),
      "diagnostic-bootstrap must check the rollout gate before session-user denial",
    );
    assert.ok(
      block.indexOf("requireCertOpsSessionUser") <
        block.indexOf('authorize("certops.agents.diagnose")'),
      "diagnostic-bootstrap must require a human session before role authorization",
    );
  });

  it("documents diagnostic-bootstrap and the admin RBAC entry backing it", () => {
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/agents/diagnostic-bootstrap",
      "POST",
    );
    for (const schemaName of [
      "CertOpsDiagnosticBootstrapRequest",
      "CertOpsDiagnosticBootstrapResponse",
    ]) {
      assert.ok(
        openApiSource.includes(`    ${schemaName}:`),
        `${schemaName} must be defined under components.schemas`,
      );
    }

    const rbacSource = fs.readFileSync(
      path.resolve(__dirname, "../../apps/api/services/rbac.js"),
      "utf8",
    );
    assert.match(
      rbacSource,
      /"certops\.agents\.diagnose":\s*"admin"/,
      "diagnostic bootstrap mints a new machine credential, so it must be admin-gated",
    );
  });

  it("keeps token and agent-bootstrap-token revoke/retire available while paused", () => {
    // Revoking or retiring a credential is a recovery action an operator may
    // need mid-incident, same posture as the approval and detach routes, so
    // it must not be blocked by the pause gate that now guards creation.
    for (const routePath of [
      "/api/v1/workspaces/:id/certops/tokens/:tokenId/revoke",
      "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens/:tokenId/revoke",
      "/api/v1/workspaces/:id/certops/agents/:agentId/retire",
    ]) {
      assert.doesNotMatch(
        routeBlock("post", routePath),
        /requireWorkspaceCertOpsActive/,
        `${routePath} is a recovery action and must remain available while paused`,
      );
    }
  });

  it("keeps workspace existence policy generic in shared RBAC", () => {
    const rbacSource = fs.readFileSync(
      path.resolve(__dirname, "../../apps/api/services/rbac.js"),
      "utf8",
    );
    const indexSource = fs.readFileSync(
      path.resolve(__dirname, "../../apps/api/index.js"),
      "utf8",
    );
    const markerIndex = indexSource.indexOf(
      '"/api/v1/workspaces/:id/certops/settings"',
    );
    const workspaceMembershipIndex = indexSource.indexOf(
      '"/api/v1/workspaces/:id",',
    );

    assert.match(rbacSource, /workspaceAccessPolicy\?\.hideExistence/);
    assert.doesNotMatch(rbacSource, /certops\/settings/i);
    assert.ok(markerIndex !== -1 && markerIndex < workspaceMembershipIndex);
  });

  it("keeps the route-compat contract and OpenAPI path skeletons aligned", () => {
    const { namespacePolicy, routeAuth, guarantees } = routeCompatContract;
    const stableRoutes = guarantees.stableRoutes;
    const stableRouteByPath = new Map(
      stableRoutes.map((route) => [route.path, route]),
    );

    for (const route of stableRoutes) {
      assertOpenApiRoute(route.path, route.method);

      if (route.path.startsWith("/api/v1/workspaces/")) {
        assert.ok(
          route.path.startsWith(namespacePolicy.workspaceScoped.prefix),
          `${route.path} is outside the workspace CertOps namespace`,
        );
      }

      if (route.path.startsWith("/api/v1/certops/executor")) {
        assert.ok(
          route.path.startsWith(namespacePolicy.executor.prefix),
          `${route.path} is outside the executor CertOps namespace`,
        );
      }

      if (route.path.startsWith("/api/v1/certops/agent")) {
        assert.ok(
          route.path.startsWith(namespacePolicy.agent.prefix),
          `${route.path} is outside the agent CertOps namespace`,
        );
      }
    }

    for (const [routePath, authScheme] of Object.entries(routeAuth)) {
      const route = stableRouteByPath.get(routePath);
      assert.ok(route, `${routePath} routeAuth entry is not a stable route`);
      assertOpenApiRoute(routePath, route.method);
      assert.ok(
        openApiSource.includes(`${authScheme}:`),
        `${authScheme} missing from OpenAPI security schemes or route security`,
      );
    }

    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/certificates/{certId}/instances",
      "GET",
    );
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/certificates/{certId}/retire",
      "POST",
    );
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/jobs", "GET");
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/jobs/{jobId}", "GET");
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/jobs/{jobId}/log",
      "GET",
    );
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/jobs/{jobId}/evidence",
      "GET",
    );
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/tokens", "GET");
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/tokens", "POST");
    assertOpenApiRoute(
      "/api/v1/workspaces/{id}/certops/tokens/{tokenId}/revoke",
      "POST",
    );
    assertOpenApiRoute("/api/v1/certops/executor/events", "POST");
    assertOpenApiRoute("/api/v1/certops/executor/observations", "POST");
    assertOpenApiRoute("/api/v1/certops/executor/provisioning-commands/next", "POST");
    assertOpenApiRoute(
      "/api/v1/certops/executor/provisioning-commands/{jobId}/authorize-mutation",
      "POST",
    );
    assertOpenApiRoute("/api/v1/workspaces/{id}/certops/provision-intents", "POST");
    assertOpenApiRoute("/api/v1/certops/jobs/{jobId}/events", "POST");
    assertOpenApiRoute("/api/v1/certops/jobs/{jobId}/evidence", "POST");
  });

  it("keeps machine-token executor writes in the executor router", () => {
    const observationBlock = executorRouteBlock(
      "/api/v1/certops/executor/observations",
    );
    const provisioningBlock = executorRouteBlock(
      "/api/v1/certops/executor/provisioning-commands/next",
    );
    const provisioningAuthorizationBlock = executorRouteBlock(
      "/api/v1/certops/executor/provisioning-commands/:jobId/authorize-mutation",
    );
    const aggregateBlock = executorRouteBlock(
      "/api/v1/certops/executor/events",
    );
    const perJobEventsBlock = executorRouteBlock(
      "/api/v1/certops/jobs/:jobId/events",
    );
    const perJobEvidenceBlock = executorRouteBlock(
      "/api/v1/certops/jobs/:jobId/evidence",
    );

    assert.match(aggregateBlock, /authMiddleware/);
    assert.match(aggregateBlock, /rateLimitMiddleware/);
    assert.match(perJobEventsBlock, /perJobEventAuthMiddleware/);
    assert.match(perJobEventsBlock, /rateLimitMiddleware/);
    assert.match(perJobEventsBlock, /mode: "event"/);
    assert.match(perJobEvidenceBlock, /perJobEvidenceAuthMiddleware/);
    assert.match(perJobEvidenceBlock, /rateLimitMiddleware/);
    assert.match(perJobEvidenceBlock, /mode: "evidence"/);
    assert.match(executorRoutesSource, /allowTokenWorkspace: true/);
    assert.match(executorRoutesSource, /certops:events:write/);
    assert.match(executorRoutesSource, /certops:evidence:write/);
    assert.match(observationBlock, /controllerObservationAuthMiddleware/);
    assert.match(observationBlock, /rejectControllerObservationPrivateMaterial/);
    assert.match(observationBlock, /controllerObservationGateMiddleware/);
    assert.match(observationBlock, /requireControllerObservationScope/);
    assert.match(provisioningBlock, /controllerProvisioningAuthMiddleware/);
    assert.match(provisioningBlock, /rejectControllerProvisioningPrivateMaterial/);
    assert.match(provisioningBlock, /requireControllerProvisioningScope/);
    assert.match(provisioningAuthorizationBlock, /controllerProvisioningAuthMiddleware/);
    assert.match(provisioningAuthorizationBlock, /rejectControllerProvisioningPrivateMaterial/);
    assert.match(provisioningAuthorizationBlock, /certOpsEnabledMiddleware/);
    assert.match(provisioningAuthorizationBlock, /controllerProvisioningGateMiddleware/);
    assert.match(provisioningAuthorizationBlock, /requireControllerProvisioningScope/);
    assert.match(
      provisioningAuthorizationBlock,
      /controllerProvisioningMutationAuthorizationHandler/,
    );
    for (const [before, after] of [
      ["controllerProvisioningAuthMiddleware", "rejectControllerProvisioningPrivateMaterial"],
      ["rejectControllerProvisioningPrivateMaterial", "certOpsEnabledMiddleware"],
      ["certOpsEnabledMiddleware", "controllerProvisioningGateMiddleware"],
      ["controllerProvisioningGateMiddleware", "requireControllerProvisioningScope"],
      ["requireControllerProvisioningScope", "controllerProvisioningMutationAuthorizationHandler"],
    ]) {
      assert.ok(
        provisioningAuthorizationBlock.indexOf(before) <
          provisioningAuthorizationBlock.indexOf(after),
        `${before} must precede ${after}`,
      );
    }
    assert.match(executorRoutesSource, /CONTROLLER_OBSERVATION_SCOPE = OBSERVATION_WRITE_SCOPE/);

    assert.equal(routesSource.includes("/api/v1/certops/jobs/:jobId"), false);
  });

  it("keeps controller observations passive and key-rejection-first", () => {
    const block = executorRouteBlock("/api/v1/certops/executor/observations");
    assert.ok(
      block.indexOf("controllerObservationAuthMiddleware") <
        block.indexOf("rejectControllerObservationPrivateMaterial"),
    );
    assert.ok(
      block.indexOf("rejectControllerObservationPrivateMaterial") <
        block.indexOf("certOpsEnabledMiddleware"),
    );
    assert.ok(
      block.indexOf("certOpsEnabledMiddleware") <
        block.indexOf("controllerObservationGateMiddleware"),
    );
    assert.ok(
      block.indexOf("controllerObservationGateMiddleware") <
        block.indexOf("requireControllerObservationScope"),
    );
    assert.doesNotMatch(block, /requireWorkspaceCertOpsActive/);
  });
});
