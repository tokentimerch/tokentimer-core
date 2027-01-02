"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const service = (name) => require(path.resolve(__dirname, "../../apps/api/services/certops", name));
const { createCertificateJob, preflightManualRenewalRouting, validateJobPayloadForOperation } = service("jobs.js");
const { executionFieldsFromRenewalProfile, resolveRenewalProfileSnapshot, validateRenewalProfile } = service("renewalProfile.js");
const { deriveRenewalProfileFromIssuedCertificate } = service("renewalProfileDerivation.js");
const { renewalSetupJobCreator } = service("renewalAdoption.js");
const { evaluateAgentJobEligibility } = service("agentJobEligibility.js");
const { computeAgentCompatibility } = service("agentRegistry.js");
const { _test: { resolveRenewalPathForRow } } = service("renewalPathHealth.js");
const { validateSignedJob } = require("../../packages/contracts/certops/validate-signed-job.cjs");
const Ajv = require("../../apps/api/node_modules/ajv");
const profileSchema = require("../../packages/contracts/certops/renewal-profile.schema.json");

const WORKSPACE = "11111111-1111-4111-8111-111111111111";
const CERTIFICATE = "22222222-2222-4222-8222-222222222222";
const AGENT = "33333333-3333-4333-8333-333333333333";
const NOW = Date.parse("2026-12-22T12:00:00.000Z");
const HTTP01 = { challengeType: "http-01", webrootRef: "site" };
const DNS01 = { dnsZone: "example.com", dnsProvider: "cloudflare" };
const BASE = {
  target: { type: "domain", reference: "app.example.com" },
  commandRef: "renew.web",
  caEndpoint: "https://acme.example.test/directory",
  certPath: "/etc/ssl/app.pem",
};

function profile(overrides = {}) {
  return {
    schemaVersion: 1,
    profileId: null,
    profileName: "web",
    sanPolicy: { mode: "exact", sans: ["app.example.com"], allowWildcards: false },
    keyAlgorithm: "rsa",
    keySize: 2048,
    keyRotationPolicy: { rotateOnRenew: true },
    preferredChain: null,
    ca: { endpoint: BASE.caEndpoint, accountRef: null, eabRef: null },
    acme: { kind: "certbot", commandRef: "renew.web" },
    dns: { provider: "cloudflare", zone: "example.com" },
    deploymentTargets: [{ type: "domain", reference: "app.example.com", certPath: "/etc/ssl/app.pem" }],
    target: { type: "domain", reference: "app.example.com", certPath: "/etc/ssl/app.pem" },
    verification: { host: null, port: null, requireMatch: false },
    ...overrides,
  };
}

function http01Profile(overrides = {}) {
  const { dns: _dns, ...rest } = profile({ challenge: { type: "http-01", webrootRef: "site" }, ...overrides });
  return rest;
}

/** Answers the certificate lookup, records inserted jobs and stops there. */
function database(certificate) {
  const inserted = [];
  return {
    inserted,
    async query(sql, params) {
      if (/INSERT INTO certificate_jobs/.test(sql)) {
        inserted.push(params);
        throw new Error("job inserted");
      }
      return { rows: /FROM managed_certificates/.test(sql) && certificate ? [certificate] : [] };
    },
  };
}

function createJob(client, operation, payload, options = {}) {
  return createCertificateJob({
    client, workspaceId: WORKSPACE, operation, source: "api", subjectType: "managed_certificate", subjectId: CERTIFICATE,
    payload, ...options,
  });
}

describe("DNS-01 stays the default", () => {
  it("keeps the exact stored profile and job fields", () => {
    const stored = validateRenewalProfile(profile());
    assert.equal(JSON.stringify(stored), JSON.stringify(profile({
      deploymentTargets: stored.deploymentTargets,
      target: stored.target,
    })));
    assert.equal(
      JSON.stringify(executionFieldsFromRenewalProfile(stored)),
      JSON.stringify({
        commandRef: "renew.web", caEndpoint: BASE.caEndpoint, acmeKind: "certbot", keyAlgorithm: "rsa", keySize: 2048,
        keyRotation: true, dnsProvider: "cloudflare", dnsZone: "example.com",
        target: { type: "domain", reference: "app.example.com" }, sans: ["app.example.com"],
        deploymentTargets: stored.deploymentTargets, certPath: "/etc/ssl/app.pem",
      }),
    );
  });

  it("still requires a DNS provider and zone", () => {
    const { dns: _dns, ...withoutDns } = profile();
    assert.throws(() => validateRenewalProfile(withoutDns), /renewalProfile\.dns is invalid/);
    assert.throws(() => validateJobPayloadForOperation({ ...BASE }, "issue"), /dnsZone is required/);
    assert.doesNotThrow(() => validateJobPayloadForOperation({ ...BASE, ...DNS01 }, "issue"));
  });
});

describe("HTTP-01 job requests", () => {
  it("accepts a webroot instead of DNS settings", () => {
    for (const operation of ["issue", "renew"]) {
      assert.doesNotThrow(() => validateJobPayloadForOperation({ ...BASE, ...HTTP01 }, operation));
    }
  });

  it("refuses unusable combinations before a job exists", async () => {
    const cases = [
      [{ target: { type: "domain", reference: "*.example.com" } }, /cannot validate wildcard names\. Use DNS-01/],
      [{ sans: ["app.example.com", "*.example.com"] }, /cannot validate wildcard names\. Use DNS-01/],
      [{ challengeType: undefined }, /webrootRef requires challengeType http-01/],
      [{ challengeType: null }, /webrootRef requires challengeType http-01/],
      [{ challengeType: "tls-alpn-01" }, /must be http-01/],
      [{ challengeType: "dns-01" }, /must be http-01/],
      [{ webrootRef: undefined }, /webrootRef is required/],
      [{ webrootRef: "/var/www/html" }, /webrootRef is required and accepts/],
      [{ webrootRef: ["site"] }, /must be a string/],
      [{ dnsProvider: null }, /does not accept a DNS provider or zone/],
      [{ dnsZone: null }, /does not accept a DNS provider or zone/],
      [DNS01, /does not accept a DNS provider or zone/],
      [{ acmeKind: "acme.sh" }, /requires the certbot ACME client/],
      [{ publicationDestination: { type: "vault-kv2" } }, /installed as files/],
      [{ deploymentTargets: [{ type: "windows-iis" }] }, /installed as files/],
    ];
    for (const [change, message] of cases) {
      const client = database();
      await assert.rejects(
        createJob(client, "issue", { ...BASE, ...HTTP01, ...change }, { assignedAgentId: AGENT }),
        message,
        JSON.stringify(change),
      );
      assert.equal(client.inserted.length, 0);
    }
    assert.throws(() => validateJobPayloadForOperation({ ...HTTP01, certPath: BASE.certPath }, "deploy"), /not valid for the deploy operation/);
  });

  it("always names the agent that owns the webroot", async () => {
    const payload = { ...BASE, ...HTTP01 };
    const unassigned = database();
    await assert.rejects(createJob(unassigned, "issue", payload), /must be assigned to that agent/);
    assert.equal(unassigned.inserted.length, 0);

    const owned = { key_mode: "agent-local", status: "active", source: "agent_issuance", deployed_agent_id: AGENT };
    const routing = (row, body) =>
      preflightManualRenewalRouting({ client: database(row), workspaceId: WORKSPACE, certificateId: CERTIFICATE, payload: body });
    assert.equal((await routing(owned, payload)).assignedAgentId, AGENT);
    assert.equal((await routing(owned, { ...BASE, ...DNS01 })).assignedAgentId, null, "DNS-01 routing is unchanged");

    const renewal = database(owned);
    await assert.rejects(createJob(renewal, "renew", payload), /job inserted/);
    assert.ok(renewal.inserted[0].includes(AGENT));

    const retired = database({ ...owned, deployment_agent_status: "retired" });
    await assert.rejects(createJob(retired, "renew", payload), { message: /replacement host/, agentRetired: true });
    assert.equal(retired.inserted.length, 0);

    const windows = database({ ...owned, deployment_agent_platform: "win32" });
    const refused = { code: "CERTOPS_HTTP01_PLATFORM_UNSUPPORTED", message: /Use DNS-01/ };
    await assert.rejects(createJob(windows, "renew", payload), refused);
    await assert.rejects(routing({ ...owned, deployment_agent_platform: "win32" }, payload), refused);
    assert.equal(windows.inserted.length, 0);
    for (const deployment_agent_platform of ["linux", null]) {
      const allowed = database({ ...owned, deployment_agent_platform });
      await assert.rejects(createJob(allowed, "renew", payload), /job inserted/);
    }

    const orphan = database({ ...owned, deployed_agent_id: null });
    await assert.rejects(createJob(orphan, "renew", payload), { code: "CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE" });
    assert.equal(orphan.inserted.length, 0);
  });

  it("refuses a different HTTP-01 owner in previews and job requests", async () => {
    const other = "44444444-4444-4444-8444-444444444444";
    const payload = { ...BASE, ...HTTP01 };
    const error = { code: "CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE" };
    for (const deployed_agent_id of [AGENT, null]) {
      const client = database({ key_mode: "agent-local", status: "active", source: "agent_filesystem", deployed_agent_id });
      await assert.rejects(preflightManualRenewalRouting({
        client, workspaceId: WORKSPACE, certificateId: CERTIFICATE, payload: { ...payload, assignedAgentId: other },
      }), error);
      await assert.rejects(createJob(client, "renew", payload, { assignedAgentId: other }), error);
      await assert.rejects(createJob(client, "renew", { ...payload, assignedAgentId: other }, { assignedAgentId: AGENT }), error);
      assert.equal(client.inserted.length, 0);
    }
  });
});

describe("HTTP-01 renewal profiles", () => {
  it("derives the profile from the issuance and rebuilds the same job", () => {
    const derived = deriveRenewalProfileFromIssuedCertificate({
      payload: { ...BASE, ...HTTP01 },
      certificate: { commonName: "app.example.com", subjectAltNames: ["app.example.com"] },
    });
    assert.deepEqual(derived.challenge, { type: "http-01", webrootRef: "site" });
    assert.equal("dns" in derived, false);
    const fields = executionFieldsFromRenewalProfile(derived);
    assert.equal(fields.challengeType, "http-01");
    assert.equal(fields.webrootRef, "site");
    assert.equal("dnsProvider" in fields || "dnsZone" in fields, false);
    assert.doesNotThrow(() => validateJobPayloadForOperation({ ...fields, renewalProfile: derived }, "renew"));
  });

  it("agrees with the published contract on valid and invalid profiles", () => {
    const accepts = new Ajv({ strict: false, formats: { uri: true, ipv4: true, ipv6: true, uuid: true } }).compile(profileSchema);
    const wildcard = { mode: "exact", sans: ["*.example.com"], allowWildcards: true };
    const cases = [
      [profile(), true],
      [http01Profile(), true],
      [profile({ challenge: { type: "http-01", webrootRef: "site" } }), false],
      [http01Profile({ challenge: null }), false],
      [http01Profile({ challenge: { type: "dns-01", webrootRef: "site" } }), false],
      [http01Profile({ challenge: { type: "http-01" } }), false],
      [http01Profile({ challenge: { type: "http-01", webrootRef: "../site" } }), false],
      [http01Profile({ challenge: { type: "http-01", webrootRef: "site", path: "/srv" } }), false],
      [http01Profile({ acme: { kind: "acme.sh", commandRef: "renew.web" } }), false],
      [http01Profile({ sanPolicy: wildcard }), false],
      [profile({ sanPolicy: wildcard }), true],
    ];
    for (const [candidate, valid] of cases) {
      const label = JSON.stringify([candidate.challenge, candidate.dns, candidate.sanPolicy, candidate.acme]);
      assert.equal(accepts(candidate), valid, `contract: ${label}`);
      if (valid) assert.doesNotThrow(() => validateRenewalProfile(candidate), label);
      else assert.throws(() => validateRenewalProfile(candidate), { code: "CERTOPS_RENEWAL_PROFILE_INVALID" }, label);
    }
  });

  it("refuses a renewal whose inventory names now include a wildcard", () => {
    const certificate = {
      profile_id: "profile-1",
      subject_alt_names: ["app.example.com", "*.example.com"],
      profile_public_metadata: {
        renewalProfile: http01Profile({ sanPolicy: { mode: "inherit", sans: ["app.example.com"], allowWildcards: true } }),
      },
    };
    assert.throws(() => resolveRenewalProfileSnapshot(certificate), /Use DNS-01/);
  });
});

describe("HTTP-01 renewal setup", () => {
  function setup(subjectAltNames, payload) {
    const created = [];
    const creator = renewalSetupJobCreator({
      certificateId: CERTIFICATE,
      countLocations: async () => 1,
      enqueueIntent: async () => {},
      createJob: async (options) => { created.push(options); return { job: { id: "job-1", mode: "real" }, created: true }; },
    });
    const client = { query: async () => ({ rows: [{
      id: CERTIFICATE, status: "active", key_mode: "agent-local", profile_id: null, deployed_cert_path: BASE.certPath,
      deployed_agent_id: AGENT, common_name: "app.example.com", subject_alt_names: subjectAltNames,
    }] }) };
    return creator({ client, workspaceId: WORKSPACE, payload }).then(() => created[0]);
  }

  it("uses the recorded path and agent", async () => {
    const job = await setup(["app.example.com"], { ...HTTP01, commandRef: "renew.web", caEndpoint: BASE.caEndpoint });
    assert.equal(job.assignedAgentId, AGENT);
    assert.equal(job.payload.webrootRef, "site");
    assert.equal(job.payload.certPath, BASE.certPath);
  });

  it("keeps the recorded DNS names even when a client omits them or changes their order", async () => {
    const names = ["DNS:app.example.com", "dns: Alias.Example.com.", "alias.example.com"];
    for (const validation of [HTTP01, DNS01]) {
      for (const reviewed of [{}, { sans: ["ALIAS.example.com", "app.example.com"] }]) {
        const job = await setup(names, { ...validation, ...reviewed });
        assert.deepEqual(job.payload.sans, ["app.example.com", "alias.example.com"]);
        assert.equal(job.payload.target.reference, "app.example.com");
      }
    }
  });

  it("refuses requests that change or silently drop recorded names", async () => {
    const names = ["app.example.com", "alias.example.com"];
    for (const sans of [null, [], [names[0]], [...names, "extra.example.com"]]) {
      await assert.rejects(setup(names, { ...DNS01, sans }), { code: "CERTOPS_JOB_EXECUTION_FIELD_INVALID" });
    }
    await assert.rejects(setup(["URI:example.com"], DNS01), /valid DNS name/);
    await assert.rejects(setup(Array.from({ length: 100 }, (_, i) => `host-${i}.example.com`), DNS01), /at most 100/);
  });

  it("refuses a recorded wildcard that the request does not mention", async () => {
    const names = ["app.example.com", "*.example.com"];
    await assert.rejects(setup(names, HTTP01), { code: "CERTOPS_JOB_EXECUTION_FIELD_INVALID", message: /Use DNS-01/ });
    assert.deepEqual((await setup(names, DNS01)).payload.sans, names);
  });
});

describe("HTTP-01 agent selection", () => {
  const agent = (overrides = {}) => ({
    id: AGENT, agentId: "web-1", name: "web-1", hostname: "web-1", platform: "linux", status: "active", agentKind: "normal",
    lastSeenAt: new Date(NOW - 30_000).toISOString(), createdAt: new Date(NOW - 86_400_000).toISOString(),
    agentVersion: "0.24.0", protocolVersion: "1.0.0", clockOffsetMs: 0, supportedOperations: ["renew"],
    targetSelectors: ["app.example.com"], dnsProviders: [], commandProfiles: ["renew.web"],
    declaredCapabilities: ["acme-http01-webroot-v1"], capabilitiesUpdatedAt: new Date(NOW).toISOString(), ...overrides,
  });
  const cases = [
    ["ready", {}, true],
    ["older build or no allowed webroot", { declaredCapabilities: [] }, false],
    ["stale declaration", { capabilitiesUpdatedAt: new Date(NOW - 30 * 86_400_000).toISOString() }, false],
    ["other platform", { platform: "win32" }, false],
  ];

  it("offers the job only to its own agent with a fresh declaration", () => {
    const evaluate = (candidate, job) => evaluateAgentJobEligibility({
      agent: candidate, job: { operation: "renew", payload: { ...BASE, ...HTTP01 }, ...job },
      compatibility: computeAgentCompatibility(candidate, {}), env: {}, now: NOW,
    });
    for (const [label, change, eligible] of cases) {
      const result = evaluate(agent(change), { assignedAgentId: AGENT });
      assert.equal(result.eligible, eligible, label);
      if (!eligible) assert.equal(result.reason, "acme_http01_capability_unavailable", label);
    }
    assert.equal(evaluate(agent(), {}).eligible, false);
    assert.equal(evaluate(agent({ id: "another" }), { assignedAgentId: AGENT }).reason, "assigned_agent_mismatch");
  });

  it("explains an offline dependency without allowing a claim from stale capabilities", () => {
    const { pendingReasonForJob } = service("jobPendingReason.js");
    const job = { operation: "renew", status: "pending", assignedAgentId: AGENT, payload: { ...BASE, ...HTTP01 } };
    const offline = agent({ status: "offline", compatibilityState: "compatible", capabilitiesUpdatedAt: new Date(0) });
    const check = candidate => evaluateAgentJobEligibility({
      agent: candidate, job, compatibility: { compatibilityState: "compatible" }, env: {}, now: NOW,
    });
    assert.equal(check(offline).reason, "acme_http01_capability_unavailable");
    assert.equal(check({ ...offline, status: "retired" }).reason, "agent_retired");
    assert.equal(pendingReasonForJob(job, offline).code, "agent_offline");
    assert.equal(pendingReasonForJob(job, { ...offline, status: "retired" }).code, "agent_retired");
    assert.match(pendingReasonForJob(job, { ...offline, status: "active" }).message, /execution\.enabled/);
  });

  it("shows the same answer as renewal health", () => {
    const health = (candidate, deployedAgentId = AGENT) => resolveRenewalPathForRow({
      certificateRow: {
        id: CERTIFICATE, status: "active", key_mode: "agent-local", source: "agent_issuance", profile_id: "profile-1",
        profile_status: "active", deployed_agent_id: deployedAgentId, discovery_agent_id: null,
        profile_public_metadata: { renewalProfile: http01Profile() },
      },
      agentIndex: {
        byRowId: new Map([[candidate.id, candidate]]), byAgentIdString: new Map([[candidate.agentId, candidate]]),
        retiredRowIds: new Set(candidate.status === "retired" ? [candidate.id] : []),
        retiredAgentIdStrings: new Set(), all: candidate.status === "retired" ? [] : [candidate],
      },
      env: {}, now: NOW,
    });
    for (const [label, change, eligible] of cases) {
      const result = health(agent(change));
      assert.equal(result.renewalPathState, eligible ? "healthy" : "unavailable", label);
      if (!eligible) assert.match(result.renewalPathSummary, /allowed webroot/, label);
    }
    const offline = agent({ lastSeenAt: new Date(NOW - 601_000), capabilitiesUpdatedAt: new Date(NOW - 601_000) });
    const result = health(offline);
    assert.equal(result.renewalPathReason, "agent_offline");
    assert.deepEqual(result.dependencies.map(item => item.agentRowId), [AGENT]);
    assert.equal(health({ ...offline, declaredCapabilities: [] }).renewalPathReason, "assigned_agent_ineligible");
    assert.match(health({ ...offline, status: "retired" }).renewalPathSummary, /replacement host/);
    assert.match(health(agent(), null).renewalPathSummary, /needs an owning agent/);
  });
});

describe("HTTP-01 signed job contract", () => {
  const signed = (overrides) => ({
    schemaVersion: 1, jobId: "job-1", workspaceId: WORKSPACE, agentId: "web-1", certificateId: CERTIFICATE, action: "renew",
    mode: "real", keyMode: "agent-local", requestedAt: "2026-12-22T12:00:00.000Z", ...BASE, ...overrides,
  });

  it("carries a webroot name and never both challenges", () => {
    const valid = (overrides) => validateSignedJob(signed(overrides)).valid;
    assert.equal(valid(DNS01), true);
    assert.equal(valid(HTTP01), true);
    for (const change of [
      { webrootRef: undefined }, { webrootRef: "/var/www/html" }, { challengeType: "tls-alpn-01" }, DNS01,
      { acmeKind: "acme.sh" }, { sans: ["*.example.com"] }, { action: "deploy" },
    ]) {
      assert.equal(valid(JSON.parse(JSON.stringify({ ...HTTP01, ...change }))), false, JSON.stringify(change));
    }
    assert.equal(valid({ webrootRef: "site" }), false);
  });
});
