"use strict";

/**
 * HTTP-01 issue jobs need a Linux agent. A manual issue job that names an
 * agent reporting another platform is refused before any identity or job row
 * is written. An agent with no known platform keeps the existing behaviour.
 */

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const {
  CERTOPS_HTTP01_PLATFORM_UNSUPPORTED,
  createCertificateIssuanceJob,
} = require(
  path.resolve(__dirname, "../../apps/api/services/certops/issuance.js"),
);

const WORKSPACE_A = "11111111-1111-4111-8111-111111111111";
const AGENT_ID = "44444444-4444-4444-8444-444444444444";
const NEW_CERT_ID = "22222222-2222-4222-8222-222222222222";

function request({ platform, payload = {} } = {}) {
  return {
    workspaceId: WORKSPACE_A,
    idempotencyKey: "http01-web-01",
    assignedAgentId: AGENT_ID,
    payload: {
      target: { type: "domain", reference: "web-01.example.com" },
      commandRef: "certbot-csr",
      caEndpoint: "https://acme-staging-v02.api.letsencrypt.org/directory",
      certPath: "/etc/ssl/tokentimer/web-01.example.com.pem",
      challengeType: "http-01",
      webrootRef: "web-root",
      ...payload,
    },
    client: stubClient({ platform }),
  };
}

function stubClient({ platform }) {
  const state = { inserts: 0 };
  const client = {
    state,
    query: async (text, params) => {
      const sql = typeof text === "string" ? text : text?.text || "";
      if (sql.includes("pg_advisory_xact_lock")) return { rows: [] };
      if (sql.includes("FROM certops_agents")) {
        assert.deepEqual(params, [WORKSPACE_A, AGENT_ID]);
        return { rows: platform === undefined ? [] : [{ platform }] };
      }
      if (sql.includes("deployed_cert_path = $3")) return { rows: [] };
      if (sql.includes("FROM managed_certificates") && sql.includes("source_ref")) return { rows: [] };
      if (sql.includes("FROM certificate_jobs") && sql.includes("idempotency_key")) return { rows: [] };
      if (sql.includes("INSERT INTO managed_certificates")) {
        state.inserts += 1;
        return { rows: [{ id: NEW_CERT_ID, status: "provisioning", source: "issuance", source_ref: params[3], common_name: params[4] }] };
      }
      throw new Error(`unexpected query: ${sql}`);
    },
  };
  return client;
}

function run(options) {
  let jobCreated = false;
  const promise = createCertificateIssuanceJob({
    ...options,
    jobCreatorOverride: async () => {
      jobCreated = true;
      return { job: { id: "job-1" }, created: true };
    },
  });
  return { promise, jobCreated: () => jobCreated };
}

describe("HTTP-01 issue jobs and agent platform", () => {
  it("refuses an HTTP-01 job for a Windows agent before any row is written", async () => {
    const req = request({ platform: "win32" });
    const attempt = run(req);
    await assert.rejects(attempt.promise, (error) => {
      assert.equal(error.code, CERTOPS_HTTP01_PLATFORM_UNSUPPORTED);
      assert.match(error.message, /Linux agent/);
      assert.match(error.message, /DNS-01/);
      return true;
    });
    assert.equal(attempt.jobCreated(), false);
    assert.equal(req.client.state.inserts, 0);
  });

  it("accepts an HTTP-01 job for a Linux agent", async () => {
    const attempt = run(request({ platform: "linux" }));
    const result = await attempt.promise;
    assert.equal(result.created, true);
    assert.equal(attempt.jobCreated(), true);
  });

  it("keeps today's behaviour when the agent platform is unknown", async () => {
    const attempt = run(request({ platform: null }));
    const result = await attempt.promise;
    assert.equal(result.created, true);
    assert.equal(attempt.jobCreated(), true);
  });

  it("does not apply the platform check to DNS-01 jobs", async () => {
    const attempt = run(request({
      platform: "win32",
      payload: { challengeType: undefined, webrootRef: undefined, dnsZone: "example.com", dnsProvider: "cloudflare" },
    }));
    const result = await attempt.promise;
    assert.equal(result.created, true);
    assert.equal(attempt.jobCreated(), true);
  });
});
