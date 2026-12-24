const { expect, request, TestEnvironment, TestUtils } = require("./setup");
const {
  apiOrSaas,
  readFirstExisting,
  requireFirstExisting,
} = require("./variant-paths");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";

function normalizeMetadata(value) {
  if (!value || typeof value !== "string") return value || {};
  try {
    return JSON.parse(value);
  } catch (_err) {
    return {};
  }
}

function buildManyCertificates(count) {
  return Array.from({ length: count }, (_value, index) => ({
    id: `bulk-${index}`,
    name: `bulk-${index}.example.com`,
    domains: [`bulk-${index}.example.com`],
    expiration: "2099-12-31",
  }));
}

const { lookupDomain, normalizeRootDomain, parseDiscoveryLines } =
  requireFirstExisting(apiOrSaas("services/domainChecker"));
const {
  bridgeEndpointCertificateObservation,
  normalizeFingerprintSha256,
} = requireFirstExisting(apiOrSaas("services/certops/monitorBridge"));
const { pool } = requireFirstExisting(apiOrSaas("db/database"));

const paidPlanForDomainChecker = "pro";
const WWW_FINGERPRINT = "a".repeat(64);
const API_FINGERPRINT = "b".repeat(64);
const API_FINGERPRINT_COLON = API_FINGERPRINT.match(/../g)
  .join(":")
  .toUpperCase();
const SHA1_FINGERPRINT = "d".repeat(40);
const NONCANONICAL_PRIVATE_KEY_BODY = "FAKE-TEST-BODY";
const NONCANONICAL_PRIVATE_KEY_PEM = `-----begin rsa private key-----\n${NONCANONICAL_PRIVATE_KEY_BODY}\n-----end rsa private key-----`;

function walkKeys(value, visit) {
  if (Array.isArray(value)) {
    for (const item of value) walkKeys(item, visit);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, item] of Object.entries(value)) {
    visit(key);
    walkKeys(item, visit);
  }
}

function expectNoPrivateKeyFields(value) {
  const forbiddenFragments = [
    "private",
    "pkcs12",
    "pfx",
    "key_material",
    "key_pem",
    "key_der",
    "raw_key",
    "backup",
    "secret",
    "credential",
    "password",
  ];

  walkKeys(value, (key) => {
    for (const fragment of forbiddenFragments) {
      expect(
        key.toLowerCase().includes(fragment),
        `${key} looks like private-key custody`,
      ).to.equal(false);
    }
  });
  expect(JSON.stringify(value)).to.not.include("PRIVATE KEY");
}

describe("Domain checker discovery service integration", function () {
  this.timeout(60000);

  it("normalizes root domains from URLs and wildcards", () => {
    expect(normalizeRootDomain("https://*.Example.COM/path")).to.equal(
      "example.com",
    );
    expect(normalizeRootDomain("example.com.")).to.equal("example.com");
    expect(normalizeRootDomain("localhost")).to.equal(null);
  });

  it("parses Subfinder output and deduplicates hosts", () => {
    const parsed = parseDiscoveryLines(
      {
        subfinder: [
          JSON.stringify({ host: "www.example.com" }),
          JSON.stringify({ host: "api.example.com" }),
          JSON.stringify({ host: "cdn.example.com" }),
          JSON.stringify({ host: "ignored.other" }),
        ],
      },
      "example.com",
    );

    expect(parsed.items.map((item) => item.name)).to.deep.equal([
      "api.example.com",
      "cdn.example.com",
      "www.example.com",
    ]);
    expect(
      parsed.items.find((item) => item.name === "www.example.com").sources,
    ).to.deep.equal(["subfinder"]);
    expect(parsed.items.every((item) => item.checked)).to.equal(true);
  });

  it("returns results when Subfinder succeeds", async () => {
    const runBinary = async ({ onLine }) => {
      onLine(JSON.stringify({ host: "www.example.com" }));
    };

    const result = await lookupDomain("example.com", {
      workspaceId: "integration-partial",
      runBinary,
    });

    expect(result.items).to.have.length(1);
    expect(result.partial).to.equal(false);
    expect(result.toolErrors).to.have.length(0);
  });

  it("fails when all discovery tools fail", async () => {
    const runBinary = async () => {
      throw Object.assign(new Error("tool failed"), {
        code: "DOMAIN_CHECKER_BINARY_FAILED",
      });
    };

    let error;
    try {
      await lookupDomain("example.com", {
        workspaceId: "integration-failed",
        runBinary,
      });
    } catch (caught) {
      error = caught;
    }

    expect(error).to.exist;
    expect(error.message).to.include("All domain discovery sources failed");
    expect(error.toolErrors).to.have.length(1);
  });

  it("maps all-tool timeouts to a timeout error", async () => {
    const runBinary = async () => {
      throw Object.assign(new Error("timeout"), {
        code: "DOMAIN_CHECKER_TOOL_TIMEOUT",
      });
    };

    let error;
    try {
      await lookupDomain("example.com", {
        workspaceId: "integration-timeout",
        runBinary,
      });
    } catch (caught) {
      error = caught;
    }

    expect(error).to.exist;
    expect(error.code).to.equal("DOMAIN_CHECKER_TIMEOUT");
  });

  it("enforces one active lookup per workspace and domain", async () => {
    const releases = [];
    const runBinary = () =>
      new Promise((resolve) => {
        releases.push(resolve);
      });

    const first = lookupDomain("example.com", {
      workspaceId: "integration-busy",
      runBinary,
    });

    let error;
    try {
      await lookupDomain("example.com", {
        workspaceId: "integration-busy",
        runBinary,
      });
    } catch (caught) {
      error = caught;
    }

    expect(error).to.exist;
    expect(error.code).to.equal("DOMAIN_CHECKER_BUSY");
    releases.forEach((release) => release());
    await first;
  });

  it("caps results at the configured maximum and reports truncation", async () => {
    const runBinary = async ({ args, onLine }) => {
      if (args[0] === "enum") return;
      for (let index = 0; index < 3; index += 1) {
        onLine(JSON.stringify({ host: `host${index}.example.com` }));
      }
    };

    const result = await lookupDomain("example.com", {
      workspaceId: "integration-cap",
      runBinary,
      maxResults: 2,
    });

    expect(result.items).to.have.length(2);
    expect(result.meta.truncated).to.equal(true);
  });

  it("keeps dedicated domain checker lookup rate-limit wiring", () => {
    const source = readFirstExisting(apiOrSaas("middleware/rateLimit.js"));

    expect(source).to.include("DOMAIN_CHECKER_LOOKUP_RATE_LIMIT_WINDOW_MS");
    expect(source).to.include("DOMAIN_CHECKER_LOOKUP_RATE_LIMIT_MAX");
    expect(source).to.include("DOMAIN_CHECKER_RATE_LIMITED");
  });

  it("normalizes only SHA-256 fingerprints for the CertOps bridge", () => {
    expect(normalizeFingerprintSha256(API_FINGERPRINT_COLON)).to.equal(
      API_FINGERPRINT,
    );
    expect(normalizeFingerprintSha256(SHA1_FINGERPRINT)).to.equal(null);
    expect(normalizeFingerprintSha256("not-a-fingerprint")).to.equal(null);
  });
});

describe("Domain checker API import integration", function () {
  this.timeout(60000);

  let testUser;
  let session;
  let workspaceId;

  before(async () => {
    await TestEnvironment.setup();
    testUser = await TestUtils.createVerifiedTestUser(
      null,
      "SecureTest123!@#",
      null,
      paidPlanForDomainChecker,
    );
    session = await TestUtils.loginTestUser(testUser.email, "SecureTest123!@#");
    workspaceId = await TestUtils.ensureTestWorkspace(session.cookie);
  });

  after(async () => {
    if (workspaceId) {
      await TestUtils.execQuery(
        "DELETE FROM audit_events WHERE workspace_id = $1 AND action IN ('DOMAIN_CHECKER_LOOKUP', 'DOMAIN_CHECKER_IMPORT')",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM certificate_instances WHERE workspace_id = $1",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM certificate_targets WHERE workspace_id = $1 AND source IN ('domain_checker', 'endpoint_monitor')",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM managed_certificates WHERE workspace_id = $1 AND source IN ('domain_checker', 'endpoint_monitor')",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM domain_monitors WHERE workspace_id = $1 AND url LIKE 'https://%.example.com'",
        [workspaceId],
      );
      await TestUtils.execQuery(
        "DELETE FROM tokens WHERE workspace_id = $1 AND notes ILIKE '%Imported by domain checker%'",
        [workspaceId],
      );
    }
    if (testUser?.email && session?.cookie) {
      await TestUtils.cleanupTestUser(testUser.email, session.cookie);
    }
  });

  it("rejects unauthenticated and invalid import requests", async () => {
    await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .send({ domain: "example.com", certificates: [] })
      .expect(401);

    const invalidDomain = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({ domain: "localhost", certificates: [{ id: "one" }] })
      .expect(400);
    expect(invalidDomain.body.code).to.equal("INVALID_DOMAIN");

    const noneSelected = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({ domain: "example.com", certificates: [] })
      .expect(400);
    expect(noneSelected.body.code).to.equal("NO_CERTIFICATES_SELECTED");

    const tooMany = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({
        domain: "example.com",
        certificates: buildManyCertificates(50001),
      })
      .expect(400);
    expect(tooMany.body.code).to.equal("TOO_MANY_CERTIFICATES");

    const privateKey = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({
        domain: "example.com",
        certificates: [
          {
            id: "private-key-rejected",
            name: "www.example.com",
            domains: ["www.example.com"],
            expiration: "2099-12-31",
            certificatePem:
              "-----BEGIN PRIVATE KEY-----\nRkFLRS1LRVk=\n-----END PRIVATE KEY-----",
          },
        ],
      })
      .expect(422);
    expect(privateKey.body.code).to.equal("PRIVATE_KEY_MATERIAL_REJECTED");
    expect(JSON.stringify(privateKey.body)).to.not.include("RkFLRS1LRVk");
  });

  it("records which import a batch belongs to", async () => {
    const send = (importRun) =>
      request(BASE)
        .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
        .set("Cookie", session.cookie)
        .send({
          domain: "example.com",
          importRun,
          certificates: [
            {
              id: "batch",
              name: "batch.example.com",
              domains: ["batch.example.com"],
              expiration: "2099-12-31",
            },
          ],
        });
    const id = "readiness-batch-0001";
    for (const invalid of [
      { id: "short", total: 1 },
      { id, total: 0 },
      { id, total: "2" },
      "text",
    ]) {
      const rejected = await send(invalid).expect(400);
      expect(rejected.body.code).to.equal("INVALID_IMPORT_RUN");
    }
    expect((await send({ id, total: 2 })).status).to.be.lessThan(300);
    const events = await TestUtils.execQuery(
      `SELECT metadata FROM audit_events
        WHERE workspace_id = $1 AND action = 'DOMAIN_CHECKER_IMPORT'
          AND metadata->>'import_id' = $2`,
      [workspaceId, id],
    );
    expect(events.rows).to.have.length(1);
    expect(events.rows[0].metadata.import_total).to.equal(2);
  });

  it("rejects noncanonical private-key-like import payloads before persistence", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({
        domain: "example.com",
        certificates: [
          {
            id: "noncanonical-private-key-rejected",
            name: "keyprobe.example.com",
            domains: ["keyprobe.example.com"],
            expiration: "2099-12-31",
            issuer: "Probe CA",
            subject: NONCANONICAL_PRIVATE_KEY_PEM,
            certificatePem: NONCANONICAL_PRIVATE_KEY_PEM,
            fingerprint: WWW_FINGERPRINT,
            sources: ["subfinder", NONCANONICAL_PRIVATE_KEY_PEM],
          },
        ],
        monitorOptions: { enabled: true },
      })
      .expect(422);

    expect(response.body.code).to.equal("PRIVATE_KEY_MATERIAL_REJECTED");
    expect(JSON.stringify(response.body)).to.not.include(
      NONCANONICAL_PRIVATE_KEY_BODY,
    );

    const tokenRows = await TestUtils.execQuery(
      "SELECT id FROM tokens WHERE workspace_id = $1 AND name = $2",
      [workspaceId, "keyprobe.example.com"],
    );
    expect(tokenRows.rows).to.have.length(0);

    const monitorRows = await TestUtils.execQuery(
      "SELECT id FROM domain_monitors WHERE workspace_id = $1 AND url = $2",
      [workspaceId, "https://keyprobe.example.com"],
    );
    expect(monitorRows.rows).to.have.length(0);

    const certopsRows = await TestUtils.execQuery(
      `SELECT ci.id
         FROM certificate_instances ci
         JOIN certificate_targets ct
           ON ct.workspace_id = ci.workspace_id AND ct.id = ci.target_id
        WHERE ci.workspace_id = $1
          AND ct.url = $2`,
      [workspaceId, "https://keyprobe.example.com"],
    );
    expect(certopsRows.rows).to.have.length(0);
  });

  it("imports discovered SSL tokens and populates CertOps on monitor observations", async () => {
    const certificates = [
      {
        id: "disc-www",
        name: "www.example.com",
        domains: ["www.example.com"],
        expiration: "2099-02-03",
        issuer: "Integration Test CA",
        subject: "CN=www.example.com",
        serialNumber: "serial-www",
        fingerprint: WWW_FINGERPRINT,
        sources: ["subfinder"],
      },
      {
        id: "disc-api",
        name: "api.example.com",
        domains: ["api.example.com"],
        validTo: "2099-02-04",
        issuerName: "Integration Test CA 2",
        commonName: "api.example.com",
        sourceCertId: "source-api",
        fingerprint: API_FINGERPRINT_COLON,
        sources: ["subfinder"],
      },
      {
        id: "disc-sha1",
        name: "sha1.example.com",
        domains: ["sha1.example.com"],
        expiration: "2099-02-06",
        issuer: "Integration Test CA 3",
        subject: "CN=sha1.example.com",
        serialNumber: "serial-sha1",
        fingerprint: SHA1_FINGERPRINT,
        sources: ["subfinder"],
      },
      {
        id: "disc-outside",
        name: "outside.invalid",
        domains: ["outside.invalid"],
        expiration: "2099-02-05",
        sources: ["subfinder"],
      },
      {
        id: "disc-empty",
        name: "outside.invalid",
        domains: ["outside.invalid"],
        sources: ["subfinder"],
      },
    ];

    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({
        domain: "example.com",
        certificates,
        monitorOptions: {
          enabled: true,
          health_check_enabled: false,
          check_interval: "daily",
          alert_after_failures: 3,
        },
      })
      .expect(201);

    expect(response.body.imported).to.have.length(3);
    expect(response.body.skipped).to.have.length(2);
    expect(response.body.skippedCounts).to.deep.equal({
      duplicate: 0,
      invalid: 2,
    });
    expect(response.body.monitors).to.deep.equal({ created: 3, existing: 0 });
    expect(
      response.body.skipped.map((entry) => entry.detail).sort(),
    ).to.deep.equal([
      "no_matching_domains",
      "no_matching_domains_and_missing_expiration",
    ]);

    expect(
      response.body.imported.every(
        (entry) => Number.isInteger(entry.tokenId) && entry.tokenId > 0,
      ),
    ).to.equal(true);
    const tokenIds = response.body.imported.map((entry) => entry.tokenId);
    expect(new Set(tokenIds).size).to.equal(tokenIds.length);
    const importedTokenByName = Object.fromEntries(
      response.body.imported.map((entry) => [entry.name, entry.tokenId]),
    );
    const tokenRows = await TestUtils.execQuery(
      `SELECT id, name, type, category, issuer, subject, domains, notes
         FROM tokens
        WHERE id = ANY($1::int[])
        ORDER BY name`,
      [tokenIds],
    );
    expect(tokenRows.rows).to.have.length(3);
    expect(tokenRows.rows.every((row) => row.type === "ssl_cert")).to.equal(
      true,
    );
    expect(tokenRows.rows.every((row) => row.category === "cert")).to.equal(
      true,
    );
    expect(
      tokenRows.rows.some((row) => row.domains.includes("www.example.com")),
    ).to.equal(true);
    expect(
      tokenRows.rows.some((row) =>
        row.notes.includes("domain checker source id: source-api"),
      ),
    ).to.equal(true);

    const monitors = await TestUtils.execQuery(
      `SELECT id, url, token_id, health_check_enabled, check_interval, alert_after_failures
         FROM domain_monitors
        WHERE workspace_id = $1 AND url = ANY($2::text[])
        ORDER BY url`,
      [
        workspaceId,
        [
          "https://api.example.com",
          "https://sha1.example.com",
          "https://www.example.com",
        ],
      ],
    );
    expect(monitors.rows).to.have.length(3);
    expect(monitors.rows.map((row) => row.url)).to.deep.equal([
      "https://api.example.com",
      "https://sha1.example.com",
      "https://www.example.com",
    ]);
    expect(
      monitors.rows.every((row) => row.health_check_enabled === false),
    ).to.equal(true);
    expect(
      monitors.rows.every((row) => row.check_interval === "daily"),
    ).to.equal(true);
    expect(
      monitors.rows.every((row) => Number(row.alert_after_failures) === 3),
    ).to.equal(true);
    expect(monitors.rows.every((row) => tokenIds.includes(row.token_id))).to.equal(
      true,
    );
    const monitorByUrl = Object.fromEntries(
      monitors.rows.map((row) => [row.url, row]),
    );
    expect(monitorByUrl["https://api.example.com"].token_id).to.equal(
      importedTokenByName["api.example.com"],
    );
    expect(monitorByUrl["https://sha1.example.com"].token_id).to.equal(
      importedTokenByName["sha1.example.com"],
    );
    expect(monitorByUrl["https://www.example.com"].token_id).to.equal(
      importedTokenByName["www.example.com"],
    );

    const certopsRows = await TestUtils.execQuery(
      `SELECT
          ci.id,
          ci.workspace_id,
          ci.domain_monitor_id,
          ci.token_id,
          ci.target_id,
          ci.managed_certificate_id,
          ci.observed_fingerprint_sha256,
          ci.observed_subject,
          ci.observed_issuer,
          ci.observed_not_after,
          ci.public_metadata AS instance_metadata,
          ct.url,
          ct.workspace_id AS target_workspace_id,
          ct.token_id AS target_token_id,
          ct.public_metadata AS target_metadata,
          mc.workspace_id AS certificate_workspace_id,
          mc.token_id AS managed_token_id,
          mc.fingerprint_sha256,
          mc.certificate_pem,
          mc.public_metadata AS certificate_metadata
         FROM certificate_instances ci
         JOIN certificate_targets ct
           ON ct.workspace_id = ci.workspace_id AND ct.id = ci.target_id
         JOIN managed_certificates mc
           ON mc.workspace_id = ci.workspace_id
          AND mc.id = ci.managed_certificate_id
        WHERE ci.workspace_id = $1
          AND ct.url = ANY($2::text[])
        ORDER BY ct.url`,
      [
        workspaceId,
        [
          "https://api.example.com",
          "https://sha1.example.com",
          "https://www.example.com",
        ],
      ],
    );
    expect(certopsRows.rows).to.have.length(3);

    const certopsByUrl = Object.fromEntries(
      certopsRows.rows.map((row) => [row.url, row]),
    );
    expect(certopsByUrl["https://api.example.com"].fingerprint_sha256).to.equal(
      API_FINGERPRINT,
    );
    expect(certopsByUrl["https://www.example.com"].fingerprint_sha256).to.equal(
      WWW_FINGERPRINT,
    );
    expect(certopsByUrl["https://sha1.example.com"].fingerprint_sha256).to.equal(
      null,
    );
    expect(
      certopsByUrl["https://sha1.example.com"].observed_fingerprint_sha256,
    ).to.equal(null);
    const expectedTokenNameByUrl = {
      "https://api.example.com": "api.example.com",
      "https://sha1.example.com": "sha1.example.com",
      "https://www.example.com": "www.example.com",
    };
    for (const [url, tokenName] of Object.entries(expectedTokenNameByUrl)) {
      const expectedTokenId = importedTokenByName[tokenName];
      expect(certopsByUrl[url].token_id).to.equal(expectedTokenId);
      expect(certopsByUrl[url].target_token_id).to.equal(expectedTokenId);
      expect(certopsByUrl[url].managed_token_id).to.equal(expectedTokenId);
      expect(certopsByUrl[url].managed_token_id).to.not.equal(null);
    }
    for (const row of certopsRows.rows) {
      expect(row.workspace_id).to.equal(workspaceId);
      expect(row.target_workspace_id).to.equal(workspaceId);
      expect(row.certificate_workspace_id).to.equal(workspaceId);
      expect(row.certificate_pem).to.equal(null);
      expect(row.observed_not_after).to.not.equal(null);
      expectNoPrivateKeyFields(normalizeMetadata(row.instance_metadata));
      expectNoPrivateKeyFields(normalizeMetadata(row.target_metadata));
      expectNoPrivateKeyFields(normalizeMetadata(row.certificate_metadata));
    }

    const wwwRow = certopsByUrl["https://www.example.com"];
    // Existing monitor rechecks enter the same bridge; repeated observations
    // update the existing instance instead of creating backfill duplicates.
    const repeatedObservation = await bridgeEndpointCertificateObservation({
      dbPool: pool,
      env: { CERTOPS_ENABLED: "true" },
      workspaceId,
      domainMonitorId: wwwRow.domain_monitor_id,
      tokenId: wwwRow.token_id,
      url: wwwRow.url,
      hostname: "www.example.com",
      source: "domain_checker",
      sourceRef: "disc-www",
      certificate: {
        issuer: "Integration Test CA",
        subject: "CN=www.example.com",
        serialNumber: "serial-www",
        fingerprintSha256: WWW_FINGERPRINT,
        notAfter: "2099-02-03",
      },
    });
    expect(repeatedObservation.instance.id).to.equal(wwwRow.id);
    const repeatedCount = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS count
         FROM certificate_instances
        WHERE workspace_id = $1
          AND target_id = $2
          AND managed_certificate_id = $3`,
      [workspaceId, wwwRow.target_id, wwwRow.managed_certificate_id],
    );
    expect(repeatedCount.rows[0].count).to.equal(1);
    const repeatedTokenLinks = await TestUtils.execQuery(
      `SELECT ci.token_id,
              ct.token_id AS target_token_id,
              mc.token_id AS managed_token_id
         FROM certificate_instances ci
         JOIN certificate_targets ct
           ON ct.workspace_id = ci.workspace_id AND ct.id = ci.target_id
         JOIN managed_certificates mc
           ON mc.workspace_id = ci.workspace_id
          AND mc.id = ci.managed_certificate_id
        WHERE ci.workspace_id = $1
          AND ci.id = $2`,
      [workspaceId, wwwRow.id],
    );
    expect(repeatedTokenLinks.rows).to.have.length(1);
    expect(repeatedTokenLinks.rows[0].token_id).to.equal(
      importedTokenByName["www.example.com"],
    );
    expect(repeatedTokenLinks.rows[0].target_token_id).to.equal(
      importedTokenByName["www.example.com"],
    );
    expect(repeatedTokenLinks.rows[0].managed_token_id).to.equal(
      importedTokenByName["www.example.com"],
    );
    expect(repeatedTokenLinks.rows[0].managed_token_id).to.not.equal(null);

    const disabledFingerprint = "c".repeat(64);
    const disabledObservation = await bridgeEndpointCertificateObservation({
      dbPool: pool,
      env: { CERTOPS_ENABLED: "false" },
      workspaceId,
      domainMonitorId: wwwRow.domain_monitor_id,
      tokenId: wwwRow.token_id,
      url: wwwRow.url,
      hostname: "www.example.com",
      source: "domain_checker",
      sourceRef: "disabled-observation",
      certificate: {
        issuer: "Integration Test CA",
        subject: "CN=www.example.com",
        fingerprintSha256: disabledFingerprint,
        notAfter: "2099-02-03",
      },
    });
    expect(disabledObservation.skipped).to.equal(true);
    expect(disabledObservation.reason).to.equal("certops_disabled");
    const disabledRows = await TestUtils.execQuery(
      `SELECT id
         FROM managed_certificates
        WHERE workspace_id = $1
          AND fingerprint_sha256 = $2`,
      [workspaceId, disabledFingerprint],
    );
    expect(disabledRows.rows).to.have.length(0);

    const audit = await TestUtils.execQuery(
      `SELECT metadata
         FROM audit_events
        WHERE workspace_id = $1 AND action = 'DOMAIN_CHECKER_IMPORT'
        ORDER BY occurred_at DESC
        LIMIT 1`,
      [workspaceId],
    );
    expect(audit.rowCount).to.equal(1);
    const metadata = normalizeMetadata(audit.rows[0].metadata);
    expect(metadata.domain).to.equal("example.com");
    expect(metadata.source).to.equal("subfinder");
    expect(metadata.submitted).to.equal(5);
    expect(metadata.imported).to.equal(3);
    expect(metadata.skipped).to.equal(2);
    expect(metadata.skipped_invalid).to.equal(2);
    expect(metadata.skipped_duplicate).to.equal(0);
    expect(metadata.skipped_unreachable).to.equal(0);
    expect(metadata.skipped_other_invalid).to.equal(2);
    expect(metadata.create_monitors).to.equal(true);
    expect(metadata.monitors_created).to.equal(3);
    expect(metadata.monitor_health_check_enabled).to.equal(false);
    expect(metadata.monitor_check_interval).to.equal("daily");
    expect(metadata.monitor_alert_after_failures).to.equal(3);
  });

  it("deduplicates repeated imports by domain checker source id and certificate shape", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/domain-checker/import`)
      .set("Cookie", session.cookie)
      .send({
        domain: "example.com",
        certificates: [
          {
            id: "disc-www-repeat",
            name: "www.example.com",
            domains: ["www.example.com"],
            expiration: "2099-02-03",
            issuer: "Integration Test CA",
            subject: "CN=www.example.com",
            sources: ["subfinder"],
          },
          {
            id: "disc-api-repeat",
            name: "api.example.com",
            domains: ["api.example.com"],
            validTo: "2099-02-04",
            issuerName: "Integration Test CA 2",
            commonName: "api.example.com",
            sourceCertId: "source-api",
            sources: ["subfinder"],
          },
        ],
        monitorOptions: {
          enabled: true,
          health_check_enabled: false,
          check_interval: "daily",
          alert_after_failures: 3,
        },
      })
      .expect(201);

    expect(response.body.imported).to.have.length(0);
    expect(response.body.skippedCounts).to.deep.equal({
      duplicate: 2,
      invalid: 0,
    });
    expect(response.body.skipped.map((entry) => entry.reason)).to.deep.equal([
      "duplicate",
      "duplicate",
    ]);
    expect(
      response.body.skipped.map((entry) => entry.detail).sort(),
    ).to.deep.equal([
      "existing_token_for_domain_checker_source_id",
      "existing_token_for_expiration_issuer_and_domain",
    ]);
  });
});
