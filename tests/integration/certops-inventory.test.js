const { loadRootEnv } = require("../../scripts/load-root-env");

loadRootEnv();

const { expect, request, TestUtils } = require("./setup");
const { requireMigrateModule } = require("./variant-paths");
const { runMigrations } = requireMigrateModule();
const {
  countActiveManagedCertificates,
} = require("../../apps/api/services/certops/inventory");
const {
  bridgeEndpointCertificateObservation,
} = require("../../apps/api/services/certops/monitorBridge");
const { pool } = require("../../apps/api/db/database");

const BASE = process.env.TEST_API_URL || "http://localhost:4000";

const PUBLIC_LEAF_CERT = `
-----BEGIN CERTIFICATE-----
MIIDgjCCAmqgAwIBAgIUKJShixxx/7TH81hKwHE3UsvIFMkwDQYJKoZIhvcNAQEL
BQAwNDEYMBYGA1UEAwwPY2VydG9wcy5leGFtcGxlMRgwFgYDVQQKDA9Ub2tlblRp
bWVyIFRlc3QwHhcNMjYwNjI2MDA0MDU5WhcNMjcwNjI2MDA0MDU5WjA0MRgwFgYD
VQQDDA9jZXJ0b3BzLmV4YW1wbGUxGDAWBgNVBAoMD1Rva2VuVGltZXIgVGVzdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANoaAIgElNelqNg6TsY++HnK
rFeOgn7csJYu9AbFfQRAoFO592aVI9QdyejoGesSy+tDN06vJl411Ntz6caB2+fd
+qkllZ+c39IZEbp++PDp7dD+4aEC68tGoZ9F/9dOGRaZ4xSFp0W0+5hd8E5q4E9U
MSdc4cUjQKuZX+jwBQqy+SRxhhNh6GPVWg3Cr6W0F53yFxWlb8q+4cwOZg0AP7sK
2u8UvordGO3o4eiPsVtmRh87YeRnUDRuzPb4Mi/Fo9Cr+1Fq3Q3xdWH9LhP0DSmD
89Ho84nvn+DfM+Dbnb7PsmNgqOVictn/LxHMOrl1F04BkvY9rNuBkh7wHC7TOR8C
AwEAAaOBizCBiDAdBgNVHQ4EFgQUoOXgW3/xFso+3GDIpFqimZ2K2TUwHwYDVR0j
BBgwFoAUoOXgW3/xFso+3GDIpFqimZ2K2TUwDwYDVR0TAQH/BAUwAwEB/zA1BgNV
HREELjAsgg9jZXJ0b3BzLmV4YW1wbGWCE2FwaS5jZXJ0b3BzLmV4YW1wbGWHBH8A
AAEwDQYJKoZIhvcNAQELBQADggEBAGi4XAScskH5bdxNbXwtEqlep2eDyseUyulF
g2yILrkiA22+WveOZrmReuxHx+umHVAO4O6JtHwD1figZyKgCrMzrREqmRwGj6pb
jgaW6Eeck+zFh1cKTH6ZUYlN6yOHOhKR0nBnseSuoh/gEangQVLRug3SqCCi6GQI
aOAUKMHYsxTyfjtE2k7URQYy7fbfLW/k+68l+xI/ktwFlS+MncmrS+Lx+dWwxVCn
EucPyYnACaKyw2oY6kCVaW9OReglxzoFzLxZvqxyrA1LpWjzgJiR7nIpZCappsi9
gB1JS6DPep8dhLORucnHS/Opy2xOB0lB3kmNoh5bierJUVeReSc=
-----END CERTIFICATE-----
`;

const PUBLIC_CA_CERT = `
-----BEGIN CERTIFICATE-----
MIIDaDCCAlCgAwIBAgIUdCT2l9wFjDoFlfsF97QP3v7uq5IwDQYJKoZIhvcNAQEL
BQAwNDEYMBYGA1UEAwwPQ2VydE9wcyBUZXN0IENBMRgwFgYDVQQKDA9Ub2tlblRp
bWVyIFRlc3QwHhcNMjYwNjI2MDA0MTA3WhcNMjgwNjI1MDA0MTA3WjA0MRgwFgYD
VQQDDA9DZXJ0T3BzIFRlc3QgQ0ExGDAWBgNVBAoMD1Rva2VuVGltZXIgVGVzdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANupE0mTV+O2+WJOXL/nj/Cw
JzVE6KVygV/W8MZWg3yN+FFzO/o+AcCxJlRgnDdkF9P8CWmhsDZ4GfVZtTfjuQeT
lu2Y5LG3fDGN3cxJovrbGjA1TbIRIODE7C5jAPJMvwmXE9PJO0nJnuhE15xKU7IZ
2zk6fO/TwG7FfCqS9NBccbtHKB9sV/4dBf2GZ1eT8VMWLeUPrKFbAitQ7tgFb6h2
MLKfMjfqbW+IYchp53YSPS8k/alXJRi84Ev6tDASrZoaYTjRO0Ps1QFa9tVBAQLg
fa/4IpcXZmItiTYZlVAHN90WhbxZOiY5GiirZWWLkcUv9pSOHv07awzDolek/MkC
AwEAAaNyMHAwHQYDVR0OBBYEFMET4X2O2V7eGtpu6k8TjKLtf6AxMB8GA1UdIwQY
MBaAFMET4X2O2V7eGtpu6k8TjKLtf6AxMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0R
BBYwFIISY2EuY2VydG9wcy5leGFtcGxlMA0GCSqGSIb3DQEBCwUAA4IBAQBUjILj
UB9s79qPbzSVE4uZ+zMatfiOxG4PnF46iNJg1iRJJ1w3FOcjlj1FxO19RsRlqyOf
2rICSmyiSGundtu7u7cFVK0OFhNr8Da9ugm0tqiHh5ZtwGCfbDirLDIwPuL2nelR
8bk/cUepTFC1NAmRRa8cX3HgaEzY8YFThZ/JR1ps0/iWOMxC1MWdSNPgSrgX2DQ1
Wyd4gytVWmsBFmV4Xvc2wshwjy56jm60KaaNAWN/N6xSL5ay5+ImaBm1g2rapCMU
WXYC1Jw/NQfgLOwRIlX/AmpCib6udusu0XruVpYvBu9E2RxbaRto34iLQdUtrNN/
o9wtTp83p6p21Okl
-----END CERTIFICATE-----
`;

const PRIVATE_KEY_PEM = `
-----BEGIN RSA PRIVATE KEY-----
RkFLRS1OT1QtQS1SRUFMLUtFWQ==
-----END RSA PRIVATE KEY-----
`;

async function primaryWorkspaceId(session) {
  const response = await request(BASE)
    .get("/api/v1/workspaces?limit=50&offset=0")
    .set("Cookie", session.cookie)
    .expect(200);
  return response.body.items[0].id;
}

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

function formatDateYmd(value) {
  if (!value) return null;
  if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}/.test(value)) {
    return value.slice(0, 10);
  }
  if (value instanceof Date) {
    const year = value.getFullYear();
    const month = String(value.getMonth() + 1).padStart(2, "0");
    const day = String(value.getDate()).padStart(2, "0");
    return `${year}-${month}-${day}`;
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString().slice(0, 10);
}

async function expectLinkedSslToken(certificate, expectedWorkspaceId) {
  expect(Number.isInteger(certificate.tokenId)).to.equal(true);
  expect(certificate.tokenId).to.be.greaterThan(0);

  const tokenRows = await TestUtils.execQuery(
    `SELECT id,
            workspace_id,
            user_id,
            created_by,
            name,
            expiration,
            type,
            category,
            issuer,
            serial_number,
            subject,
            domains,
            notes,
            imported_at
       FROM tokens
      WHERE id = $1`,
    [certificate.tokenId],
  );
  expect(tokenRows.rows).to.have.length(1);
  const token = tokenRows.rows[0];
  expect(token.workspace_id).to.equal(expectedWorkspaceId);
  expect(token.type).to.equal("ssl_cert");
  expect(token.category).to.equal("cert");
  expect(token.name).to.be.a("string");
  expect(token.name.length).to.be.greaterThan(2);
  expect(formatDateYmd(token.expiration)).to.equal(
    formatDateYmd(certificate.notAfter),
  );
  expect(token.issuer).to.equal(certificate.issuer);
  expect(token.serial_number).to.equal(certificate.serialNumber);
  expect(token.subject).to.be.a("string");
  expect(token.subject).to.include(certificate.commonName);
  expect(token.domains).to.include(certificate.commonName);
  for (const san of certificate.subjectAltNames || []) {
    expect(token.domains).to.include(san);
  }
  expect(token.notes).to.include("Imported by CertOps public PEM import.");
  expect(token.notes).to.include(
    `Fingerprint: ${certificate.fingerprintSha256}.`,
  );
  expect(token.imported_at).to.not.equal(null);
  expectNoPrivateKeyFields(token);

  const managedRows = await TestUtils.execQuery(
    `SELECT token_id
       FROM managed_certificates
      WHERE workspace_id = $1
        AND id = $2`,
    [expectedWorkspaceId, certificate.id],
  );
  expect(managedRows.rows).to.have.length(1);
  expect(managedRows.rows[0].token_id).to.equal(certificate.tokenId);
  expect(managedRows.rows[0].token_id).to.not.equal(null);

  return token;
}

async function managedCertificateRow(workspaceId, certificateId) {
  const rows = await TestUtils.execQuery(
    `SELECT id, workspace_id, token_id, status, fingerprint_sha256
       FROM managed_certificates
      WHERE workspace_id = $1
        AND id = $2`,
    [workspaceId, certificateId],
  );
  expect(rows.rows).to.have.length(1);
  return rows.rows[0];
}

async function tokenRow(tokenId) {
  const rows = await TestUtils.execQuery(
    `SELECT id, workspace_id, type, category, cert_lifecycle_status
       FROM tokens
      WHERE id = $1`,
    [tokenId],
  );
  expect(rows.rows).to.have.length(1);
  return rows.rows[0];
}

async function certificateInstanceCount(workspaceId, certificateId) {
  const rows = await TestUtils.execQuery(
    `SELECT COUNT(*)::int AS count
       FROM certificate_instances
      WHERE workspace_id = $1
        AND managed_certificate_id = $2`,
    [workspaceId, certificateId],
  );
  return rows.rows[0].count;
}

async function createWorkspaceToken(session, workspaceId, overrides = {}) {
  const tokenName = `${overrides.name || "CertOps token"} ${Date.now()} ${Math.random()
    .toString(36)
    .slice(2, 8)}`;
  const response = await request(BASE)
    .post("/api/tokens")
    .set("Cookie", session.cookie)
    .send({
      name: tokenName,
      type: "api_key",
      category: "key_secret",
      expiresAt: "2099-12-31",
      workspace_id: workspaceId,
      location: `certops-test-${Date.now()}-${Math.random()
        .toString(36)
        .slice(2, 8)}`,
      ...overrides,
    })
    .expect(201);
  return response.body;
}

const CERTIFICATE_INSTANCE_FIELDS = [
  "agent",
  "createdAt",
  "deploymentReference",
  "domainMonitorId",
  "id",
  "locationKind",
  "managedCertificateId",
  "observedAt",
  "observedFingerprintSha256",
  "observedIssuer",
  "observedNotAfter",
  "observedNotBefore",
  "observedRevocation",
  "observedSerialNumber",
  "observedSubject",
  "responsibleAgentId",
  "source",
  "sourceRef",
  "status",
  "target",
  "targetId",
  "tokenId",
  "updatedAt",
  "workspaceId",
].sort();

describe("CertOps inventory routes", function () {
  this.timeout(90000);

  let ownerUser;
  let ownerSession;
  let managerUser;
  let managerSession;
  let viewerUser;
  let viewerSession;
  let outsiderUser;
  let outsiderSession;
  let workspaceId;
  let outsiderWorkspaceId;
  let leafCertificate;
  let caCertificate;

  before(async () => {
    await runMigrations();

    ownerUser = await TestUtils.createVerifiedTestUser();
    ownerSession = await TestUtils.loginTestUser(
      ownerUser.email,
      "SecureTest123!@#",
    );
    workspaceId = await primaryWorkspaceId(ownerSession);

    managerUser = await TestUtils.createVerifiedTestUser();
    managerSession = await TestUtils.loginTestUser(
      managerUser.email,
      "SecureTest123!@#",
    );
    viewerUser = await TestUtils.createVerifiedTestUser();
    viewerSession = await TestUtils.loginTestUser(
      viewerUser.email,
      "SecureTest123!@#",
    );
    outsiderUser = await TestUtils.createVerifiedTestUser();
    outsiderSession = await TestUtils.loginTestUser(
      outsiderUser.email,
      "SecureTest123!@#",
    );
    outsiderWorkspaceId = await primaryWorkspaceId(outsiderSession);

    await TestUtils.execQuery(
      `INSERT INTO workspace_memberships (user_id, workspace_id, role, invited_by)
       VALUES ($1, $2, 'workspace_manager', $3), ($4, $2, 'viewer', $3)
       ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = EXCLUDED.role`,
      [managerUser.id, workspaceId, ownerUser.id, viewerUser.id],
    );
  });

  after(async () => {
    for (const [user, session] of [
      [ownerUser, ownerSession],
      [managerUser, managerSession],
      [viewerUser, viewerSession],
      [outsiderUser, outsiderSession],
    ]) {
      if (user?.email && session?.cookie) {
        await TestUtils.cleanupTestUser(user.email, session.cookie);
      }
    }
  });

  it("imports a public certificate and returns normalized inventory data", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({
        certificatePem: `\n\n${PUBLIC_LEAF_CERT}\n`,
        keyMode: "external-unknown",
        keyReference: "  vault://pki/web/example  ",
      })
      .expect(202);

    expect(response.body.count).to.equal(1);
    leafCertificate = response.body.items[0];
    expect(leafCertificate.schemaVersion).to.equal(1);
    expect(leafCertificate.workspaceId).to.equal(workspaceId);
    expect(leafCertificate.source).to.equal("import");
    expect(leafCertificate.commonName).to.equal("certops.example");
    expect(leafCertificate.subjectAltNames).to.include("api.certops.example");
    expect(leafCertificate.fingerprintSha256).to.match(/^[a-f0-9]{64}$/);
    expect(leafCertificate.spkiFingerprintSha256).to.match(/^[a-f0-9]{64}$/);
    expect(leafCertificate.notBefore).to.match(/^\d{4}-\d{2}-\d{2}T/);
    expect(leafCertificate.notAfter).to.match(/^\d{4}-\d{2}-\d{2}T/);
    await expectLinkedSslToken(leafCertificate, workspaceId);
    expect(leafCertificate.keyMode).to.equal("external-unknown");
    expect(leafCertificate.keyReference).to.equal("vault://pki/web/example");
    expect(leafCertificate.certificatePem).to.include("BEGIN CERTIFICATE");
    expectNoPrivateKeyFields(leafCertificate);
  });

  it("register endpoint creates and reuses the linked token", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_CA_CERT })
      .expect(201);

    expect(response.body.count).to.equal(1);
    const registered = response.body.items[0];
    caCertificate = registered;
    expect(registered.tokenId).to.not.equal(null);
    await expectLinkedSslToken(registered, workspaceId);

    const duplicate = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_CA_CERT })
      .expect(201);

    expect(duplicate.body.items[0].id).to.equal(registered.id);
    expect(duplicate.body.items[0].tokenId).to.equal(registered.tokenId);
  });

  it("accepts a valid external key mode", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({
        certificatePem: PUBLIC_CA_CERT,
        keyMode: " external-unknown ",
      })
      .expect(202);

    expect(response.body.count).to.equal(1);
    expect(response.body.items[0].keyMode).to.equal("external-unknown");
    expectNoPrivateKeyFields(response.body.items[0]);
  });

  it("rejects invalid keyMode with a controlled validation error", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({
        certificatePem: PUBLIC_LEAF_CERT,
        keyMode: "invalid-mode",
      });

    expect(response.status).to.equal(400);
    expect(response.body).to.deep.equal({
      error: "Invalid CertOps key mode",
      code: "CERTOPS_KEY_MODE_INVALID",
    });
    expect(Object.keys(response.body).sort()).to.deep.equal(["code", "error"]);
    expect(response.text).to.not.include("violates check constraint");
    expect(response.text).to.not.include("managed_certificates");
    expect(response.text).to.not.include("key_mode");
    expect(response.text).to.not.include("PUBLIC_LEAF_CERT");
    expectNoPrivateKeyFields(response.body);
  });

  it("normalizes an empty key reference to null", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_CA_CERT, keyReference: "   " })
      .expect(202);

    expect(response.body.count).to.equal(1);
    expect(response.body.items[0].keyReference).to.equal(null);
  });

  it("deduplicates by workspace and SHA-256 fingerprint", async () => {
    const duplicate = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_LEAF_CERT })
      .expect(201);

    expect(duplicate.body.count).to.equal(1);
    expect(duplicate.body.items[0].id).to.equal(leafCertificate.id);
    expect(duplicate.body.items[0].tokenId).to.equal(leafCertificate.tokenId);
    await expectLinkedSslToken(duplicate.body.items[0], workspaceId);

    await TestUtils.execQuery(
      `UPDATE managed_certificates
          SET token_id = NULL
        WHERE workspace_id = $1
          AND id = $2`,
      [workspaceId, leafCertificate.id],
    );
    const relink = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_LEAF_CERT })
      .expect(202);
    expect(relink.body.items[0].id).to.equal(leafCertificate.id);
    expect(relink.body.items[0].tokenId).to.equal(leafCertificate.tokenId);
    await expectLinkedSslToken(relink.body.items[0], workspaceId);

    const linkedTokens = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS count
         FROM tokens
        WHERE workspace_id = $1
          AND type = 'ssl_cert'
          AND notes ILIKE $2`,
      [
        workspaceId,
        `%Imported by CertOps public PEM import. Fingerprint: ${leafCertificate.fingerprintSha256}.%`,
      ],
    );
    expect(linkedTokens.rows[0].count).to.equal(1);

    const list = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", ownerSession.cookie)
      .expect(200);
    const matching = list.body.items.filter(
      (item) => item.fingerprintSha256 === leafCertificate.fingerprintSha256,
    );
    expect(matching).to.have.length(1);
  });

  it("allows a workspace manager to import a public certificate chain", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", managerSession.cookie)
      .send({ certificatePem: `${PUBLIC_LEAF_CERT}\n${PUBLIC_CA_CERT}` })
      .expect(202);

    expect(response.body.count).to.equal(2);
    expect(response.body.items.map((item) => item.commonName)).to.include(
      "CertOps Test CA",
    );
  });

  it("rolls back certificate import when the inventory audit write fails", async () => {
    await TestUtils.execQuery(`
      CREATE OR REPLACE FUNCTION fail_certops_inventory_audit_for_test()
      RETURNS trigger AS $$
      BEGIN
        IF NEW.action IN (
          'CERTOPS_CERTIFICATE_IMPORTED',
          'CERTOPS_CERTIFICATE_REGISTERED'
        ) THEN
          RAISE EXCEPTION 'forced CertOps inventory audit failure';
        END IF;
        RETURN NEW;
      END;
      $$ LANGUAGE plpgsql;
    `);
    await TestUtils.execQuery(`
      CREATE TRIGGER fail_certops_inventory_audit_for_test_trigger
      BEFORE INSERT ON audit_events
      FOR EACH ROW
      EXECUTE FUNCTION fail_certops_inventory_audit_for_test();
    `);

    try {
      const managedBefore = await TestUtils.execQuery(
        "SELECT COUNT(*)::int AS count FROM managed_certificates WHERE workspace_id = $1",
        [outsiderWorkspaceId],
      );
      const tokensBefore = await TestUtils.execQuery(
        `SELECT COUNT(*)::int AS count
           FROM tokens
          WHERE workspace_id = $1
            AND type = 'ssl_cert'
            AND notes ILIKE $2`,
        [
          outsiderWorkspaceId,
          "%Imported by CertOps public PEM import. Fingerprint:%",
        ],
      );

      const failedImport = await request(BASE)
        .post(`/api/v1/workspaces/${outsiderWorkspaceId}/certops/imports`)
        .set("Cookie", outsiderSession.cookie)
        .send({ certificatePem: PUBLIC_LEAF_CERT });
      expect(failedImport.status).to.equal(500);
      expect(failedImport.body.code).to.equal("INTERNAL_ERROR");
      expectNoPrivateKeyFields(failedImport.body);

      const failedRegister = await request(BASE)
        .post(`/api/v1/workspaces/${outsiderWorkspaceId}/certops/certificates`)
        .set("Cookie", outsiderSession.cookie)
        .send({ certificatePem: PUBLIC_CA_CERT });
      expect(failedRegister.status).to.equal(500);
      expect(failedRegister.body.code).to.equal("INTERNAL_ERROR");
      expectNoPrivateKeyFields(failedRegister.body);

      const managedAfter = await TestUtils.execQuery(
        "SELECT COUNT(*)::int AS count FROM managed_certificates WHERE workspace_id = $1",
        [outsiderWorkspaceId],
      );
      const tokensAfter = await TestUtils.execQuery(
        `SELECT COUNT(*)::int AS count
           FROM tokens
          WHERE workspace_id = $1
            AND type = 'ssl_cert'
            AND notes ILIKE $2`,
        [
          outsiderWorkspaceId,
          "%Imported by CertOps public PEM import. Fingerprint:%",
        ],
      );
      expect(managedAfter.rows[0].count).to.equal(managedBefore.rows[0].count);
      expect(tokensAfter.rows[0].count).to.equal(tokensBefore.rows[0].count);

      const audit = await TestUtils.execQuery(
        `SELECT action
           FROM audit_events
          WHERE workspace_id = $1
            AND action IN (
              'CERTOPS_CERTIFICATE_IMPORTED',
              'CERTOPS_CERTIFICATE_REGISTERED'
            )`,
        [outsiderWorkspaceId],
      );
      expect(audit.rows).to.have.length(0);
    } finally {
      await TestUtils.execQuery(
        "DROP TRIGGER IF EXISTS fail_certops_inventory_audit_for_test_trigger ON audit_events",
      );
      await TestUtils.execQuery(
        "DROP FUNCTION IF EXISTS fail_certops_inventory_audit_for_test()",
      );
    }
  });

  it("allows viewers to list and fetch certificates in their workspace", async () => {
    const list = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", viewerSession.cookie)
      .expect(200);

    expect(list.body.items.map((item) => item.id)).to.include(
      leafCertificate.id,
    );

    const detail = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${leafCertificate.id}`,
      )
      .set("Cookie", viewerSession.cookie)
      .expect(200);

    expect(detail.body.certificate.id).to.equal(leafCertificate.id);
    expect(detail.body.certificate.workspaceId).to.equal(workspaceId);
    expectNoPrivateKeyFields(detail.body.certificate);
  });

  it("allows viewers to list public certificate instance history", async () => {
    const sourceRef = `certops-inventory-route-${Date.now()}`;
    const target = await TestUtils.execQuery(
      `INSERT INTO certificate_targets (
         workspace_id,
         name,
         target_type,
         status,
         source,
         source_ref,
         hostname,
         url,
         deployment_reference
       )
       VALUES ($1, $2, 'endpoint', 'active', 'endpoint_monitor', $3, $4, $5, $5)
       RETURNING id`,
      [
        workspaceId,
        "certops.example endpoint",
        sourceRef,
        "certops.example",
        "https://certops.example",
      ],
    );
    const targetId = target.rows[0].id;

    const instance = await TestUtils.execQuery(
      `INSERT INTO certificate_instances (
         workspace_id,
         managed_certificate_id,
         target_id,
         status,
         source,
         source_ref,
         observed_fingerprint_sha256,
         observed_serial_number,
         observed_subject,
         observed_issuer,
         observed_not_before,
         observed_not_after,
         deployment_reference,
         observed_at
       )
       VALUES (
         $1, $2, $3, 'active', 'endpoint_monitor', $4, $5, $6, $7, $8,
         $9, $10, $11, $12
       )
       RETURNING id`,
      [
        workspaceId,
        leafCertificate.id,
        targetId,
        sourceRef,
        leafCertificate.fingerprintSha256,
        leafCertificate.serialNumber,
        leafCertificate.commonName,
        leafCertificate.issuer,
        leafCertificate.notBefore,
        leafCertificate.notAfter,
        "https://certops.example",
        "2026-06-27T12:00:00.000Z",
      ],
    );

    const response = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${leafCertificate.id}/instances?limit=10&offset=0`,
      )
      .set("Cookie", viewerSession.cookie)
      .expect(200);

    const item = response.body.items.find(
      (entry) => entry.id === instance.rows[0].id,
    );
    expect(item).to.exist;
    expect(Object.keys(item).sort()).to.deep.equal(
      [...CERTIFICATE_INSTANCE_FIELDS, "topologyRedacted"].sort(),
    );
    expect(item.topologyRedacted).to.equal(true);
    expect(item.workspaceId).to.equal(workspaceId);
    expect(item.managedCertificateId).to.equal(leafCertificate.id);
    expect(item.targetId).to.equal(targetId);
    expect(item.domainMonitorId).to.equal(null);
    expect(item.tokenId).to.equal(null);
    expect(item.status).to.equal("active");
    expect(item.source).to.equal("endpoint_monitor");
    expect(item.sourceRef).to.equal(null);
    expect(item.observedFingerprintSha256).to.equal(
      leafCertificate.fingerprintSha256,
    );
    expect(item.observedSerialNumber).to.equal(leafCertificate.serialNumber);
    expect(item.observedSubject).to.equal(leafCertificate.commonName);
    expect(item.observedIssuer).to.equal(leafCertificate.issuer);
    expect(item.observedRevocation).to.equal(null);
    expect(item.observedNotBefore).to.equal(leafCertificate.notBefore);
    expect(item.observedNotAfter).to.equal(leafCertificate.notAfter);
    expect(item.deploymentReference).to.equal(null);
    expect(item.observedAt).to.equal("2026-06-27T12:00:00.000Z");
    expect(response.body.pagination).to.deep.equal({ limit: 10, offset: 0 });
    expectNoPrivateKeyFields(response.body);
    expect(JSON.stringify(response.body)).to.not.include("public_metadata");
    expect(JSON.stringify(response.body)).to.not.include("publicMetadata");
    expect(JSON.stringify(response.body)).to.not.include("evidence");

    const managerResponse = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${leafCertificate.id}/instances?limit=10&offset=0`,
      )
      .set("Cookie", managerSession.cookie)
      .expect(200);
    const managerItem = managerResponse.body.items.find(
      (entry) => entry.id === instance.rows[0].id,
    );
    expect(Object.keys(managerItem).sort()).to.deep.equal(
      CERTIFICATE_INSTANCE_FIELDS,
    );
    expect(managerItem.sourceRef).to.equal(sourceRef);
    expect(managerItem.deploymentReference).to.equal("https://certops.example");
  });

  it("allows viewers to list workspace certificate instances without a certId (flat inventory browse)", async () => {
    const sourceRef = `certops-flat-instances-route-${Date.now()}`;
    const target = await TestUtils.execQuery(
      `INSERT INTO certificate_targets (
         workspace_id,
         name,
         target_type,
         status,
         source,
         source_ref,
         hostname,
         url,
         deployment_reference
       )
       VALUES ($1, $2, 'endpoint', 'active', 'endpoint_monitor', $3, $4, $5, $5)
       RETURNING id`,
      [
        workspaceId,
        `flat-instances-target-${Date.now()}`,
        sourceRef,
        "flat.certops.example",
        "https://flat.certops.example",
      ],
    );
    const targetId = target.rows[0].id;

    const instance = await TestUtils.execQuery(
      `INSERT INTO certificate_instances (
         workspace_id,
         managed_certificate_id,
         target_id,
         status,
         source,
         source_ref,
         observed_fingerprint_sha256,
         observed_at
       )
       VALUES ($1, $2, $3, 'active', 'endpoint_monitor', $4, $5, $6)
       RETURNING id`,
      [
        workspaceId,
        leafCertificate.id,
        targetId,
        sourceRef,
        leafCertificate.fingerprintSha256,
        "2026-06-27T12:00:00.000Z",
      ],
    );

    const response = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/instances?limit=50&offset=0`,
      )
      .set("Cookie", viewerSession.cookie)
      .expect(200);

    const item = response.body.items.find(
      (entry) => entry.id === instance.rows[0].id,
    );
    expect(item).to.exist;
    expect(item.managedCertificateId).to.equal(leafCertificate.id);
    expect(item.targetId).to.equal(targetId);
    expect(response.body.pagination).to.deep.equal({ limit: 50, offset: 0 });
    expectNoPrivateKeyFields(response.body);

    const outsiderResponse = await request(BASE)
      .get(`/api/v1/workspaces/${outsiderWorkspaceId}/certops/instances`)
      .set("Cookie", outsiderSession.cookie)
      .expect(200);
    expect(
      outsiderResponse.body.items.some(
        (entry) => entry.id === instance.rows[0].id,
      ),
    ).to.equal(false);
  });

  it("allows viewers to list certificate targets (deployment/observation locations)", async () => {
    const sourceRef = `certops-targets-route-${Date.now()}`;
    const target = await TestUtils.execQuery(
      `INSERT INTO certificate_targets (
         workspace_id,
         name,
         target_type,
         status,
         source,
         source_ref,
         hostname,
         url,
         deployment_reference
       )
       VALUES ($1, $2, 'endpoint', 'active', 'endpoint_monitor', $3, $4, $5, $5)
       RETURNING id`,
      [
        workspaceId,
        `targets-route-${Date.now()}`,
        sourceRef,
        "targets.certops.example",
        "https://targets.certops.example",
      ],
    );
    const targetId = target.rows[0].id;

    const response = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/targets?limit=50&offset=0`,
      )
      .set("Cookie", viewerSession.cookie)
      .expect(200);

    const item = response.body.items.find((entry) => entry.id === targetId);
    expect(item).to.exist;
    expect(item.workspaceId).to.equal(workspaceId);
    expect(item.targetType).to.equal("endpoint");
    expect(item.status).to.equal("active");
    expect(item.source).to.equal("endpoint_monitor");
    expect(item).to.include({
      name: null,
      sourceRef: null,
      hostname: null,
      url: null,
      deploymentReference: null,
      topologyRedacted: true,
    });
    expect(response.body.pagination).to.deep.equal({ limit: 50, offset: 0 });
    expectNoPrivateKeyFields(response.body);

    const managerResponse = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/targets?limit=50&offset=0`,
      )
      .set("Cookie", managerSession.cookie)
      .expect(200);
    const managerItem = managerResponse.body.items.find(
      (entry) => entry.id === targetId,
    );
    expect(managerItem.sourceRef).to.equal(sourceRef);
    expect(managerItem.hostname).to.equal("targets.certops.example");
    expect(managerItem).to.not.have.property("topologyRedacted");

    const outsiderResponse = await request(BASE)
      .get(`/api/v1/workspaces/${outsiderWorkspaceId}/certops/targets`)
      .set("Cookie", outsiderSession.cookie)
      .expect(200);
    expect(
      outsiderResponse.body.items.some((entry) => entry.id === targetId),
    ).to.equal(false);
  });

  it("retires a managed certificate as decommissioned without deleting rows", async () => {
    const instanceCountBefore = await certificateInstanceCount(
      workspaceId,
      leafCertificate.id,
    );

    const response = await request(BASE)
      .post(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${leafCertificate.id}/retire`,
      )
      .set("Cookie", ownerSession.cookie)
      .send({
        status: "decommissioned",
        reason: "rotation completed",
        expectedFingerprintSha256: leafCertificate.fingerprintSha256,
        acknowledgeUncertainty: true,
      })
      .expect(200);

    expect(response.body.certificate.id).to.equal(response.body.certificate.identityId);
    expect(response.body.certificate.fingerprintSha256).to.equal(leafCertificate.fingerprintSha256);
    expect(response.body.certificate.managed).to.equal(false);
    expect(response.body.certificate.managedCertificateId).to.equal(null);
    expect(response.body.certificate.status).to.equal("decommissioned");
    const history = await request(BASE)
      .get(`/api/v1/workspaces/${workspaceId}/certops/certificate-identities/${response.body.certificate.identityId}`)
      .set("Cookie", ownerSession.cookie).expect(200);
    expect(history.body.certificate.sources.some(source =>
      source.managedCertificateId === leafCertificate.id && source.periodEndedAt,
    )).to.equal(true);
    expectNoPrivateKeyFields(response.body);

    const managed = await managedCertificateRow(
      workspaceId,
      leafCertificate.id,
    );
    expect(managed.status).to.equal("decommissioned");
    expect(managed.token_id).to.equal(leafCertificate.tokenId);

    const linkedToken = await tokenRow(leafCertificate.tokenId);
    expect(linkedToken.cert_lifecycle_status).to.equal("decommissioned");

    const instanceCountAfter = await certificateInstanceCount(
      workspaceId,
      leafCertificate.id,
    );
    expect(instanceCountAfter).to.equal(instanceCountBefore);

    const audit = await TestUtils.execQuery(
      `SELECT action,
              target_type,
              actor_user_id,
              metadata
         FROM audit_events
        WHERE workspace_id = $1
          AND action = 'CERTOPS_CERTIFICATE_RETIRED'
          AND metadata->>'identityId' = $2
        ORDER BY id DESC
        LIMIT 1`,
      [workspaceId, response.body.certificate.identityId],
    );
    expect(audit.rows).to.have.length(1);
    expect(audit.rows[0].action).to.equal("CERTOPS_CERTIFICATE_RETIRED");
    expect(audit.rows[0].target_type).to.equal("managed_certificate");
    expect(audit.rows[0].actor_user_id).to.equal(ownerUser.id);
    expect(audit.rows[0].metadata).to.include({
      identityId: response.body.certificate.identityId,
      status: "decommissioned",
      reason: "rotation completed",
      fingerprintSha256: leafCertificate.fingerprintSha256,
    });
    expectNoPrivateKeyFields(audit.rows[0].metadata);
  });

  it("retires a managed certificate as revoked and mirrors token lifecycle", async () => {
    expect(caCertificate).to.exist;

    const response = await request(BASE)
      .post(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${caCertificate.id}/retire`,
      )
      .set("Cookie", managerSession.cookie)
      .send({
        status: "revoked",
        reason: "issuer revoked certificate",
        expectedFingerprintSha256: caCertificate.fingerprintSha256,
      })
      .expect(200);

    expect(response.body.certificate.id).to.equal(response.body.certificate.identityId);
    expect(response.body.certificate.fingerprintSha256).to.equal(caCertificate.fingerprintSha256);
    expect(response.body.certificate.managed).to.equal(false);
    expect(response.body.certificate.managedCertificateId).to.equal(null);
    expect(response.body.certificate.status).to.equal("revoked");
    expectNoPrivateKeyFields(response.body);

    const managed = await managedCertificateRow(workspaceId, caCertificate.id);
    expect(managed.status).to.equal("revoked");
    expect(managed.token_id).to.equal(caCertificate.tokenId);

    const linkedToken = await tokenRow(caCertificate.tokenId);
    expect(linkedToken.cert_lifecycle_status).to.equal("revoked");
  });

  it("does not mirror a terminal status onto a token while a sibling certificate stays active", async () => {
    // Interim model: several managed certificates can reference one token.
    const shared = await createWorkspaceToken(ownerSession, workspaceId, {
      name: "Shared cert token",
      type: "tls_cert",
      category: "cert",
      domains: ["shared-lifecycle.certops.example"],
    });

    const insertCert = async (suffix, status) => {
      const rows = await TestUtils.execQuery(
        `INSERT INTO managed_certificates (
           workspace_id, token_id, status, source, name,
           common_name, fingerprint_sha256
         )
         VALUES ($1, $2, $3, 'api', $4, $5, $6)
         RETURNING id`,
        [
          workspaceId,
          shared.id,
          status,
          `Shared lifecycle ${suffix}`,
          `shared-${suffix}.certops.example`,
          `${suffix.repeat(40)}`
            .replace(/[^a-f0-9]/g, "0")
            .slice(0, 64)
            .padEnd(64, "0"),
        ],
      );
      return rows.rows[0].id;
    };

    const firstId = await insertCert("a1", "active");
    const secondId = await insertCert("b2", "active");

    try {
      // Retiring one certificate must not flip the shared token while the
      // sibling is still active.
      await request(BASE)
        .post(
          `/api/v1/workspaces/${workspaceId}/certops/certificates/${firstId}/retire`,
        )
        .set("Cookie", ownerSession.cookie)
        .send({
          status: "revoked",
          reason: "one of two rotated",
          expectedFingerprintSha256: (
            await managedCertificateRow(workspaceId, firstId)
          ).fingerprint_sha256,
        })
        .expect(200);

      const firstRetired = await managedCertificateRow(workspaceId, firstId);
      expect(firstRetired.status).to.equal("revoked");
      let sharedToken = await tokenRow(shared.id);
      expect(sharedToken.cert_lifecycle_status).to.not.equal("revoked");

      // Retiring the last sibling mirrors the terminal status onto the token.
      await request(BASE)
        .post(
          `/api/v1/workspaces/${workspaceId}/certops/certificates/${secondId}/retire`,
        )
        .set("Cookie", ownerSession.cookie)
        .send({
          status: "decommissioned",
          reason: "last sibling retired",
          acknowledgeUncertainty: true,
          expectedFingerprintSha256: (
            await managedCertificateRow(workspaceId, secondId)
          ).fingerprint_sha256,
        })
        .expect(200);

      sharedToken = await tokenRow(shared.id);
      expect(sharedToken.cert_lifecycle_status).to.equal("revoked");
      expect(
        (await managedCertificateRow(workspaceId, secondId)).status,
      ).to.equal("decommissioned");
    } finally {
      await TestUtils.execQuery(
        "DELETE FROM managed_certificates WHERE id = ANY($1::uuid[])",
        [[firstId, secondId]],
      );
      await TestUtils.execQuery("DELETE FROM tokens WHERE id = $1", [
        shared.id,
      ]);
    }
  });

  it("counts open distinct identities even when their lifecycle is retired", async () => {
    const totalRows = await TestUtils.execQuery(
      `SELECT COUNT(*)::int AS count
         FROM (SELECT DISTINCT current_identity_id FROM certops_management_periods
           WHERE workspace_id = $1 AND ended_at IS NULL) managed`,
      [workspaceId],
    );
    const activeCount = await countActiveManagedCertificates({ workspaceId });

    expect(activeCount).to.equal(totalRows.rows[0].count);
    expect(activeCount).to.be.at.least(0);
  });

  it("does not reset retired status when a retired certificate is re-imported", async () => {
    expect(caCertificate).to.exist;

    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/certificates`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_CA_CERT })
      .expect(201);

    expect(response.body.items[0].id).to.equal(caCertificate.id);
    expect(response.body.items[0].status).to.equal("revoked");

    const managed = await managedCertificateRow(workspaceId, caCertificate.id);
    expect(managed.status).to.equal("revoked");

    const linkedToken = await tokenRow(caCertificate.tokenId);
    expect(linkedToken.cert_lifecycle_status).to.equal("revoked");
  });

  it("keeps retired rediscovery sticky and rotates to an independent active identity", async () => {
    for (const retiredStatus of ["revoked", "decommissioned"]) {
      const fingerprintA = (retiredStatus === "revoked" ? "d1" : "d2").repeat(
        32,
      );
      const fingerprintB = (retiredStatus === "revoked" ? "e1" : "e2").repeat(
        32,
      );
      const monitorRows = await TestUtils.execQuery(
        `INSERT INTO domain_monitors (workspace_id, url, created_by)
         VALUES ($1, $2, $3)
         RETURNING id`,
        [workspaceId, `https://retired-${retiredStatus}.example`, ownerUser.id],
      );
      const domainMonitorId = monitorRows.rows[0].id;
      const linkedToken = await createWorkspaceToken(
        ownerSession,
        workspaceId,
        {
          name: `CertOps ${retiredStatus} monitor token`,
        },
      );

      const observation = {
        dbPool: pool,
        env: { CERTOPS_ENABLED: "true" },
        workspaceId,
        domainMonitorId,
        tokenId: linkedToken.id,
        hostname: `retired-${retiredStatus}.example`,
        url: `https://retired-${retiredStatus}.example`,
        source: "endpoint_monitor",
        certificate: {
          issuer: "Retire Test CA",
          subject: `CN=retired-${retiredStatus}.example`,
          serialNumber: "01",
          fingerprintSha256: fingerprintA,
          notAfter: "2099-01-01",
        },
      };

      const first = await bridgeEndpointCertificateObservation(observation);
      expect(first.skipped).to.equal(false);
      expect(first.managedCertificate.status).to.equal("discovered");

      await request(BASE)
        .post(
          `/api/v1/workspaces/${workspaceId}/certops/certificates/${first.managedCertificate.id}/retire`,
        )
        .set("Cookie", ownerSession.cookie)
        .send({
          status: retiredStatus,
          reason: "retire-first regression",
          expectedFingerprintSha256: fingerprintA,
          acknowledgeUncertainty: true,
        })
        .expect(retiredStatus === "decommissioned" ? 409 : 200);

      if (retiredStatus === "decommissioned") {
        // A live endpoint is safety evidence: delete it before decommissioning.
        await TestUtils.execQuery("DELETE FROM domain_monitors WHERE id=$1", [
          domainMonitorId,
        ]);
        await request(BASE)
          .post(
            `/api/v1/workspaces/${workspaceId}/certops/certificates/${first.managedCertificate.id}/retire`,
          )
          .set("Cookie", ownerSession.cookie)
          .send({
            status: retiredStatus,
            reason: "endpoint removed",
            expectedFingerprintSha256: fingerprintA,
            acknowledgeUncertainty: true,
          })
          .expect(200);
        continue;
      }
      const rediscovered =
        await bridgeEndpointCertificateObservation(observation);
      expect(rediscovered.managedCertificate.status).to.equal(retiredStatus);

      const second = await bridgeEndpointCertificateObservation({
        ...observation,
        certificate: {
          ...observation.certificate,
          serialNumber: "02",
          fingerprintSha256: fingerprintB,
        },
      });

      expect(second.skipped).to.equal(false);
      expect(second.managedCertificate.id).to.equal(
        first.managedCertificate.id,
      );
      expect(second.managedCertificate.status).to.equal("discovered");
      expect(second.managedCertificate.serialNumber).to.equal("02");
      expect(second.managedCertificate.fingerprintSha256).to.equal(
        fingerprintB,
      );

      const managed = await managedCertificateRow(
        workspaceId,
        first.managedCertificate.id,
      );
      expect(managed.status).to.equal("discovered");
      expect(managed.fingerprint_sha256).to.equal(fingerprintB);
      const identities = await TestUtils.execQuery(
        "SELECT fingerprint_sha256, lifecycle_status FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=ANY($2::text[])",
        [workspaceId, [fingerprintA, fingerprintB]],
      );
      expect(identities.rows).to.deep.include({
        fingerprint_sha256: fingerprintA,
        lifecycle_status: retiredStatus,
      });
      expect(identities.rows).to.deep.include({
        fingerprint_sha256: fingerprintB,
        lifecycle_status: "active",
      });
    }
  });

  it("rejects invalid retire status without changing database state", async () => {
    const before = await managedCertificateRow(workspaceId, caCertificate.id);

    const response = await request(BASE)
      .post(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${caCertificate.id}/retire`,
      )
      .set("Cookie", ownerSession.cookie)
      .send({
        status: "deleted",
        reason: "operator requested deletion",
        expectedFingerprintSha256: caCertificate.fingerprintSha256,
      });

    expect(response.status).to.equal(400);
    expect(response.body).to.deep.equal({
      error: "Invalid certificate retire status",
      code: "CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID",
    });

    const after = await managedCertificateRow(workspaceId, caCertificate.id);
    expect(after.status).to.equal(before.status);
    const linkedToken = await tokenRow(caCertificate.tokenId);
    expect(linkedToken.cert_lifecycle_status).to.equal(before.status);
  });

  it("rejects private-key material in retire reason without echoing it", async () => {
    const before = await managedCertificateRow(workspaceId, leafCertificate.id);

    const response = await request(BASE)
      .post(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/${leafCertificate.id}/retire`,
      )
      .set("Cookie", ownerSession.cookie)
      .send({ status: "revoked", reason: PRIVATE_KEY_PEM });

    expect(response.status).to.equal(422);
    expect(response.body.code).to.equal("PRIVATE_KEY_MATERIAL_REJECTED");
    expect(response.text).to.not.include("RSA PRIVATE KEY");
    expect(response.text).to.not.include("RkFLRS1OT1QtQS1SRUFMLUtFWQ");

    const after = await managedCertificateRow(workspaceId, leafCertificate.id);
    expect(after.status).to.equal(before.status);
    const linkedToken = await tokenRow(leafCertificate.tokenId);
    expect(linkedToken.cert_lifecycle_status).to.equal(before.status);
  });

  it("keeps retire operations isolated by workspace", async () => {
    const before = await managedCertificateRow(workspaceId, leafCertificate.id);

    const response = await request(BASE)
      .post(
        `/api/v1/workspaces/${outsiderWorkspaceId}/certops/certificates/${leafCertificate.id}/retire`,
      )
      .set("Cookie", outsiderSession.cookie)
      .send({
        status: "revoked",
        reason: "wrong workspace",
        expectedFingerprintSha256: leafCertificate.fingerprintSha256,
      });

    expect(response.status).to.equal(404);
    expect(response.body.code).to.equal("CERTOPS_CERTIFICATE_NOT_FOUND");

    const after = await managedCertificateRow(workspaceId, leafCertificate.id);
    expect(after.status).to.equal(before.status);
  });

  it("blocks hard delete of managed-backed certificate tokens", async () => {
    const instanceCountBefore = await certificateInstanceCount(
      workspaceId,
      leafCertificate.id,
    );

    const response = await request(BASE)
      .delete(`/api/tokens/${leafCertificate.tokenId}`)
      .set("Cookie", ownerSession.cookie);

    expect(response.status).to.equal(409);
    expect(response.body).to.deep.equal({
      error: "Managed certificates must be retired before removal",
      code: "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED",
    });

    await tokenRow(leafCertificate.tokenId);
    await managedCertificateRow(workspaceId, leafCertificate.id);
    const instanceCountAfter = await certificateInstanceCount(
      workspaceId,
      leafCertificate.id,
    );
    expect(instanceCountAfter).to.equal(instanceCountBefore);
  });

  it("blocks bulk delete of managed-backed certificate tokens", async () => {
    const disposable = await createWorkspaceToken(ownerSession, workspaceId, {
      name: "Bulk delete disposable",
      type: "api_key",
      category: "key_secret",
    });

    const response = await request(BASE)
      .delete("/api/tokens/bulk")
      .set("Cookie", ownerSession.cookie)
      .send({ ids: [disposable.id, leafCertificate.tokenId] })
      .expect(200);

    expect(response.body.successCount).to.equal(1);
    expect(response.body.failedCount).to.equal(1);
    expect(response.body.results.success).to.deep.equal([disposable.id]);
    expect(response.body.results.failed).to.deep.equal([
      {
        id: leafCertificate.tokenId,
        reason: "Managed certificate retire required",
        code: "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED",
      },
    ]);

    await tokenRow(leafCertificate.tokenId);
    const deletedRows = await TestUtils.execQuery(
      "SELECT 1 FROM tokens WHERE id = $1",
      [disposable.id],
    );
    expect(deletedRows.rows).to.have.length(0);
  });

  it("blocks reclassifying a managed-backed certificate token away from cert", async () => {
    const before = await tokenRow(leafCertificate.tokenId);

    const response = await request(BASE)
      .put(`/api/tokens/${leafCertificate.tokenId}`)
      .set("Cookie", ownerSession.cookie)
      .send({ type: "api_key", category: "key_secret" });

    expect(response.status).to.equal(409);
    expect(response.body).to.deep.equal({
      error: "Managed certificates must be retired before reclassification",
      code: "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED",
    });

    const after = await tokenRow(leafCertificate.tokenId);
    expect(after.type).to.equal(before.type);
    expect(after.category).to.equal(before.category);
  });

  it("blocks deletion of managed-backed tokens regardless of classification", async () => {
    // Simulate a token whose classification drifted away from cert (legacy
    // data or a write path that bypassed the reclassification guard): the
    // delete gate must derive managed backing from managed_certificates
    // alone, not from the mutable type/category.
    const original = await tokenRow(leafCertificate.tokenId);
    await TestUtils.execQuery(
      "UPDATE tokens SET type = 'api_key', category = 'key_secret' WHERE id = $1",
      [leafCertificate.tokenId],
    );

    try {
      const single = await request(BASE)
        .delete(`/api/tokens/${leafCertificate.tokenId}`)
        .set("Cookie", ownerSession.cookie);

      expect(single.status).to.equal(409);
      expect(single.body.code).to.equal(
        "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED",
      );

      const bulk = await request(BASE)
        .delete("/api/tokens/bulk")
        .set("Cookie", ownerSession.cookie)
        .send({ ids: [leafCertificate.tokenId] })
        .expect(200);

      expect(bulk.body.successCount).to.equal(0);
      expect(bulk.body.results.failed).to.deep.include({
        id: leafCertificate.tokenId,
        reason: "Managed certificate retire required",
        code: "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED",
      });

      await tokenRow(leafCertificate.tokenId);
      await managedCertificateRow(workspaceId, leafCertificate.id);
    } finally {
      await TestUtils.execQuery(
        "UPDATE tokens SET type = $1, category = $2 WHERE id = $3",
        [original.type, original.category, leafCertificate.tokenId],
      );
    }
  });

  it("allows hard delete of manual cert tokens not backed by managed certificates", async () => {
    const token = await createWorkspaceToken(ownerSession, workspaceId, {
      name: "Manual Cert Token",
      type: "tls_cert",
      category: "cert",
      domains: ["manual-delete.certops.example"],
    });

    const response = await request(BASE)
      .delete(`/api/tokens/${token.id}`)
      .set("Cookie", ownerSession.cookie)
      .expect(200);

    expect(response.body.message).to.include("deleted");
    const rows = await TestUtils.execQuery(
      "SELECT 1 FROM tokens WHERE id = $1",
      [token.id],
    );
    expect(rows.rows).to.have.length(0);
  });

  it("allows hard delete of non-cert tokens", async () => {
    const token = await createWorkspaceToken(ownerSession, workspaceId, {
      name: "Manual API Token",
      type: "api_key",
      category: "key_secret",
    });

    const response = await request(BASE)
      .delete(`/api/tokens/${token.id}`)
      .set("Cookie", ownerSession.cookie)
      .expect(200);

    expect(response.body.message).to.include("deleted");
    const rows = await TestUtils.execQuery(
      "SELECT 1 FROM tokens WHERE id = $1",
      [token.id],
    );
    expect(rows.rows).to.have.length(0);
  });

  it("denies viewer writes", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", viewerSession.cookie)
      .send({ certificatePem: PUBLIC_CA_CERT });

    expect(response.status).to.equal(403);
    expect(response.body.code).to.equal("INSUFFICIENT_ROLE");
  });

  it("keeps certificate detail and list access isolated by workspace", async () => {
    const crossWorkspaceDetail = await request(BASE)
      .get(
        `/api/v1/workspaces/${outsiderWorkspaceId}/certops/certificates/${leafCertificate.id}`,
      )
      .set("Cookie", outsiderSession.cookie);

    expect(crossWorkspaceDetail.status).to.equal(404);
    expect(crossWorkspaceDetail.body.code).to.equal(
      "CERTOPS_CERTIFICATE_NOT_FOUND",
    );

    const outsiderList = await request(BASE)
      .get(`/api/v1/workspaces/${outsiderWorkspaceId}/certops/certificates`)
      .set("Cookie", outsiderSession.cookie)
      .expect(200);
    expect(outsiderList.body.items).to.deep.equal([]);
  });

  it("keeps certificate instance history isolated by workspace", async () => {
    const response = await request(BASE)
      .get(
        `/api/v1/workspaces/${outsiderWorkspaceId}/certops/certificates/${leafCertificate.id}/instances`,
      )
      .set("Cookie", outsiderSession.cookie);

    expect(response.status).to.equal(404);
    expect(response.body.code).to.equal("CERTOPS_CERTIFICATE_NOT_FOUND");
  });

  it("returns safe 404 for malformed certificate ids on instance history", async () => {
    const response = await request(BASE)
      .get(
        `/api/v1/workspaces/${workspaceId}/certops/certificates/not-a-uuid/instances`,
      )
      .set("Cookie", ownerSession.cookie);

    expect(response.status).to.equal(404);
    expect(response.body.code).to.equal("CERTOPS_CERTIFICATE_NOT_FOUND");
  });

  it("rejects private key material without echoing raw input", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: `${PUBLIC_LEAF_CERT}\n${PRIVATE_KEY_PEM}` });

    expect(response.status).to.equal(422);
    expect(response.body.code).to.equal("PRIVATE_KEY_MATERIAL_REJECTED");
    expect(response.text).to.not.include("RSA PRIVATE KEY");
    expect(response.text).to.not.include("RkFLRS1OT1QtQS1SRUFMLUtFWQ");
  });

  it("rejects an overlong key reference without echoing it", async () => {
    const keyReference = `hsm://${"a".repeat(260)}`;
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_LEAF_CERT, keyReference });

    expect(response.status).to.equal(400);
    expect(response.body.code).to.equal("CERTOPS_KEY_REFERENCE_INVALID");
    expect(response.text).to.not.include(keyReference);
  });

  it("rejects obvious secret-like key references without echoing them", async () => {
    const keyReference = "external-unknown://legacy-ref?password=swordfish";
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: PUBLIC_LEAF_CERT, keyReference });

    expect(response.status).to.equal(400);
    expect(response.body.code).to.equal("CERTOPS_KEY_REFERENCE_INVALID");
    expect(response.text).to.not.include(keyReference);
  });

  it("rejects private key material in keyReference at the request boundary", async () => {
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({
        certificatePem: PUBLIC_LEAF_CERT,
        keyReference: PRIVATE_KEY_PEM,
      });

    expect(response.status).to.equal(422);
    expect(response.body.code).to.equal("PRIVATE_KEY_MATERIAL_REJECTED");
    expect(response.text).to.not.include("RSA PRIVATE KEY");
  });

  it("rejects malformed certificate input with a stable code", async () => {
    const malformed = "not a public certificate";
    const response = await request(BASE)
      .post(`/api/v1/workspaces/${workspaceId}/certops/imports`)
      .set("Cookie", ownerSession.cookie)
      .send({ certificatePem: malformed });

    expect(response.status).to.equal(400);
    expect(response.body.code).to.equal("CERTOPS_CERTIFICATE_PARSE_FAILED");
    expect(response.text).to.not.include(malformed);
  });
});
