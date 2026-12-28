"use strict";

const { after, before, describe, it } = require("node:test");
const { expect } = require("chai");
const net = require("net");
const path = require("path");

function resolveVaultModule() {
  const candidates = [
    path.join(
      __dirname,
      "..",
      "..",
      "apps",
      "api",
      "services",
      "vaultIntegration.js",
    ),
    path.join(
      __dirname,
      "..",
      "..",
      "apps",
      "saas",
      "integrations",
      "vaultIntegration.js",
    ),
  ];
  for (const candidate of candidates) {
    try {
      return require.resolve(candidate);
    } catch (_) {}
  }
  throw new Error("Unable to resolve vaultIntegration module in this variant");
}

// Valid self-signed test certificate (CN-less subject, expires 2026-12-26)
const TEST_PEM = `-----BEGIN CERTIFICATE-----
MIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiIMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV
BAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX
aWRnaXRzIFB0eSBMdGQwHhcNMTYxMjI4MTI0NjEyWhcNMjYxMjI2MTI0NjEyWjBF
MQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50
ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB
CgKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onL
Rnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxKLxoS2tFc
zGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo9z+40RQz
uVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvredZiKRkgw
lL9xNAwxXFg0x/XFw005UWVRIkdgcKWTjpBP2dPwVZ4WWC+9aGVd+Gyn1o0CLelf
4rEjGoXbAAEgAqeGUxrcIlbjXfbcMwIDAQABo1AwTjAdBgNVHQ4EFgQUU3m/Wqor
Ss9UgOHYm8Cd8rIDZsswHwYDVR0jBBgwFoAUU3m/WqorSs9UgOHYm8Cd8rIDZssw
DAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAmuDQrOPJlxwQzK9SXFVR
vSL1BqJ7yBbKLgKu6KD8P9xh8Wp6jShZXQPaBKnfP+7bGmFMpKRzYQ3Ly7dmRGdX
r8lHdmtPuJfC7MqThJa1cI8DZ9lZ1G6xQzMW1L1F9oH1qh0aUJGqQ3BNQJhj1Y3g
F3gHCJGpMYJ9J/PqMjXgHVk5FMHT1PlGRMPKEJRNz2pYLX3fGqLH2NHNPUxqYLYe
3/tQQTdRvQJbOdtWB0FbKjZxNNrYhX3qLZPa7f0SJ6qGJP0VYJ0M7E4Ge9fhx5wS
D8JXW0KGW1vKQRz3SqPpPxPQdEuEJHWNfHXGfqRLWLw1LzW5WPUZWTVBbqLaAhIZ
gw==
-----END CERTIFICATE-----`;

// Minimal fake Vault server over raw TCP (Node's HTTP parser rejects the
// non-standard LIST verb Vault uses for KV metadata enumeration).
function startFakeVault(routes) {
  const server = net.createServer((socket) => {
    let buf = "";
    socket.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.indexOf("\r\n\r\n") === -1) return;
      const [requestLine] = buf.split("\r\n");
      const [method, rawPath] = requestLine.split(" ");
      const routeKey = `${method} ${rawPath.split("?")[0]}`;
      const spec = routes[routeKey];
      const route =
        typeof spec === "function"
          ? spec()
          : spec || { status: 404, body: { errors: [] } };
      const json = route.rawBody ?? JSON.stringify(route.body);
      socket.end(
        `HTTP/1.1 ${route.status} ${route.status === 200 ? "OK" : "Not Found"}\r\n` +
          `Content-Type: application/json\r\n` +
          `Content-Length: ${Buffer.byteLength(json)}\r\n` +
          `Connection: close\r\n\r\n` +
          json,
      );
      buf = "";
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({
        address: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
  });
}

describe("Vault KV scan behavior", () => {
  let mod;

  before(() => {
    mod = require(resolveVaultModule());
  });

  it("inventories a KV v2 leaf and its children without reading any values", async () => {
    let valueReads = 0;
    const metadata = { status: 200, body: {
      data: {
        current_version: 1,
        versions: { 1: { destroyed: false, deletion_time: "", created_time: "2026-01-31T23:00:00Z" } },
        updated_time: "2026-03-01T23:00:00Z",
        custom_metadata: { last_rotated_at: "2026-01-15", sentinel: "do-not-return-this" },
      },
    } };
    const vault = await startFakeVault({
      "GET /v1/sys/mounts": { status: 200, body: {
        data: { "secret/": { type: "kv", options: { version: "2" } } },
      } },
      "LIST /v1/secret/metadata/apps/": { status: 200, body: { data: { keys: ["db", "old"] } } },
      "GET /v1/secret/metadata/apps": metadata,
      "GET /v1/secret/metadata/apps/db": metadata,
      "GET /v1/secret/metadata/apps/old": { status: 200, body: {
        data: { current_version: 1, versions: { 1: { destroyed: true, deletion_time: "" } } },
      } },
      "GET /v1/secret/data/apps": () => { valueReads++; return metadata; },
      "GET /v1/secret/data/apps/db": () => { valueReads++; return metadata; },
    });
    try {
      const result = await mod.scanVault({
        address: vault.address, token: "fixture", pathPrefix: "apps",
        include: { kv: false, pki: false, kvMetadata: { mode: "manual" } },
      });
      expect(valueReads).to.equal(0);
      expect(result.kvMetadata).to.deep.equal({ mode: "manual" });
      expect(result.summary[0]).to.include({ complete: true, kvMetadataOnly: true });
      expect(result.items.map((item) => item.sourceObjectId)).to.deep.equal(["secret/apps", "secret/apps/db"]);
      expect(result.items[0]).to.include({ expiration: null, kvDeadline: "needed" });
      expect(JSON.stringify(result)).not.to.include("do-not-return-this");
      const rotated = await mod.scanVault({
        address: vault.address, token: "fixture", pathPrefix: "apps",
        include: { kv: false, pki: false, kvMetadata: { mode: "rotation", rules: [
          { prefix: "secret/apps/db", months: 1, dateSource: "custom_metadata.last_rotated_at" },
          { prefix: "secret/apps", months: 1, dateSource: "updated_time" },
        ] } },
      });
      expect(valueReads).to.equal(0);
      expect(rotated.kvMetadata).to.deep.equal({ mode: "rotation" });
      expect(rotated.items.map(item => item.expiration)).to.deep.equal(["2026-02-28", "2026-02-15"]);
      expect(rotated.items.map(item => item.kvDeadline)).to.deep.equal(["rotation_policy", "rotation_policy"]);
      expect(JSON.stringify(rotated)).not.to.include("do-not-return-this");
    } finally {
      await vault.close();
    }
  });

  describe("buildKvSecretItems (one item per certificate key)", () => {
    const secretMeta = {
      metadata: { created_time: "2026-01-01T00:00:00Z", updated_time: null },
    };

    it("emits one item per certificate key in a multi-cert secret", () => {
      const items = mod._test.buildKvSecretItems({
        mountPath: "secret/",
        key: "common/ca",
        secret: {
          data: {
            "root-ca": TEST_PEM,
            "app1-cert": TEST_PEM,
            "app2-cert": TEST_PEM,
          },
          ...secretMeta,
        },
      });
      expect(items).to.have.length(3);
      for (const item of items) {
        expect(item.category).to.equal("cert");
        expect(item.type).to.equal("ssl_cert");
        expect(item.path).to.equal("common/ca");
        expect(item.expiration).to.equal("2026-12-26");
        expect(item.metric_expiration).to.equal("2026-12-26T12:46:12.000Z");
      }
      const locations = items.map((i) => i.location).sort();
      expect(locations).to.deep.equal([
        "vault:secret/common/ca#app1-cert",
        "vault:secret/common/ca#app2-cert",
        "vault:secret/common/ca#root-ca",
      ]);
      const fields = items.map((i) => i.secret_key).sort();
      expect(fields).to.deep.equal(["app1-cert", "app2-cert", "root-ca"]);
      // The fixture cert has no CN, so each item falls back to its
      // "pathName/field" name; identity is carried by the per-key location
      // regardless. (Regression coverage: this used to be the raw,
      // multi-attribute subject string when the CN check mis-parsed
      // Node's newline-delimited subject format - see the dedicated
      // resolveCertName/extractCommonName tests below.)
      const names = items.map((i) => i.name).sort();
      expect(names).to.deep.equal([
        "ca/app1-cert",
        "ca/app2-cert",
        "ca/root-ca",
      ]);
    });

    it("keeps the legacy location for single-cert secrets", () => {
      const items = mod._test.buildKvSecretItems({
        mountPath: "secret/",
        key: "apps/web",
        secret: { data: { certificate: TEST_PEM }, ...secretMeta },
      });
      expect(items).to.have.length(1);
      expect(items[0].location).to.equal("vault:secret/apps/web");
      expect(items[0].category).to.equal("cert");
      expect(items[0].secret_key).to.equal("certificate");
    });

    it("ignores non-certificate keys next to certificates", () => {
      const items = mod._test.buildKvSecretItems({
        mountPath: "secret/",
        key: "apps/web",
        secret: {
          data: {
            certificate: TEST_PEM,
            private_key: "-----BEGIN RSA PRIVATE KEY-----\nxxx",
            comment: "hello",
          },
          ...secretMeta,
        },
      });
      expect(items).to.have.length(1);
      expect(items[0].category).to.equal("cert");
    });

    it("emits a single non-cert item when no value parses as a certificate", () => {
      const items = mod._test.buildKvSecretItems({
        mountPath: "secret/",
        key: "db/creds",
        secret: {
          data: { password: "hunter2", expires_at: "2027-01-01" },
          ...secretMeta,
        },
      });
      expect(items).to.have.length(1);
      expect(items[0].category).to.equal("key_secret");
      expect(items[0].type).to.equal("password");
      expect(items[0].location).to.equal("vault:secret/db/creds");
      expect(items[0].expiration).to.equal("2027-01-01");
      expect(items[0]).to.not.have.property("metric_expiration");
    });
  });

  describe("resolveCertName / extractCommonName (CN extraction from subject)", () => {
    it("extracts the CN from a newline-delimited RDN string with CN last (Node's actual X509Certificate.subject format)", () => {
      const { cn } = mod._test.resolveCertName({
        subject: "C=US\nST=California\nO=Example Corp\nCN=app.example.com",
        pathName: "apps/web",
        field: "certificate",
        multipleCerts: false,
      });
      expect(cn).to.equal("app.example.com");
    });

    it("uses the extracted CN as the item name when it looks like a real domain", () => {
      const { name } = mod._test.resolveCertName({
        subject: "C=US\nST=California\nO=Example Corp\nCN=app.example.com",
        pathName: "apps/web",
        field: "certificate",
        multipleCerts: false,
      });
      expect(name).to.equal("app.example.com");
    });

    it("falls back to path/field instead of the raw subject string when CN is a generic dev value (regression: previously the entire multi-attribute subject was used as the name)", () => {
      const { cn, isGenericCN, name } = mod._test.resolveCertName({
        subject:
          "C=CH\nST=Zurich\nL=Zurich\nO=Demo Testing\nOU=Local Development\nCN=localhost",
        pathName: "common/ca",
        field: "app1-cert",
        multipleCerts: true,
      });
      expect(cn).to.equal("localhost");
      expect(isGenericCN).to.equal(true);
      expect(name).to.equal("common/ca/app1-cert");
    });

    it("falls back to path/field when the subject has no CN attribute at all", () => {
      const { cn, name } = mod._test.resolveCertName({
        subject: "C=AU\nST=Some-State\nO=Internet Widgits Pty Ltd",
        pathName: "common/ca",
        field: "root-ca",
        multipleCerts: true,
      });
      expect(cn).to.equal(null);
      expect(name).to.equal("common/ca/root-ca");
    });
  });

  describe("extractCommonName", () => {
    it("finds CN regardless of position or delimiter", () => {
      expect(
        mod._test.extractCommonName("CN=app.example.com,O=Example Corp"),
      ).to.equal("app.example.com");
      expect(
        mod._test.extractCommonName("O=Example Corp\nCN=app.example.com"),
      ).to.equal("app.example.com");
      expect(mod._test.extractCommonName("O=Example Corp")).to.equal(null);
      expect(mod._test.extractCommonName(null)).to.equal(null);
    });
  });

  describe("scanVault path prefix handling", () => {
    const routes = {
      "GET /v1/sys/mounts": {
        status: 200,
        body: {
          data: { "secret/": { type: "kv", options: { version: "2" } } },
        },
      },
      "LIST /v1/secret/metadata/": {
        status: 200,
        body: { data: { keys: ["common/"] } },
      },
      "LIST /v1/secret/metadata/common/": {
        status: 200,
        body: { data: { keys: ["ca", "other"] } },
      },
      // LIST on the leaf secret 404s exactly like real Vault
      "GET /v1/secret/data/common/ca": {
        status: 200,
        body: {
          data: {
            data: { "root-ca": TEST_PEM, "app1-cert": TEST_PEM },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
      "GET /v1/secret/data/common/other": {
        status: 200,
        body: {
          data: {
            data: { password: "hunter2" },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
    };

    let vault;

    before(async () => {
      vault = await startFakeVault(routes);
    });

    after(async () => {
      if (vault) await vault.close();
    });

    const scan = (pathPrefix) =>
      mod.scanVault({
        address: vault.address,
        token: "test-token",
        include: { kv: true, pki: false },
        pathPrefix,
      });

    it("scans everything without a prefix (multi-cert secret expands)", async () => {
      const res = await scan("");
      // 2 certs from common/ca + 1 password from common/other
      expect(res.items).to.have.length(3);
      expect(res.items.filter((i) => i.category === "cert")).to.have.length(2);
      expect(res.summary).to.deep.equal([
        {
          mount: "secret/",
          type: "kv",
          found: 3,
          truncated: false,
          complete: true,
          hasErrors: false,
          permissionDenied: false,
          sourceKind: "vault-kv",
          vaultCleanupVerified: true,
          dimensions: { mount: "secret/", pathPrefix: null, vaultPathPrefixMountRelative: true, categories: null },
        },
      ]);
    });

    it("accepts an exact secret path (leaf) as prefix", async () => {
      const res = await scan("common/ca");
      expect(res.items).to.have.length(2);
      for (const item of res.items) {
        expect(item.category).to.equal("cert");
        expect(item.path).to.equal("common/ca");
      }
    });

    it("reports the mount-relative scope it actually enumerated", async () => {
      const result = await scan("secret/common/ca/");
      expect(result.items).to.have.length(2);
      expect(result.summary[0].dimensions).to.deep.equal({
        mount: "secret/", pathPrefix: "common/ca", vaultPathPrefixMountRelative: true, categories: null,
      });
    });

    it("still supports a folder prefix", async () => {
      const res = await scan("common");
      expect(res.items).to.have.length(3);
    });

    it("returns empty for a prefix that is neither folder nor secret", async () => {
      const res = await scan("does/not/exist");
      expect(res.items).to.have.length(0);
    });

    it("strips a leading mount-name segment copied into the prefix", async () => {
      // Customers often copy the full Vault path including the mount name
      // (e.g. from `vault kv get secret/common/ca`); that leading "secret/"
      // must not be treated as part of the in-mount path.
      const res = await scan("secret/common/ca");
      expect(res.items).to.have.length(2);
      for (const item of res.items) {
        expect(item.category).to.equal("cert");
        expect(item.path).to.equal("common/ca");
      }
    });

    it("treats a prefix equal to just the mount name as no prefix", async () => {
      const res = await scan("secret");
      expect(res.items).to.have.length(3);
    });
  });

  describe("scanVault truncation during key enumeration (regression)", () => {
    // Regression for a bug found during live cleanup verification: the KV
    // key-listing walk (listKvV2KeysRecursive) enforces `maxItemsPerMount`
    // as a hard cap on how many keys it even enumerates, stopping the walk
    // before it reaches later folders. If the read loop downstream never
    // sees more keys than that cap, it never observes a "too many items"
    // condition either, so the mount was reported `truncated: false,
    // complete: true` even though real secrets in a later folder
    // ("team-a/") were never looked at. Cleanup treating that scan as
    // complete deleted secrets that still existed upstream.
    const routes = {
      "GET /v1/sys/mounts": {
        status: 200,
        body: {
          data: { "secret/": { type: "kv", options: { version: "2" } } },
        },
      },
      // Alphabetically-first folder holds exactly `maxItemsPerMount` items,
      // so the walk's own cap trips while still inside this folder and
      // never even lists the sibling "team-a/" folder below.
      "LIST /v1/secret/metadata/": {
        status: 200,
        body: { data: { keys: ["cert/", "team-a/"] } },
      },
      "LIST /v1/secret/metadata/cert/": {
        status: 200,
        body: { data: { keys: ["one", "two"] } },
      },
      "LIST /v1/secret/metadata/team-a/": {
        status: 200,
        body: { data: { keys: ["token"] } },
      },
      "GET /v1/secret/data/cert/one": {
        status: 200,
        body: {
          data: {
            data: { password: "a" },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
      "GET /v1/secret/data/cert/two": {
        status: 200,
        body: {
          data: {
            data: { password: "b" },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
      "GET /v1/secret/data/team-a/token": {
        status: 200,
        body: {
          data: {
            data: { password: "c" },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
    };

    let vault;

    before(async () => {
      vault = await startFakeVault(routes);
    });

    after(async () => {
      if (vault) await vault.close();
    });

    it("reports truncated (never complete) when the key cap is hit mid-listing, even though the read loop itself never overflows", async () => {
      const res = await mod.scanVault({
        address: vault.address,
        token: "test-token",
        include: { kv: true, pki: false },
        maxItemsPerMount: 2,
      });
      // Only the 2 keys under cert/ were enumerated; team-a/token was never
      // even listed, let alone read -- exactly the silently-dropped case.
      expect(res.items).to.have.length(2);
      const summary = res.summary.find((s) => s.mount === "secret/");
      expect(summary.truncated).to.equal(true);
      expect(summary.complete).to.equal(false);
    });
  });

  describe("scanVault category filtering", () => {
    const routes = {
      "GET /v1/sys/mounts": {
        status: 200,
        body: {
          data: { "secret/": { type: "kv", options: { version: "2" } } },
        },
      },
      "LIST /v1/secret/metadata/": {
        status: 200,
        body: { data: { keys: ["ca", "creds"] } },
      },
      "GET /v1/secret/data/ca": {
        status: 200,
        body: {
          data: {
            data: { certificate: TEST_PEM },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
      "GET /v1/secret/data/creds": {
        status: 200,
        body: {
          data: {
            data: { password: "hunter2" },
            metadata: { created_time: "2026-01-01T00:00:00Z" },
          },
        },
      },
    };

    let vault;

    before(async () => {
      vault = await startFakeVault(routes);
    });

    after(async () => {
      if (vault) await vault.close();
    });

    it("returns every category when no filter is given", async () => {
      const res = await mod.scanVault({
        address: vault.address,
        token: "test-token",
        include: { kv: true, pki: false },
      });
      expect(res.items).to.have.length(2);
    });

    it("keeps only cert items when categories is ['cert']", async () => {
      const res = await mod.scanVault({
        address: vault.address,
        token: "test-token",
        include: { kv: true, pki: false },
        categories: ["cert"],
      });
      expect(res.items).to.have.length(1);
      expect(res.items[0].category).to.equal("cert");
      expect(res.summary).to.deep.equal([
        {
          mount: "secret/",
          type: "kv",
          found: 1,
          truncated: false,
          complete: true,
          hasErrors: false,
          permissionDenied: false,
          sourceKind: "vault-kv",
          vaultCleanupVerified: true,
          vaultCleanupExcludedByFilter: true,
          dimensions: { mount: "secret/", pathPrefix: null, vaultPathPrefixMountRelative: true, categories: ["cert"] },
        },
      ]);
    });

    it("keeps only key_secret items when categories is ['key_secret']", async () => {
      const res = await mod.scanVault({
        address: vault.address,
        token: "test-token",
        include: { kv: true, pki: false },
        categories: ["key_secret"],
      });
      expect(res.items).to.have.length(1);
      expect(res.items[0].category).to.equal("key_secret");
    });
  });

  describe("AppRole login failures abort the scan", () => {
    it("does not downgrade an invalid role to a partial mount result", async () => {
      const vault = await startFakeVault({
        "POST /v1/auth/approle/login": {
          status: 400,
          body: { errors: ["invalid role ID"] },
        },
      });
      try {
        let threw = null;
        try {
          await mod.scanVault({
            address: vault.address,
            roleId: "bad-role",
            secretId: "secret",
            include: { kv: true, pki: false },
          });
        } catch (e) {
          threw = e;
        }
        expect(threw).to.not.equal(null);
        expect(threw.name).to.equal("VaultAuthError");
        expect(threw.code).to.equal("VAULT_APPROLE_BAD_ROLE");
      } finally {
        await vault.close();
      }
    });

    it("rejects scanVault when an 80% TTL refresh login fails mid-read", async () => {
      let loginCount = 0;
      let nowOffset = 0;
      const realNow = Date.now.bind(Date);
      Date.now = () => realNow() + nowOffset;
      const vault = await startFakeVault({
        "POST /v1/auth/approle/login": () => {
          loginCount += 1;
          if (loginCount === 1) {
            return {
              status: 200,
              body: {
                auth: { client_token: "s.one", lease_duration: 10 },
              },
            };
          }
          return {
            status: 400,
            body: { errors: ["invalid secret id"] },
          };
        },
        "GET /v1/sys/mounts": {
          status: 200,
          body: {
            data: { "secret/": { type: "kv", options: { version: "2" } } },
          },
        },
        "LIST /v1/secret/metadata/": () => {
          nowOffset = 9000;
          return { status: 200, body: { data: { keys: ["a"] } } };
        },
        "GET /v1/secret/data/a": {
          status: 200,
          body: {
            data: {
              data: { password: "hunter2" },
              metadata: { created_time: "2026-01-01T00:00:00Z" },
            },
          },
        },
      });
      try {
        let threw = null;
        try {
          await mod.scanVault({
            address: vault.address,
            roleId: "role",
            secretId: "secret",
            include: { kv: true, pki: false },
          });
        } catch (e) {
          threw = e;
        }
        expect(threw).to.not.equal(null);
        expect(threw.name).to.equal("VaultAuthError");
        expect(threw.code).to.equal("VAULT_APPROLE_BAD_SECRET");
        expect(loginCount).to.equal(2);
      } finally {
        Date.now = realNow;
        await vault.close();
      }
    });
  });

  describe("mount-list permission denied after login", () => {
    it("preserves Vault 403 instead of wrapping it as a transport failure", async () => {
      const vault = await startFakeVault({
        "POST /v1/auth/approle/login": {
          status: 200,
          body: {
            auth: { client_token: "s.ok", lease_duration: 3600 },
          },
        },
        "GET /v1/sys/mounts": {
          status: 403,
          body: { errors: ["permission denied"] },
        },
      });
      try {
        let threw = null;
        try {
          await mod.scanVault({
            address: vault.address,
            roleId: "role",
            secretId: "secret",
            include: { kv: true, pki: false },
          });
        } catch (e) {
          threw = e;
        }
        expect(threw).to.not.equal(null);
        expect(threw.name).to.not.equal("VaultAuthError");
        expect(threw.status).to.equal(403);
        expect(threw.message).to.match(/403$/);
      } finally {
        await vault.close();
      }
    });
  });

  describe("listed KV versions and denied mount listings", () => {
    const mounts = { data: {
      "secret/": { type: "kv", options: { version: "2" } },
      "pki/": { type: "pki" },
    } };
    const live = { data: { data: { expires_at: "2030-01-01" } } };
    async function scan(routes, include = { kv: true, pki: false }, options = {}) {
      const vault = await startFakeVault({
        "GET /v1/sys/mounts": { status: 200, body: mounts },
        "LIST /v1/secret/metadata/": { status: 200, body: { data: { keys: ["live", "other"] } } },
        "GET /v1/secret/data/live": { status: 200, body: live },
        ...routes,
      });
      try {
        return await mod.scanVault({ address: vault.address, token: "fixture", include, ...options });
      } finally {
        await vault.close();
      }
    }

    it("reads the exact listed KV names and folders as path segments", async () => {
      const result = await scan({
        "LIST /v1/secret/metadata/": { status: 200, body: { data: { keys: ["release#2", "notes?", "label ", "team#2/"] } } },
        "LIST /v1/secret/metadata/team%232/": { status: 200, body: { data: { keys: ["service"] } } },
        "GET /v1/secret/data/release%232": { status: 200, body: live },
        "GET /v1/secret/data/notes%3F": { status: 200, body: live },
        "GET /v1/secret/data/label%20": { status: 200, body: live },
        "GET /v1/secret/data/team%232/service": { status: 200, body: live },
      });
      expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
      expect(result.items.map(item => item.sourceObjectId)).to.deep.equal([
        "secret/release%232", "secret/notes?", "secret/label ", "secret/team%232/service",
      ]);
      expect(result.items.map(item => item.location)).to.deep.equal([
        "vault:secret/release#2", "vault:secret/notes?", "vault:secret/label ", "vault:secret/team#2/service",
      ]);
    });

    it("skips a listed key whose metadata confirms it has no written versions", async () => {
      const result = await scan({
        "GET /v1/secret/metadata/other": { status: 200, body: { data: { current_version: 0 } } },
      });
      expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
      expect(result.items.map(item => item.name)).to.deep.equal(["live"]);
    });

    it("continues after a confirmed deletion or destruction without extra read privileges", async () => {
      for (const metadata of [
        { version: 1, destroyed: false, deletion_time: "2020-01-01T01:02:03Z" },
        { version: 2, destroyed: true, deletion_time: "" },
      ]) {
        const result = await scan({
          "GET /v1/secret/data/other": { status: 404, body: { data: { data: null, metadata } } },
          "GET /v1/secret/metadata/other": { status: 403, body: { errors: ["denied"] } },
        });
        expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
        expect(result.items.map(item => item.name)).to.deep.equal(["live"]);
      }
    });

    it("accepts destruction even when a later deletion was scheduled", async () => {
      const metadata = { version: 2, destroyed: true, deletion_time: "2099-01-01T00:00:00Z" };
      const result = await scan({
        "GET /v1/secret/data/other": { status: 404, body: { data: { data: null, metadata } } },
        "GET /v1/secret/metadata/other": { status: 403, body: { errors: ["denied"] } },
      });
      expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
      expect(result.items.map(item => item.name)).to.deep.equal(["live"]);
    });

    const destroyed = { version: 2, destroyed: true, deletion_time: "" };
    for (const [reason, record] of [
      ["a value is still present", { data: {}, metadata: destroyed }],
      ["the version is zero", { data: null, metadata: { ...destroyed, version: 0 } }],
      ["the destruction flag is not a boolean", { data: null, metadata: { ...destroyed, destroyed: "true" } }],
      ["the deletion time is not a string", { data: null, metadata: { ...destroyed, deletion_time: null } }],
    ]) {
      it(`keeps the scan incomplete when ${reason}`, async () => {
        const result = await scan({
          "GET /v1/secret/data/other": { status: 404, body: { data: record } },
          "GET /v1/secret/metadata/other": { status: 404, body: { errors: [] } },
        });
        expect(result.summary[0]).to.include({ complete: false, hasErrors: true });
        expect(result.items.map(item => item.name)).to.deep.equal(["live"]);
      });
    }

    it("accepts a deletion confirmed by the current metadata version when the data response is empty", async () => {
      const result = await scan({
        "GET /v1/secret/metadata/other": { status: 200, body: {
          data: { current_version: 2, versions: { 2: { destroyed: true, deletion_time: "" } } },
        } },
      });
      expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
      expect(result.items).to.have.length(1);
    });

    it("keeps unconfirmed 404s, future deletions and failed reads ineligible for cleanup", async () => {
      const missing = { status: 404, body: { errors: [] } };
      const future = { version: 2, destroyed: false, deletion_time: "2099-01-01T00:00:00Z" };
      for (const response of [
        missing,
        { status: 404, body: { data: { data: null, metadata: future } } },
        { status: 404, body: { data: { data: null, metadata: { ...future, deletion_time: "1" } } } },
        { status: 404, body: { data: { metadata: { destroyed: "true" } } } },
        { status: 500, body: { data: { data: null, metadata: { ...future, destroyed: true } } } },
      ]) {
        const result = await scan({ "GET /v1/secret/data/other": response });
        expect(result.summary[0]).to.include({ complete: false, hasErrors: true });
      }
    });

    it("does not treat a live or unreadable metadata version as a confirmed deletion", async () => {
      for (const metadata of [
        { status: 200, body: { data: {
          current_version: 1, versions: { 1: { destroyed: false, deletion_time: "" } },
        } } },
        { status: 403, body: { errors: ["denied"] } },
      ]) {
        const result = await scan({ "GET /v1/secret/metadata/other": metadata });
        expect(result.summary[0]).to.include({ complete: false, hasErrors: true, permissionDenied: metadata.status === 403 });
      }
    });

    for (const { name, listedPath, include } of [
      { name: "KV", listedPath: "/v1/secret/metadata/", include: { kv: true, pki: false } },
      { name: "KV metadata", listedPath: "/v1/secret/metadata/", include: { kv: false, pki: false, kvMetadata: { mode: "manual" } } },
      { name: "PKI", listedPath: "/v1/pki/certs", include: { kv: false, pki: true } },
    ]) {
      it(`requires a confirmed empty ${name} listing for a complete scan`, async () => {
        for (const { response, complete } of [
          { response: { status: 200, body: { data: { keys: [] } } }, complete: true },
          { response: { status: 404, body: { errors: [] } }, complete: true },
          { response: { status: 404, rawBody: "Inventory unavailable" }, complete: false },
          { response: { status: 404, body: { errors: ["inventory unavailable"] } }, complete: false },
          { response: { status: 404, body: { errors: [], data: { keys: ["unexpected"] } } }, complete: false },
        ]) {
          const result = await scan({ [`LIST ${listedPath}`]: response }, include);
          expect(result.summary[0]).to.include({ complete });
          if (complete) {
            expect(result.summary[0]).to.have.property("vaultCleanupVerified", true);
          } else {
            expect(result.summary[0]).to.have.property("error");
            expect(result.summary[0]).to.not.have.property("vaultCleanupVerified");
          }
          expect(result.items).to.deep.equal([]);
        }
      });
    }

    it("reports an incomplete scan when a listed KV folder has an unconfirmed inventory", async () => {
      const result = await scan({
        "LIST /v1/secret/metadata/": { status: 200, body: { data: { keys: ["child/"] } } },
        "LIST /v1/secret/metadata/child/": { status: 404, rawBody: "Inventory unavailable" },
      });
      expect(result.summary[0]).to.include({ complete: false }).and.have.property("error");
    });

    it("requires a positive absence result for a metadata scan of an exact prefix", async () => {
      for (const { response, complete } of [
        { response: { status: 404, body: { errors: [] } }, complete: true },
        { response: { status: 404, rawBody: "Inventory unavailable" }, complete: false },
      ]) {
        const result = await scan(
          { "GET /v1/secret/metadata/apps": response },
          { kv: false, pki: false, kvMetadata: { mode: "manual" } },
          { pathPrefix: "apps" },
        );
        expect(result.summary[0]).to.include({ complete, kvMetadataOnly: true });
        expect(result.items).to.deep.equal([]);
      }
    });

    it("keeps a confirmed deleted KV leaf complete when the prefix matches that leaf", async () => {
      const result = await scan({
        "GET /v1/secret/data/apps": { status: 404, body: { data: {
          data: null, metadata: { version: 2, destroyed: true, deletion_time: "" },
        } } },
        "GET /v1/secret/metadata/apps": { status: 403, body: { errors: ["denied"] } },
      }, { kv: true, pki: false }, { pathPrefix: "apps" });
      expect(result.summary[0]).to.include({ complete: true, hasErrors: false });
      expect(result.items).to.deep.equal([]);
    });

    it("requires each field of a deleted KV version response to be valid", async () => {
      const metadata = { version: 2, destroyed: true, deletion_time: "2020-01-01T00:00:00Z" };
      for (const payload of [
        { data: {}, metadata },
        { data: null, metadata: { ...metadata, version: 0 } },
        { data: null, metadata: { ...metadata, destroyed: "true" } },
        { data: null, metadata: { ...metadata, deletion_time: false } },
      ]) {
        const result = await scan({ "GET /v1/secret/data/other": { status: 404, body: { data: payload } } });
        expect(result.summary[0]).to.include({ complete: false, hasErrors: true });
        expect(result.items.map(item => item.name)).to.deep.equal(["live"]);
      }
    });

    it("reports access denied on both KV and PKI listings", async () => {
      const denied = { status: 403, body: { errors: ["denied"] } };
      const result = await scan({
        "LIST /v1/secret/metadata/": denied,
        "LIST /v1/pki/certs": denied,
      }, { kv: true, pki: true });
      expect(result.summary).to.have.length(2);
      for (const entry of result.summary) expect(entry).to.include({ complete: false, permissionDenied: true });
    });
  });

  describe("per-secret permission denied", () => {
    it("keeps a partial scan and flags permissionDenied instead of aborting", async () => {
      const vault = await startFakeVault({
        "GET /v1/sys/mounts": {
          status: 200,
          body: {
            data: { "secret/": { type: "kv", options: { version: "2" } } },
          },
        },
        "LIST /v1/secret/metadata/": {
          status: 200,
          body: { data: { keys: ["ok", "denied"] } },
        },
        "GET /v1/secret/data/ok": {
          status: 200,
          body: {
            data: {
              data: { password: "hunter2" },
              metadata: { created_time: "2026-01-01T00:00:00Z" },
            },
          },
        },
        "GET /v1/secret/data/denied": {
          status: 403,
          body: { errors: ["permission denied"] },
        },
      });
      try {
        const res = await mod.scanVault({
          address: vault.address,
          token: "test-token",
          include: { kv: true, pki: false },
        });
        expect(res.items).to.have.length(1);
        expect(res.summary[0].hasErrors).to.equal(true);
        expect(res.summary[0].permissionDenied).to.equal(true);
        expect(res.summary[0].complete).to.equal(false);
        expect(res.summary[0].error).to.equal(undefined);
      } finally {
        await vault.close();
      }
    });
  });
});
