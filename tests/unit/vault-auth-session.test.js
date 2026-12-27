"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  VAULT_APPROLE_BAD_ROLE,
  VAULT_APPROLE_BAD_SECRET,
  VAULT_APPROLE_MOUNT_NOT_FOUND,
  VAULT_APPROLE_INVALID_RESPONSE,
  VAULT_APPROLE_INVALID_MOUNT,
  createVaultAuthSession,
  normalizeAuthMount,
  parseVaultAuthFromBody,
  scrubVaultCredentialBody,
  vaultAppRoleLogin,
  vaultRequest,
} = require("../../apps/api/services/vaultAuth.js");

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function json(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function withVault(handler, run) {
  const hits = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      let body = null;
      try {
        body = raw ? JSON.parse(raw) : null;
      } catch (_) {
        body = raw;
      }
      hits.push({
        method: req.method,
        url: req.url,
        vaultToken: req.headers["x-vault-token"] || null,
        namespace: req.headers["x-vault-namespace"] || null,
        body,
      });
      handler(req, res, body, hits);
    });
  });
  const port = await listen(server);
  try {
    await run({
      address: `http://127.0.0.1:${port}`,
      hits,
    });
  } finally {
    await closeServer(server);
  }
}

describe("Vault not-found evidence", () => {
  it("classifies a confirmed absence while keeping metadata error bodies redacted", async () => {
    await withVault((req, res) => {
      const body = req.url.endsWith("/absent") ? { errors: [] } : { errors: ["unavailable"] };
      json(res, 404, body);
    }, async ({ address }) => {
      for (const [name, confirmed] of [["absent", true], ["unavailable", false]]) {
        await assert.rejects(() => vaultRequest({
          address,
          token: "fixture",
          path: `/v1/secret/metadata/${name}`,
          redactResponseBody: true,
        }), error => {
          assert.equal(error.status, 404);
          assert.equal(error.vaultConfirmedAbsent === true, confirmed);
          assert.equal(Object.hasOwn(error, "body"), false);
          return true;
        });
      }
    });
  });
});

describe("parseVaultAuthFromBody", () => {
  it("accepts token mode with optional namespace", () => {
    const parsed = parseVaultAuthFromBody({
      token: " s.abc ",
      namespace: " ns1 ",
    });
    assert.equal(parsed.error, undefined);
    assert.deepEqual(parsed.credentials, {
      token: "s.abc",
      namespace: "ns1",
    });
  });

  it("accepts AppRole mode", () => {
    const parsed = parseVaultAuthFromBody({
      roleId: "role",
      secretId: "secret",
      authMount: "custom",
    });
    assert.equal(parsed.error, undefined);
    assert.equal(parsed.credentials.roleId, "role");
    assert.equal(parsed.credentials.secretId, "secret");
    assert.equal(parsed.credentials.authMount, "custom");
  });

  it("rejects mixed token and AppRole fields", () => {
    const parsed = parseVaultAuthFromBody({
      token: "t",
      roleId: "r",
      secretId: "s",
    });
    assert.match(parsed.error, /not both/);
  });

  it("rejects token mode with authMount", () => {
    const parsed = parseVaultAuthFromBody({
      token: "t",
      authMount: "approle",
    });
    assert.match(parsed.error, /not both/);
  });

  it("rejects token mode when authMount is present as null", () => {
    const parsed = parseVaultAuthFromBody({
      token: "t",
      authMount: null,
    });
    assert.match(parsed.error, /not both/);
  });

  it("rejects roleId without secretId", () => {
    const parsed = parseVaultAuthFromBody({ roleId: "r" });
    assert.match(parsed.error, /both required/);
  });

  it("rejects secretId without roleId", () => {
    const parsed = parseVaultAuthFromBody({ secretId: "s" });
    assert.match(parsed.error, /both required/);
  });

  it("rejects neither mode", () => {
    const parsed = parseVaultAuthFromBody({ address: "https://vault.example" });
    assert.match(parsed.error, /token or roleId/);
  });
});

describe("normalizeAuthMount", () => {
  it("defaults to approle and encodes segments", () => {
    assert.equal(normalizeAuthMount(""), "approle");
    assert.equal(normalizeAuthMount("/team/approle/"), "team/approle");
    assert.equal(normalizeAuthMount("a b"), "a%20b");
  });

  it("rejects dot segments", () => {
    assert.throws(
      () => normalizeAuthMount("../sys"),
      (err) => err.code === VAULT_APPROLE_INVALID_MOUNT,
    );
    assert.throws(
      () => normalizeAuthMount("foo/."),
      (err) => err.code === VAULT_APPROLE_INVALID_MOUNT,
    );
  });
});

describe("vaultAppRoleLogin", () => {
  it("reads TTL from auth.lease_duration, not the top-level field", async () => {
    await withVault(
      (_req, res) => {
        json(res, 200, {
          lease_duration: 0,
          auth: {
            client_token: "s.client",
            lease_duration: 1200,
            renewable: true,
          },
        });
      },
      async ({ address }) => {
        const result = await vaultAppRoleLogin({
          address,
          roleId: "role",
          secretId: "secret",
        });
        assert.equal(result.clientToken, "s.client");
        assert.equal(result.ttlSeconds, 1200);
      },
    );
  });

  it("maps invalid role, invalid secret, and unknown mount", async () => {
    await withVault(
      (req, res) => {
        if (req.url === "/v1/auth/approle/login") {
          json(res, 400, { errors: ["invalid role ID"] });
          return;
        }
        json(res, 404, { errors: ["no handler"] });
      },
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "bad",
              secretId: "secret",
            }),
          (err) => err.code === VAULT_APPROLE_BAD_ROLE,
        );
      },
    );

    await withVault(
      (_req, res) => json(res, 400, { errors: ["invalid secret id"] }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "bad",
            }),
          (err) => err.code === VAULT_APPROLE_BAD_SECRET,
        );
      },
    );

    await withVault(
      (_req, res) => json(res, 404, { errors: [] }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
              authMount: "missing",
            }),
          (err) => err.code === VAULT_APPROLE_MOUNT_NOT_FOUND,
        );
      },
    );
  });

  it("does not log AppRole login response bodies", async () => {
    const { logger } = require("../../apps/api/utils/logger");
    const leaked = "role_id=super-secret-role";
    const warns = [];
    const origWarn = logger.warn.bind(logger);
    logger.warn = (msg, meta) => {
      warns.push({ msg, meta });
      return origWarn(msg, meta);
    };
    try {
      await withVault(
        (_req, res) => json(res, 400, { errors: [leaked] }),
        async ({ address }) => {
          await assert.rejects(() =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
            }),
          );
        },
      );
    } finally {
      logger.warn = origWarn;
    }
    const failed = warns.filter((w) => w.msg === "Vault API request failed");
    assert.ok(failed.length >= 1);
    for (const w of failed) {
      assert.equal(w.meta.responseBody, undefined);
      assert.equal(JSON.stringify(w.meta).includes(leaked), false);
      assert.equal(w.meta.path, "/v1/auth/approle/login");
      assert.equal(typeof w.meta.status, "number");
    }
  });

  it("still logs non-login Vault error bodies", async () => {
    const { logger } = require("../../apps/api/utils/logger");
    const { vaultHttpRequest } = require("../../apps/api/services/vaultAuth.js");
    const warns = [];
    const origWarn = logger.warn.bind(logger);
    logger.warn = (msg, meta) => {
      warns.push({ msg, meta });
      return origWarn(msg, meta);
    };
    try {
      await withVault(
        (_req, res) => json(res, 403, { errors: ["permission denied"] }),
        async ({ address }) => {
          await assert.rejects(() =>
            vaultHttpRequest({
              address,
              path: "/v1/sys/mounts",
              method: "GET",
            }),
          );
        },
      );
    } finally {
      logger.warn = origWarn;
    }
    const failed = warns.filter((w) => w.msg === "Vault API request failed");
    assert.ok(failed.length >= 1);
    assert.match(String(failed[0].meta.responseBody || ""), /permission denied/);
  });

  it("fails closed on missing auth, missing client_token, and malformed TTL", async () => {
    await withVault(
      (_req, res) => json(res, 200, { lease_duration: 1200 }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
            }),
          (err) => err.code === VAULT_APPROLE_INVALID_RESPONSE,
        );
      },
    );

    await withVault(
      (_req, res) => json(res, 200, { auth: { lease_duration: 1200 } }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
            }),
          (err) => err.code === VAULT_APPROLE_INVALID_RESPONSE,
        );
      },
    );

    await withVault(
      (_req, res) =>
        json(res, 200, {
          auth: { client_token: "s.x", lease_duration: "1200" },
        }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
            }),
          (err) => err.code === VAULT_APPROLE_INVALID_RESPONSE,
        );
      },
    );
  });

  it("fails closed on a negative auth.lease_duration", async () => {
    await withVault(
      (_req, res) =>
        json(res, 200, {
          auth: { client_token: "s.neg", lease_duration: -1 },
        }),
      async ({ address }) => {
        await assert.rejects(
          () =>
            vaultAppRoleLogin({
              address,
              roleId: "role",
              secretId: "secret",
            }),
          (err) => err.code === VAULT_APPROLE_INVALID_RESPONSE,
        );
      },
    );
  });

  it("sends X-Vault-Namespace on login", async () => {
    await withVault(
      (req, res) => {
        assert.equal(req.headers["x-vault-namespace"], "team-a");
        json(res, 200, {
          lease_duration: 0,
          auth: { client_token: "s.ns", lease_duration: 60 },
        });
      },
      async ({ address }) => {
        await vaultAppRoleLogin({
          address,
          roleId: "role",
          secretId: "secret",
          namespace: "team-a",
        });
      },
    );
  });
});

describe("VaultAuthSession", () => {
  it("refreshes at 80% of auth.lease_duration from response receipt", async () => {
    let now = 1_000_000;
    await withVault(
      (_req, res) => {
        json(res, 200, {
          lease_duration: 0,
          auth: { client_token: `s.${now}`, lease_duration: 10 },
        });
      },
      async ({ address, hits }) => {
        const session = createVaultAuthSession({
          address,
          roleId: "role",
          secretId: "secret",
          now: () => now,
        });
        const first = await session.getToken();
        assert.equal(hits.filter((h) => h.url.includes("/login")).length, 1);
        now += 7999;
        const stillCached = await session.getToken();
        assert.equal(stillCached, first);
        assert.equal(hits.filter((h) => h.url.includes("/login")).length, 1);
        now += 2;
        await session.getToken();
        assert.equal(hits.filter((h) => h.url.includes("/login")).length, 2);
      },
    );
  });

  it("caches a zero auth.lease_duration token for this session", async () => {
    await withVault(
      (_req, res) => {
        json(res, 200, {
          lease_duration: 0,
          auth: { client_token: "s.zero", lease_duration: 0 },
        });
      },
      async ({ address, hits }) => {
        const session = createVaultAuthSession({
          address,
          roleId: "role",
          secretId: "secret",
        });
        await session.getToken();
        await session.getToken();
        assert.equal(hits.filter((h) => h.url.includes("/login")).length, 1);
      },
    );
  });

  it("shares one in-flight refresh and retries after a failed login", async () => {
    let logins = 0;
    await withVault(
      (_req, res) => {
        logins += 1;
        if (logins === 1) {
          json(res, 400, { errors: ["invalid secret id"] });
          return;
        }
        json(res, 200, {
          lease_duration: 0,
          auth: { client_token: "s.ok", lease_duration: 60 },
        });
      },
      async ({ address }) => {
        const session = createVaultAuthSession({
          address,
          roleId: "role",
          secretId: "secret",
        });
        const firstWave = await Promise.allSettled([
          session.getToken(),
          session.getToken(),
          session.getToken(),
        ]);
        assert.equal(
          firstWave.filter((r) => r.status === "rejected").length,
          3,
        );
        assert.equal(logins, 1);
        const token = await session.getToken();
        assert.equal(token, "s.ok");
        assert.equal(logins, 2);
      },
    );
  });

  it("does not re-login on a downstream 403", async () => {
    await withVault(
      (req, res) => {
        if (req.url.includes("/login")) {
          json(res, 200, {
            lease_duration: 0,
            auth: { client_token: "s.live", lease_duration: 3600 },
          });
          return;
        }
        json(res, 403, { errors: ["permission denied"] });
      },
      async ({ address, hits }) => {
        const session = createVaultAuthSession({
          address,
          roleId: "role",
          secretId: "secret",
        });
        await assert.rejects(
          () =>
            vaultRequest({
              session,
              address,
              path: "/v1/sys/mounts",
            }),
          (err) => err.status === 403,
        );
        assert.equal(hits.filter((h) => h.url.includes("/login")).length, 1);
        assert.equal(hits.filter((h) => h.url === "/v1/sys/mounts").length, 1);
      },
    );
  });

  it("sends namespace on authenticated requests in both modes", async () => {
    await withVault(
      (req, res) => {
        assert.equal(req.headers["x-vault-namespace"], "ops");
        if (req.url === "/v1/sys/mounts") {
          json(res, 200, { data: {} });
          return;
        }
        json(res, 404, {});
      },
      async ({ address }) => {
        await vaultRequest({
          address,
          token: "s.static",
          namespace: "ops",
          path: "/v1/sys/mounts",
        });
      },
    );
  });
});

describe("scrubVaultCredentialBody", () => {
  it("deletes token, roleId, and secretId", () => {
    const body = { address: "https://vault", token: "t", roleId: "r", secretId: "s" };
    scrubVaultCredentialBody(body);
    assert.equal(body.token, undefined);
    assert.equal(body.roleId, undefined);
    assert.equal(body.secretId, undefined);
    assert.equal(body.address, "https://vault");
  });
});


describe("Vault forward proxy responses", () => {
  it("preserves a rejected CONNECT status without retrying or blaming AppRole credentials", async () => {
    const originalFetch = global.fetch;
    let requests = 0;
    try {
      global.fetch = async () => {
        requests++;
        const cause = Object.assign(new Error("Proxy response (403) !== 200 when HTTP Tunneling"), { code: "UND_ERR_ABORTED" });
        throw new TypeError("fetch failed", { cause: new Error("Request was cancelled.", { cause }) });
      };
      await assert.rejects(
        () => vaultAppRoleLogin({ address: "https://vault.example.test", roleId: "role", secretId: "secret" }),
        error => error.status === 403 && error.code === "VAULT_PROXY_RESPONSE" && /Forward proxy/.test(error.message),
      );
      assert.equal(requests, 1);
    } finally { global.fetch = originalFetch; }
  });
});

describe("Vault nested network diagnostics", () => {
  for (const code of ["DEPTH_ZERO_SELF_SIGNED_CERT", "CERT_HAS_EXPIRED", "ERR_TLS_CERT_ALTNAME_INVALID", "ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT"]) {
    it(`preserves the known ${code} cause of a fetch failure`, async () => {
      const originalFetch = global.fetch;
      try {
        global.fetch = async () => {
          const cause = Object.assign(new Error("Internal transport detail"), { code });
          throw new TypeError("fetch failed", { cause: new Error("Transport wrapper", { cause }) });
        };
        await assert.rejects(() => vaultRequest({ address: "https://vault.example.test", token: "fixture-token", path: "/v1/sys/mounts" }), error => {
          assert.equal(error.code, code);
          assert.equal(error.status, undefined);
          assert.equal(error.message, /CERT|SIGNATURE/.test(code) ? "Vault TLS certificate verification failed" : "fetch failed");
          return true;
        });
      } finally { global.fetch = originalFetch; }
    });
  }
  it("leaves unknown causes unclassified and terminates on cycles", async () => {
    const originalFetch = global.fetch;
    try {
      global.fetch = async () => {
        const cause = Object.assign(new Error("Unknown transport"), { code: "UNTRUSTED_PROVIDER_CODE" });
        cause.cause = cause;
        throw new TypeError("fetch failed", { cause });
      };
      await assert.rejects(() => vaultRequest({ address: "https://vault.example.test", token: "fixture-token", path: "/v1/sys/mounts" }), error => error.code === undefined && error.message === "fetch failed");
    } finally { global.fetch = originalFetch; }
  });
});
