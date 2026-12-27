"use strict";

// Synthetic accounts, workspaces and assets, created through the real API of
// the disposable stack. Direct SQL is limited to what the product only does
// through an email invitation (accounts and their role in a workspace) or with
// time (an asset that expires).

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

const ROLES = { manager: "workspace_manager", viewer: "viewer" };

// Fixed dates: the rendered state must not depend on the day of the run.
const ASSETS = [
  {
    name: "a11y-expired-certificate",
    category: "cert",
    type: "ssl_cert",
    expiresAt: "2090-01-15",
    expiredOn: "2020-01-15",
    domains: ["expired.accessibility.test"],
  },
  {
    name: "a11y-valid-api-key",
    category: "key_secret",
    type: "api_key",
    expiresAt: "2090-06-30",
    location: "vault/accessibility",
  },
  {
    name: "a11y-software-license",
    category: "license",
    type: "software_license",
    expiresAt: "2091-03-31",
    vendor: "Example vendor",
  },
  { name: "a11y-general-asset", category: "general", type: "other" },
];

function client(context, { api, app }) {
  return async (method, route, data) => {
    const csrf = await context.request.get(`${api}/api/csrf-token`);
    assert.equal(csrf.status(), 200, "the API did not return a CSRF token");
    const { csrfToken } = await csrf.json();
    const response = await context.request.fetch(`${api}${route}`, {
      method,
      data,
      headers: { "X-CSRF-Token": csrfToken, Origin: app },
    });
    assert.ok(
      response.ok(),
      `${method} ${route} answered ${response.status()}`,
    );
    return response.json();
  };
}

/** Signs in with the real endpoint and returns the resulting session. */
async function session(browser, urls, { email, password }) {
  const context = await browser.newContext();
  try {
    await client(context, urls)("POST", "/auth/login", { email, password });
    return await context.storageState();
  } finally {
    await context.close();
  }
}

async function seed(browser, { urls, database, admin }) {
  const pool = new Pool(database);
  const context = await browser.newContext();
  try {
    const request = client(context, urls);
    await request("POST", "/auth/login", admin);
    const inventory = await request("POST", "/api/v1/workspaces", {
      name: "Accessibility inventory",
    });
    const empty = await request("POST", "/api/v1/workspaces", {
      name: "Accessibility empty",
    });
    for (const { expiredOn, ...asset } of ASSETS) {
      await request("POST", "/api/tokens", {
        ...asset,
        workspace_id: inventory.id,
      });
      if (!expiredOn) continue;
      const aged = await pool.query(
        "UPDATE tokens SET expiration = $1 WHERE workspace_id = $2 AND name = $3",
        [expiredOn, inventory.id, asset.name],
      );
      assert.equal(aged.rowCount, 1, "the expired asset was not found");
    }

    const accounts = {};
    const sessions = {};
    for (const [name, role] of Object.entries(ROLES)) {
      const account = {
        email: `${name}@accessibility.test`,
        password: crypto.randomBytes(18).toString("base64url"),
      };
      const user = await pool.query(
        `INSERT INTO users (email, email_original, display_name, password_hash, auth_method, email_verified)
         VALUES ($1::text, $1::text, $2, $3, 'local', TRUE) RETURNING id`,
        [
          account.email,
          `Synthetic ${name}`,
          await bcrypt.hash(account.password, 10),
        ],
      );
      for (const workspace of [inventory, empty]) {
        await pool.query(
          "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, $3)",
          [user.rows[0].id, workspace.id, role],
        );
      }
      accounts[name] = account;
      sessions[name] = await session(browser, urls, account);
    }
    return {
      accounts,
      sessions,
      assets: ASSETS.map((asset) => asset.name),
      workspaces: { inventory: inventory.id, empty: empty.id },
    };
  } finally {
    await context.close();
    await pool.end();
  }
}

module.exports = { ASSETS, seed };
