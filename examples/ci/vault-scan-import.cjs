"use strict";

function httpsUrl(value, variable) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${variable} must be an HTTPS URL`);
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error(`${variable} must be an HTTPS URL without credentials, a query, or a fragment`);
  }
  return url;
}

async function scanAndImport(env = process.env, request = fetch) {
  const base = httpsUrl(env.TOKENTIMER_URL, "TOKENTIMER_URL");
  const address = httpsUrl(env.VAULT_ADDR, "VAULT_ADDR");
  const mounts = [...new Set((env.VAULT_MOUNTS || "").split(",")
    .map((mount) => mount.trim().replace(/^\/+|\/+$/g, "").toLowerCase())
    .filter(Boolean).map((mount) => `${mount}/`))];
  const { TOKENTIMER_AUTOMATION_TOKEN: automationToken, VAULT_TOKEN: vaultToken } = env;
  if (!mounts.length || !automationToken || !vaultToken) {
    throw new Error("Set VAULT_MOUNTS, TOKENTIMER_AUTOMATION_TOKEN, and VAULT_TOKEN");
  }

  async function post(step, payload) {
    let response;
    try {
      response = await request(new URL(`${base.pathname.replace(/\/$/, "")}/api/v1/integrations/vault/${step}`, base), {
        method: "POST",
        redirect: "error",
        signal: AbortSignal.timeout(5 * 60_000),
        headers: { authorization: `Bearer ${automationToken}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      throw new Error(`Vault ${step} request failed`);
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Vault ${step} failed (HTTP ${response.status})`);
    }
    try {
      return await response.json();
    } catch {
      throw new Error(`Vault ${step} returned invalid JSON`);
    }
  }

  const scan = await post("scan", {
    address: address.href, token: vaultToken, mounts, maxItemsPerMount: 2000,
  });
  if (!scan?.scan_id || !Array.isArray(scan.items) || !Array.isArray(scan.summary) ||
      scan.summary.some((entry) => entry?.complete !== true) ||
      !mounts.every((mount) => scan.summary.some((entry) => entry.mount?.toLowerCase() === mount))) {
    throw new Error("Vault scan was incomplete; nothing was imported");
  }
  if (scan.items.length === 0) return "Vault scan complete; no items to import";

  const result = await post("import", { scan_id: scan.scan_id, items: scan.items });
  if (result?.error_count !== 0) throw new Error("Vault import reported item errors or an invalid result");
  return "Vault scan and import complete";
}

if (require.main === module) {
  scanAndImport().then(console.log, (error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
}

module.exports = { scanAndImport };
