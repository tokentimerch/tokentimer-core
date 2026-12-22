"use strict";
const { it } = require("node:test");
const assert = require("node:assert/strict");
const { pathToFileURL } = require("node:url");
const path = require("node:path");

it("preserves the configured webhook kind for weekly digests", async () => {
  const { deliverRecipientDigest } = await import(pathToFileURL(path.resolve(__dirname, "../../apps/worker/src/weekly-digest.js")).href);
  const url = "https://example.office.com/webhook";
  for (const kind of ["generic", "teams"]) {
    let sent;
    await deliverRecipientDigest({
      row: { channel: "webhook", recipientKey: url, tokens: [] },
      ws: { workspace_id: "test", workspace_name: "Test" },
      weekStartDate: "2026-01-05", groupNames: [],
      phoneNameByKey: new Map(), webhookByUrl: new Map([[url, { url, kind }]]),
      postWebhook: async (destination, body, selectedKind) => { sent = { destination, body, selectedKind }; return { success: true }; },
    });
    assert.equal(sent.selectedKind, kind);
    assert.equal(sent.destination, url);
    if (kind === "generic") assert.equal(sent.body.type, "weekly_digest");
    else assert.equal(sent.body.attachments[0].content.type, "AdaptiveCard");
  }
});

const rotationSources = {
  updated_time: "Estimated rotation deadline (last KV update)",
  "custom_metadata.last_rotated_at": "Rotation deadline (last recorded rotation)",
};

it("identifies each KV rotation source in the plain-text and HTML reminder", async () => {
  const { _test } = await import(pathToFileURL(path.resolve(__dirname, "../../apps/worker/src/delivery-worker.js")).href);
  const alert = { name: "Vault secret", expiration: "2031-01-01" };
  for (const [dateSource, label] of Object.entries(rotationSources)) {
    for (const days of [7, -1]) {
      const result = _test.buildEmailContent({ ...alert, rotation_date_source: dateSource }, days);
      assert.ok(result.subject.includes("due for rotation"));
      assert.ok(result.text.includes(label));
      assert.ok(result.html.includes(label));
      assert.doesNotMatch(result.html, /Expired|Expiration date|scheduled to expire/i);
    }
  }
  const legacy = _test.buildEmailContent(alert, 7);
  assert.ok(legacy.html.includes("Expiration date"));
});

it("distinguishes both KV rotation sources from expiry in a weekly digest", async () => {
  const { deliverRecipientDigest } = await import(pathToFileURL(path.resolve(__dirname, "../../apps/worker/src/weekly-digest.js")).href);
  const url = "https://example.office.com/webhook";
  const tokens = Object.keys(rotationSources).map((rotation_date_source, index) => ({
    name: "Vault secret " + index, type: "secret", expiration: "2031-01-01", rotation_date_source,
  }));
  tokens.push({ name: "Certificate", type: "certificate", expiration: "2031-01-01" });
  for (const kind of ["slack", "discord", "teams", "generic"]) {
    let body;
    await deliverRecipientDigest({
      row: { channel: "webhook", recipientKey: url, tokens },
      ws: { workspace_id: "test", workspace_name: "Test" },
      weekStartDate: "2026-01-05", groupNames: [],
      phoneNameByKey: new Map(), webhookByUrl: new Map([[url, { url, kind }]]),
      postWebhook: async (_destination, payload) => { body = payload; return { success: true }; },
    });
    if (kind === "generic") {
      assert.deepEqual(body.tokens.slice(0, 2).map(token => token.rotation_date_source), Object.keys(rotationSources));
      assert.equal(body.tokens[2].rotation_date_source, undefined);
      continue;
    }
    const rendered = JSON.stringify(body);
    for (const label of Object.values(rotationSources)) assert.ok(rendered.includes(label), kind + ": " + label);
    assert.match(rendered, /Expires in|Expiration Date/);
    assert.match(rendered, /with upcoming deadlines/);
  }
});
