"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  isAdcsStoreOutboxJob,
  readOutboxPassId,
  recordStoreOutboxReceipt,
  resultPayload,
} = require("../../apps/api/services/certops/storeOutboxReceipts");

const originalPass = "1".repeat(32);
const retryPass = "2".repeat(32);

function createAuditClient({ failInsert = false } = {}) {
  const entries = [];
  const commands = [];
  const client = {
    async query(sql, args) {
      if (sql.startsWith("SELECT")) {
        const [workspaceId, action, match, limit] = args;
        const fields = JSON.parse(match);
        return { rows: entries.filter(entry =>
          entry.workspaceId === workspaceId && entry.action === action &&
          Object.entries(fields).every(([key, value]) => entry.metadata[key] === value))
          .slice(0, limit).map(({ id, metadata }) => ({
            id, passId: metadata.passId, duplicate: String(metadata.duplicate),
            payloadSha256: metadata.payloadSha256,
          })) };
      }
      if (sql.startsWith("INSERT")) {
        if (failInsert) throw new Error("Audit unavailable");
        const [, , action, , , , metadata, workspaceId] = args;
        entries.push({ id: entries.length + 1, action, metadata, workspaceId });
        return { rows: [] };
      }
      commands.push(sql);
      return { rows: [] };
    },
  };
  return { client, entries, commands };
}

function receipt(client, overrides = {}) {
  return recordStoreOutboxReceipt({
    client,
    agent: { workspaceId: "workspace", id: "agent" },
    jobId: "job",
    claimId: "claim",
    attemptCount: 1,
    passId: originalPass,
    kind: "result",
    payload: resultPayload({
      jobId: "job", claimId: "claim", attemptId: "claim", nonce: "do-not-record",
      status: "succeeded", enrollmentResult: { fingerprint: "certificate", installed: true },
    }),
    duplicate: false,
    ...overrides,
  });
}

test("only an exact lowercase pass ID and actual AD CS personal-Store work qualify", () => {
  assert.equal(readOutboxPassId(originalPass), originalPass);
  for (const invalid of [null, [originalPass], "A".repeat(32), originalPass + "\n", "a".repeat(31)]) {
    assert.equal(readOutboxPassId(invalid), null);
  }
  const job = {
    mode: "real", enrollment_id: "adcs-enrollment", operation: "continue-enrollment",
    payload: { target: { type: "windows-cert-store", store: "My" } },
  };
  assert.equal(isAdcsStoreOutboxJob(job), true);
  for (const override of [
    { mode: "dry_run" }, { enrollment_id: null }, { operation: "adcs-installation-proof" },
    { payload: { target: { type: "windows-cert-store", store: "WebHosting" } } },
  ]) assert.equal(isAdcsStoreOutboxJob({ ...job, ...override }), false);
});

test("committed evidence and result digests bind both duplicate receipts to one attempt and send", async () => {
  const { client, entries } = createAuditClient();
  const payload = [{ evidenceId: "observation", observedAt: "2026-11-27T14:00:00Z" }];
  await receipt(client, { kind: "evidence", payload });
  await receipt(client);
  await receipt(client, { kind: "evidence", payload, duplicate: true, passId: retryPass });
  const equivalentResult = { enrollmentResult: { installed: true, fingerprint: "certificate" }, status: "succeeded" };
  await receipt(client, { payload: equivalentResult, duplicate: true, passId: retryPass });
  await receipt(client, { payload: equivalentResult, duplicate: true, passId: retryPass });
  assert.equal(entries.length, 4);
  assert.ok(entries.every(entry => entry.metadata.attemptSha256 === entries[0].metadata.attemptSha256));
  assert.deepEqual(entries.slice(2).map(entry => entry.metadata.originalAuditId), ["1", "2"]);
  assert.ok(entries.slice(2).every(entry => entry.metadata.passId === retryPass && entry.metadata.samePayload));
  assert.ok(entries.every(entry => /^[a-f0-9]{64}$/.test(entry.metadata.payloadSha256)));
  assert.doesNotMatch(JSON.stringify(entries), /do-not-record|fingerprint|observation/);
});

test("an actual duplicate does not claim exact content without a matching original commit", async () => {
  const { client, entries } = createAuditClient();
  await receipt(client);
  await receipt(client, { duplicate: true, passId: retryPass, payload: { status: "succeeded" } });
  await receipt(client, { duplicate: true, passId: retryPass, attemptCount: 2 });
  await receipt(client, { duplicate: true });
  assert.equal(entries.length, 1);
});

test("the audit keeps one original per kind and a bounded number of matched duplicate sends", async () => {
  const { client, entries } = createAuditClient();
  await receipt(client);
  await receipt(client, { payload: { status: "succeeded" }, passId: retryPass });
  for (let number = 0; number < 12; number++) {
    await receipt(client, { duplicate: true, passId: number.toString(16).padStart(32, "0") });
  }
  assert.equal(entries.length, 9);
  assert.equal(entries.filter(entry => !entry.metadata.duplicate).length, 1);
});

test("audit failure rolls back its own work and a malformed tag makes no audit calls", async () => {
  const { client, entries, commands } = createAuditClient({ failInsert: true });
  await receipt(client, { passId: "rejected" });
  assert.deepEqual(commands, []);
  await receipt(client);
  assert.deepEqual(commands, [
    "SAVEPOINT certops_store_outbox_receipt",
    "ROLLBACK TO SAVEPOINT certops_store_outbox_receipt",
    "RELEASE SAVEPOINT certops_store_outbox_receipt",
  ]);
  assert.deepEqual(entries, []);
});
