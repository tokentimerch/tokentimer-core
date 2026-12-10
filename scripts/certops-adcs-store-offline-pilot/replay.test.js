"use strict";

// Offline only. The product outbox uses a disposable local directory. The
// controller and its transaction boundary are in-memory test doubles.
const assert = require("node:assert/strict");
const os = require("node:os");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const source = process.env.CERTOPS_PILOT_SOURCE_ROOT;
assert.ok(
  source && path.isAbsolute(source),
  "Run the Store pilot from run.ps1",
);

const {
  drainOutbox,
  enqueueOutboxEntry,
  listOutboxEntries,
  listDeadLetterEntries,
} = require(path.join(source, "packages/agent/src/outbox/index.js"));
const { recordStoreOutboxReceipt, resultPayload } = require(
  path.join(source, "apps/api/services/certops/storeOutboxReceipts.js"),
);

test("the AD CS outbox retries the committed evidence and result after one lost acknowledgement", async (t) => {
  const parent = fs.realpathSync(os.tmpdir());
  const directory = fs.mkdtempSync(path.join(parent, "store-outbox-"));
  t.after(() => {
    assert.equal(path.dirname(fs.realpathSync(directory)), parent);
    fs.rmSync(directory, { recursive: true });
  });
  const jobId = "11111111-1111-4111-8111-111111111111";
  const attemptId = "22222222-2222-4222-8222-222222222222";
  const observedAt = "2026-11-29T18:00:00.000Z";
  const entry = enqueueOutboxEntry(directory, {
    createdAt: observedAt,
    outboxCorrelationScope: "adcs-store",
    evidence: [
      {
        jobId,
        claimId: attemptId,
        evidenceItems: [{ evidenceId: "fixture-evidence", observedAt }],
      },
    ],
    result: { jobId, attemptId, status: "succeeded" },
  });

  const audit = [];
  const changes = new Map();
  const calls = [];
  const starts = [];
  const failures = [];
  const auditClient = {
    async query(sql, args) {
      if (sql.startsWith("SELECT")) {
        const [workspaceId, action, conditions, limit] = args;
        const fields = Object.entries(JSON.parse(conditions));
        const rows = audit.filter(
          (row) =>
            row.workspaceId === workspaceId &&
            row.action === action &&
            fields.every(([key, value]) => row.metadata[key] === value),
        );
        return {
          rows: rows.slice(0, limit).map(({ id, metadata }) => ({
            id,
            passId: metadata.passId,
            duplicate: String(metadata.duplicate),
            payloadSha256: metadata.payloadSha256,
          })),
        };
      }
      if (sql.startsWith("INSERT INTO audit_events")) {
        const [, , action, , , , metadata, workspaceId] = args;
        audit.push({ id: audit.length + 1, action, metadata, workspaceId });
        return { rows: [] };
      }
      assert.match(
        sql,
        /^(?:SAVEPOINT|RELEASE SAVEPOINT) certops_store_outbox_receipt$/,
      );
      return { rows: [] };
    },
  };

  async function controller(kind, body, { outboxPassId }) {
    assert.equal(body.jobId, jobId);
    assert.equal(body.claimId ?? body.attemptId, attemptId);
    const duplicate = changes.has(kind);
    const payload =
      kind === "evidence" ? body.evidenceItems : resultPayload(body);
    if (duplicate) assert.deepEqual(payload, changes.get(kind));
    else changes.set(kind, structuredClone(payload));
    await recordStoreOutboxReceipt({
      client: auditClient,
      agent: { workspaceId: "fixture-workspace", id: "fixture-agent" },
      jobId,
      claimId: attemptId,
      attemptCount: 1,
      passId: outboxPassId,
      kind,
      payload,
      duplicate,
    });
    calls.push({ kind, duplicate, body: structuredClone(body), outboxPassId });
    if (kind === "result" && !duplicate)
      throw new Error("fixture lost the committed result acknowledgement");
  }

  const client = {
    reportEvidence: (body, options) => controller("evidence", body, options),
    reportResult: (body, options) => controller("result", body, options),
  };
  const options = {
    onTransmissionStart: (facts) => starts.push(facts),
    onError: (error) => failures.push(error.message),
  };
  const drainAt = (now) =>
    drainOutbox(directory, client, { ...options, now: () => now });

  assert.deepEqual(await drainAt(Date.parse(observedAt)), {
    transmitted: 0,
    deferred: 0,
    quarantined: 0,
    remaining: 1,
  });
  assert.deepEqual(failures, [
    "fixture lost the committed result acknowledgement",
  ]);
  assert.deepEqual(
    audit.map((row) => row.metadata.duplicate),
    [false, false],
  );
  const [retained] = listOutboxEntries(directory);
  assert.deepEqual(retained.evidence, entry.evidence);
  assert.deepEqual(retained.result, entry.result);
  const retryAt = Date.parse(retained.nextRetryAt);
  assert.ok(retryAt > Date.parse(observedAt));
  assert.deepEqual(await drainAt(retryAt - 1), {
    transmitted: 0,
    deferred: 1,
    quarantined: 0,
    remaining: 1,
  });

  assert.deepEqual(await drainAt(retryAt), {
    transmitted: 1,
    deferred: 0,
    quarantined: 0,
    remaining: 0,
  });
  assert.deepEqual(listOutboxEntries(directory), []);
  assert.deepEqual(listDeadLetterEntries(directory), []);
  assert.deepEqual(
    calls.map(({ kind, duplicate }) => [kind, duplicate]),
    [
      ["evidence", false],
      ["result", false],
      ["evidence", true],
      ["result", true],
    ],
  );
  assert.deepEqual(
    calls.slice(2).map(({ body }) => body),
    calls.slice(0, 2).map(({ body }) => body),
  );
  assert.equal(starts.length, 2);
  assert.notEqual(starts[0].outboxPassId, starts[1].outboxPassId);
  assert.deepEqual(
    calls.map((call) => call.outboxPassId),
    starts.flatMap((start) => [start.outboxPassId, start.outboxPassId]),
  );
  assert.equal(changes.get("evidence").length, 1);
  assert.equal(changes.size, 2);
  assert.equal(audit.length, 4);
  for (let index = 0; index < 2; index++) {
    const original = audit[index];
    const duplicate = audit[index + 2].metadata;
    assert.equal(duplicate.duplicate, true);
    assert.equal(duplicate.samePayload, true);
    assert.equal(duplicate.originalAuditId, String(original.id));
    assert.equal(duplicate.payloadSha256, original.metadata.payloadSha256);
    assert.equal(duplicate.attemptSha256, original.metadata.attemptSha256);
  }
});
