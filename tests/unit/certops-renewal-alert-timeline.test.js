"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { projectRenewalAlertTimeline, listRenewalAlertTimeline } = require("../../apps/api/services/certops/renewalAlertTimeline");

test("projects request, historical queue, and actual partial delivery without recipient data", () => {
  const events = projectRenewalAlertTimeline({ id: "o", status: "succeeded", created_at: "1", queue_id: 7, queue_created_at: "2" }, [
    { id: 8, channel: "email", status: "success", sent_at: "3", metadata: { recipient: "private@example.test", renewalAlertGroups: [{ id: "g", name: "Operations" }] } },
    { id: 9, channel: "webhooks", status: "failed", sent_at: "4", metadata: { url: "secret" } },
  ]);
  assert.deepEqual(events.map(event => event.eventType), ["alert.requested", "alert.queued", "alert.delivery", "alert.delivery"]);
  assert.match(events[2].message, /Operations/);
  assert.match(events[3].message, /failed/);
  assert.doesNotMatch(JSON.stringify(events), /private@example|secret/);
});

test("skips have a reason; a replayed queue is not reported as skipped", () => {
  const intent = { id: "o", status: "skipped", outcome_reason: "no_channels" };
  assert.match(projectRenewalAlertTimeline(intent)[1].message, /no_channels/);
  assert.equal(projectRenewalAlertTimeline({ ...intent, outcome_reason: "already_queued" }).length, 1);
  assert.deepEqual(projectRenewalAlertTimeline(null), []);
  assert.doesNotMatch(projectRenewalAlertTimeline({ ...intent, outcome_reason: "secret text" })[1].message, /secret text/);
});

test("queue and receipt snapshots preserve historical names", () => {
  const events = projectRenewalAlertTimeline({ id: "o", status: "succeeded", queue_id: 1,
    queue_snapshot: { groups: [{ id: "g", name: "Earlier name" }], channels: ["email"] } },
  [{ id: 2, channel: "email", status: "success", metadata: { renewalAlertGroups: [{ id: "g", name: "Later name" }] } }]);
  assert.match(events[1].message, /Earlier name/);
  assert.match(events[2].message, /Later name/);
});

test("queries scope both job and receipts to the workspace", async () => {
  const calls = [];
  const client = { query: async (sql, params) => {
    calls.push({ sql, params });
    return { rows: calls.length === 1 ? [{ id: "o", status: "pending", queue_id: 4 }] : [] };
  } };
  await listRenewalAlertTimeline({ client, workspaceId: "workspace", jobId: "job" });
  assert.deepEqual(calls.map(call => call.params), [["workspace", "job"], ["workspace", 4]]);
  assert.match(calls[0].sql, /j\.operation = 'renew'/);
  assert.match(calls[1].sql, /workspace_id = \$1/);
});
