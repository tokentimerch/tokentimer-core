"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createCngReceiptDiagnostic, validateFailureDiagnostic, MAX_DIAGNOSTIC_BYTES } =
  require("../infra/certops-adcs/store-cng-receipt-diagnostic.cjs");

test("the diagnostic retains a bounded, monotonic and redacted tail", () => {
  const owner = "1".repeat(32);
  const digest = "a".repeat(64);
  const diagnostic = createCngReceiptDiagnostic("member", owner);
  diagnostic.track("write", digest)("unexpected-private-step");
  assert.equal(diagnostic.track("unexpected", digest), undefined);
  assert.equal(diagnostic.track("write", digest + "\n"), undefined);
  assert.equal(diagnostic.track("write", digest, -1), undefined);
  for (let sequence = 1; sequence <= 600; sequence++) {
    diagnostic.track("write", digest, sequence, "not-a-record")("delivery-validated");
  }
  const { dropped, events } = diagnostic.snapshot();
  assert.equal(dropped, 88);
  assert.equal(events.length, 512);
  assert.equal(events[0].sequence, 89);
  assert.equal(events.at(-1).sequence, 600);
  assert.ok(events.every(({ us }, i) => Number.isSafeInteger(us) && us >= (events[i - 1]?.us ?? 0)));
  assert.deepEqual(Object.keys(events[0]).sort(), ["id", "kind", "sequence", "step", "us"]);
  const controller = createCngReceiptDiagnostic("controller", owner);
  controller.track("write", digest)("durable");
  controller.track("reopen", digest)("reopen-file-read");
  assert.equal(controller.snapshot().events[0].id, events[0].id);
  assert.notEqual(controller.snapshot().events[1].id, events[0].id);
  const anotherRun = createCngReceiptDiagnostic("controller", "2".repeat(32));
  anotherRun.track("write", digest)("durable");
  assert.notEqual(anotherRun.snapshot().events[0].id, events[0].id);
  const output = JSON.stringify(diagnostic.snapshot());
  assert.ok(output.length < 64 * 1024);
  assert.ok(!output.includes(owner) && !output.includes(digest));
});

test("private custody accepts only an exact bounded failure snapshot", () => {
  const diagnostic = createCngReceiptDiagnostic("member", "1".repeat(32));
  for (let index = 0; index < 700; index++) {
    diagnostic.track("write", "a".repeat(64), Number.MAX_SAFE_INTEGER, "9".repeat(20))("request-envelope-validated");
  }
  const snapshot = { ...diagnostic.snapshot(), phase: "audit-readers" };
  validateFailureDiagnostic(snapshot, "member");
  assert.ok(Buffer.byteLength(JSON.stringify({ body: snapshot, nonce: "a".repeat(64) })) <= MAX_DIAGNOSTIC_BYTES);
  for (const changed of [
    { phase: "audit-readers\n" }, { phase: "Unavailable" }, { side: "controller" }, { secret: "token" },
    { events: [...snapshot.events, snapshot.events[0]] },
    { events: snapshot.events.map(event => ({ ...event, RawXML: "<secret/>" })) },
    { events: snapshot.events.map(event => ({ ...event, id: "b".repeat(64) })) },
    { events: snapshot.events.map(event => ({ ...event, step: "untrusted error" })) },
  ]) {
    assert.throws(() => validateFailureDiagnostic({ ...snapshot, ...changed }, "member"));
  }
});
