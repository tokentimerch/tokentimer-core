"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign, verify } = require("node:crypto");
const { test } = require("node:test");
const { createStoreNamedCngAuditPublisher } = require("../infra/certops-adcs/store-named-cng-audit-publisher.cjs");

const json = value => Buffer.from(JSON.stringify(value));
const digest = value => createHash("sha256").update(value).digest("hex");
const pem = key => key.export({ type: "spki", format: "pem" });

function fixture(changeDelivery = value => value, alterReadback = value => value, reuseKey = false) {
  const auditKey = generateKeyPairSync("ed25519");
  const callsKey = reuseKey ? auditKey : generateKeyPairSync("ed25519");
  const retainedKey = generateKeyPairSync("ed25519");
  const storeId = digest(retainedKey.publicKey.export({ type: "spki", format: "der" }));
  const lease = new AbortController();
  const original = new AbortController();
  const scope = {
    binding: { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
      observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 60000 },
    lifetimeId: "f".repeat(32), challenge: "9".repeat(64), sequence: 2, previousSha256: "0".repeat(64),
    caller: { pid: 234, createdFileTime: "01dcf44400000000" }, callerImageSha256: "1".repeat(64),
    computer: "tt-member.example.test", containerName: "tokentimer-enr-00000000-0000-0000-0000-000000000001",
    logonId: "0x3e7", algorithm: "RSA", csrSpkiSha256: "8".repeat(64), afterRecordId: "6120",
  };
  const source = changeDelivery({
    Bookmark: "<BookmarkList><Bookmark Channel='Security' RecordId='6123' IsCurrent='true'/></BookmarkList>",
    RawXML: "<Event><EventData>Inert transport fixture</EventData></Event>",
    Record: { id: 5061, channel: "Security", computer: scope.computer, recordId: "6123", fields: {
      KeyName: scope.containerName, KeyType: "%%2499", ProviderName: "Microsoft Software Key Storage Provider",
      SubjectUserSid: "S-1-5-18", Operation: "%%2481", ReturnCode: "0x0",
    } },
  });
  const retained = json(source);
  const reference = { receiptId: "2".repeat(64), contentSha256: digest(retained) };
  let signed = 0;
  const publisher = createStoreNamedCngAuditPublisher({
    binding: scope.binding, lifetimeId: scope.lifetimeId, computer: scope.computer, signal: lease.signal,
    readerSignal: original.signal, auditPublicKey: pem(auditKey.publicKey), callsPublicKey: pem(callsKey.publicKey),
    signAudit: value => { signed++; return sign(null, value, auditKey.privateKey); },
    store: {
      publicKey: retainedKey.publicKey,
      readBack({ receiptId, nonce }) {
        const proof = json({ receiptId, storeId, nonce, contentSha256: digest(retained) });
        return alterReadback({ bytes: Buffer.from(retained), signature: sign(null, proof, retainedKey.privateKey) });
      },
    },
  });
  return { publisher, scope, reference, lease, original, source, auditKey: auditKey.publicKey, signed: () => signed };
}

test("publishes an exact CNG audit proof from one independently reopened Windows delivery", async () => {
  const f = fixture();
  const result = await f.publisher.publish(f.scope, f.reference, { signal: f.lease.signal });
  assert.equal(verify(null, result.audit, f.auditKey, result.auditSignature), true);
  const evidence = JSON.parse(result.audit);
  assert.deepEqual(evidence, { schema: "certops-adcs-store-named-cng-security-v1", scope: f.scope,
    eventXml: Buffer.from(f.source.RawXML).toString("base64"), bookmark: Buffer.from(f.source.Bookmark).toString("base64") });
  await assert.rejects(f.publisher.publish({ ...f.scope, sequence: 3, challenge: "5".repeat(64) },
    f.reference, { signal: f.lease.signal }), /cursor/);
  assert.equal(f.publisher.signal.aborted, true);
  assert.equal(f.signed(), 1);
});

test("refuses open, failed, persisted, and Security health records before signing CNG evidence", async () => {
  for (const alter of [
    record => { record.fields.Operation = "%%2480"; },
    record => { record.fields.ReturnCode = "0x8009000f"; },
    record => { record.id = 9; },
    record => { record.id = 4688; },
  ]) {
    const f = fixture(delivery => { alter(delivery.Record); return delivery; });
    await assert.rejects(f.publisher.publish(f.scope, f.reference, { signal: f.lease.signal }));
    assert.equal(f.signed(), 0);
    assert.equal(f.publisher.signal.aborted, true);
  }
});

test("requires original off-host bytes, their fresh signed readback, and a live distinct role", async () => {
  assert.throws(() => fixture(undefined, undefined, true), /Distinct/);
  for (const alter of [
    response => ({ ...response, bytes: Buffer.from("changed") }),
    response => ({ ...response, signature: Buffer.alloc(64) }),
  ]) {
    const f = fixture(undefined, alter);
    await assert.rejects(f.publisher.publish(f.scope, f.reference, { signal: f.lease.signal }));
    assert.equal(f.signed(), 0);
    assert.equal(f.publisher.signal.aborted, true);
  }

  const f = fixture();
  f.original.abort(new Error("Original CNG observer exited"));
  await assert.rejects(f.publisher.publish(f.scope, f.reference, { signal: f.lease.signal }), /observer exited/);
  assert.equal(f.signed(), 0);
});
