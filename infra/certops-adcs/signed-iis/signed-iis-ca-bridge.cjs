"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const path = require("node:path");
const { readOriginalIisCaRole } = require("./signed-iis-ca-observation.cjs");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("../store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("../store-native-proof-review.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const SHA = /^[a-f0-9]{64}$/;
const RECORD = /^[1-9][0-9]{0,18}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const EXCLUDED_EVENTS = new Set([1100, 1101, 1102, 1104, 1108, 4719, 4875, 4878, 4879,
  4880, 4881, 4882, 4884, 4885, 4891, 4892, 4896]);

function validateIisCaCut({ bytesBase64, throughRecordId }, { audit, nonce, sequence, afterRecordId }) {
  assert.ok(typeof bytesBase64 === "string" && bytesBase64.length <= 32768);
  const bytes = Buffer.from(bytesBase64, "base64");
  assert.equal(bytes.toString("base64"), bytesBase64, "Noncanonical IIS CA cut encoding");
  const cut = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const { oldestRecordId, records } = cut;
  for (const id of [throughRecordId, oldestRecordId, afterRecordId]) {
    assert.match(id, RECORD);
    assert.ok(BigInt(id) <= 0x7fffffffffffffffn);
  }
  const count = BigInt(throughRecordId) - BigInt(afterRecordId);
  assert.ok(BigInt(oldestRecordId) <= BigInt(afterRecordId) && count >= 0n && count <= 256n,
    "IIS CA cursor was lost or regressed");
  assert.deepEqual(cut, { scope: "native-ca-audit-cut-response-v1", lifetimeId: audit.lifetimeId,
    sequence, nonce, afterRecordId, throughRecordId, oldestRecordId, logCreationUtcTicks: audit.logCreationUtcTicks,
    originalPid: audit.pid, originalCreationFileTime: audit.creationFileTime, fileIdentitySha256: audit.fileIdentitySha256,
    auditMask: 3, filter: 127, records, nativeAdmission: false }, "Original IIS CA audit cut changed");
  assert.ok(Array.isArray(records) && records.length === Number(count), "IIS CA log is not contiguous");
  for (const [index, row] of records.entries()) {
    assert.deepEqual(Object.keys(row).sort(), ["eventId", "recordId"]);
    assert.equal(row.recordId, String(BigInt(afterRecordId) + BigInt(index + 1)));
    assert.ok(Number.isInteger(row.eventId) && row.eventId > 0 && row.eventId <= 65535 && !EXCLUDED_EVENTS.has(row.eventId),
      "IIS CA audit continuity was invalidated");
  }
  return bytes;
}

function validateIisCaEndpoint({ endpoint, payload }, role, originalRunspace) {
  assert.match(endpoint?.runspaceId, UUID);
  assert.deepEqual(endpoint, { runspaceId: originalRunspace ?? endpoint.runspaceId,
    endpointName: role.endpointName, languageMode: "NoLanguage", authenticationType: "Kerberos",
    callerSid: role.memberSid, effectiveSid: role.memberSid, primarySid: role.memberSid,
    caVmId: role.caVmId, roleModuleSha256: role.source.roleModuleSha256, administrativeGroups: false },
  "The original restricted IIS CA runspace or authority changed");
  return payload;
}

async function openSignedIisCaBridge({ memberRecords, sourceReview, trust, auditManifest, pwsh, signal, approvalSpkiSha256 }) {
  signal.throwIfAborted();
  assert.match(approvalSpkiSha256, SHA, "IIS continuation approval pin required");
  const role = readOriginalIisCaRole({ memberRecords, sourceReview, trust, auditManifest }, Date.now());
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "Invoke-SignedIisCaBridge.ps1"),
    "-EndpointName", role.endpointName, "-LifetimeId", role.auditBinding.lifetimeId,
    "-ApprovalSpkiSha256", approvalSpkiSha256], {
    env: { SystemRoot: process.env.SystemRoot, WINDIR: process.env.SystemRoot, TEMP: process.env.TEMP, TMP: process.env.TMP },
    windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
  });
  const closed = once(child, "close");
  void closed.catch(() => {});
  const ended = new AbortController();
  const live = AbortSignal.any([signal, ended.signal]);
  const frames = readStoreCollectorFrames(child.stdout, 34000)[Symbol.asyncIterator]();
  let closing, stopping = false, pending = false, sequence = 0, cursor = role.auditBinding.floor, last;
  const fail = () => ended.abort(new Error("Original IIS Kerberos CA channel ended"));
  for (const peer of [child, child.stdin, child.stdout, child.stderr]) peer.on("error", fail);
  child.stderr.on("data", fail);
  void closed.then(() => { if (!stopping) fail(); }, fail);
  async function next(active) {
    const result = await beforeAbort(active, () => frames.next());
    assert.equal(result.done, false, "Original IIS Kerberos CA reply is missing");
    return result.value;
  }
  function release() {
    return closing ??= (async () => {
      stopping = true;
      child.stdin.end();
      try {
        const active = AbortSignal.timeout(10000);
        assert.deepEqual(await next(active), { stopped: "CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED" });
        assert.equal((await beforeAbort(active, () => frames.next())).done, true);
        assert.deepEqual(await beforeAbort(active, () => closed), [0, null]);
      } finally {
        if (child.pid && child.exitCode === null && child.signalCode === null) child.kill();
        await beforeAbort(AbortSignal.timeout(5000), () => closed);
        fail();
      }
    })();
  }

  try {
    const first = await next(AbortSignal.any([live, AbortSignal.timeout(25000)]));
    const ready = validateIisCaEndpoint(first, role);
    const originalRunspace = first.endpoint.runspaceId;
    assert.deepEqual(ready, { scope: "signed-iis-ca-observation-ready-v1", lifetimeId: role.auditBinding.lifetimeId,
      baselineSha256: role.source.baselineSha256, cutSignerSpkiSha256: role.source.cutSignerSpkiSha256, nativeAdmission: false });
    return Object.freeze({
      ready, signal: live, release, get last() { return last; },
      assertCutKey(pem) {
        assert.equal(hash(readReviewKey(pem).export({ type: "spki", format: "der" })), ready.cutSignerSpkiSha256,
          "IIS CA cut signer differs from the original independent review");
      },
      async read(nonce, attempt) {
        try {
          live.throwIfAborted();
          assert.equal(pending, false, "Overlapping IIS CA cut");
          pending = true;
          assert.match(nonce, SHA);
          const active = AbortSignal.any([live, attempt]);
          const request = { lifetimeId: ready.lifetimeId, nonce, sequence: sequence + 1 };
          await beforeAbort(active, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(request))));
          const response = validateIisCaEndpoint(await next(active), role, originalRunspace);
          assert.deepEqual(Object.keys(response).sort(), ["bytesBase64", "throughRecordId"]);
          const bytes = validateIisCaCut(response, { audit: role.auditBinding, nonce, sequence: request.sequence, afterRecordId: cursor });
          cursor = response.throughRecordId;
          sequence++;
          last = Object.freeze({ sequence, throughRecordId: cursor, evidenceSha256: hash(bytes) });
          return bytes;
        } catch (error) { ended.abort(error); throw error; }
        finally { pending = false; }
      },
    });
  } catch (error) {
    try { await release(); } catch (cleanup) { throw new AggregateError([error, cleanup], "IIS CA startup and cleanup failed"); }
    throw error;
  }
}

module.exports = { openSignedIisCaBridge, validateIisCaCut, validateIisCaEndpoint };
