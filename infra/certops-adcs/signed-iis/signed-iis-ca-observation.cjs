"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path").win32;
const { startSignedIisCaAuditCutReader, CA_READER_SCRIPT } = require("../store-native-reader-process.cjs");
const { beforeAbort } = require("../store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("../store-native-proof-review.cjs");
const { verifySignedIisIntakeForCa } = require("./prepare-signed-iis-intake.cjs");

const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca";
const SHA = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const SID = /^S-1-5-21-(?:[0-9]+-){3}[0-9]+$/;
const LONG = /^[1-9][0-9]{0,18}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function readOriginalIisCaRole({ memberRecords, sourceReview, trust, auditManifest }, now) {
  const member = verifySignedIisIntakeForCa(memberRecords, now);
  const origin = parse(memberRecords.originRecord.bytes);
  assert.match(trust.sourceReviewerSpkiSha256, SHA);
  const key = readReviewKey(trust.sourceReviewerPublicKey);
  assert.equal(hash(key.export({ type: "spki", format: "der" })), trust.sourceReviewerSpkiSha256,
    "Original IIS CA source reviewer differs from the independent pin");
  const source = readSignedReview({ ...sourceReview, publicKey: trust.sourceReviewerPublicKey });
  assert.equal(source.scope, "signed-iis-ca-role-source-readback-v1", "Original signed IIS CA role proof required");
  assert.ok(source.receiverManifestSha256 === member.manifestSha256 && source.receiverReadbackSha256 === member.receiverReadbackSha256 &&
    source.preparationSha256 === origin.originReceiptSha256 && source.caVmIdSha256 === member.caVmIdSha256 &&
    source.memberVmIdSha256 === member.memberVmIdSha256 && source.memberMachineSidSha256 === member.memberMachineSidSha256 &&
    source.expiresAt === member.expiresAt, "IIS CA role proof belongs to another receiver, member or lease");
  const plan = parse(memberRecords.intakePlan.bytes);
  const created = Date.parse(plan.leaseCreatedAt);
  const expiresUnixMs = Date.parse(member.expiresAt);
  assert.ok(created <= Date.parse(source.observedAt) && Date.parse(source.observedAt) <= now && now < expiresUnixMs,
    "Original IIS CA source observation is outside its lease");
  for (const pin of [source.capsuleSha256, source.auditManifestSha256, source.readerScriptSha256, source.roleModuleSha256,
    source.fileIdentitySha256, source.baselineSha256, source.cutSignerSpkiSha256]) assert.match(pin, SHA);
  const distinct = [trust.sourceReviewerSpkiSha256, trust.collectorReviewerSpkiSha256,
    trust.retentionSpkiSha256, trust.priorStoreCutSignerSpkiSha256];
  for (const pin of distinct) assert.match(pin, SHA);
  assert.ok(!distinct.includes(source.cutSignerSpkiSha256), "IIS CA cut authority must remain distinct");
  assert.ok(Buffer.isBuffer(auditManifest) && auditManifest.length > 0 && auditManifest.length <= 16384 &&
    hash(auditManifest) === source.auditManifestSha256, "Original signed IIS CA audit manifest required");
  const audit = parse(auditManifest);
  const originalCaSuffix = "/providers/Microsoft.Compute/virtualMachines/domain-ca";
  assert.ok(audit.scope === "protected-native-ca-audit-cut-v1" && audit.computer === "tt-ca.lab.certops.test" &&
    audit.caName === "TTQualificationRoot" && audit.expiresUtc === member.expiresAt &&
    typeof audit.resourceId === "string" && audit.resourceId.endsWith(originalCaSuffix) &&
    audit.resourceId === plan.resourceGroupId + originalCaSuffix,
  "Original IIS audit manifest belongs to another CA or lease");
  assert.match(plan.resourceGroupId, new RegExp("^/subscriptions/[a-f0-9-]{36}/resourceGroups/tt-certops-" +
    member.prepareRunId + "-" + member.prepareAttempt + "$"));
  assert.match(audit.caVmId, UUID);
  assert.equal(hash(audit.caVmId), member.caVmIdSha256);
  assert.match(audit.readerSid, SID);
  assert.equal(hash(audit.readerSid), member.memberMachineSidSha256);
  assert.match(audit.lifetimeId, /^[a-f0-9]{32}$/);
  assert.equal(audit.lifetimeId, source.lifetimeId);
  assert.ok(Number.isInteger(audit.pid) && audit.pid > 0 && audit.pid <= 0xffffffff);
  assert.equal(audit.pid, source.certSvcPid);
  assert.match(audit.creationFileTime, /^[1-9][0-9]{15,17}$/);
  assert.equal(audit.creationFileTime, source.certSvcCreationFileTime);
  for (const value of [audit.floor, source.logCreationUtcTicks]) assert.match(value, LONG);
  return {
    source, expiresUnixMs, observationUntil: Math.min(expiresUnixMs, Date.parse(plan.observerCollectorExpiresAt)),
    caVmId: audit.caVmId, memberSid: audit.readerSid,
    endpointName: "TokenTimerSignedIisCa-" + member.prepareRunId + "-" + member.prepareAttempt,
    auditBinding: Object.freeze({ lifetimeId: audit.lifetimeId, floor: audit.floor, pid: audit.pid,
      creationFileTime: audit.creationFileTime, fileIdentitySha256: source.fileIdentitySha256, logCreationUtcTicks: source.logCreationUtcTicks }),
  };
}

// A local JEA launcher must supply the original authenticated endpoint and
// primary/effective token readback. No public CLI or session is opened here.
function createSignedIisCaObservation({ memberRecords, sourceReview, trust, auditManifest, readEndpointIdentity,
  signal, clock = Date.now }) {
  signal.throwIfAborted();
  const initialTime = clock();
  const role = readOriginalIisCaRole({ memberRecords, sourceReview, trust, auditManifest }, initialTime);
  assert.equal(typeof readEndpointIdentity, "function", "Original live IIS JEA identity source required");
  const stop = new AbortController();
  const lifetime = AbortSignal.any([signal, stop.signal, AbortSignal.timeout(role.observationUntil - initialTime)]);
  let originalSession, opened, starting = false, active = false, sequence = 0;

  function requireOriginalSession() {
    lifetime.throwIfAborted();
    assert.ok(clock() < role.observationUntil, "Original IIS lease or collector eligibility expired");
    const session = readEndpointIdentity();
    assert.match(session?.runspaceId, UUID);
    assert.deepEqual(session, { runspaceId: session.runspaceId, endpointName: role.endpointName, languageMode: "NoLanguage",
      authenticationType: "Kerberos", callerSid: role.memberSid, effectiveSid: role.memberSid, primarySid: role.memberSid,
      caVmId: role.caVmId, roleModuleSha256: role.source.roleModuleSha256, administrativeGroups: false },
    "Exact original non-administrative IIS JEA session and module required");
    if (originalSession) assert.equal(session.runspaceId, originalSession, "Original IIS JEA runspace changed");
    return session.runspaceId;
  }

  async function release() {
    active = false;
    stop.abort(new Error("Original IIS CA audit port closed"));
    await opened?.release();
  }

  return Object.freeze({
    signal: lifetime,
    async start() {
      assert.equal(starting, false, "Original IIS CA observation can only start once");
      starting = true;
      try {
        originalSession = requireOriginalSession();
        opened = await startSignedIisCaAuditCutReader({ scriptPath: path.join(ROLE_ROOT, CA_READER_SCRIPT),
          scriptSha256: role.source.readerScriptSha256, manifestPath: path.join(ROLE_ROOT, "audit-role.json"),
          manifestSha256: role.source.auditManifestSha256, auditBinding: role.auditBinding,
          expiresUnixMs: role.expiresUnixMs, signal: lifetime });
        opened.reader.signal.addEventListener("abort", () => stop.abort(opened.reader.signal.reason), { once: true });
        const live = AbortSignal.any([lifetime, opened.reader.signal]);
        await beforeAbort(live, () => opened.reader.ready);
        requireOriginalSession();
        live.throwIfAborted();
        active = true;
        return Object.freeze({ scope: "signed-iis-ca-observation-ready-v1", lifetimeId: role.auditBinding.lifetimeId,
          baselineSha256: role.source.baselineSha256, cutSignerSpkiSha256: role.source.cutSignerSpkiSha256,
          nativeAdmission: false });
      } catch (error) { await release(); throw error; }
    },
    async read(request) {
      try {
        assert.ok(active, "Original IIS CA observation has not started");
        requireOriginalSession();
        assert.match(request?.nonce, SHA);
        assert.deepEqual(request, { nonce: request.nonce, sequence: sequence + 1, lifetimeId: role.auditBinding.lifetimeId },
          "Original IIS CA cut challenge differs");
        const { bytes, throughRecordId } = await opened.reader.read({ nonce: request.nonce, signal: lifetime });
        requireOriginalSession();
        opened.reader.signal.throwIfAborted();
        sequence++;
        return { bytes, throughRecordId };
      } catch (error) { await release(); throw error; }
    },
    async stop() {
      try {
        assert.ok(active, "Original IIS CA observation is not active");
        requireOriginalSession();
        opened.reader.signal.throwIfAborted();
      } finally { await release(); }
      return "CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED";
    },
  });
}

module.exports = { createSignedIisCaObservation, readOriginalIisCaRole };
