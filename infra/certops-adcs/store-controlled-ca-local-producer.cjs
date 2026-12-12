"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { addAbortListener } = require("node:events");
const path = require("node:path");
const { promisify } = require("node:util");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { openStoreCaRecoveryExportSigner, storeCaExportPhases } = require("./store-controlled-ca-export-review.cjs");
const { readStoreControlledCaIssuedCut, readStoreControlledCaPendingCut } = require("./store-controlled-ca-evidence.cjs");
const { holdStoreNativeReaderFiles } = require("./store-native-reader-process.cjs");

const HASH = /^[a-f0-9]{64}$/;
const MAX_EXPORT_BYTES = 400 << 10;
const execute = promisify(execFile);
const script = path.join(__dirname, "store-controlled-ca-snapshot.ps1");

// In-process only. The owning CA role and trusted campaign supply these pins.
// The raw exports stay private until the member authenticates and retains them.
async function openStoreCaLocalRecoveryProducer({ reader, campaign, snapshotSha256, systemRoot = process.env.SystemRoot,
  holdFiles = holdStoreNativeReaderFiles, executeFile = execute, signal, scenario = "recover-issued", ...role }) {
  assert.match(snapshotSha256, HASH);
  assert.match(systemRoot, /^[a-z]:\\[^\r\n]+$/i);
  assert.equal(systemRoot, path.win32.normalize(systemRoot));
  assert.equal(reader.lifetimeId, role.auditBinding.lifetimeId);
  assert.equal(reader.baselineSha256, role.baselineSha256);
  assert.equal(reader.key, role.publicKey, "Expected the public key from the live original CA role");
  const stop = new AbortController();
  const lifetime = AbortSignal.any([reader.signal, signal, stop.signal]);
  lifetime.throwIfAborted();
  await beforeAbort(lifetime, () => reader.ready);
  lifetime.throwIfAborted();
  campaign = Object.freeze({ ...campaign });
  const expected = Object.freeze({ ...role.expected });
  const phases = storeCaExportPhases(scenario);
  const readCut = scenario === "approve-pending" ? readStoreControlledCaPendingCut : readStoreControlledCaIssuedCut;
  const signer = openStoreCaRecoveryExportSigner({ ...role, campaign, expected, scenario, signal: lifetime });
  const command = path.win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  let index = 0, cursor = "0", busy = false;

  return Object.freeze({
    async capture(challenge, { signal: attempt } = {}) {
      const captureLifetime = attempt ? AbortSignal.any([lifetime, attempt]) : lifetime;
      captureLifetime.throwIfAborted();
      const phase = phases[index];
      assert.ok(!busy && phase, "Original CA recovery capture is unavailable");
      assert.equal(challenge?.phase, phase, "Unexpected original CA capture phase");
      challenge = Object.freeze({ ...challenge });
      assert.deepEqual(Object.keys(challenge).sort(), ["challenge", "issuedUnixMs", "phase"]);
      assert.match(challenge.challenge, HASH);
      const now = (role.now ?? Date.now)();
      assert.ok(Number.isSafeInteger(challenge.issuedUnixMs) && campaign.notBeforeUnixMs <= challenge.issuedUnixMs &&
        challenge.issuedUnixMs <= now && now - challenge.issuedUnixMs <= 60000 && now < campaign.expiresUnixMs,
      "Original CA capture requires a fresh live challenge");
      busy = true;
      let held, holdListener;
      try {
        held = await holdFiles({ files: [{ path: script, sha256: snapshotSha256, maximumBytes: 32 << 10 }], signal: captureLifetime });
        holdListener = addAbortListener(held.signal, () => stop.abort());
        const active = AbortSignal.any([captureLifetime, held.signal]);
        active.throwIfAborted();
        const remaining = campaign.expiresUnixMs - (role.now ?? Date.now)();
        assert.ok(remaining > 0, "Original CA export lease is inactive");
        const { stdout, stderr } = await executeFile(command, ["-NoProfile", "-NonInteractive", "-File", script,
          "-Phase", phase === "before" ? "before" : "after", "-ManifestSha256", campaign.manifestSha256, "-ExpectedCaVmId", campaign.caVmId,
          "-Subject", campaign.subject, "-ExpiresUnixMs", String(campaign.expiresUnixMs), "-AfterRecordId", cursor, "-OutputUtf8"],
        { encoding: "buffer", windowsHide: true, maxBuffer: MAX_EXPORT_BYTES, timeout: Math.min(35000, remaining), signal: active });
        active.throwIfAborted();
        assert.ok(Buffer.isBuffer(stdout) && stdout.length > 0 && stdout.length <= MAX_EXPORT_BYTES && stderr?.length === 0);
        const bytes = Buffer.from(stdout);
        const cut = readCut({ raw: bytes, campaign, phase, expected });
        const envelope = await beforeAbort(active, () => signer.sign({ bytes, challenge }));
        active.throwIfAborted();
        cursor = cut.audit.throughRecordId;
        index++;
        return { bytes, envelope };
      } catch {
        stop.abort();
        throw new Error("The original CA could not read and sign the recovery export");
      } finally {
        holdListener?.[Symbol.dispose]();
        try { await held?.release(); }
        catch {
          stop.abort();
          throw new Error("The original CA export reader file custody could not be released");
        } finally { busy = false; }
      }
    },
  });
}

module.exports = { openStoreCaLocalRecoveryProducer };
