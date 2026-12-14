"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { CA_SOURCE_NAMES } = require("../store-native-reader-process.cjs");
const { openStoreCaAuditCutProcess } = require("../store-ca-audit-cut-process.cjs");

const script = path.join(__dirname, "Read-NativeCaContinuousAuditCut.ps1");
const powershell = path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
const binding = Object.freeze({
  lifetimeId: "a".repeat(32), floor: "100", pid: 123,
  creationFileTime: "134401703132510624", fileIdentitySha256: "b".repeat(64),
  logCreationUtcTicks: "639015938050000000",
});
const readyLine = Object.freeze({
  scope: "native-ca-audit-cut-ready-v1", lifetimeId: binding.lifetimeId, last: binding.floor,
  auditMask: 3, filter: 127, nativeAdmission: false,
});
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const delay = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));

function writeFixture(file, records, oldestRecordId = "1") {
  fs.writeFileSync(file, JSON.stringify({ oldestRecordId, records }));
}

function stage(records) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ca-audit-"));
  const fixture = path.join(dir, "records.json");
  writeFixture(fixture, records);
  const sources = Object.fromEntries(CA_SOURCE_NAMES.map(name => [name, sha256(fs.readFileSync(path.join(__dirname, name)))]));
  const manifest = path.join(dir, "audit-role.json");
  const bytes = Buffer.from(JSON.stringify({
    scope: "protected-native-ca-audit-cut-v1", lifetimeId: binding.lifetimeId, floor: binding.floor,
    pid: binding.pid, creationFileTime: binding.creationFileTime, logCreationUtcTicks: binding.logCreationUtcTicks,
    fileIdentitySha256: binding.fileIdentitySha256, expiresUtc: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    computer: "fixture-ca", sources,
  }));
  fs.writeFileSync(manifest, bytes);
  return { dir, fixture, manifest, digest: sha256(bytes) };
}

function spawnReader(staged) {
  return spawn(powershell, ["-NoProfile", "-NonInteractive", "-File", script,
    "-RoleManifest", staged.manifest, "-ExpectedManifestSha256", staged.digest, "-RecordFixture", staged.fixture],
  { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
}

function collect(stream) {
  const chunks = [];
  stream.on("data", chunk => chunks.push(chunk));
  return chunks;
}

function lines(stream) {
  let buffer = Buffer.alloc(0);
  const queue = [];
  let waiter;
  let ended = false;
  function flush() {
    if (waiter && queue.length) {
      const resolve = waiter;
      waiter = undefined;
      resolve(queue.shift());
    } else if (waiter && ended) {
      const resolve = waiter;
      waiter = undefined;
      resolve(null);
    }
  }
  stream.on("data", chunk => {
    buffer = Buffer.concat([buffer, chunk]);
    let end;
    while ((end = buffer.indexOf(10)) >= 0) {
      queue.push(buffer.subarray(0, end).toString("utf8").replace(/\r$/, ""));
      buffer = buffer.subarray(end + 1);
    }
    flush();
  });
  stream.on("end", () => { ended = true; flush(); });
  return { next() {
    if (queue.length) return Promise.resolve(queue.shift());
    if (ended) return Promise.resolve(null);
    return new Promise(resolve => { waiter = resolve; });
  } };
}

async function refuse(t, records) {
  const staged = stage(records);
  const child = spawnReader(staged);
  const stderr = collect(child.stderr);
  child.stdin.on("error", () => {});
  t.after(() => { child.kill(); fs.rmSync(staged.dir, { recursive: true, force: true }); });
  const output = lines(child.stdout);
  const closed = once(child, "close");
  const ready = await output.next();
  assert.deepEqual(JSON.parse(ready), readyLine);
  child.stdin.write(JSON.stringify({ scope: "native-ca-audit-cut-request-v1", lifetimeId: binding.lifetimeId,
    sequence: 1, nonce: "e".repeat(64), afterRecordId: binding.floor }) + "\n");
  child.stdin.end();
  assert.equal(await output.next(), null);
  const [code] = await closed;
  assert.equal(code, 1);
  assert.equal(Buffer.concat(stderr).toString("utf8"), "");
}

test("ready line and a delayed second Security window", { timeout: 30000 }, async t => {
  const staged = stage([{ eventId: 4688, recordId: "101" }]);
  const child = spawnReader(staged);
  const stderr = collect(child.stderr);
  const controller = new AbortController();
  t.after(() => { controller.abort(); child.kill(); fs.rmSync(staged.dir, { recursive: true, force: true }); });
  const opened = openStoreCaAuditCutProcess({ child, binding, signal: controller.signal });
  await opened.ready;
  const first = await opened.read({ nonce: "c".repeat(64), signal: controller.signal });
  const firstBody = JSON.parse(first.bytes.toString("utf8"));
  assert.equal(first.throughRecordId, "101");
  assert.deepEqual(firstBody.records, [{ eventId: 4688, recordId: "101" }]);
  const started = Date.now();
  await delay(250);
  writeFixture(staged.fixture, [
    { eventId: 4688, recordId: "101" },
    { eventId: 4624, recordId: "102" },
    { eventId: 4689, recordId: "103" },
  ]);
  await delay(250);
  assert.ok(Date.now() - started >= 400);
  const second = await opened.read({ nonce: "d".repeat(64), signal: controller.signal });
  const secondBody = JSON.parse(second.bytes.toString("utf8"));
  assert.equal(second.throughRecordId, "103");
  assert.equal(secondBody.sequence, 2);
  assert.equal(secondBody.afterRecordId, "101");
  assert.deepEqual(secondBody.records, [
    { eventId: 4624, recordId: "102" },
    { eventId: 4689, recordId: "103" },
  ]);
  assert.equal(Buffer.concat(stderr).toString("utf8"), "");
  opened.close();
});

test("refuses a Security record gap without a cut", { timeout: 30000 }, async t => {
  await refuse(t, [
    { eventId: 4688, recordId: "101" },
    { eventId: 4688, recordId: "102" },
    { eventId: 4688, recordId: "104" },
  ]);
});

test("refuses an invalidating Security event without a cut", { timeout: 30000 }, async t => {
  await refuse(t, [{ eventId: 1102, recordId: "101" }]);
});
