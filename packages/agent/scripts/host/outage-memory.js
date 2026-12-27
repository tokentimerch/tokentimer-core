"use strict";

/**
 * Prolonged control-plane outage harness for the CertOps agent (Linux).
 *
 * Runs the real bin/tokentimer-agent.js against a loopback server that can
 * refuse, stall, reset or fail requests, and records the agent's resident
 * memory from /proc. The state directory holds a backlog of undelivered
 * outcomes, so the outbox, retry and dead-letter paths all carry load.
 *
 * outage-memory.test.js runs a short pass in CI. For a long pass:
 *
 *   node packages/agent/scripts/host/outage-memory.js --minutes 60
 *
 * Intervals are compressed: one minute here issues about as many failing
 * requests as several hours at the default 15 s poll and 30 s heartbeat.
 */

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const PACKAGE_ROOT = path.resolve(__dirname, "../..");
const AGENT_ENTRY = path.join(PACKAGE_ROOT, "bin/tokentimer-agent.js");
const MIB = 1024 * 1024;
// Keeps a long pass below the outbox entry cap, whose overflow is quarantined.
const MAX_CLAIMED_JOBS = 500;

// Order matters: "claims-only" is the one mode that grows the outbox, because
// a control plane that is entirely down cannot hand out jobs either.
const OUTAGE_MODES = Object.freeze(["claims-only", "http-503", "slow", "reset", "refused"]);

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function createFaultServer({ slowMs = 1500, registration = null } = {}) {
  const delivered = new Map();
  const results = new Map();
  // Jobs handed out, one per claim, while the server is healthy.
  const jobs = [];
  const requests = {};
  const sockets = new Set();
  // Bigger than the agent's response cap, like a proxy's HTML error page.
  const errorPage = Buffer.alloc(96 * 1024, "<p>upstream unavailable</p>");
  let mode = "healthy";
  let port = 0;
  let claimed = 0;

  function reply(res, status, body) {
    const payload = Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body));
    res.writeHead(status, { "content-type": "application/json", "content-length": payload.length });
    res.end(payload);
  }

  function handle(req, res, message) {
    requests[mode] = (requests[mode] || 0) + 1;
    if (mode === "reset") return req.socket.destroy();
    if (mode === "slow") return setTimeout(() => reply(res, 504, errorPage), slowMs);
    if (mode === "http-503") return reply(res, 503, errorPage);
    if (message.messageType === "register") return reply(res, 200, registration);
    if (message.messageType === "claim") {
      if (mode !== "claims-only") return reply(res, 200, { jobs: jobs.splice(0, 1) });
      if (claimed === MAX_CLAIMED_JOBS) return reply(res, 200, { jobs: [] });
      claimed += 1;
      // Without a pinned signing key the agent persists a "blocked" outcome
      // for every claim, which is enough to exercise the durable path.
      return reply(res, 200, { jobs: [{ jobId: `claimed-${claimed}`, claimId: `claim-${claimed}`, action: "noop" }] });
    }
    if (message.messageType === "result" || message.messageType === "evidence") {
      if (mode === "claims-only") return reply(res, 503, errorPage);
      if (message.messageType === "result") {
        const { jobId } = message.body;
        delivered.set(jobId, (delivered.get(jobId) || 0) + 1);
        results.set(jobId, message.body);
      }
    }
    return reply(res, 200, {});
  }

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("error", () => {});
    req.on("end", () => handle(req, res, JSON.parse(Buffer.concat(chunks).toString("utf8"))));
  });
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
  });

  const listen = () =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => {
        server.removeListener("error", reject);
        port = server.address().port;
        resolve();
      });
    });
  const close = () =>
    new Promise((resolve) => {
      server.close(() => resolve());
      for (const socket of sockets) socket.destroy();
    });

  return {
    delivered,
    results,
    jobs,
    requests,
    start: listen,
    stop: async () => {
      if (server.listening) await close();
    },
    url: () => `http://127.0.0.1:${port}`,
    async setMode(next) {
      if (next === "refused" && server.listening) await close();
      if (next !== "refused" && !server.listening) await listen();
      mode = next;
    },
  };
}

/** Evidence whose serialized size is close to `bytes`, within schema limits. */
function buildEvidence(bytes) {
  const { buildEvidenceBody, buildEvidenceItem } = require("../../src/evidence");
  const itemBytes = 32 * 560;
  const items = Math.max(1, Math.round(bytes / itemBytes));
  const evidence = [];
  for (let start = 0; start < items; start += 16) {
    evidence.push(buildEvidenceBody({
      jobId: "seeded",
      claimId: "claim-seeded",
      evidenceItems: Array.from({ length: Math.min(16, items - start) }, (_unused, item) =>
        buildEvidenceItem({
          eventType: "policy.checked",
          observedAt: new Date().toISOString(),
          summary: "seeded outcome",
          metadata: Array.from({ length: bytes < itemBytes ? 1 : 32 }, (_empty, entry) => ({
            name: `field-${start + item}-${entry}`,
            value: "x ".repeat(250),
          })),
        })),
    }));
  }
  return evidence;
}

/**
 * Writes outbox files directly: enqueueing syncs each one to disk. The first
 * ten are due; the others wait for a later retry, as after hours of outage.
 */
function seedEntries(directory, first, count, bytes) {
  const jobIds = [];
  const template = buildEvidence(bytes);
  const nextRetryAt = new Date(Date.now() + 24 * 60 * 60_000).toISOString();
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  for (let index = first; index < first + count; index += 1) {
    const jobId = `seeded-${index}`;
    const claimId = `claim-${jobId}`;
    const entry = {
      id: `outbox-${jobId}`,
      createdAt: new Date().toISOString(),
      result: { jobId, claimId, attemptId: claimId, status: "blocked" },
      evidence: template.map((body) => ({ ...body, jobId, claimId })),
      ...(index < first + 10 ? {} : { nextRetryAt }),
    };
    fs.writeFileSync(path.join(directory, `${entry.id}.json`), `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    jobIds.push(jobId);
  }
  return jobIds;
}

function prepareState({ stateDir, serverUrl, backlog, entryBytes, deadLetters = 0, pollIntervalMs = 40, heartbeatIntervalMs = 200 }) {
  const { resolveDeadLetterDir, resolveOutboxDir } = require("../../src/outbox");
  const { writeCredential } = require("../../src/config");
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(stateDir, "config.json"), JSON.stringify({
    serverUrl,
    allowInsecureLocalHttp: true,
    agentId: "agent-outage-memory",
    pollIntervalMs,
    heartbeatIntervalMs,
    execution: { enabled: true, dryRun: true },
    observedRevocation: { enabled: false },
  }), { mode: 0o600 });
  writeCredential(stateDir, `ttagent_${"a".repeat(16)}_${crypto.randomBytes(24).toString("hex")}`);
  const outboxDir = resolveOutboxDir(stateDir);
  seedEntries(resolveDeadLetterDir(outboxDir), backlog, deadLetters, entryBytes);
  return { outboxDir, seeded: seedEntries(outboxDir, 0, backlog, entryBytes) };
}

function startAgent({ stateDir, nodeArgs = [], sampleMs = 100 }) {
  const samples = [];
  let stderr = "";
  const child = spawn(process.execPath, [...nodeArgs, AGENT_ENTRY], {
    env: { PATH: process.env.PATH, TOKENTIMER_AGENT_CONFIG_DIR: stateDir },
    stdio: ["ignore", "ignore", "pipe"],
  });
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (text) => { stderr = (stderr + text).slice(-16 * 1024); });
  const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  let exit = null;
  void exited.then((value) => { exit = value; });

  const readRss = () => {
    try {
      const status = fs.readFileSync(`/proc/${child.pid}/status`, "utf8");
      return Number(/^VmRSS:\s+(\d+) kB$/m.exec(status)?.[1] || 0) * 1024;
    } catch {
      return 0;
    }
  };
  const timer = setInterval(() => {
    const rss = readRss();
    if (rss > 0) samples.push({ at: Date.now(), rss });
  }, sampleMs);

  return {
    samples,
    exitStatus: () => exit,
    stderr: () => stderr,
    async kill(signal = "SIGKILL") {
      clearInterval(timer);
      if (exit === null) child.kill(signal);
      return exited;
    },
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted.length === 0 ? 0 : sorted[Math.floor(sorted.length / 2)];
}

function summarize(samples) {
  const rss = samples.map((sample) => sample.rss);
  const third = Math.max(1, Math.floor(rss.length / 3));
  return {
    peakMiB: Math.round(rss.reduce((max, value) => Math.max(max, value), 0) / MIB),
    medianMiB: Math.round(median(rss) / MIB),
    // Compares the middle and last thirds: the first one includes startup.
    driftMiB: Math.round((median(rss.slice(-third)) - median(rss.slice(third, 2 * third))) / MIB),
    samples: rss.length,
  };
}

function entryIds(outboxDir) {
  return fs.readdirSync(outboxDir).filter((name) => name.endsWith(".json")).sort();
}

/**
 * Retry times survive a restart by design, so a restarted agent may wait up to
 * 30 minutes before the next attempt. Clear them, as if that time had passed.
 */
function makeEntriesDue(outboxDir) {
  for (const name of entryIds(outboxDir)) {
    const file = path.join(outboxDir, name);
    const entry = JSON.parse(fs.readFileSync(file, "utf8"));
    delete entry.nextRetryAt;
    fs.writeFileSync(file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
  }
}

async function runOutage({
  stateDir,
  durationMs,
  backlog,
  entryBytes,
  deadLetters = 0,
  slowMs,
  nodeArgs,
  recoveryTimeoutMs = 120_000,
  onPhase = () => {},
}) {
  assert.equal(process.platform, "linux", "resident memory is read from /proc");
  const server = createFaultServer({ slowMs });
  await server.start();
  let agent;
  const alive = (phase) => assert.equal(
    agent.exitStatus(), null, `the agent exited during "${phase}": ${JSON.stringify(agent.exitStatus())}\n${agent.stderr()}`,
  );
  try {
    const { outboxDir, seeded } = prepareState({
      stateDir, serverUrl: server.url(), backlog, entryBytes, deadLetters,
    });
    const outage = [];
    agent = startAgent({ stateDir, nodeArgs });
    for (const mode of OUTAGE_MODES) {
      await server.setMode(mode);
      onPhase(mode);
      const until = Date.now() + durationMs / OUTAGE_MODES.length;
      const grown = () => mode !== "claims-only" || entryIds(outboxDir).length > backlog;
      // A retention pass can outlast a short phase on a busy runner.
      // Refused connections never reach the server.
      const reached = () => mode === "refused" || server.requests[mode] > 0;
      while (Date.now() < until || ((!grown() || !reached()) && Date.now() < until + 30_000)) {
        await delay(100);
        alive(mode);
      }
      assert.ok(grown(), "the agent persisted no new outcome while results were refused");
      assert.ok(reached(), `no request reached the control plane in mode "${mode}"`);
    }
    outage.push(...agent.samples);

    // The host loses power while the control plane is still unreachable.
    await agent.kill("SIGKILL");
    const beforeRestart = entryIds(outboxDir);
    const expected = beforeRestart.map(
      (name) => JSON.parse(fs.readFileSync(path.join(outboxDir, name), "utf8")).result.jobId,
    );
    for (const jobId of seeded) {
      assert.ok(expected.includes(jobId), `outcome ${jobId} was lost during the outage`);
    }
    makeEntriesDue(outboxDir);
    agent = startAgent({ stateDir, nodeArgs });
    onPhase("restart");
    await delay(1500);
    alive("restart");
    assert.deepEqual(entryIds(outboxDir), beforeRestart, "a restart during the outage must keep every outcome");
    await agent.kill("SIGKILL");
    const restart = agent.samples;

    makeEntriesDue(outboxDir);
    await server.setMode("healthy");
    agent = startAgent({ stateDir, nodeArgs });
    onPhase("recovery");
    const deadline = Date.now() + recoveryTimeoutMs;
    while (entryIds(outboxDir).length > 0 && Date.now() < deadline) {
      await delay(100);
      alive("recovery");
    }
    assert.deepEqual(entryIds(outboxDir), [], `outcomes left after recovery\n${agent.stderr()}`);
    const missing = expected.filter((jobId) => !server.delivered.has(jobId));
    assert.deepEqual(missing, [], "every outcome must reach the recovered control plane");

    return {
      node: process.version,
      backlog,
      entryBytes,
      deadLetters,
      backlogMiB: Math.round((backlog * entryBytes) / MIB),
      outcomesAtRestart: expected.length,
      delivered: server.delivered.size,
      requests: { ...server.requests },
      outage: summarize(outage),
      restart: summarize(restart),
      recovery: summarize(agent.samples),
    };
  } finally {
    if (agent) await agent.kill("SIGKILL");
    await server.stop();
  }
}

function parseCli(argv) {
  const options = { minutes: 60, backlog: 1000, entryKib: 256, deadLetters: 200, maxRssMib: 0 };
  for (let index = 0; index < argv.length; index += 2) {
    const key = argv[index].replace(/^--/, "").replace(/-([a-z])/g, (_match, letter) => letter.toUpperCase());
    const value = Number(argv[index + 1]);
    if (!argv[index].startsWith("--") || !(key in options) || !Number.isFinite(value) || value < 0) {
      throw new Error("Usage: outage-memory.js [--minutes N] [--backlog N] [--entry-kib N] [--dead-letters N] [--max-rss-mib N]");
    }
    options[key] = value;
  }
  return options;
}

async function main() {
  const options = parseCli(process.argv.slice(2));
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-outage-memory-"));
  try {
    const report = await runOutage({
      stateDir: path.join(root, "state"),
      durationMs: options.minutes * 60_000,
      backlog: options.backlog,
      entryBytes: options.entryKib * 1024,
      deadLetters: options.deadLetters,
      // Longer than the agent's 15 s request timeout.
      slowMs: options.minutes >= 5 ? 20_000 : 1500,
      recoveryTimeoutMs: 10 * 60_000,
      onPhase: (phase) => process.stderr.write(`${new Date().toISOString()} ${phase}\n`),
    });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    if (options.maxRssMib > 0) {
      for (const phase of ["outage", "restart", "recovery"]) {
        assert.ok(report[phase].peakMiB <= options.maxRssMib,
          `${phase} peaked at ${report[phase].peakMiB} MiB, above ${options.maxRssMib} MiB`);
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

module.exports = { MIB, OUTAGE_MODES, createFaultServer, delay, entryIds, makeEntriesDue, runOutage, seedEntries };

if (require.main === module) {
  main().catch((error) => {
    process.stderr.write(`${error.stack || error}\n`);
    process.exitCode = 1;
  });
}
