"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { setImmediate } = require("node:timers/promises");

test("agent startup and the first claim", { timeout: 10000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agent-claim-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const config = {
    agentId: "test-agent", protocolVersion: "1.0.0", serverUrl: "https://agent.invalid",
    heartbeatIntervalMs: 30000, pollIntervalMs: 5000, policy: {},
    execution: {
      enabled: true, dryRun: true, outboxDir: path.join(dir, "outbox"),
      replayStorePath: path.join(dir, "replay.json"), clockDriftToleranceMs: 5000,
    },
  };

  // Exercise runAgent with a registered identity and manually driven poll ticks.
  // No timers, OS clock probes, service credentials or outbound requests.
  const settings = require("./config");
  for (const [name, value] of Object.entries({
    resolveConfigDir: dir, loadAgentConfig: config, readCredential: "fixture",
    recoverPendingRegistration: null, readSigningKeyPin: null, clearRegistrationId: undefined,
    deleteBootstrapEnvFile: undefined, createSequenceAllocator: {},
  })) t.mock.method(settings, name, () => value);
  t.mock.method(require("./platform"), "clearWindowsServiceBootstrapToken", () => ({ cleared: true }));
  t.mock.method(require("./ntp"), "checkNtpSynced", () => true);
  const protocol = require("./protocol");
  let client;
  let polls;
  t.mock.method(protocol, "createProtocolClient", () => client);
  t.mock.method(protocol, "startPollLoop", (options) => {
    polls.set(options.intervalMs, options);
    return new Promise(resolve => options.signal.addEventListener("abort", resolve, { once: true }));
  });
  const { runAgent, AGENT_RETIRED_EXIT_CODE } = require("./index");

  async function start(ctx, heartbeat) {
    const stop = new AbortController();
    const exitCode = process.exitCode;
    polls = new Map();
    client = { heartbeat, claim: ctx.mock.fn(() => []) };
    const run = runAgent([], { signal: stop.signal });
    ctx.after(async () => {
      stop.abort();
      process.exitCode = exitCode;
      await run;
    });
    await setImmediate();
    return {
      stop, run, claim: client.claim, report: polls.get(config.heartbeatIntervalMs),
      poll: polls.get(config.pollIntervalMs)?.onTick,
    };
  }

  await t.test("does not claim while the initial heartbeat is in flight", async (ctx) => {
    const reply = Promise.withResolvers();
    const { report, poll, claim } = await start(ctx, () => reply.promise);
    const sending = report.onTick();
    const polling = poll();
    await setImmediate();
    assert.equal(claim.mock.callCount(), 0);
    reply.resolve({});
    await Promise.all([sending, polling]);
    assert.equal(claim.mock.callCount(), 1);
    await poll();
    assert.equal(claim.mock.callCount(), 2);
  });

  await t.test("failed first heartbeat skips claims until a successful retry", async (ctx) => {
    let attempts = 0;
    const { report, poll, claim } = await start(ctx, () => {
      if (++attempts === 1) throw new Error("heartbeat unavailable");
      return {};
    });
    const polling = poll();
    await report.onTick().catch(report.onError);
    await polling;
    await poll();
    assert.equal(claim.mock.callCount(), 0);
    await report.onTick();
    await poll();
    assert.equal(claim.mock.callCount(), 1);
  });

  await t.test("retirement releases a pending poll without claiming", async (ctx) => {
    const { report, poll, claim, run } = await start(ctx, () => ({ retired: true }));
    const polling = poll();
    await setImmediate();
    await report.onTick();
    await Promise.all([run, polling]);
    assert.equal(process.exitCode, AGENT_RETIRED_EXIT_CODE);
    assert.equal(claim.mock.callCount(), 0);
  });

  await t.test("shutdown before acknowledgement releases a waiting poll", async (ctx) => {
    const { stop, run, claim, poll } = await start(ctx, () => ({}));
    const polling = poll();
    await setImmediate();
    stop.abort();
    await Promise.all([run, polling]);
    assert.equal(claim.mock.callCount(), 0);
  });

  await t.test("observe-only startup never starts a claim loop", async (ctx) => {
    config.execution.enabled = false;
    const { report, poll } = await start(ctx, () => ({}));
    await report.onTick();
    assert.equal(poll, undefined);
  });
});
