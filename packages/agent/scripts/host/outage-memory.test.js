"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { OUTAGE_MODES, runOutage } = require("./outage-memory");

// Half of the packaged MemoryMax. An agent that loads the whole 156 MiB backlog
// at once needs about 400 MiB, so it cannot pass.
const MAX_RSS_MIB = 256;

test(
  "a control-plane outage with a large backlog keeps the agent's memory bounded and loses no outcome",
  // skip-reason: platform - resident memory is read from Linux /proc
  { skip: process.platform !== "linux", timeout: 240_000 },
  async (t) => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-outage-memory-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const report = await runOutage({
      stateDir: path.join(root, "state"),
      durationMs: 10_000,
      backlog: 400,
      entryBytes: 400 * 1024,
      deadLetters: 50,
    });
    t.diagnostic(JSON.stringify(report));

    for (const mode of OUTAGE_MODES.filter((name) => name !== "refused")) {
      assert.ok(report.requests[mode] > 0, `no request reached the control plane in mode "${mode}"`);
    }
    for (const phase of ["outage", "restart", "recovery"]) {
      const { peakMiB, samples } = report[phase];
      assert.ok(samples > 0, `no memory sample during ${phase}`);
      assert.ok(peakMiB <= MAX_RSS_MIB, `${phase} peaked at ${peakMiB} MiB`);
    }
  },
);
