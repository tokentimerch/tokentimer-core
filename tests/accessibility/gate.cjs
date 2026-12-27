"use strict";

// Runs the scenarios in Chromium against a stack that is already up and writes
// the report. scripts/run-accessibility-gate.cjs starts the stack and calls
// this file: use `pnpm test:accessibility`.
//
// Exit codes: 0 passed, 1 accessibility regression, 2 incomplete run.

const fs = require("node:fs");
const path = require("node:path");
const { stripVTControlCharacters } = require("node:util");
const { chromium } = require("playwright");
const { seed } = require("./lib/fixture.cjs");
const { KeyboardFailure, settle } = require("./lib/keyboard.cjs");
const { inParallel } = require("./lib/parallel.cjs");
const installHelpers = require("./lib/page-script.cjs");
const {
  describe,
  discardPreviousReport,
  verdictLine,
  writeReport,
} = require("./lib/report.cjs");
const { EXIT_CODES, evaluate } = require("./lib/verdict.cjs");
const { faults } = require("./faults.cjs");
const { scenarios } = require("./scenarios.cjs");

const BLOCKING_IMPACTS = ["serious", "critical"];
const BASELINE_FILE = path.join(__dirname, "baseline.json");
const DATA_FILE = "fixture.json";
// Every scenario has its own browser context and none changes the shared data.
const CONCURRENCY = 3;

const configuration = JSON.parse(process.env.A11Y_GATE_CONFIG || "null");

/** Without colors and most of the call log that Playwright adds. */
const shortMessage = (error) =>
  stripVTControlCharacters(String(error?.message ?? error))
    .split("\n")
    .slice(0, 3)
    .map((line) => line.trim())
    .filter(Boolean)
    .join(" ")
    .slice(0, 400);

async function newPage(browser, scenario, { data, urls }) {
  const context = await browser.newContext({
    baseURL: urls.app,
    viewport: scenario.viewport,
    colorScheme: scenario.theme,
    reducedMotion: "reduce",
    locale: "en-US",
    timezoneId: "UTC",
    storageState: data.sessions[scenario.role],
  });
  context.setDefaultTimeout(15000);
  // The product tour covers the page of a new account.
  await context.addInitScript(() =>
    localStorage.setItem("tt_tour_dashboard", "true"),
  );
  await context.addInitScript(installHelpers);
  await context.addInitScript({ path: require.resolve("axe-core/axe.min.js") });
  const allowed = [new URL(urls.app).origin, new URL(urls.api).origin];
  const external = new Set();
  await context.route(
    (url) => url.protocol.startsWith("http") && !allowed.includes(url.origin),
    (route) => {
      external.add(new URL(route.request().url()).origin);
      return route.abort();
    },
  );
  const page = await context.newPage();
  return { context, page, external };
}

async function assertScannable(page, scenario) {
  const state = await page.evaluate(() => ({
    path: location.pathname,
    title: document.title,
    text: document.body.innerText.trim().length,
    width: innerWidth,
    height: innerHeight,
  }));
  if (state.path !== scenario.route) {
    throw new Error("the page changed before the scan");
  }
  if (!state.title || state.text < 40 || !state.width || !state.height) {
    throw new Error("the page is empty");
  }
}

async function runScenario(browser, scenario, { data, urls, fault }) {
  const { id, route, state, role, theme, viewport, sources } = scenario;
  const result = {
    id,
    route,
    state,
    role,
    theme,
    viewport,
    sources,
    expectedKeyboardChecks: scenario.keyboard.length,
    semantic: null,
    keyboard: [],
    error: null,
  };
  const started = Date.now();
  const { context, page, external } = await newPage(browser, scenario, {
    data,
    urls,
  });
  const t = {
    page,
    data,
    goto: (target) => page.goto(target, { waitUntil: "load" }),
  };
  try {
    await fault?.beforeOpen?.(page);
    await scenario.open(t);
    await page
      .waitForURL((url) => url.pathname === route, { timeout: 5000 })
      .catch(() => {});
    await assertScannable(page, scenario);
    await scenario.ready(t);
    await settle(page);
    await fault?.inject?.(page);
    await assertScannable(page, scenario);
    const { violations, ...scan } = await page.evaluate(
      (selector) => window.__a11yGate.scan(selector),
      scenario.scan ?? null,
    );
    const findings = violations.map((finding) => ({
      scenario: id,
      ...finding,
    }));
    const blocking = (finding) => BLOCKING_IMPACTS.includes(finding.impact);
    result.semantic = {
      ...scan,
      blocking: findings.filter(blocking),
      advisory: findings.filter((finding) => !blocking(finding)),
    };
    for (const check of scenario.keyboard) {
      const entry = { id: check.id, status: "passed", message: null };
      try {
        await check.run(t);
      } catch (error) {
        entry.status = error instanceof KeyboardFailure ? "failed" : "error";
        entry.message = shortMessage(error);
      }
      result.keyboard.push(entry);
    }
  } catch (error) {
    const current = new URL(page.url()).pathname;
    const elsewhere =
      current === route ? "" : `the page is ${current}, expected ${route}: `;
    result.error = elsewhere + shortMessage(error);
  } finally {
    if (
      result.error ||
      result.keyboard.some((check) => check.status !== "passed")
    ) {
      await page
        .screenshot({ path: path.join(configuration.output, `${id}.png`) })
        .catch(() => {});
    }
    await context.close();
  }
  result.blockedExternalOrigins = [...external].sort();
  result.durationMs = Date.now() - started;
  return result;
}

async function loadData(browser) {
  const file = path.join(configuration.privateDirectory, DATA_FILE);
  if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, "utf8"));
  const data = await seed(browser, configuration);
  fs.writeFileSync(file, JSON.stringify(data), { mode: 0o600 });
  return data;
}

async function main() {
  if (!configuration)
    throw new Error("start the gate with `pnpm test:accessibility`");
  const { output, urls, selected, faultId, commit } = configuration;
  fs.mkdirSync(output, { recursive: true });
  discardPreviousReport(output);
  const fault = faultId ? faults.find((entry) => entry.id === faultId) : null;
  if (faultId && !fault) throw new Error(`unknown fault ${faultId}`);
  const chosen = selected
    ? scenarios.filter((scenario) => selected.includes(scenario.id))
    : scenarios;
  const baseline = JSON.parse(fs.readFileSync(BASELINE_FILE, "utf8"));

  const browser = await chromium.launch({ headless: true });
  let results;
  let version;
  try {
    version = browser.version();
    const data = await loadData(browser);
    results = await inParallel(chosen, CONCURRENCY, async (scenario) => {
      const result = await runScenario(browser, scenario, {
        data,
        urls,
        fault,
      });
      const failed = result.keyboard.filter(
        (check) => check.status !== "passed",
      ).length;
      console.log(
        `  ${scenario.id}: ${
          result.error
            ? "incomplete"
            : `${result.semantic.elementsChecked} elements, ${result.semantic.blocking.length} blocking findings before the baseline, ${result.keyboard.length - failed}/${scenario.keyboard.length} keyboard checks`
        } (${result.durationMs} ms)`,
      );
      return result;
    });
  } finally {
    await browser.close();
  }

  const verdict = evaluate({
    scenarios: chosen,
    allScenarioIds: scenarios.map((scenario) => scenario.id),
    results,
    baseline,
  });
  const report = {
    version: 1,
    commit,
    fault: faultId ?? null,
    finishedAt: new Date().toISOString(),
    browser: `Chromium ${version}`,
    ...verdict,
    scenarios: results,
  };
  writeReport(output, report);
  for (const line of describe(report)) console.error(line);
  console.log(verdictLine(report));
  process.exitCode = EXIT_CODES[report.status];
}

main().catch((error) => {
  console.error(`Accessibility gate: INCOMPLETE (${shortMessage(error)})`);
  process.exitCode = EXIT_CODES.incomplete;
});
