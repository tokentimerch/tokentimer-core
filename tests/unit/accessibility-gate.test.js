"use strict";

const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  Stack,
  checkGateResult,
  faultProblem,
  parseOptions,
} = require("../../scripts/run-accessibility-gate.cjs");
const { validateBaseline } = require("../accessibility/lib/baseline.cjs");
const { inParallel } = require("../accessibility/lib/parallel.cjs");
const {
  describe: describeReport,
  discardPreviousReport,
  toMarkdown,
  writeAtomically,
  writeReport,
} = require("../accessibility/lib/report.cjs");
const { EXIT_CODES, evaluate } = require("../accessibility/lib/verdict.cjs");
const { faults } = require("../accessibility/faults.cjs");
const { scenarios } = require("../accessibility/scenarios.cjs");
const committedBaseline = require("../accessibility/baseline.json");

const scenario = {
  id: "list",
  route: "/list",
  state: "loaded",
  role: "manager",
  theme: "light",
  keyboard: [{ id: "walk" }],
};
const finding = {
  scenario: "list",
  rule: "label",
  impact: "critical",
  help: "Form elements must have labels",
  helpUrl: "https://example.test/label",
  signature: 'main > table > input[type="checkbox"]',
  target: "input:nth-child(1)",
  html: "<input>",
};
const accepted = {
  scenario: "list",
  rule: "label",
  signature: finding.signature,
  count: 1,
  reason: "The checkbox of an asset has no accessible name.",
};

function result(overrides = {}) {
  return {
    ...scenario,
    expectedKeyboardChecks: 1,
    semantic: {
      elementsChecked: 10,
      blocking: [],
      advisory: [],
      ruleErrors: [],
    },
    keyboard: [{ id: "walk", status: "passed", message: null }],
    error: null,
    ...overrides,
  };
}

function judge(results, entries = [], options = {}) {
  return evaluate({
    scenarios: [scenario],
    allScenarioIds: ["list"],
    results,
    baseline: { version: 1, entries },
    ...options,
  });
}

const scanned = (...blocking) =>
  result({
    semantic: { elementsChecked: 10, blocking, advisory: [], ruleErrors: [] },
  });

describe("accessibility baseline comparison", () => {
  it("fails on a violation that nobody accepted", () => {
    const verdict = judge([scanned(finding)]);
    assert.equal(verdict.status, "failed");
    assert.equal(verdict.introduced[0].signature, finding.signature);
  });

  it("passes when only accepted violations remain", () => {
    const verdict = judge([scanned(finding)], [accepted]);
    assert.equal(verdict.status, "passed");
    assert.equal(verdict.known[0].reason, accepted.reason);
  });

  it("does not let an accepted violation hide one more like it", () => {
    const second = { ...finding, target: "input:nth-child(2)" };
    const verdict = judge([scanned(finding, second)], [accepted]);
    assert.equal(verdict.status, "failed");
    assert.equal(verdict.increased[0].count, 2);
    assert.deepEqual(verdict.increased[0].examples, [
      finding.target,
      second.target,
    ]);
  });

  it("does not extend an accepted violation to another element, rule or scenario", () => {
    for (const change of [
      { signature: 'main > form > input[type="checkbox"]' },
      { rule: "button-name" },
    ]) {
      const verdict = judge(
        [scanned(finding, { ...finding, ...change })],
        [accepted],
      );
      assert.equal(verdict.introduced.length, 1);
      assert.equal(verdict.status, "failed");
    }
    const other = { ...scenario, id: "other" };
    const verdict = evaluate({
      scenarios: [scenario, other],
      allScenarioIds: ["list", "other"],
      results: [
        scanned(finding),
        { ...scanned({ ...finding, scenario: "other" }), id: "other" },
      ],
      baseline: { version: 1, entries: [accepted] },
    });
    assert.equal(verdict.introduced[0].scenario, "other");
  });

  it("fails on an entry that is no longer true, so it cannot cover a relapse", () => {
    const verdict = judge([result()], [accepted]);
    assert.equal(verdict.status, "failed");
    assert.equal(verdict.stale[0].count, 0);
  });

  it("leaves entries of unselected scenarios alone and says the run is partial", () => {
    const verdict = judge([result()], [{ ...accepted, scenario: "other" }], {
      allScenarioIds: ["list", "other"],
    });
    assert.equal(verdict.status, "passed");
    assert.equal(verdict.partial, true);
    assert.deepEqual(verdict.stale, []);
  });

  it("rejects entries that are broad, unexplained, repeated or unknown", () => {
    const problems = (entry) =>
      validateBaseline(
        { version: 1, entries: [].concat(entry) },
        { scenarioIds: ["list"] },
      );
    assert.deepEqual(problems(accepted), []);
    assert.match(
      problems({ ...accepted, signature: "*" })[0],
      /signature must be an exact/,
    );
    assert.match(
      problems({ ...accepted, signature: undefined })[0],
      /signature must be an exact/,
    );
    assert.match(
      problems({ ...accepted, rule: "" })[0],
      /rule must be an exact/,
    );
    assert.match(problems({ ...accepted, count: 0 })[0], /count/);
    assert.match(problems({ ...accepted, reason: "later" })[0], /reason/);
    assert.match(
      problems({ ...accepted, scenario: "gone" })[0],
      /unknown scenario/,
    );
    assert.match(problems({ ...accepted, ignore: true })[0], /unknown field/);
    assert.match(problems([accepted, accepted])[0], /duplicate/);
    assert.equal(
      judge([result()], [{ ...accepted, count: 0 }]).status,
      "incomplete",
    );
  });
});

describe("accessibility gate coverage", () => {
  it("never passes when something expected was not checked", () => {
    const semantic = result().semantic;
    const cases = [
      [[], /did not run/],
      [[result({ error: "the page did not settle" })], /did not settle/],
      [[result({ semantic: null })], /was not scanned/],
      [
        [result({ semantic: { ...semantic, elementsChecked: 0 } })],
        /did not check any element/,
      ],
      [
        [result({ semantic: { ...semantic, ruleErrors: ["label"] } })],
        /label could not be evaluated/,
      ],
      [[result({ keyboard: [] })], /walk did not run/],
      [
        [
          result({
            keyboard: [{ id: "walk", status: "error", message: "timeout" }],
          }),
        ],
        /walk stopped/,
      ],
    ];
    for (const [results, message] of cases) {
      const verdict = judge(results);
      assert.equal(verdict.status, "incomplete");
      assert.match(verdict.problems[0].message, message);
    }
    assert.equal(judge([], [], { scenarios: [] }).status, "incomplete");
  });

  it("fails on a keyboard failure", () => {
    const keyboard = [
      { id: "walk", status: "failed", message: "the focus is stuck" },
    ];
    const verdict = judge([result({ keyboard })]);
    assert.equal(verdict.status, "failed");
    assert.equal(verdict.keyboardFailures[0].scenario, "list");
  });

  it("requires a report that matches the exit code, the commit and the scenarios", () => {
    const expected = { expectedIds: ["list"], commit: "abc" };
    const report = {
      commit: "abc",
      status: "passed",
      scenarios: [{ id: "list" }],
    };
    assert.deepEqual(checkGateResult({ code: 0, report }, expected), {
      code: 0,
      problem: null,
    });
    for (const run of [
      { code: 0, report: null },
      { code: 0, report: { ...report, commit: "old" } },
      { code: 0, report: { ...report, scenarios: [] } },
      { code: 0, report: { ...report, status: "failed" } },
      { code: -1, report },
    ]) {
      const checked = checkGateResult(run, expected);
      assert.equal(checked.code, EXIT_CODES.incomplete);
      assert.ok(checked.problem);
    }
  });

  it("covers the agreed surface", () => {
    // Removing a scenario is a decision, not a side effect.
    assert.deepEqual(
      scenarios.map(({ id, route, role }) => [id, route, role]),
      [
        ["login", "/login", "anonymous"],
        ["login-rejected", "/login", "anonymous"],
        ["inventory-manager", "/dashboard", "manager"],
        ["inventory-manager-dark", "/dashboard", "manager"],
        ["inventory-viewer", "/dashboard", "viewer"],
        ["inventory-filtered", "/dashboard", "manager"],
        ["inventory-no-match", "/dashboard", "manager"],
        ["inventory-empty", "/dashboard", "viewer"],
        ["account-menu", "/dashboard", "manager"],
        ["create-asset-dialog", "/dashboard", "manager"],
        ["delete-asset-dialog", "/dashboard", "manager"],
        ["phone-navigation", "/dashboard", "manager"],
        ["workspaces-manager", "/workspaces", "manager"],
      ],
    );
    for (const entry of scenarios)
      assert.ok(entry.keyboard.length > 0, entry.id);
  });

  it("names existing source files for every scenario", () => {
    const root = path.resolve(__dirname, "..", "..");
    for (const { id, sources } of scenarios) {
      assert.ok(sources.length > 0, id);
      for (const source of sources) {
        assert.ok(
          fs.existsSync(path.join(root, source.replace(/\/\*\*$/, ""))),
          `${id}: ${source}`,
        );
      }
    }
  });

  it("accepts the committed baseline", () => {
    const scenarioIds = scenarios.map(({ id }) => id);
    assert.deepEqual(validateBaseline(committedBaseline, { scenarioIds }), []);
  });
});

describe("accessibility report", () => {
  let directory;
  beforeEach(() => {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), "accessibility-report-"));
  });
  afterEach(() => fs.rmSync(directory, { recursive: true, force: true }));

  const report = (verdict, results) => ({
    commit: "abc",
    ...verdict,
    scenarios: results,
  });

  it("names the route, the rule and the element of a failure", () => {
    const results = [scanned(finding)];
    const text = describeReport(report(judge(results), results)).join("\n");
    for (const part of [
      "/list, loaded, manager",
      "label",
      finding.signature,
      finding.target,
    ]) {
      assert.ok(text.includes(part), part);
    }
  });

  it("does not present an unchecked or partial run as a pass", () => {
    const results = [
      result({ semantic: null, keyboard: [], error: "no browser" }),
    ];
    const text = toMarkdown(report(judge(results), results));
    assert.match(text, /INCOMPLETE/);
    assert.match(text, /not checked \| 0\/1/);
    const partial = judge([result()], [], {
      allScenarioIds: ["list", "other"],
    });
    assert.match(
      toMarkdown(report(partial, [result()])),
      /not the complete gate/,
    );
  });

  it("replaces the report in one step and leaves nothing behind on failure", () => {
    const file = path.join(directory, "report.json");
    writeAtomically(file, "old");
    assert.throws(() => writeAtomically(file, { not: "text" }));
    assert.equal(fs.readFileSync(file, "utf8"), "old");
    assert.deepEqual(fs.readdirSync(directory), ["report.json"]);
  });

  it("removes the result of an earlier run", () => {
    writeReport(directory, report(judge([result()]), [result()]));
    assert.deepEqual(fs.readdirSync(directory).sort(), [
      "report.json",
      "summary.md",
    ]);
    discardPreviousReport(directory);
    assert.deepEqual(fs.readdirSync(directory), []);
  });
});

describe("accessibility gate command", () => {
  it("builds and previews the production dashboard against a local HTTP API", async () => {
    const stack = new Stack({ portBase: 46000 });
    const environments = {};
    stack.ports = [];
    stack.compose = () => {};
    stack.ready = async () => {};
    stack.start = (name, _args, options = {}) => {
      environments[name] = options.env ?? stack.environment;
      return { finished: Promise.resolve(0) };
    };
    try {
      await stack.up();
      assert.equal(environments.api.NODE_ENV, "development");
      for (const env of [environments.build, environments.dashboard]) {
        assert.equal(env.NODE_ENV, "production");
        assert.equal(env.VITE_API_URL, stack.urls.api);
        assert.equal(env.VITE_ONBOARDING_GUIDED_IMPORT_STEPS, "false");
        assert.equal(env.DB_PASSWORD, undefined);
      }
    } finally {
      await stack.down();
    }
  });

  it("isolates Compose projects even for two runs on the same ports", async () => {
    const previous = process.env.COMPOSE_PROJECT_NAME;
    process.env.COMPOSE_PROJECT_NAME = "unrelated-stack";
    const stacks = [];
    try {
      for (let i = 0; i < 2; i++) {
        const stack = new Stack({ portBase: 46000 });
        stacks.push(stack);
        assert.equal(stack.environment.COMPOSE_PROJECT_NAME, undefined);
        const up = stack.composeArgs("up", "--detach");
        const down = stack.composeArgs("down", "--volumes");
        assert.deepEqual(up.slice(0, -2), down.slice(0, -2));
        assert.deepEqual(up.slice(0, 2), ["compose", "--project-name"]);
        assert.match(up[2], /^tt-accessibility-46000-[a-f0-9]+$/);
      }
      assert.notEqual(
        stacks[0].composeArgs("up")[2],
        stacks[1].composeArgs("up")[2],
      );
    } finally {
      if (previous === undefined) delete process.env.COMPOSE_PROJECT_NAME;
      else process.env.COMPOSE_PROJECT_NAME = previous;
      for (const stack of stacks) await stack.down();
    }
  });

  it("rejects selections that would check nothing or less than announced", () => {
    assert.equal(parseOptions([]).scenario, undefined);
    assert.throws(
      () => parseOptions(["--scenario", "gone"]),
      /unknown scenario/,
    );
    assert.throws(() => parseOptions(["--fault", "gone"]), /unknown fault/);
    assert.throws(() => parseOptions(["--port-base", "80"]), /port-base/);
    assert.throws(
      () => parseOptions(["--self-test", "--scenario", "login"]),
      /complete gate/,
    );
    assert.throws(
      () => parseOptions(["--fault", faults[0].id, "--scenario", "login"]),
      /already selects/,
    );
  });

  it("accepts a deliberate defect only when the report describes it", () => {
    const fault = {
      scenario: "list",
      exitCode: 1,
      expected: { list: "introduced", rule: "label", element: "main" },
    };
    const introduced = [
      { scenario: "list", rule: "label", signature: "main > input" },
    ];
    assert.equal(
      faultProblem(fault, { code: 1, report: { introduced } }),
      null,
    );
    assert.match(
      faultProblem(fault, { code: 0, report: { introduced } }),
      /exit code 0/,
    );
    assert.match(
      faultProblem(fault, { code: 1, report: { introduced: [] } }),
      /does not describe/,
    );
    assert.match(faultProblem(fault, { code: 1, report: null }), /no report/);
  });

  it("points every deliberate defect at an existing scenario and check", () => {
    for (const fault of faults) {
      const target = scenarios.find(({ id }) => id === fault.scenario);
      assert.ok(target, fault.id);
      const { check } = fault.expected;
      if (check)
        assert.ok(
          target.keyboard.some(({ id }) => id === check),
          fault.id,
        );
      assert.notEqual(fault.exitCode, 0);
    }
  });

  it("limits parallel work, keeps the order and reports a failure", async () => {
    let running = 0;
    let most = 0;
    const results = await inParallel([1, 2, 3, 4, 5], 2, async (item) => {
      most = Math.max(most, (running += 1));
      await new Promise((resolve) => setTimeout(resolve, 6 - item));
      running -= 1;
      return item * 10;
    });
    assert.deepEqual(results, [10, 20, 30, 40, 50]);
    assert.equal(most, 2);
    await assert.rejects(
      inParallel([1], 2, async () => Promise.reject(new Error("no"))),
      /no/,
    );
  });
});
