"use strict";

// Turns scenario results into one verdict. "incomplete" always wins: a run
// that could not check everything it was asked to check is never a pass.

const { compareWithBaseline, validateBaseline } = require("./baseline.cjs");

const EXIT_CODES = { passed: 0, failed: 1, incomplete: 2 };

function coverageProblems(result, scenario) {
  if (!result) return ["the scenario did not run"];
  if (result.error) return [result.error];
  const problems = [];
  if (!result.semantic) problems.push("the page was not scanned");
  else {
    if (!(result.semantic.elementsChecked > 0)) {
      problems.push("the scan did not check any element");
    }
    for (const rule of result.semantic.ruleErrors ?? []) {
      problems.push(`the rule ${rule} could not be evaluated`);
    }
  }
  const executed = new Map((result.keyboard ?? []).map((c) => [c.id, c]));
  for (const { id } of scenario.keyboard) {
    const check = executed.get(id);
    if (!check) problems.push(`the keyboard check ${id} did not run`);
    else if (check.status === "error") {
      problems.push(`the keyboard check ${id} stopped: ${check.message}`);
    }
  }
  return problems;
}

/**
 * @param {object[]} scenarios scenarios this run had to execute
 * @param {string[]} allScenarioIds every scenario of the gate
 * @param {object[]} results one result per executed scenario
 */
function evaluate({ scenarios, allScenarioIds, results, baseline }) {
  const byId = new Map(results.map((result) => [result.id, result]));
  const problems = validateBaseline(baseline, {
    scenarioIds: allScenarioIds,
  }).map((message) => ({ scenario: null, message }));
  if (scenarios.length === 0) {
    problems.push({ scenario: null, message: "no scenario was selected" });
  }
  const completed = [];
  for (const scenario of scenarios) {
    const found = coverageProblems(byId.get(scenario.id), scenario);
    if (found.length === 0) completed.push(scenario.id);
    for (const message of found)
      problems.push({ scenario: scenario.id, message });
  }
  // Findings of an incomplete scenario still count: they were really observed.
  const findings = results.flatMap((result) => result.semantic?.blocking ?? []);
  const comparison = Array.isArray(baseline?.entries)
    ? compareWithBaseline(findings, baseline, completed)
    : { introduced: [], increased: [], known: [], stale: [] };
  const keyboardFailures = results.flatMap((result) =>
    (result.keyboard ?? [])
      .filter((check) => check.status === "failed")
      .map((check) => ({ scenario: result.id, ...check })),
  );
  const regressions =
    comparison.introduced.length +
    comparison.increased.length +
    comparison.stale.length +
    keyboardFailures.length;
  const status = problems.length
    ? "incomplete"
    : regressions
      ? "failed"
      : "passed";
  return {
    status,
    complete: problems.length === 0,
    partial: scenarios.length < allScenarioIds.length,
    problems,
    ...comparison,
    keyboardFailures,
  };
}

module.exports = { EXIT_CODES, evaluate };
