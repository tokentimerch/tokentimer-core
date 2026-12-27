"use strict";

// Compares the blocking findings of one run with the reviewed baseline. An
// entry accepts one defect: one scenario, one rule, one element signature and
// an exact number of occurrences. There is no wildcard, and nothing here
// writes the baseline file.

const BASELINE_VERSION = 1;
const ENTRY_FIELDS = ["scenario", "rule", "signature", "count", "reason"];

const keyOf = ({ scenario, rule, signature }) =>
  JSON.stringify([scenario, rule, signature]);

function validateBaseline(baseline, { scenarioIds }) {
  const problems = [];
  if (baseline?.version !== BASELINE_VERSION) {
    problems.push(`baseline version must be ${BASELINE_VERSION}`);
  }
  if (!Array.isArray(baseline?.entries)) {
    return [...problems, "baseline entries must be an array"];
  }
  const seen = new Set();
  baseline.entries.forEach((entry, index) => {
    const at = `baseline entry ${index + 1}`;
    const unknown = Object.keys(entry).filter(
      (field) => !ENTRY_FIELDS.includes(field),
    );
    if (unknown.length) {
      problems.push(`${at}: unknown field ${unknown.join(", ")}`);
    }
    if (!scenarioIds.includes(entry.scenario)) {
      problems.push(`${at}: unknown scenario "${entry.scenario}"`);
    }
    for (const field of ["rule", "signature"]) {
      const value = entry[field];
      if (typeof value !== "string" || !value.trim() || value.includes("*")) {
        problems.push(`${at}: ${field} must be an exact, non-empty value`);
      }
    }
    if (!Number.isInteger(entry.count) || entry.count < 1) {
      problems.push(`${at}: count must be a positive integer`);
    }
    if (typeof entry.reason !== "string" || entry.reason.trim().length < 20) {
      problems.push(`${at}: reason must explain the accepted defect`);
    }
    const key = keyOf(entry);
    if (seen.has(key)) problems.push(`${at}: duplicate entry`);
    seen.add(key);
  });
  return problems;
}

/** Groups single findings by scenario, rule and signature. */
function groupFindings(findings) {
  const groups = new Map();
  for (const finding of findings) {
    const key = keyOf(finding);
    const group = groups.get(key);
    if (group) {
      group.count += 1;
      if (group.examples.length < 5) group.examples.push(finding.target);
    } else {
      const { target, ...rest } = finding;
      groups.set(key, { ...rest, count: 1, examples: [target] });
    }
  }
  return [...groups.values()];
}

/**
 * @param {object[]} findings blocking findings, one per element
 * @param {object} baseline validated baseline document
 * @param {string[]} completedScenarios scenarios that were really scanned;
 *   entries of any other scenario are left alone rather than called stale
 */
function compareWithBaseline(findings, baseline, completedScenarios) {
  const accepted = new Map(
    baseline.entries.map((entry) => [keyOf(entry), entry]),
  );
  const observed = new Map();
  const result = { introduced: [], increased: [], known: [], stale: [] };
  for (const group of groupFindings(findings)) {
    const key = keyOf(group);
    observed.set(key, group);
    const entry = accepted.get(key);
    if (!entry) result.introduced.push(group);
    else if (group.count > entry.count) {
      result.increased.push({ ...group, baselineCount: entry.count });
    } else {
      result.known.push({
        ...group,
        baselineCount: entry.count,
        reason: entry.reason,
      });
    }
  }
  for (const [key, entry] of accepted) {
    if (!completedScenarios.includes(entry.scenario)) continue;
    const count = observed.get(key)?.count ?? 0;
    if (count < entry.count) {
      const { scenario, rule, signature } = entry;
      result.stale.push({
        scenario,
        rule,
        signature,
        baselineCount: entry.count,
        count,
      });
    }
  }
  return result;
}

module.exports = {
  BASELINE_VERSION,
  compareWithBaseline,
  groupFindings,
  validateBaseline,
};
