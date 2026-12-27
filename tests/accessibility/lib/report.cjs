"use strict";

const fs = require("node:fs");
const path = require("node:path");

const REPORT_NAME = "report.json";
const SUMMARY_NAME = "summary.md";

/** Readers see the previous file or the complete new one, never a part. */
function writeAtomically(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(temporary, content);
    fs.renameSync(temporary, file);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
}

/** Without this, a run that dies early would leave the last result in place. */
function discardPreviousReport(directory) {
  for (const name of [REPORT_NAME, SUMMARY_NAME]) {
    fs.rmSync(path.join(directory, name), { force: true });
  }
}

const where = (routes, id) =>
  id ? `${id} (${routes.get(id) ?? "?"})` : "gate";

function describe(report) {
  const routes = new Map(
    report.scenarios.map((s) => [
      s.id,
      `${s.route}, ${s.state}, ${s.role}, ${s.theme}`,
    ]),
  );
  const lines = [];
  const element = (item) => [
    `    element: ${item.signature}`,
    ...(item.detail ? [`    detail: ${item.detail}`] : []),
    ...(item.examples ?? []).map((target) => `    selector: ${target}`),
    ...(item.helpUrl ? [`    help: ${item.helpUrl}`] : []),
  ];
  for (const item of report.introduced) {
    lines.push(
      `NEW ${item.impact} ${item.rule} in ${where(routes, item.scenario)}: ${item.help} (${item.count}x)`,
      ...element(item),
    );
  }
  for (const item of report.increased) {
    lines.push(
      `MORE ${item.impact} ${item.rule} in ${where(routes, item.scenario)}: ${item.count} elements, the baseline accepts ${item.baselineCount}`,
      ...element(item),
    );
  }
  for (const item of report.keyboardFailures) {
    lines.push(
      `KEYBOARD ${item.id} in ${where(routes, item.scenario)}: ${item.message}`,
    );
  }
  for (const item of report.stale) {
    lines.push(
      `STALE ${item.rule} in ${where(routes, item.scenario)}: ${item.count} elements left, the baseline accepts ${item.baselineCount}. Lower or remove the entry.`,
      `    element: ${item.signature}`,
    );
  }
  for (const item of report.problems) {
    lines.push(`INCOMPLETE ${where(routes, item.scenario)}: ${item.message}`);
  }
  return lines;
}

function verdictLine(report) {
  const scope = report.partial
    ? `${report.scenarios.length} selected scenarios, not the complete gate`
    : `${report.scenarios.length} scenarios`;
  return `Accessibility gate: ${report.status.toUpperCase()} (${scope}, ${report.known.length} known defects)`;
}

function toMarkdown(report) {
  const blocking = new Set(
    [...report.introduced, ...report.increased, ...report.stale].map(
      (item) => item.scenario,
    ),
  );
  const rows = report.scenarios.map((s) => {
    const known = report.known.filter((item) => item.scenario === s.id);
    const occurrences = known.reduce((sum, item) => sum + item.count, 0);
    const semantic = !s.semantic
      ? "not checked"
      : blocking.has(s.id)
        ? "failed"
        : occurrences
          ? `no new violation, ${occurrences} known`
          : "no violation";
    const passed = s.keyboard.filter((c) => c.status === "passed").length;
    return `| ${s.id} | \`${s.route}\` | ${s.state} | ${s.role} | ${s.theme} | ${semantic} | ${passed}/${s.expectedKeyboardChecks} |`;
  });
  const details = describe(report);
  return [
    `### ${verdictLine(report)}`,
    "",
    "| Scenario | Route | State | Role | Theme | Rendered semantics | Keyboard and focus |",
    "| --- | --- | --- | --- | --- | --- | --- |",
    ...rows,
    ...(details.length ? ["", "```text", ...details, "```"] : []),
    "",
    "Automated checks do not establish WCAG conformance.",
    "",
  ].join("\n");
}

function writeReport(directory, report) {
  writeAtomically(path.join(directory, SUMMARY_NAME), toMarkdown(report));
  // Last, because its presence means that the run reached its end.
  writeAtomically(
    path.join(directory, REPORT_NAME),
    `${JSON.stringify(report, null, 2)}\n`,
  );
}

module.exports = {
  REPORT_NAME,
  SUMMARY_NAME,
  describe,
  discardPreviousReport,
  toMarkdown,
  verdictLine,
  writeAtomically,
  writeReport,
};
