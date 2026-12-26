"use strict";

// Starts a disposable stack for the dashboard accessibility gate and removes
// it afterwards: PostgreSQL in Docker, the real API and a production build of
// the dashboard. See .github/maintainers/accessibility-gate.md.

const { spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { createRequire } = require("node:module");
const { parseArgs } = require("node:util");
const { killProcessTree, spawnCommand } = require("./process-utils");
const { faults } = require("../tests/accessibility/faults.cjs");
const { inParallel } = require("../tests/accessibility/lib/parallel.cjs");
const {
  REPORT_NAME,
  SUMMARY_NAME,
} = require("../tests/accessibility/lib/report.cjs");
const { EXIT_CODES } = require("../tests/accessibility/lib/verdict.cjs");
const { scenarios } = require("../tests/accessibility/scenarios.cjs");

const root = path.resolve(__dirname, "..");
const dashboard = path.join(root, "apps", "dashboard");
const output = path.join(root, "test-results", "accessibility");
const composeFile = path.join(root, "tests", "accessibility", "compose.yml");
const DEFAULT_PORT_BASE = 44170;
const GATE_TIMEOUT_MS = 10 * 60 * 1000;

// Services get these variables and the ones below, nothing else: provider
// credentials in a developer's shell or .env must not reach the stack.
const INHERITED = [
  "PATH",
  "HOME",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "APPDATA",
  "LOCALAPPDATA",
  "PROGRAMDATA",
  "PROGRAMFILES",
  "SYSTEMROOT",
  "SYSTEMDRIVE",
  "WINDIR",
  "COMSPEC",
  "PATHEXT",
  "TEMP",
  "TMP",
  "TMPDIR",
  "LANG",
  "CI",
  "PLAYWRIGHT_BROWSERS_PATH",
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
  "DOCKER_CERT_PATH",
  "DOCKER_TLS_VERIFY",
];

const USAGE = `Usage: pnpm test:accessibility [options]

  --scenario <id>    Run only this scenario; repeat for several
  --list             List the scenarios and stop
  --self-test        After the gate, check that it detects deliberate defects
  --fault <id>       Run one deliberate defect; the command must fail
  --port-base <n>    First of three consecutive free ports (default ${DEFAULT_PORT_BASE})`;

function parseOptions(argv) {
  const { values } = parseArgs({
    args: argv.filter((arg) => arg !== "--"),
    options: {
      scenario: { type: "string", multiple: true },
      list: { type: "boolean", default: false },
      "self-test": { type: "boolean", default: false },
      fault: { type: "string" },
      "port-base": { type: "string", default: String(DEFAULT_PORT_BASE) },
      help: { type: "boolean", default: false },
    },
  });
  const portBase = Number(values["port-base"]);
  if (!Number.isInteger(portBase) || portBase < 1024 || portBase > 65532) {
    throw new Error("--port-base must be between 1024 and 65532");
  }
  for (const id of values.scenario ?? []) {
    if (!scenarios.some((scenario) => scenario.id === id)) {
      throw new Error(`unknown scenario ${id}; see --list`);
    }
  }
  const fault = faults.find((entry) => entry.id === values.fault);
  if (values.fault && !fault) {
    throw new Error(
      `unknown fault; choose ${faults.map((entry) => entry.id).join(", ")}`,
    );
  }
  if (fault && (values.scenario || values["self-test"])) {
    throw new Error("--fault already selects its scenario");
  }
  if (values.scenario && values["self-test"]) {
    throw new Error("--self-test needs the complete gate");
  }
  return { ...values, fault, portBase };
}

function assertPortFree(port) {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", () =>
      reject(
        new Error(`port ${port} is not available; choose another --port-base`),
      ),
    );
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () =>
      server.close(resolve),
    );
  });
}

function currentCommit() {
  const git = (...args) =>
    spawnSync("git", args, { cwd: root, encoding: "utf8", windowsHide: true });
  const head = git("rev-parse", "HEAD");
  if (head.status !== 0) return "unknown";
  const dirty = git("status", "--porcelain").stdout.trim() !== "";
  return `${head.stdout.trim()}${dirty ? " with local changes" : ""}`;
}

function baseEnvironment() {
  // Windows variable names are case-insensitive but the copy is not.
  return Object.fromEntries(
    Object.entries(process.env).filter(([name]) =>
      INHERITED.includes(name.toUpperCase()),
    ),
  );
}

class Stack {
  constructor({ portBase }) {
    const [dbPort, apiPort, appPort] = [portBase, portBase + 1, portBase + 2];
    this.ports = [dbPort, apiPort, appPort];
    this.urls = {
      api: `http://localhost:${apiPort}`,
      app: `http://localhost:${appPort}`,
    };
    this.privateDirectory = fs.mkdtempSync(
      path.join(os.tmpdir(), "tt-accessibility-"),
    );
    this.children = new Set();
    this.composeStarted = false;
    // Use the same private project for startup and cleanup, even if a shell
    // or .env file sets COMPOSE_PROJECT_NAME for the developer's own stack.
    this.project = `tt-accessibility-${portBase}-${crypto.randomBytes(6).toString("hex")}`;
    const secret = () => crypto.randomBytes(24).toString("hex");
    this.admin = {
      email: "admin@accessibility.test",
      password: `Aa1!${secret()}`,
    };
    this.database = {
      host: "127.0.0.1",
      port: dbPort,
      database: "accessibility_test",
      user: "accessibility",
      password: secret(),
    };
    this.environment = {
      ...baseEnvironment(),
      NODE_ENV: "development",
      HOST: "127.0.0.1",
      PORT: String(apiPort),
      DB_HOST: this.database.host,
      DB_PORT: String(dbPort),
      DB_NAME: this.database.database,
      DB_USER: this.database.user,
      DB_PASSWORD: this.database.password,
      DB_SSL: "",
      APP_URL: this.urls.app,
      API_URL: this.urls.api,
      PUBLIC_BASE_URL: this.urls.api,
      SESSION_SECRET: secret(),
      ADMIN_EMAIL: this.admin.email,
      ADMIN_PASSWORD: this.admin.password,
      ADMIN_NAME: "Synthetic administrator",
      ENABLE_METRICS: "false",
    };
  }

  composeArgs(...args) {
    return [
      "compose",
      "--project-name",
      this.project,
      "-f",
      composeFile,
      ...args,
    ];
  }

  compose(...args) {
    const result = spawnSync("docker", this.composeArgs(...args), {
      cwd: root,
      env: this.environment,
      encoding: "utf8",
      windowsHide: true,
      timeout: 180000,
    });
    if (result.status !== 0) {
      const reason =
        result.error?.message ??
        result.stderr.trim().split("\n").slice(-3).join(" ");
      throw new Error(`docker compose ${args[0]} failed: ${reason}`);
    }
  }

  start(name, args, options = {}) {
    const log = path.join(output, `${name}.log`);
    const stream = fs.openSync(log, "w");
    const child = spawnCommand(process.execPath, args, {
      cwd: this.privateDirectory,
      env: this.environment,
      stdio: ["ignore", stream, stream],
      windowsHide: true,
      ...options,
    });
    fs.closeSync(stream);
    this.children.add(child);
    child.log = log;
    child.finished = new Promise((resolve) => {
      child.once("error", () => resolve(-1));
      child.once("exit", (code) => resolve(code ?? -1));
    });
    child.finished.then(() => this.children.delete(child));
    return child;
  }

  async ready(url, child) {
    const end = Date.now() + 120000;
    let exited = false;
    child.finished.then(() => (exited = true));
    while (Date.now() < end) {
      if (exited) break;
      try {
        if ((await fetch(url, { signal: AbortSignal.timeout(2000) })).ok)
          return;
      } catch {
        // Still starting.
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    throw new Error(
      `${url} is not ready; see ${path.relative(root, child.log)}`,
    );
  }

  async up() {
    for (const port of this.ports) await assertPortFree(port);
    const vite = createRequire(path.join(dashboard, "package.json")).resolve(
      "vite/package.json",
    );
    const viteCommand = path.join(path.dirname(vite), "bin", "vite.js");
    const site = path.join(this.privateDirectory, "site");
    // Vite respects NODE_ENV even in build mode. Only the HTTP API needs
    // development cookies. Pin all public dashboard flags against local .env.
    const dashboardOptions = {
      cwd: dashboard,
      env: {
        ...baseEnvironment(),
        NODE_ENV: "production",
        VITE_API_URL: this.urls.api,
        VITE_ENVIRONMENT: "",
        VITE_ONBOARDING_GUIDED_IMPORT_STEPS: "false",
      },
    };

    this.composeStarted = true;
    this.compose("up", "--detach", "--wait");
    const api = this.start("api", [path.join(root, "apps", "api", "index.js")]);
    const build = this.start(
      "build",
      [viteCommand, "build", "--outDir", site, "--emptyOutDir"],
      dashboardOptions,
    );
    await Promise.all([
      this.ready(`${this.urls.api}/health`, api),
      build.finished.then((code) => {
        if (code !== 0)
          throw new Error(
            `the dashboard build failed; see ${path.relative(root, build.log)}`,
          );
      }),
    ]);
    const web = this.start(
      "dashboard",
      [
        viteCommand,
        "preview",
        "--outDir",
        site,
        "--host",
        "127.0.0.1",
        "--port",
        String(this.ports[2]),
        "--strictPort",
      ],
      dashboardOptions,
    );
    await this.ready(this.urls.app, web);
  }

  /** Runs the gate in its own process and returns its exit code and report. */
  async gate({ directory, selected, faultId, commit, quiet = false }) {
    const configuration = {
      output: directory,
      privateDirectory: this.privateDirectory,
      urls: this.urls,
      database: this.database,
      admin: this.admin,
      selected,
      faultId,
      commit,
    };
    const child = this.start(
      faultId ? `gate-${faultId}` : "gate",
      [path.join(root, "tests", "accessibility", "gate.cjs")],
      {
        cwd: root,
        env: {
          ...this.environment,
          A11Y_GATE_CONFIG: JSON.stringify(configuration),
        },
        ...(quiet ? {} : { stdio: ["ignore", "inherit", "inherit"] }),
      },
    );
    const timer = setTimeout(() => {
      console.error("The gate exceeded its time limit.");
      killProcessTree(child);
    }, GATE_TIMEOUT_MS);
    const code = await child.finished;
    clearTimeout(timer);
    let report = null;
    try {
      report = JSON.parse(
        fs.readFileSync(path.join(directory, REPORT_NAME), "utf8"),
      );
    } catch {
      // Reported by the caller: no report means an incomplete run.
    }
    return { code, report };
  }

  async down() {
    const children = [...this.children];
    for (const child of children) killProcessTree(child);
    await Promise.race([
      Promise.all(children.map((child) => child.finished)),
      new Promise((resolve) => setTimeout(resolve, 10000).unref()),
    ]);
    const problems = this.children.size ? ["a service did not stop"] : [];
    if (this.composeStarted) {
      try {
        this.compose("down", "--volumes");
      } catch (error) {
        problems.push(error.message);
      }
    }
    fs.rmSync(this.privateDirectory, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 200,
    });
    return problems;
  }
}

/** The report must agree with the exit code, for this commit and selection. */
function checkGateResult({ code, report }, { expectedIds, commit }) {
  if (!report)
    return { code: EXIT_CODES.incomplete, problem: "the gate wrote no report" };
  const ids = report.scenarios.map((scenario) => scenario.id);
  if (report.commit !== commit || ids.join() !== expectedIds.join()) {
    return {
      code: EXIT_CODES.incomplete,
      problem: "the report belongs to another run",
    };
  }
  if (EXIT_CODES[report.status] !== code) {
    return {
      code: EXIT_CODES.incomplete,
      problem: `the gate exited ${code} but reported ${report.status}`,
    };
  }
  return { code, problem: null };
}

/** Why a deliberate defect was not detected as described, or null. */
function faultProblem(fault, { code, report }) {
  if (code !== fault.exitCode)
    return `exit code ${code}, expected ${fault.exitCode}`;
  if (!report) return "no report";
  const { list, rule, element, check, message } = fault.expected;
  const match = report[list].some(
    (item) =>
      item.scenario === fault.scenario &&
      (!rule || item.rule === rule) &&
      (!element || item.signature.includes(element)) &&
      (!check || item.id === check) &&
      (!message || item.message.includes(message)),
  );
  return match
    ? null
    : `the report does not describe ${JSON.stringify(fault.expected)}`;
}

async function selfTest(stack, commit) {
  console.log("Self-test: every deliberate defect must make the gate fail");
  const detected = await inParallel(faults, 3, async (fault) => {
    const result = await stack.gate({
      directory: path.join(output, "self-test", fault.id),
      selected: [fault.scenario],
      faultId: fault.id,
      commit,
      quiet: true,
    });
    const problem = faultProblem(fault, result);
    console.log(
      `  ${fault.id}: ${problem ? `NOT DETECTED, ${problem}` : `detected, exit code ${result.code}`}`,
    );
    return !problem;
  });
  return detected.filter((found) => !found).length;
}

async function main() {
  const options = parseOptions(process.argv.slice(2));
  if (options.help) return console.log(USAGE);
  if (options.list) {
    for (const s of scenarios) {
      console.log(
        `${s.id}\t${s.route}\t${s.state}\t${s.role}\t${s.theme}\t${s.viewport.width}x${s.viewport.height}`,
      );
    }
    return undefined;
  }

  // Nothing of an earlier run may be mistaken for the result of this one.
  fs.rmSync(output, { recursive: true, force: true });
  fs.mkdirSync(output, { recursive: true });
  process.exitCode = EXIT_CODES.incomplete;
  const commit = currentCommit();
  const stack = new Stack(options);
  let stopping;
  const stop = () => (stopping ??= stack.down());
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, async () => {
      await stop();
      process.exit(130);
    });
  }

  let code = EXIT_CODES.incomplete;
  try {
    console.log(`Accessibility gate for ${commit}`);
    await stack.up();
    const selected = options.fault
      ? [options.fault.scenario]
      : options.scenario;
    const expectedIds = scenarios
      .map((scenario) => scenario.id)
      .filter((id) => !selected || selected.includes(id));
    const result = checkGateResult(
      await stack.gate({
        directory: output,
        selected,
        faultId: options.fault?.id,
        commit,
      }),
      { expectedIds, commit },
    );
    if (result.problem)
      console.error(`Accessibility gate: INCOMPLETE (${result.problem})`);
    code = result.code;
    if (options["self-test"] && (await selfTest(stack, commit)) > 0) {
      code = Math.max(code, EXIT_CODES.failed);
    }
  } catch (error) {
    console.error(`Accessibility gate: INCOMPLETE (${error.message})`);
    code = EXIT_CODES.incomplete;
  } finally {
    const problems = await stop();
    if (problems.length) {
      console.error(`Cleanup failed: ${problems.join("; ")}`);
      code = EXIT_CODES.incomplete;
    }
  }
  if (fs.existsSync(path.join(output, SUMMARY_NAME))) {
    console.log(
      `Report: ${path.relative(root, path.join(output, SUMMARY_NAME))}`,
    );
  }
  process.exitCode = code;
  return undefined;
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`${error.message}\n\n${USAGE}`);
    process.exitCode = EXIT_CODES.incomplete;
  });
}

module.exports = { Stack, checkGateResult, faultProblem, parseOptions };
