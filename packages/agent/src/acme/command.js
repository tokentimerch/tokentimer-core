/**
 * Run an ACME client with bounded output and cancellation of its owned process tree.
 * The production agent uses this runner under its execution lease. POSIX commands
 * receive a dedicated process group; Windows cleanup targets the started tree.
 * Injected runners are a test seam, while native process tests verify real teardown. */
"use strict";

const childProcess = require("node:child_process");
const fs = require("node:fs");
const OUTPUT_LIMIT = 10 * 1024 * 1024;

const NOT_FOUND = "ACME executable not found. Check the command profile and its interpreter.";
const ACCESS_DENIED = "Access denied starting the ACME client. Check the service account's permissions.";
// What windows-command.ps1 prints when it stops before it starts the client.
const WRAPPER_STOPPED = /^Owned ACME command wrapper failed at (?:read-request|load-utility|parse-request|compile-owner) \(code -?\d+\)$/;

const KILLED_OUTSIDE = "the command was killed (SIGKILL) before it finished, usually because the agent service reached its memory limit; see the agent journal";

/**
 * acme.sh 3.1.2 and 3.1.3 pass an unquoted home path to curl. Run in
 * that directory with "." as the home. From 3.1.4 the client checks
 * the absolute path itself and rejects spaces before making a request.
 * An EAB account folder is below that home and needs the same treatment.
 */
function withoutSpacesInAcmeHome(argv, env) {
  const home = env?.LE_CONFIG_HOME;
  if (!home || !/\s/.test(home) || !argv.includes(home)) return {argv, env};
  const relativeEnv = {...env, LE_CONFIG_HOME: "."};
  for (const name of ["CA_HOME", "CA_CONF"]) {
    if (env[name]) relativeEnv[name] = `.${env[name].slice(home.length).replaceAll("\\", "/")}`;
  }
  return {argv: argv.map(value => value === home ? "." : value), env: relativeEnv, cwd: home};
}

// A missing cwd and a missing executable both yield ENOENT. A raw spawn
// error can include the whole command line, including account credentials.
function launchDiagnostic(error, cwd) {
  if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
    if (cwd) {
      try {
        if (!fs.statSync(cwd).isDirectory()) return "The acme.sh home under the agent state directory is not a directory.";
      } catch {
        return "Cannot open the acme.sh home. Check acme/acme.sh under the agent state directory.";
      }
    }
    return NOT_FOUND;
  }
  if (error?.code === "EPERM" || error?.code === "EACCES") {
    return ACCESS_DENIED;
  }
  return "";
}

function wrapperNeverStartedClient(stdout, stderr) {
  const message = stderr.trim();
  return stdout === "" && ([NOT_FOUND, ACCESS_DENIED].includes(message) || WRAPPER_STOPPED.test(message));
}

/** Run one allowlisted command without a shell or inherited agent secrets.
 * A native POSIX child owns a fresh process group: its PGID cannot be reused
 * while any descendant remains. This lets cancellation drain that exact group
 * even when the original tool has already exited. Windows termination targets
 * a wrapper's live PID; its Job Object owns descendants even after launcher exit.
 * `neverStarted` is true only when the client certainly did not run.
 */
function execWithoutShell(execFileImpl, requestedArgv, timeoutMs, requestedEnv, signal) {
  const {argv, env, cwd} = withoutSpacesInAcmeHome(requestedArgv, requestedEnv);
  if (signal?.aborted) {
    return Promise.resolve({exitCode: null, stdout: "", stderr: "", execError: new Error("ACME command cancelled before execution"), neverStarted: true});
  }
  return new Promise((resolve) => {
    let child;
    let killTimer;
    let deadlineTimer;
    let settled = false;
    let stoppedError;
    const native = execFileImpl === childProcess.execFile;
    const group = native && process.platform !== "win32";
    const windowsJob = native && process.platform === "win32";
    const outChunks = [], errChunks = [];

    function terminate(force) {
      if (!child?.pid) return;
      // A detached group's remaining descendants still belong to us after its
      // leader exits. Checking the leader's exitCode here would leak them.
      if (group) {
        try { process.kill(-child.pid, force ? "SIGKILL" : "SIGTERM"); }
        catch (error) { if (error.code !== "ESRCH") throw error; }
        return;
      }
      if (child.exitCode !== null || child.signalCode !== null) return;
      if (native && process.platform === "win32") {
        const result = childProcess.spawnSync("taskkill.exe", ["/PID", String(child.pid), "/T", "/F"], {windowsHide: true, stdio: "ignore", timeout: 5000});
        if (result.error || result.status !== 0) child.kill("SIGKILL");
      } else {
        child.kill(force ? "SIGKILL" : "SIGTERM");
      }
    }

    function finish(error, stdout = "", stderr = "") {
      if (settled) return;
      // taskkill (or a signal handler) can turn our cancellation into exit 1.
      // Preserve the reason we stopped the tree instead of reporting that as
      // an unexplained client failure.
      error = stoppedError || error;
      // A quick leader exit may finish before the escalation timer. Reap its
      // owned group immediately rather than allowing detached hook children.
      if (group && (error || signal?.aborted)) {
        try { terminate(true); } catch {
          // A refused signal can leave the client alive with both pipes open.
          // Report the original stop reason without waiting for close or
          // exposing the system error, which may contain command arguments.
          const reason = stoppedError?.message || "ACME command failed";
          error = new Error(reason + ". The agent could not stop the ACME client. It may still be running.");
          const detail = Buffer.concat([Buffer.from(error.message + "\n"), ...errChunks]).subarray(0, OUTPUT_LIMIT);
          stderr = detail.toString("utf8");
          stdout = Buffer.concat(outChunks).subarray(0, OUTPUT_LIMIT - detail.length).toString("utf8");
        }
      }
      settled = true;
      clearTimeout(killTimer);
      clearTimeout(deadlineTimer);
      signal?.removeEventListener("abort", abort);
      if (error && !child?.pid && !stdout && !stderr) stderr = launchDiagnostic(error, cwd);
      const neverStarted = Boolean(error) && native && (!child?.pid || (windowsJob && !stoppedError && wrapperNeverStartedClient(stdout, stderr)));
      resolve({exitCode: error ? (typeof error.code === "number" ? error.code : null) : 0, stdout, stderr, execError: error || null, neverStarted});
    }

    function abort() {
      if (settled || killTimer) return;
      stoppedError ||= new Error(signal?.aborted ? "ACME execution lease cancelled" : "ACME command timed out");
      try { terminate(false); } catch (error) { finish(error); return; }
      killTimer = setTimeout(() => {
        try { terminate(true); } catch (error) { finish(error); }
      }, 2000);
    }

    try {
      if (group || windowsJob) {
        // POSIX uses a process group; Windows assigns a suspended child to a
        // kill-on-close Job Object before allowing it to execute.
        child = windowsJob
          ? childProcess.spawn(require("node:path").join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", require("node:path").join(__dirname, "windows-command.ps1")], {windowsHide: true, env, cwd, stdio: ["pipe", "pipe", "pipe"]})
          : childProcess.spawn(argv[0], argv.slice(1), {detached: true, windowsHide: true, env, cwd, stdio: ["ignore", "pipe", "pipe"]});
        if (windowsJob) {
          child.stdin.on("error", () => {}); // Spawn/close handlers report wrapper failure.
          // One framed request avoids waiting for Windows pipe EOF before startup.
          child.stdin.end(JSON.stringify({executable: argv[0], arguments: argv.slice(1)}) + "\n");
        }
        let bytes = 0;
        const collect = target => chunk => {
          if (settled) return;
          bytes += chunk.length;
          if (bytes > OUTPUT_LIMIT) { stoppedError ||= new Error("ACME command output exceeded its bound"); abort(); }
          else target.push(chunk);
        };
        child.stdout.on("data", collect(outChunks));
        child.stderr.on("data", collect(errChunks));
        child.once("error", error => finish(error));
        child.once("close", (code, killedSignal) => {
          const error = code === 0 ? null : Object.assign(new Error("ACME command exited unsuccessfully"), {code, signal: killedSignal});
          // Callers report only the exit code and this output, and a client the
          // kernel kills for memory leaves neither.
          const killed = killedSignal === "SIGKILL" && !stoppedError ? KILLED_OUTSIDE : "";
          const diagnostic = [killed, Buffer.concat(errChunks).toString("utf8")].filter(Boolean).join("\n");
          finish(error, Buffer.concat(outChunks).toString("utf8"), diagnostic);
        });
      } else {
        child = execFileImpl(argv[0], argv.slice(1), {
          timeout: native ? 0 : timeoutMs,
          windowsHide: true,
          maxBuffer: OUTPUT_LIMIT,
          env,
          cwd,
        }, finish);
      }
      if (!settled) {
        if (native) deadlineTimer = setTimeout(abort, timeoutMs);
        if (signal) {
          signal.addEventListener("abort", abort, {once: true});
          if (signal.aborted) abort();
        }
      }
    } catch (error) { finish(error); }
  });
}
module.exports = {execWithoutShell};
