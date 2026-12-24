"use strict";
// Temporary branch only: repeats two steps on a disposable machine and notes public facts.
const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");
const { note, failure } = require("./temporary-diagnostic");
const attempt = Number(process.env.TEMPORARY_ATTEMPT || 0);
const DONE = ["succeeded", "failed", "cancelled", "rejected"];
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (error) { return error.code !== "ESRCH"; } };
const processes = (ps, filter) => { try { return JSON.parse(ps(`ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process${filter ? ` -Filter "${filter}"` : ""}|ForEach-Object{@{pid=[int]$_.ProcessId;parent=[int]$_.ParentProcessId;name=$_.Name;at=$(if($_.CreationDate){$_.CreationDate.ToUniversalTime().ToString('o')});cmd=$(if($_.CommandLine){$_.CommandLine.Substring(0,[Math]::Min(170,$_.CommandLine.Length))})}})`)); } catch (error) { return [{ error: error.message.slice(0, 200) }]; } };
let lockDir;
function locks(c) {
  if (!lockDir) {
    const roots = [process.env.SystemRoot + "\\Temp", process.env.SystemRoot + "\\SystemTemp", process.env.RUNNER_TEMP, process.env.TEMP, c.acmeRoot, c.workDir].filter(Boolean);
    lockDir = roots.map((root) => path.join(root, "certops-dns-locks")).filter((dir) => { try { return fs.readdirSync(dir).length > 0; } catch { return false; } })[0];
    if (!lockDir) { const found = c.ps("[string](Get-ChildItem -LiteralPath 'C:\\' -Directory -Recurse -Force -Filter 'certops-dns-locks' -ErrorAction SilentlyContinue|Select-Object -First 1 -ExpandProperty FullName)"); lockDir = found || undefined; }
    note(`LOCKDIR ${lockDir}`);
  }
  if (!lockDir) return [];
  return fs.readdirSync(lockDir).map((name) => { const file = path.join(lockDir, name); let record = {}; try { record = JSON.parse(fs.readFileSync(file, "utf8")); } catch (error) { record = { unread: error.code || "content" }; } return { file, name: name.slice(0, 8), pid: record.pid, unread: record.unread }; });
}
async function create(c) {
  const response = await c.publicSession.request(`/api/v1/workspaces/${c.workspaceId}/certops/jobs`, "POST", {
    operation: "renew", subjectType: "managed_certificate", subjectId: c.certificateId, assignedAgentId: c.agentRowId,
    idempotencyKey: crypto.randomUUID(), payload: { reason: "Owned installed verification rollback qualification" } });
  if (response.status !== 201) throw new Error(`create ${response.status} ${JSON.stringify(response.body).slice(0, 400)}`);
  c.ownedJobs.push(response.body.job.id); return response.body.job.id;
}
const dnsSeen = [];
/** Gives the abandoned lock the number of a live process, then lets the real test run. */
function forceLock(c) {
  checkOption(c);
  const lock = locks(c).find((entry) => Number.isInteger(entry.pid));
  const service = Number(c.ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"));
  const node = processes(c.ps, `ParentProcessId=${service}`).find((entry) => /^node/i.test(entry.name));
  note(`FORCED lock=${lock?.pid} abandoned=${lock ? !alive(lock.pid) : null} new=${node?.pid}`);
  fs.writeFileSync(lock.file, JSON.stringify({ ...JSON.parse(fs.readFileSync(lock.file, "utf8")), pid: node.pid }));
}
/** Runs the lock tests with the Node.js of the installed agent. */
function checkOption(c) {
  const node = c.crash.nodePath;
  try {
    note(`NODE ${node} ${c.run(node, ["--version"]).trim()}`);
    const output = c.run(node, ["--test", "--test-reporter=tap", path.join(__dirname, "../../../packages/agent/src/dns/lockfile.test.js")]);
    note(`LOCK TESTS ${output.split("\n").filter((line) => /^# (pass|fail|skipped)|^not ok/.test(line)).join(" ")}`);
  } catch (error) { note(`LOCK TESTS FAILED ${error.message.slice(0, 1500)}`); }
}
const rowOf = async (c, id) => (await c.pool.query("SELECT status,attempt_count,error_message FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [c.workspaceId, id])).rows[0];
async function repeatCrash(c) {
  checkOption(c); const totals = { rounds: 0, forced: 0, reused: 0, expected: 0, unexpected: 0, skipped: 0, errors: 0 }, manual = attempt % 2 === 1;
  const owned = require("./certops-windows-owned-process");
  note(`MODE ${manual ? "manual start" : "automatic restart"}, two rounds forced`);
  for (let round = 1, end = performance.now() + 25 * 60000; performance.now() < end; round++) {
    const forced = round <= 2, facts = { round, forced }, begun = performance.now(); let step = "arm";
    try {
      c.run("sc.exe", ["failure", "TokenTimerAgent", "reset=", "60", "actions=", manual ? "" : "restart/1000"]);
      c.armDns(); step = "create-first"; const first = await create(c);
      step = "barrier"; const armed = performance.now(); let state;
      for (;;) { if (await c.barrierObserved()) break; state = (await rowOf(c, first)).status; if (DONE.includes(state)) break; if (performance.now() - armed > 120000) throw new Error("no DNS operation"); await wait(200); }
      // The test ACME server reuses an authorization about once in a hundred orders: no DNS operation then.
      if (DONE.includes(state)) { await c.releaseDns(); totals.skipped++; note(`SKIPPED round=${round} ${state}`); continue; }
      facts.held = locks(c).map((lock) => `${lock.name}:${lock.pid ?? lock.unread}`).join(",");
      facts.hook = processes(c.ps, "CommandLine LIKE '%certops-dns-hook%'").filter((entry) => /^node/i.test(entry.name)).map((entry) => entry.pid).join(",");
      const service = Number(c.ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"));
      facts.before = processes(c.ps, `ProcessId=${service} OR ParentProcessId=${service}`).map((entry) => `${entry.name}:${entry.pid}`).join(",");
      step = "kill";
      if (manual) owned.terminateOwnedProcessTree({ identity: owned.captureInstalledAgentIdentity(c.crash), run: c.run });
      else { try { c.run("taskkill.exe", ["/F", "/T", "/PID", String(service)]); } catch (error) { note(`TASKKILL ${error.message.slice(0, 200)}`); } }
      const killedAt = performance.now();
      if (manual) await c.waitUntil(() => /STOPPED/.test(c.run("sc.exe", ["query", "TokenTimerAgent"])), 20000);
      step = "release"; await c.releaseDns();
      step = "reap"; await c.pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()-INTERVAL '1 second' WHERE workspace_id=$1 AND id=$2", [c.workspaceId, first]);
      const client = await c.pool.connect(); try { await c.worker.reapExpiredLeases({ client, offlineAfterMs: 1, hardGraceMs: 0 }); } finally { client.release(); }
      facts.first = (await rowOf(c, first))?.status;
      step = "start"; if (manual) c.run("sc.exe", ["start", "TokenTimerAgent"]);
      await c.waitUntil(() => { const pid = Number(c.ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId")); return pid > 0 && pid !== service; }, 60000);
      await wait(8000);
      const next = Number(c.ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId")), tree = processes(c.ps, `ProcessId=${next} OR ParentProcessId=${next}`);
      facts.after = tree.map((entry) => `${entry.name}:${entry.pid}`).join(",");
      const lock = locks(c).find((entry) => Number.isInteger(entry.pid)); facts.lock = lock?.pid; facts.hookGone = facts.hook.split(",").every((pid) => !alive(Number(pid)));
      if (lock) {
        facts.lockLeft = fs.existsSync(lock.file);
        if (forced && facts.lockLeft) {
          const node = tree.find((entry) => /^node/i.test(entry.name)) || tree[0];
          const record = JSON.parse(fs.readFileSync(lock.file, "utf8")); fs.writeFileSync(lock.file, JSON.stringify({ ...record, pid: node.pid })); lock.pid = node.pid; facts.forced = `${node.name}:${node.pid}`;
        }
        facts.holder = alive(lock.pid) ? processes(c.ps, `ProcessId=${lock.pid}`) : null;
      }
      step = "create-second"; facts.afterKill = Math.round(performance.now() - killedAt); const second = await create(c), started = performance.now(), seen = []; let row;
      step = "second";
      for (;;) {
        row = await rowOf(c, second); const ms = Math.round(performance.now() - started);
        const state = `${row.status}${lock ? ` lock=${fs.existsSync(lock.file)} holder=${alive(lock.pid)}` : ""}`;
        if (seen.at(-1)?.state !== state) {
          const taken = lock && fs.existsSync(lock.file) && /holder=true/.test(state) && seen.filter((entry) => entry.who).length < 4;
          seen.push({ ms, state, ...(taken ? { who: processes(c.ps, `ProcessId=${lock.pid}`) } : {}) });
        }
        if (DONE.includes(row.status) || ms > 400000) break;
        await wait(500);
      }
      facts.ms = Math.round(performance.now() - started); facts.status = row.status; facts.attempts = row.attempt_count; facts.message = String(row.error_message).slice(0, 700);
      facts.ok = row.status === "failed" && /IIS binding deploy failed \(VERIFY_FAILED\).*rolledBack: true/s.test(row.error_message);
      totals.rounds++; if (forced) totals.forced++; else if (facts.holder || seen.some((entry) => /holder=true/.test(entry.state))) { totals.reused++; facts.reused = true; } if (facts.ok) { totals.expected++; facts.message = "expected"; } else totals.unexpected++;
      note(`ROUND ${JSON.stringify(facts).slice(0, 2600)}`);
      if (!facts.ok || facts.holder || facts.reused) { note(`SEEN ${seen.map((entry) => `${entry.ms}ms ${entry.state}${entry.who ? ` WHO ${JSON.stringify(entry.who)}` : ""}`).join(" | ").slice(0, 3500)}`); }
      if (!facts.ok) await failure("second", new Error("unexpected"), c);
      if (row.status === "succeeded") break;
    } catch (error) {
      totals.errors++; note(`DNS ${dnsSeen.slice(-25).join(" | ")}`); note(`BROKEN round=${round} step=${step} after=${Math.round(performance.now() - begun)}ms ${JSON.stringify(facts).slice(0, 1200)}`);
      await failure(step, error, c); break;
    }
  }
  note(`TOTAL ${JSON.stringify(totals)}`);
}
async function repeatWrongLeaf(c, run) {
  const totals = { rounds: 0, passed: 0, slow: 0, failed: 0 }, times = [];
  const snapshot = async (label) => {
    try {
      const job = (await c.pool.query("SELECT id,operation,status,attempt_count,claim_id IS NOT NULL AS claim,created_at,queued_at,updated_at,lease_expires_at,lease_renewed_at,completed_at,left(error_message,300) AS message,NOW() AS now FROM certificate_jobs WHERE workspace_id=$1 ORDER BY created_at DESC LIMIT 3", [c.workspaceId])).rows;
      for (const row of job) note(`${label} JOB ${JSON.stringify(row)}`);
      note(`${label} NONCES ${JSON.stringify((await c.pool.query("SELECT created_at,expires_at,consumed_at FROM certops_consumed_nonces WHERE workspace_id=$1 AND job_id=$2", [c.workspaceId, job[0].id])).rows)}`);
    } catch (error) { note(`${label} QUERY ${error.message}`); }
    try { const agent = (await c.pool.query("SELECT * FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2", [c.workspaceId, c.agentId])).rows[0]; note(`${label} AGENT ${JSON.stringify(Object.fromEntries(Object.entries(agent).filter(([key]) => /status|_at$|version/.test(key))))}`); } catch (error) { note(`${label} AGENT ${error.message}`); }
    note(`${label} SERVICE ${c.powershell("$s=Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\";$s.State+' '+$s.ProcessId+' exit='+$s.ExitCode")}`);
    const all = processes(c.powershell), children = new Set([Number(c.powershell("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"))]);
    for (let i = 0; i < 6; i++) for (const entry of all) if (children.has(entry.parent)) children.add(entry.pid);
    for (const entry of all.filter((value) => children.has(value.pid) || /tokentimer/i.test(value.cmd || ""))) note(`${label} PROCESS ${JSON.stringify(entry)}`);
    try {
      const walk = (dir, depth = 0) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => { const file = path.join(dir, entry.name); if (entry.isDirectory()) return depth < 2 ? walk(file, depth + 1) : []; const stat = fs.statSync(file); return [`${path.relative(c.configDir, file)}:${stat.size}:${stat.mtime.toISOString().slice(11, 23)}`]; });
      note(`${label} FILES ${walk(c.configDir).join(" ").slice(0, 3500)}`);
    } catch (error) { note(`${label} FILES ${error.message}`); }
    try { note(`${label} HOST LOG\n${fs.readFileSync(path.join(c.configDir, "host.log"), "utf8").slice(-5000)}`); } catch (error) { note(`${label} HOST LOG ${error.message}`); }
  };
  for (let round = 1, end = performance.now() + 25 * 60000; performance.now() < end; round++) {
    const begun = performance.now(); let slow = false;
    const waitUntil = async (check) => {
      const started = performance.now();
      for (;;) {
        const value = await check(), ms = Math.round(performance.now() - started);
        if (value) { if (slow) note(`SLOW END round=${round} after=${ms}ms`); return value; }
        if (!slow && ms > 45000) { slow = true; totals.slow++; note(`SLOW round=${round}`); await snapshot("AT45S"); }
        if (ms > 420000) { await snapshot("AT420S"); throw new Error("not finished after 420 s"); }
        await wait(500);
      }
    };
    totals.rounds++;
    try { await run({ ...c, waitUntil }); totals.passed++; times.push(Math.round(performance.now() - begun)); }
    catch (error) { totals.failed++; await failure(`wrong-leaf round=${round}`, error, c); if (totals.failed > 3) break; }
  }
  times.sort((a, b) => a - b);
  note(`TOTAL ${JSON.stringify({ ...totals, p50: times[times.length >> 1], max: times.at(-1) })}`);
}
module.exports = { attempt, dnsSeen, forceLock, repeatCrash, repeatWrongLeaf };
