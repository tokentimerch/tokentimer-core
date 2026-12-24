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
  const lock = locks(c).find((entry) => Number.isInteger(entry.pid));
  const service = Number(c.ps("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId"));
  const node = processes(c.ps, `ParentProcessId=${service}`).find((entry) => /^node/i.test(entry.name));
  note(`FORCED lock=${lock?.pid} abandoned=${lock ? !alive(lock.pid) : null} new=${node?.pid}`);
  fs.writeFileSync(lock.file, JSON.stringify({ ...JSON.parse(fs.readFileSync(lock.file, "utf8")), pid: node.pid }));
}
const rowOf = async (c, id) => (await c.pool.query("SELECT status,attempt_count,error_message FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [c.workspaceId, id])).rows[0];
async function repeatCrash(c) {
  const totals = { rounds: 0, reused: 0, expected: 0, unexpected: 0, errors: 0 }, manual = attempt % 2 === 1, forced = false;
  const owned = require("./certops-windows-owned-process");
  note(`MODE ${manual ? "manual start" : "automatic restart"}${forced ? ", first round forced" : ""}`);
  for (let round = 1, end = performance.now() + 25 * 60000; performance.now() < end; round++) {
    const facts = { round }, begun = performance.now(); let step = "arm";
    try {
      c.run("sc.exe", ["failure", "TokenTimerAgent", "reset=", "60", "actions=", manual ? "" : "restart/1000"]);
      c.armDns(); step = "create-first"; const first = await create(c);
      step = "barrier"; await c.waitUntil(c.barrierObserved, 120000);
      const held = locks(c); facts.lock = held.map((lock) => `${lock.name}:${lock.pid ?? lock.unread}`).join(",");
      const lock = held.find((entry) => Number.isInteger(entry.pid));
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
      if (lock) {
        facts.lockLeft = fs.existsSync(lock.file);
        if (forced && round === 1 && facts.lockLeft) {
          const node = tree.find((entry) => /^node/i.test(entry.name)) || tree[0];
          const record = JSON.parse(fs.readFileSync(lock.file, "utf8")); fs.writeFileSync(lock.file, JSON.stringify({ ...record, pid: node.pid })); lock.pid = node.pid; facts.forced = `${node.name}:${node.pid}`;
        }
        facts.holder = alive(lock.pid) ? processes(c.ps, `ProcessId=${lock.pid}`) : null;
      }
      step = "create-second"; facts.afterKill = Math.round(performance.now() - killedAt); const second = await create(c), started = performance.now(), seen = []; let row;
      step = "second";
      for (;;) {
        row = await rowOf(c, second); const ms = Math.round(performance.now() - started);
        const state = `${row.status}${lock ? ` lock=${fs.existsSync(lock.file) ? (() => { try { return JSON.parse(fs.readFileSync(lock.file, "utf8")).pid; } catch { return "?"; } })() : "none"} holder=${alive(lock.pid)}` : ""}`;
        if (seen.at(-1)?.state !== state) {
          const taken = lock && fs.existsSync(lock.file) && /holder=true/.test(state) && seen.filter((entry) => entry.who).length < 4;
          seen.push({ ms, state, ...(taken ? { who: processes(c.ps, `ProcessId=${lock.pid}`) } : {}) });
        }
        if (DONE.includes(row.status) || ms > 400000) break;
        await wait(500);
      }
      facts.ms = Math.round(performance.now() - started); facts.status = row.status; facts.attempts = row.attempt_count; facts.message = String(row.error_message).slice(0, 700);
      facts.ok = row.status === "failed" && /IIS binding deploy failed \(VERIFY_FAILED\).*rolledBack: true/s.test(row.error_message);
      totals.rounds++; if (facts.holder) totals.reused++; if (facts.ok) { totals.expected++; if (!facts.holder) facts.message = "expected"; } else totals.unexpected++;
      note(`ROUND ${JSON.stringify(facts).slice(0, 2600)}`);
      if (!facts.ok || facts.holder) { note(`SEEN ${seen.map((entry) => `${entry.ms}ms ${entry.state}${entry.who ? ` WHO ${JSON.stringify(entry.who)}` : ""}`).join(" | ").slice(0, 3500)}`); }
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
async function repeatLostClaim(c, run) {
  const trace = require("./temporary-trace"), drain = attempt > 12, totals = { drain, rounds: 0, passed: 0, stuck: 0, failed: 0, deadClaims: 0, deadAfterCreate: 0, dropped: 0, deadForwarded: 0 };
  const worker = await import(require("node:url").pathToFileURL(c.repoWorker).href);
  const ids = () => { try { const service = Number(c.powershell("[string](Get-CimInstance Win32_Service -Filter \"Name='TokenTimerAgent'\").ProcessId")); return processes(c.powershell, `ProcessId=${service} OR ParentProcessId=${service}`).map((entry) => `${entry.name}:${entry.pid}@${entry.at?.slice(11, 23)}`).join(","); } catch (error) { return error.message.slice(0, 100); } };
  note(`MODE drain=${drain}`);
  for (let round = 1, end = performance.now() + 15 * 60000; performance.now() < end; round++) {
    if (round > 1) {
      // The first pass meets an agent that has been polling for minutes: wait for the same state.
      const from = trace.entries.length, limit = performance.now() + 60000;
      while (trace.entries.slice(from).filter((entry) => /claim$/.test(entry.url) && entry.delivered).length < 2 && performance.now() < limit) await wait(100);
      await wait(Math.random() * 2000);
    }
    const marks = {}, before = ids(); await wait(2000 + Math.random() * 2000); const begun = trace.at(); let stuck = false;
    const temporary = { drain, mark: (name) => { marks[name] = trace.at(); } };
    const waitUntil = async (check) => {
      const started = performance.now();
      for (;;) {
        const value = await check(), ms = Math.round(performance.now() - started);
        if (value) return value;
        if (!stuck && ms > 60000) {
          stuck = true; totals.stuck++;
          const row = (await c.pool.query("SELECT id,status,attempt_count,created_at,queued_at,updated_at,lease_expires_at,lease_renewed_at FROM certificate_jobs WHERE workspace_id=$1 ORDER BY created_at DESC LIMIT 1", [c.workspaceId])).rows[0];
          note(`STUCK round=${round} after=${ms}ms marks=${JSON.stringify(marks)} before=${before} after=${ids()} JOB ${JSON.stringify(row)}`);
          for (const entry of trace.entries.filter((value) => value.at >= begun && (/claim$/.test(value.url) || value.readerGone)).slice(0, 25)) note(`STUCK RELAY ${trace.line(entry)}`);
          note(`STUCK GAPS ${trace.gaps.filter((value) => value >= begun).join(" | ")}`);
          try { note(`STUCK HOST LOG\n${fs.readFileSync(path.join(c.configDir, "host.log"), "utf8").slice(-3500)}`); } catch (error) { note(`HOST LOG ${error.message}`); }
          await c.pool.query("UPDATE certificate_jobs SET lease_expires_at=NOW()-INTERVAL '1 second' WHERE id=$1", [row.id]);
          const client = await c.pool.connect(); try { await worker.reapExpiredLeases({ client, offlineAfterMs: 1, hardGraceMs: 0 }); } finally { client.release(); }
          await c.pool.query("UPDATE certificate_jobs SET queued_at=NOW() WHERE id=$1 AND status='pending'", [row.id]);
          note(`STUCK REQUEUED ${JSON.stringify(await rowOf(c, row.id))}`);
        }
        if (ms > 240000) throw new Error("not finished after 240 s");
        await wait(500);
      }
    };
    totals.rounds++;
    try { await run({ ...c, waitUntil, temporary }); if (!stuck) totals.passed++; }
    catch (error) { totals.failed++; await failure(`round=${round}`, error, c); if (totals.failed > 2) break; }
    const dead = trace.entries.filter((entry) => entry.at >= begun && entry.at >= marks.restart && entry.at <= (marks.created || "99") && /claim$/.test(entry.url) && entry.readerGone);
    totals.deadClaims += dead.length > 0; totals.deadAfterCreate += dead.some((entry) => entry.at >= marks.create);
    totals.dropped += trace.entries.filter((entry) => entry.at >= begun && entry.dropped).length; totals.deadForwarded += dead.filter((entry) => entry.forwarded).length;
    if (round <= 3 || stuck) note(`ROUND ${round} stuck=${stuck} marks=${JSON.stringify(marks)} before=${before} dead=${dead.map(trace.line).join(" | ").slice(0, 900)}`);
    if (round === 1) note(`FIRST PASS stuck=${stuck}`);
  }
  note(`TOTAL ${JSON.stringify(totals)}`);
}
module.exports = { repeatLostClaim, attempt, dnsSeen, forceLock, repeatCrash, repeatWrongLeaf };
