"use strict";
// Temporary branch only: bounded diagnostics of a disposable fixture.
const fs = require("node:fs"), path = require("node:path"), util = require("node:util");
const out = path.join(__dirname, "../../../qualification-results/debug-diagnostic.txt");
const clean = value => String(value).replace(/tt[a-z]*_[A-Za-z0-9_-]{8,}/g, "[token]").replace(/-----BEGIN [^-]*PRIVATE KEY[\s\S]*?-----END [^-]*-----/g, "[key]").replace(/[A-Za-z0-9+/=]{200,}/g, "[data]");
function note(text) { fs.mkdirSync(path.dirname(out), { recursive: true }); fs.appendFileSync(out, `${new Date().toISOString()} ${clean(text)}\n`); }
async function failure(where, error, { pool, workspaceId, configDir } = {}) {
  const flat = [], walk = e => { if (!e || flat.length > 8) return; flat.push(e); for (const x of e.errors || []) walk(x); if (e.cause) walk(e.cause); }; walk(error);
  for (const e of flat) note(`FAILURE ${where}: ${util.inspect(e, { depth: 1 }).slice(0, 2500)}`);
  try {
    const jobs = (await pool.query("SELECT id,operation,source,mode,status,attempt_count,error_message,created_at,completed_at FROM certificate_jobs WHERE workspace_id=$1 ORDER BY created_at DESC LIMIT 6", [workspaceId])).rows;
    for (const job of jobs) note(`JOB ${JSON.stringify(job).slice(0, 1500)}`);
    if (jobs[0]) {
      for (const row of (await pool.query("SELECT seq,message FROM certops_agent_job_log WHERE workspace_id=$1 AND job_id=$2 ORDER BY seq DESC LIMIT 60", [workspaceId, jobs[0].id])).rows.reverse()) note(`LOG ${row.seq} ${String(row.message).slice(0, 600)}`);
      for (const row of (await pool.query("SELECT evidence_type,metadata FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2", [workspaceId, jobs[0].id])).rows) note(`EVIDENCE ${row.evidence_type} ${JSON.stringify(row.metadata).slice(0, 800)}`);
    }
  } catch (e) { note(`QUERY ${e.message}`); }
  try { note(`HOST LOG\n${fs.readFileSync(path.join(configDir, "host.log"), "utf8").slice(-6000)}`); } catch (e) { note(`HOST LOG ${e.message}`); }
}
function traceFetch() {
  const native = globalThis.fetch; let last = performance.now(), tick = performance.now(), blocked = 0;
  setInterval(() => { const now = performance.now(); blocked = Math.max(blocked, now - tick); tick = now; }, 100).unref();
  globalThis.fetch = async (url, options) => {
    const idle = Math.round(performance.now() - last), pending = Math.round(performance.now() - tick), before = Math.round(blocked); blocked = 0;
    try { return await native(url, options); } catch (error) {
      note(`FETCH ${options?.method || "GET"} ${new URL(url).pathname} ${error.cause?.code || error.message} idle=${idle}ms blockedNow=${pending}ms blockedBefore=${before}ms at ${new Error().stack.split("\n").slice(2, 5).join(" | ")}`);
      if (error.cause?.code !== "ECONNRESET") throw error;
      return await native(url, options);
    } finally { last = performance.now(); }
  };
}
module.exports = { note, failure, traceFetch };
