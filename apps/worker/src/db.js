import pg from "pg";
import fs from "fs";
import { workerErrorCode } from "./worker-error-code.js";
import { createRequire } from "module";
import { recordConnectionFailure } from "./failure-metadata.js";

const require = createRequire(import.meta.url);
try {
  const { loadRootEnv } = require("../../../scripts/load-root-env.js");
  loadRootEnv();
} catch {
  // Docker images do not include repo-level helper scripts; Compose provides env directly.
}

const { Pool } = pg;

const caPath = process.env.PGSSLROOTCERT;
const sslMode = process.env.DB_SSL;
const hasCA = Boolean(caPath);
const isProduction = process.env.NODE_ENV === "production";

// SSL semantics:
//   verify (or a CA provided)  -> encrypted + server identity verified
//   require                    -> encrypted; identity verified in production
//                                 unless DB_SSL=require-no-verify is set
//   require-no-verify          -> encrypted, identity NOT verified (explicit
//                                 opt-in for controlled environments)
const sslConfig =
  sslMode === "verify" || hasCA
    ? {
        ca: hasCA ? fs.readFileSync(caPath, "utf8") : undefined,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      }
    : sslMode === "require"
      ? { rejectUnauthorized: isProduction, minVersion: "TLSv1.3" }
      : sslMode === "require-no-verify"
        ? { rejectUnauthorized: false, minVersion: "TLSv1.3" }
        : false;

export const pool = new Pool({
  user: process.env.DB_USER || "tokentimer",
  host: process.env.DB_HOST || "localhost",
  database: process.env.DB_NAME || "tokentimer",
  password: process.env.DB_PASSWORD,
  port: parseInt(process.env.DB_PORT || "5432", 10),
  ssl: sslConfig,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
});

async function reportLostConnection(error) {
  // Loaded here because the logger reads settings that loadRootEnv() sets.
  const { logger, withoutWorkerRun } = await import("./logger.js");
  // A pooled connection can outlive its creator and be used by another job.
  withoutWorkerRun(() => {
    logger.warn("PostgreSQL connection lost", {
      code: workerErrorCode(error),
    });
  });
}

// PostgreSQL closes every connection when it restarts or fails over. An "error"
// event without a handler would stop the process and all its active runs.
// A query on a lost connection still fails; the pool then opens a new one.
pool.on("connect", (client) => client.on("error", reportLostConnection));
// The pool repeats the event for idle connections, already reported above.
pool.on("error", () => {});

export async function withClient(fn, db = pool) {
  const client = await db.connect().catch((error) => {
    recordConnectionFailure(error);
    throw error;
  });
  try {
    return await fn(client);
  } finally {
    client.release();
  }
}

export async function tryAdvisoryLock(client, key) {
  const hash = Math.abs(hash32(key));
  const res = await client.query("SELECT pg_try_advisory_lock($1)", [hash]);
  return Boolean(res.rows[0]?.pg_try_advisory_lock);
}

export function advisoryUnlock(client, key) {
  const hash = Math.abs(hash32(key));
  return client.query("SELECT pg_advisory_unlock($1)", [hash]).catch(() => {});
}

function hash32(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) {
    h = (h << 5) - h + s.charCodeAt(i);
    h |= 0;
  }
  return h;
}
