/**
 * Starts the auto-sync runs that users request with "Sync now".
 *
 * The API records a request on the configuration and sends a PostgreSQL
 * notification in the same statement. This listener claims the request as soon
 * as that statement commits and hands it to the same executor as scheduled
 * runs, so it never waits for the auto-sync schedule.
 *
 * Notifications only wake the listener up: the request itself is the durable
 * pending_manual_run flag. The sweep covers notifications missed while
 * reconnecting or lost behind a transaction pooler. If no listener is running,
 * the next scheduled pass claims the request.
 */

import fs from "node:fs";

import { pool } from "./db.js";
import { isNodeEntrypoint } from "./is-node-entrypoint.js";
import { logger } from "./logger.js";
import { pushMetrics } from "./metrics.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import {
  AUTO_SYNC_REQUEST_CHANNEL,
  claimDueAutoSyncRuns,
} from "./shared/autoSyncRuns.js";

const MAX_CONCURRENT_RUNS = 5;
const SWEEP_INTERVAL_MS = 10_000;
const RECONNECT_DELAY_MS = 5_000;
const SHUTDOWN_TIMEOUT_MS = 30_000;
// The readiness probe of the Helm Deployment checks that this file exists.
const READY_FILE = "/tmp/auto-sync-requests-ready";

// A refused PostgreSQL connection can carry a code and an empty message.
const errorText = (error) => error?.message || error?.code;

async function executeWithWorker(config) {
  const { executeAutoSyncRuns } = await import("./auto-sync-worker.js");
  return executeAutoSyncRuns([config]);
}

export function startAutoSyncRequestListener({
  metricsJob = "auto-sync",
  connect = () => pool.connect(),
  claim = (limit) => claimDueAutoSyncRuns(limit, { manualOnly: true }),
  execute = executeWithWorker,
  push = pushMetrics,
  log = logger,
  onReady = () => {},
  maxConcurrentRuns = MAX_CONCURRENT_RUNS,
  sweepIntervalMs = SWEEP_INTERVAL_MS,
  reconnectDelayMs = RECONNECT_DELAY_MS,
} = {}) {
  const activeRuns = new Set();
  let connection = null;
  let reconnectTimer = null;
  let stopping = false;
  let claiming = null;
  let claimAgain = false;

  function startRun(config) {
    const run = (async () => {
      try {
        const results = await execute(config);
        for (const result of results || []) {
          if (result.status === "rejected") throw result.reason;
        }
      } catch (error) {
        // A run without a recorded result keeps its lease until it expires; the
        // scheduled pass then supersedes it, as for an interrupted scheduled run.
        log.error("Requested auto-sync run stopped unexpectedly", {
          runId: config.runId,
          workspace_id: config.workspace_id,
          provider: config.provider,
          error: errorText(error),
        });
      }
      await push(metricsJob).catch((error) =>
        log.warn("Failed to push metrics", { error: errorText(error) }),
      );
    })().finally(() => {
      activeRuns.delete(run);
      requestClaim();
    });
    activeRuns.add(run);
  }

  async function claimRequests() {
    do {
      claimAgain = false;
      const capacity = maxConcurrentRuns - activeRuns.size;
      if (stopping || capacity <= 0) return;
      try {
        for (const config of await claim(capacity)) startRun(config);
      } catch (error) {
        log.error("Could not claim requested auto-sync runs", {
          error: errorText(error),
        });
      }
    } while (claimAgain);
  }

  // One claim at a time; a wake-up received meanwhile triggers another pass.
  function requestClaim() {
    if (stopping) return;
    if (claiming) {
      claimAgain = true;
      return;
    }
    claiming = claimRequests().finally(() => {
      claiming = null;
      if (claimAgain) requestClaim();
    });
  }

  function scheduleReconnect() {
    if (stopping || reconnectTimer) return;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      void listen();
    }, reconnectDelayMs);
  }

  function dropConnection(current, error) {
    if (connection !== current) return;
    connection = null;
    onReady(false);
    current.client.release(true);
    if (stopping) return;
    log.warn("Auto-sync request listener disconnected", {
      error: errorText(error),
    });
    scheduleReconnect();
  }

  async function listen() {
    let current;
    try {
      const client = await connect();
      if (stopping) {
        client.release();
        return;
      }
      current = { client, checking: false };
      connection = current;
      client.on("notification", requestClaim);
      client.on("error", (error) => dropConnection(current, error));
      client.on("end", () => dropConnection(current));
      await client.query(`LISTEN ${AUTO_SYNC_REQUEST_CHANNEL}`);
      onReady(true);
      log.info("Auto-sync request listener ready");
      requestClaim();
    } catch (error) {
      if (current) {
        dropConnection(current, error);
        return;
      }
      log.warn("Auto-sync request listener could not connect", {
        error: errorText(error),
      });
      scheduleReconnect();
    }
  }

  // A check still pending at the next sweep means the connection is dead.
  function checkConnection() {
    const current = connection;
    if (!current) return;
    if (current.checking) {
      dropConnection(current, new Error("Connection check timed out"));
      return;
    }
    current.checking = true;
    current.client.query("SELECT 1").then(
      () => {
        current.checking = false;
      },
      (error) => dropConnection(current, error),
    );
  }

  const sweepTimer = setInterval(() => {
    checkConnection();
    requestClaim();
  }, sweepIntervalMs);
  const ready = listen();

  async function stop({ timeoutMs = SHUTDOWN_TIMEOUT_MS } = {}) {
    if (stopping) return;
    stopping = true;
    clearInterval(sweepTimer);
    clearTimeout(reconnectTimer);
    if (connection) dropConnection(connection);
    await claiming;
    let timeout;
    await Promise.race([
      Promise.allSettled([...activeRuns]),
      new Promise((resolve) => {
        timeout = setTimeout(resolve, timeoutMs);
      }),
    ]);
    clearTimeout(timeout);
    if (activeRuns.size > 0) {
      log.warn("Auto-sync request listener stopped with unfinished runs", {
        activeRuns: activeRuns.size,
      });
    }
  }

  return { ready, stop, activeRuns };
}

// Standalone entry point for deployments without a long-running worker.
if (isNodeEntrypoint(import.meta.url)) {
  warnIfNodeUseEnvProxyUnsupported();
  const setReady = (ready) => {
    try {
      if (ready) fs.writeFileSync(READY_FILE, "");
      else fs.rmSync(READY_FILE, { force: true });
    } catch (error) {
      // Requested runs must start even if the probe cannot see it.
      logger.warn("Could not update the readiness file", {
        error: errorText(error),
      });
    }
  };
  // A restarted container keeps the files of the previous one.
  setReady(false);
  const listener = startAutoSyncRequestListener({
    metricsJob: "auto-sync-requests",
    onReady: setReady,
  });
  const shutdown = async (signal) => {
    logger.info("Auto-sync request listener stopping", { signal });
    await listener.stop();
    await pool.end().catch(() => {});
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
}
