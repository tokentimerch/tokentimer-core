"use strict";

const { Agent } = require("node:http");
const axios = require("axios");
const { logger } = require("../utils/logger");

const MAX_ACTIVE = 5;
const MAX_PENDING = 100;

function createAutoSyncDispatcher({ address, family, port }, db) {
  // Use the bound local server so the worker credential stays inside the API.
  const host = address === "0.0.0.0" ? "127.0.0.1" : address === "::" ? "::1" : address;
  const apiUrl = family === "IPv6" ? `http://[${host}]:${port}` : `http://${host}:${port}`;
  const http = axios.create({ proxy: false, maxRedirects: 0, httpAgent: new Agent() });
  const pending = new Map();
  const active = new Set();

  function dispatch(target) {
    const key = target.configId;
    // PostgreSQL still holds the request when this replica's queue is full.
    if (!pending.has(key) && pending.size >= MAX_PENDING) return;
    pending.set(key, target);
    drain();
  }

  function drain() {
    for (const [key, target] of pending) {
      if (active.size >= MAX_ACTIVE) break;
      if (active.has(key)) continue;
      pending.delete(key);
      active.add(key);
      setImmediate(async () => {
        try {
          const { runRequestedAutoSync } = await import("../../worker/src/auto-sync-worker.js");
          if (await runRequestedAutoSync(target, { db, apiUrl, http })) {
            // A click during the run can leave one coalesced follow-up.
            dispatch(target);
          }
        } catch (_error) {
          logger.warn("Background auto-sync stopped", target);
        } finally {
          active.delete(key);
          drain();
        }
      });
    }
  }

  return dispatch;
}

module.exports = { createAutoSyncDispatcher };
