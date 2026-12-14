"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { beforeAbort } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

test("reproduction: a cleanup wait deadline leaves its reader in flight", async () => {
  const action = new AbortController();
  const cleanup = new AbortController();
  const release = Promise.withResolvers();
  let finished = false;
  const reader = release.promise.then(() => { finished = true; });
  const initial = beforeAbort(action.signal, () => reader);
  action.abort(new Error("observation lost"));
  await assert.rejects(initial, /observation lost/);
  const draining = beforeAbort(cleanup.signal, () => reader);
  cleanup.abort(new Error("cleanup deadline"));
  await assert.rejects(draining, /cleanup deadline/);
  assert.equal(finished, false);
  release.resolve();
  await reader;
  assert.equal(finished, true);
});
