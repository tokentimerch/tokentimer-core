"use strict";

const assert = require("node:assert/strict");
const http = require("node:http");
const { once } = require("node:events");
const { test } = require("node:test");
const { beforeAbort } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

test("reproduction: aborting the wait cannot prevent a received POST from committing later", { timeout: 5000 }, async t => {
  const received = Promise.withResolvers();
  const release = Promise.withResolvers();
  const committed = Promise.withResolvers();
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", async () => {
      received.resolve();
      await release.promise;
      committed.resolve();
      res.end("committed");
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => { release.resolve(); server.closeAllConnections(); server.close(); });
  const abort = new AbortController();
  const waiting = beforeAbort(abort.signal, () => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port: server.address().port, method: "POST" }, res => {
      res.resume();
      res.on("end", resolve);
    });
    req.on("error", reject);
    req.end("local test");
  }));
  await received.promise;
  const loss = new Error("lease lost");
  abort.abort(loss);
  await assert.rejects(waiting, error => error === loss);
  release.resolve();
  await committed.promise;
});
