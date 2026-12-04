"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { requireAcmeControllerWorker } = require("../infra/certops-adcs/run-store-acme-retention-controller.cjs");

test("ACME listener startup requires the measured original worker and controller leaf", () => {
  const mediaSource = "a".repeat(40), leaf = "b".repeat(64);
  const controller = { sourceCommit: mediaSource, apiContainerId: "c".repeat(64), apiImageId: "sha256:" + "d".repeat(64) };
  const prepared = { mediaSource, controllerTlsCertificateSha256: leaf, controller };
  assert.deepEqual(requireAcmeControllerWorker({ prepared }, leaf), {
    apiContainerId: controller.apiContainerId, apiImageId: controller.apiImageId,
  });
  assert.throws(() => requireAcmeControllerWorker({ prepared: { ...prepared, controller: undefined } }, leaf), /approved preparation/);
  assert.throws(() => requireAcmeControllerWorker({ prepared: { ...prepared,
    controller: { ...controller, sourceCommit: "e".repeat(40) } } }, leaf), /approved preparation/);
  assert.throws(() => requireAcmeControllerWorker({ prepared }, "f".repeat(64)), /certificate differs/);
});
