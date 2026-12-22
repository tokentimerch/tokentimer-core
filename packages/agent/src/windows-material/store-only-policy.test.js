"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { CONNECTOR, validateStoreOnlyBinding } = require("./store-only-policy");
const storePlatform = require("../capabilities/store-platform");

const intent = {
  bindingId: "id",
  connector: CONNECTOR,
  verificationPolicy: "installed",
  activationPolicy: { method: "none", independentStaging: false },
};
const binding = {
  connector: CONNECTOR,
  target: { type: "windows-cert-store", reference: "id", store: "My" },
  verificationPolicy: "installed",
  probes: [],
  serviceAccountSids: ["S-1-5-19"],
};
const policy = { checkTargetScope: (id) => ({ allowed: id === "id" }) };

test("Store-only admission requires a native Windows AMD64 runtime", (t) => {
  t.mock.method(storePlatform, "isNativeWindowsAmd64", () => false);
  assert.throws(() => validateStoreOnlyBinding(intent, binding, policy), { code: "material_windows_policy_denied" });
});

test("Store-only admission is limited to in-scope installation and explicit service accounts", (t) => {
  t.mock.method(storePlatform, "isNativeWindowsAmd64", () => true);
  assert.doesNotThrow(() => validateStoreOnlyBinding(intent, binding, policy));
  const denied = { code: "material_windows_policy_denied" };
  assert.throws(() => validateStoreOnlyBinding(intent, binding, { checkTargetScope: () => ({ allowed: false }) }), denied);
  assert.throws(() => validateStoreOnlyBinding(intent, { ...binding, serviceAccountSids: ["S-1-1-0"] }, policy), denied);
  assert.throws(() => validateStoreOnlyBinding(intent, { ...binding, target: { ...binding.target, binding: "site" } }, policy), denied);
  assert.throws(() => validateStoreOnlyBinding({ ...intent, activationPolicy: { method: "none", independentStaging: true } }, binding, policy), denied);
});
