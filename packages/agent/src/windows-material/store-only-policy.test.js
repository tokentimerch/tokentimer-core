"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { CONNECTOR, validateStoreOnlyBinding } = require("./store-only-policy");
const { filterRuntimeQualifiedCapabilities } = require("../capabilities");
test("unqualified Store-only connector stays closed even with a matching signed intent", () => {
  assert.deepEqual(filterRuntimeQualifiedCapabilities([CONNECTOR]), []);
  const intent = { bindingId:"id", connector:CONNECTOR, verificationPolicy:"installed" };
  const binding = {connector:CONNECTOR, target:{type:"windows-cert-store",reference:"id",store:"My"},verificationPolicy:"installed",probes:[]};
  assert.throws(() => validateStoreOnlyBinding(intent,binding), {code:"material_windows_policy_denied"});
});
