"use strict";
const { failure } = require("../material-store");
const { filterRuntimeQualifiedCapabilities } = require("../capabilities");

const CONNECTOR = "windows-material-store-only-v1";
const TARGET_FIELDS = new Set(["type", "reference", "store"]);
const BROAD_ACCOUNT_SIDS = new Set(["S-1-1-0", "S-1-5-11", "S-1-5-32-545"]);

function validateStoreOnlyBinding(intent, binding, policyEngine) {
  const { target, serviceAccountSids } = binding;
  if (
    !filterRuntimeQualifiedCapabilities([CONNECTOR]).length ||
    intent.connector !== CONNECTOR || binding.connector !== CONNECTOR ||
    target?.type !== "windows-cert-store" || target.reference !== intent.bindingId || target.store !== "My" ||
    Object.keys(target).some((field) => !TARGET_FIELDS.has(field)) ||
    !Array.isArray(serviceAccountSids) || serviceAccountSids.length > 16 ||
    serviceAccountSids.some((sid) => typeof sid !== "string" || !/^S-1-(?:\d+-){1,14}\d+$/.test(sid) || BROAD_ACCOUNT_SIDS.has(sid)) ||
    !policyEngine?.checkTargetScope(intent.bindingId)?.allowed ||
    binding.verificationPolicy !== "installed" || intent.verificationPolicy !== "installed" ||
    (binding.probes !== undefined && (!Array.isArray(binding.probes) || binding.probes.length !== 0)) ||
    binding.reloadService !== undefined || binding.reloadCommandRefs !== undefined ||
    intent.preparationOnly === true || intent.activationPolicy?.independentStaging === true ||
    (intent.activationPolicy && intent.activationPolicy.method !== "none")
  ) {
    throw failure("material_windows_policy_denied");
  }
}

module.exports = { CONNECTOR, validateStoreOnlyBinding };
