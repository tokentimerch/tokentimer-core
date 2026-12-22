"use strict";

/**
 * Capability readiness for one workspace. Core registers six capabilities
 * below; an edition or a later feature adds its own with
 * registerReadinessCapability. See docs/CAPABILITY_READINESS.md.
 */

const { logger } = require("../../utils/logger");
const { countRenewalCoverage } = require("../certops/renewalCoverage");
const {
  CAPABILITY_ID,
  READINESS_CONTRACT_VERSION,
  presentCapability,
  presentUnavailable,
  registerReadinessReason,
} = require("./contract");
const providers = require("./providers");

const capabilities = new Map();

/**
 * @param {object} definition
 * @param {string} definition.id stable id, never renamed
 * @param {string} definition.title
 * @param {string[]} definition.requires onboarding capability ids. The
 *   capability is unavailable only when every one of them is known to be
 *   unsupported, not entitled or switched off.
 * @param {(ctx: object) => Promise<{checks: object[], counts?: object}>} load
 *   reads stored facts only. It must return at least one check.
 */
function registerReadinessCapability(definition, load) {
  if (!CAPABILITY_ID.test(String(definition?.id))) {
    throw new Error("readiness capability id must match [a-z][a-z0-9_]{0,63}");
  }
  if (capabilities.has(definition.id)) {
    throw new Error(`readiness capability "${definition.id}" is already registered`);
  }
  if (typeof definition.title !== "string" || !definition.title) {
    throw new Error("readiness capability title required");
  }
  if (!Array.isArray(definition.requires)) {
    throw new Error("readiness capability requires must be an array");
  }
  if (typeof load !== "function") throw new Error("readiness capability loader required");
  capabilities.set(definition.id, { definition: Object.freeze({ ...definition }), load });
}

const CERTOPS = ["certops.core"];
registerReadinessCapability(
  { id: "asset_import", title: "Asset import", requires: ["assets.file_import"] },
  providers.loadAssetImport,
);
registerReadinessCapability(
  { id: "auto_sync", title: "Auto-sync", requires: ["autosync.github", "autosync.gitlab"] },
  providers.loadAutoSync,
);
registerReadinessCapability({ id: "agents", title: "Agents", requires: CERTOPS }, providers.loadAgents);
registerReadinessCapability({ id: "issuers", title: "Issuers", requires: CERTOPS }, providers.loadIssuers);
registerReadinessCapability({ id: "renewals", title: "Renewals", requires: CERTOPS }, providers.loadRenewals);
registerReadinessCapability(
  { id: "alert_channels", title: "Alert channels", requires: ["alerts.contact_groups"] },
  providers.loadAlertChannels,
);

const UNAVAILABLE = Object.freeze({
  supported: { code: "not_in_edition", summary: "Not available in this edition." },
  entitled: { code: "not_entitled", summary: "Not included in the current plan or license." },
  configured: { code: "disabled_on_deployment", summary: "Turned off for this deployment." },
});

/** A fact that could not be read is unknown, never proof of absence. */
function unavailableReason(definition, editionCapabilities) {
  const required = definition.requires
    .map((id) => editionCapabilities.find((capability) => capability.id === id))
    .filter(Boolean);
  if (required.length === 0) return null;
  for (const fact of ["supported", "entitled", "configured"]) {
    if (required.every((capability) => capability[fact] === false)) return UNAVAILABLE[fact];
  }
  return null;
}

/**
 * @param {object} input
 * @param {object[]} input.editionCapabilities evaluated onboarding capabilities
 * @param {{workspaceRole: string|null, isSystemAdmin: boolean}} input.viewer
 * @param {("email"|"webhooks"|"whatsapp")[]} [input.channelsNotInPlan] channels
 *   the edition's plan never sends through, even when they are configured
 */
async function fetchCapabilityReadiness({
  db,
  workspaceId,
  viewer,
  editionCapabilities = [],
  channelsNotInPlan = [],
  env = process.env,
  now = Date.now(),
}) {
  let isComplete = true;
  const autoSync = capabilities.get("auto_sync").definition;
  const autoSyncSupported = unavailableReason(autoSync, editionCapabilities) !== UNAVAILABLE.supported;
  const ctx = Object.freeze({ db, workspaceId, env, now, autoSyncSupported, channelsNotInPlan });
  const items = await Promise.all(
    [...capabilities.values()].map(async ({ definition, load }) => {
      const reason = unavailableReason(definition, editionCapabilities);
      if (reason) return presentUnavailable({ definition, reason });
      try {
        const { checks, counts } = await load(ctx);
        return presentCapability({ definition, checks, counts, viewer, now });
      } catch (error) {
        // One unreadable source must not hide the others, and must not read as
        // a failure of the capability either.
        isComplete = false;
        logger.error("Readiness check failed", {
          capability: definition.id,
          workspaceId,
          error: error.message,
        });
        return presentCapability({
          definition,
          checks: [{ codes: { unverified: "check_unavailable" } }],
          counts: { total: 0, ready: 0 },
          viewer,
          now,
        });
      }
    }),
  );
  const certops = editionCapabilities.find((capability) => capability.id === "certops.core");
  let coverage = null;
  if (!unavailableReason({ requires: CERTOPS }, certops ? [certops] : [])) {
    try {
      coverage = await countRenewalCoverage({ db, workspaceId });
    } catch (error) {
      isComplete = false;
      logger.error("Renewal coverage count failed", { workspaceId, error: error.message });
    }
  }
  return {
    contractVersion: READINESS_CONTRACT_VERSION,
    capabilities: items,
    coverage,
    generatedAt: new Date(now).toISOString(),
    isComplete,
  };
}

module.exports = {
  fetchCapabilityReadiness,
  registerReadinessCapability,
  registerReadinessReason,
  _test: { capabilities, unavailableReason },
};
