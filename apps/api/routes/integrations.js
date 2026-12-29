const { metricSourceDimensions } = require("../services/autoSyncMetricLabels");
const { logger } = require("../utils/logger");
const { checkIntegrationAddress } = require("../utils/integrationAddressGuard");
const { OUTBOUND_POLICY_DENIED } = require("@tokentimer/config/network");
const { writeAudit } = require("../services/audit");
const { requireAuth } = require("../middleware/auth");
const {
  allowAutomationToken, requireAutomationImportScan, enforceAutomationImportProvenance,
} = require("../middleware/automation-token-auth");
const { integrationAuthAuditMetadata } = require("../services/automationTokens");
const {
  resolveAutoSyncImportContext,
  reconcileAutoSyncRun,
  upsertImportedToken,
  recordAutoSyncImportErrors,
} = require("../services/autoSyncProvenance");
const { getApiLimiter } = require("../middleware/rateLimit");
const {
  generateErrorReference,
  formatIntegrationError,
} = require("../utils/errorReference");
const {
  loadWorkspace,
  requireWorkspaceMembership,
  requireWorkspaceManager,
  requireIntegrationQuota,
} = require("../services/rbac");
const Token = require("../db/models/Token");
const { pool } = require("../db/database");
const {
  interpretContactGroupWrite,
  canonicalLegacyContactGroupId,
} = require("../src/shared/contactGroups");
const { assertContactGroupIds } = require("../src/shared/assertContactGroupIds");

const { scanVault, VAULT_ASSET_CATEGORIES } = require("../services/vaultIntegration");
const {
  isVaultAuthError,
  parseVaultAuthFromBody,
  scrubVaultCredentialBody,
  VAULT_AUTH_USER_MESSAGES,
} = require("../services/vaultAuth");
const { scanGitLab } = require("../services/gitlabIntegration");
const { resolveGitHubApiBase, scanGitHub } = require("../services/githubIntegration");
const { scanAWS, detectAWSRegions } = require("../services/awsIntegration");
const {
  normalizeAwsSweepRegions,
  awsScanPersistRecords,
} = require("../services/awsScanPersist");
const { scanAzure } = require("../services/azureIntegration");
const { scanAzureAD, validateManagedIdentityMode } = require("../services/azureADIntegration");
const { legacyManagedIdentityLocation } = require("../services/entraIdentity");
const {
  KEY_VAULT_SCOPE,
  GRAPH_SCOPE,
  resolveAzureScanAuth,
  scrubAzureSecretsFromBody,
} = require("../services/azureClientCredentials");
const {
  azureKeyVaultUserMessage,
  azureAdUserMessage,
} = require("../services/azureScanUserMessages");
const { scanGCP } = require("../services/gcpIntegration");
const { formatDateYmd } = require("../services/integrationUtils");
const {
  validateFilterRules,
  applyFilterRules,
} = require("../services/importFilterRules");
const {
  validateCleanupRequest,
  cleanupObsoleteTokens,
  isCompleteCleanupScope,
} = require("../services/importCleanup");
const {
  persistScan,
} = require("../services/integrationScans");
const { bindImportItemsToScan, hasNonStringImportIdentity } = require("../services/scanBinding");
const {
  vaultKvNeedsIdentity,
  vaultImportBindingsAreValid,
  vaultKvDeadlineDimensions,
  isVaultKvMetadataDeadline,
  annotateVaultRotationPreview,
} = require("../services/vaultKvMetadata");

const vaultIdentityRequired = "Vault KV paths and fields require a matching scan. Scan again before importing.";

const router = require("express").Router();

function writeIntegrationAudit(req, { metadata, ...event }) {
  return writeAudit({
    ...event,
    workspaceId: req.automationToken?.workspace_id ?? event.workspaceId,
    actorUserId: req.user?.id ?? null,
    subjectUserId: req.user?.id ?? null,
    metadata: { ...metadata, ...integrationAuthAuditMetadata(req) },
  });
}

// Name the setting, so an administrator knows which host list to review.
function integrationHostAllowlistError(setting) {
  return {
    error: `Integration host is not listed in ${setting}.`,
    code: "INTEGRATION_HOST_ALLOWLIST_DENIED",
    setting,
  };
}

function publicScanResult(result) {
  for (const item of result.items || []) {
    delete item.metric_expiration;
    delete item.gitlab_pat_owned_by_principal;
  }
  delete result.cleanupParentIds;
  delete result.gitLabPatCoverage;
  return result;
}

function gitHostingCleanupSubScopes(result) {
  return (result.summary || [])
    // GitHub's PAT note describes an unsupported feature, not a scanned scope.
    .filter(scope => !(scope?.type === "personal_access_tokens" && scope.note && !scope.sourceKind && !scope.error))
    .map(scope => {
      const parents = result.cleanupParentIds?.[scope.sourceKind];
      const dimensions = {};
      const complete = scope.complete === true;
      const patCoverage = scope.sourceKind === "gitlab-pat" ? result.gitLabPatCoverage : null;
      const patCleanupExcluded = complete && scope.sourceKind === "gitlab-pat" &&
        scope.cleanupExcludedByUserPatFilter === true;
      if (Array.isArray(parents)) dimensions.sourceObjectParentIds = parents;
      if (patCoverage) dimensions.gitLabPatCoverage = patCoverage;
      return {
        sourceKind: scope.sourceKind,
        dimensions,
        complete,
        ...(complete && patCoverage ? { gitLabPatCleanupVerified: true } : {}),
        ...(patCleanupExcluded ? { gitLabPatCleanupExcludedByFilter: true } : {}),
        reason: scope.error ? "error" : scope.truncated ? "truncated" : null,
      };
    });
}
router.use((req, _res, next) => {
  req.integrationScanStartedAt = new Date();
  next();
});

function hasBodyField(body, key) {
  return Object.prototype.hasOwnProperty.call(body || {}, key);
}

function interpretImportContactGroups(body) {
  return interpretContactGroupWrite({
    contactGroupIds: body?.contact_group_ids,
    contactGroupId: body?.contact_group_id,
    hasPlural: hasBodyField(body, "contact_group_ids"),
    hasSingular: hasBodyField(body, "contact_group_id"),
  });
}

function invalidContactGroupResponse(res) {
  return res.status(400).json({
    error: "Invalid contact_group_id for workspace",
    code: "VALIDATION_ERROR",
  });
}

// A scheduled sync applies its configured groups to assets it creates only, so
// groups an operator changed later are never overwritten. Groups that no longer
// exist are dropped instead of failing every run.
async function resolveImportMembership(req, workspaceId) {
  const membership = interpretImportContactGroups(req.body || {});
  if (membership.action !== "set") return membership;
  const fromSync = Boolean(req.isWorkerCall && req.body?.auto_sync_run);
  try {
    await assertContactGroupIds(pool, workspaceId, membership.ids);
  } catch (err) {
    if (fromSync && err?.code === "VALIDATION_ERROR") {
      logger.warn("Auto-sync contact groups no longer exist; using the default", {
        workspaceId,
      });
      return { action: "omit" };
    }
    throw err;
  }
  return fromSync ? { ...membership, createOnly: true } : membership;
}

function assignTokenContactGroups(payload, membership, { isCreate }) {
  if (membership.action === "set") {
    if (membership.createOnly && !isCreate) return;
    payload.contact_group_ids = membership.ids;
    payload.contact_group_id = canonicalLegacyContactGroupId(membership.ids);
    return;
  }
  if (isCreate) {
    payload.contact_group_ids = [];
    payload.contact_group_id = null;
  }
}

// Workspace membership and manager/admin role are required for every
// workspace-scoped integration call. Quota is checked separately afterwards
// and is a no-op in core.
const requireIntegrationWorkspaceAccess = [
  loadWorkspace,
  requireWorkspaceMembership,
  requireWorkspaceManager,
];

// Shared post-scan hook (issue #69): applies user-defined include/exclude
// filter rules to the scanned items and attaches matched/excluded counts so
// the UI can show a preview. With no rules, the result passes through as-is.
function applyScanFilterRulesToResult(filterRules, result) {
  if (!result || !Array.isArray(result.items)) return result;
  const { items, matchedCount, excludedCount } = applyFilterRules(
    filterRules,
    result.items,
  );
  result.items = items;
  result.filterSummary = { matchedCount, excludedCount };
  if (result.summary && typeof result.summary === "object") {
    result.summary.filteredOutByRules = excludedCount;
  }
  return result;
}

function validateImportSourceIdentities(req, res, items) {
  if (!items.some(hasNonStringImportIdentity)) return true;
  if (req.automationToken) {
    return enforceAutomationImportProvenance(req, res, {
      itemCount: items.length,
      isBound: (index) => !hasNonStringImportIdentity(items[index]),
    });
  }
  res.status(400).json({ error: "source, sourceKind and sourceObjectId must be strings when provided" });
  return false;
}

// Compact per-item error sample for audit metadata so validation failures
// during import/sync are diagnosable from the audit log (bounded to avoid
// oversized audit rows).
function summarizeImportErrors(errors) {
  return (Array.isArray(errors) ? errors : []).slice(0, 5).map((e) => ({
    item: String(e?.item || "unknown").substring(0, 200),
    error: String(e?.error || "unknown error").substring(0, 300),
  }));
}

// importCleanup.validateCleanupRequest requires `cleanup.scanId` (camelCase).
// Callers have echoed the scan id under other names -- a top-level
// `scan_id` on the request body, or a `scan_id` nested inside the `cleanup`
// object itself -- so this normalizes every accepted shape into
// `cleanup.scanId` in exactly one place, shared by both import routes,
// rather than trusting each call site to get the casing right.
function resolveEffectiveCleanup(cleanup, topLevelScanId) {
  if (!cleanup || cleanup.enabled !== true) return cleanup;
  if (typeof cleanup.scanId === "string" && cleanup.scanId.trim() !== "") {
    return cleanup;
  }
  const nestedScanId =
    typeof cleanup.scan_id === "string" && cleanup.scan_id.trim() !== ""
      ? cleanup.scan_id
      : null;
  const scanId = nestedScanId || topLevelScanId;
  if (!scanId) return cleanup;
  const { scan_id: _unused, ...rest } = cleanup;
  return { ...rest, scanId };
}

// --- Vault integration: scan mounts for inventory/expirations ---
router.post(
  "/api/v1/integrations/vault/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const {
        address,
        include,
        mounts,
        maxItemsPerMount,
        pathPrefix,
        filterRules,
        categories,
      } = req.body || {};
      // Prevent caching of sensitive responses
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!address) {
        return res
          .status(400)
          .json(withQuota({ error: "address is required" }));
      }
      const parsedAuth = parseVaultAuthFromBody(req.body);
      if (parsedAuth.error) {
        return res.status(400).json(withQuota({ error: parsedAuth.error }));
      }
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      if (
        categories !== undefined &&
        categories !== null &&
        (!Array.isArray(categories) ||
          categories.some((c) => !VAULT_ASSET_CATEGORIES.includes(c)))
      ) {
        return res.status(400).json(
          withQuota({
            error: `categories must be an array containing only: ${VAULT_ASSET_CATEGORIES.join(", ")}`,
          }),
        );
      }
      // Basic allowlist for schemes
      try {
        const u = new URL(address);
        if (!/^https?:$/.test(u.protocol))
          return res
            .status(400)
            .json(withQuota({ error: "address must be http(s)" }));
        // Optional SSRF allowlist via env: comma-separated hostnames
        const allow = String(process.env.VAULT_ADDRESS_ALLOWLIST || "").trim();
        if (allow.length > 0) {
          const allowedHosts = allow
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const hostLc = String(u.hostname || "").toLowerCase();
          if (!allowedHosts.includes(hostLc)) {
            return res
              .status(400)
              .json(withQuota(integrationHostAllowlistError("VAULT_ADDRESS_ALLOWLIST")));
          }
        }
        const guard = await checkIntegrationAddress(u, { proxyMode: "fetch" });
        if (!guard.allowed) {
          return res
            .status(guard.code === OUTBOUND_POLICY_DENIED ? 403 : 400)
            .json(withQuota({ error: guard.message, code: guard.code }));
        }
      } catch (e) {
        logger.warn("Vault scan: invalid address URL", { error: e.message });
        return res
          .status(400)
          .json(withQuota({ error: "invalid address URL" }));
      }
      const result = await scanVault({
        address,
        ...parsedAuth.credentials,
        include,
        mounts: Array.isArray(mounts) ? mounts : null,
        maxItemsPerMount:
          Number.isFinite(maxItemsPerMount) && maxItemsPerMount > 0
            ? Math.min(2000, maxItemsPerMount)
            : 250,
        pathPrefix:
          typeof pathPrefix === "string"
            ? pathPrefix.trim().replace(/^\/+|\/+$/g, "")
            : "",
        categories: Array.isArray(categories) ? categories : null,
      });
      applyScanFilterRulesToResult(filterRules, result);
      const hasObjectFilter = Array.isArray(filterRules) && filterRules.length > 0;

      // Persist this scan as the backend-authoritative record of what was
      // covered, so a later import's cleanup request can be driven by
      // scan_id instead of trusting reconstructed client-side scan state.
      // Best-effort: a persistence failure must not block returning scan
      // results to the user, it only means cleanup won't be offered.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId) {
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "vault",
            identityContext: {
              address,
              namespace: parsedAuth.credentials.namespace || undefined,
            },
            createdBy: req.user?.id || null,
            items: result.items.map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: metricSourceDimensions(item, {
                mount: item.mount,
                path: item.path,
                category: item.category,
                ...vaultKvDeadlineDimensions(item),
              }),
            })),
            subScopes: (result.summary || []).map((s) => ({
              sourceKind: s.sourceKind,
              dimensions: s.dimensions || { mount: s.mount },
              complete: s.complete === true,
              ...(s.kvMetadataOnly ? { kvMetadataOnly: true } : {}),
              ...(s.vaultCleanupVerified === true ? { vaultCleanupVerified: true } : {}),
              ...(hasObjectFilter || s.vaultCleanupExcludedByFilter === true
                ? { vaultCleanupExcludedByFilter: true }
                : {}),
              reason: s.error ? "error" : s.truncated ? "truncated" : s.hasErrors ? "read_errors" : s.hasExcludedPaths ? "protected_material_paths" : null,
            })),
          });
          result.scan_id = scan.scanId;
          if (!req.isWorkerCall && (result.kvMetadata || result.items.some(vaultKvNeedsIdentity))) {
            await annotateVaultRotationPreview(pool, workspaceId, scan, result.items, {
              allowUnattributedMatch: !req.automationToken,
            }).catch((error) => {
              logger.warn("Vault preview could not load existing inventory", { error: error.message });
            });
          }
        }
      } catch (scanPersistErr) {
        if (result.items.some(vaultKvNeedsIdentity)) {
          return res.status(409).json({ error: "Could not distinguish Vault KV paths and fields. Check for duplicate records and scan again." });
        }
        logger.warn("Vault scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      for (const scope of result.summary || []) {
        delete scope.vaultCleanupVerified;
        delete scope.vaultCleanupExcludedByFilter;
      }
      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "vault",
              itemsFound: result.items?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed (INTEGRATION_SCAN)", {
          error: _err.message,
          stack: _err.stack,
        });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("Vault scan failed", {
        errorReference: errorRef,
        error: e?.message,
        errorCode: e?.code,
        errorType: e?.name,
        status: e?.status,
        userId: req?.user?.id,
        address: req.body?.address
          ? req.body.address.substring(0, 100)
          : "unknown",
        cause: e?.cause?.message,
        stack: e?.stack?.split("\n")[0], // First line of stack trace
      });

      // Provide more helpful error message to user
      let userMessage = "Vault scan failed";
      const status =
        e?.status ||
        (e?.message?.match(/\s(\d{3})$/)?.[1]
          ? parseInt(e.message.match(/\s(\d{3})$/)[1])
          : null);

      if (e?.code === "INVALID_VAULT_SCAN_OPTION") {
        userMessage = e.message;
      } else if (isVaultAuthError(e)) {
        userMessage =
          VAULT_AUTH_USER_MESSAGES[e.code] ||
          e.message ||
          "Vault authentication failed";
      } else if (e?.code === "ETIMEDOUT" || e?.name === "AbortError") {
        userMessage =
          "Vault connection timeout. Vault server is not responding - check if it is accessible from the server and verify firewall rules allow connections.";
      } else if (e?.code === "ENOTFOUND" || e?.code === "ECONNREFUSED") {
        userMessage =
          "Cannot connect to Vault. Check address and network connectivity. Verify firewall rules allow access to Vault.";
      } else if (
        e?.code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
        e?.code === "SELF_SIGNED_CERT_IN_CHAIN" ||
        e?.code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
        e?.code === "CERT_HAS_EXPIRED" ||
        e?.message?.includes("certificate") ||
        e?.message?.includes("SSL")
      ) {
        userMessage = `SSL certificate verification failed: ${e?.message || e?.code}. If using self-signed certificates, you may need to configure the server to trust your CA. Reference: ${errorRef}`;
      } else if (e?.status === 400 || e?.message?.includes(" 400")) {
        userMessage = `Invalid request: ${e?.message || "Bad Request"}. Check your Vault address format.`;
      } else if (status === 403 || e?.message?.includes(" 403")) {
        userMessage =
          "Vault returned 403 Forbidden. The token or AppRole policy may lack KV/PKI permissions, or a firewall/proxy is blocking the connection. A 403 is not retried as token expiry.";
      } else if (status === 404 || e?.message?.includes(" 404")) {
        userMessage =
          "Vault endpoint not found. Check address and path. Ensure Vault API is accessible at the provided URL.";
      } else if (status === 429 || e?.message?.includes(" 429")) {
        userMessage =
          "Vault rate limit exceeded. Wait a moment and try again with fewer items or slower requests.";
      } else if (
        status === 503 ||
        e?.message?.includes("sealed") ||
        e?.message?.includes(" 503")
      ) {
        userMessage =
          "Vault is sealed or unavailable. Unseal Vault or wait for it to become available.";
      } else if (e?.message?.includes("Invalid Vault address")) {
        userMessage = e.message;
      } else {
        // Unexpected error - provide reference code
        userMessage = formatIntegrationError("Vault", e, errorRef);
      }

      const httpStatus = e?.status || status || 502;
      const payload = { error: userMessage };
      if (e?.code === "VAULT_PROXY_RESPONSE") {
        payload.code = "VAULT_PROXY_RESPONSE";
        payload.error = e.message;
      } else if (httpStatus === 403) payload.code = "VAULT_PERMISSION_DENIED";
      res.status(httpStatus).json(withQuota(payload));
    } finally {
      scrubVaultCredentialBody(req.body);
    }
  },
);

// --- Vault integration: list mounts (KV/PKI) for pre-filtering ---
// Note: This is a lightweight utility endpoint, not counted against scan quota
router.post(
  "/api/v1/integrations/vault/mounts",
  getApiLimiter(),
  requireAuth,
  ...requireIntegrationWorkspaceAccess,
  async (req, res) => {
    try {
      const { address } = req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!address) {
        return res.status(400).json({ error: "address is required" });
      }
      const parsedAuth = parseVaultAuthFromBody(req.body);
      if (parsedAuth.error) {
        return res.status(400).json({ error: parsedAuth.error });
      }
      try {
        const u = new URL(address);
        if (!/^https?:$/.test(u.protocol))
          return res.status(400).json({ error: "address must be http(s)" });
        const allow = String(process.env.VAULT_ADDRESS_ALLOWLIST || "").trim();
        if (allow.length > 0) {
          const allowedHosts = allow
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const hostLc = String(u.hostname || "").toLowerCase();
          if (!allowedHosts.includes(hostLc)) {
            return res.status(400).json(integrationHostAllowlistError("VAULT_ADDRESS_ALLOWLIST"));
          }
        }
        const guard = await checkIntegrationAddress(u, { proxyMode: "fetch" });
        if (!guard.allowed) {
          return res
            .status(guard.code === OUTBOUND_POLICY_DENIED ? 403 : 400)
            .json({ error: guard.message, code: guard.code });
        }
      } catch (e) {
        logger.warn("Vault mounts: invalid address URL", { error: e.message });
        return res.status(400).json({ error: "invalid address URL" });
      }
      const { listMounts } = require("../services/vaultIntegration");
      const mounts = await listMounts({ address, ...parsedAuth.credentials });
      res.json({ mounts });
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json({ error: e.message, code: e.code });
      }
      const errorRef = generateErrorReference();
      logger.error("Vault mounts failed", {
        errorReference: errorRef,
        error: e?.message,
        errorCode: e?.code,
        errorType: e?.name,
        status: e?.status,
        userId: req?.user?.id,
        address: req.body?.address
          ? req.body.address.substring(0, 100)
          : "unknown",
        cause: e?.cause?.message,
      });

      // Provide more helpful error message to user
      let userMessage = "Vault mounts failed";
      const status =
        e?.status ||
        (e?.message?.match(/\s(\d{3})$/)?.[1]
          ? parseInt(e.message.match(/\s(\d{3})$/)[1])
          : null);

      if (isVaultAuthError(e)) {
        userMessage =
          VAULT_AUTH_USER_MESSAGES[e.code] ||
          e.message ||
          "Vault authentication failed";
      } else if (e?.code === "ETIMEDOUT" || e?.name === "AbortError") {
        userMessage =
          "Vault connection timeout. Vault server is not responding - check if it is accessible from the server and verify firewall rules allow connections.";
      } else if (e?.code === "ENOTFOUND" || e?.code === "ECONNREFUSED") {
        userMessage =
          "Cannot connect to Vault. Check address and network connectivity. Verify firewall rules allow access to Vault.";
      } else if (
        e?.code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
        e?.code === "SELF_SIGNED_CERT_IN_CHAIN" ||
        e?.code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
        e?.code === "CERT_HAS_EXPIRED" ||
        e?.message?.includes("certificate") ||
        e?.message?.includes("SSL")
      ) {
        userMessage = `SSL certificate verification failed: ${e?.message || e?.code}. If using self-signed certificates, you may need to configure the server to trust your CA. Reference: ${errorRef}`;
      } else if (status === 403 || e?.message?.includes(" 403")) {
        // 403 could be auth OR network/firewall (some proxies return 403 for blocked connections)
        userMessage =
          "Vault returned 403 Forbidden. The token or AppRole policy may lack permission to list mounts, or a firewall/proxy is blocking the connection. A 403 is not retried as token expiry.";
      } else if (status === 404 || e?.message?.includes(" 404")) {
        userMessage =
          "Vault endpoint not found. Check address and ensure /v1/sys/mounts is accessible.";
      } else {
        userMessage = formatIntegrationError("Vault mounts", e, errorRef);
      }

      const httpStatus = e?.status || status || 502;
      const payload = { error: userMessage };
      if (e?.code === "VAULT_PROXY_RESPONSE") {
        payload.code = "VAULT_PROXY_RESPONSE";
        payload.error = e.message;
      } else if (httpStatus === 403) payload.code = "VAULT_PERMISSION_DENIED";
      res.status(httpStatus).json(payload);
    } finally {
      scrubVaultCredentialBody(req.body);
    }
  },
);

// --- Vault integration: import selected discoveries as tokens ---
// Note: Import is allowed for free users who have performed scans; token limits still apply
router.post(
  "/api/v1/integrations/vault/import",
  getApiLimiter(),
  allowAutomationToken("import"),
  loadWorkspace,
  requireWorkspaceMembership,
  requireAutomationImportScan("vault"),
  async (req, res) => {
    try {
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      const role = req.authz?.workspaceRole;
      if (!role || !["admin", "workspace_manager"].includes(role)) {
        return res.status(403).json({ error: "Forbidden" });
      }
      const workspaceId = req.workspace.id;
      const {
        items,
        default_category,
        default_type,
        filterRules,
        cleanup,
        scan_id: scanId,
      } = req.body || {};
      let membership;
      try {
        membership = await resolveImportMembership(req, workspaceId);
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res);
        }
        throw err;
      }
      const effectiveCleanup = resolveEffectiveCleanup(cleanup, scanId);
      const cleanupError = validateCleanupRequest(effectiveCleanup);
      if (cleanupError) {
        return res.status(400).json({ error: cleanupError });
      }
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError) {
        return res.status(400).json({ error: filterRulesError });
      }
      // A complete scan that legitimately finds zero items is still a real
      // cleanup-driving result (see importCleanup.js), so an empty items
      // array is only rejected when cleanup isn't the reason for the call.
      const cleanupWillRun =
        effectiveCleanup && effectiveCleanup.enabled === true;
      if (!Array.isArray(items) || (items.length === 0 && !cleanupWillRun && !(req.isWorkerCall && req.body?.auto_sync_run))) {
        return res.status(400).json({ error: "items array required" });
      }

      const { items: itemsToImport, excludedCount: filteredOutCount } =
        applyFilterRules(filterRules, items);
      if (!validateImportSourceIdentities(req, res, itemsToImport)) return;

      // Bind each submitted item to the scan that actually discovered it
      // (metadata-only integration_scan_items rows), so provenance comes
      // from what the backend recorded, never from client-echoed fields.
      // Items that don't bind (no scan_id, stale scan_id, or the item
      // wasn't part of that scan) import unattributed, same as before this
      // feature existed -- never a cleanup candidate.
      const bindingPairs = itemsToImport.map((it) => ({
        sourceKind: it?.sourceKind || it?.source || "vault-kv",
        sourceObjectId:
          it?.sourceObjectId ||
          String(it?.location || "").replace(/^vault:/, ""),
      }));
      // Provenance binding must not depend on the cleanup checkbox: the
      // dashboard sends a bare top-level `scan_id` on every scan-backed
      // import, and additionally nests `cleanup.scanId` when cleanup is
      // enabled. Prefer the cleanup-nested id (covers older/other callers
      // that only set it there) and fall back to the top-level id, so an
      // import with cleanup off still gets attributed instead of staying
      // permanently ambiguous once cleanup is turned on later.
      const { scan, resolveForItem } = await bindImportItemsToScan({
        scanId: effectiveCleanup?.scanId || scanId || null,
        workspaceId,
        provider: "vault",
        pairs: bindingPairs,
      });
      if (scan?.vault_kv_rescan_required || !vaultImportBindingsAreValid(scan, itemsToImport, resolveForItem)) {
        const error = scan?.vault_kv_rescan_required || itemsToImport.some(vaultKvNeedsIdentity)
          ? vaultIdentityRequired : "Vault metadata items require a matching completed scan";
        return res.status(409).json({ error });
      }
      if (!enforceAutomationImportProvenance(req, res, {
        itemCount: itemsToImport.length,
        isBound: (index) => Boolean(resolveForItem(index)),
      })) return;
      let autoSyncRun;
      try {
        autoSyncRun = await resolveAutoSyncImportContext(
          req, workspaceId, "vault", effectiveCleanup?.scanId || scanId || null,
        );
      } catch (error) {
        return res.status(409).json({ error: error.message, code: error.code });
      }

      // Reuse core validation constraints for type/category; allow past expiration for imports
      const ALLOWED_TYPES = [
        "ssl_cert",
        "tls_cert",
        "code_signing",
        "client_cert",
        "api_key",
        "secret",
        "password",
        "encryption_key",
        "ssh_key",
        "software_license",
        "service_subscription",
        "domain_registration",
        "other",
        "document",
        "membership",
      ];
      const ALLOWED_CATEGORIES = ["cert", "key_secret", "license", "general"];

      // Enforce per-plan token limits before importing
      // Free: per-workspace limit

      const created = [];
      const updated = [];
      const errors = [];
      const NEVER_EXPIRES_DATE = "2099-12-31"; // Default for tokens without expiration
      for (let itemIndex = 0; itemIndex < itemsToImport.length; itemIndex++) {
        const it = itemsToImport[itemIndex];
        try {
          const name = String(it?.name || "").trim();
          let expiration = it?.expiration || it?.expiresAt || null;
          let hasNoExpiration = false;
          if (expiration) {
            const d = new Date(expiration);
            if (isNaN(d.getTime())) expiration = null;
            else expiration = formatDateYmd(d);
          }
          // If no expiration date, use far-future default (e.g., GitHub SSH keys don't have expiration)
          if (!expiration) {
            expiration = NEVER_EXPIRES_DATE;
            hasNoExpiration = true;
          }
          const category = (
            it?.category ||
            default_category ||
            "general"
          ).toLowerCase();
          const type = (it?.type || default_type || "other").toLowerCase();
          if (!name) throw new Error("missing name");
          if (!ALLOWED_CATEGORIES.includes(category))
            throw new Error("invalid category");
          if (!ALLOWED_TYPES.includes(type)) throw new Error("invalid type");

          // Build notes with source info and expiration warning if needed
          let notes =
            it?.notes ||
            `Imported from ${it?.source || "vault"}:${it?.mount || ""}${it?.path || ""}`;
          if (hasNoExpiration) {
            const sourceInfo = it?.source ? ` (${it.source})` : "";
            notes = `Warning: this ${type} does not have an expiration date${sourceInfo}. Set to "Never expires" by default.\n${notes}`;
          }

          // Build section value (robust split and flatten)
          const normalizeSectionArray = (input, source) => {
            const parts = Array.isArray(input)
              ? input
              : String(input || "").split(",");
            const flat = parts
              .flatMap((p) => (typeof p === "string" ? p.split(",") : [p]))
              .map((s) => (typeof s === "string" ? s.trim() : s))
              .filter(Boolean);

            // Add default sections based on source if not already present
            if (source) {
              if (source.startsWith("gitlab") && !flat.includes("gitlab")) {
                flat.unshift("gitlab");
              } else if (
                source.startsWith("github") &&
                !flat.includes("github")
              ) {
                flat.unshift("github");
              } else if (source.startsWith("aws") && !flat.includes("aws")) {
                flat.unshift("aws");
              } else if (
                source.startsWith("azure") &&
                !flat.includes("azure")
              ) {
                flat.unshift("azure");
              } else if (source.startsWith("gcp") && !flat.includes("gcp")) {
                flat.unshift("gcp");
              } else if (source === "vault" && !flat.includes("vault")) {
                flat.unshift("vault");
              }
            }

            return flat.length > 0 ? [...new Set(flat)] : null;
          };

          const sectionValue = normalizeSectionArray(
            it?.section || (it?.source ? it.source : null),
            it?.source,
          );

          // Build privileges from scopes if available
          const privileges = Array.isArray(it?.scopes)
            ? it.scopes.join(", ").substring(0, 5000)
            : it?.privileges
              ? String(it.privileges).substring(0, 5000)
              : null;

          const tokenPayload = {
            name,
            category,
            type,
            expiration: expiration,
            section: sectionValue,
            domains: Array.isArray(it?.domains) ? it.domains : null,
            location: it?.location || null,
            used_by: it?.used_by || null,
            issuer: it?.issuer || null,
            serial_number: it?.serial_number || null,
            subject: it?.subject || null,
            key_size: it?.key_size || null,
            algorithm: it?.algorithm || null,
            license_type: it?.license_type || null,
            vendor: it?.vendor || null,
            cost: it?.cost === 0 ? 0 : it?.cost || null,
            renewal_url: it?.renewal_url || null,
            renewal_date: it?.renewal_date || null,
            contacts: it?.contacts || null,
            description: it?.description || null,
            notes,
            privileges,
            last_used: it?.last_used_at || it?.last_used || null,
            created_at: it?.created_at || null,
            imported_at: new Date(),
            ...(resolveForItem(itemIndex) || {}),
          };

          // Provenance-aware imports upsert by source identity so
          // re-scanning updates the same row even if name/location changed.
          // Items that didn't bind to a scan (legacy behavior) fall back to
          // the old name+location match -- see the "ambiguous legacy rows"
          // policy in importCleanup.js: we never try to retrofit provenance
          // onto a pre-existing *attributed* row by guessing (that row keeps
          // whatever identity it already has). But if this item DID bind to
          // a scan and no source-identity row exists yet, check for a
          // pre-existing *unattributed* row at the same name+location before
          // creating a new one -- otherwise a token imported once without a
          // scan_id (e.g. a stale client scan_id) can never be adopted by a
          // later scan-bound import (like auto-sync), leaving a permanent
          // duplicate cleanup can never reach.
          let tok;
          const imported = await upsertImportedToken({ context: autoSyncRun,
            payload: tokenPayload, workspaceId, userId: req.user?.id ?? null, manual: !req.isWorkerCall,
            assignMembership: (payload, options) => assignTokenContactGroups(payload, membership, options) });
          tok = imported.token;
          if (!imported.created) {
            updated.push(tok);
            // Audit per-token update (best-effort)
            try {
              await writeIntegrationAudit(req, {
                action: "TOKEN_UPDATED",
                targetType: "token",
                targetId: tok.id,
                channel: null,
                workspaceId,
                metadata: {
                  name: tok.name,
                  type: tok.type,
                  category: tok.category,
                  source: it?.source || "vault",
                  mount: it?.mount || null,
                  path: it?.path || null,
                  reason: "import_deduplication",
                },
              });
            } catch (_err) {
              logger.warn("Audit write failed", { error: _err.message });
            }
          } else {
            created.push(tok);
            // Audit per-token import (best-effort)
            try {
              await writeIntegrationAudit(req, {
                action: "TOKEN_IMPORTED",
                targetType: "token",
                targetId: tok.id,
                channel: null,
                workspaceId,
                metadata: {
                  name: tok.name,
                  type: tok.type,
                  category: tok.category,
                  source: it?.source || "vault",
                  mount: it?.mount || null,
                  path: it?.path || null,
                },
              });
            } catch (_err) {
              logger.warn("Audit write failed", { error: _err.message });
            }
          }
        } catch (e) {
          errors.push({
            item: it?.name || it?.path || "unknown",
            error: e?.message || String(e),
          });
        }
      }
      // Remove previously imported tokens that are no longer present at the
      // source. Opt-in via the `cleanup` payload, driven by a backend-
      // persisted scan_id (see importCleanup.js for the full safety
      // contract) rather than a client-reconstructed scope.
      let cleanupDeleted = [];
      let autoCleanupResult = null;
      let cleanupStatus;
      await recordAutoSyncImportErrors(autoSyncRun, errors.length);
      if (effectiveCleanup && effectiveCleanup.enabled === true) {
        if (!req.isWorkerCall && errors.length) cleanupStatus = "skipped_import_errors";
        try {
          if (autoSyncRun) {
            if (errors.length === 0) autoCleanupResult = await reconcileAutoSyncRun(autoSyncRun, req.body?.auto_sync_scan_ids);
          } else if (!req.isWorkerCall && errors.length === 0) {
            // Require a successful import before using its scan for manual cleanup.
            // Unfenced legacy workers may import before activation, but never delete inventory.
            const cleanupResult = await cleanupObsoleteTokens({
              workspaceId,
              actorUserId: req.user?.id ?? null,
              auditMetadata: integrationAuthAuditMetadata(req),
              cleanup: { ...effectiveCleanup, provider: "vault" },
              reason: "import_cleanup",
            });
            cleanupDeleted = cleanupResult.deleted;
            cleanupStatus = cleanupResult.status;
          }
        } catch (cleanupErr) {
          logger.error("Obsolete token cleanup failed", {
            error: cleanupErr.message,
            workspaceId,
          });
          if (autoSyncRun) {
            return res.status(409).json({
              error: "Auto-sync reconciliation failed; associations were retained",
              code: "AUTO_SYNC_RECONCILIATION_FAILED",
            });
          }
          if (!req.isWorkerCall) cleanupStatus = "failed";
        }
      }

      // Batch audit summary (best-effort)
      try {
        await writeIntegrationAudit(req, {
          action: "TOKENS_IMPORTED",
          targetType: "workspace",
          targetId: null,
          channel: null,
          workspaceId,
          metadata: {
            created_count: created.length,
            updated_count: updated.length,
            error_count: errors.length,
            ...(errors.length > 0
              ? { errors: summarizeImportErrors(errors) }
              : {}),
            deleted_count: autoCleanupResult?.deleted ?? cleanupDeleted.length,
            detached_count: autoCleanupResult?.detached || 0,
            source: "vault",
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      res.status(201).json({
        created_count: created.length,
        updated_count: updated.length,
        error_count: errors.length,
        filtered_out_count: filteredOutCount,
        deleted_count: autoCleanupResult?.deleted ?? cleanupDeleted.length,
        detached_count: autoCleanupResult?.detached || 0,
        cleanup_complete: autoCleanupResult?.complete ?? null,
        scan_complete: autoSyncRun?.scanComplete ?? null,
        ...(cleanupStatus ? { cleanup_status: cleanupStatus } : {}),
        deleted: cleanupDeleted,
        created,
        updated,
        errors,
      });
      try {
        if (req && req.body) delete req.body.token;
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      logger.error("Vault import failed", { error: e?.message });
      res.status(500).json({ error: "Vault import failed" });
    }
  },
);

// --- GitLab integration: scan for tokens/keys with expiration dates ---
router.post(
  "/api/v1/integrations/gitlab/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const { baseUrl, token, include, maxItems, filters, filterRules } =
        req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!baseUrl || !token)
        return res
          .status(400)
          .json(withQuota({ error: "baseUrl and token are required" }));
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      try {
        const u = new URL(baseUrl);
        if (!/^https?:$/.test(u.protocol))
          return res
            .status(400)
            .json(withQuota({ error: "baseUrl must be http(s)" }));
        // Optional SSRF allowlist via env: comma-separated hostnames
        const allow = String(process.env.GITLAB_ADDRESS_ALLOWLIST || "").trim();
        if (allow.length > 0) {
          const allowedHosts = allow
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const hostLc = String(u.hostname || "").toLowerCase();
          if (!allowedHosts.includes(hostLc)) {
            return res
              .status(400)
              .json(withQuota(integrationHostAllowlistError("GITLAB_ADDRESS_ALLOWLIST")));
          }
        }
        const guard = await checkIntegrationAddress(u, { proxyMode: "axios" });
        if (!guard.allowed) {
          return res
            .status(guard.code === OUTBOUND_POLICY_DENIED ? 403 : 400)
            .json(withQuota({ error: guard.message, code: guard.code }));
        }
      } catch (_) {
        return res
          .status(400)
          .json(withQuota({ error: "invalid baseUrl URL" }));
      }
      if (
        maxItems !== undefined &&
        (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }

      // Parse scan filters (defaults: all token types enabled, expired/revoked disabled)
      const scanFilters = {
        includePATs: filters?.includePATs !== false, // default true
        includeProjectTokens: filters?.includeProjectTokens !== false, // default true
        includeGroupTokens: filters?.includeGroupTokens !== false, // default true
        includeDeployTokens: filters?.includeDeployTokens !== false, // default true
        includeTriggerTokens: filters?.includeTriggerTokens === true, // default false
        includeSSHKeys: filters?.includeSSHKeys !== false, // default true
        excludeUserPATs: filters?.excludeUserPATs === true, // default false
        includeExpired: filters?.includeExpired === true, // default false
        includeRevoked: filters?.includeRevoked === true, // default false
      };

      const result = await scanGitLab({
        baseUrl,
        token,
        include: {
          tokens:
            include && typeof include.tokens === "boolean"
              ? include.tokens
              : true,
          keys:
            include && typeof include.keys === "boolean" ? include.keys : true,
        },
        maxItems: maxItems || 500,
        filters: scanFilters,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record. Host
      // anchors the instance so two self-hosted GitLab servers with
      // colliding numeric user/project/group ids never share a cleanup
      // scope.
      result.cleanupEligible = false;
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId && result.host && result.ownerKey) {
          const subScopes = gitHostingCleanupSubScopes(result);
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "gitlab",
            identityContext: { host: result.host, ownerKey: result.ownerKey },
            createdBy: req.user?.id || null,
            items: (result.items || []).map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: { ...metricSourceDimensions(item),
                ...(item.sourceKind === "gitlab-pat" && item.gitlab_pat_owned_by_principal === true
                  ? { gitlab_pat_owned_by_principal: true } : {}) },
            })),
            subScopes,
          });
          result.scan_id = scan.scanId;
          result.cleanupEligible = subScopes.some(isCompleteCleanupScope);
        }
      } catch (scanPersistErr) {
        logger.warn("GitLab scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "gitlab",
              itemsFound: result.items?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      try {
        if (req && req.body) delete req.body.token;
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("GitLab scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
        baseUrl: req.body?.baseUrl,
      });

      let userMessage = "GitLab scan failed";
      if (e?.status === 400) {
        userMessage = `Invalid request: ${e?.message || "Bad Request"}. Check your GitLab URL format.`;
      } else if (e?.status === 401) {
        userMessage =
          e?.message ||
          'GitLab authentication failed. Token is invalid or expired. Generate a new Personal Access Token with "read_api" scope.';
      } else if (e?.status === 403) {
        userMessage =
          e?.message ||
          'GitLab permission denied. Ensure your token has "read_api" scope and you have access to the projects.';
      } else if (e?.status === 404) {
        userMessage =
          e?.message ||
          "Not a valid GitLab instance. Ensure the URL points to a GitLab server (e.g., https://gitlab.com or your self-hosted GitLab URL).";
      } else if (e?.status === 429) {
        userMessage =
          "GitLab rate limit exceeded. Wait a moment and try again.";
      } else if (
        e?.code === "ECONNABORTED" ||
        (e?.code === "ETIMEDOUT" && e?.message?.includes("timeout"))
      ) {
        // Connection timeout - likely firewall blocking or instance unreachable
        userMessage =
          "Connection timeout. The GitLab instance is not responding. This usually indicates:\n" +
          "- Firewall blocking the connection\n" +
          "- GitLab instance is unreachable or down\n" +
          "- Network routing issues\n" +
          "Please verify the URL, check firewall rules, and ensure the instance is accessible from this server.";
      } else if (
        e?.code === "ENOTFOUND" ||
        e?.code === "ECONNREFUSED" ||
        e?.code === "ETIMEDOUT" ||
        e?.code === "ECONNRESET" ||
        e?.code === "EPIPE"
      ) {
        // Use enhanced error message from gitlabRequest if available
        userMessage =
          e?.message ||
          "Cannot connect to GitLab instance. Verify the URL is correct, the instance is reachable, and check for any firewall rules that may be blocking the connection.";
      } else if (e?.message) {
        userMessage = e.message;
      } else {
        userMessage = formatIntegrationError("GitLab", e, errorRef);
      }

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    }
  },
);

// --- GitHub integration: scan for tokens/keys with expiration dates ---
router.post(
  "/api/v1/integrations/github/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const { baseUrl, token, include, maxItems, filterRules } =
        req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!baseUrl || !token)
        return res
          .status(400)
          .json(withQuota({ error: "baseUrl and token are required" }));
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      try {
        const u = new URL(baseUrl);
        if (!/^https?:$/.test(u.protocol))
          return res
            .status(400)
            .json(withQuota({ error: "baseUrl must be http(s)" }));
        // Optional SSRF allowlist via env: comma-separated hostnames
        const allow = String(process.env.GITHUB_ADDRESS_ALLOWLIST || "").trim();
        if (allow.length > 0) {
          const allowedHosts = allow
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const hostLc = String(u.hostname || "").toLowerCase();
          if (!allowedHosts.includes(hostLc)) {
            return res
              .status(400)
              .json(withQuota(integrationHostAllowlistError("GITHUB_ADDRESS_ALLOWLIST")));
          }
        }
        const guard = await checkIntegrationAddress(new URL(resolveGitHubApiBase(baseUrl)), { proxyMode: "axios" });
        if (!guard.allowed) {
          return res
            .status(guard.code === OUTBOUND_POLICY_DENIED ? 403 : 400)
            .json(withQuota({ error: guard.message, code: guard.code }));
        }
      } catch (_) {
        return res
          .status(400)
          .json(withQuota({ error: "invalid baseUrl URL" }));
      }
      if (
        maxItems !== undefined &&
        (!Number.isInteger(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }
      // Backward compatibility: if old 'keys' param is used, apply to both sshKeys and deployKeys
      const useOldKeysParam = include && typeof include.keys === "boolean";
      const sshKeysValue =
        include && typeof include.sshKeys === "boolean"
          ? include.sshKeys
          : useOldKeysParam
            ? include.keys
            : true;
      const deployKeysValue =
        include && typeof include.deployKeys === "boolean"
          ? include.deployKeys
          : useOldKeysParam
            ? include.keys
            : true;

      const result = await scanGitHub({
        baseUrl,
        token,
        include: {
          tokens:
            include && typeof include.tokens === "boolean"
              ? include.tokens
              : true,
          sshKeys: sshKeysValue,
          deployKeys: deployKeysValue,
          secrets:
            include && typeof include.secrets === "boolean"
              ? include.secrets
              : true,
        },
        maxItems: maxItems || 500,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record. Host
      // anchors the instance so two GitHub Enterprise servers with
      // colliding numeric user/repo ids never share a cleanup scope.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId && result.host && result.ownerKey) {
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "github",
            identityContext: { host: result.host, ownerKey: result.ownerKey },
            createdBy: req.user?.id || null,
            items: (result.items || []).map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: metricSourceDimensions(item),
            })),
            subScopes: gitHostingCleanupSubScopes(result),
          });
          result.scan_id = scan.scanId;
        }
      } catch (scanPersistErr) {
        logger.warn("GitHub scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "github",
              itemsFound: result.items?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      try {
        if (req && req.body) delete req.body.token;
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("GitHub scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
        baseUrl: req.body?.baseUrl,
      });

      let userMessage = "GitHub scan failed";
      if (e?.status === 400) {
        userMessage = `Invalid request: ${e?.message || "Bad Request"}. Check your GitHub URL format.`;
      } else if (e?.status === 401) {
        userMessage =
          e?.message ||
          "GitHub authentication failed. Token is invalid or expired. Generate a new Personal Access Token or Fine-grained token.";
      } else if (e?.status === 403) {
        userMessage =
          e?.message ||
          'GitHub permission denied. Token may lack required scopes. For classic tokens: "repo", "read:org", "read:user". For fine-grained: ensure repository access is granted.';
      } else if (e?.status === 404) {
        userMessage =
          e?.message ||
          "Not a valid GitHub instance. Ensure the URL points to GitHub.com or your GitHub Enterprise server (e.g., https://github.yourcompany.com/api/v3).";
      } else if (e?.status === 429) {
        userMessage =
          "GitHub rate limit exceeded. Wait for rate limit reset or use a token with higher limits.";
      } else if (
        e?.code === "ECONNABORTED" ||
        (e?.code === "ETIMEDOUT" && e?.message?.includes("timeout"))
      ) {
        // Connection timeout - likely firewall blocking or instance unreachable
        userMessage =
          "Connection timeout. The GitHub instance is not responding. This usually indicates:\n" +
          "- Firewall blocking the connection\n" +
          "- GitHub instance is unreachable or down\n" +
          "- Network routing issues\n" +
          "Please verify the URL, check firewall rules, and ensure the instance is accessible from this server.";
      } else if (
        e?.code === "ENOTFOUND" ||
        e?.code === "ECONNREFUSED" ||
        e?.code === "ETIMEDOUT" ||
        e?.code === "ECONNRESET" ||
        e?.code === "EPIPE"
      ) {
        // Use enhanced error message from githubRequest if available
        userMessage =
          e?.message ||
          "Cannot connect to GitHub instance. Verify the URL is correct, the instance is reachable, and check for any firewall rules that may be blocking the connection.";
      } else if (e?.message) {
        userMessage = e.message;
      } else {
        userMessage = formatIntegrationError("GitHub", e, errorRef);
      }

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    }
  },
);

// --- AWS integration: detect regions with secrets ---
// Note: This is a lightweight utility endpoint, not counted against scan quota
router.post(
  "/api/v1/integrations/aws/detect-regions",
  getApiLimiter(),
  requireAuth,
  ...requireIntegrationWorkspaceAccess,
  async (req, res) => {
    try {
      const { accessKeyId, secretAccessKey, sessionToken } = req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!accessKeyId || !secretAccessKey)
        return res
          .status(400)
          .json({ error: "accessKeyId and secretAccessKey are required" });

      const result = await detectAWSRegions({
        accessKeyId,
        secretAccessKey,
        sessionToken: sessionToken || null,
      });

      logger.info("AWS region detection result", {
        regionsWithSecrets: result.regionsWithSecrets?.length || 0,
        regionsWithCertificates: result.regionsWithCertificates?.length || 0,
        iamUsers: result.iam?.usersCount || 0,
        iamKeys: result.iam?.keysCount || 0,
      });

      res.json(result);
      try {
        if (req && req.user) {
          await writeAudit({
            actorUserId: req.user.id,
            subjectUserId: req.user.id,
            action: "INTEGRATION_DETECT_REGIONS",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId: req.workspace?.id || null,
            metadata: {
              provider: "aws",
              regionsFound: result.regionsWithSecrets?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      try {
        if (req && req.body) {
          delete req.body.secretAccessKey;
          delete req.body.sessionToken;
        }
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json({ error: e.message, code: e.code });
      }
      const errorRef = generateErrorReference();
      logger.error("AWS region detection failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
      });

      let userMessage = "AWS region detection failed";
      if (e?.status === 400) {
        userMessage = `Invalid AWS credentials: ${e?.message || "Bad Request"}. Verify your Access Key ID and Secret Access Key.`;
      } else if (
        e?.status === 401 ||
        e?.message?.includes("InvalidClientTokenId")
      ) {
        userMessage =
          "AWS authentication failed. Access key may be invalid or expired.";
      } else if (e?.status === 403 || e?.message?.includes("AccessDenied")) {
        userMessage =
          "AWS permission denied. IAM user/role needs at minimum: secretsmanager:ListSecrets, acm:ListCertificates, iam:ListUsers in multiple regions.";
      } else if (
        e?.status === 429 ||
        e?.message?.includes("ThrottlingException")
      ) {
        userMessage =
          "AWS rate limit exceeded during region detection. This scans multiple regions simultaneously - wait and try again.";
      } else if (e?.code === "ETIMEDOUT" || e?.name === "AbortError") {
        userMessage =
          "AWS region detection timeout. Scanning 27 regions takes time - this is normal, results are still being processed.";
      } else if (e?.message) {
        userMessage = e.message;
      } else {
        userMessage = formatIntegrationError(
          "AWS region detection",
          e,
          errorRef,
        );
      }

      res.status(e?.status || 502).json({ error: userMessage });
    }
  },
);

// --- AWS integration: scan for secrets/keys with expiration dates ---
router.post(
  "/api/v1/integrations/aws/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const {
        accessKeyId,
        secretAccessKey,
        sessionToken,
        region,
        regions,
        scanMode,
        include,
        maxItems,
        filterRules,
      } = req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!accessKeyId || !secretAccessKey)
        return res.status(400).json(
          withQuota({
            error: "accessKeyId and secretAccessKey are required",
          }),
        );
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      if (
        maxItems !== undefined &&
        (!Number.isFinite(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }
      const isSweep = scanMode === "all-regions";
      if (isSweep && regions !== undefined && regions !== null && !Array.isArray(regions)) {
        return res
          .status(400)
          .json(withQuota({ error: "regions must be an array" }));
      }
      const sweepRegions = isSweep ? normalizeAwsSweepRegions(regions || []) : null;
      const result = await scanAWS({
        accessKeyId,
        secretAccessKey,
        sessionToken: sessionToken || null,
        region: region || "us-east-1",
        regions: sweepRegions,
        include: {
          secrets:
            include && typeof include.secrets === "boolean"
              ? include.secrets
              : true,
          iam: include && typeof include.iam === "boolean" ? include.iam : true,
          certificates:
            include && typeof include.certificates === "boolean"
              ? include.certificates
              : true,
        },
        maxItems: maxItems || 500,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record of what was
      // covered (per region+service completeness), so import's cleanup
      // request can be driven by scan_id. An all-regions sweep is one
      // persist covering IAM plus every region that actually ran.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId && result.accountId) {
          const persist = awsScanPersistRecords(
            result.items,
            result.summary,
            region || "us-east-1",
          );
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "aws",
            identityContext: { accountId: result.accountId },
            createdBy: req.user?.id || null,
            items: persist.items,
            subScopes: persist.subScopes,
          });
          result.scan_id = scan.scanId;
        }
      } catch (scanPersistErr) {
        logger.warn("AWS scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "aws",
              itemsFound: result.items?.length || 0,
              region: region || "us-east-1",
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      try {
        if (req && req.body) {
          delete req.body.secretAccessKey;
          delete req.body.sessionToken;
        }
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("AWS scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
        region: req.body?.region || "us-east-1",
      });

      let userMessage = "AWS scan failed";
      if (
        e?.status === 400 ||
        e?.message?.includes("Invalid accessKeyId") ||
        e?.message?.includes("Invalid secretAccessKey")
      ) {
        userMessage = `Invalid AWS credentials: ${e?.message || "Bad Request"}. Verify your Access Key ID and Secret Access Key.`;
      } else if (
        e?.status === 401 ||
        e?.message?.includes("InvalidClientTokenId") ||
        e?.message?.includes("SignatureDoesNotMatch")
      ) {
        userMessage =
          "AWS authentication failed. Access key may be invalid, expired, or credentials are incorrect.";
      } else if (e?.status === 403 || e?.message?.includes("AccessDenied")) {
        userMessage =
          "AWS permission denied. IAM user/role needs policies: secretsmanager:ListSecrets, secretsmanager:DescribeSecret, iam:ListUsers, iam:ListAccessKeys, acm:ListCertificates, acm:DescribeCertificate.";
      } else if (e?.message?.includes("InvalidParameterException")) {
        userMessage = `AWS invalid parameter: ${e?.message}. Check region format or other parameters.`;
      } else if (e?.message?.includes("ResourceNotFoundException")) {
        userMessage =
          "AWS resource not found. The specified resource (secret, certificate) may have been deleted.";
      } else if (
        e?.status === 429 ||
        e?.message?.includes("ThrottlingException")
      ) {
        userMessage =
          "AWS rate limit exceeded. Wait a moment and try again, or request a limit increase.";
      } else if (e?.message?.includes("ServiceUnavailableException")) {
        userMessage =
          "AWS service temporarily unavailable. Wait a moment and try again.";
      } else if (e?.code === "ENOTFOUND" || e?.code === "ECONNREFUSED") {
        userMessage = "Cannot connect to AWS. Check your network connectivity.";
      } else if (e?.message) {
        userMessage = e.message;
      } else {
        userMessage = formatIntegrationError("AWS", e, errorRef);
      }

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    }
  },
);

// --- Azure integration: scan Key Vault for secrets/certificates/keys with expiration dates ---
router.post(
  "/api/v1/integrations/azure/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const {
        vaultUrl,
        token,
        include,
        maxItems,
        filterRules,
        authMethod,
        tenantId,
        clientId,
        clientSecret,
      } = req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!vaultUrl)
        return res
          .status(400)
          .json(withQuota({ error: "vaultUrl is required" }));
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      try {
        const u = new URL(vaultUrl);
        if (!/^https?:$/.test(u.protocol))
          return res
            .status(400)
            .json(withQuota({ error: "vaultUrl must be http(s)" }));
        // Optional SSRF allowlist via env: comma-separated hostnames
        const allow = String(
          process.env.AZURE_VAULT_ADDRESS_ALLOWLIST || "",
        ).trim();
        if (allow.length > 0) {
          const allowedHosts = allow
            .split(",")
            .map((s) => s.trim().toLowerCase())
            .filter(Boolean);
          const hostLc = String(u.hostname || "").toLowerCase();
          if (!allowedHosts.includes(hostLc)) {
            return res
              .status(400)
              .json(
                withQuota(integrationHostAllowlistError("AZURE_VAULT_ADDRESS_ALLOWLIST")),
              );
          }
        }
        const guard = await checkIntegrationAddress(u, { proxyMode: "axios" });
        if (!guard.allowed) {
          return res
            .status(guard.code === OUTBOUND_POLICY_DENIED ? 403 : 400)
            .json(withQuota({ error: guard.message, code: guard.code }));
        }
      } catch (_) {
        return res
          .status(400)
          .json(withQuota({ error: "invalid vaultUrl URL" }));
      }
      if (
        maxItems !== undefined &&
        (!Number.isFinite(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }
      const resolved = await resolveAzureScanAuth({
        authMethod,
        token,
        tenantId,
        clientId,
        clientSecret,
        scope: KEY_VAULT_SCOPE,
      });
      const result = await scanAzure({
        vaultUrl,
        token: resolved.token,
        authProvider: resolved.authProvider,
        include: {
          secrets:
            include && typeof include.secrets === "boolean"
              ? include.secrets
              : true,
          certificates:
            include && typeof include.certificates === "boolean"
              ? include.certificates
              : true,
          keys:
            include && typeof include.keys === "boolean" ? include.keys : true,
        },
        maxItems: maxItems || 500,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record (per source
      // kind completeness: secrets/certificates/keys tracked independently
      // so a failure or truncation in one kind never marks another kind
      // complete), so import's cleanup request can be driven by scan_id.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId) {
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "azure",
            identityContext: { vaultUrl },
            createdBy: req.user?.id || null,
            items: (result.items || []).map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: metricSourceDimensions(item, {}),
            })),
            subScopes: (result.summary || []).map((s) => ({
              sourceKind: s.sourceKind,
              dimensions: {},
              complete: s.complete === true,
              reason: s.error ? "error" : s.truncated ? "truncated" : s.failedCount > 0 ? "describe_failures" : null,
            })),
          });
          result.scan_id = scan.scanId;
        }
      } catch (scanPersistErr) {
        logger.warn("Azure Key Vault scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "azure",
              itemsFound: result.items?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("Azure scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
      });

      // Provide helpful error messages
      const userMessage = azureKeyVaultUserMessage(
        e,
        errorRef,
        formatIntegrationError,
      );

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    } finally {
      scrubAzureSecretsFromBody(req.body);
    }
  },
);

// --- GCP integration: scan Secret Manager for secrets with expiration dates ---
router.post(
  "/api/v1/integrations/gcp/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const { projectId, accessToken, include, maxItems, filterRules } =
        req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      if (!projectId || !accessToken)
        return res
          .status(400)
          .json(withQuota({ error: "projectId and accessToken are required" }));
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      if (
        maxItems !== undefined &&
        (!Number.isFinite(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }
      const result = await scanGCP({
        projectId,
        accessToken,
        include: {
          secrets:
            include && typeof include.secrets === "boolean"
              ? include.secrets
              : true,
          certificates:
            include && typeof include.certificates === "boolean"
              ? include.certificates
              : false,
        },
        maxItems: maxItems || 500,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record, so import's
      // cleanup request can be driven by scan_id.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId) {
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "gcp",
            identityContext: { projectId },
            createdBy: req.user?.id || null,
            items: (result.items || []).map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: metricSourceDimensions(item, item.dimensions || {}),
            })),
            subScopes: (result.summary || [])
              .filter((s) => s && s.sourceKind)
              .map((s) => ({
                sourceKind: s.sourceKind,
                dimensions: s.dimensions || {},
                complete: s.complete === true,
                reason: s.error ? "error" : s.truncated ? "truncated" : null,
              })),
          });
          result.scan_id = scan.scanId;
        }
      } catch (scanPersistErr) {
        logger.warn("GCP scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "gcp",
              itemsFound: result.items?.length || 0,
              projectId,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      try {
        if (req && req.body) delete req.body.accessToken;
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("GCP scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        userId: req?.user?.id,
        projectId: req.body?.projectId,
      });

      let userMessage = "GCP scan failed";
      if (e?.status === 400) {
        userMessage = `Invalid request: ${e?.message || "Bad Request"}. Check your project ID format.`;
      } else if (e?.status === 401) {
        userMessage =
          "GCP authentication failed. Token may be expired or invalid. Generate fresh token: gcloud auth print-access-token";
      } else if (
        e?.message &&
        e.message !== "Authentication failed" &&
        !/^Request failed with status code \d+$/.test(e.message) &&
        (e?.status === 403 ||
          e.message.includes("PermissionDenied") ||
          e.message.includes("not enabled") ||
          e.message.includes("API has not been used") ||
          e.message.includes("API_NOT_ACTIVATED"))
      ) {
        userMessage = e.message;
      } else if (
        e?.status === 403 ||
        e?.message?.includes("PermissionDenied")
      ) {
        const scannedCertificates = req.body?.include?.certificates === true;
        userMessage = scannedCertificates
          ? 'GCP permission denied. Grant "Secret Manager Viewer" (roles/secretmanager.viewer), "Certificate Manager Viewer" (roles/certificatemanager.viewer) and "Compute Viewer" (roles/compute.viewer) on the project to the identity that minted the token. gcloud auth print-access-token is your user, not a service account, unless you impersonate that account. Secret Accessor cannot list secrets.'
          : 'GCP permission denied. Grant "Secret Manager Viewer" (roles/secretmanager.viewer) on the project to the identity that minted the token. Secret Accessor cannot list secrets.';
      } else if (e?.status === 404 || e?.message?.includes("NotFound")) {
        userMessage =
          "GCP project or resource not found. Verify your project ID is correct and you have access.";
      } else if (
        e?.status === 429 ||
        e?.message?.includes("ResourceExhausted") ||
        e?.message?.includes("RATE_LIMIT_EXCEEDED")
      ) {
        userMessage =
          "GCP rate limit or quota exceeded. Wait a moment and try again, or increase your quota.";
      } else if (
        e?.message?.includes("API has not been used") ||
        e?.message?.includes("API_NOT_ACTIVATED")
      ) {
        userMessage =
          'A required GCP API is not enabled for this project. Enable "Secret Manager API", and if certificate scanning is on, "Certificate Manager API" and "Compute Engine API" too, in Google Cloud Console -> APIs & Services.';
      } else if (e?.code === "ENOTFOUND" || e?.code === "ECONNREFUSED") {
        userMessage = "Cannot connect to GCP. Check your network connectivity.";
      } else if (e?.message) {
        userMessage = e.message;
      } else {
        // Unexpected error - provide reference code
        userMessage = formatIntegrationError("GCP", e, errorRef);
      }

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    }
  },
);

// --- Azure AD integration: scan app registrations and service principals for expiring credentials ---
router.post(
  "/api/v1/integrations/azure-ad/scan",
  getApiLimiter(),
  allowAutomationToken("scan"),
  ...requireIntegrationWorkspaceAccess,
  requireIntegrationQuota,
  async (req, res) => {
    // Helper to include quota in any response
    const withQuota = (obj) => ({
      ...obj,
      quota: {
        used: req.integrationQuota?.used || 0,
        limit: req.integrationQuota?.limit || null,
        remaining:
          req.integrationQuota?.remaining !== undefined
            ? req.integrationQuota.remaining
            : null,
      },
    });

    try {
      const {
        token,
        include,
        maxItems,
        filterRules,
        authMethod,
        tenantId,
        clientId,
        clientSecret,
      } = req.body || {};
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError)
        return res.status(400).json(withQuota({ error: filterRulesError }));
      if (
        maxItems !== undefined &&
        (!Number.isFinite(maxItems) || maxItems < 1 || maxItems > 2000)
      ) {
        return res
          .status(400)
          .json(withQuota({ error: "maxItems must be between 1 and 2000" }));
      }
      try { validateManagedIdentityMode(req.body?.managedIdentityMode); }
      catch (error) { return res.status(400).json(withQuota({ error: error.message })); }
      const resolved = await resolveAzureScanAuth({
        authMethod,
        token,
        tenantId,
        clientId,
        clientSecret,
        scope: GRAPH_SCOPE,
      });
      const result = await scanAzureAD({
        token: resolved.token,
        authProvider: resolved.authProvider,
        tenantId: resolved.tenantId,
        managedIdentityMode: req.body?.managedIdentityMode,
        include: {
          applications:
            include && typeof include.applications === "boolean"
              ? include.applications
              : true,
          servicePrincipals:
            include && typeof include.servicePrincipals === "boolean"
              ? include.servicePrincipals
              : true,
        },
        maxItems: maxItems || 500,
      });
      applyScanFilterRulesToResult(filterRules, result);

      // Persist this scan as the backend-authoritative record (Applications
      // and Service Principals tracked as independent completeness
      // dimensions, so a global item cap or partial failure in one never
      // silently marks the other "scanned"), so import's cleanup request
      // can be driven by scan_id.
      const workspaceId = req.workspace?.id || req.integrationQuota?.workspaceId;
      try {
        if (workspaceId && result.tenantId) {
          const scan = await persistScan({
            request: req,
            workspaceId,
            provider: "azure-ad",
            identityContext: { tenantId: result.tenantId },
            createdBy: req.user?.id || null,
            items: (result.items || []).map((item) => ({
              sourceKind: item.sourceKind,
              sourceObjectId: item.sourceObjectId,
              dimensions: metricSourceDimensions(item, item.servicePrincipalType
                ? { servicePrincipalType: item.servicePrincipalType } : {}),
            })),
            subScopes: (result.summary || []).map((s) => {
              // Manual cleanup cannot delete principals outside the selected class.
              // Fenced workers reconcile only their own configuration's links.
              const partialIdentityClass =
                !(req.isWorkerCall && req.body?.auto_sync_run) &&
                (req.body?.managedIdentityMode ?? "all") !== "all" &&
                s.type === "service_principals";
              return {
                sourceKind: s.sourceKind,
                dimensions: {},
                complete: s.complete === true && !partialIdentityClass,
                reason: s.error ? "error" : s.truncated ? "truncated" : partialIdentityClass ? "managed_identity_filter" : null,
              };
            }),
          });
          result.scan_id = scan.scanId;
        }
      } catch (scanPersistErr) {
        logger.warn("Azure AD scan persistence failed (cleanup will be unavailable for this scan)", {
          error: scanPersistErr.message,
        });
      }

      res.json(withQuota(publicScanResult(result)));
      try {
        if (req.user || req.automationToken) {
          await writeIntegrationAudit(req, {
            action: "INTEGRATION_SCAN",
            targetType: "integration",
            targetId: null,
            channel: null,
            workspaceId,
            metadata: {
              provider: "azure-ad",
              itemsFound: result.items?.length || 0,
            },
          });
        }
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
    } catch (e) {
      if (e?.code === OUTBOUND_POLICY_DENIED) {
        return res.status(403).json(withQuota({ error: e.message, code: e.code }));
      }
      const errorRef = generateErrorReference();
      logger.error("Azure AD scan failed", {
        errorReference: errorRef,
        error: e?.message,
        status: e?.status,
        graphError: e?.graphError,
        userId: req?.user?.id,
      });

      const userMessage = azureAdUserMessage(
        e,
        errorRef,
        formatIntegrationError,
      );

      res.status(e?.status || 502).json(withQuota({ error: userMessage }));
    } finally {
      scrubAzureSecretsFromBody(req.body);
    }
  },
);

// --- Check for duplicate tokens before import ---
// Note: Utility endpoint for import, allowed for free users
router.post(
  "/api/v1/integrations/check-duplicates",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    try {
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      const role = req.authz?.workspaceRole;
      if (!role || !["admin", "workspace_manager"].includes(role)) {
        return res.status(403).json({ error: "Forbidden" });
      }
      const workspaceId = req.workspace.id;
      const { items } = req.body || {};
      if (!Array.isArray(items) || items.length === 0) {
        return res.status(400).json({ error: "items array required" });
      }

      const duplicates = [];
      for (const it of items) {
        const name = String(it?.name || "").trim();
        const location = it?.location ? String(it.location).trim() : null;

        if (name) {
          const existingToken = await Token.findByNameLocationAndWorkspace(
            name,
            location,
            workspaceId,
          );

          if (existingToken) {
            duplicates.push({
              name,
              location,
              existing_token: {
                id: existingToken.id,
                name: existingToken.name,
                location: existingToken.location,
                expiration: existingToken.expiration,
              },
            });
          }
        }
      }

      res.json({ duplicates, duplicate_count: duplicates.length });
    } catch (e) {
      logger.error("Check duplicates failed", { error: e?.message });
      res.status(500).json({ error: "Check duplicates failed" });
    }
  },
);

// --- Integration import endpoint (shared for all integrations) ---
// Note: Import is allowed for free users who have performed scans; token limits still apply
router.post(
  "/api/v1/integrations/import",
  getApiLimiter(),
  allowAutomationToken("import"),
  loadWorkspace,
  requireWorkspaceMembership,
  requireAutomationImportScan(null),
  async (req, res) => {
    try {
      res.set("Cache-Control", "no-store");
      res.set("Pragma", "no-cache");
      const role = req.authz?.workspaceRole;
      if (!role || !["admin", "workspace_manager"].includes(role)) {
        return res.status(403).json({ error: "Forbidden" });
      }
      const workspaceId = req.workspace.id;
      const {
        items,
        default_category,
        default_type,
        filterRules,
        cleanup,
        scan_id: scanId,
      } = req.body || {};
      let membership;
      try {
        membership = await resolveImportMembership(req, workspaceId);
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res);
        }
        throw err;
      }
      const effectiveCleanup = resolveEffectiveCleanup(cleanup, scanId);
      const cleanupError = validateCleanupRequest(effectiveCleanup);
      if (cleanupError) {
        return res.status(400).json({ error: cleanupError });
      }
      const filterRulesError = validateFilterRules(filterRules);
      if (filterRulesError) {
        return res.status(400).json({ error: filterRulesError });
      }
      // A complete scan that legitimately finds zero items is still a real
      // cleanup-driving result (see importCleanup.js), so an empty items
      // array is only rejected when cleanup isn't the reason for the call.
      const cleanupWillRun =
        effectiveCleanup && effectiveCleanup.enabled === true;
      if (!Array.isArray(items) || (items.length === 0 && !cleanupWillRun && !(req.isWorkerCall && req.body?.auto_sync_run))) {
        return res.status(400).json({ error: "items array required" });
      }
      // Issue #69: apply include/exclude rules at import time too, so
      // auto-sync (which posts scan items here) honors the same rules.
      const { items: itemsToImport, excludedCount: filteredOutCount } =
        applyFilterRules(filterRules, items);
      if (!validateImportSourceIdentities(req, res, itemsToImport)) return;

      // Derive which provider each item belongs to (azure-ad must be checked
      // before the plainer "azure" prefix),
      // then bind each item to the scan that actually discovered it -- see
      // scanBinding.js. Grouped per-provider since a single import batch is
      // expected to come from one provider's scan, but nothing here assumes
      // that beyond grouping the lookup calls.
      const deriveProvider = (item) => {
        const s = String(item?.source || "");
        if (s.startsWith("vault") || String(item?.sourceKind || "").startsWith("vault-")) return "vault";
        if (s.startsWith("gitlab")) return "gitlab";
        if (s.startsWith("github")) return "github";
        if (s.startsWith("aws")) return "aws";
        if (s.startsWith("azure-ad")) return "azure-ad";
        if (s.startsWith("azure")) return "azure";
        if (s.startsWith("gcp")) return "gcp";
        return null;
      };
      const itemProviders = itemsToImport.map(deriveProvider);
      if (itemsToImport.some((item, i) => !itemProviders[i] &&
          String(item?.location || "").trim().startsWith("vault:") && vaultKvNeedsIdentity(item))) {
        return res.status(409).json({ error: vaultIdentityRequired });
      }
      const resolvers = new Array(itemsToImport.length).fill(null);
      const providersPresent = [...new Set(itemProviders.filter(Boolean))];
      for (const provider of providersPresent) {
        const indices = [];
        const pairs = [];
        itemsToImport.forEach((it, idx) => {
          if (itemProviders[idx] !== provider) return;
          indices.push(idx);
          const location = String(it?.location || "").trim();
          const sourceKind = it?.sourceKind || it?.source || provider;
          pairs.push({
            sourceKind: sourceKind === "vault" ? "vault-kv" : sourceKind,
            sourceObjectId:
              it?.sourceObjectId || (provider === "vault" ? location.replace(/^vault:/, "") : location),
          });
        });
        try {
          // Provenance binding must not depend on the cleanup checkbox: the
          // dashboard sends a bare top-level `scan_id` on every scan-backed
          // import, and additionally nests `cleanup.scanId` when cleanup is
          // enabled. Prefer the cleanup-nested id and fall back to the
          // top-level id (see the vault/import route above for the same
          // pattern).
          const { scan, resolveForItem } = await bindImportItemsToScan({
            scanId: effectiveCleanup?.scanId || scanId || null,
            workspaceId,
            provider,
            pairs,
          });
          if (provider === "vault") {
            const vaultItems = indices.map((i) => itemsToImport[i]);
            if (scan?.vault_kv_rescan_required || !vaultImportBindingsAreValid(scan, vaultItems, resolveForItem)) {
              const error = scan?.vault_kv_rescan_required || vaultItems.some(vaultKvNeedsIdentity)
                ? vaultIdentityRequired : "Vault metadata items require a matching completed scan";
              return res.status(409).json({ error });
            }
          }
          indices.forEach((originalIdx, i) => {
            resolvers[originalIdx] = resolveForItem(i);
          });
        } catch (bindErr) {
          if (provider === "vault" && indices.some((i) => vaultKvNeedsIdentity(itemsToImport[i]))) {
            return res.status(409).json({ error: vaultIdentityRequired });
          }
          if (provider === "vault" && indices.some((i) => isVaultKvMetadataDeadline(itemsToImport[i]?.kvDeadline))) {
            return res.status(409).json({ error: "Vault metadata items require a matching completed scan" });
          }
          logger.warn("Scan binding failed for provider group", {
            provider,
            error: bindErr.message,
          });
        }
      }

      if (!enforceAutomationImportProvenance(req, res, {
        itemCount: itemsToImport.length,
        isBound: (index) => Boolean(resolvers[index]),
      })) return;

      let autoSyncRun;
      try {
        if (req.body?.auto_sync_run && providersPresent.length > 1) {
          return res.status(400).json({ error: "Auto-sync import must contain one provider" });
        }
        autoSyncRun = await resolveAutoSyncImportContext(
          req,
          workspaceId,
          providersPresent[0] || effectiveCleanup?.provider || req.body?.auto_sync_run?.provider,
          effectiveCleanup?.scanId || scanId || null,
        );
      } catch (error) {
        return res.status(409).json({ error: error.message, code: error.code });
      }

      const ALLOWED_TYPES = [
        "ssl_cert",
        "tls_cert",
        "code_signing",
        "client_cert",
        "api_key",
        "secret",
        "password",
        "encryption_key",
        "ssh_key",
        "software_license",
        "service_subscription",
        "domain_registration",
        "other",
        "document",
        "membership",
      ];
      const ALLOWED_CATEGORIES = ["cert", "key_secret", "license", "general"];
      const created = [];
      const updated = [];
      const errors = [];
      const NEVER_EXPIRES_DATE = "2099-12-31"; // Default for tokens without expiration
      for (let itemIndex = 0; itemIndex < itemsToImport.length; itemIndex++) {
        const it = itemsToImport[itemIndex];
        try {
          // Match create/update validation: reject angle brackets, store the
          // trimmed name without HTML-entity expansion (XSS is handled at render).
          let name = String(it?.name || "").trim();
          if (!name) throw new Error("missing name");
          if (name.length > 255)
            throw new Error("name must be between 1 and 255 characters");
          if (/[<>]/.test(name))
            throw new Error("Token name cannot contain HTML tags (< or >)");

          let expiration = it?.expiration || it?.expiresAt || null;
          let hasNoExpiration = false;
          if (expiration) {
            const d = new Date(expiration);
            if (isNaN(d.getTime())) expiration = null;
            else expiration = formatDateYmd(d);
          }
          // If no expiration date, use far-future default (e.g., GitHub SSH keys, AWS IAM access keys don't have expiration)
          if (!expiration) {
            expiration = NEVER_EXPIRES_DATE;
            hasNoExpiration = true;
          }
          const category = (
            it?.category ||
            default_category ||
            "general"
          ).toLowerCase();
          const type = (it?.type || default_type || "other").toLowerCase();

          if (!ALLOWED_CATEGORIES.includes(category))
            throw new Error("invalid category");
          if (!ALLOWED_TYPES.includes(type)) throw new Error("invalid type");

          // Validate optional field lengths
          if (it?.location && String(it.location).length > 500)
            throw new Error("location must be less than 500 characters");
          if (it?.used_by && String(it.used_by).length > 500)
            throw new Error("used_by must be less than 500 characters");
          if (it?.issuer && String(it.issuer).length > 255)
            throw new Error("issuer must be less than 255 characters");
          if (it?.serial_number && String(it.serial_number).length > 255)
            throw new Error("serial_number must be less than 255 characters");
          if (it?.subject && String(it.subject).length > 1000)
            throw new Error("subject must be less than 1000 characters");
          if (it?.algorithm && String(it.algorithm).length > 100)
            throw new Error("algorithm must be less than 100 characters");
          if (it?.license_type && String(it.license_type).length > 100)
            throw new Error("license_type must be less than 100 characters");
          if (it?.vendor && String(it.vendor).length > 255)
            throw new Error("vendor must be less than 255 characters");
          if (it?.renewal_url && String(it.renewal_url).length > 500)
            throw new Error("renewal_url must be less than 500 characters");
          if (it?.contacts && String(it.contacts).length > 500)
            throw new Error("contacts must be less than 500 characters");
          if (it?.section) {
            if (Array.isArray(it.section)) {
              if (it.section.length > 50)
                throw new Error("Too many labels (max 50)");
              for (const s of it.section) {
                if (String(s).length > 120)
                  throw new Error(
                    "Each label must be less than 120 characters",
                  );
              }
            } else if (String(it.section).length > 255) {
              throw new Error("section must be less than 255 characters");
            }
          }
          if (it?.description && String(it.description).length > 10000)
            throw new Error("description must be less than 10000 characters");
          if (it?.notes && String(it.notes).length > 10000)
            throw new Error("notes must be less than 10000 characters");
          if (it?.privileges && String(it.privileges).length > 5000)
            throw new Error("privileges must be less than 5000 characters");

          // Validate numeric fields
          if (it?.key_size !== undefined && it?.key_size !== null) {
            const ks = Number(it.key_size);
            if (!Number.isInteger(ks) || ks < 128 || ks > 16384)
              throw new Error("key_size must be between 128 and 16384");
          }
          if (it?.cost !== undefined && it?.cost !== null) {
            const c = Number(it.cost);
            if (isNaN(c) || c < 0 || c >= 1000000000000)
              throw new Error("cost must be between 0 and 1 trillion");
          }

          // Validate domains format
          if (it?.domains) {
            const domainArray = Array.isArray(it.domains)
              ? it.domains
              : String(it.domains)
                  .split(",")
                  .map((d) => d.trim());
            for (const domain of domainArray) {
              if (domain && !/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(domain)) {
                throw new Error(`invalid domain format: ${domain}`);
              }
            }
          }

          // Validate renewal_date format if provided
          if (it?.renewal_date) {
            const renewalDate = String(it.renewal_date).trim();
            if (renewalDate && !/^\d{4}-\d{2}-\d{2}$/.test(renewalDate)) {
              throw new Error("renewal_date must be in YYYY-MM-DD format");
            }
            const rd = new Date(renewalDate);
            if (isNaN(rd.getTime())) {
              throw new Error("renewal_date is not a valid date");
            }
          }

          // Sanitize text fields (basic HTML escape for XSS protection)
          const sanitizeText = (text) => {
            if (!text) return text;
            return String(text).replace(/</g, "&lt;").replace(/>/g, "&gt;");
          };

          // Apply sanitization to user-editable text fields
          const sanitizedLocation = sanitizeText(it?.location);
          let sanitizedUsedBy = sanitizeText(it?.used_by);
          let sanitizedDescription = sanitizeText(it?.description);

          // Build owner/user information for "Used by" field
          // This field shows who owns/uses the token
          const usedByParts = [];
          if (sanitizedUsedBy) {
            usedByParts.push(sanitizedUsedBy); // Preserve any existing used_by value
          }

          // Add GitLab owner (actual owner from admin scan)
          if (it?.gitlab_owner) {
            const adminBadge = it?.gitlab_owner_is_admin ? " (Admin)" : "";
            usedByParts.push(`${it.gitlab_owner}${adminBadge}`);
          }

          // Add token username/owner (for service accounts like project access tokens)
          if (it?.token_username) {
            usedByParts.push(`${it.token_username} (Service Account)`);
          }

          // Add GitHub owner/org context (for repo-level resources)
          if (it?.github_owner) {
            usedByParts.push(it.github_owner);
          }

          // Build the final used_by field
          if (usedByParts.length > 0) {
            sanitizedUsedBy = usedByParts.join(", ");
          }

          // Build contextual description from integration metadata (technical details)
          // Enhancement: dedicated columns (scopes, source_context) could replace this JSON approach
          const contextParts = [];

          // Add project context (GitLab/GitHub project tokens)
          if (it?.project_name) {
            contextParts.push(`Project: ${it.project_name}`);
          }

          // Add group context (GitLab group tokens)
          if (it?.group_name) {
            contextParts.push(`Group: ${it.group_name}`);
          }

          // Add scopes if available (GitLab, GitHub, etc.)
          if (it?.scopes && Array.isArray(it.scopes) && it.scopes.length > 0) {
            contextParts.push(`Scopes: ${it.scopes.join(", ")}`);
          }

          // Add last used timestamp if available
          // Only show if there's actual usage data (omit if never used)
          if (it?.last_used_at) {
            try {
              const lastUsed = new Date(it.last_used_at);
              if (!isNaN(lastUsed.getTime())) {
                const now = new Date();
                const diffMs = now - lastUsed;
                const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));

                // Format as readable relative time
                let timeAgo;
                if (diffDays === 0) {
                  timeAgo = "today";
                } else if (diffDays === 1) {
                  timeAgo = "yesterday";
                } else if (diffDays < 7) {
                  timeAgo = `${diffDays} days ago`;
                } else if (diffDays < 30) {
                  const weeks = Math.floor(diffDays / 7);
                  timeAgo = weeks === 1 ? "1 week ago" : `${weeks} weeks ago`;
                } else if (diffDays < 365) {
                  const months = Math.floor(diffDays / 30);
                  timeAgo =
                    months === 1 ? "1 month ago" : `${months} months ago`;
                } else {
                  const years = Math.floor(diffDays / 365);
                  timeAgo = years === 1 ? "1 year ago" : `${years} years ago`;
                }

                // Add exact date in parentheses
                const dateStr = lastUsed.toISOString().split("T")[0];
                contextParts.push(`Last used: ${timeAgo} (${dateStr})`);
              }
            } catch (_err) {
              logger.debug("Non-critical operation failed", {
                error: _err.message,
              });
            }
          }

          // Prepend context to description
          if (contextParts.length > 0) {
            const contextText = contextParts.join("\n");
            if (sanitizedDescription) {
              sanitizedDescription = `${contextText}\n\n${sanitizedDescription}`;
            } else {
              sanitizedDescription = contextText;
            }
          }

          // Build notes with source info and expiration warning if needed
          let notes =
            it?.notes || `Imported from ${it?.source || "integration"}`;
          if (hasNoExpiration) {
            const sourceInfo = it?.source ? ` (${it.source})` : "";
            notes = `Warning: this ${type} does not have an expiration date${sourceInfo}. Set to "Never expires" by default.\n${notes}`;
          }

          // privileges from scopes or other source-specific fields
          let privileges = null;
          if (it?.scopes && Array.isArray(it.scopes)) {
            privileges = it.scopes.join(", ");
          } else if (it?.privileges) {
            privileges = String(it.privileges);
          }
          privileges = sanitizeText(privileges);

          // Determine section from source field (robust split and flatten)
          const normalizeSectionArray = (input, source) => {
            const parts = Array.isArray(input)
              ? input
              : String(input || "").split(",");
            const flat = parts
              .flatMap((p) => (typeof p === "string" ? p.split(",") : [p]))
              .map((s) => (typeof s === "string" ? s.trim() : s))
              .filter(Boolean);

            // Add default sections based on source if not already present
            if (source) {
              if (source.startsWith("gitlab") && !flat.includes("gitlab")) {
                flat.unshift("gitlab");
              } else if (
                source.startsWith("github") &&
                !flat.includes("github")
              ) {
                flat.unshift("github");
              } else if (source.startsWith("aws") && !flat.includes("aws")) {
                flat.unshift("aws");
              } else if (
                source.startsWith("azure") &&
                !flat.includes("azure")
              ) {
                flat.unshift("azure");
              } else if (source.startsWith("gcp") && !flat.includes("gcp")) {
                flat.unshift("gcp");
              } else if (source === "vault" && !flat.includes("vault")) {
                flat.unshift("vault");
              }
            }

            return flat.length > 0 ? [...new Set(flat)] : null;
          };

          const sectionValue = normalizeSectionArray(
            it?.section || (it?.source ? it.source : null),
            it?.source,
          );

          // Robustly parse date fields from integration
          const parseIntegrationDate = (val) => {
            if (!val) return null;
            try {
              const d = new Date(val);
              return isNaN(d.getTime()) ? null : d;
            } catch (_) {
              return null;
            }
          };

          const tokenPayload = {
            name,
            category,
            type,
            expiration: expiration, // Database column is 'expiration', not 'expiresAt'
            section: sectionValue,
            domains: Array.isArray(it?.domains) ? it.domains : null,
            location: sanitizedLocation
              ? sanitizedLocation.substring(0, 500)
              : null,
            used_by: sanitizedUsedBy ? sanitizedUsedBy.substring(0, 500) : null,
            issuer: it?.issuer
              ? sanitizeText(String(it.issuer)).substring(0, 255)
              : null,
            serial_number: it?.serial_number
              ? sanitizeText(String(it.serial_number)).substring(0, 255)
              : null,
            subject: it?.subject
              ? sanitizeText(String(it.subject)).substring(0, 1000)
              : null,
            key_size: it?.key_size ? Number(it.key_size) : null,
            algorithm: it?.algorithm
              ? sanitizeText(String(it.algorithm)).substring(0, 100)
              : null,
            license_type: it?.license_type
              ? sanitizeText(String(it.license_type)).substring(0, 100)
              : null,
            vendor: it?.vendor
              ? sanitizeText(String(it.vendor)).substring(0, 255)
              : null,
            cost: it?.cost || it?.cost === 0 ? Number(it.cost) : null,
            renewal_url: it?.renewal_url
              ? String(it.renewal_url).trim().substring(0, 500)
              : null,
            renewal_date: it?.renewal_date
              ? String(it.renewal_date).trim()
              : null,
            contacts: it?.contacts
              ? sanitizeText(String(it.contacts)).substring(0, 500)
              : null,
            description: sanitizedDescription
              ? sanitizedDescription.substring(0, 10000)
              : null,
            notes: notes ? sanitizeText(notes).substring(0, 10000) : null,
            privileges,
            last_used: parseIntegrationDate(it?.last_used_at || it?.last_used),
            created_at: parseIntegrationDate(it?.created_at),
            imported_at: new Date(),
            ...(resolvers[itemIndex] || {}),
          };

          // Provenance-aware imports upsert by source identity (immune to
          // name/location drift); items that didn't bind to a scan fall
          // back to the pre-existing name+location match. See
          // importCleanup.js for why ambiguous legacy rows are never
          // retrofitted with guessed provenance. But if this item *did*
          // bind to a scan and no source-identity row exists, adopt a
          // pre-existing *unattributed* row at the same name+location
          // instead of creating a duplicate -- this is what makes an
          // auto-sync run (which always sends scan_id) converge onto a
          // token that a prior manual import created without one (e.g. a
          // stale/missing client scan_id), rather than shadowing it forever.
          let tok;
          const imported = await upsertImportedToken({ context: autoSyncRun,
            payload: tokenPayload, workspaceId, userId: req.user?.id ?? null, manual: !req.isWorkerCall,
            legacyLocation: legacyManagedIdentityLocation(it),
            assignMembership: (payload, options) => assignTokenContactGroups(payload, membership, options) });
          tok = imported.token;
          if (!imported.created) {
            updated.push(tok);
            try {
              await writeIntegrationAudit(req, {
                action: "TOKEN_UPDATED",
                targetType: "token",
                targetId: tok.id,
                channel: null,
                workspaceId,
                metadata: {
                  name: tok.name,
                  type: tok.type,
                  category: tok.category,
                  source: it?.source || "integration",
                  reason: "import_deduplication",
                },
              });
            } catch (_err) {
              logger.warn("Audit write failed", { error: _err.message });
            }
          } else {
            created.push(tok);
            try {
              await writeIntegrationAudit(req, {
                action: "TOKEN_IMPORTED",
                targetType: "token",
                targetId: tok.id,
                channel: null,
                workspaceId,
                metadata: {
                  name: tok.name,
                  type: tok.type,
                  category: tok.category,
                  source: it?.source || "integration",
                },
              });
            } catch (_err) {
              logger.warn("Audit write failed", { error: _err.message });
            }
          }
        } catch (e) {
          const errorMsg = e?.message || String(e);
          logger.warn("Integration import item validation failed", {
            item: it?.name || it?.location || "unknown",
            error: errorMsg,
            source: it?.source,
          });
          errors.push({
            item: it?.name || it?.location || "unknown",
            error: errorMsg,
            field: errorMsg.includes("name")
              ? "name"
              : errorMsg.includes("location")
                ? "location"
                : null,
          });
        }
      }
      // Remove previously imported tokens that are no longer present at the
      // source. Opt-in via the `cleanup` payload, driven by a backend-
      // persisted scan_id (see importCleanup.js for the full safety
      // contract) rather than a client-reconstructed scope.
      let cleanupDeleted = [];
      let autoCleanupResult = null;
      let cleanupStatus;
      await recordAutoSyncImportErrors(autoSyncRun, errors.length);
      if (effectiveCleanup && effectiveCleanup.enabled === true) {
        if (!req.isWorkerCall && errors.length) cleanupStatus = "skipped_import_errors";
        try {
          if (autoSyncRun) {
            if (errors.length === 0) autoCleanupResult = await reconcileAutoSyncRun(autoSyncRun, req.body?.auto_sync_scan_ids);
          } else if (!req.isWorkerCall && errors.length === 0) {
            // Require a successful import before using its scan for manual cleanup.
            // Unfenced legacy workers may import before activation, but never delete inventory.
            const cleanupResult = await cleanupObsoleteTokens({
              workspaceId,
              actorUserId: req.user?.id ?? null,
              auditMetadata: integrationAuthAuditMetadata(req),
              cleanup: effectiveCleanup,
              reason: "import_cleanup",
            });
            cleanupDeleted = cleanupResult.deleted;
            cleanupStatus = cleanupResult.status;
          }
        } catch (cleanupErr) {
          logger.error("Obsolete token cleanup failed", {
            error: cleanupErr.message,
            workspaceId,
          });
          if (autoSyncRun) {
            return res.status(409).json({
              error: "Auto-sync reconciliation failed; associations were retained",
              code: "AUTO_SYNC_RECONCILIATION_FAILED",
            });
          }
          if (!req.isWorkerCall) cleanupStatus = "failed";
        }
      }

      try {
        await writeIntegrationAudit(req, {
          action: "TOKENS_IMPORTED",
          targetType: "workspace",
          targetId: null,
          channel: null,
          workspaceId,
          metadata: {
            created_count: created.length,
            updated_count: updated.length,
            error_count: errors.length,
            ...(errors.length > 0
              ? { errors: summarizeImportErrors(errors) }
              : {}),
            filtered_out_count: filteredOutCount,
            deleted_count: autoCleanupResult?.deleted ?? cleanupDeleted.length,
            detached_count: autoCleanupResult?.detached || 0,
            source: "integration",
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      res.status(201).json({
        created_count: created.length,
        updated_count: updated.length,
        error_count: errors.length,
        filtered_out_count: filteredOutCount,
        deleted_count: autoCleanupResult?.deleted ?? cleanupDeleted.length,
        detached_count: autoCleanupResult?.detached || 0,
        cleanup_complete: autoCleanupResult?.complete ?? null,
        scan_complete: autoSyncRun?.scanComplete ?? null,
        ...(cleanupStatus ? { cleanup_status: cleanupStatus } : {}),
        deleted: cleanupDeleted,
        created,
        updated,
        errors,
      });
    } catch (e) {
      logger.error("Integration import failed", { error: e?.message });
      res.status(500).json({ error: "Integration import failed" });
    }
  },
);

module.exports = router;
