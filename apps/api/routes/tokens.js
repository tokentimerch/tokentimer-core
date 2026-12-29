const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { writeAudit } = require("../services/audit");
const { requireAuth } = require("../middleware/auth");
const { getTestApiLimiter } = require("../middleware/rateLimit");
const {
  validateToken,
  handleValidationErrors,
} = require("../middleware/validation");
const Token = require("../db/models/Token");
const { requireNotViewer } = require("../services/rbac");
const { sanitizeForLogging } = require("../utils/sanitize");
const {
  enrichTokenWithAlertState,
  enrichTokenWithAlertStateBestEffort,
  enrichTokensWithAlertState,
} = require("../services/alertEligibility");
const { fetchAlertLifecycle } = require("../services/alertLifecycle");
const { validateTypeCategoryUpdate } = require("../utils/tokenClassification");
const {
  interpretContactGroupWrite,
  normalizeAssignedGroupIds,
  canonicalLegacyContactGroupId,
} = require("../src/shared/contactGroups");
const { assertContactGroupIds } = require("../src/shared/assertContactGroupIds");

const router = require("express").Router();

const DATE_ONLY_PATTERN = /^(\d{4})-(\d{2})-(\d{2})(?:$|[T\s])/;
const CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED =
  "CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED";
const CERTIFICATE_TOKEN_TYPES = new Set([
  "ssl_cert",
  "tls_cert",
  "code_signing",
  "client_cert",
]);

const padDatePart = (value) => String(value).padStart(2, "0");

const formatLocalDateOnly = (date) =>
  [
    date.getFullYear(),
    padDatePart(date.getMonth() + 1),
    padDatePart(date.getDate()),
  ].join("-");

const formatUtcDateOnly = (date) =>
  [
    date.getUTCFullYear(),
    padDatePart(date.getUTCMonth() + 1),
    padDatePart(date.getUTCDate()),
  ].join("-");

const normalizeDateOnlyInput = (value) => {
  const raw = String(value || "").trim();
  const match = raw.match(DATE_ONLY_PATTERN);
  if (match) {
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    const date = new Date(Date.UTC(year, month - 1, day));
    if (
      date.getUTCFullYear() !== year ||
      date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day
    ) {
      return null;
    }
    return `${match[1]}-${match[2]}-${match[3]}`;
  }

  const date = new Date(raw);
  if (Number.isNaN(date.getTime())) return null;
  return formatUtcDateOnly(date);
};

function isCertificateToken(token) {
  const category = String(token?.category || "").toLowerCase();
  const type = String(token?.type || "").toLowerCase();
  return category === "cert" || CERTIFICATE_TOKEN_TYPES.has(type);
}

function hasBodyField(body, key) {
  return Object.prototype.hasOwnProperty.call(body || {}, key);
}

function interpretTokenMembership(body, { isCreate }) {
  try {
    const interpreted = interpretContactGroupWrite({
      contactGroupIds: body?.contact_group_ids,
      contactGroupId: body?.contact_group_id,
      hasPlural: hasBodyField(body, "contact_group_ids"),
      hasSingular: hasBodyField(body, "contact_group_id"),
    });
    if (isCreate && interpreted.action === "omit") {
      return { action: "set", ids: [] };
    }
    return interpreted;
  } catch (err) {
    if (err?.code === "VALIDATION_ERROR") err.statusCode = 400;
    throw err;
  }
}

function invalidContactGroupResponse(res, membershipError) {
  return res.status(400).json({
    error: membershipError?.message || "Invalid contact_group_id for workspace",
    code: "VALIDATION_ERROR",
  });
}

async function assertMembershipIfSet(workspaceId, membership) {
  if (!workspaceId || membership.action !== "set") return;
  await assertContactGroupIds(pool, workspaceId, membership.ids);
}

function applyMembershipToTokenData(tokenData, membership) {
  if (membership.action !== "set") return tokenData;
  tokenData.contact_group_ids = membership.ids;
  return tokenData;
}

async function attachInventoryLinks(tokens) {
  const list = (Array.isArray(tokens) ? tokens : [tokens]).filter(Boolean);
  for (const token of list) {
    token.contact_group_ids = Array.isArray(token.contact_group_ids)
      ? normalizeAssignedGroupIds(token.contact_group_ids)
      : [];
  }

  const workspaceIds = [];
  const tokenIds = [];
  const seenWs = new Set();
  const seenTok = new Set();
  for (const token of list) {
    if (!token.workspace_id || token.id == null) continue;
    const wsKey = String(token.workspace_id);
    if (!seenWs.has(wsKey)) {
      seenWs.add(wsKey);
      workspaceIds.push(token.workspace_id);
    }
    if (!seenTok.has(token.id)) {
      seenTok.add(token.id);
      tokenIds.push(token.id);
    }
  }
  if (workspaceIds.length === 0 || tokenIds.length === 0) return tokens;

  const result = await pool.query(
    `SELECT token_id, contact_group_id, NULL::text AS automation_expiry
       FROM token_contact_groups
      WHERE workspace_id = ANY($1::uuid[]) AND token_id = ANY($2::int[])
      UNION ALL
     SELECT a.inventory_token_id, NULL, (a.expires_at AT TIME ZONE 'UTC')::date::text
       FROM workspace_automation_tokens a
       JOIN tokens t ON t.id = a.inventory_token_id AND t.workspace_id = a.workspace_id
      WHERE a.workspace_id = ANY($1::uuid[]) AND a.inventory_token_id = ANY($2::int[])`,
    [workspaceIds, tokenIds],
  );
  const grouped = new Map();
  const automationExpiries = new Map();
  for (const row of result.rows || []) {
    const tokenId = Number(row.token_id);
    if (row.automation_expiry) {
      automationExpiries.set(tokenId, row.automation_expiry);
      continue;
    }
    if (!grouped.has(tokenId)) grouped.set(tokenId, []);
    grouped.get(tokenId).push(row.contact_group_id);
  }
  for (const token of list) {
    if (!token.workspace_id || token.id == null) continue;
    const ids = normalizeAssignedGroupIds(
      grouped.get(Number(token.id)) || grouped.get(token.id) || [],
    );
    token.contact_group_ids = ids;
    token.contact_group_id = canonicalLegacyContactGroupId(ids);
    const expiry = automationExpiries.get(Number(token.id));
    if (expiry) token.automation_token_expires_on = expiry;
  }
  return tokens;
}

async function isManagedBackedCertificateToken(token) {
  // Deliberately classification-independent: the token's type/category are
  // mutable through the update route, so managed backing must be derived
  // solely from managed_certificates.token_id or the retire-first delete
  // gate could be bypassed by reclassifying the token before deletion.
  if (!token?.workspace_id) return false;

  const result = await pool.query(
    `SELECT 1
       FROM managed_certificates
      WHERE workspace_id = $1
        AND token_id = $2
      LIMIT 1`,
    [token.workspace_id, token.id],
  );
  return result.rowCount > 0;
}

async function canReadToken(token, userId) {
  if (token.workspace_id) {
    const membership = await pool.query(
      "SELECT 1 FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",
      [token.workspace_id, userId],
    );
    return membership.rowCount > 0;
  }
  return token.user_id === userId;
}

// --- TOKEN MANAGEMENT ROUTES ---

// Get tokens (scoped by workspace membership). Optional ?workspace_id=...
router.get(
  "/api/tokens",
  getTestApiLimiter(),
  requireAuth,
  async (req, res) => {
    try {
      const userId = req.user.id;
      const workspaceId = req.query.workspace_id
        ? String(req.query.workspace_id)
        : null;
      const limit = Math.max(
        1,
        Math.min(2000, parseInt(req.query.limit || "500", 10)),
      );
      const offset = Math.max(0, parseInt(req.query.offset || "0", 10));
      const sort = String(req.query.sort || "created_desc").toLowerCase();
      const q = String(req.query.q || "").trim();
      let sectionFilters = [];
      if (req.query.section !== undefined) {
        const s = String(req.query.section).trim();
        if (s === "__none__") {
          sectionFilters = ["__NONE_NULL__"];
        } else if (s.length > 0) {
          sectionFilters = s
            .split(",")
            .map((part) => part.trim())
            .filter(Boolean);
        }
      }
      // Normalize category filters: support category, category[], and comma-separated strings
      const rawCategory =
        req.query.category !== undefined
          ? req.query.category
          : req.query["category[]"] !== undefined
            ? req.query["category[]"]
            : undefined;
      let categories = [];
      if (Array.isArray(rawCategory)) {
        categories = rawCategory.map((c) => String(c).toLowerCase());
      } else if (typeof rawCategory === "string" && rawCategory.length > 0) {
        categories = rawCategory
          .split(",")
          .map((c) => c.trim().toLowerCase())
          .filter(Boolean);
      }

      // Prefix with "tokens." to avoid ambiguity when LEFT JOINing domain_monitors
      // id tiebreaker keeps LIMIT/OFFSET pages distinct when the sort key ties
      // (bulk inserts often share created_at / imported_at / expiration).
      const sortSql =
        sort === "expiration_asc"
          ? "tokens.expiration ASC NULLS LAST, tokens.id ASC"
          : sort === "expiration_desc"
            ? "tokens.expiration DESC NULLS LAST, tokens.id DESC"
            : sort === "name_asc"
              ? "LOWER(tokens.name) ASC, tokens.id ASC"
              : sort === "last_used_desc"
                ? "tokens.last_used DESC NULLS LAST, tokens.id DESC"
                : sort === "last_used_asc"
                  ? "tokens.last_used ASC NULLS LAST, tokens.id ASC"
                  : sort === "imported_desc"
                    ? "tokens.imported_at DESC NULLS LAST, tokens.id DESC"
                    : sort === "imported_asc"
                      ? "tokens.imported_at ASC NULLS LAST, tokens.id ASC"
                      : "tokens.created_at DESC NULLS LAST, tokens.id DESC"; // created_desc default

      let p = 2;
      // Keep list visibility consistent with the token details route.
      const whereParts = [
        `((tokens.workspace_id IS NULL AND tokens.user_id = $1) OR EXISTS (
          SELECT 1 FROM workspace_memberships wm
          WHERE wm.workspace_id = tokens.workspace_id AND wm.user_id = $1
        ))`,
      ];
      const params = [userId];
      if (workspaceId) {
        whereParts.push(`tokens.workspace_id = $${p}`);
        params.push(workspaceId);
        p++;
      }
      if (categories.length > 0) {
        whereParts.push(`LOWER(tokens.category) = ANY($${p}::text[])`);
        params.push(categories);
        p++;
      }
      if (sectionFilters.length > 0) {
        if (sectionFilters.includes("__NONE_NULL__")) {
          whereParts.push(
            "(tokens.section IS NULL OR cardinality(tokens.section) = 0)",
          );
        } else {
          // Use overlap operator (&&) to match ANY of the selected sections
          whereParts.push(`tokens.section && $${p}::text[]`);
          params.push(sectionFilters);
          p++;
        }
      }
      if (q.length > 0) {
        whereParts.push(
          `(
          LOWER(tokens.name) LIKE LOWER($${p}) OR
          LOWER(tokens.subject) LIKE LOWER($${p}) OR
          LOWER(tokens.issuer) LIKE LOWER($${p}) OR
          LOWER(tokens.used_by) LIKE LOWER($${p}) OR
          LOWER(tokens.location) LIKE LOWER($${p})
        )`,
        );
        params.push(`%${q}%`);
        p++;
      }
      const whereSql = whereParts.join(" AND ");

      // 1. Fetch items page (with endpoint monitor health data)
      const itemsSql = `
      SELECT tokens.*, EXISTS (
               SELECT 1 FROM auto_sync_token_links l WHERE l.token_id = tokens.id
             ) AS auto_sync_observed,
             dm.last_health_status AS monitor_health_status,
             dm.last_health_response_ms AS monitor_response_ms, dm.url AS monitor_url
      FROM tokens
      LEFT JOIN domain_monitors dm ON dm.token_id = tokens.id
      WHERE ${whereSql}
      ORDER BY ${sortSql}
      LIMIT $${p} OFFSET $${p + 1}
    `;
      const itemsRes = await pool.query(itemsSql, [...params, limit, offset]);
      const items = await enrichTokensWithAlertState(
        itemsRes.rows.map((t) => Token.convertNumericFields(t)),
      );
      await attachInventoryLinks(items);

      // 2. Fetch total count and facets in a single optimized query using CTEs
      const statsSql = `
      WITH filtered_tokens AS (
        SELECT category, section FROM tokens WHERE ${whereSql}
      ),
      total_count AS (
        SELECT COUNT(*)::int AS c FROM filtered_tokens
      ),
      category_facets AS (
        SELECT LOWER(category) AS category, COUNT(*)::int AS c
        FROM filtered_tokens
        GROUP BY LOWER(category)
      ),
      section_labels AS (
        -- Optimized single-pass unnest for all matching tokens
        SELECT unnest(CASE 
          WHEN section IS NULL OR cardinality(section) = 0 THEN ARRAY[NULL] 
          ELSE section 
        END) AS label
        FROM filtered_tokens
      ),
      section_facets AS (
        SELECT COALESCE(trim(label), '') AS section, COUNT(*)::int AS c
        FROM section_labels
        GROUP BY section
      )
      SELECT 
        (SELECT c FROM total_count) as total,
        (SELECT json_agg(cf) FROM (SELECT category, c FROM category_facets ORDER BY category ASC) cf) as category_facets,
        (SELECT json_agg(sf) FROM (SELECT section, c FROM section_facets WHERE c > 0 ORDER BY section ASC) sf) as section_facets
    `;

      const statsRes = await pool.query(statsSql, params);
      const stats = statsRes.rows[0] || {};

      const total = stats.total || 0;
      const facets = {
        category: stats.category_facets || [],
        section: stats.section_facets || [],
      };

      res.json({ items, total, facets });
    } catch (error) {
      logger.error("Error fetching tokens:", {
        error: error.message,
        stack: error.stack,
      });
      res
        .status(500)
        .json({ error: "Failed to fetch tokens", code: "INTERNAL_ERROR" });
    }
  },
);

// Get a token's persisted alert history. This deliberately shares the normal
// token-read authorization path, including viewer access, and remains read-only.
router.get(
  "/api/tokens/:id/alert-timeline",
  getTestApiLimiter(),
  requireAuth,
  async (req, res) => {
    try {
      const tokenId = parseInt(req.params.id, 10);
      const token = Number.isInteger(tokenId)
        ? await Token.findById(tokenId)
        : null;

      if (!token) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }

      if (!(await canReadToken(token, req.user.id))) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }

      return res.json(
        await fetchAlertLifecycle({
          tokenId,
          limit: req.query.limit,
          offset: req.query.offset,
        }),
      );
    } catch (error) {
      logger.error("Error fetching token alert timeline", {
        error: error.message,
        tokenId: req.params?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to fetch alert timeline",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// Former configuration identities remain readable after configuration deletion.
router.get("/api/tokens/:id/auto-sync-provenance", getTestApiLimiter(), requireAuth, async (req, res) => {
  try {
    const tokenId = Number(req.params.id);
    const limit = req.query.limit === undefined ? 25 : Number(req.query.limit);
    const before = req.query.before === undefined ? null : String(req.query.before);
    if (!Number.isSafeInteger(tokenId) || !Number.isInteger(limit) || limit < 1 || limit > 100 ||
        (before !== null && !/^[1-9]\d{0,18}$/.test(before))) return res.status(400).json({ error: "Invalid pagination" });
    const token = await Token.findById(tokenId);
    if (!token || !(await canReadToken(token, req.user.id))) return res.status(404).json({ error: "Token not found" });
    const active = await pool.query(`SELECT c.id AS config_id, c.connection_key AS name, c.provider
      FROM auto_sync_token_links l JOIN auto_sync_configs c ON c.id = l.config_id
      WHERE l.token_id = $1 AND c.workspace_id = $2 ORDER BY c.connection_key, c.id`, [tokenId, token.workspace_id]);
    const events = await pool.query(`SELECT id, config_id, config_name, run_id, event, reason, occurred_at
      FROM auto_sync_token_link_events WHERE token_id_snapshot = $1 AND workspace_id = $2
      AND ($3::bigint IS NULL OR id < $3) ORDER BY id DESC LIMIT $4`, [tokenId, token.workspace_id, before, limit + 1]);
    const items = events.rows.slice(0, limit);
    res.json({ managed: token.auto_sync_managed === true, configurations: active.rows, items,
      next_before: events.rows.length > limit ? String(items.at(-1).id) : null });
  } catch (error) {
    logger.error("Auto-sync provenance lookup failed", { error: error.message });
    res.status(500).json({ error: "Failed to fetch auto-sync provenance" });
  }
});

// Get specific token by ID
router.get(
  "/api/tokens/:id",
  getTestApiLimiter(),
  requireAuth,
  async (req, res) => {
    try {
      const tokenId = parseInt(req.params.id);
      const token = await Token.findById(tokenId);

      if (!token) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }

      // Ensure user can only access tokens in their workspaces (or legacy own)
      if (!(await canReadToken(token, req.user.id))) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }

      await attachInventoryLinks(token);
      res.json(await enrichTokenWithAlertState(token));
    } catch (error) {
      logger.error("Error fetching token:", {
        error: error.message,
        stack: error.stack,
      });
      res
        .status(500)
        .json({ error: "Failed to fetch token", code: "INTERNAL_ERROR" });
    }
  },
);

// Create new token
router.post(
  "/api/tokens",
  getTestApiLimiter(),
  requireAuth,
  validateToken,
  handleValidationErrors,
  async (req, res) => {
    try {
      const {
        name,
        type,
        expiresAt,
        category,
        section,
        domains,
        location,
        used_by,
        issuer,
        serial_number,
        subject,
        key_size,
        algorithm,
        license_type,
        vendor,
        cost,
        renewal_url,
        renewal_date,
        contacts,
        description,
        notes,
        privileges,
        last_used,
        imported_at,
        created_at,
        certopsApiTokenId,
      } = req.body;

      // Log the request for debugging
      logger.info("Token creation request", {
        userId: req.user?.id,
        type,
        category,
        expiresAt,
        cost,
        ip: req.ip,
      });

      // Note: Validation is now handled by express-validator middleware

      // Date handling - if expiration is not provided, default to "never expires" (2099-12-31)
      const NEVER_EXPIRES_DATE = "2099-12-31";
      let expiration;
      if (
        !expiresAt ||
        expiresAt === "" ||
        expiresAt === null ||
        expiresAt === undefined
      ) {
        expiration = NEVER_EXPIRES_DATE;
      } else {
        const expDate = new Date(expiresAt);

        // Check for very far future dates (warn but allow)
        const maxDate = new Date();
        maxDate.setFullYear(maxDate.getFullYear() + 100); // 100 years from now
        if (expDate > maxDate) {
          logger.warn("Token created with far future expiration", {
            userId: req.user.id,
            expirationDate: expDate.toISOString(),
            tokenType: type,
          });
        }

        // Format date as YYYY-MM-DD for PostgreSQL DATE type
        expiration = expDate.toISOString().split("T")[0];
      }
      const workspaceId = req.body?.workspace_id
        ? String(req.body.workspace_id)
        : null;
      if (!workspaceId) {
        return res.status(400).json({
          error: "workspace_id is required",
          code: "VALIDATION_ERROR",
        });
      }
      // Membership enforcement: creator must belong to the workspace and not be a viewer
      const mres = await pool.query(
        "SELECT role FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",
        [workspaceId, req.user.id],
      );
      const creatorRole = mres.rows?.[0]?.role || null;
      if (!creatorRole)
        return res.status(403).json({ error: "Forbidden", code: "FORBIDDEN" });
      if (!["admin", "workspace_manager"].includes(String(creatorRole))) {
        return res
          .status(403)
          .json({ error: "Forbidden: insufficient role", code: "FORBIDDEN" });
      }

      // Validate domains array if provided
      let domainsArray = null;
      if (domains) {
        if (Array.isArray(domains)) {
          domainsArray = domains.filter((domain) => domain && domain.trim());
        } else if (typeof domains === "string") {
          domainsArray = domains
            .split(",")
            .map((d) => d.trim())
            .filter((d) => d);
        }
        // Convert empty arrays to null for consistency
        if (domainsArray && domainsArray.length === 0) {
          domainsArray = null;
        }
      }

      // Process cost with validation
      let costValue = null;
      if (cost !== undefined && cost !== null && cost !== "") {
        costValue = parseFloat(cost);
        if (isNaN(costValue) || costValue < 0 || costValue > 999999999999.99) {
          return res.status(400).json({
            error: "Validation failed",
            code: "VALIDATION_ERROR",
            details: ["Cost must be a positive number less than 1 trillion"],
          });
        }
      }

      // Process key_size with validation
      let keySizeValue = null;
      if (key_size !== undefined && key_size !== null && key_size !== "") {
        keySizeValue = parseInt(key_size);
        if (isNaN(keySizeValue) || keySizeValue <= 0) {
          return res.status(400).json({
            error: "Validation failed",
            code: "VALIDATION_ERROR",
            details: ["Key size must be a positive integer"],
          });
        }
      }

      // Validate conditional fields based on type
      if (
        algorithm &&
        ![
          "encryption_key",
          "ssh_key",
          "ssl_cert",
          "tls_cert",
          "code_signing",
          "client_cert",
          "secret",
        ].includes(type)
      ) {
        return res.status(400).json({
          error:
            "Algorithm is only valid for encryption keys, SSH keys, secrets, and certificates",
          code: "VALIDATION_ERROR",
        });
      }
      if (
        keySizeValue &&
        ![
          "encryption_key",
          "ssh_key",
          "ssl_cert",
          "tls_cert",
          "code_signing",
          "client_cert",
          "secret",
        ].includes(type)
      ) {
        return res.status(400).json({
          error:
            "Key size is only valid for encryption keys, SSH keys, secrets, and certificates",
          code: "VALIDATION_ERROR",
        });
      }

      // Category-specific validation - Only validate what's actually required
      // Domains are optional for certificates, so no validation needed

      // All fields except name, category, type, and expiration are optional
      // No additional validation needed for specific categories

      // Normalize section to array format (split any combined strings within arrays)
      const normalizeSectionArray = (input) => {
        if (!input) return null;
        const parts = Array.isArray(input) ? input : String(input).split(",");
        const flat = parts
          .flatMap((p) => (typeof p === "string" ? p.split(",") : [p]))
          .map((s) => (typeof s === "string" ? s.trim() : s))
          .filter(Boolean);
        return flat.length > 0 ? [...new Set(flat)] : null;
      };

      const tokenData = {
        userId: req.user.id,
        name: name.trim(),
        type,
        expiration,
        category,
        section: normalizeSectionArray(section),
        domains: domainsArray,
        location: location?.trim() || null,
        used_by: used_by?.trim() || null,
        issuer: issuer?.trim() || null,
        serial_number: serial_number?.trim() || null,
        subject: subject?.trim() || null,
        key_size: keySizeValue,
        algorithm: algorithm?.trim() || null,
        license_type: license_type?.trim() || null,
        vendor: vendor?.trim() || null,
        cost: costValue,
        renewal_url: renewal_url?.trim() || null,
        renewal_date: renewal_date?.trim() || null,
        contacts: contacts?.trim() || null,
        description: description?.trim() || null,
        notes: notes?.trim() || null,
      };

      // Check for duplicate token (same name + location in same workspace)
      const existingToken = await Token.findByNameLocationAndWorkspace(
        tokenData.name,
        tokenData.location,
        workspaceId,
      );

      if (existingToken) {
        // If duplicate exists and client didn't explicitly confirm, return warning
        if (!req.body.confirm_duplicate) {
          return res.status(409).json({
            error: "Token with same name and location already exists",
            code: "DUPLICATE_TOKEN",
            existing_token: {
              id: existingToken.id,
              name: existingToken.name,
              location: existingToken.location,
              expiration: existingToken.expiration,
            },
            message: `A token named "${tokenData.name}"${tokenData.location ? ` at location "${tokenData.location}"` : ""} already exists in this workspace. Creating this token will update the existing one.`,
          });
        }
        let updateMembership;
        try {
          updateMembership = interpretTokenMembership(req.body, {
            isCreate: false,
          });
          await assertMembershipIfSet(workspaceId, updateMembership);
        } catch (err) {
          if (err?.code === "VALIDATION_ERROR") {
            return invalidContactGroupResponse(res, err);
          }
          throw err;
        }
        applyMembershipToTokenData(tokenData, updateMembership);
        // A confirmed manual import adopts inventory from auto-sync management.
        if (expiration === existingToken.expiresAt) delete tokenData.expiration;
        const updatedToken = await Token.update(existingToken.id, {
          ...tokenData,
          auto_sync_managed: false,
          created_at: tokenData.created_at, // Allow updating to null if not found in latest import
        }, { manualExpirationSnapshot: existingToken.expiresAt });
        await attachInventoryLinks(updatedToken);
        // Audit: token updated via creation endpoint
        try {
          await writeAudit({
            actorUserId: req.user.id,
            subjectUserId: req.user.id,
            action: "TOKEN_UPDATED",
            targetType: "token",
            targetId: updatedToken.id,
            channel: null,
            workspaceId,
            metadata: {
              name: updatedToken.name,
              type: updatedToken.type,
              category: updatedToken.category,
              reason: "duplicate_creation_confirmed",
            },
          });
        } catch (_err) {
          logger.warn("Audit write failed", { error: _err.message });
        }
        logger.info("Token updated via creation endpoint (duplicate)", {
          tokenId: updatedToken.id,
          userId: req.user.id,
        });
        return res
          .status(200)
          .json(await enrichTokenWithAlertStateBestEffort(updatedToken));
      }

      logger.info("Creating token with data:", {
        userId: tokenData.userId,
        name: tokenData.name,
        type: tokenData.type,
        category: tokenData.category,
        expiration: tokenData.expiration,
      });

      // Validate contact_group_id / contact_group_ids against workspace JSON
      let createMembership;
      try {
        createMembership = interpretTokenMembership(req.body, {
          isCreate: true,
        });
        await assertMembershipIfSet(workspaceId, createMembership);
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res, err);
        }
        throw err;
      }

      const tokenDataWithGroup = applyMembershipToTokenData(
        { ...tokenData },
        createMembership,
      );

      // Validate certopsApiTokenId belongs to this workspace before linking,
      // so a token in one workspace can't be wired to another workspace's
      // CertOps machine token (and inherit its future revoke-cascade delete).
      let normalizedCertOpsApiTokenId = null;
      if (certopsApiTokenId) {
        const certopsTokenCheck = await pool.query(
          "SELECT 1 FROM api_tokens WHERE id = $1 AND workspace_id = $2",
          [certopsApiTokenId, workspaceId],
        );
        if (certopsTokenCheck.rowCount === 0) {
          return res.status(400).json({
            error: "certopsApiTokenId does not belong to this workspace",
            code: "VALIDATION_ERROR",
          });
        }
        normalizedCertOpsApiTokenId = certopsApiTokenId;
      }

      const token = await Token.create({
        ...tokenDataWithGroup,
        workspaceId,
        created_by: req.user.id,
        privileges,
        last_used,
        imported_at: imported_at || null,
        created_at: created_at || null,
        certops_api_token_id: normalizedCertOpsApiTokenId,
      });
      // Audit: token created
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "TOKEN_CREATED",
          targetType: "token",
          targetId: token.id,
          channel: null,
          workspaceId,
          metadata: {
            name: token.name,
            type: token.type,
            category: token.category,
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed", { error: _err.message });
      }
      logger.info("Token created successfully", {
        tokenId: token.id,
        userId: req.user.id,
        type: token.type,
        category: token.category,
      });
      await attachInventoryLinks(token);
      res.status(201).json(await enrichTokenWithAlertStateBestEffort(token));
    } catch (error) {
      if (error?.code === "VERIFIED_CERTIFICATE_EXPIRY_REQUIRED" || error?.code === "AUTOMATION_TOKEN_EXPIRY_MANAGED") {
        return res.status(409).json({ error: error.message, code: error.code });
      }
      if (error?.code === "VALIDATION_ERROR") {
        return invalidContactGroupResponse(res);
      }
      logger.error("Token creation error:", error.message);
      logger.error("Token creation error stack:", error.stack);
      logger.error("Request details:", {
        user: req.user?.id,
        body: sanitizeForLogging(req.body),
        path: req.path,
      });
      res
        .status(500)
        .json({ error: "Failed to create token", code: "INTERNAL_ERROR" });
    }
  },
);

// Bulk update tokens (supports section assignment).
// MUST be registered before PUT /api/tokens/:id so Express does not treat the
// literal "bulk" as an integer :id parameter.
// Mirrors the shape and authorization of DELETE /api/tokens/bulk.
router.put(
  "/api/tokens/bulk",
  getTestApiLimiter(),
  requireAuth,
  requireNotViewer,
  async (req, res) => {
    const { ids, section } = req.body;

    if (!Array.isArray(ids) || ids.length === 0) {
      return res
        .status(400)
        .json({ error: "No token IDs provided", code: "VALIDATION_ERROR" });
    }

    if (ids.length > 500) {
      return res.status(400).json({
        error: "Cannot update more than 500 tokens at once",
        code: "VALIDATION_ERROR",
      });
    }

    if (section === undefined) {
      return res
        .status(400)
        .json({ error: "No fields to update", code: "VALIDATION_ERROR" });
    }

    // Normalize section using the same rules as PUT /api/tokens/:id
    let normalizedSection;
    try {
      if (section === null) {
        normalizedSection = null;
      } else {
        const parts = Array.isArray(section)
          ? section
          : String(section).split(",");
        if (Array.isArray(section) && section.length > 50) {
          throw new Error("Too many labels (max 50)");
        }
        if (typeof section === "string" && section.length > 255) {
          throw new Error("Section text must be less than 255 characters");
        }
        const flat = parts
          .flatMap((p) => (typeof p === "string" ? p.split(",") : [p]))
          .map((s) => (typeof s === "string" ? s.trim() : s))
          .filter(Boolean);
        for (const s of flat) {
          if (typeof s !== "string") {
            throw new Error("Labels must be strings");
          }
          if (s.length > 120) {
            throw new Error("Each label must be less than 120 characters");
          }
          if (/[<>]/.test(s)) {
            throw new Error("Labels cannot contain HTML tags");
          }
        }
        normalizedSection = flat.length > 0 ? [...new Set(flat)] : null;
      }
    } catch (e) {
      return res
        .status(400)
        .json({ error: e.message, code: "VALIDATION_ERROR" });
    }

    try {
      const userId = req.user.id;

      // 1. Fetch all requested tokens to check ownership/workspace permissions in one go
      const tokensRes = await pool.query(
        "SELECT id, name, workspace_id, user_id FROM tokens WHERE id = ANY($1::int[])",
        [ids],
      );
      const existingTokens = tokensRes.rows;
      const existingIds = new Set(existingTokens.map((t) => t.id));

      const results = {
        success: [],
        failed: [],
      };

      for (const id of ids) {
        if (!existingIds.has(parseInt(id))) {
          results.failed.push({ id, reason: "Not found" });
        }
      }

      // 2. Filter tokens by role (core never checks is_frozen)
      const authorizedTokens = [];
      const workspaceIds = [
        ...new Set(
          existingTokens
            .filter((t) => t.workspace_id)
            .map((t) => t.workspace_id),
        ),
      ];

      const rolesMap = new Map();
      if (workspaceIds.length > 0) {
        const rolesRes = await pool.query(
          "SELECT workspace_id, role FROM workspace_memberships WHERE user_id = $1 AND workspace_id = ANY($2::uuid[])",
          [userId, workspaceIds],
        );
        rolesRes.rows.forEach((r) => rolesMap.set(r.workspace_id, r.role));
      }

      for (const token of existingTokens) {
        let canUpdate = false;
        if (token.workspace_id) {
          const role = rolesMap.get(token.workspace_id);
          canUpdate = role === "admin" || role === "workspace_manager";
        } else {
          canUpdate = token.user_id === userId;
        }

        if (canUpdate) {
          authorizedTokens.push(token);
        } else {
          results.failed.push({ id: token.id, reason: "Forbidden" });
        }
      }

      const authorizedIds = authorizedTokens.map((t) => t.id);

      if (authorizedIds.length > 0) {
        // 3. Single SQL UPDATE for all authorized tokens
        await pool.query(
          "UPDATE tokens SET section = $1::text[], updated_at = NOW() WHERE id = ANY($2::int[])",
          [normalizedSection, authorizedIds],
        );

        // 4. Audit per token to keep parity with PUT /api/tokens/:id
        for (const token of authorizedTokens) {
          results.success.push(token.id);
          try {
            await writeAudit({
              actorUserId: userId,
              subjectUserId: userId,
              action: "TOKEN_UPDATED",
              targetType: "token",
              targetId: token.id,
              channel: null,
              workspaceId: token.workspace_id || null,
              metadata: {
                fields: ["section"],
                bulk: true,
                name: token.name,
              },
            });
          } catch (_) {
            /* ignore audit errors */
          }
        }
      }

      res.json({
        message: `Processed ${ids.length} tokens`,
        successCount: results.success.length,
        failedCount: results.failed.length,
        results,
      });
    } catch (error) {
      logger.error("Error in bulk token update:", {
        error: error.message,
        stack: error.stack,
        userId: req.user?.id,
      });
      res.status(500).json({ error: "Failed to process bulk update" });
    }
  },
);

// Update token
router.put(
  "/api/tokens/:id",
  getTestApiLimiter(),
  requireAuth,
  async (req, res) => {
    const { id } = req.params;
    const {
      name,
      expiresAt,
      expiration, // Also accept 'expiration' field for compatibility
      type,
      category,
      section,
      domains,
      location,
      used_by,
      issuer,
      serial_number,
      subject,
      key_size,
      algorithm,
      license_type,
      vendor,
      cost,
      renewal_url,
      renewal_date,
      contacts,
      description,
      notes,
      privileges,
      last_used,
    } = req.body;

    try {
      // Authorization: allow owners OR workspace admins/managers for workspace-scoped tokens
      const existingToken = await Token.findById(id);
      if (!existingToken) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }
      if (existingToken.workspace_id) {
        const canUpdate =
          (
            await pool.query(
              "SELECT 1 FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2 AND role IN ('admin','workspace_manager')",
              [existingToken.workspace_id, req.user.id],
            )
          ).rowCount > 0;
        if (!canUpdate) {
          return res
            .status(403)
            .json({ error: "Forbidden", code: "FORBIDDEN" });
        }
      } else if (existingToken.user_id !== req.user.id) {
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }

      // Validate name length if provided
      if (name !== undefined && name !== null) {
        const trimmedName = name.trim();
        if (trimmedName.length < 1 || trimmedName.length > 255) {
          return res.status(400).json({
            error: "Validation failed",
            code: "VALIDATION_ERROR",
            details: ["Token name must be between 1 and 255 characters"],
          });
        }
      }

      // Same rules as create; an unchanged stored pair is never re-judged.
      const classificationError = validateTypeCategoryUpdate(
        { type, category },
        existingToken,
      );
      if (classificationError) {
        return res.status(400).json({
          error: "Validation failed",
          code: "VALIDATION_ERROR",
          details: [classificationError],
        });
      }

      // Defense in depth: a managed-backed token must keep a certificate
      // classification. Deletion is already gated independently of the
      // classification, but allowing the reclassification would still leave
      // the inventory pointing at a token the UI no longer treats as a cert.
      if (type !== undefined || category !== undefined) {
        const nextClassification = {
          type: type !== undefined ? type : existingToken.type,
          category: category !== undefined ? category : existingToken.category,
        };
        if (
          isCertificateToken(existingToken) &&
          !isCertificateToken(nextClassification) &&
          (await isManagedBackedCertificateToken(existingToken))
        ) {
          return res.status(409).json({
            error:
              "Managed certificates must be retired before reclassification",
            code: CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED,
          });
        }
      }

      // Validate domains array if provided
      let domainsArray = undefined; // Use undefined to indicate not provided
      if (domains !== undefined) {
        if (domains === null || domains === "") {
          domainsArray = null;
        } else if (Array.isArray(domains)) {
          domainsArray = domains.filter((domain) => domain && domain.trim());
        } else if (typeof domains === "string") {
          domainsArray = domains
            .split(",")
            .map((d) => d.trim())
            .filter((d) => d);
        }
        // Convert empty arrays to null for consistency
        if (domainsArray && domainsArray.length === 0) {
          domainsArray = null;
        }
      }

      // All fields except name, category, type, and expiration are optional
      // No additional validation needed for specific categories during updates

      // Validate cost if provided
      let costValue = cost === undefined ? undefined : null;
      if (cost !== undefined && cost !== null && cost !== "") {
        const costNum = parseFloat(cost);
        if (isNaN(costNum) || costNum < 0) {
          return res.status(400).json({
            error: "Cost must be a valid positive number",
            code: "VALIDATION_ERROR",
          });
        }
        if (costNum > 999999999999.99) {
          return res.status(400).json({
            error: "Cost must be less than 1 trillion (1,000,000,000,000)",
            code: "VALIDATION_ERROR",
          });
        }
        costValue = costNum;
      }

      // Validate key_size if provided
      let keySizeValue = key_size === undefined ? undefined : null;
      if (key_size !== undefined && key_size !== null && key_size !== "") {
        const keySizeNum = parseInt(key_size);
        if (isNaN(keySizeNum) || keySizeNum <= 0) {
          return res.status(400).json({
            error: "Key size must be a valid positive integer",
            code: "VALIDATION_ERROR",
          });
        }
        keySizeValue = keySizeNum;
      }

      // Validate and convert expiresAt/expiration if provided
      const NEVER_EXPIRES_DATE = "2099-12-31";
      let expirationDate;
      const hasExpiresAt = Object.prototype.hasOwnProperty.call(
        req.body,
        "expiresAt",
      );
      const hasExpiration = Object.prototype.hasOwnProperty.call(
        req.body,
        "expiration",
      );
      const expirationProvided = hasExpiresAt || hasExpiration;
      const dateToValidate = hasExpiresAt ? expiresAt : expiration; // Accept either field name
      if (expirationProvided) {
        if (
          dateToValidate === undefined ||
          dateToValidate === null ||
          dateToValidate === ""
        ) {
          expirationDate = NEVER_EXPIRES_DATE;
        } else {
          const normalizedExpirationDate =
            normalizeDateOnlyInput(dateToValidate);
          if (!normalizedExpirationDate) {
            return res.status(400).json({
              error: "Validation failed",
              code: "VALIDATION_ERROR",
              details: ["Invalid expiration date format"],
            });
          }

          const existingExpiresAt = existingToken.expiresAt || null;
          if (
            normalizedExpirationDate <= formatLocalDateOnly(new Date()) &&
            normalizedExpirationDate !== existingExpiresAt
          ) {
            // A stale reminder can still be corrected after the credential expires.
            // The write itself checks the linked token's exact date.
            await attachInventoryLinks(existingToken);
            if (!existingToken.automation_token_expires_on) {
              return res.status(400).json({
                error: "Validation failed",
                code: "VALIDATION_ERROR",
                details: ["Expiration date must be in the future"],
              });
            }
          }
          expirationDate = normalizedExpirationDate;
        }
      }

      // Validate conditional fields based on existing or new type
      const tokenType = type || existingToken.type;
      if (
        algorithm &&
        ![
          "encryption_key",
          "ssh_key",
          "ssl_cert",
          "tls_cert",
          "code_signing",
          "client_cert",
          "secret",
        ].includes(tokenType)
      ) {
        return res.status(400).json({
          error:
            "Algorithm is only valid for encryption keys, SSH keys, secrets, and certificates",
          code: "VALIDATION_ERROR",
        });
      }
      if (
        keySizeValue &&
        ![
          "encryption_key",
          "ssh_key",
          "ssl_cert",
          "tls_cert",
          "code_signing",
          "client_cert",
          "secret",
        ].includes(tokenType)
      ) {
        return res.status(400).json({
          error:
            "Key size is only valid for encryption keys, SSH keys, secrets, and certificates",
          code: "VALIDATION_ERROR",
        });
      }

      // Process string fields to convert empty strings to null (consistent with creation logic)
      const processStringField = (value, limit = null, fieldName = "") => {
        if (value === undefined) return undefined;
        if (value === null) return null;
        // Ensure value is a string before calling trim()
        const strValue = typeof value !== "string" ? String(value) : value;
        const trimmed = strValue.trim();

        if (limit && trimmed.length > limit) {
          throw new Error(`${fieldName} must be less than ${limit} characters`);
        }

        // Prevent HTML tags
        if (/[<>]/.test(trimmed)) {
          throw new Error(`${fieldName} cannot contain HTML tags`);
        }

        return trimmed === "" ? null : trimmed;
      };

      // Normalize section to array format for updates
      const processSectionField = (value) => {
        if (value === undefined) return undefined;
        if (value === null) return null;
        const parts = Array.isArray(value) ? value : String(value).split(",");

        if (Array.isArray(value) && value.length > 50) {
          throw new Error("Too many labels (max 50)");
        }
        if (typeof value === "string" && value.length > 255) {
          throw new Error("Section text must be less than 255 characters");
        }

        const flat = parts
          .flatMap((p) => (typeof p === "string" ? p.split(",") : [p]))
          .map((s) => (typeof s === "string" ? s.trim() : s))
          .filter(Boolean);

        for (const s of flat) {
          if (s.length > 120) {
            throw new Error("Each label must be less than 120 characters");
          }
          if (/[<>]/.test(s)) {
            throw new Error("Labels cannot contain HTML tags");
          }
        }

        return flat.length > 0 ? [...new Set(flat)] : null;
      };

      const updateData = {
        ...(name !== undefined && {
          name: processStringField(name, 255, "Name"),
        }),
        ...(expirationDate !== null &&
          expirationDate !== undefined && { expiration: expirationDate }),
        ...(type !== undefined && { type }),
        ...(category !== undefined && { category }),
        ...(section !== undefined && { section: processSectionField(section) }),
        ...(domainsArray !== undefined && { domains: domainsArray }),
        ...(location !== undefined && {
          location: processStringField(location, 500, "Location"),
        }),
        ...(used_by !== undefined && {
          used_by: processStringField(used_by, 500, "Used by"),
        }),
        ...(issuer !== undefined && {
          issuer: processStringField(issuer, 255, "Issuer"),
        }),
        ...(serial_number !== undefined && {
          serial_number: processStringField(
            serial_number,
            255,
            "Serial number",
          ),
        }),
        ...(subject !== undefined && {
          subject: processStringField(subject, 1000, "Subject"),
        }),
        ...(keySizeValue !== undefined && { key_size: keySizeValue }),
        ...(algorithm !== undefined && {
          algorithm: processStringField(algorithm, 100, "Algorithm"),
        }),
        ...(license_type !== undefined && {
          license_type: processStringField(license_type, 100, "License type"),
        }),
        ...(vendor !== undefined && {
          vendor: processStringField(vendor, 255, "Vendor"),
        }),
        ...(costValue !== undefined && { cost: costValue }),
        ...(renewal_url !== undefined && {
          renewal_url: processStringField(renewal_url, 500, "Renewal URL"),
        }),
        ...(renewal_date !== undefined && {
          renewal_date: processStringField(renewal_date),
        }),
        ...(contacts !== undefined && {
          contacts: processStringField(contacts, 500, "Contacts"),
        }),
        ...(description !== undefined && {
          description: processStringField(description, 10000, "Description"),
        }),
        ...(notes !== undefined && {
          notes: processStringField(notes, 10000, "Notes"),
        }),
        ...(privileges !== undefined && {
          privileges: processStringField(privileges, 5000, "Privileges"),
        }),
        ...(last_used !== undefined && {
          last_used: last_used ? new Date(last_used) : null,
        }),
      };

      // Validate contact_group_id / contact_group_ids against workspace JSON
      let updateMembership;
      try {
        updateMembership = interpretTokenMembership(req.body, {
          isCreate: false,
        });
        if (updateMembership.action === "set") {
          await assertMembershipIfSet(
            existingToken.workspace_id,
            updateMembership,
          );
        }
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res, err);
        }
        throw err;
      }
      if (updateMembership.action === "set") {
        applyMembershipToTokenData(updateData, updateMembership);
      }

      if (updateData.expiration === existingToken.expiresAt) delete updateData.expiration;
      const updatedToken = await Token.update(id, updateData, {
        manualExpirationSnapshot: existingToken.expiresAt,
      });
      // Audit: token updated (include before/after for key date fields)
      try {
        const changedFields = Object.keys(updateData);
        const changes = {};
        if (Object.prototype.hasOwnProperty.call(updateData, "expiration")) {
          changes.expiresAt = {
            from: existingToken.expiresAt || null,
            to: updatedToken.expiresAt || null,
          };
        }
        if (Object.prototype.hasOwnProperty.call(updateData, "renewal_date")) {
          changes.renewal_date = {
            from: existingToken.renewal_date || null,
            to: updatedToken.renewal_date || null,
          };
        }
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "TOKEN_UPDATED",
          targetType: "token",
          targetId: parseInt(id),
          channel: null,
          workspaceId: existingToken.workspace_id || null,
          metadata: { fields: changedFields, changes },
        });
      } catch (_err) {
        logger.warn("Audit write failed (TOKEN_UPDATED)", {
          error: _err.message,
        });
      }
      await attachInventoryLinks(updatedToken);
      res.json(await enrichTokenWithAlertStateBestEffort(updatedToken));
    } catch (error) {
      if (error?.code === "VALIDATION_ERROR") {
        return invalidContactGroupResponse(res);
      }
      if (error?.code === "VERIFIED_CERTIFICATE_EXPIRY_REQUIRED" || error?.code === "AUTOMATION_TOKEN_EXPIRY_MANAGED") {
        return res.status(409).json({ error: error.message, code: error.code });
      }
      logger.error("Error updating token:", {
        error: error.message,
        stack: error.stack,
        tokenId: id,
        userId: req.user?.id,
      });
      res
        .status(500)
        .json({ error: "Failed to update token", code: "INTERNAL_ERROR" });
    }
  },
);

// Delete tokens in bulk
router.delete(
  "/api/tokens/bulk",
  getTestApiLimiter(),
  requireAuth,
  requireNotViewer,
  async (req, res) => {
    const { ids } = req.body;

    if (!Array.isArray(ids) || ids.length === 0) {
      return res
        .status(400)
        .json({ error: "No token IDs provided", code: "VALIDATION_ERROR" });
    }

    if (ids.length > 500) {
      return res.status(400).json({
        error: "Cannot delete more than 500 tokens at once",
        code: "VALIDATION_ERROR",
      });
    }

    try {
      const userId = req.user.id;

      // 1. Fetch all requested tokens to check ownership/workspace permissions in one go
      const tokensRes = await pool.query(
        "SELECT id, name, workspace_id, user_id, type, category FROM tokens WHERE id = ANY($1::int[])",
        [ids],
      );
      const existingTokens = tokensRes.rows;
      const existingIds = existingTokens.map((t) => t.id);

      const results = {
        success: [],
        failed: [],
      };

      // Identify missing tokens
      for (const id of ids) {
        if (!existingIds.includes(parseInt(id))) {
          results.failed.push({ id, reason: "Not found" });
        }
      }

      // 2. Filter tokens by permission
      let authorizedTokens = [];
      const workspaceIds = [
        ...new Set(
          existingTokens
            .filter((t) => t.workspace_id)
            .map((t) => t.workspace_id),
        ),
      ];

      // Load user roles for all relevant workspaces in one query
      const rolesMap = new Map();
      if (workspaceIds.length > 0) {
        const rolesRes = await pool.query(
          "SELECT workspace_id, role FROM workspace_memberships WHERE user_id = $1 AND workspace_id = ANY($2::uuid[])",
          [userId, workspaceIds],
        );
        rolesRes.rows.forEach((r) => rolesMap.set(r.workspace_id, r.role));
      }

      for (const token of existingTokens) {
        let canDelete = false;
        if (token.workspace_id) {
          const role = rolesMap.get(token.workspace_id);
          canDelete = role === "admin" || role === "workspace_manager";
        } else {
          canDelete = token.user_id === userId;
        }

        if (canDelete) {
          authorizedTokens.push(token);
        } else {
          results.failed.push({ id: token.id, reason: "Forbidden" });
        }
      }

      // Managed backing is classification-independent (see
      // isManagedBackedCertificateToken): check every workspace-scoped token,
      // not just cert-classified ones, so reclassification cannot bypass the
      // retire-first delete gate.
      const authorizedCertTokenIds = authorizedTokens
        .filter((token) => token.workspace_id)
        .map((token) => token.id);
      if (authorizedCertTokenIds.length > 0) {
        const managedBacked = await pool.query(
          `SELECT DISTINCT token_id
             FROM managed_certificates
            WHERE token_id = ANY($1::int[])`,
          [authorizedCertTokenIds],
        );
        const blockedTokenIds = new Set(
          managedBacked.rows.map((row) => row.token_id),
        );

        if (blockedTokenIds.size > 0) {
          authorizedTokens = authorizedTokens.filter((token) => {
            if (!blockedTokenIds.has(token.id)) return true;
            results.failed.push({
              id: token.id,
              reason: "Managed certificate retire required",
              code: CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED,
            });
            return false;
          });
        }
      }

      const authorizedIds = authorizedTokens.map((t) => t.id);

      if (authorizedIds.length > 0) {
        // 3. Bulk delete authorized tokens
        // Delete queue entries first (foreign key constraints)
        await pool.query(
          "DELETE FROM alert_queue WHERE token_id = ANY($1::int[])",
          [authorizedIds],
        );

        // Delete linked endpoint monitors so they don't become orphaned
        await pool.query(
          "DELETE FROM domain_monitors WHERE token_id = ANY($1::int[])",
          [authorizedIds],
        );

        // A concurrent delete or revocation can remove a record after authorization.
        const { rows: deleted } = await pool.query(
          "DELETE FROM tokens WHERE id = ANY($1::int[]) RETURNING id, workspace_id, name",
          [authorizedIds],
        );
        const deletedIds = new Set(deleted.map((token) => token.id));
        for (const id of authorizedIds) {
          if (!deletedIds.has(id)) results.failed.push({ id, reason: "Not found" });
        }

        for (const token of deleted) {
          results.success.push(token.id);
          try {
            await writeAudit({
              actorUserId: userId,
              subjectUserId: userId,
              action: "TOKEN_DELETED",
              targetType: "token",
              targetId: token.id,
              channel: null,
              workspaceId: token.workspace_id || null,
              metadata: { name: token.name, bulk: true },
            });
          } catch (_err) {
            logger.warn("Audit write failed", { error: _err.message });
          }
        }
      }

      res.json({
        message: `Processed ${ids.length} tokens`,
        successCount: results.success.length,
        failedCount: results.failed.length,
        results,
      });
    } catch (error) {
      logger.error("Error in bulk delete", {
        error: error.message,
        stack: error.stack,
      });
      res.status(500).json({
        error: "Failed to process bulk deletion",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// Delete token
router.delete(
  "/api/tokens/:id",
  getTestApiLimiter(),
  requireAuth,
  async (req, res) => {
    const { id } = req.params;

    try {
      // Delete any queue entries for this token (pending/failed/blocked)
      const existing = await Token.findById(id);
      if (!existing)
        return res
          .status(404)
          .json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      const canDelete = existing.workspace_id
        ? (
            await pool.query(
              "SELECT 1 FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2 AND role IN ('admin','workspace_manager')",
              [existing.workspace_id, req.user.id],
            )
          ).rowCount > 0
        : existing.user_id === req.user.id;
      if (!canDelete)
        return res.status(403).json({ error: "Forbidden", code: "FORBIDDEN" });

      if (await isManagedBackedCertificateToken(existing)) {
        return res.status(409).json({
          error: "Managed certificates must be retired before removal",
          code: CERTOPS_MANAGED_CERTIFICATE_RETIRE_REQUIRED,
        });
      }

      await pool.query("DELETE FROM alert_queue WHERE token_id = $1", [
        parseInt(id, 10),
      ]);
      // Delete linked endpoint monitors so they don't become orphaned
      await pool.query("DELETE FROM domain_monitors WHERE token_id = $1", [
        parseInt(id, 10),
      ]);
      const deletedToken = await Token.delete(id);
      if (!deletedToken) {
        return res.status(404).json({ error: "Token not found", code: "TOKEN_NOT_FOUND" });
      }
      try {
        // Ensure delivery log rows remain associated with the original workspace for stats
        if (deletedToken.workspace_id) {
          await pool.query(
            "UPDATE alert_delivery_log SET workspace_id = $1 WHERE token_id = $2 AND workspace_id IS NULL",
            [deletedToken.workspace_id, parseInt(id, 10)],
          );
        }
      } catch (_err) {
        logger.warn("DB operation failed", { error: _err.message });
      }
      // Audit: token deleted
      try {
        const reason =
          (req.body && req.body.reason) || req.query?.reason || null;
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "TOKEN_DELETED",
          targetType: "token",
          targetId: parseInt(id),
          channel: null,
          workspaceId: existing.workspace_id || null,
          metadata: {
            name: deletedToken.name || null,
            reason: reason || null,
          },
        });
      } catch (_err) {
        logger.debug("Parse failed", { error: _err.message });
      }
      res.json({ message: "Token deleted successfully" });
    } catch (error) {
      logger.error("Error deleting token:", {
        error: error.message,
        stack: error.stack,
      });
      res
        .status(500)
        .json({ error: "Failed to delete token", code: "INTERNAL_ERROR" });
    }
  },
);

// Health/test endpoint

module.exports = router;
