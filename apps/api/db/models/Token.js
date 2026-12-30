const { pool } = require("../database");
const { logger } = require("../../utils/logger.js");
const {
  replaceAssetContactGroups,
} = require("../../src/shared/replaceAssetContactGroups");
const {
  canonicalLegacyContactGroupId,
  normalizeAssignedGroupIds,
} = require("../../src/shared/contactGroups");

async function withTokenClient(work) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackErr) {
      // original error is the one to surface
    }
    throw error;
  } finally {
    client.release();
  }
}

function membershipIdsFromSingular(contactGroupId) {
  if (contactGroupId == null) return [];
  const id = String(contactGroupId).trim();
  return id ? [id] : [];
}

function resolveCreateMembershipIds(contactGroupIds, contactGroupId) {
  if (Array.isArray(contactGroupIds)) return contactGroupIds;
  return membershipIdsFromSingular(contactGroupId);
}

function resolveUpdateMembershipIds(contactGroupIds, contactGroupId) {
  if (contactGroupIds !== undefined) {
    return Array.isArray(contactGroupIds) ? contactGroupIds : [];
  }
  if (contactGroupId !== undefined) {
    return membershipIdsFromSingular(contactGroupId);
  }
  return undefined;
}

function applyMembershipFields(token, ids) {
  const normalized = normalizeAssignedGroupIds(ids);
  token.contact_group_id = canonicalLegacyContactGroupId(normalized);
  token.contact_group_ids = normalized;
  return token;
}

const DATE_ONLY_PATTERN = /^(\d{4}-\d{2}-\d{2})/;

const padDatePart = (value) => String(value).padStart(2, "0");

const formatDateOnly = (value, fallback = null) => {
  if (!value) return fallback;

  if (typeof value === "string") {
    const match = value.trim().match(DATE_ONLY_PATTERN);
    if (match) return match[1];
  }

  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return fallback;

  return [
    date.getFullYear(),
    padDatePart(date.getMonth() + 1),
    padDatePart(date.getDate()),
  ].join("-");
};

// Helper function to convert numeric fields from strings to numbers
const convertNumericFields = (token) => {
  if (token.key_size !== null && token.key_size !== undefined) {
    token.key_size = parseInt(token.key_size);
  }
  if (token.cost !== null && token.cost !== undefined) {
    token.cost = parseFloat(token.cost);
  }

  // Convert section to array if it's a string or contains comma-separated strings
  if (token.section) {
    if (typeof token.section === "string") {
      token.section = token.section
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (Array.isArray(token.section)) {
      // If some elements in the array contain commas, split them too
      const flat = [];
      for (const part of token.section) {
        if (typeof part === "string" && part.includes(",")) {
          part
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
            .forEach((s) => flat.push(s));
        } else if (part) {
          flat.push(typeof part === "string" ? part.trim() : part);
        }
      }
      token.section = flat.length > 0 ? [...new Set(flat)] : null;
    }
  }

  // Convert expiration to expiresAt for frontend compatibility
  // If missing or null, default to "never expires" sentinel (2099-12-31)
  token.expiresAt = token.source_provider === "vault" && token.source_kind === "vault-kv" &&
    token.source_dimensions?.kvDeadline === "needed"
    ? null : formatDateOnly(token.expiration, "2099-12-31");
  delete token.expiration;

  // Format renewal_date consistently as YYYY-MM-DD
  if (token.renewal_date) {
    token.renewal_date = formatDateOnly(token.renewal_date);
  }

  // Ensure last_used, created_at, imported_at are ISO strings if they exist
  // (node-pg might return them as Date objects or strings)
  ["last_used", "created_at", "imported_at"].forEach((field) => {
    if (token[field] instanceof Date) {
      token[field] = token[field].toISOString();
    }
  });

  return token;
};

const findByUserId = async (userId) => {
  const query = `
    SELECT * FROM tokens 
    WHERE user_id = $1 
    ORDER BY created_at DESC
  `;
  const result = await pool.query(query, [userId]);

  // Convert numeric fields from strings to numbers for all tokens
  return result.rows.map((token) => convertNumericFields(token));
};

const findById = async (id) => {
  const query = `SELECT t.*, EXISTS (
    SELECT 1 FROM auto_sync_token_links l WHERE l.token_id = t.id
  ) AS auto_sync_observed FROM tokens t WHERE t.id = $1`;
  const result = await pool.query(query, [id]);
  const token = result.rows[0];

  // Convert numeric fields from strings to numbers
  return token ? convertNumericFields(token) : null;
};

const create = async (tokenData, { client: transactionClient = null } = {}) => {
  const {
    userId,
    workspaceId = null,
    created_by = null,
    name,
    expiration,
    type,
    category = "general",
    domains,
    location,
    used_by,
    section = null,
    contact_group_id = null,
    contact_group_ids,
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
    privileges = null,
    imported_at = null,
    last_used = null,
    created_at = null,
    certops_api_token_id = null,
    source_provider = null,
    source_instance = null,
    // source_owner_key is NOT NULL DEFAULT '' in the schema (the sentinel
    // lets legacy/no-provenance rows participate in the uniqueness index
    // without colliding on NULL), so default here must match, not null.
    source_owner_key = "",
    source_owner_display = null,
    source_kind = null,
    source_dimensions = null,
    source_object_id = null,
    source_observed_at = null,
  } = tokenData;

  const membershipIds = resolveCreateMembershipIds(
    contact_group_ids,
    contact_group_id,
  );
  const mirroredContactGroupId = canonicalLegacyContactGroupId(membershipIds);

  const query = `
    INSERT INTO tokens (
      user_id, workspace_id, created_by, name, expiration, type, category, domains, location, used_by, section, contact_group_id,
      issuer, serial_number, subject, key_size, algorithm, license_type, vendor, cost,
      renewal_url, renewal_date, contacts, description, notes, privileges, imported_at, last_used, created_at, updated_at,
      certops_api_token_id, source_provider, source_instance, source_owner_key, source_owner_display,
      source_kind, source_dimensions, source_object_id, source_observed_at
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, NOW(), $30, $31, $32, $33, $34, $35, $36, $37, $38)
    RETURNING *
  `;

  const values = [
    userId,
    workspaceId,
    created_by,
    name,
    expiration,
    type,
    category,
    domains,
    location,
    used_by,
    section,
    mirroredContactGroupId,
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
    imported_at || null,
    last_used,
    created_at || null,
    certops_api_token_id,
    source_provider,
    source_instance,
    source_owner_key,
    source_owner_display,
    source_kind,
    source_dimensions,
    source_object_id,
    source_observed_at,
  ];

  try {
    const createWithClient = async (client) => {
      const result = await client.query(query, values);
      const token = result.rows[0];
      if (token && token.workspace_id) {
        await replaceAssetContactGroups({
          client,
          kind: "token",
          assetId: token.id,
          workspaceId: token.workspace_id,
          ids: membershipIds,
        });
        applyMembershipFields(token, membershipIds);
      }
      return convertNumericFields(token);
    };
    return transactionClient
      ? await createWithClient(transactionClient)
      : await withTokenClient(createWithClient);
  } catch (error) {
    logger.error("create() database error", {
      message: error.message,
      code: error.code || null,
    });

    // Re-throw the error for the API layer to handle
    throw error;
  }
};

const update = async (id, tokenData, { client: transactionClient = null, manualExpirationSnapshot } = {}) => {
  if (manualExpirationSnapshot !== undefined && tokenData.expiration !== undefined) {
    const metadata = { ...tokenData };
    // An unchanged form field is not an expiry write. In particular, it must
    // not replace an observation committed after the route read its snapshot.
    if (metadata.expiration === manualExpirationSnapshot) {
      delete metadata.expiration;
      return update(id, metadata, { client: transactionClient });
    }
    const guardedUpdate = async (client) => {
      // Recheck current ownership under the same row lock as the write. A
      // source attached after the HTTP read must also fence manual expiry.
      const current = (await client.query(
        "SELECT * FROM tokens WHERE id=$1 FOR UPDATE", [id],
      )).rows[0];
      if (!current) throw new Error("Token not found or update failed");
      const certificate = String(current.category || "").toLowerCase() === "cert" ||
        ["ssl_cert", "tls_cert", "code_signing", "client_cert"].includes(String(current.type || "").toLowerCase());
      const observed = current.workspace_id && (await client.query(
        `SELECT 1 FROM managed_certificates WHERE workspace_id=$1 AND token_id=$2
         UNION ALL SELECT 1 FROM domain_monitors WHERE workspace_id=$1 AND token_id=$2 LIMIT 1`,
        [current.workspace_id, current.id],
      )).rowCount > 0;
      if (certificate && current.source_provider || observed) {
        const error = new Error("Certificate expiration is owned by its provider or verified certificate observation");
        error.code = "VERIFIED_CERTIFICATE_EXPIRY_REQUIRED";
        error.statusCode = 409;
        throw error;
      }
      if (current.source_provider === "vault" && current.source_kind === "vault-kv" && current.category !== "cert") {
        if (current.source_dimensions?.kvDeadline === "needed" && metadata.expiration === "2099-12-31") {
          delete metadata.expiration;
        } else {
          const { kvDeadline, kvRotation: _rotation, ...dimensions } = current.source_dimensions || {};
          if (!kvDeadline || kvDeadline === "secret_field") dimensions.kvManualFromContent = true;
          metadata.source_dimensions = { ...dimensions, kvDeadline: "manual" };
        }
      }
      return update(id, metadata, { client });
    };
    return transactionClient ? guardedUpdate(transactionClient) : withTokenClient(guardedUpdate);
  }
  const {
    name,
    expiration,
    type,
    category,
    domains,
    location,
    used_by,
    section,
    contact_group_id,
    contact_group_ids,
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
    created_at,
    imported_at,
    source_provider,
    source_instance,
    source_owner_key,
    source_owner_display,
    source_kind,
    source_dimensions,
    source_object_id,
    source_observed_at,
    auto_sync_managed,
  } = tokenData;

  const membershipIds = resolveUpdateMembershipIds(
    contact_group_ids,
    contact_group_id,
  );

  // Build dynamic query to only update provided fields
  const updateFields = [];
  const values = [id];
  let paramIndex = 2;

  if (name !== undefined) {
    updateFields.push(`name = $${paramIndex++}`);
    values.push(name);
  }
  let expiryGuard = "";
  if (expiration !== undefined) {
    // Imports and confirmed duplicates can reach this write without the
    // manual edit checks. Only the linked token's UTC date is valid.
    expiryGuard = `AND NOT EXISTS (
      SELECT 1 FROM workspace_automation_tokens a
       WHERE a.inventory_token_id = tokens.id
         AND (a.workspace_id IS DISTINCT FROM tokens.workspace_id
              OR (a.expires_at AT TIME ZONE 'UTC')::date IS DISTINCT FROM $${paramIndex}::date)
    )`;
    updateFields.push(`expiration = $${paramIndex++}`);
    values.push(expiration);
  }
  if (type !== undefined) {
    updateFields.push(`type = $${paramIndex++}`);
    values.push(type);
  }
  if (category !== undefined) {
    updateFields.push(`category = $${paramIndex++}`);
    values.push(category);
  }
  if (domains !== undefined) {
    updateFields.push(`domains = $${paramIndex++}`);
    values.push(domains);
  }
  if (location !== undefined) {
    updateFields.push(`location = $${paramIndex++}`);
    values.push(location);
  }
  if (used_by !== undefined) {
    updateFields.push(`used_by = $${paramIndex++}`);
    values.push(used_by);
  }
  if (section !== undefined) {
    updateFields.push(`section = $${paramIndex++}`);
    values.push(section);
  }
  if (membershipIds !== undefined) {
    updateFields.push(`contact_group_id = $${paramIndex++}`);
    values.push(canonicalLegacyContactGroupId(membershipIds));
  }
  if (issuer !== undefined) {
    updateFields.push(`issuer = $${paramIndex++}`);
    values.push(issuer);
  }
  if (serial_number !== undefined) {
    updateFields.push(`serial_number = $${paramIndex++}`);
    values.push(serial_number);
  }
  if (subject !== undefined) {
    updateFields.push(`subject = $${paramIndex++}`);
    values.push(subject);
  }
  if (key_size !== undefined) {
    updateFields.push(`key_size = $${paramIndex++}`);
    values.push(key_size);
  }
  if (algorithm !== undefined) {
    updateFields.push(`algorithm = $${paramIndex++}`);
    values.push(algorithm);
  }
  if (license_type !== undefined) {
    updateFields.push(`license_type = $${paramIndex++}`);
    values.push(license_type);
  }
  if (vendor !== undefined) {
    updateFields.push(`vendor = $${paramIndex++}`);
    values.push(vendor);
  }
  if (cost !== undefined) {
    updateFields.push(`cost = $${paramIndex++}`);
    values.push(cost);
  }
  if (renewal_url !== undefined) {
    updateFields.push(`renewal_url = $${paramIndex++}`);
    values.push(renewal_url);
  }
  if (renewal_date !== undefined) {
    updateFields.push(`renewal_date = $${paramIndex++}`);
    values.push(renewal_date);
  }
  if (contacts !== undefined) {
    updateFields.push(`contacts = $${paramIndex++}`);
    values.push(contacts);
  }
  if (description !== undefined) {
    updateFields.push(`description = $${paramIndex++}`);
    values.push(description);
  }
  if (notes !== undefined) {
    updateFields.push(`notes = $${paramIndex++}`);
    values.push(notes);
  }
  if (privileges !== undefined) {
    updateFields.push(`privileges = $${paramIndex++}`);
    values.push(privileges);
  }
  if (last_used !== undefined) {
    updateFields.push(`last_used = $${paramIndex++}`);
    values.push(last_used);
  }
  if (created_at !== undefined) {
    updateFields.push(`created_at = $${paramIndex++}`);
    values.push(created_at);
  }
  if (imported_at !== undefined) {
    updateFields.push(`imported_at = $${paramIndex++}`);
    values.push(imported_at);
  }
  if (source_provider !== undefined) {
    updateFields.push(`source_provider = $${paramIndex++}`);
    values.push(source_provider);
  }
  if (source_instance !== undefined) {
    updateFields.push(`source_instance = $${paramIndex++}`);
    values.push(source_instance);
  }
  if (source_owner_key !== undefined) {
    updateFields.push(`source_owner_key = $${paramIndex++}`);
    values.push(source_owner_key);
  }
  if (source_owner_display !== undefined) {
    updateFields.push(`source_owner_display = $${paramIndex++}`);
    values.push(source_owner_display);
  }
  if (source_kind !== undefined) {
    updateFields.push(`source_kind = $${paramIndex++}`);
    values.push(source_kind);
  }
  if (source_dimensions !== undefined) {
    updateFields.push(`source_dimensions = $${paramIndex++}`);
    values.push(source_dimensions);
  }
  if (source_object_id !== undefined) {
    updateFields.push(`source_object_id = $${paramIndex++}`);
    values.push(source_object_id);
  }
  if (source_observed_at !== undefined) {
    // Monotonic: never let an older/slower scan's observed_at move the
    // fence backwards past a newer one already recorded by a concurrent
    // scan (see importCleanup.js's observation fence).
    updateFields.push(
      `source_observed_at = GREATEST(COALESCE(source_observed_at, $${paramIndex}), $${paramIndex})`,
    );
    values.push(source_observed_at);
    paramIndex++;
  }
  if (auto_sync_managed !== undefined) {
    updateFields.push(`auto_sync_managed = $${paramIndex}`);
    values.push(auto_sync_managed === true);
  }

  // If no fields to update, return the existing token
  if (updateFields.length === 0) {
    const existingToken = await findById(id);
    return existingToken;
  }

  // Always update the updated_at timestamp
  updateFields.push("updated_at = NOW()");

  const query = `
    UPDATE tokens 
    SET ${updateFields.join(", ")}
    WHERE id = $1
    ${expiryGuard}
    RETURNING *
  `;

  try {
    const runUpdate = async (db) => {
      const result = await db.query(query, values);
      const token = result.rows[0];

      if (!token) {
        if (expiryGuard && (await db.query(
          "SELECT 1 FROM workspace_automation_tokens WHERE inventory_token_id = $1", [id],
        )).rowCount) {
          const error = new Error("This reminder follows the automation token's expiration. Create a replacement token in Workspaces to change it.");
          error.code = "AUTOMATION_TOKEN_EXPIRY_MANAGED";
          error.statusCode = 409;
          throw error;
        }
        throw new Error("Token not found or update failed");
      }

      if (membershipIds !== undefined && token.workspace_id) {
        await replaceAssetContactGroups({
          client: db,
          kind: "token",
          assetId: token.id,
          workspaceId: token.workspace_id,
          ids: membershipIds,
        });
        applyMembershipFields(token, membershipIds);
      }

      return convertNumericFields(token);
    };

    if (transactionClient) return await runUpdate(transactionClient);
    if (membershipIds !== undefined) {
      return await withTokenClient(runUpdate);
    }
    return await runUpdate(pool);
  } catch (error) {
    // Enhanced error logging for database operations
    if (error?.code === "AUTOMATION_TOKEN_EXPIRY_MANAGED") throw error;
    logger.error("update() database error:", {
      message: error.message,
      code: error.code,
      detail: error.detail,
      hint: error.hint,
      query,
      values: values.map((v, i) => `$${i + 1}: ${v}`),
    });

    // Re-throw the error for the API layer to handle
    throw error;
  }
};

const deleteById = async (id) => {
  const query = "DELETE FROM tokens WHERE id = $1 RETURNING *";
  const result = await pool.query(query, [id]);
  const token = result.rows[0];

  // Convert numeric fields from strings to numbers
  return token ? convertNumericFields(token) : null;
};

const deleteAllByUserId = async (userId) => {
  const query = "DELETE FROM tokens WHERE user_id = $1";
  const result = await pool.query(query, [userId]);
  return result.rowCount;
};

// Delete the TokenTimer monitoring token linked to a revoked/deleted CertOps
// machine token, if one was created via the "monitor this token" opt-in.
const deleteByCertOpsApiTokenId = async (certopsApiTokenId, options = {}) => {
  const db = options.client || pool;
  const query =
    "DELETE FROM tokens WHERE certops_api_token_id = $1 RETURNING *";
  const result = await db.query(query, [certopsApiTokenId]);
  const token = result.rows[0];
  return token ? convertNumericFields(token) : null;
};

// Get tokens by category
const findByCategory = async (userId, category) => {
  const query = `
    SELECT * FROM tokens 
    WHERE user_id = $1 AND category = $2
    ORDER BY created_at DESC
  `;
  const result = await pool.query(query, [userId, category]);

  // Convert numeric fields from strings to numbers for all tokens
  return result.rows.map((token) => convertNumericFields(token));
};

// Get tokens expiring soon
const findExpiringSoon = async (userId, days = 30) => {
  const query = `
    SELECT * FROM tokens 
    WHERE user_id = $1 
      AND expiration <= NOW() + INTERVAL '${days} days'
      AND expiration > NOW()
    ORDER BY expiration ASC
  `;
  const result = await pool.query(query, [userId]);

  // Convert numeric fields from strings to numbers for all tokens
  return result.rows.map((token) => convertNumericFields(token));
};

// Get tokens by domain
const findByDomain = async (userId, domain) => {
  const query = `
    SELECT * FROM tokens 
    WHERE user_id = $1 
      AND domains @> ARRAY[$2]
    ORDER BY created_at DESC
  `;
  const result = await pool.query(query, [userId, domain]);

  // Convert numeric fields from strings to numbers for all tokens
  return result.rows.map((token) => convertNumericFields(token));
};

// Prefer manual inventory when a name and location also match linked inventory.
const findByNameLocationAndWorkspace = async (name, location, workspaceId, { client = pool } = {}) => {
  // Both name AND location are required for deduplication
  if (!name) return null;
  if (location === null || location === undefined || location === "")
    return null;

  const query = `
    SELECT * FROM tokens 
    WHERE name = $1 
      AND workspace_id = $2
      AND location = $3
    ORDER BY (source_object_id IS NOT NULL), id
    LIMIT 1 FOR UPDATE
  `;
  const values = [name, workspaceId, location];

  const result = await client.query(query, values);
  const token = result.rows[0];

  // Convert numeric fields from strings to numbers
  return token ? convertNumericFields(token) : null;
};

// Find token by its provenance-aware upsert identity (see migration 48's
// uq_tokens_source_identity). Used by provenance-aware imports instead of
// findByNameLocationAndWorkspace so re-importing the same upstream object
// updates the same row even if its display name or location string changed.
const findBySourceIdentity = async ({
  workspaceId,
  sourceProvider,
  sourceInstance,
  sourceOwnerKey,
  sourceKind,
  sourceObjectId,
}, { client = pool } = {}) => {
  if (!sourceObjectId) return null;
  const query = `
    SELECT * FROM tokens
    WHERE workspace_id = $1
      AND source_provider = $2
      AND source_instance = $3
      AND source_owner_key = $4
      AND source_kind = $5
      AND source_object_id = $6
    LIMIT 1 FOR UPDATE
  `;
  const result = await client.query(query, [
    workspaceId,
    sourceProvider,
    sourceInstance,
    sourceOwnerKey,
    sourceKind,
    sourceObjectId,
  ]);
  const token = result.rows[0];
  return token ? convertNumericFields(token) : null;
};

// Find a pre-existing *unattributed* token (source_object_id IS NULL) by
// name+location. Used only as a one-time adoption path when a scan-bound
// import can't find a source-identity match: the row predates provenance
// tracking (or an earlier import of it wasn't scan-bound), so there is no
// uq_tokens_source_identity row to collide with. Restricting to
// source_object_id IS NULL keeps this from ever touching an already
// provenance-attributed row -- adoption never overrides existing provenance,
// it only fills in provenance that was missing.
const findUnattributedByNameLocation = async (name, location, workspaceId, { client = pool } = {}) => {
  if (!name) return null;
  if (location === null || location === undefined || location === "")
    return null;

  const query = `
    SELECT * FROM tokens
    WHERE name = $1
      AND workspace_id = $2
      AND location = $3
      AND source_object_id IS NULL
    ORDER BY id
    LIMIT 1 FOR UPDATE
  `;
  const result = await client.query(query, [name, workspaceId, location]);
  const token = result.rows[0];
  return token ? convertNumericFields(token) : null;
};

module.exports = {
  convertNumericFields,
  findByUserId,
  findById,
  create,
  update,
  delete: deleteById,
  deleteAllByUserId,
  deleteByCertOpsApiTokenId,
  findByCategory,
  findExpiringSoon,
  findByDomain,
  findByNameLocationAndWorkspace,
  findBySourceIdentity,
  findUnattributedByNameLocation,
};
