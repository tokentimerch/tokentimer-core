"use strict";

const {
  canonicalLegacyContactGroupId,
  normalizeAssignedGroupIds,
} = require("../src/shared/contactGroups");

class TransferAssociationConflictError extends Error {
  constructor(message, details = []) {
    super(message);
    this.name = "TransferAssociationConflictError";
    this.code = "TRANSFER_CONFLICT";
    this.status = 409;
    this.details = details;
  }
}

const RELOCATABLE_TABLES = new Set([
  "certificate_csr_workflows",
  "certificate_instances",
  "certificate_job_log",
  "certificate_evidence",
  "certificate_executor_events",
  "certificate_controller_observations",
  "certops_agent_log_job_state",
  "certops_agent_log_stream",
  "certops_agent_job_log",
]);

function parseContactGroups(raw) {
  if (!Array.isArray(raw)) return [];
  return raw.filter((group) => group && typeof group.id === "string" && group.id);
}

function buildContactGroupTransferMap(sourceGroups, destGroups) {
  const destById = new Set(destGroups.map((group) => String(group.id)));
  const destByName = new Map();
  for (const group of destGroups) {
    const name = String(group.name || "")
      .trim()
      .toLowerCase();
    if (!name || destByName.has(name)) continue;
    destByName.set(name, String(group.id));
  }

  const map = new Map();
  const unmatched = [];
  for (const group of sourceGroups) {
    const id = String(group.id);
    if (destById.has(id)) {
      map.set(id, id);
      continue;
    }
    const name = String(group.name || "")
      .trim()
      .toLowerCase();
    const destId = name ? destByName.get(name) : null;
    if (destId) {
      map.set(id, destId);
    } else {
      unmatched.push({ id, name: group.name || null });
    }
  }
  return { map, unmatched };
}

function remapJoinRows(rows, idMap) {
  const remapped = [];
  const dropped = [];
  for (const row of rows) {
    const fromId = String(row.contact_group_id);
    const toId = idMap.get(fromId);
    if (!toId) {
      dropped.push({
        token_id: Number(row.token_id),
        contact_group_id: fromId,
      });
      continue;
    }
    remapped.push({
      token_id: Number(row.token_id),
      contact_group_id: toId,
    });
  }
  return { remapped, dropped };
}

async function loadWorkspaceGroups(client, workspaceId) {
  const res = await client.query(
    `SELECT contact_groups FROM workspace_settings WHERE workspace_id = $1`,
    [workspaceId],
  );
  return parseContactGroups(res.rows?.[0]?.contact_groups);
}

async function takeTokenContactGroupRows(client, tokenIds, fromWorkspaceId) {
  if (tokenIds.length === 0) return [];
  const res = await client.query(
    `DELETE FROM token_contact_groups
      WHERE token_id = ANY($1::int[]) AND workspace_id = $2
      RETURNING token_id, contact_group_id`,
    [tokenIds, fromWorkspaceId],
  );
  return res.rows || [];
}

async function putTokenContactGroupRows(client, rows, toWorkspaceId) {
  if (rows.length === 0) return;
  await client.query(
    `INSERT INTO token_contact_groups (token_id, workspace_id, contact_group_id)
     SELECT x.token_id, $1::uuid, x.contact_group_id
       FROM jsonb_to_recordset($2::jsonb)
         AS x(token_id int, contact_group_id text)
     ON CONFLICT DO NOTHING`,
    [
      toWorkspaceId,
      JSON.stringify(
        rows.map((row) => ({
          token_id: Number(row.token_id),
          contact_group_id: String(row.contact_group_id),
        })),
      ),
    ],
  );
}

async function takeWorkspaceScopedRows(
  client,
  { table, fromWorkspaceId, whereSql, whereParams },
) {
  if (!RELOCATABLE_TABLES.has(table)) {
    throw new Error(`refusing to relocate unknown table ${table}`);
  }
  const taken = await client.query(
    `DELETE FROM ${table} WHERE workspace_id = $1 AND (${whereSql}) RETURNING *`,
    [fromWorkspaceId, ...whereParams],
  );
  return taken.rows || [];
}

async function putWorkspaceScopedRows(
  client,
  { table, toWorkspaceId, rows, nullColumns = [] },
) {
  if (!RELOCATABLE_TABLES.has(table)) {
    throw new Error(`refusing to relocate unknown table ${table}`);
  }
  if (!rows || rows.length === 0) return 0;

  const columns = Object.keys(rows[0]);
  const values = [];
  const tuples = [];
  let i = 1;
  for (const row of rows) {
    const placeholders = [];
    for (const col of columns) {
      let value = row[col];
      if (col === "workspace_id") value = toWorkspaceId;
      if (nullColumns.includes(col)) value = null;
      placeholders.push(`$${i++}`);
      values.push(value);
    }
    tuples.push(`(${placeholders.join(", ")})`);
  }
  const quotedCols = columns.map((col) => `"${col}"`).join(", ");
  await client.query(
    `INSERT INTO ${table} (${quotedCols}) VALUES ${tuples.join(", ")}`,
    values,
  );
  return rows.length;
}

async function assertNoManagedCertificateCollision(
  client,
  { tokenIds, fromWorkspaceId, toWorkspaceId },
) {
  const res = await client.query(
    `SELECT mc.token_id, mc.id
       FROM managed_certificates mc
      WHERE mc.workspace_id = $1
        AND mc.token_id = ANY($2::int[])
        AND EXISTS (
          SELECT 1
            FROM managed_certificates dest
           WHERE dest.workspace_id = $3
             AND (
               (
                 mc.fingerprint_sha256 IS NOT NULL
                 AND dest.fingerprint_sha256 = mc.fingerprint_sha256
                 AND mc.source NOT IN ('endpoint_monitor', 'domain_checker')
                 AND dest.source NOT IN ('endpoint_monitor', 'domain_checker')
               )
               OR (
                 mc.source_ref IS NOT NULL
                 AND dest.source = mc.source
                 AND dest.source_ref = mc.source_ref
                 AND mc.source IN ('endpoint_monitor', 'domain_checker')
               )
             )
        )`,
    [fromWorkspaceId, tokenIds, toWorkspaceId],
  );
  if ((res.rowCount || 0) > 0) {
    throw new TransferAssociationConflictError(
      "A managed certificate in the destination workspace already uses the same fingerprint or monitor source",
      res.rows.map((row) => ({
        token_id: Number(row.token_id),
        managed_certificate_id: row.id,
      })),
    );
  }
}

async function assertNoJobIdempotencyCollision(
  client,
  { jobIds, fromWorkspaceId, toWorkspaceId },
) {
  if (jobIds.length === 0) return;
  const res = await client.query(
    `SELECT cj.id
       FROM certificate_jobs cj
      WHERE cj.workspace_id = $1
        AND cj.id = ANY($2::uuid[])
        AND cj.idempotency_key IS NOT NULL
        AND EXISTS (
          SELECT 1
            FROM certificate_jobs dest
           WHERE dest.workspace_id = $3
             AND dest.idempotency_key = cj.idempotency_key
        )`,
    [fromWorkspaceId, jobIds, toWorkspaceId],
  );
  if ((res.rowCount || 0) > 0) {
    throw new TransferAssociationConflictError(
      "A certificate job in the destination workspace already uses the same idempotency key",
      res.rows.map((row) => ({ job_id: row.id })),
    );
  }
}

async function listIds(client, sql, params) {
  const res = await client.query(sql, params);
  return (res.rows || []).map((row) => row.id);
}

async function collectCsrTransferDependencies(client, {
  fromWorkspaceId, certIds, targetIds,
}) {
  const workflowIds = new Set();
  const certSet = new Set(certIds.map(String));
  const targetSet = new Set(targetIds.map(String));
  let changed = true;
  while (changed) {
    changed = false;
    const result = await client.query(
      `SELECT csr.id, csr.target_id, csr.existing_certificate_id,
              csr.managed_certificate_id, csr.identity_conflict_certificate_id,
              target.token_id AS target_token_id,
              target.domain_monitor_id AS target_monitor_id,
              managed.status AS managed_status, managed.token_id AS managed_token_id
         FROM certificate_csr_workflows csr
         JOIN certificate_targets target
           ON target.workspace_id = csr.workspace_id AND target.id = csr.target_id
         LEFT JOIN managed_certificates managed
           ON managed.workspace_id = csr.workspace_id AND managed.id = csr.managed_certificate_id
        WHERE csr.workspace_id = $1
          AND (csr.target_id = ANY($2::uuid[])
            OR csr.existing_certificate_id = ANY($3::uuid[])
            OR csr.managed_certificate_id = ANY($3::uuid[]))`,
      [fromWorkspaceId, [...targetSet], [...certSet]],
    );
    for (const row of result.rows) {
      workflowIds.add(String(row.id));
      if (!targetSet.has(String(row.target_id))) {
        if (row.target_token_id || row.target_monitor_id) {
          throw new TransferAssociationConflictError(
            "A CSR workflow target is linked to a token or monitor outside this transfer",
            [{ csr_workflow_id: row.id }],
          );
        }
        targetSet.add(String(row.target_id));
        changed = true;
      }
      if (row.existing_certificate_id && !certSet.has(String(row.existing_certificate_id))) {
        throw new TransferAssociationConflictError(
          "A CSR workflow references a certificate outside this transfer",
          [{ csr_workflow_id: row.id }],
        );
      }
      if (row.managed_certificate_id && !certSet.has(String(row.managed_certificate_id))) {
        if (row.managed_status !== "provisioning" || row.managed_token_id) {
          throw new TransferAssociationConflictError(
            "A CSR workflow references a certificate outside this transfer",
            [{ csr_workflow_id: row.id }],
          );
        }
        const deployed = await client.query(
          `SELECT 1 FROM certificate_instances
            WHERE workspace_id = $1 AND managed_certificate_id = $2 LIMIT 1`,
          [fromWorkspaceId, row.managed_certificate_id],
        );
        if (deployed.rows.length) {
          throw new TransferAssociationConflictError(
            "A CSR provisioning certificate has an instance outside this transfer",
            [{ csr_workflow_id: row.id }],
          );
        }
        certSet.add(String(row.managed_certificate_id));
        changed = true;
      }
      if (row.identity_conflict_certificate_id && !certSet.has(String(row.identity_conflict_certificate_id))) {
        throw new TransferAssociationConflictError(
          "A CSR identity conflict references a certificate outside this transfer",
          [{ csr_workflow_id: row.id }],
        );
      }
    }
  }
  if (workflowIds.size > 0 && targetSet.size > 0) {
    const outsideInstances = await client.query(
      `SELECT id FROM certificate_instances
        WHERE workspace_id = $1 AND target_id = ANY($2::uuid[])
          AND managed_certificate_id <> ALL($3::uuid[]) LIMIT 1`,
      [fromWorkspaceId, [...targetSet], [...certSet]],
    );
    if (outsideInstances.rows.length) {
      throw new TransferAssociationConflictError(
        "A CSR target has a certificate instance outside this transfer",
        [{ certificate_instance_id: outsideInstances.rows[0].id }],
      );
    }
  }
  const originalCertIds = new Set(certIds.map(String));
  const originalTargetIds = new Set(targetIds.map(String));
  certIds.push(...[...certSet].filter((id) => !originalCertIds.has(id)));
  targetIds.push(...[...targetSet].filter((id) => !originalTargetIds.has(id)));
  return [...workflowIds];
}

/**
 * Detach moved tokens from auto-sync configurations outside the destination,
 * as deleting a configuration does. Links to destination configurations stay.
 * Lock order: tokens (by id), then their links. Sync and configuration
 * deletion lock a configuration before its tokens, and this never waits on one.
 * Cloud has no auto-sync tables, so the function does nothing there.
 */
async function detachAutoSyncLinksForTransfer(
  client,
  { tokenIds, fromWorkspaceId, toWorkspaceId },
) {
  const schema = await client.query(
    `SELECT to_regclass('auto_sync_token_links') IS NOT NULL AS present`,
  );
  if (!schema.rows[0]?.present) return;

  const locked = await client.query(
    `SELECT id FROM tokens
      WHERE workspace_id = $1 AND id = ANY($2::int[])
      ORDER BY id FOR UPDATE`,
    [fromWorkspaceId, tokenIds],
  );
  const lockedIds = locked.rows.map((row) => Number(row.id));
  if (lockedIds.length === 0) return;

  await client.query(
    `WITH detached AS (
       DELETE FROM auto_sync_token_links l
        USING auto_sync_configs c
        WHERE c.id = l.config_id
          AND c.workspace_id <> $2
          AND l.token_id = ANY($3::int[])
       RETURNING l.token_id, l.config_id, COALESCE(c.connection_key, c.provider) AS config_name
     )
     INSERT INTO auto_sync_token_link_events
       (token_id, token_id_snapshot, workspace_id, config_id, config_name, event, reason)
     SELECT token_id, token_id, $1::uuid, config_id, config_name, 'detached', 'workspace_transfer'
       FROM detached`,
    [fromWorkspaceId, toWorkspaceId, lockedIds],
  );
  await client.query(
    `UPDATE tokens SET auto_sync_managed = FALSE
      WHERE workspace_id = $1 AND id = ANY($2::int[]) AND auto_sync_managed = TRUE
        AND NOT EXISTS (SELECT 1 FROM auto_sync_token_links l WHERE l.token_id = tokens.id)`,
    [fromWorkspaceId, lockedIds],
  );
}

/**
 * Move tokens and the workspace-scoped records operators treat as part of
 * the token. Call inside an open transaction.
 */
async function transferTokenAssociations(
  client,
  { tokenIds, fromWorkspaceId, toWorkspaceId, targetOwnerId },
) {
  if (!Array.isArray(tokenIds) || tokenIds.length === 0) {
    return {
      movedIds: [],
      droppedContactGroups: [],
      movedMonitors: 0,
      movedCertificates: 0,
    };
  }

  // Account deletion locks its user before locking workspaces. Take the same
  // order before changing foreign keys on the destination owner's alerts.
  const destinationOwner = await client.query(
    `SELECT id FROM users WHERE id = (SELECT created_by FROM workspaces WHERE id = $1) FOR KEY SHARE`,
    [toWorkspaceId],
  );
  // Serialize authority changes with CertOps admission/dispatch in both tenants.
  const workspaces = await client.query(
    `SELECT id, created_by, id = $2 AS destination FROM workspaces
      WHERE id = ANY($1::uuid[]) ORDER BY id FOR UPDATE`,
    [[fromWorkspaceId, toWorkspaceId], toWorkspaceId],
  );
  const destination = workspaces.rows.find(workspace => workspace.destination);
  if (!destination || destination.created_by !== (destinationOwner.rows[0]?.id ?? null)) {
    throw new TransferAssociationConflictError("The destination workspace owner changed. Refresh and try again.");
  }

  // The credential and its expiry reminder belong to the same workspace.
  // Refuse the whole selection before changing any associations.
  const tracked = await client.query(
    `SELECT DISTINCT inventory_token_id FROM workspace_automation_tokens
      WHERE workspace_id = $1 AND inventory_token_id = ANY($2::int[])
      ORDER BY inventory_token_id`,
    [fromWorkspaceId, tokenIds],
  );
  if (tracked.rowCount) {
    throw new TransferAssociationConflictError(
      "Deselect automation token expiry records before transferring items.",
      tracked.rows.map(({ inventory_token_id: tokenId }) => ({ code: "AUTOMATION_TOKEN_EXPIRY", tokenId })),
    );
  }

  const sourceGroups = await loadWorkspaceGroups(client, fromWorkspaceId);
  const destGroups = await loadWorkspaceGroups(client, toWorkspaceId);
  const { map: groupIdMap } = buildContactGroupTransferMap(
    sourceGroups,
    destGroups,
  );

  await assertNoManagedCertificateCollision(client, {
    tokenIds,
    fromWorkspaceId,
    toWorkspaceId,
  });

  const certIds = await listIds(
    client,
    `SELECT id FROM managed_certificates
      WHERE workspace_id = $1 AND token_id = ANY($2::int[])`,
    [fromWorkspaceId, tokenIds],
  );
  const monitorIds = await listIds(
    client,
    `SELECT id FROM domain_monitors
      WHERE workspace_id = $1 AND token_id = ANY($2::int[])`,
    [fromWorkspaceId, tokenIds],
  );
  const instanceIds =
    certIds.length === 0
      ? []
      : await listIds(
          client,
          `SELECT id FROM certificate_instances
            WHERE workspace_id = $1 AND managed_certificate_id = ANY($2::uuid[])`,
          [fromWorkspaceId, certIds],
        );
  const instanceTargetIds =
    certIds.length === 0
      ? []
      : await listIds(
          client,
          `SELECT DISTINCT target_id AS id FROM certificate_instances
            WHERE workspace_id = $1
              AND managed_certificate_id = ANY($2::uuid[])
              AND target_id IS NOT NULL`,
          [fromWorkspaceId, certIds],
        );
  const linkedTargetIds = await listIds(
    client,
    `SELECT id FROM certificate_targets
      WHERE workspace_id = $1
        AND (
          token_id = ANY($2::int[])
          OR ($3::uuid[] <> '{}'::uuid[] AND domain_monitor_id = ANY($3::uuid[]))
        )`,
    [fromWorkspaceId, tokenIds, monitorIds],
  );
  const targetIds = [
    ...new Set([...linkedTargetIds, ...instanceTargetIds].map(String)),
  ];
  const csrWorkflowIds = await collectCsrTransferDependencies(client, {
    fromWorkspaceId, certIds, targetIds,
  });

  const retainedDistributionSources = await listIds(client,
    `SELECT DISTINCT managed_certificate_id AS id FROM certops_distribution_groups
      WHERE workspace_id=$1 AND managed_certificate_id=ANY($2::uuid[])`, [fromWorkspaceId, certIds]);

  const certIdTexts = certIds.map(String);
  const tokenIdTexts = tokenIds.map(String);
  const targetIdTexts = targetIds;
  const instanceIdTexts = instanceIds.map(String);
  const jobIds = await listIds(
    client,
    `SELECT id FROM certificate_jobs
      WHERE workspace_id = $1
        AND (
          (subject_type = 'managed_certificate' AND subject_id = ANY($2::text[]))
          OR (subject_type = 'token' AND subject_id = ANY($3::text[]))
          OR (subject_type = 'certificate_target' AND subject_id = ANY($4::text[]))
          OR (subject_type = 'certificate_instance' AND subject_id = ANY($5::text[]))
        )
        AND NOT (subject_type='managed_certificate' AND subject_id=ANY($6::text[]))`,
    [fromWorkspaceId, certIdTexts, tokenIdTexts, targetIdTexts, instanceIdTexts, retainedDistributionSources],
  );
  await assertNoJobIdempotencyCollision(client, {
    jobIds,
    fromWorkspaceId,
    toWorkspaceId,
  });
  if (certIds.length > 0 || jobIds.length > 0) {
    const activeEnrollment = await client.query(
      `SELECT e.id FROM certificate_enrollments e
        WHERE e.workspace_id = $1
          AND (e.certificate_id = ANY($2::uuid[]) OR EXISTS (
            SELECT 1 FROM certificate_jobs j WHERE j.workspace_id = $1
              AND j.id = ANY($3::uuid[]) AND j.enrollment_id = e.id
          ))
          AND e.state NOT IN ('installed', 'denied', 'rejected_invalid',
            'validation_expired', 'refused', 'abandoned', 'expired', 'cancelled')
        LIMIT 1 FOR UPDATE OF e`,
      [fromWorkspaceId, certIds, jobIds],
    );
    if (activeEnrollment.rows.length) {
      throw new TransferAssociationConflictError(
        "An AD CS enrollment must finish or be cancelled before transfer",
        [{ enrollment_id: activeEnrollment.rows[0].id }],
      );
    }
  }
  if (certIds.length > 0) {
    // The issuing agent, its account and the proof of a CA revocation request
    // do not move, so the certificate has to stay with them.
    const issuerRevocations = await listIds(client,
      `SELECT id FROM certificate_jobs
        WHERE workspace_id = $1 AND operation = 'revoke-from-issuer'
          AND subject_type = 'managed_certificate' AND subject_id = ANY($2::text[])`,
      [fromWorkspaceId, certIdTexts]);
    if (issuerRevocations.length > 0) {
      throw new TransferAssociationConflictError(
        "A certificate with a CA revocation request must stay in its workspace",
        issuerRevocations.map((id) => ({ job_id: id })),
      );
    }
  }
  if (certIds.length > 0) {
    const observationClash = await client.query(
      `SELECT src.id
         FROM certificate_controller_observations src
        WHERE src.workspace_id = $1
          AND src.managed_certificate_id = ANY($2::uuid[])
          AND EXISTS (
            SELECT 1
              FROM certificate_controller_observations dest
             WHERE dest.workspace_id = $3
               AND dest.controller_cluster_id = src.controller_cluster_id
               AND dest.idempotency_key = src.idempotency_key
          )`,
      [fromWorkspaceId, certIds, toWorkspaceId],
    );
    if ((observationClash.rowCount || 0) > 0) {
      throw new TransferAssociationConflictError(
        "A controller observation in the destination workspace already uses the same cluster idempotency key",
        observationClash.rows.map((row) => ({ observation_id: row.id })),
      );
    }
  }

  const membership = await takeTokenContactGroupRows(
    client,
    tokenIds,
    fromWorkspaceId,
  );

  const heldCsrWorkflows = csrWorkflowIds.length === 0
    ? []
    : await takeWorkspaceScopedRows(client, {
      table: "certificate_csr_workflows",
      fromWorkspaceId,
      whereSql: "id = ANY($2::uuid[])",
      whereParams: [csrWorkflowIds],
    });

  const heldInstances =
    certIds.length === 0
      ? []
      : await takeWorkspaceScopedRows(client, {
          table: "certificate_instances",
          fromWorkspaceId,
          whereSql: "managed_certificate_id = ANY($2::uuid[])",
          whereParams: [certIds],
        });
  const heldObservations =
    certIds.length === 0
      ? []
      : await takeWorkspaceScopedRows(client, {
          table: "certificate_controller_observations",
          fromWorkspaceId,
          whereSql: "managed_certificate_id = ANY($2::uuid[])",
          whereParams: [certIds],
        });
  const heldJobLogs =
    jobIds.length === 0
      ? []
      : await takeWorkspaceScopedRows(client, {
          table: "certificate_job_log",
          fromWorkspaceId,
          whereSql: "job_id = ANY($2::uuid[])",
          whereParams: [jobIds],
        });
  const heldEvidence =
    jobIds.length === 0
      ? []
      : await takeWorkspaceScopedRows(client, {
          table: "certificate_evidence",
          fromWorkspaceId,
          whereSql: "job_id = ANY($2::uuid[])",
          whereParams: [jobIds],
        });
  const heldExecutorEvents =
    jobIds.length === 0
      ? []
      : await takeWorkspaceScopedRows(client, {
          table: "certificate_executor_events",
          fromWorkspaceId,
          whereSql: "job_id = ANY($2::uuid[])",
          whereParams: [jobIds],
        });

  // Lines reference streams, and streams/state reference the workspace-scoped
  // job. Hold children before either the identity transfer or job update moves
  // the parent, then restore them with their cursor and stream history intact.
  const heldAgentLogs = [];
  if (jobIds.length > 0) {
    for (const table of ["certops_agent_job_log", "certops_agent_log_stream", "certops_agent_log_job_state"]) {
      heldAgentLogs.push({ table, rows: await takeWorkspaceScopedRows(client, {
        table, fromWorkspaceId, whereSql: "job_id = ANY($2::uuid[])", whereParams: [jobIds],
      }) });
    }
  }

  await detachAutoSyncLinksForTransfer(client, {
    tokenIds,
    fromWorkspaceId,
    toWorkspaceId,
  });

  const updateRes = await client.query(
    `UPDATE tokens
        SET workspace_id = $1, updated_at = NOW()
      WHERE id = ANY($2::int[]) AND workspace_id = $3
      RETURNING id`,
    [toWorkspaceId, tokenIds, fromWorkspaceId],
  );
  const movedIds = (updateRes.rows || []).map((row) => Number(row.id));
  const movedIdSet = new Set(movedIds);

  const monitorRes = await client.query(
    `UPDATE domain_monitors
        SET workspace_id = $1, updated_at = NOW()
      WHERE workspace_id = $2 AND token_id = ANY($3::int[])`,
    [toWorkspaceId, fromWorkspaceId, movedIds],
  );

  if (targetIds.length > 0) {
    await client.query(
      `UPDATE certificate_targets
          SET workspace_id = $1, profile_id = NULL, updated_at = NOW()
        WHERE workspace_id = $2 AND id = ANY($3::uuid[])`,
      [toWorkspaceId, fromWorkspaceId, targetIds],
    );
  }

  let movedCertificates = 0;
  if (jobIds.length > 0) {
    // Completed enrollment history remains with its workspace-scoped issuer.
    // Keep the immutable job payload, but release the cross-workspace FK before
    // the identity transfer updates jobs associated with management periods.
    await client.query(
      `UPDATE certificate_jobs SET enrollment_id = NULL
        WHERE workspace_id = $1 AND id = ANY($2::uuid[]) AND enrollment_id IS NOT NULL`,
      [fromWorkspaceId, jobIds],
    );
  }
  if (certIds.length > 0) {
    // A receipt only authorizes the issuing agent, which stays behind.
    await client.query(
      `DELETE FROM certops_acme_file_issuance_receipts
        WHERE workspace_id = $1 AND managed_certificate_id = ANY($2::uuid[])`,
      [fromWorkspaceId, certIds],
    );
    const certRes = await client.query(
      `SELECT certops_transfer_management_sources($2::uuid, $1::uuid, $3::uuid[]) AS moved`,
      [toWorkspaceId, fromWorkspaceId, certIds],
    );
    movedCertificates = Number(certRes.rows[0]?.moved || 0);
  }

  if (jobIds.length > 0) {
    await client.query(
      `UPDATE certificate_jobs
          SET workspace_id = $1,
              requested_by_api_token_id = NULL,
              updated_at = NOW()
        WHERE workspace_id = $2 AND id = ANY($3::uuid[])`,
      [toWorkspaceId, fromWorkspaceId, jobIds],
    );
  }

  await putWorkspaceScopedRows(client, {
    table: "certificate_instances",
    toWorkspaceId,
    rows: heldInstances,
  });
  await putWorkspaceScopedRows(client, {
    table: "certificate_csr_workflows",
    toWorkspaceId,
    rows: heldCsrWorkflows,
  });
  await putWorkspaceScopedRows(client, {
    table: "certificate_controller_observations",
    toWorkspaceId,
    rows: heldObservations,
    nullColumns: ["created_by_api_token_id"],
  });
  await putWorkspaceScopedRows(client, {
    table: "certificate_job_log",
    toWorkspaceId,
    rows: heldJobLogs,
    nullColumns: ["created_by_api_token_id"],
  });
  await putWorkspaceScopedRows(client, {
    table: "certificate_evidence",
    toWorkspaceId,
    rows: heldEvidence,
    nullColumns: ["created_by_api_token_id"],
  });
  await putWorkspaceScopedRows(client, {
    table: "certificate_executor_events",
    toWorkspaceId,
    rows: heldExecutorEvents,
    nullColumns: ["created_by_api_token_id"],
  });
  for (const { table, rows } of heldAgentLogs.reverse()) {
    await putWorkspaceScopedRows(client, { table, toWorkspaceId, rows });
  }

  const { remapped, dropped } = remapJoinRows(
    membership.filter((row) => movedIdSet.has(Number(row.token_id))),
    groupIdMap,
  );
  await putTokenContactGroupRows(client, remapped, toWorkspaceId);

  const assignedByToken = new Map();
  for (const id of movedIds) assignedByToken.set(id, []);
  for (const row of remapped) {
    const list = assignedByToken.get(row.token_id) || [];
    list.push(row.contact_group_id);
    assignedByToken.set(row.token_id, list);
  }
  for (const [tokenId, ids] of assignedByToken) {
    const canonical = canonicalLegacyContactGroupId(
      normalizeAssignedGroupIds(ids),
    );
    await client.query(
      `UPDATE tokens
          SET contact_group_id = $1
        WHERE id = $2 AND workspace_id = $3`,
      [canonical, tokenId, toWorkspaceId],
    );
  }

  if (movedIds.length > 0 && targetOwnerId) {
    // Settle the queue owner before taking a fresh snapshot of its delivery
    // history, so a worker that just recorded a delivery is included.
    await client.query(
      `UPDATE alert_queue SET user_id = $1 WHERE token_id = ANY($2::int[]) AND user_id <> $1`,
      [destination.created_by, movedIds],
    );
    await client.query(
      `UPDATE alert_delivery_log SET user_id = $1
        WHERE token_id = ANY($2::int[]) AND user_id <> $1
          AND date_trunc('month', (sent_at AT TIME ZONE 'UTC')) =
              date_trunc('month', (NOW() AT TIME ZONE 'UTC'))`,
      [destination.created_by, movedIds],
    );
  }

  return {
    movedIds,
    droppedContactGroups: dropped,
    movedMonitors: monitorRes.rowCount || 0,
    movedCertificates,
  };
}

module.exports = {
  TransferAssociationConflictError,
  buildContactGroupTransferMap,
  detachAutoSyncLinksForTransfer,
  remapJoinRows,
  transferTokenAssociations,
};
