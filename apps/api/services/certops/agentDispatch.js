"use strict";

/**
 * Agent control-plane dispatch service: registration, heartbeat, claim
 * and result ingestion transaction logic for the four
 * /api/v1/certops/agent/* machine routes (ADR-0002/0003).
 *
 * All SQL lives here so apps/api/routes/certops-agent.js stays a thin
 * middleware-composition layer. Every transactional entry point accepts an
 * injectable client/pool plus injectable collaborator functions so unit
 * tests can run against a mocked pool without a database.
 */

const { pool } = require("../../db/database");
const { assertCurrentAgentCredential } = require("./agentCredentialFence");
const {
  EXECUTE: EXECUTE_DESTINATION,
  OBSERVE: OBSERVE_DESTINATION,
  assertDestinationObservationSource,
  UNAVAILABLE: DESTINATION_UNAVAILABLE,
  isDestinationOperation,
  requireDestinationPolicy,
  assertDestinationExecutionSource,
  assertSignedDestinationAuthority,
  reserveDestinationOperation,
  assertDestinationOperationLease,
  checkDestinationResult,
} = require("./deploymentDestinations");
const { getAdcsStoreOutboxEvidenceStep, isAdcsStoreOutboxJob, recordStoreOutboxReceipt, resultPayload } = require("./storeOutboxReceipts");
const crypto = require("node:crypto");
const {
  consumeBootstrapToken,
  generateAgentCredential,
} = require("./agentCredentials");
const {
  CERTOPS_NONCE_REPLAYED,
  ENVELOPE_VERSION_1,
  ENVELOPE_VERSION_2,
  acknowledgeSigningKey,
  ensureActiveSigningKey,
  getActiveSigningKeyPublicInfo,
  getSigningKeyRotationNotice,
  signJobForDispatch,
  consumeNonce,
  extendJobNonceExpiry,
} = require("./jobSigning");
const {
  CERTOPS_REGISTRATION_CREDENTIAL_UNAVAILABLE,
  CERTOPS_REGISTRATION_ENCRYPTION_KEY_MISSING,
  ENCRYPTION_VERSION: REGISTRATION_CREDENTIAL_ENCRYPTION_VERSION,
  decryptRegistrationCredential,
  encryptRegistrationCredential,
} = require("./registrationCredentialCrypto");
const {
  lockWorkspaceForCertOpsSideEffect,
} = require("./workspaceKillSwitch");
const {
  computeCanonicalIntentHash,
  computeJobPayloadApprovalHash,
  loadStoreApprovalBinding,
  invalidateApprovalForClaim,
} = require("./jobApprovals");
const { hasActiveJobApprover, hasDestinationExecutionAuthority, isRecordedApprovalAuthorityCurrent } = require("./jobApprovalAuthority");
const {
  RENEWAL_ALERTING_OPERATIONS,
  TRANSITION_ORIGINS,
  classifyTerminalTransition,
} = require("./renewalAlertPolicy");
const {
  OUTBOX_EVENT_TYPES,
  enqueueOutboxEvent,
} = require("./outbox");
const {
  acquireManagedCertificateImportLock,
  linkReconciledCertificateToken,
} = require("./inventory");
const {
  DERIVATION_REASON_ALREADY_LINKED,
  ensureDerivedRenewalProfile,
} = require("./renewalProfileDerivation");
const {
  dispatchNonceTtlSeconds,
  jobLeaseSeconds,
} = require("./leaseTiming");
const {
  redactGenericSecrets,
  redactPrivateKeyMaterial,
  assertNoPrivateKeyMaterial,
} = require("../../utils/secretMaterial");
const { writeAudit } = require("../audit");
const { logger } = require("../../utils/logger");
const {
  computeAgentCompatibility,
} = require("./agentRegistry");
const {
  ADCS_ENROLL_CAPABILITY,
  CERTBOT_ACCOUNT_EVIDENCE_CAPABILITY,
  EVIDENCE_CLAIM_BINDING_CAPABILITY,
  TRUST_ANCHOR_DEPLOY_CAPABILITY,
  evaluateAgentJobEligibility,
  hasFreshCapability,
  persistedTextArray,
  wireActionForOperation,
} = require("./agentJobEligibility");
const { isTrustAnchorOperation } = require("./jobs");
const { IIS_STORE_OWNERSHIP_CHANGED } = require("./windowsRenewalOwnership");
const {
  JOB_LOG_STREAM_CAPABILITY,
  MAX_BATCH_BYTES,
  openStreamForClaim,
  closeClaimStreamSafely,
  storageEnabled,
} = require("./agentJobLogs");
const {
  revalidateTrustJobForDispatch,
  ingestTrustJobResult,
  onTrustJobTerminalTransition,
  TRUST_JOB_TERMINAL_NEGATIVE_STATUSES,
} = require("./trustAnchors");
const {
  replaceAssetContactGroups,
} = require("../../src/shared/replaceAssetContactGroups");

// --- Frozen error codes ---
const CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED =
  "CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED";
const CERTOPS_AGENT_REGISTRATION_CONFLICT =
  "CERTOPS_AGENT_REGISTRATION_CONFLICT";
const CERTOPS_AGENT_COMPATIBILITY_BLOCKED =
  "CERTOPS_AGENT_COMPATIBILITY_BLOCKED";
const CERTOPS_AGENT_RETIRED = "CERTOPS_AGENT_RETIRED";
const CERTOPS_AGENT_MESSAGE_INVALID = "CERTOPS_AGENT_MESSAGE_INVALID";
const CERTOPS_AGENT_JOB_NOT_FOUND = "CERTOPS_AGENT_JOB_NOT_FOUND";
const CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH =
  "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH";
const CERTOPS_AGENT_RESULT_NONCE_REJECTED =
  "CERTOPS_AGENT_RESULT_NONCE_REJECTED";
const CERTOPS_AGENT_RESULT_STATUS_INVALID =
  "CERTOPS_AGENT_RESULT_STATUS_INVALID";
const CERTOPS_AGENT_SEQUENCE_REGRESSION = "CERTOPS_AGENT_SEQUENCE_REGRESSION";
const ISSUER_REVOCATION_SUBMISSION_STATES = new Map([
  ["ca_accepted", "accepted"],
  ["ca_rejected", "rejected"],
  ["outcome_unknown", "unknown"],
  ["status_only", "unknown"],
  ["refused", "refused_before_send"],
  ["pre_send_failure", "refused_before_send"],
]);
const ISSUER_REVOCATION_OUTCOME_STATUS = new Map([
  ["ca_accepted", "succeeded"],
  ["ca_rejected", "blocked"],
  ["outcome_unknown", "orphaned_unknown_effect"],
  ["status_only", "orphaned_unknown_effect"],
  ["refused", "blocked"],
  ["pre_send_failure", "blocked"],
]);
const CERTOPS_AGENT_LEASE_INVALID = "CERTOPS_AGENT_LEASE_INVALID";
const CERTOPS_AGENT_CERTIFICATE_REVOKED = "CERTOPS_AGENT_CERTIFICATE_REVOKED";
const CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE =
  "CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE";
const DESTINATION_OBSERVATION_ERROR_MESSAGES = new Set([
  "destination_observation_scope_invalid",
  "destination_observation_adapter_unavailable",
  "destination_observation_expired",
  "destination_observation_ownership_unavailable",
  "destination_observation_local_authorization_required",
  "destination_observation_evidence_invalid",
  "destination_observation_aborted",
  "destination_observation_failed",
]);

// RegistrationId → credential replay window (H1). Short crash-retry window;
// override via CERTOPS_REGISTRATION_REPLAY_TTL_MS (milliseconds).
const DEFAULT_REGISTRATION_REPLAY_TTL_MS = 15 * 60 * 1000;

function registrationReplayTtlMs(env = process.env) {
  const raw = Number.parseInt(env.CERTOPS_REGISTRATION_REPLAY_TTL_MS, 10);
  if (Number.isSafeInteger(raw) && raw > 0) return raw;
  return DEFAULT_REGISTRATION_REPLAY_TTL_MS;
}

// Back-compat alias for callers/tests that read the constant default.
const REGISTRATION_REPLAY_TTL_MS = DEFAULT_REGISTRATION_REPLAY_TTL_MS;

const RESULT_STATUS_TO_JOB_STATUS = Object.freeze({
  succeeded: "succeeded",
  failed: "failed",
  rejected: "rejected",
  blocked: "blocked",
  // B4: dry-run terminal. Agent engineers must report this (never
  // "succeeded") when the claimed job's mode is "dry_run".
  dry_run_complete: "dry_run_complete",
  // Agent self-reported: side effects may have occurred and rollback is
  // uncertain. Requires operator reconciliation (distinct from failed).
  orphaned_unknown_effect: "orphaned_unknown_effect",
  // ADR-0014: this job ends while its enrollment waits on the issuer.
  awaiting_issuer: "awaiting_issuer",
});

/**
 * Windows-iis-specific audit fields for a job payload's `target`, shared
 * across every audit event that reports on a windows-iis issuance or
 * renewal (CERTOPS_CERTIFICATE_ISSUED, the two _UNRECONCILED events,
 * CERTOPS_JOB_FAILED, CERTOPS_RENEWAL_PROFILE_DERIVED). Without this, those
 * events carried only `deployedCertPath`/`certPath`, which is always null
 * for a windows-iis target (ADR-0012 decisions 1 and 10: the destination is
 * a machine certificate store + IIS binding, not a file), leaving an
 * operator no way to tell from the audit log alone which store/site/port a
 * Windows deployment actually touched.
 *
 * Takes the *whole* job payload, not payload.target directly, and
 * normalizes it the same defensive way the claim path already does
 * (job.payload is jsonb and normally arrives pre-parsed, but is read here
 * defensively in case it ever arrives as a raw JSON string); calling
 * safeParseJson on an already-parsed object would silently discard it, since
 * safeParseJson only ever parses strings. Returns `{ targetType: null }` for
 * a missing or malformed target rather than throwing, since every call site
 * here is inside an audit-metadata object literal, where a thrown error
 * would abort the write of the event itself.
 */
function windowsIisAuditFields(jobPayload) {
  const payload =
    jobPayload && typeof jobPayload === "object"
      ? jobPayload
      : safeParseJson(jobPayload);
  const target = payload?.target;
  const targetType =
    target && typeof target === "object" && typeof target.type === "string"
      ? target.type
      : null;
  if (targetType !== "windows-iis") {
    return { targetType };
  }
  const binding =
    target.binding && typeof target.binding === "object"
      ? target.binding
      : null;
  return {
    targetType,
    windowsStore: typeof target.store === "string" ? target.store : null,
    windowsBindingSite:
      binding && typeof binding.site === "string" ? binding.site : null,
    windowsBindingPort:
      binding && Number.isSafeInteger(binding.port) ? binding.port : null,
    windowsBindingSniHost:
      binding && typeof binding.sniHost === "string" ? binding.sniHost : null,
  };
}



// Reconciliation of a provisioning certificate only trusts verify evidence that
// is bound to the current claim, which an agent must explicitly support. Gating
// claimability on the declared capability keeps an older agent from running an
// issuance that could never be reconciled, leaving the certificate stuck in
// 'provisioning' with a succeeded job and no way forward.
// ADR-0012 decision 1: an agent that declares this capability at
// registration/heartbeat receives the v2 "exact-byte" signed envelope
// ({ envelopeVersion: 2, payloadB64, signatureB64, signingKeyId }) instead of
// the legacy v1 canonical-JSON-signed job object. Dual-format dispatch is
// per-agent, decided fresh on every claim from the agent's current declared
// capabilities (not sticky), so an agent upgrade takes effect on its very
// next poll with no separate migration step.
const SIGNED_PAYLOAD_B64_CAPABILITY = "signed-payload-b64-v1";

// ADR-0012 decision 17: a declared capability is only trusted for gated
// selection while its assertion is fresh. `capabilities_updated_at` is set
// at registration and on every heartbeat write that touches
// declared_capabilities (including a no-op replace); it is NEVER backfilled
// for pre-existing rows (migration adds the column NULL, on purpose - see
// the migration's own comment). NULL therefore means "never asserted since
// this column existed" and must fail the freshness check, not pass it.
//
// The freshness bound itself (CERTOPS_CAPABILITY_FRESHNESS_MS) lives in
// agentRegistry.js, reusing that file's existing CERTOPS_AGENT_OFFLINE_AFTER_MS
// value/reasoning as its own independently named constant: an agent whose
// last capability assertion is older than the point at which it would
// already be considered liveness-stale has no business being offered a
// capability-gated job. This is NOT "3x the 30s heartbeat interval" - that
// reasoning was considered and explicitly rejected (ADR-0012 decision 17).

// Agent runtime embeds reconciliation markers in free-form errorMessage, e.g.
// `...; needsOperatorReconciliation=true; reconciliationReason=<slug>)`.
const NEEDS_OPERATOR_RECONCILIATION_RE = /needsOperatorReconciliation=true/;
const RECONCILIATION_REASON_RE = /reconciliationReason=([a-z0-9_]+)/;
const RECONCILIATION_REASON_MAX_LENGTH = 1024;
const FALLBACK_ORPHANED_RECONCILIATION_REASON =
  "agent_reported_orphaned_unknown_effect";

/**
 * Extract operator-reconciliation markers from an agent result errorMessage.
 * Returns a bounded reason slug when present; never throws.
 */
function parseReconciliationFromErrorMessage(errorMessage) {
  if (typeof errorMessage !== "string" || errorMessage.length === 0) {
    return {
      needsOperatorReconciliation: false,
      reconciliationReason: null,
    };
  }
  const needsOperatorReconciliation =
    NEEDS_OPERATOR_RECONCILIATION_RE.test(errorMessage);
  const match = errorMessage.match(RECONCILIATION_REASON_RE);
  const reconciliationReason = match ? match[1] : null;
  return { needsOperatorReconciliation, reconciliationReason };
}

function boundReconciliationReason(reason) {
  if (typeof reason !== "string" || reason.length === 0) return null;
  return reason.slice(0, RECONCILIATION_REASON_MAX_LENGTH);
}

// Re-export shared lease default for existing callers/tests.
const { DEFAULT_JOB_LEASE_SECONDS } = require("./leaseTiming");

function serviceError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

async function withTransaction(dbPool, fn) {
  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackError) {
      // The original error is more useful to the caller.
    }
    throw error;
  } finally {
    client.release();
  }
}

function dateToIso(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

// --- Per-agent monotonic sequence enforcement (defense in depth) ---

/**
 * Extracts a usable sequence value from an envelope. Envelopes without a
 * `sequence` field are legacy traffic: they are tolerated only for agents
 * that have never sent a sequenced message (last_sequence = 0). See the
 * no-bypass rule in enforceAgentSequence.
 */
function envelopeSequence(envelope) {
  const sequence = envelope?.sequence;
  return Number.isInteger(sequence) && sequence >= 1 ? sequence : null;
}

/**
 * Atomic compare-and-swap of certops_agents.last_sequence: a single UPDATE
 * only matches when the incoming sequence strictly exceeds the stored one,
 * so two concurrent messages can never both pass with the same value (the
 * row lock serializes them and the loser sees last_sequence >= its own).
 *
 * Runs after credential auth (the agent row is known to exist) and after
 * any nonce replay check, per the agent-route check ordering, and always on
 * the caller's transaction client so a message that later fails rolls the
 * counter back with everything else. A no-match is a sequence regression
 * within the current registered generation and rejects the message with a
 * 409-shaped error; the message must not be processed.
 *
 * No-bypass rule: an envelope WITHOUT a sequence is accepted only while the
 * agent has never sent one (last_sequence = 0, pre-sequencing agent
 * builds). Once any sequenced message has been accepted, unsequenced
 * traffic is rejected outright; otherwise dropping the field would defeat
 * the whole regression check (a replayed captured message could simply
 * omit it).
 *
 * @param {object} params
 * @param {object} [params.client] pg client or pool (injectable; defaults
 *   to the shared pool)
 * @param {string} params.agentRowId certops_agents.id (NOT the public
 *   agent_id string)
 * @param {object} params.envelope validated message envelope
 */
async function enforceAgentSequence({ client = pool, agentRowId, envelope }) {
  const sequence = envelopeSequence(envelope);
  if (sequence === null) {
    const existing = await client.query(
      `SELECT last_sequence FROM certops_agents WHERE id = $1 FOR UPDATE`,
      [agentRowId],
    );
    const lastSequence = Number(existing.rows[0]?.last_sequence ?? 0);
    if (lastSequence > 0) {
      throw serviceError(
        "Message carries no sequence but this agent already sends sequenced messages",
        CERTOPS_AGENT_SEQUENCE_REGRESSION,
      );
    }
    return;
  }

  const result = await client.query(
    `UPDATE certops_agents
        SET last_sequence = $2
      WHERE id = $1
        AND last_sequence < $2
      RETURNING id`,
    [agentRowId, sequence],
  );
  if (result.rows.length === 0) {
    throw serviceError(
      "Message sequence is not greater than the last accepted sequence for this agent",
      CERTOPS_AGENT_SEQUENCE_REGRESSION,
    );
  }
}

// --- Registration (7.2) ---

/**
 * Runs the whole registration side effect in one transaction:
 * consume bootstrap token (single-use, atomic; null means a lost race and
 * the caller must answer a generic 401), ensure the active signing key,
 * mint the per-agent credential, insert the certops_agents row.
 *
 * Returns the exact shape the packages/agent register client parses:
 * { agentId, credential, protocolVersion, signingKeyId, signingPublicKeyPem }.
 */
function registrationReplayResponse(row) {
  const credential = decryptRegistrationCredential(
    row.credential_ciphertext,
    row.encryption_version,
  );
  return {
    agentId: row.agent_id,
    credential,
    protocolVersion: row.protocol_version,
    signingKeyId: row.signing_key_id ?? null,
    signingPublicKeyPem: row.signing_public_key_pem ?? null,
  };
}

async function findRegistrationReplay(client, bootstrapTokenId, registrationId) {
  const result = await client.query(
    `SELECT agent_id,
            credential_ciphertext,
            encryption_version,
            protocol_version,
            signing_key_id,
            signing_public_key_pem
       FROM certops_agent_registration_replays
      WHERE bootstrap_token_id = $1
        AND registration_id = $2
        AND expires_at > NOW()
      LIMIT 1`,
    [bootstrapTokenId, registrationId],
  );
  return result.rows[0] || null;
}

async function registerAgent({
  dbPool = pool,
  bootstrapToken,
  envelope,
  body,
  deps = {},
} = {}) {
  const consume = deps.consumeBootstrapToken || consumeBootstrapToken;
  const ensureKey = deps.ensureActiveSigningKey || ensureActiveSigningKey;
  const generateCredential =
    deps.generateAgentCredential || generateAgentCredential;
  const auditWriter = deps.writeAudit || writeAudit;
  const registrationId = body.registrationId;

  return await withTransaction(dbPool, async (client) => {
    // Serialize concurrent registrations against the same bootstrap token so
    // a lost-response retry and a first-time register cannot both mint.
    const lockedToken = await client.query(
      `SELECT id, status, workspace_id
         FROM certops_agent_bootstrap_tokens
        WHERE id = $1
        FOR UPDATE`,
      [bootstrapToken.id],
    );
    const tokenRow = lockedToken.rows[0];
    if (!tokenRow) {
      throw serviceError(
        "Bootstrap token could not be consumed",
        CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
      );
    }

    const existingReplay = await findRegistrationReplay(
      client,
      bootstrapToken.id,
      registrationId,
    );
    if (existingReplay) {
      try {
        const replay = registrationReplayResponse(existingReplay);
        // The original registration response is replayable only while its
        // credential is still current. Serialize this check with credential
        // replacement and retirement; a cached response must not resurrect a
        // retired or superseded credential.
        const current = await client.query(
          `SELECT credential_hash, status
             FROM certops_agents
            WHERE workspace_id = $1 AND agent_id = $2
            FOR UPDATE`,
          [tokenRow.workspace_id, existingReplay.agent_id],
        );
        const hash = current.rows[0]?.credential_hash;
        const candidate = crypto.createHash("sha256").update(replay.credential).digest();
        if (current.rows[0]?.status === "retired" ||
            typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash) ||
            !crypto.timingSafeEqual(candidate, Buffer.from(hash, "hex"))) {
          throw serviceError("Bootstrap token could not be consumed", CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED);
        }
        return replay;
      } catch (error) {
        // Corrupt/unreadable envelope: treat as replay-not-available so a
        // still-active token can mint fresh, and a spent token hard-rejects.
        if (
          error?.code !== CERTOPS_REGISTRATION_CREDENTIAL_UNAVAILABLE &&
          error?.code !== CERTOPS_REGISTRATION_ENCRYPTION_KEY_MISSING
        ) {
          throw error;
        }
      }
    }

    // Spent token + unknown registrationId remains a hard rejection (H1).
    if (tokenRow.status === "used") {
      throw serviceError(
        "Bootstrap token could not be consumed",
        CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
      );
    }

    // Signing key and credential are prepared before the insert so a
    // constraint failure cannot leave a half-registered agent.
    const signingKey = await ensureKey({ client });
    const credential = generateCredential();
    // Fail closed BEFORE persisting: never store plaintext credentials.
    const credentialCiphertext = encryptRegistrationCredential(
      credential.plaintextCredential,
    );

    const inserted = await client.query(
      `INSERT INTO certops_agents (
         workspace_id,
         agent_id,
         name,
         hostname,
         platform,
         node_version,
         agent_version,
         protocol_version,
         credential_prefix,
         credential_hash,
         declared_target_selectors,
         declared_command_profile_names,
         declared_capabilities,
         status,
         bootstrap_token_id,
         last_sequence,
         capabilities_updated_at,
         downtime_alerts_enabled,
         contact_group_id
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb,
               $15::jsonb, 'active', $13, $14, NOW(), $16, $17)
       ON CONFLICT (workspace_id, agent_id) DO NOTHING
       RETURNING id, agent_id, protocol_version`,
      [
        bootstrapToken.workspaceId,
        envelope.agentId,
        typeof body.name === "string" && body.name.trim()
          ? body.name.trim().slice(0, 128)
          : null,
        body.hostname ?? null,
        body.platform ?? null,
        body.nodeVersion ?? null,
        body.agentVersion,
        envelope.protocolVersion,
        credential.credentialPrefix,
        credential.credentialHash,
        JSON.stringify(body.declaredTargetSelectors || []),
        JSON.stringify(body.declaredCommandProfileNames || []),
        bootstrapToken.id,
        // Registration begins a new sequence generation: last_sequence is
        // seeded from the register envelope's own sequence (or 0 when the
        // agent does not send one), so an agent whose non-persisted counter
        // restarted low is only ever compared against its new generation,
        // never against a previous registration's high-water mark.
        envelopeSequence(envelope) ?? 0,
        JSON.stringify(normalizeStringList(body.declaredCapabilities, 64)),
        // Legacy bootstrap tokens (created before migration 45) carry
        // downtimeAlertsEnabled: null; NULL here means "unset", not "off",
        // so it must resolve to the column's own TRUE default rather than
        // to false. A bootstrap token that explicitly opted out (=== false)
        // is the only way this agent starts with alerting disabled.
        bootstrapToken.downtimeAlertsEnabled === false ? false : true,
        bootstrapToken.contactGroupId || null,
      ],
    );

    const row = inserted.rows[0];
    if (!row) {
      throw serviceError(
        "An agent with this agentId already exists",
        CERTOPS_AGENT_REGISTRATION_CONFLICT,
      );
    }

    // Join-table membership in the same transaction as the agent row.
    // Singular contact_group_id stays as a lex-smallest mirror (ADR-0013).
    const assignedIds = Array.isArray(bootstrapToken.contactGroupIds)
      ? bootstrapToken.contactGroupIds
      : bootstrapToken.contactGroupId
        ? [String(bootstrapToken.contactGroupId)]
        : [];
    await replaceAssetContactGroups({
      client,
      kind: "agent",
      assetId: row.id,
      workspaceId: bootstrapToken.workspaceId,
      ids: assignedIds,
    });

    // Consume last so the token row update can reference the new agent row.
    const consumed = await consume({
      client,
      tokenId: bootstrapToken.id,
      agentRowId: row.id,
    });
    if (!consumed) {
      // Lost the single-use race (or the token expired between lock and
      // consumption): the transaction rolls back and the route answers a
      // generic 401. Concurrent same-registrationId retries are handled
      // above via the row lock + replay lookup.
      throw serviceError(
        "Bootstrap token could not be consumed",
        CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
      );
    }

    const response = {
      agentId: row.agent_id,
      credential: credential.plaintextCredential,
      protocolVersion: row.protocol_version,
      signingKeyId: signingKey?.signingKeyId ?? null,
      signingPublicKeyPem: signingKey?.publicKeyPem ?? null,
    };

    await client.query(
      `INSERT INTO certops_agent_registration_replays (
         workspace_id,
         bootstrap_token_id,
         registration_id,
         agent_id,
         credential_ciphertext,
         encryption_version,
         protocol_version,
         signing_key_id,
         signing_public_key_pem,
         expires_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NOW() + make_interval(secs => $10))
       ON CONFLICT (bootstrap_token_id, registration_id) DO NOTHING`,
      [
        bootstrapToken.workspaceId,
        bootstrapToken.id,
        registrationId,
        response.agentId,
        credentialCiphertext,
        REGISTRATION_CREDENTIAL_ENCRYPTION_VERSION,
        response.protocolVersion,
        response.signingKeyId,
        response.signingPublicKeyPem,
        Math.floor(registrationReplayTtlMs() / 1000),
      ],
    );

    // Enrollment is the moment a new machine principal gains the right to run
    // commands on hosts in this workspace, and it is the only record of a
    // bootstrap token being spent (a consumed token is marked 'used', which
    // produces no revocation event). Written after the replay row, inside the
    // registration transaction, so an enrollment cannot commit unaudited.
    //
    // A replayed registration returns earlier and is deliberately not audited
    // again: the same enrollment reported twice would read as two agents.
    await auditWriter({
      client,
      actorUserId: null,
      subjectUserId: null,
      action: "CERTOPS_AGENT_REGISTERED",
      targetType: "certops_agent",
      targetId: null,
      workspaceId: bootstrapToken.workspaceId,
      metadata: {
        agentId: response.agentId,
        hostname: body.hostname ?? null,
        platform: body.platform ?? null,
        agentVersion: body.agentVersion ?? null,
        protocolVersion: response.protocolVersion,
        credentialPrefix: credential.credentialPrefix,
        bootstrapTokenId: String(bootstrapToken.id),
        signingKeyId: response.signingKeyId,
        declaredTargetSelectors: body.declaredTargetSelectors || [],
        declaredCommandProfileNames: body.declaredCommandProfileNames || [],
        declaredCapabilities: normalizeStringList(body.declaredCapabilities, 64),
      },
    });

    return response;
  });
}

// --- Heartbeat (7.2/7.6) ---

/**
 * Steady-state heartbeat write. The route has already rejected retired
 * agents (410, no last_seen_at update). An 'offline' agent that calls in is
 * alive again, so status flips back to 'active'.
 *
 * Runs in one transaction so the sequence bump and the heartbeat write
 * commit or roll back together (a failed write must not burn the sequence).
 */
async function recordHeartbeat({
  dbPool = pool,
  agent,
  envelope,
  body,
  deps = {},
} = {}) {
  const getSigningKey =
    deps.getActiveSigningKeyPublicInfo || getActiveSigningKeyPublicInfo;
  const getRotationNotice =
    deps.getSigningKeyRotationNotice || getSigningKeyRotationNotice;
  const ackSigningKey = deps.acknowledgeSigningKey || acknowledgeSigningKey;
  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const auditWriter = deps.writeAudit || writeAudit;

  const clockOffsetMs = Number.isInteger(envelope.clockOffsetMs)
    ? envelope.clockOffsetMs
    : null;
  const ntpSynced = typeof body.ntpSynced === "boolean" ? body.ntpSynced : null;
  const uptimeSeconds =
    Number.isInteger(body.uptimeSeconds) && body.uptimeSeconds >= 0
      ? body.uptimeSeconds
      : null;
  const pinnedSigningKeyId =
    typeof body.pinnedSigningKeyId === "string" && body.pinnedSigningKeyId
      ? body.pinnedSigningKeyId
      : null;
  const supportedOperations = Array.isArray(body.supportedOperations)
    ? normalizeStringList(body.supportedOperations, 16) : null;
  const supportedDnsProviders = normalizeStringList(
    body.supportedDnsProviders,
    64,
  );
  const declaredTargetSelectors = normalizeStringList(
    body.declaredTargetSelectors,
    64,
  );
  const declaredCommandProfileNames = Array.isArray(body.declaredCommandProfileNames)
    ? normalizeStringList(body.declaredCommandProfileNames, 64) : null;
  // Capability declaration is three-valued, unlike the legacy list fields
  // above: omitted preserves the stored set, an explicitly-sent empty array
  // clears it, and a non-empty array replaces it. Collapsing "absent" and
  // "empty" into one preserve-only rule would make capability *removal*
  // impossible, so an agent downgraded to a build that no longer supports a
  // capability would stay eligible for jobs it can no longer execute. NULL
  // is the wire representation of "omitted" for the UPDATE below.
  const declaredCapabilitiesList = Array.isArray(body.declaredCapabilities)
    ? normalizeStringList(body.declaredCapabilities, 64)
    : null;
  const declaredCapabilities = declaredCapabilitiesList
    ? JSON.stringify(declaredCapabilitiesList)
    : null;

  return await withTransaction(dbPool, async (client) => {
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });
    // Sequence enforcement runs after auth (route middleware) and before
    // the heartbeat write; a regression rejects the message with no
    // last_seen_at (or any other) update.
    await enforceSequence({ client, agentRowId: agent.id, envelope });

    // ADR-0012 decision 17 requires an audit event on a capability SET
    // CHANGE, not on every heartbeat that merely re-sends the field. The
    // agent re-declares declaredCapabilities on every heartbeat by design
    // (an in-place binary upgrade needs to pick up a new capability without
    // re-enrollment), so most heartbeats send the exact same non-empty
    // constant list the agent always sends. Auditing on "field present on
    // the wire" rather than "value differs from what's stored" fires this
    // event on essentially every heartbeat, forever, for every agent - the
    // pre-write read below exists specifically so the two can be told apart.
    let previousCapabilities = null;
    if (declaredCapabilities !== null) {
      const previous = await client.query(
        `SELECT declared_capabilities FROM certops_agents WHERE id = $1`,
        [agent.id],
      );
      previousCapabilities = jsonbTextArray(
        previous.rows[0]?.declared_capabilities,
      );
    }

    const result = await client.query(
      `UPDATE certops_agents
          SET last_seen_at = NOW(),
              clock_offset_ms = $2,
              ntp_synced = $3,
              uptime_seconds = $4,
              pinned_signing_key_id = COALESCE($5, pinned_signing_key_id),
              agent_version = $6,
              supported_operations = CASE
                WHEN $7::jsonb IS NULL THEN supported_operations
                ELSE $7::jsonb
              END,
              supported_dns_providers = CASE
                WHEN $8::jsonb = '[]'::jsonb THEN supported_dns_providers
                ELSE $8::jsonb
              END,
              declared_target_selectors = CASE
                WHEN $9::jsonb = '[]'::jsonb THEN declared_target_selectors
                ELSE $9::jsonb
              END,
              declared_command_profile_names = CASE
                WHEN $10::jsonb IS NULL THEN declared_command_profile_names
                ELSE $10::jsonb
              END,
              declared_capabilities = CASE
                WHEN $12::jsonb IS NULL THEN declared_capabilities
                ELSE $12::jsonb
              END,
              -- Epoch for the freshness check ADR-0012 decision 17 adds at
              -- claim time. Mirrors the value CASE exactly: absent (NULL)
              -- preserves the existing timestamp untouched, and BOTH an
              -- explicit [] and a non-empty array stamp NOW(), because both
              -- are real assertions of "this is my current capability set as
              -- of right now" even when the set does not change.
              capabilities_updated_at = CASE
                WHEN $12::jsonb IS NULL THEN capabilities_updated_at
                ELSE NOW()
              END,
              protocol_version = COALESCE($11, protocol_version),
              status = CASE WHEN status = 'offline' THEN 'active' ELSE status END,
              updated_at = NOW()
        WHERE id = $1
          AND status <> 'retired'
        RETURNING id, status, last_seen_at, pinned_signing_key_id`,
      [
        agent.id,
        clockOffsetMs,
        ntpSynced,
        uptimeSeconds,
        pinnedSigningKeyId,
        body.agentVersion || agent.agentVersion,
        supportedOperations === null ? null : JSON.stringify(supportedOperations),
        JSON.stringify(supportedDnsProviders),
        JSON.stringify(declaredTargetSelectors),
        declaredCommandProfileNames === null ? null : JSON.stringify(declaredCommandProfileNames),
        envelope.protocolVersion || null,
        declaredCapabilities,
      ],
    );

    const row = result.rows[0];
    if (!row) {
      // Retired between auth and write: freeze, same as the route-level rule.
      throw serviceError("Agent is retired", CERTOPS_AGENT_RETIRED);
    }

    // Mirrors CERTOPS_AGENT_REGISTERED's audit shape (registration is the
    // only other place declared_capabilities is written). Fired only when
    // the set actually differs from what was stored - never on the
    // absent-preserves no-op path, and never on a heartbeat that re-sends
    // the same set it sent last time - so a real downgrade (or any real
    // capability change) is reconstructable after the fact without burying
    // it under one audit row per heartbeat for every agent. Order-insensitive
    // by design: this is a set, not a sequence, so a capability list that
    // comes back in a different order is not itself a change worth an event.
    const capabilitiesActuallyChanged =
      declaredCapabilities !== null &&
      !sameStringSet(previousCapabilities, declaredCapabilitiesList);
    if (capabilitiesActuallyChanged) {
      await auditWriter({
        client,
        actorUserId: null,
        subjectUserId: null,
        action: "CERTOPS_AGENT_CAPABILITIES_CHANGED",
        targetType: "certops_agent",
        targetId: null,
        workspaceId: agent.workspaceId,
        metadata: {
          agentId: agent.agentId,
          previousCapabilities,
          declaredCapabilities: declaredCapabilitiesList,
        },
      });
    }

    if (pinnedSigningKeyId) {
      await ackSigningKey({
        client,
        workspaceId: agent.workspaceId,
        agentRowId: agent.id,
        signingKeyId: pinnedSigningKeyId,
      });
    }

    const signingKey = await getSigningKey({ client });
    const signingKeyRotation = await getRotationNotice({
      client,
      pinnedSigningKeyId:
        pinnedSigningKeyId || row.pinned_signing_key_id || null,
    });
    return {
      ok: true,
      status: row.status,
      lastSeenAt: dateToIso(row.last_seen_at),
      signingKeyId: signingKey?.signingKeyId ?? null,
      signingPublicKeyPem: signingKey?.publicKeyPem ?? null,
      // H3: agents that have not yet pinned the replacement key receive this
      // notice. Agent-side consumption is owned by another engineer; see
      // COORDINATION-H3.md for the exact field contract.
      signingKeyRotation,
    };
  });
}

// --- Claim (7.3) ---

function normalizeStringList(value, maxItems) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item) => typeof item === "string" && item.length > 0)
    .slice(0, maxItems);
}

function jsonbTextArray(value) {
  if (!Array.isArray(value)) return [];
  return value.filter((item) => typeof item === "string");
}

/**
 * Order-insensitive equality for two string arrays, treating both as sets.
 * Used to decide whether a heartbeat's re-declared declaredCapabilities is
 * an actual change worth auditing (ADR-0012 decision 17) versus the agent
 * simply re-sending the same constant list it sends on every heartbeat.
 */
function sameStringSet(a, b) {
  const listA = Array.isArray(a) ? [...a].sort() : [];
  const listB = Array.isArray(b) ? [...b].sort() : [];
  if (listA.length !== listB.length) return false;
  return listA.every((item, index) => item === listB[index]);
}

/**
 * Resolve the public leaf(+chain) PEM for a standalone deploy job from
 * managed certificate inventory. PEM is attached only at signed dispatch
 * time (never persisted in certificate_jobs.payload).
 */
async function resolveDeployPublicCertificate({
  client,
  workspaceId,
  job,
  payload,
}) {
  const managedCertificateId =
    (job.subject_type === "managed_certificate" && job.subject_id) ||
    payload.certificateId ||
    payload.target?.managedCertificateId ||
    null;
  if (!managedCertificateId) {
    throw serviceError(
      "Deploy job has no managed certificate to resolve a public certificate from",
      CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE,
    );
  }
  const result = await client.query(
    `SELECT certificate_pem, fingerprint_sha256, common_name, subject_alt_names
       FROM managed_certificates
      WHERE workspace_id = $1
        AND id = $2
      LIMIT 1`,
    [workspaceId, managedCertificateId],
  );
  const row = result.rows[0];
  const certificatePem =
    typeof row?.certificate_pem === "string" ? row.certificate_pem.trim() : "";
  if (!certificatePem || !certificatePem.startsWith("-----BEGIN CERTIFICATE-----")) {
    throw serviceError(
      "Public certificate material is unavailable for this deploy job",
      CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE,
    );
  }
  assertNoPrivateKeyMaterial(certificatePem);
  const certificatePemSha256 = crypto
    .createHash("sha256")
    .update(certificatePem, "utf8")
    .digest("hex");
  const subjectAltNames = Array.isArray(row.subject_alt_names)
    ? row.subject_alt_names.filter((name) => typeof name === "string" && name.length > 0)
    : [];
  const commonName =
    typeof row.common_name === "string" && row.common_name.length > 0
      ? row.common_name
      : null;
  return {
    certificatePem,
    certificatePemSha256,
    fingerprintSha256: row.fingerprint_sha256 || null,
    commonName,
    subjectAltNames,
  };
}

/**
 * Claims up to maxJobs pending agent-lane jobs for the agent inside one
 * transaction on one client: workspace kill-switch lock first (dispatch is
 * blocked while paused/disabled; results never are), then FOR UPDATE SKIP
 * LOCKED job selection matched on executor_kind + capabilities + selectors,
 * per-job lease fields, and signed dispatch payloads.
 *
 * Controller-lane jobs (executor_kind='controller') are never selectable
 * here (B2). Capability/target matching is B5. Deploy jobs receive the
 * public certificate PEM (+ content hash) at this point (B15).
 */
async function claimJobs({
  dbPool = pool,
  agent,
  envelope = {},
  body = {},
  env = process.env,
  deps = {},
} = {}) {
  const lockWorkspace =
    deps.lockWorkspaceForCertOpsSideEffect || lockWorkspaceForCertOpsSideEffect;
  const signJob = deps.signJobForDispatch || signJobForDispatch;
  const invalidateApproval =
    deps.invalidateApprovalForClaim || invalidateApprovalForClaim;
  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const resolveDeployCert =
    deps.resolveDeployPublicCertificate || resolveDeployPublicCertificate;

  const maxJobs =
    Number.isInteger(body.maxJobs) && body.maxJobs >= 1 && body.maxJobs <= 16
      ? body.maxJobs
      : 1;
  const destinationPolicy = deps.deploymentDestinationPolicy;
  const supportedActions = Array.isArray(body.supportedActions)
    ? body.supportedActions.filter((action) => typeof action === "string" &&
      (!isDestinationOperation(action) || typeof destinationPolicy?.authorize === "function") &&
      (action !== EXECUTE_DESTINATION || typeof destinationPolicy?.verifyExecutionReceipt === "function"))
    : [];
  const supportedDnsProviders = normalizeStringList(
    body.supportedDnsProviders,
    64,
  );
  const leaseSeconds = jobLeaseSeconds(env);
  const nonceTtlSeconds = dispatchNonceTtlSeconds(env);

  return await withTransaction(dbPool, async (client) => {
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });
    // Sequence enforcement first (post-auth, pre-dispatch): a regression
    // rejects the poll before any workspace lock or job selection. Inside
    // the transaction, so a claim that later fails rolls the counter back
    // with everything else.
    await enforceSequence({ client, agentRowId: agent.id, envelope });
    // Persisted in-progress rotations must block claims even if an operator
    // later disables the feature flag. Older databases may not have the table;
    // with the feature enabled that schema mismatch fails closed.
    const rotationSchema = await client.query("SELECT to_regclass('certops_agent_credential_rotations') AS rotation_table");
    if (!rotationSchema.rows[0]?.rotation_table) {
      if (env.CERTOPS_AGENT_ROTATION_ALL_API_FENCED === "true") {
        throw serviceError("Agent rotation schema unavailable", "CERTOPS_AGENT_ROTATION_SCHEMA_UNAVAILABLE");
      }
    } else {
      const pendingRotation = await client.query(`SELECT 1 FROM certops_agent_credential_rotations
        WHERE agent_id = $1 AND (state = 'committed' OR (state = 'pending' AND expires_at > NOW())) LIMIT 1`, [agent.id]);
      // Existing external effects still require separate reconciliation.
      if (pendingRotation.rows.length) return { jobs: [], logStreams: [] };
    }

    // H8 hard floor: blocked agents must not claim or execute jobs.
    // "outdated" remains advisory and does not reject claims.
    const compatibility = (deps.computeAgentCompatibility ||
      computeAgentCompatibility)(agent, env);
    if (compatibility.compatibilityState === "blocked") {
      const cfg = compatibility.compatibilityConfig || {};
      throw serviceError(
        "Agent is blocked by CertOps compatibility policy " +
          `(protocol ${cfg.minProtocolVersion || "?"}–${cfg.maxProtocolVersion || "?"}, ` +
          `agent ${cfg.minAgentVersion || "?"}–${cfg.maxAgentVersion || "?"})`,
        CERTOPS_AGENT_COMPATIBILITY_BLOCKED,
      );
    }

    // Throws CERTOPS_WORKSPACE_PAUSED / CERTOPS_DISABLED; the route maps
    // these to 409 / 404 and no job is claimed.
    // A concurrent workspace or membership change owns the authority lock.
    // Skip this poll instead of waiting while holding the agent sequence lock.
    const workspace = await lockWorkspace({ client, workspaceId: agent.workspaceId, skipLocked: true });
    if (workspace === null) return { jobs: [], logStreams: [] };

    // Claiming is a liveness signal: an agent polling for jobs is alive, so
    // last_seen_at advances and an 'offline' agent flips back to 'active'.
    // Without this, a stale-swept agent could keep receiving jobs while
    // being displayed as offline. Also refresh capability columns from the
    // claim body so the matcher stays current even between heartbeats.
    await client.query(
      `UPDATE certops_agents
          SET last_seen_at = NOW(),
              status = CASE WHEN status = 'offline' THEN 'active' ELSE status END,
              supported_operations = $2::jsonb,
              supported_dns_providers = CASE
                WHEN $3::jsonb = '[]'::jsonb THEN supported_dns_providers
                ELSE $3::jsonb
              END,
              updated_at = NOW()
        WHERE id = $1
          AND status <> 'retired'`,
      [
        agent.id,
        JSON.stringify(supportedActions),
        JSON.stringify(supportedDnsProviders),
      ],
    );

    if (supportedActions.length === 0) return { jobs: [], logStreams: [] };

    // Load the agent's persisted selectors for the claim matcher. The claim
    // body can override DNS providers for this poll; targets/profiles come
    // from registration/heartbeat.
    const agentCaps = await client.query(
      `SELECT declared_target_selectors,
              declared_command_profile_names,
              supported_dns_providers,
              declared_capabilities,
              capabilities_updated_at,
              agent_kind,
              platform
         FROM certops_agents
        WHERE id = $1
        FOR UPDATE`,
      [agent.id],
    );
    const caps = agentCaps.rows[0] || {};
    // ADR-0012 decision 7: agent_kind is server-assigned at registration and
    // never updated afterward, unlike declared_capabilities/supportedActions
    // (both client-supplied on every call). The protocol_smoke gate below is
    // keyed on this column alone, so a normal agent cannot make itself
    // eligible for a diagnostic job (or vice versa) by declaring, or
    // withholding, any capability.
    const agentKind = caps.agent_kind === "diagnostic" ? "diagnostic" : "normal";
    const targetSelectors = jsonbTextArray(caps.declared_target_selectors);
    const commandProfiles = jsonbTextArray(caps.declared_command_profile_names);
    const dnsProviders =
      supportedDnsProviders.length > 0
        ? supportedDnsProviders
        : jsonbTextArray(caps.supported_dns_providers);
    // ADR-0012 decision 17: capability-restricted claim selection is gated
    // on freshness, not just presence in the (possibly stale) declared
    // array. A capability whose last assertion is older than
    // CERTOPS_CAPABILITY_FRESHNESS_MS - or that was never asserted at all
    // (capabilities_updated_at IS NULL, e.g. a pre-existing row that has not
    // yet heartbeated since this column was added) - is treated as absent
    // for gating purposes, even though the array itself may still list it.
    const canBindEvidenceToClaim = hasFreshCapability({
      declaredCapabilities: caps.declared_capabilities,
      capabilitiesUpdatedAt: caps.capabilities_updated_at,
      capability: EVIDENCE_CLAIM_BINDING_CAPABILITY,
      env,
    });
    // ADR-0012 decisions 17/20i: mirrors canBindEvidenceToClaim, gating
    // trust-anchor job candidacy on a fresh trust-anchor-deploy-v1
    // declaration. Lock-efficient SQL prefilter only; evaluateAgentJobEligibility
    // below is still the authoritative recheck.
    const canBindTrustAnchorDeploy = hasFreshCapability({
      declaredCapabilities: caps.declared_capabilities,
      capabilitiesUpdatedAt: caps.capabilities_updated_at,
      capability: TRUST_ANCHOR_DEPLOY_CAPABILITY,
      env,
    });
    const canEnrollAdcs = hasFreshCapability({
      declaredCapabilities: caps.declared_capabilities,
      capabilitiesUpdatedAt: caps.capabilities_updated_at,
      capability: ADCS_ENROLL_CAPABILITY,
      env,
    });
    const useV2Envelope = hasFreshCapability({
      declaredCapabilities: caps.declared_capabilities,
      capabilitiesUpdatedAt: caps.capabilities_updated_at,
      capability: SIGNED_PAYLOAD_B64_CAPABILITY,
      env,
    });
    const logStorageOn = storageEnabled(env);
    const logOffer = logStorageOn ? logStreamPolicy(caps, env) : null;

    // B2/B5: agent lane only; match assigned agent, target selector, DNS
    // provider, and command profile when the job requires them.
    //
    // The operation filter compares against the agent's wire actions
    // (supportedActions), not the control-plane operation column directly:
    // "issue" is dispatched to agents as "renew" (see
    // agentJobEligibility.wireActionForOperation) and no agent ever declares
    // "issue" as a supported action, so
    // without this translation issue jobs would sit at 'pending' forever.
    // The shared pure predicate below authoritatively rechecks this prefilter.
    //
    // The capability gate covers BOTH ways a job can need claim-bound evidence.
    // Gating operation = 'issue' alone is insufficient: a failed issuance is
    // retried as an ordinary renew against the still-'provisioning' certificate
    // (ADR-0008), and that retry has to reconcile too. So the gate is
    // "operation is issue OR the subject is still provisioning". An agent
    // without the capability keeps claiming ordinary renewals of active
    // certificates exactly as before.
    const jobs = [];
    const logStreams = [];
    let cursor = null;
    while (jobs.length < maxJobs) {
    const selected = await client.query(
      `SELECT id, workspace_id, operation, status, subject_type, subject_id,
              created_at::text AS dispatch_cursor_created_at,
              management_period_id, certificate_identity_id, requested_by_connection_id, requested_by_user_id, requested_by_api_token_id, payload,
              source, attempt_count,
              approved_by_user_id, approval_authority, approved_at, approved_payload_hash, approved_canonical_intent_hash,
              mode, executor_kind,
              assigned_agent_id, required_target_selector,
              required_dns_provider, required_command_profile, enrollment_id,
              EXISTS (SELECT 1 FROM certops_acme_store_enrollments acme
                WHERE acme.workspace_id=cj.workspace_id AND acme.current_job_id=cj.id
                  AND acme.agent_id=cj.assigned_agent_id
                  AND (acme.original_job_id=cj.id OR cj.operation='continue-enrollment')) AS acme_store_bound,
              EXISTS (
                SELECT 1
                  FROM managed_certificates mc
                 WHERE mc.workspace_id = cj.workspace_id
                   AND cj.subject_type = 'managed_certificate'
                   AND cj.subject_id IS NOT NULL
                   AND mc.id = cj.subject_id::uuid
                   AND mc.status = 'provisioning'
              ) AS subject_is_provisioning
         FROM certificate_jobs cj
        WHERE workspace_id = $1
          AND executor_kind = 'agent'
          AND NOT (cj.operation = 'renew' AND cj.subject_type = 'managed_certificate' AND EXISTS (
            SELECT 1 FROM managed_certificates mc
             WHERE mc.workspace_id = cj.workspace_id AND mc.id::text = cj.subject_id
               AND mc.source = 'agent_windows'
               AND (POSITION('/windows_store/' IN COALESCE(mc.source_ref, '')) > 0
                    OR mc.reconciliation_reason = 'windows_store_identity_conflict')
          ))
          AND ${require("./legacyIisClaimGuard").legacyIisClaimGuard}
          -- Do not let switched-off, never-started automatic AD CS work
          -- occupy the batch while waiting for an operator to enable it.
          AND (cj.status <> 'pending' OR cj.source <> 'automation' OR cj.operation <> 'renew'
            OR cj.enrollment_id IS NULL OR cj.attempt_count > 0 OR EXISTS (
              SELECT 1 FROM certops_management_periods automatic_period
              JOIN managed_certificates automatic_cert ON automatic_cert.workspace_id=automatic_period.workspace_id
                AND automatic_cert.id=automatic_period.managed_certificate_id
              JOIN certificate_profiles automatic_profile ON automatic_profile.workspace_id=automatic_cert.workspace_id
                AND automatic_profile.id=automatic_cert.profile_id
              WHERE automatic_period.workspace_id=cj.workspace_id
                AND automatic_period.managed_certificate_id::text=cj.subject_id
                AND (cj.management_period_id IS NULL OR automatic_period.id=cj.management_period_id)
                AND automatic_period.ended_at IS NULL AND automatic_period.automation_enabled=TRUE
                AND automatic_period.renewal_profile_id=automatic_cert.profile_id
                AND automatic_profile.status NOT IN ('disabled','archived')
                AND automatic_cert.not_after IS NOT NULL
                AND (automatic_profile.renew_before_days IS NULL OR automatic_cert.not_after <= NOW()
                  + (automatic_profile.renew_before_days || ' days')::interval)
            ))
          AND ($12::timestamptz IS NULL OR (created_at,id)>($12::timestamptz,$13::uuid))
          AND NOT (payload ? 'distributionRollout')
          AND NOT (payload ? 'distributionPolicyApproval')
          -- Exclude contained/superseded distribution work before LIMIT.
          -- Otherwise maxJobs=1 repeatedly selects an unclaimable older job
          -- and starves a freshly approved rollout for the same consumer.
          -- The locked resolveDistributionJobDefaults check below remains
          -- authoritative for current authorization and exact pinned intent.
          AND (
            NOT (payload ? 'materialDeployment')
            OR EXISTS (
              SELECT 1 FROM certops_distribution_rollouts rollout
              JOIN certops_distribution_groups distribution_group
                ON distribution_group.workspace_id = rollout.workspace_id
               AND distribution_group.id = rollout.group_id
              WHERE rollout.workspace_id = cj.workspace_id
                AND rollout.id::text = cj.payload->'materialDeployment'->>'rolloutId'
                AND rollout.state IN ('pending', 'deploying')
                AND rollout.generation = distribution_group.generation
                AND distribution_group.state = 'active'
            )
          )
          AND (
            (
              status = 'pending'
              AND cj.error_code IS DISTINCT FROM '${IIS_STORE_OWNERSHIP_CHANGED}'
              AND (scheduled_for IS NULL OR scheduled_for <= NOW())
              AND (next_attempt_at IS NULL OR next_attempt_at <= NOW())
              -- Work an assistant connection asked for is not started once that
              -- connection has ended, even if a person approved it earlier.
              AND (
                cj.requested_by_connection_id IS NULL
                OR EXISTS (
                  SELECT 1 FROM operator_connections oc
                   WHERE oc.id = cj.requested_by_connection_id
                     AND oc.status = 'active'
                     AND (oc.expires_at IS NULL OR oc.expires_at > NOW())
                )
              )
            )
            OR (
              -- Same agent reclaiming a never-renewed expired claim after a
              -- restart/offline gap. Without this, the row stays "claimed"
              -- until the lease reaper's hard grace, so the returning agent
              -- cannot retry even though no side effects were proven.
              status = 'claimed'
              AND claimed_by_agent_id = $3::uuid
              AND lease_expires_at IS NOT NULL
              AND lease_expires_at < NOW()
              AND lease_renewed_at IS NULL
              AND attempt_count < COALESCE(max_attempts, 3)
            )
          )
          AND (
            cj.subject_type IS DISTINCT FROM 'managed_certificate'
            OR (cj.operation = 'protocol_smoke' AND cj.subject_id IS NULL)
            OR certops_is_bound_enrollment_continuation(cj)
            OR EXISTS (
              SELECT 1 FROM certops_management_periods period
              LEFT JOIN certops_certificate_identities identity
                ON identity.id = cj.certificate_identity_id
               AND identity.workspace_id = cj.workspace_id
              WHERE period.workspace_id = cj.workspace_id
                AND period.managed_certificate_id::text = cj.subject_id
                AND period.ended_at IS NULL
                AND (cj.management_period_id IS NULL OR cj.management_period_id = period.id)
                AND (identity.lifecycle_status = 'active'
                  OR (cj.certificate_identity_id IS NULL AND cj.status='pending' AND cj.source='automation'
                      AND cj.operation='renew' AND cj.enrollment_id IS NOT NULL AND cj.attempt_count=0
                      AND period.current_identity_id IS NOT NULL)
                  OR (cj.certificate_identity_id IS NULL AND certops_is_initial_provisioning(
                    cj.workspace_id,period.managed_certificate_id,cj.operation,cj.executor_kind,cj.source))
                  OR (
                    cj.operation NOT IN ('renew', 'deploy', 'deploy-from-store', 'reload')
                    AND NOT (
                      cj.operation = 'continue-enrollment'
                      -- A first enrollment has no identity yet: NULL must read as
                      -- "not retired", or NOT(NULL) hides the continuation forever.
                      AND COALESCE(identity.lifecycle_status IN ('revoked', 'decommissioned'), FALSE)
                      AND EXISTS (
                        SELECT 1 FROM certificate_enrollments continuation
                         WHERE continuation.workspace_id = cj.workspace_id
                           AND continuation.id = cj.enrollment_id
                           AND continuation.state NOT IN ('cancelled', 'expired', 'abandoned')
                      )
                    )
                  ))
            )
          )
          AND (CASE operation WHEN 'issue' THEN 'renew' ELSE operation END) = ANY($2::text[])
          AND (assigned_agent_id IS NULL OR assigned_agent_id = $3::uuid)
          AND (
            $8::boolean
            OR (
              operation <> 'issue'
              AND NOT EXISTS (
                SELECT 1
                  FROM managed_certificates mc
                 WHERE mc.workspace_id = cj.workspace_id
                   AND cj.subject_type = 'managed_certificate'
                   AND cj.subject_id IS NOT NULL
                   AND mc.id = cj.subject_id::uuid
                   AND mc.status = 'provisioning'
              )
            )
          )
          AND (
            required_target_selector IS NULL
            OR required_target_selector = ANY($4::text[])
          )
          AND (
            required_dns_provider IS NULL
            OR required_dns_provider = ANY($5::text[])
          )
          AND (
            required_command_profile IS NULL
            OR required_command_profile = ANY($6::text[])
          )
          AND (
            ($9::text = 'diagnostic' AND operation = 'protocol_smoke')
            OR ($9::text <> 'diagnostic' AND operation <> 'protocol_smoke')
          )
          -- ADR-0012 decisions 17/20i: excludes a distribute-trust/revoke-trust
          -- candidate from this batch unless the polling agent's
          -- trust-anchor-deploy-v1 declaration is fresh (prefilter only;
          -- evaluateAgentJobEligibility below is the authoritative recheck).
          AND (
            operation NOT IN ('distribute-trust', 'revoke-trust')
            OR $10::boolean
          )
          -- AD CS enrollment and continuation jobs (enrollment_id set) need a
          -- fresh adcs-enroll-v1 declaration; prefilter only, as above.
          AND (enrollment_id IS NULL OR $11::boolean)
        ORDER BY created_at,id
        LIMIT $7
        FOR UPDATE SKIP LOCKED`,
      [
        agent.workspaceId,
        supportedActions,
        agent.id,
        targetSelectors,
        dnsProviders,
        commandProfiles,
        maxJobs,
        canBindEvidenceToClaim,
        agentKind,
        canBindTrustAnchorDeploy,
        canEnrollAdcs,
        cursor?.created_at || null,
        cursor?.id || null,
      ],
    );
    if (!selected.rows.length) break;

    const eligibilityAgent = {
      ...agent,
      // Credential metadata omits the OS. Use the locked persisted platform,
      // never an untrusted claim-body field, for Windows capability checks.
      platform: caps.platform,
      supportedOperations: supportedActions,
      targetSelectors,
      dnsProviders,
      commandProfiles,
      declaredCapabilities: caps.declared_capabilities,
      capabilitiesUpdatedAt: caps.capabilities_updated_at,
      agentKind,
    };
    for (const row of selected.rows) {
      if (isDestinationOperation(row.operation)) {
        try {
          if (row.operation === EXECUTE_DESTINATION &&
              (row.status !== "pending" || Number(row.attempt_count) !== 0)) continue;
          await assertDestinationDispatchAllowed(client, agent, row, deps.deploymentDestinationPolicy, "claim");
        } catch (error) {
          if (error.code !== DESTINATION_UNAVAILABLE) throw error;
          continue;
        }
      }
      let issuerPayload = null;
      if (row.operation === "revoke-from-issuer") {
        const { authorizeIssuerRevocation, settleUnauthorizedRequest } = require("./issuerRevocationJobs");
        const authority = await authorizeIssuerRevocation(client, row, agent, env);
        if (authority.state !== "authorized") {
          if (row.status === "pending") await settleUnauthorizedRequest(client, row, authority);
          continue;
        }
        issuerPayload = { issuerRevocation: authority.issuerRevocation };
      } else if (row.operation === "verify-issuer-revocation") {
        const issuerRevocationCheck = await require("./issuerRevocationVerification").loadStatusCheck(client, row, agent, env);
        if (!issuerRevocationCheck) continue;
        issuerPayload = { issuerRevocationCheck };
      }
      if (row.approval_authority && (workspace?.certops_require_approval_always === true ||
          !isRecordedApprovalAuthorityCurrent(row, env) ||
          !await hasActiveJobApprover(client, row.workspace_id, row.approved_by_user_id))) {
        if (row.status === "pending") {
          await invalidateApproval({
            client, workspaceId: row.workspace_id, jobId: row.id,
            staleHash: row.approved_payload_hash, currentHash: computeJobPayloadApprovalHash(row.payload),
            reason: row.approval_authority === "workspace_policy"
              ? "Job approval is now on, or the requester lost access. Another approver must review this job."
              : "Solo confirmation is no longer authorized. Review the job again.",
          });
        }
        continue;
      }
      // Reclaims are already authorized work. Only a fresh dispatch must
      // revalidate the originating connection and requester membership.
      if (row.status === "pending" && !await require("../operator/jobAuthority").lockOperatorJobAuthority({
        client, connectionId: row.requested_by_connection_id, workspaceId: agent.workspaceId,
        requesterUserId: row.requested_by_user_id, operation: row.operation, skipLocked: true,
        requireWriteGates: !row.approved_at,
      })) continue;
      if (!await require("./managementClaim").lockManagedJobForClaim({
        client, job: row, workspaceId: agent.workspaceId,
      })) continue;
      const automaticAdmission = await require("./managementClaim").lockAutomaticAdcsRenewalForClaim({
        client, job: row, workspaceId: agent.workspaceId, env,
      });
      if (automaticAdmission === "supersede") {
        // Only a never-claimed job with no other enrollment work can be
        // superseded without consulting the agent's durable journal.
        const safe = await client.query(`SELECT j.id FROM certificate_jobs j
          WHERE j.workspace_id=$1 AND j.id=$2 AND j.status='pending' AND j.source='automation'
            AND j.operation='renew' AND j.attempt_count=0 AND j.claimed_by_agent_id IS NULL
            AND j.claim_id IS NULL AND j.lease_expires_at IS NULL AND j.lease_renewed_at IS NULL
            AND j.needs_operator_reconciliation IS FALSE
            AND NOT EXISTS (SELECT 1 FROM certops_consumed_nonces n WHERE n.workspace_id=j.workspace_id AND n.job_id=j.id)
            AND NOT EXISTS (SELECT 1 FROM certificate_jobs other WHERE other.workspace_id=j.workspace_id
              AND other.enrollment_id=j.enrollment_id AND other.id<>j.id)`, [agent.workspaceId, row.id]);
        if (!safe.rows.length) {
          await client.query(`UPDATE certificate_jobs SET next_attempt_at=NOW()+INTERVAL '1 minute', updated_at=NOW()
            WHERE workspace_id=$1 AND id=$2 AND status='pending' AND attempt_count=0`, [agent.workspaceId,row.id]);
          continue;
        }
        const cancelled = await client.query(`UPDATE certificate_enrollments SET state='cancelled', updated_at=NOW()
          WHERE workspace_id=$1 AND id=$2 AND current_job_id=$3 AND state='requested' AND attempt=0
            AND request_id IS NULL AND operator_request_id IS NULL AND pending_since IS NULL AND installed_at IS NULL
          RETURNING id`, [agent.workspaceId, row.enrollment_id, row.id]);
        if (!cancelled.rows.length) {
          await client.query(`UPDATE certificate_jobs SET next_attempt_at=NOW()+INTERVAL '1 minute', updated_at=NOW()
            WHERE workspace_id=$1 AND id=$2 AND status='pending' AND attempt_count=0`, [agent.workspaceId,row.id]);
          continue;
        }
        const changed = await client.query(`UPDATE certificate_jobs SET status='cancelled',
            error_code='CERTOPS_AUTOMATION_SUPERSEDED_BEFORE_CLAIM',
            error_message='Automatic renewal was superseded before execution because its certificate or renewal profile changed.',
            completed_at=NOW(), canceled_at=NOW(), updated_at=NOW()
          WHERE workspace_id=$1 AND id=$2 AND status='pending' AND attempt_count=0 RETURNING id`, [agent.workspaceId, row.id]);
        if (!changed.rows.length) throw new Error("automatic enrollment supersession lost its locked job");
        await writeAudit({client, workspaceId:agent.workspaceId, actorUserId:null, subjectUserId:null,
          action:"CERTOPS_AUTOMATIC_RENEWAL_SUPERSEDED", targetType:"certificate_job", targetId:null,
          metadata:{jobId:String(row.id), enrollmentId:String(row.enrollment_id), certificateId:String(row.subject_id)}});
        continue;
      }
      if (!automaticAdmission) {
        // A stale or concurrently locked policy must not occupy the front of
        // every claim batch; re-evaluate it without starting the enrollment.
        await client.query(`UPDATE certificate_jobs SET next_attempt_at = NOW() + INTERVAL '1 minute', updated_at = NOW()
          WHERE id = $1 AND workspace_id = $2 AND status = 'pending' AND attempt_count = 0`, [row.id, agent.workspaceId]);
        continue;
      }
      // SQL above is a lock-efficient prefilter. This shared pure predicate
      // is authoritative and is also used by renewal-path health, preventing
      // the UI from calling a path healthy that dispatch would reject.
      const eligibility = evaluateAgentJobEligibility({
        agent: eligibilityAgent,
        job: {
          operation: row.operation,
          executorKind: row.executor_kind,
          assignedAgentId: row.assigned_agent_id,
          requiredTargetSelector: row.required_target_selector,
          requiredDnsProvider: row.required_dns_provider,
          requiredCommandProfile: row.required_command_profile,
          subjectIsProvisioning: row.subject_is_provisioning === true,
          // Routing above is persisted and authoritative. Pass only the
          // material intent for capability checks, so an AD CS target cannot
          // introduce a new selector through the payload fallback.
          payload: {
            publication: row.payload?.publication,
            keyMode: row.payload?.keyMode,
            acmeKind: row.payload?.acmeKind,
            issuerKind: row.payload?.issuerKind,
            materialDeployment: row.payload?.materialDeployment,
            materialCleanup: row.payload?.materialCleanup,
            materialReconciliation: row.payload?.materialReconciliation,
            certbotAccount: row.payload?.certbotAccount,
            target: row.payload?.target ? {
              type: row.payload.target.type,
              binding: row.payload.target.binding ? { address: row.payload.target.binding.address } : undefined,
            } : undefined,
          },
          issuerKind: row.enrollment_id ? "adcs" : row.acme_store_bound ? "acme" : null,
        },
        compatibility,
        env,
      });
      if (!eligibility.eligible) continue;
      if (["renew", "issue"].includes(row.operation) && row.payload?.target?.type === "windows-iis") {
        // Avoid taking a claim while the operator is changing its owner. Never
        // wait on the management lock while holding the selected job rows.
        if (!await acquireManagedCertificateImportLock(client, row.workspace_id, { skipLocked: true })) continue;
        try {
          await require("./windowsIisConsent").assertIndependentIisTarget({
            client, workspaceId: row.workspace_id, agentId: agent.id, target: row.payload.target,
          });
        } catch (error) {
          if (error.code !== "CERTOPS_WINDOWS_CONSENT_REFUSED") throw error;
          // Hold new jobs intended for this agent. An unassigned job may
          // still be legitimate on another host. Existing leases and retries
          // retain their own reconciliation rules.
          if (row.status === "pending" && row.attempt_count === 0 && row.assigned_agent_id === agent.id) {
            const message = row.enrollment_id
              ? "The Windows Store registration now owns this IIS binding. Cancel this queued enrollment under AD CS and configure IIS updates on the Store registration."
              : "The Windows Store registration now owns this IIS binding. Configure IIS updates on the Store registration.";
            await client.query(`UPDATE certificate_jobs SET error_code=$3,error_message=$4,
                status=CASE WHEN enrollment_id IS NULL THEN 'rejected' ELSE status END,
                completed_at=CASE WHEN enrollment_id IS NULL THEN clock_timestamp() ELSE completed_at END,
                updated_at=clock_timestamp()
              WHERE workspace_id=$1 AND id=$2 AND status='pending' AND attempt_count=0`,
            [row.workspace_id, row.id, IIS_STORE_OWNERSHIP_CHANGED, message]);
          }
          continue;
        }
      }
      if(row.payload?.materialCleanup){
        try{await require("./materialCleanup").resolveCleanupDefaults({client,workspaceId:row.workspace_id,operation:row.operation,subjectId:row.subject_id,payload:row.payload,assignedAgentId:row.assigned_agent_id,jobId:row.id,forClaim:true});}
        catch(error){
          if(!String(error.code || "").startsWith("CERTOPS_"))throw error;
          if(row.status === "pending" && error.code === "CERTOPS_MATERIAL_CLEANUP_AUTHORIZATION_STALE")
            await client.query(`UPDATE certificate_jobs SET status='rejected',error_code=$2,
              error_message='Cleanup authorization is stale; request a new approval',completed_at=clock_timestamp(),updated_at=clock_timestamp()
              WHERE id=$1 AND status='pending'`,[row.id,error.code]);
          continue;
        }
      }
      if(row.payload?.materialReconciliation){
        try{await require("./materialReconciliation").assertClaimable({client,workspaceId:row.workspace_id,job:row,agentId:agent.id});}
        catch(error){
          if(!String(error.code || "").startsWith("CERTOPS_"))throw error;
          if(row.status === "pending" && error.code === "CERTOPS_RECONCILIATION_AUTHORITY_STALE")
            await client.query(`UPDATE certificate_jobs SET status='rejected',error_code=$2,
              error_message='Reconciliation authorization is stale; request a new approval',completed_at=clock_timestamp(),updated_at=clock_timestamp()
              WHERE id=$1 AND status='pending'`,[row.id,error.code]);
          continue;
        }
      }
      if (row.payload?.publication || row.payload?.materialDeployment) {
        try {
          await require("./materialDistribution").resolveDistributionJobDefaults({ client,
            workspaceId: row.workspace_id, operation: row.operation, subjectId: row.subject_id,
            payload: row.payload, assignedAgentId: row.assigned_agent_id, jobId: row.id, forClaim: true });
        } catch (error) {
          if (!String(error.code || "").startsWith("CERTOPS_")) throw error;
          continue;
        }
      }

      // ADR-0012 decision 20i: re-verify the anchor's current status and
      // that the signed intent still matches the anchor row, defense-in-depth
      // against a retirement landing between approval and this claim. A
      // distribute-trust job whose anchor was retired in that window is
      // unwound here (pending_install deleted) instead of claimed; the job
      // itself is left for the normal terminal-status path to close out.
      // pem is read back fresh (never persisted on certificate_jobs.payload)
      // and attached to basePayload once the job is actually claimed.
      let trustAnchorPem;
      let trustTransitionGeneration;
      if (isTrustAnchorOperation(row.operation)) {
        const revalidation = await revalidateTrustJobForDispatch({
          client,
          job: row,
        });
        if (!revalidation.allow) {
          await client.query(
            `UPDATE certificate_jobs
                SET status = 'rejected',
                    error_code = 'CERTOPS_TRUST_ANCHOR_DISPATCH_REVALIDATION_FAILED',
                    error_message = $2,
                    completed_at = COALESCE(completed_at, NOW()),
                    updated_at = NOW()
              WHERE id = $1
                AND status IN ('pending', 'claimed')`,
            [row.id, `Trust job dispatch revalidation failed: ${revalidation.reason}`],
          );
          continue;
        }
        trustAnchorPem = revalidation.pem;
        trustTransitionGeneration = revalidation.transitionGeneration;
      }


      // Approval-gate re-verification: an approval is bound to a SHA256
      // hash of the canonical payload and canonical execution intent at
      // approval time. If either drifts, the approval is void.
      if (row.approved_payload_hash) {
        const rowPayload =
          row.payload && typeof row.payload === "object"
            ? row.payload
            : safeParseJson(row.payload);
        const currentHash = computeJobPayloadApprovalHash(rowPayload);
        let adcsApprovalBinding;
        if (rowPayload?.target?.type === "windows-cert-store") {
          adcsApprovalBinding = await loadStoreApprovalBinding(client, {
            id: row.id, workspaceId: row.workspace_id, enrollmentId: row.enrollment_id,
            operation: row.operation,
            assignedAgentId: row.assigned_agent_id, subjectType: row.subject_type,
            subjectId: row.subject_id, payload: rowPayload,
          });
          if (adcsApprovalBinding === undefined) continue;
        }
        const currentIntentHash = computeCanonicalIntentHash({
          operation: row.operation,
          subjectType: row.subject_type,
          subjectId: row.subject_id,
          requestedByConnectionId: row.requested_by_connection_id,
          assignedAgentId: row.assigned_agent_id,
          requiredTargetSelector: row.required_target_selector,
          requiredDnsProvider: row.required_dns_provider,
          requiredCommandProfile: row.required_command_profile,
          payload: rowPayload,
          adcsApprovalBinding,
        });
        const intentMismatch =
          (rowPayload?.target?.type === "windows-cert-store" && (!adcsApprovalBinding || !row.approved_canonical_intent_hash)) ||
          row.approved_canonical_intent_hash &&
          currentIntentHash !== row.approved_canonical_intent_hash;
        if (currentHash !== row.approved_payload_hash || intentMismatch) {
          await invalidateApproval({
            client,
            workspaceId: agent.workspaceId,
            jobId: row.id,
            staleHash: row.approved_payload_hash,
            currentHash,
          });
          continue;
        }
      }

      if (row.operation === "renew" && row.subject_type === "managed_certificate" &&
          row.payload?.target?.type === "windows-cert-store" && row.payload.target.store === "My") {
        // Invalidate stale approvals first. Never wait for the management
        // lock while holding selected jobs, and never grant competing claims.
        if (!await acquireManagedCertificateImportLock(client, row.workspace_id, { skipLocked: true })) continue;
        try {
          await require("./windowsIisConsent").assertNoCompetingStoreRenewal({
            client, workspaceId: row.workspace_id, agentId: agent.id, certificateId: row.subject_id,
          });
        } catch (error) {
          if (error.code !== "CERTOPS_WINDOWS_CONSENT_REFUSED") throw error;
          continue;
        }
      }

      // B15: resolve public cert before claiming so a missing inventory
      // row blocks only this job instead of aborting the whole claim batch.
      let deployPublicCert = null;
      if (row.operation === "deploy") {
        const rowPayload =
          row.payload && typeof row.payload === "object"
            ? row.payload
            : safeParseJson(row.payload);
        try {
          deployPublicCert = await resolveDeployCert({
            client,
            workspaceId: agent.workspaceId,
            job: row,
            payload: rowPayload,
          });
        } catch (error) {
          if (error?.code !== CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE) throw error;
          await client.query(
            `UPDATE certificate_jobs
                SET status = 'blocked',
                    error_code = $2,
                    error_message = $3,
                    completed_at = COALESCE(completed_at, NOW()),
                    updated_at = NOW()
              WHERE id = $1`,
            [
              row.id,
              CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE,
              "Public certificate material is unavailable for this deploy job",
            ],
          );
          continue;
        }
      }

      const destinationOperation = row.operation === EXECUTE_DESTINATION
        ? await reserveDestinationOperation({
          client, agent, job: row, policy: deps.deploymentDestinationPolicy, claimId: crypto.randomUUID(),
        })
        : null;
      if (row.operation === EXECUTE_DESTINATION && !destinationOperation) continue;

      const claimIdExpression = destinationOperation ? "$4::uuid" : "gen_random_uuid()";
      const claimed = await client.query(
        `UPDATE certificate_jobs
            SET status = 'claimed',
                claimed_by_agent_id = $2,
                claim_id = ${claimIdExpression},
                lease_expires_at = NOW() + make_interval(secs => $3),
                lease_renewed_at = NULL,
                attempt_count = attempt_count + 1,
                queued_at = COALESCE(queued_at, NOW()),
                updated_at = NOW()
          WHERE id = $1
          RETURNING id, claim_id, lease_expires_at, attempt_count, operation,
                    subject_type, subject_id, payload, mode, created_at, status,
                    enrollment_id`,
        destinationOperation
          ? [row.id, agent.id, leaseSeconds, destinationOperation.ownerClaimId]
          : [row.id, agent.id, leaseSeconds],
      );
      const job = claimed.rows[0];
      if (!job || (job.status && job.status !== "claimed")) {
        if (destinationOperation) throw serviceError("Reserved destination claim could not be committed", DESTINATION_UNAVAILABLE);
        continue;
      }

      const payload =
        job.payload && typeof job.payload === "object"
          ? job.payload
          : safeParseJson(job.payload);

      // attemptId mirrors claim_id so a schema-minimal result report
      // (jobId/attemptId/status only) still re-proves claim ownership:
      // the results route falls back to attemptId when claimId is absent.
      // mode is a first-class immutable job attribute (B4); always include
      // it on the signed dispatch payload even if the stored payload lacks
      // it (pre-migration rows default to "real").
      const basePayload = {
        ...(issuerPayload ? { schemaVersion: 1, payload: issuerPayload } : payload),
        jobId: String(job.id),
        workspaceId: agent.workspaceId,
        // ADR-0012 decision 3: binds this dispatch to one agent identity so
        // a captured envelope cannot be replayed against a different agent.
        // This is the wire-format agentId (agent.agentId), not the
        // certops_agents row id passed to signJob below for the nonce
        // ledger; the two are different identifiers for the same agent.
        agentId: agent.agentId,
        action: wireActionForOperation(job.operation),
        mode: job.mode || payload.mode || "real",
        claimId: job.claim_id,
        attemptId: job.claim_id,
        leaseExpiresAt: dateToIso(job.lease_expires_at),
        attemptCount: job.attempt_count,
      };

      if (deployPublicCert) {
        basePayload.certificatePem = deployPublicCert.certificatePem;
        basePayload.certificatePemSha256 =
          deployPublicCert.certificatePemSha256;
        if (
          !basePayload.target ||
          typeof basePayload.target !== "object" ||
          Array.isArray(basePayload.target)
        ) {
          basePayload.target = {};
        }
        if (
          deployPublicCert.fingerprintSha256 &&
          !basePayload.target.fingerprintSha256
        ) {
          basePayload.target = {
            ...basePayload.target,
            fingerprintSha256: deployPublicCert.fingerprintSha256,
          };
        }
        // Standalone deploy payloads often omit sans/target.reference; the
        // agent would then treat certPath as the SAN and fail validation.
        if (
          (!Array.isArray(basePayload.sans) || basePayload.sans.length === 0) &&
          Array.isArray(deployPublicCert.subjectAltNames) &&
          deployPublicCert.subjectAltNames.length > 0
        ) {
          basePayload.sans = [...deployPublicCert.subjectAltNames];
        }
        if (
          deployPublicCert.commonName &&
          typeof basePayload.target.reference !== "string"
        ) {
          basePayload.target = {
            ...basePayload.target,
            type: basePayload.target.type || "domain",
            reference: deployPublicCert.commonName,
          };
        }
      }

      // Standalone deploy jobs are created with subject_id only; the agent
      // looks up keysDir/<certificateId>.key.pem for key-match validation /
      // paired install, so the signed envelope must carry certificateId.
      if (
        job.subject_type === "managed_certificate" &&
        job.subject_id &&
        job.operation !== "revoke-from-issuer" &&
        !basePayload.certificateId
      ) {
        basePayload.certificateId = String(job.subject_id);
      }

      if (job.operation === "renew" && caps.platform === "linux" &&
          [CERTBOT_ACCOUNT_EVIDENCE_CAPABILITY, EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability => hasFreshCapability({
            declaredCapabilities: caps.declared_capabilities, capabilitiesUpdatedAt: caps.capabilities_updated_at, capability, env,
          })) &&
          require("./acmeFileIssuanceReceipts").acceptsAccountEvidence({
            operation: job.operation, payload, mode: basePayload.mode, subjectType: job.subject_type, env,
          })) {
        basePayload.certbotAccountEvidence = true;
      }

      if (trustAnchorPem) {
        // Only distribute-trust sets trustAnchorPem (revoke-trust gets
        // undefined); trust-job-payload.schema.json's allOf forbids "pem"
        // on a revoke-trust payload, so this can never violate it.
        basePayload.pem = trustAnchorPem;
      }

      if (trustTransitionGeneration !== undefined) {
        // Resolved from the installation row at dispatch time, not stored
        // on the job payload (which is hashed for idempotency).
        basePayload.transitionGeneration = trustTransitionGeneration;
      }

      if (!basePayload.requestedAt) {
        // trust-job-payload.schema.json requires requestedAt, but the
        // stored payload omits it (fingerprinted into creation_request_hash,
        // so a per-call timestamp would break idempotent replay). The job
        // row's created_at is stable across every re-dispatch.
        basePayload.requestedAt = dateToIso(job.created_at);
      }

      if (job.operation === "adcs-installation-proof") {
        const binding = await require("./adcsProofRecovery").loadAdcsProofJobBindingTx({
          client, workspaceId: agent.workspaceId, jobId: String(job.id), agentId: String(agent.id),
        });
        if (!binding) throw serviceError("proof recovery binding changed", CERTOPS_AGENT_JOB_NOT_FOUND);
        const original = (await client.query(
          `SELECT snapshot_bytes, snapshot_sha256, attempt FROM certificate_enrollments
            WHERE workspace_id = $1 AND id = $2::uuid`, [agent.workspaceId, job.enrollment_id],
        )).rows[0];
        if (!original || original.snapshot_sha256 !== binding.snapshotSha256) {
          throw serviceError("proof recovery snapshot changed", CERTOPS_AGENT_JOB_NOT_FOUND);
        }
        basePayload.issuerKind = "adcs";
        basePayload.enrollment = { enrollmentId: String(job.enrollment_id), attempt: Math.max(1, original.attempt),
          snapshotB64: Buffer.from(original.snapshot_bytes).toString("base64"), snapshotSha256: original.snapshot_sha256 };
        basePayload.adcsProof = binding;
      } else if (job.enrollment_id) {
        const { loadDispatchEnrollment, attachEnrollmentDispatch } = require("./certificateEnrollments");
        const enrollment = await loadDispatchEnrollment(client, agent.workspaceId, job.enrollment_id);
        if (!enrollment) {
          throw serviceError(
            "claimed job is bound to a missing enrollment",
            CERTOPS_AGENT_JOB_NOT_FOUND,
          );
        }
        Object.assign(basePayload, attachEnrollmentDispatch(payload, enrollment));
      } else if (basePayload.target?.type === "windows-cert-store") {
        // Store ACME remains ineligible at the claim gate. If that gate is
        // qualified later, construct this server-owned binding from the
        // original job and its persisted agent, never from operator payload.
        const { loadAcmeStoreBindingTx } = require("./acmeStorePersistence");
        basePayload.schemaVersion = 1;
        basePayload.issuerKind = "acme";
        basePayload.acmeStoreEnrollment = await loadAcmeStoreBindingTx({
          client, workspaceId: agent.workspaceId, jobId: String(job.id), agentId: String(agent.id),
        });
      }

      // Never trust this marker from a stored/operator-supplied job payload.
      // The registration owns the provenance across profile edits and periods.
      delete basePayload.iisReassociationGuard;
      if (job.subject_type === "managed_certificate" && job.subject_id &&
          ["renew", "deploy", "reload", "continue-enrollment", "deploy-from-store", "reconcile-from-store"].includes(basePayload.action)) {
        const guarded = (await client.query(`SELECT iis_reassociation_requires_absence,fingerprint_sha256,source_ref,key_mode,key_reference FROM managed_certificates
          WHERE workspace_id=$1 AND id::text=$2 FOR UPDATE`, [agent.workspaceId,String(job.subject_id)])).rows[0];
        let guardError = !guarded ? "The managed certificate for this job is unavailable." : null;
        // Only the directive reconstructed from the locked enrollment is
        // cleanup-only. Nonterminal recovery can still install and must keep
        // the reassociation guard even if its operator metadata says cleanup.
        const terminalAdcsCleanup = basePayload.action === "continue-enrollment" && job.enrollment_id &&
          basePayload.issuerKind === "adcs" && ["cancelled", "expired", "abandoned"].includes(basePayload.enrollment?.terminalState);
        if (guarded?.iis_reassociation_requires_absence && !terminalAdcsCleanup) {
          if (!["renew", "continue-enrollment"].includes(basePayload.action))
            guardError = "This reassociated IIS registration supports renewal and enrollment continuation only. This action is not supported.";
          const address=basePayload.target?.binding?.address;
          const family=typeof address === "string" ? require("node:net").isIP(address) : 0;
          const canonical=family === 6 ? new URL(`http://[${address}]/`).hostname : null;
          const concrete=family === 4 ? address !== "0.0.0.0" : family === 6 && canonical !== "[::]" && !canonical.startsWith("[::ffff:");
          const site=basePayload.target?.binding?.site;
          const port=basePayload.target?.binding?.port;
          const store=basePayload.target?.store;
          const suffix=`/iis_binding/${site}:${port}@${address}`;
          const sourceMatches=typeof guarded.source_ref === "string" && guarded.source_ref.toLowerCase().endsWith(suffix.toLowerCase());
          if (basePayload.target?.type !== "windows-iis" || !concrete || basePayload.target.binding.sniHost ||
              typeof site !== "string" || !require("./renewalProfile").WINDOWS_IIS_SITE_PATTERN.test(site) ||
              !Number.isInteger(port) || port < 1 || port > 65535 || String(store).toLowerCase() !== "my" ||
              guarded.key_mode !== "os-store-managed" || !/^winstore:\/\/LocalMachine\/My\//i.test(guarded.key_reference || "") || !sourceMatches)
            guardError = "This job refers to the former IIS binding. Start a new renewal for the reassociated explicit-IP registration.";
          const targets=basePayload.deploymentTargets;
          if (targets != null && (!Array.isArray(targets) || (targets.length > 0 &&
              (targets.length !== 1 || targets[0]?.type !== "windows-iis" || String(targets[0]?.store).toLowerCase() !== String(store).toLowerCase() ||
               String(targets[0]?.binding?.site).toLowerCase() !== String(site).toLowerCase() || targets[0]?.binding?.port !== port ||
               String(targets[0]?.binding?.address).toLowerCase() !== String(address).toLowerCase() || targets[0]?.binding?.sniHost))))
            guardError = "The IIS deployment target differs from the reassociated registration. Review the renewal profile before retrying.";
          const fingerprint=String(guarded.fingerprint_sha256 || "").toLowerCase();
          if (!/^[a-f0-9]{64}$/.test(fingerprint)) guardError = "The reassociated IIS certificate has no valid fingerprint. Refresh discovery before retrying.";
          if (!guardError) basePayload.iisReassociationGuard = { fingerprintSha256:fingerprint,site,port,address,store:"My" };
        }
        if (guardError) {
          await client.query(`UPDATE certificate_jobs SET status='rejected',error_code='CERTOPS_IIS_REASSOCIATION_UNSAFE',
            error_message=$2,completed_at=COALESCE(completed_at,NOW()),claimed_by_agent_id=NULL,claim_id=NULL,lease_expires_at=NULL,updated_at=NOW()
            WHERE id=$1 AND status='claimed'`, [job.id,guardError]);
          continue;
        }
      }

      if (job.operation === EXECUTE_DESTINATION) {
        basePayload.deploymentDestinationApproval = {
          payloadSha256: row.approved_payload_hash,
          intentSha256: row.approved_canonical_intent_hash,
        };
        basePayload.deploymentDestinationOperation = destinationOperation;
      }
      const signedJob = await signJob({
        client,
        job: basePayload,
        agentId: agent.id,
        workspaceId: agent.workspaceId,
        // Nonce validity covers lease + reaper hard grace + delivery grace
        // (leaseTiming.dispatchNonceTtlSeconds) and is extended on renew.
        nonceTtlSeconds,
        envelopeVersion: useV2Envelope
          ? ENVELOPE_VERSION_2
          : ENVELOPE_VERSION_1,
      });
      jobs.push(signedJob);
      // With storage off there is no history to keep and no purge to clean it.
      logStreams.push(logStorageOn
        ? await bestEffortLogOffer(client, {
          workspaceId: agent.workspaceId,
          jobId: String(job.id),
          claimId: String(job.claim_id),
          agentRowId: agent.id,
          attemptNumber: job.attempt_count,
          ...logOffer,
        })
        : { enabled: false, maxBatchBytes: MAX_BATCH_BYTES });
      if (jobs.length >= maxJobs) break;
    }
    const last = selected.rows[selected.rows.length - 1];
    if (selected.rows.length < maxJobs || !last.dispatch_cursor_created_at ||
        (cursor && String(last.id) === String(cursor.id))) break;
    cursor = { created_at: last.dispatch_cursor_created_at, id: last.id };
    }

    return { jobs, logStreams };
  });
}

// Capture the decision at claim time. A later heartbeat can change both
// the declared capabilities and their timestamp before the job is viewed.
function logStreamPolicy(caps, env) {
  const declaredCapabilities = persistedTextArray(caps.declared_capabilities);
  if (!declaredCapabilities?.includes(JOB_LOG_STREAM_CAPABILITY)) {
    return { streamingEnabled: false, disabledReason: "capability_not_declared" };
  }
  const streamingEnabled = hasFreshCapability({
    declaredCapabilities,
    capabilitiesUpdatedAt: caps.capabilities_updated_at,
    capability: JOB_LOG_STREAM_CAPABILITY,
    env,
  });
  return { streamingEnabled, disabledReason: streamingEnabled ? null : "capability_stale" };
}

async function bestEffortLogOffer(db, args) {
  const disabled = { enabled: false, maxBatchBytes: MAX_BATCH_BYTES };
  try {
    await db.query("SAVEPOINT agent_log_stream");
    const offer = await openStreamForClaim(db, args);
    await db.query("RELEASE SAVEPOINT agent_log_stream");
    return offer;
  } catch (error) {
    try {
      await db.query("ROLLBACK TO SAVEPOINT agent_log_stream");
    } catch (_rollbackError) {
      // The claim transaction must continue even when console storage fails.
    }
    logger.warn("agent log stream was not opened; claim continues", {
      code: error?.code || null,
    });
    return disabled;
  }
}

function safeParseJson(value) {
  if (typeof value !== "string") return {};
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

// --- Lease renew (B6/B7) ---
//
// Contract for the agent runtime (see COORDINATION-B6.md at worktree root):
//   POST /api/v1/certops/agent/jobs/:jobId/lease
//   Auth: agent credential bearer
//   Body: { claimId: <uuid from signed dispatch>, sequence?: <int>=1 }
//   200: {
//     ok: true,
//     jobId, status: "running", claimId,
//     leaseExpiresAt, nonceExpiresAt
//   }
// Call this to transition claimed→running on first renew, and again before
// each external side effect (ACME/DNS/deploy/reload) so the reaper can tell
// "never renewed / safe to requeue" from "effects unknown".

/**
 * Re-proves claim ownership (agent_id + claim_id), transitions claimed→running
 * on first call, extends lease_expires_at, stamps lease_renewed_at, and
 * extends the still-open dispatch nonce so late results remain reportable
 * for the full renewable lease + hard-grace window.
 */
async function assertDestinationDispatchAllowed(client, agent, job, policy, phase) {
  await requireDestinationPolicy({ client, policy, phase, workspaceId: agent.workspaceId, agent, job });
  if (job.operation === OBSERVE_DESTINATION) {
    await assertDestinationObservationSource({ client, agent, job, policy });
    return;
  }
  if (job.operation !== EXECUTE_DESTINATION) return;
  if (typeof policy?.verifyExecutionReceipt !== "function") {
    throw Object.assign(new Error("Destination execution receipt verification is unavailable"), {
      code: DESTINATION_UNAVAILABLE,
    });
  }

  const approval = {
    operation: job.operation,
    subjectType: job.subject_type,
    subjectId: job.subject_id,
    assignedAgentId: job.assigned_agent_id,
    requestedByConnectionId: job.requested_by_connection_id,
    requiredTargetSelector: job.required_target_selector,
    requiredDnsProvider: job.required_dns_provider,
    requiredCommandProfile: job.required_command_profile,
    payload: job.payload,
  };
  if (!job.approved_at || !hasDestinationExecutionAuthority(job) ||
      job.approved_payload_hash !== computeJobPayloadApprovalHash(job.payload) ||
      job.approved_canonical_intent_hash !== computeCanonicalIntentHash(approval)) {
    throw Object.assign(new Error("Destination execution requires a current approval"), { code: DESTINATION_UNAVAILABLE });
  }
  await assertDestinationExecutionSource({
    client, workspaceId: agent.workspaceId, jobId: job.id, assignedAgentId: job.assigned_agent_id,
    agentId: agent.agentId, payload: job.payload,
  });
  if (phase === "lease") {
    assertSignedDestinationAuthority(job);
    await assertDestinationOperationLease({ client, agent, job, policy });
  }
}

async function renewJobLease({
  dbPool = pool,
  agent,
  jobId,
  claimId,
  envelope = {},
  env = process.env,
  deps = {},
} = {}) {
  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const extendNonce = deps.extendJobNonceExpiry || extendJobNonceExpiry;
  const leaseSeconds = jobLeaseSeconds(env);
  const nonceTtlSeconds = dispatchNonceTtlSeconds(env);

  if (typeof jobId !== "string" || jobId.length === 0) {
    throw serviceError("jobId is required", CERTOPS_AGENT_LEASE_INVALID);
  }
  if (typeof claimId !== "string" || claimId.length === 0) {
    throw serviceError("claimId is required", CERTOPS_AGENT_LEASE_INVALID);
  }

  return await withTransaction(dbPool, async (client) => {
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });
    await enforceSequence({ client, agentRowId: agent.id, envelope });

    const locked = await client.query(
      `SELECT id, workspace_id, operation, subject_id, payload, assigned_agent_id, status, claimed_by_agent_id,
              claim_id, lease_expires_at, subject_type, mode, approved_at, source, certificate_identity_id, requested_by_api_token_id,
              approved_by_user_id, approval_authority, approved_payload_hash, approved_canonical_intent_hash,
              requested_by_user_id, requested_by_connection_id, required_target_selector,
              required_dns_provider, required_command_profile, result_metadata,
              (lease_expires_at > clock_timestamp()) AS lease_live
         FROM certificate_jobs
        WHERE id = $1
          AND workspace_id = $2
          AND executor_kind = 'agent'
        FOR UPDATE`,
      [jobId, agent.workspaceId],
    );
    const job = locked.rows[0];
    if (!job) {
      throw serviceError(
        "Certificate job not found",
        CERTOPS_AGENT_JOB_NOT_FOUND,
      );
    }
    if (
      String(job.claimed_by_agent_id || "") !== String(agent.id) ||
      String(job.claim_id || "") !== String(claimId)
    ) {
      throw serviceError(
        "Lease renew does not match the current claim for this job",
        CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
      );
    }
    if (job.status !== "claimed" && job.status !== "running") {
      throw serviceError(
        "Certificate job is not in a renewable lease state",
        // A fenced claim is terminal for the agent. The 409 ownership
        // response stops renewal immediately instead of allowing grace.
        job.status === "cancelled" || job.status === "orphaned_unknown_effect"
          ? CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH
          : CERTOPS_AGENT_LEASE_INVALID,
      );
    }

    const destinationLease = isDestinationOperation(job.operation);
    if (destinationLease) {
      if (job.lease_live !== true) throw serviceError("Destination claim expired", CERTOPS_AGENT_LEASE_INVALID);
      await assertDestinationDispatchAllowed(client, agent, job, deps.deploymentDestinationPolicy, "lease");
    }

    if (job.operation === "distribute-trust" && typeof job.payload?.fingerprintSha256 === "string" &&
        await require("./certificateSecurity").isObservedCertificateCompromised(client, agent.workspaceId, job.payload.fingerprintSha256)) {
      throw serviceError("The CA certificate is observed as revoked", CERTOPS_AGENT_CERTIFICATE_REVOKED);
    }

    if (job.payload?.publication || job.payload?.materialDeployment) {
      if (new Date(job.lease_expires_at).getTime() <= Date.now()) throw serviceError("Material claim expired", CERTOPS_AGENT_LEASE_INVALID);
      await require("./materialDistribution").resolveDistributionJobDefaults({ client,
        workspaceId: agent.workspaceId, operation: job.operation, subjectId: job.subject_id,
        payload: job.payload, assignedAgentId: job.assigned_agent_id, jobId: job.id });
    }
    if(job.payload?.materialCleanup){
      if(new Date(job.lease_expires_at).getTime()<=Date.now())throw serviceError("Material claim expired",CERTOPS_AGENT_LEASE_INVALID);
      await require("./materialCleanup").resolveCleanupDefaults({client,workspaceId:agent.workspaceId,operation:job.operation,subjectId:job.subject_id,payload:job.payload,assignedAgentId:job.assigned_agent_id,jobId:job.id});
    }
    if(job.payload?.materialReconciliation){
      if(new Date(job.lease_expires_at).getTime()<=Date.now())throw serviceError("Material claim expired",CERTOPS_AGENT_LEASE_INVALID);
      await require("./materialReconciliation").assertClaimable({client,workspaceId:agent.workspaceId,job,agentId:agent.id});
    }

    if (job.operation === "revoke-from-issuer") {
      const live = new Date(job.lease_expires_at).getTime() > Date.now();
      const { authorizeIssuerRevocation } = require("./issuerRevocationJobs");
      const authorize = async () => {
        const workspace = await lockWorkspaceForCertOpsSideEffect({
          client, workspaceId: agent.workspaceId, env, skipLocked: true,
        });
        return workspace ? authorizeIssuerRevocation(client, job, agent, env) : { state: "busy" };
      };
      let authority = live ? await authorize() : { state: "unavailable" };
      // This confirmation precedes the only send, so a short lock elsewhere
      // must not end the request. Never wait on it: the job row is held here.
      for (let attempt = 0; attempt < 5 && authority.state === "busy"; attempt += 1) {
        await new Promise(resolve => setTimeout(resolve, 100));
        authority = await authorize();
      }
      if (authority.state !== "authorized") {
        throw serviceError("Issuer revocation no longer has a current claim and confirmed authority", CERTOPS_AGENT_LEASE_INVALID);
      }
    }

    const updated = await client.query(
      `UPDATE certificate_jobs
          SET status = 'running',
              started_at = COALESCE(started_at, NOW()),
              lease_expires_at = ${destinationLease ? "clock_timestamp()" : "NOW()"} + make_interval(secs => $2),
              lease_renewed_at = NOW(),
              updated_at = NOW()
        WHERE id = $1${destinationLease ? " AND lease_expires_at > clock_timestamp()" : ""}
        RETURNING id, status, claim_id, lease_expires_at, lease_renewed_at`,
      [job.id, leaseSeconds],
    );
    const row = updated.rows[0];
    if (destinationLease && !row) throw serviceError("Destination claim expired", CERTOPS_AGENT_LEASE_INVALID);

    const nonceOutcome = await extendNonce({
      client,
      jobId: String(job.id),
      workspaceId: agent.workspaceId,
      agentRowId: agent.id,
      nonceTtlSeconds,
    });

    return {
      ok: true,
      jobId: String(row.id),
      status: row.status,
      claimId: row.claim_id,
      leaseExpiresAt: dateToIso(row.lease_expires_at),
      leaseRenewedAt: dateToIso(row.lease_renewed_at),
      nonceExpiresAt: nonceOutcome.expiresAt,
    };
  });
}

// --- Results (7.4/7.7) ---

/**
 * Promote a freshly issued certificate from 'provisioning' to 'active',
 * backfilling the real x509 facts from the job's own verify-step evidence.
 *
 * The trigger is the SUBJECT's status, not the job's operation. That is
 * deliberate: after a failed issuance the operator retries with an ordinary
 * renew job against the now-known subjectId, and that retry has to reconcile
 * too. Keying on 'provisioning' makes both paths converge with no special
 * casing, and makes this a no-op for every already-active certificate.
 *
 * Three constraints make the promotion trustworthy rather than optimistic:
 *
 * 1. Only VERIFY-step evidence counts. The agent emits validation.passed twice
 *    per run, once when ACME returns and once when the deployed file has been
 *    read back and fingerprinted. Only the second describes what is actually on
 *    the host. Accepting the first would let the control plane record the
 *    certificate it asked for rather than the one that exists.
 * 2. Only evidence bound to THIS claim counts. A job can be attempted more than
 *    once, and evidence from a previous attempt outlives it, so an unbound
 *    lookup could promote attempt 2 using attempt 1's fingerprint.
 * 3. Fingerprint and expiry are mandatory. A certificate with no expiry cannot
 *    be renewed on schedule or alerted on, so activating without one produces a
 *    row that looks healthy and is silently unmanaged.
 *
 * When any of those fails the row stays 'provisioning' with a recorded
 * reconciliation_reason, which is a state an operator can see and act on.
 *
 * On a successful promotion this also derives the certificate's renewal profile
 * from the payload that just succeeded, because without one the renewal
 * scheduler will never pick the certificate up and it would silently expire.
 *
 * Runs inside the result-ingestion transaction. Returns
 * { certificateId, promoted, reason, profileId } or null when there was nothing
 * to do.
 */
async function preserveIssuedJobIdentity({ client, workspaceId, job, fingerprint }) {
  if (job.operation === "issue" && !job.certificate_identity_id) {
    // The job's admission identity is intentionally immutable and was null at
    // issuance. Record the verified identity separately in the same transaction
    // that activates the certificate.
    const mapping = await client.query(
      `INSERT INTO certops_issuance_job_identities(workspace_id, job_id, identity_id)
       SELECT j.workspace_id, j.id, identity.id
         FROM certificate_jobs j
         JOIN certops_certificate_identities identity ON identity.workspace_id = j.workspace_id
           AND identity.fingerprint_sha256 = certops_normalize_fingerprint($3)
         JOIN certops_management_associations association
           ON association.workspace_id = j.workspace_id AND association.period_id = j.management_period_id
          AND association.identity_id = identity.id
        WHERE j.workspace_id = $1 AND j.id = $2 AND j.operation = 'issue'
          AND j.certificate_identity_id IS NULL
       ON CONFLICT (job_id) DO NOTHING`,
      [workspaceId, job.id, fingerprint],
    );
    if (!mapping.rowCount) {
      const existing = await client.query(
        `SELECT 1 FROM certops_issuance_job_identities mapping
          JOIN certops_certificate_identities identity
            ON identity.workspace_id = mapping.workspace_id AND identity.id = mapping.identity_id
         WHERE mapping.workspace_id = $1 AND mapping.job_id = $2
           AND identity.fingerprint_sha256 = certops_normalize_fingerprint($3)`,
        [workspaceId, job.id, fingerprint],
      );
      if (!existing.rowCount) throw new Error("Unable to preserve the issued certificate identity");
    }
  }

}

// Recovery jobs can promote a first issuance, but the immutable issuance
// identity belongs to the original issue job, never to its continuation.
async function preserveRecoveredIssuanceIdentity({ client, workspaceId, job, fingerprint }) {
  if (job.payload?.target?.type !== "windows-cert-store") return;
  let result;
  if (job.operation === "adcs-installation-proof") {
    // The receipt authenticates the current claim, which may be a continuation.
    // Preserve the identity of the issuing job for the same enrollment and period.
    result = await client.query(`SELECT original.id, original.operation, original.certificate_identity_id
      FROM certops_adcs_proof_recovery_intents i
      JOIN certops_adcs_expected_identity_receipts r ON r.workspace_id=i.workspace_id AND r.id=i.receipt_id AND r.committed_seen_at IS NOT NULL
      JOIN certificate_enrollments e ON e.workspace_id=i.workspace_id AND e.id=i.enrollment_id
      JOIN certificate_jobs observed ON observed.workspace_id=r.workspace_id AND observed.id=r.original_job_id
      JOIN certificate_jobs original ON original.workspace_id=observed.workspace_id AND original.enrollment_id=observed.enrollment_id
        AND original.assigned_agent_id=observed.assigned_agent_id
        AND original.subject_type=observed.subject_type AND original.subject_id=observed.subject_id
        AND original.management_period_id IS NOT DISTINCT FROM observed.management_period_id
        AND original.certificate_identity_id IS NOT DISTINCT FROM observed.certificate_identity_id
        AND original.operation IN ('issue','renew')
        AND (original.id=observed.id OR observed.operation='continue-enrollment')
      WHERE i.workspace_id=$1 AND i.proof_job_id=$2::uuid AND i.agent_id=$3::uuid
        AND r.enrollment_id=e.id AND r.agent_id=i.agent_id AND e.agent_id=i.agent_id
        AND e.certificate_id=$4::uuid AND e.id=$5::uuid AND e.current_job_id=observed.id
        AND r.fingerprint_sha256=$6 AND observed.enrollment_id=e.id AND observed.assigned_agent_id=i.agent_id
        AND observed.subject_type='managed_certificate' AND observed.subject_id=$4::text`,
    [workspaceId, job.id, job.assigned_agent_id, job.subject_id, job.enrollment_id, fingerprint.toLowerCase()]);
  } else if (job.operation === "continue-enrollment" && !job.enrollment_id) {
    result = await client.query(`SELECT original.id, original.operation, original.certificate_identity_id
      FROM certops_acme_store_enrollments e
      JOIN certificate_jobs original ON original.workspace_id=e.workspace_id AND original.id=e.original_job_id
      WHERE e.workspace_id=$1 AND e.current_job_id=$2::uuid AND e.agent_id=$3::uuid
        AND e.certificate_id=$4::uuid AND e.state='installed' AND e.fingerprint_sha256=$5
        AND original.assigned_agent_id=e.agent_id AND original.subject_type='managed_certificate'
        AND original.subject_id=$4::text AND original.operation IN ('issue','renew')`,
    [workspaceId, job.id, job.assigned_agent_id, job.subject_id, fingerprint.toLowerCase()]);
  } else return;
  if (result.rows.length !== 1) throw new Error("Original store enrollment job is unavailable or ambiguous for identity preservation");
  const original = result.rows[0];
  await preserveIssuedJobIdentity({ client, workspaceId, job: original, fingerprint });
}

async function loadReconciliationEvidence(client, workspaceId, job, agent) {
  if (job.operation === "adcs-installation-proof") {
    if (!agent?.id || String(job.claimed_by_agent_id) !== String(agent.id) || String(job.assigned_agent_id) !== String(agent.id)) return null;
    const binding = await require("./adcsProofRecovery").loadAdcsProofJobBindingTx({ client, workspaceId, jobId: String(job.id), agentId: String(agent.id) });
    if (!binding) return null;
    const row = (await client.query(`SELECT metadata FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2
      AND claim_id=$3::uuid AND attempt_count=$4 AND created_by_agent_id=$5::uuid
      AND evidence_type='validation.passed' AND metadata->>'step'='adcs-proof-only'
      ORDER BY created_at DESC LIMIT 1`, [workspaceId, job.id, job.claim_id, job.attempt_count, agent.id])).rows[0];
    const m = row?.metadata;
    if (!m || m.ownerAgentId !== binding.agentId || m.store !== "LocalMachine\\My" ||
        m.destinationType !== "windows-cert-store" || m.keyPossessionVerified !== true || m.machineKey !== true || m.nonExportable !== true ||
        !Number.isFinite(Date.parse(m.validTo)) ||
        ["receiptId", "enrollmentId", "originalJobId", "originalClaimId", "originalAttempt", "snapshotSha256", "destinationSha256", "fingerprintSha256", "csrSpkiSha256"]
          .some(key => m[key] !== binding[key])) return null;
    return m;
  }
  const storeOnly = job.payload?.target?.type === "windows-cert-store";
  const acmeStore = storeOnly && !job.enrollment_id;
  const evidence = await client.query(
    `SELECT metadata FROM certificate_evidence
      WHERE workspace_id = $1 AND job_id = $2 AND evidence_type = 'validation.passed'
        AND claim_id = $3::uuid AND metadata->>'step' = '${acmeStore ? "acme-store-receipt" : storeOnly ? "store-verify" : "verify"}'
        ${acmeStore ? "AND metadata->>'state' = 'installed'" : ""}
      ORDER BY created_at DESC LIMIT 1`,
    [workspaceId, job.id, job.claim_id],
  );
  const metadata = evidence.rows[0]?.metadata || null;
  if (!storeOnly || !metadata) return metadata;

  if (acmeStore) {
    if (!agent?.id || String(job.claimed_by_agent_id) !== String(agent.id) || String(job.assigned_agent_id) !== String(agent.id) ||
        metadata.store !== "LocalMachine\\My" || metadata.keyPossessionVerified !== true ||
        metadata.machineKey !== true || !/^[a-f0-9]{64}$/.test(metadata.fingerprintSha256 || "")) return null;
    const row = (await client.query(`SELECT id,agent_id,certificate_id,original_job_id,current_job_id,container_name,
      request_bytes,request_sha256,state,csr_sha256,csr_spki_sha256,fingerprint_sha256
      FROM certops_acme_store_enrollments WHERE workspace_id=$1::uuid AND current_job_id=$2::uuid`, [workspaceId, job.id])).rows[0];
    if (!row || row.state !== "installed" || String(row.agent_id) !== String(agent.id) ||
        String(row.certificate_id) !== String(job.subject_id) || String(row.current_job_id) !== String(job.id) ||
        metadata.enrollmentId !== String(row.id) || metadata.requestSha256 !== row.request_sha256 ||
        metadata.containerName !== row.container_name || metadata.csrSha256 !== row.csr_sha256 ||
        metadata.csrSpkiSha256 !== row.csr_spki_sha256 || metadata.fingerprintSha256 !== row.fingerprint_sha256 ||
        !/^[a-f0-9]{64}$/.test(row.csr_sha256 || "") || !/^[a-f0-9]{64}$/.test(row.csr_spki_sha256 || "")) return null;
    const bytes = Buffer.from(row.request_bytes);
    if (require("crypto").createHash("sha256").update(bytes).digest("hex") !== row.request_sha256) return null;
    let snapshot;
    try { snapshot = JSON.parse(bytes.toString("utf8")); } catch { return null; }
    const { TRANSFERABLE_KEY_PROFILE, TRANSFERABLE_KEY_POLICY } = require("./acmeStoreContract");
    const transferableKey = snapshot?.keyPolicy === TRANSFERABLE_KEY_POLICY;
    if (!snapshot || (snapshot.keyPolicy !== undefined && !transferableKey) ||
        (snapshot.commandRef === TRANSFERABLE_KEY_PROFILE) !== transferableKey ||
        metadata.nonExportable !== !transferableKey ||
        snapshot.workspaceId !== workspaceId || snapshot.certificateId !== String(job.subject_id) ||
        snapshot.agentId !== String(agent.id) || snapshot.jobId !== String(row.original_job_id) ||
        snapshot.target?.type !== "windows-cert-store" || snapshot.target.store !== "My" ||
        snapshot.target.reference !== job.payload.target.reference || job.payload.target.store !== "My") return null;
    return metadata;
  }

  // A store receipt is useful only for the same agent, enrollment and frozen
  // destination as this claim. It does not prove that a service serves it.
  if (!job.enrollment_id || !agent?.id ||
      String(job.claimed_by_agent_id) !== String(agent.id) ||
      String(job.assigned_agent_id) !== String(agent.id) ||
      metadata.enrollmentId !== String(job.enrollment_id) ||
      metadata.destinationType !== "windows-cert-store" ||
      metadata.store !== "LocalMachine\\My" || metadata.keyPossessionVerified !== true ||
      metadata.machineKey !== true || metadata.nonExportable !== true ||
      !/^[a-fA-F0-9]{64}$/.test(metadata.fingerprintSha256 || "")) return null;
  const result = await client.query(
    `SELECT agent_id, certificate_id, snapshot_bytes, snapshot_sha256, deploy_target
       FROM certificate_enrollments WHERE workspace_id=$1 AND id=$2::uuid`,
    [workspaceId, job.enrollment_id],
  );
  const enrollment = result.rows[0];
  if (!enrollment || String(enrollment.agent_id) !== String(agent.id) ||
      String(enrollment.certificate_id) !== String(job.subject_id)) return null;
  const bytes = Buffer.from(enrollment.snapshot_bytes);
  const crypto = require("crypto");
  if (crypto.createHash("sha256").update(bytes).digest("hex") !== enrollment.snapshot_sha256) return null;
  let snapshot;
  try { snapshot = JSON.parse(bytes.toString("utf8")); } catch { return null; }
  const target = enrollment.deploy_target;
  if (!target || target.type !== "windows-cert-store" || target.store !== "My" ||
      target.reference !== job.payload.target.reference || job.payload.target.store !== "My") return null;
  const destination = crypto.createHash("sha256").update(JSON.stringify({
    type: "windows-cert-store", reference: target.reference, store: "My",
  })).digest("hex");
  return snapshot.destinationType === "windows-cert-store" &&
    snapshot.destinationSha256 === destination && metadata.destinationSha256 === destination
    ? metadata : null;
}

async function reconcileProvisionedCertificate({
  client,
  workspaceId,
  job,
  agent = null,
  log = null,
  linkToken = linkReconciledCertificateToken,
  ensureRenewalProfile = ensureDerivedRenewalProfile,
  auditWriter = writeAudit,
}) {
  if (job.subject_type !== "managed_certificate" || !job.subject_id) return null;

  if (job.payload?.target?.type === "windows-cert-store") {
    await acquireManagedCertificateImportLock(client, workspaceId);
  }

  const locked = await client.query(
    `SELECT id, source, common_name, deployed_cert_path, deployed_agent_id, token_id
       FROM managed_certificates
      WHERE workspace_id = $1
        AND id = $2::uuid
        AND status = 'provisioning'
      AND EXISTS (SELECT 1 FROM certificate_jobs j
        JOIN certops_management_periods p ON p.id = j.management_period_id
        WHERE j.workspace_id = $1 AND j.id = $3 AND p.ended_at IS NULL
          AND p.managed_certificate_id = managed_certificates.id
          AND (j.certificate_identity_id IS NULL OR j.certificate_identity_id = p.current_identity_id))
      FOR UPDATE`,
    [workspaceId, job.subject_id, job.id],
  );
  const certificate = locked.rows[0];
  if (!certificate) return null;

  const metadata = await loadReconciliationEvidence(client, workspaceId, job, agent);

  const text = (value) =>
    typeof value === "string" && value.trim() !== "" ? value.trim() : null;
  const timestamp = (value) => {
    const parsed = text(value) ? Date.parse(value) : Number.NaN;
    return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
  };

  const fingerprint = metadata ? text(metadata.fingerprintSha256) : null;
  const notAfter = metadata ? timestamp(metadata.validTo) : null;

  if (!metadata || !fingerprint || !notAfter) {
    const reason = !metadata
      ? "no_claim_bound_verify_evidence"
      : !fingerprint
        ? "verify_evidence_missing_fingerprint"
        : "verify_evidence_missing_expiry";
    await client.query(
      `UPDATE managed_certificates
          SET reconciliation_reason = $3,
              updated_at = NOW()
        WHERE workspace_id = $1
          AND id = $2::uuid`,
      [workspaceId, job.subject_id, reason],
    );
    // A succeeded job whose certificate could not be promoted is the most
    // misleading state CertOps can produce: the job history says the work
    // completed while the certificate is not usable and will not renew. The
    // reason lives on the row, but the row only ever shows its latest value, so
    // without an event there is no record that this happened at all, nor when.
    await auditWriter({
      client,
      actorUserId: null,
      subjectUserId: null,
      action: "CERTOPS_CERTIFICATE_ISSUANCE_UNRECONCILED",
      targetType: "managed_certificate",
      targetId: null,
      workspaceId,
      metadata: {
        managedCertificateId: String(job.subject_id),
        commonName: text(certificate.common_name),
        jobId: String(job.id),
        operation: job.operation || null,
        claimId: job.claim_id ? String(job.claim_id) : null,
        agentId: agent?.agentId || null,
        reconciliationReason: reason,
        ...windowsIisAuditFields(job.payload),
      },
    });
    return { certificateId: String(job.subject_id), promoted: false, reason };
  }

  const sans = text(metadata.subjectAltNames);

  await client.query(
    `UPDATE managed_certificates
        SET status = 'active', identity_observed_at = clock_timestamp(),
            fingerprint_sha256 = $3,
            serial_number = COALESCE($4, serial_number),
            subject = COALESCE($5, subject),
            issuer = COALESCE($6, issuer),
            not_before = COALESCE($7::timestamptz, not_before),
            not_after = $8::timestamptz,
            subject_alt_names = CASE
              WHEN $9::text IS NULL THEN subject_alt_names
              ELSE (
                SELECT ARRAY(
                  SELECT DISTINCT BTRIM(name)
                    FROM regexp_split_to_table($9::text, '\\s*,\\s*') AS name
                   WHERE BTRIM(name) <> ''
                )
              )
            END,
            reconciliation_reason = NULL,
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2::uuid`,
    [
      workspaceId,
      job.subject_id,
      fingerprint,
      text(metadata.serialNumber),
      text(metadata.subject),
      text(metadata.issuer),
      timestamp(metadata.validFrom),
      notAfter,
      sans,
    ],
  );

  await preserveIssuedJobIdentity({ client, workspaceId, job, fingerprint });
  await preserveRecoveredIssuanceIdentity({ client, workspaceId, job, fingerprint });

  // Token linking waits until here on purpose. tokens.expiration is DATE NOT
  // NULL, so a certificate that does not exist yet cannot have a legitimate
  // token row: any earlier attempt would have to invent an expiry. Now that a
  // verified notAfter is known, the certificate can join the token-centric
  // inventory that expiry tracking, dashboards and alert routing all key off.
  await linkToken({
    client,
    workspaceId,
    certificateId: String(job.subject_id),
    certificate: {
      // The agent's verify evidence never carries a parsed "commonName" field
      // (only the raw X.509 "subject" DN string), so this has to come from
      // the row itself: it was set authoritatively from the issue request's
      // target.reference when the provisioning row was created.
      commonName: text(certificate.common_name),
      subject: text(metadata.subject),
      subjectAltNames: sans
        ? sans.split(",").map((name) => name.trim()).filter(Boolean)
        : [],
      issuer: text(metadata.issuer),
      serialNumber: text(metadata.serialNumber),
      fingerprintSha256: fingerprint,
      notAfter,
    },
    existingTokenId: certificate.token_id || null,
    ...(job.payload?.target?.type === "windows-cert-store" ? { isolateFromEndpoint: true } : {}),
  });

  // A certificate with no renewal profile is never picked up by the renewal
  // scheduler: it refuses to dispatch a renewal it cannot fully specify. Since
  // nothing else in the product writes certificate_profiles, an issued
  // certificate would sit at 'active' with a real expiry and silently never
  // renew. Derive the profile here, where the payload that just succeeded is
  // known to work, rather than asking the operator to retype it and risk
  // disagreeing with what actually ran.
  const derivation = await ensureRenewalProfile({
    client,
    workspaceId,
    certificateId: String(job.subject_id),
    payload: job.payload || {},
    jobId: String(job.id),
    enrollmentId: job.enrollment_id || null,
    operation: job.operation || null,
    certificate: {
      commonName: text(certificate.common_name),
      subjectAltNames: sans
        ? sans.split(",").map((name) => name.trim()).filter(Boolean)
        : [],
    },
    logger: log || null,
  });

  // A declined derivation used to be visible only as profileId: null buried in
  // the CERTOPS_CERTIFICATE_ISSUED metadata, and the logger was not even passed,
  // so the log line the derivation writes for exactly this case was unreachable.
  // The operator-visible consequence is the worst kind: the certificate is
  // active, its expiry is real, the job says succeeded, and it will never renew,
  // with nothing anywhere saying why. Record it the same way an unreconciled
  // issuance is recorded, on the row and as an event, so the certificate carries
  // an actionable reason. `already_linked` is the normal path (the certificate
  // has a profile) and is not a decline.
  const derivationDeclined =
    !derivation?.profileId &&
    derivation?.reason !== DERIVATION_REASON_ALREADY_LINKED;
  if (derivationDeclined) {
    const derivationReason = `renewal_profile_${derivation?.reason || "derivation_failed"}`;
    await client.query(
      `UPDATE managed_certificates
          SET reconciliation_reason = $3,
              updated_at = NOW()
        WHERE workspace_id = $1
          AND id = $2::uuid`,
      [workspaceId, job.subject_id, derivationReason],
    );
    await auditWriter({
      client,
      actorUserId: null,
      subjectUserId: null,
      action: "CERTOPS_RENEWAL_PROFILE_DERIVATION_DECLINED",
      targetType: "managed_certificate",
      targetId: null,
      workspaceId,
      metadata: {
        managedCertificateId: String(job.subject_id),
        commonName: text(certificate.common_name),
        jobId: String(job.id),
        operation: job.operation || null,
        agentId: agent?.agentId || null,
        derivationReason: derivation?.reason || null,
        reconciliationReason: derivationReason,
        // The decline detail explains which payload field was missing or
        // malformed. It names fields, never their values, so it cannot become a
        // topology disclosure the way the DERIVED event's metadata can.
        detail: derivation?.error || null,
        // Not the full windowsIisAuditFields() set deliberately: a declined
        // derivation means the store/binding fields could not be trusted (that
        // is very often *why* it declined), so only the type discriminator is
        // safe to record here. Requesting the fuller set from a payload that
        // failed exactly this validation would surface fields the derivation
        // itself refused to certify as complete.
        targetType: text(job.payload?.target?.type),
      },
    });
  }

  // The moment the certificate exists. Everything above this line is the only
  // point in the product where a certificate comes into being without a human
  // request immediately preceding it: a scheduled renewal reaches here with no
  // operator in the loop at all. Written in the reconciliation transaction, so a
  // certificate cannot become active unaudited.
  //
  // No actor: the agent is a machine principal and audit_events.actor_user_id
  // is a users FK. The acting agent is identified in metadata instead.
  await auditWriter({
    client,
    actorUserId: null,
    subjectUserId: null,
    action: "CERTOPS_CERTIFICATE_ISSUED",
    targetType: "managed_certificate",
    targetId: null,
    workspaceId,
    metadata: {
      managedCertificateId: String(job.subject_id),
      commonName: text(certificate.common_name),
      jobId: String(job.id),
      // 'issue' is a first issuance; 'renew' here means a retry against a
      // certificate that never reconciled, which is worth telling apart.
      operation: job.operation || null,
      source: certificate.source || null,
      agentId: agent?.agentId || null,
      fingerprintSha256: fingerprint,
      serialNumber: text(metadata.serialNumber),
      issuer: text(metadata.issuer),
      notAfter,
      subjectAltNames: sans,
      deployedCertPath: text(certificate.deployed_cert_path),
      // deployedCertPath above is always null for a windows-iis target (its
      // destination is a certificate store + IIS binding, not a file); these
      // fields are the substitute, see windowsIisAuditFields.
      ...windowsIisAuditFields(job.payload),
      profileId: derivation?.profileId || null,
      // Why there is no profile, when there is none. Without this the ISSUED
      // event recorded the absence but never the cause, so an operator seeing
      // profileId: null had no way to tell an operator-owned name collision
      // from a payload that could not be derived from.
      profileDerivationReason: derivation?.profileId
        ? null
        : derivation?.reason || null,
    },
  });

  return {
    certificateId: String(job.subject_id),
    promoted: true,
    reason: null,
    profileId: derivation?.profileId || null,
  };
}

/**
 * A successful 'renew' against an active or discovered certificate never
 * reaches reconcileProvisionedCertificate's UPDATE: that function only locks
 * rows WHERE status = 'provisioning' and returns null for anything else, by
 * design (it exists to promote a first issuance, not to touch a certificate
 * that already went through that promotion). Without a second write path,
 * fingerprint_sha256/not_after would freeze at whatever the FIRST successful
 * reconciliation set and never advance again -- silently, since the job
 * itself still reports 'succeeded' and carries a perfectly good verify
 * evidence row. Two compounding effects follow: the dashboard shows a
 * permanently stale expiry past the first renewal, and the renewal
 * scheduler's idempotency key (certificate id + not_after, see
 * renewalIdempotencyKey in renewalScheduler.js) keeps colliding with the
 * already-succeeded job on every later sweep -- so a certificate would only
 * ever be renewed automatically once, not on every cycle, which defeats the
 * entire point of the scheduler. This function is the missing refresh: same
 * evidence source as reconcileProvisionedCertificate, and now the same
 * completeness contract too -- incomplete verify evidence is a durable,
 * audited reconciliation_reason rather than a silent no-op, and a successful
 * refresh mirrors the new facts onto the linked token in the same
 * transaction (deliberately still narrower than first reconciliation: no
 * profile derivation -- that already happened once and is not re-run on every
 * renewal). An issued source can be in 'discovered': earlier versions let a
 * scan write it, and a scan can still arrive before the first result. It
 * accepts the same evidence and becomes active again here. A source that only
 * discovery registered keeps its status.
 */
async function refreshRenewedCertificateEvidence({
  client,
  workspaceId,
  job,
  agent = null,
  linkToken = linkReconciledCertificateToken,
  auditWriter = writeAudit,
}) {
  if (job.subject_type !== "managed_certificate" || !job.subject_id) return null;

  const sourceLookup = await client.query(
    `SELECT source, source_ref FROM managed_certificates WHERE workspace_id = $1 AND id = $2::uuid`,
    [workspaceId, job.subject_id],
  );
  const source = sourceLookup.rows[0];
  const storeMatch = source?.source === "agent_windows" &&
    /^(.*\/windows_store_v2\/[^/]+\/[^/]+)\/sha256-[a-f0-9]{64}$/.exec(source.source_ref || "");
  if (storeMatch || job.payload?.target?.type === "windows-cert-store") {
    await acquireManagedCertificateImportLock(client, workspaceId);
  }
  if (storeMatch) {
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [`${workspaceId}/${storeMatch[1]}`]);
  }

  const locked = await client.query(
    `SELECT id, common_name, token_id, source, source_ref
       FROM managed_certificates
      WHERE workspace_id = $1
        AND id = $2::uuid
        AND status IN ('active', 'discovered')
      AND EXISTS (SELECT 1 FROM certificate_jobs j
        JOIN certops_management_periods p ON p.id = j.management_period_id
        WHERE j.workspace_id = $1 AND j.id = $3 AND p.ended_at IS NULL
          AND p.managed_certificate_id = managed_certificates.id
          AND (j.certificate_identity_id IS NULL OR j.certificate_identity_id = p.current_identity_id))
      FOR UPDATE`,
    [workspaceId, job.subject_id, job.id],
  );
  const certificate = locked.rows[0];
  if (!certificate) return null;

  const metadata = await loadReconciliationEvidence(client, workspaceId, job, agent);

  const text = (value) =>
    typeof value === "string" && value.trim() !== "" ? value.trim() : null;
  const timestamp = (value) => {
    const parsed = text(value) ? Date.parse(value) : Number.NaN;
    return Number.isNaN(parsed) ? null : new Date(parsed).toISOString();
  };

  const fingerprint = metadata ? text(metadata.fingerprintSha256) : null;
  const notAfter = metadata ? timestamp(metadata.validTo) : null;

  // Same completeness bar as first reconciliation: a renewal that cannot
  // prove what it deployed must not silently overwrite a known-good row with
  // half of a new one.
  //
  // Unlike reconcileProvisionedCertificate's identical gate, an incomplete
  // result here used to just `return null`. That silence was more than a
  // missing log line: not_after never advances, and the renewal scheduler's
  // idempotency key is certificate id + not_after (renewalIdempotencyKey in
  // renewalScheduler.js), so the *next* sweep derives the exact same key,
  // collides with this already-'succeeded' job on the unique index, and is
  // recorded as a replay rather than a fresh attempt. A certificate can
  // therefore stay genuinely due for renewal indefinitely while every sweep
  // reports nothing wrong. Setting reconciliation_reason and auditing here
  // does not change that replay outcome by itself, but it turns an
  // indefinite silent loop into a durable, visible, alertable failure an
  // operator (or a future scheduler check keyed on reconciliation_reason) can
  // act on, matching the provisioning path's own contract.
  if (!fingerprint || !notAfter) {
    const reason = !metadata
      ? "no_claim_bound_verify_evidence"
      : !fingerprint
        ? "verify_evidence_missing_fingerprint"
        : "verify_evidence_missing_expiry";
    await client.query(
      `UPDATE managed_certificates
          SET reconciliation_reason = $3,
              updated_at = NOW()
        WHERE workspace_id = $1
          AND id = $2::uuid
          AND status IN ('active', 'discovered')`,
      [workspaceId, job.subject_id, reason],
    );
    await auditWriter({
      client,
      actorUserId: null,
      subjectUserId: null,
      action: "CERTOPS_CERTIFICATE_RENEWAL_UNRECONCILED",
      targetType: "managed_certificate",
      targetId: null,
      workspaceId,
      metadata: {
        managedCertificateId: String(job.subject_id),
        commonName: text(certificate.common_name),
        jobId: String(job.id),
        operation: job.operation || null,
        claimId: job.claim_id ? String(job.claim_id) : null,
        agentId: agent?.agentId || null,
        reconciliationReason: reason,
        ...windowsIisAuditFields(job.payload),
      },
    });
    return { certificateId: String(job.subject_id), refreshed: false, reason };
  }

  const sans = text(metadata.subjectAltNames);

  if (storeMatch) {
    if (certificate.source !== source.source || certificate.source_ref !== source.source_ref ||
        !/^[a-f0-9]{64}$/.test(fingerprint)) {
      throw new Error("Windows store identity changed during renewal reconciliation");
    }
    const nextRef = `${storeMatch[1]}/sha256-${fingerprint}`;
    const conflict = await client.query(
      `SELECT id FROM managed_certificates WHERE workspace_id = $1 AND source = 'agent_windows' AND source_ref = $2 AND id <> $3::uuid LIMIT 1`,
      [workspaceId, nextRef, job.subject_id],
    );
    if (conflict.rows.length) {
      await client.query(`UPDATE managed_certificates SET reconciliation_reason = 'windows_store_identity_conflict', updated_at = NOW() WHERE workspace_id = $1 AND id = $2::uuid`, [workspaceId, job.subject_id]);
      await auditWriter({ client, actorUserId: null, subjectUserId: null,
        action: "CERTOPS_CERTIFICATE_RENEWAL_UNRECONCILED", targetType: "managed_certificate",
        targetId: null, workspaceId, metadata: { managedCertificateId: String(job.subject_id),
          jobId: String(job.id), claimId: job.claim_id ? String(job.claim_id) : null,
          reconciliationReason: "windows_store_identity_conflict" } });
      return { certificateId: String(job.subject_id), refreshed: false, reason: "windows_store_identity_conflict" };
    }
    await client.query(`UPDATE managed_certificates SET source_ref = $3 WHERE workspace_id = $1 AND id = $2::uuid`, [workspaceId, job.subject_id, nextRef]);
  }

  await client.query(
    `UPDATE managed_certificates
        SET fingerprint_sha256 = $3, identity_observed_at = clock_timestamp(),
            status = CASE WHEN source = 'agent_issuance' THEN 'active' ELSE status END,
            -- Claim-bound legacy verify evidence contains no parsed public leaf.
            -- A different certificate cannot inherit the predecessor's key facts.
            public_metadata = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3)
              THEN public_metadata - ARRAY['parser','chainIndex','subject','subjectAltName','fingerprint512','publicKeyMetadata','signatureAlgorithmOid']::text[] ELSE public_metadata END,
            certificate_pem = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3) THEN NULL ELSE certificate_pem END,
            spki_fingerprint_sha256 = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3) THEN NULL ELSE spki_fingerprint_sha256 END,
            public_key_algorithm = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3) THEN NULL ELSE public_key_algorithm END,
            public_key_size = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3) THEN NULL ELSE public_key_size END,
            signature_algorithm = CASE WHEN certops_normalize_fingerprint(fingerprint_sha256) IS DISTINCT FROM certops_normalize_fingerprint($3) THEN NULL ELSE signature_algorithm END,
            serial_number = COALESCE($4, serial_number),
            subject = COALESCE($5, subject),
            issuer = COALESCE($6, issuer),
            not_before = COALESCE($7::timestamptz, not_before),
            not_after = $8::timestamptz,
            subject_alt_names = CASE
              WHEN $9::text IS NULL THEN subject_alt_names
              ELSE (
                SELECT ARRAY(
                  SELECT DISTINCT BTRIM(name)
                    FROM regexp_split_to_table($9::text, '\\s*,\\s*') AS name
                   WHERE BTRIM(name) <> ''
                )
              )
            END,
            reconciliation_reason = NULL,
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2::uuid
        AND status IN ('active', 'discovered')`,
    [
      workspaceId,
      job.subject_id,
      fingerprint,
      text(metadata.serialNumber),
      text(metadata.subject),
      text(metadata.issuer),
      timestamp(metadata.validFrom),
      notAfter,
      sans,
    ],
  );

  await preserveIssuedJobIdentity({ client, workspaceId, job, fingerprint });

  // Mirror the same facts to the linked token in the same transaction as the
  // certificate row. Without this, a renewal advances managed_certificates'
  // not_after while tokens.expiration (what the token-centric dashboard,
  // token_expiry alerts, and every other consumer of "when does this expire"
  // actually reads) stays frozen at the pre-renewal date, so the fleet looks
  // like it is silently approaching an expiry that already moved.
  if (certificate.token_id || job.payload?.target?.type === "windows-cert-store") {
    await linkToken({
      client,
      workspaceId,
      certificateId: String(job.subject_id),
      certificate: {
        commonName: text(certificate.common_name),
        subject: text(metadata.subject),
        subjectAltNames: sans
          ? sans.split(",").map((name) => name.trim()).filter(Boolean)
          : [],
        issuer: text(metadata.issuer),
        serialNumber: text(metadata.serialNumber),
        fingerprintSha256: fingerprint,
        notAfter,
      },
      existingTokenId: certificate.token_id,
      ...(job.payload?.target?.type === "windows-cert-store" ? { isolateFromEndpoint: true } : {}),
    });
  }

  return {
    certificateId: String(job.subject_id),
    refreshed: true,
    fingerprintSha256: fingerprint,
    notAfter,
  };
}

/**
 * Ingests a terminal result message in one transaction: lock the job row,
 * re-prove claim ownership (agent + claimId), consume the dispatch nonce
 * (single-use replay ledger), transition status, persist error_code /
 * error_message for terminal failures, clear the lease.
 */
async function ingestResult({
  dbPool = pool,
  agent,
  envelope = {},
  body = {},
  outboxPassId = null,
  env = process.env,
  deps = {},
} = {}) {
  const consume = deps.consumeNonce || consumeNonce;
  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const recordOutboxEvent = deps.enqueueOutboxEvent || enqueueOutboxEvent;
  const auditWriter = deps.writeAudit || writeAudit;
  const log = deps.logger || logger;

  const jobStatus = RESULT_STATUS_TO_JOB_STATUS[body.status];
  if (!jobStatus) {
    throw serviceError(
      "Result status is invalid",
      CERTOPS_AGENT_RESULT_STATUS_INVALID,
    );
  }

  return await withTransaction(dbPool, async (client) => {
    // Lock the agent row before the job row. claimJobs/renewJobLease both
    // lock the agent row (inside enforceAgentSequence) before any job row;
    // ingestResult used to lock the job row first and the agent row only
    // later (inside enforceSequence below), an inverted order that could
    // deadlock against a concurrent claim/lease-renew for the same agent.
    // Postgres would resolve that by aborting one transaction rather than
    // hanging, but acquiring the lock in the same order here removes the
    // possibility entirely; enforceSequence's own lock on this row later
    // in the transaction is then a no-op re-entrant lock.
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });

    const locked = await client.query(
      `SELECT id, status, claimed_by_agent_id, claim_id, operation,
              subject_type, subject_id, error_code, completed_at, mode, result_metadata,
              source, payload, assigned_agent_id, management_period_id, certificate_identity_id,
              required_target_selector, requested_by_user_id, approved_by_user_id, approval_authority, enrollment_id, attempt_count, issuer_revocation_started_at,
              approved_payload_hash, approved_canonical_intent_hash,
              (lease_expires_at > clock_timestamp()) AS lease_live
         FROM certificate_jobs
        WHERE id = $1
          AND workspace_id = $2
        FOR UPDATE`,
      [body.jobId, agent.workspaceId],
    );
    const job = locked.rows[0];
    if (!job) {
      throw serviceError(
        "Certificate job not found",
        CERTOPS_AGENT_JOB_NOT_FOUND,
      );
    }

    const issuerOutcome = body.issuerRevocationResult?.outcome;
    const isIssuerRevocation = job.operation === "revoke-from-issuer";
    const isIssuerRevocationCheck = job.operation === "verify-issuer-revocation";
    const issuerStatus = body.issuerRevocationStatus;
    if ((body.issuerRevocationResult && (!isIssuerRevocation || ISSUER_REVOCATION_OUTCOME_STATUS.get(issuerOutcome) !== jobStatus)) ||
        (isIssuerRevocation && jobStatus === "succeeded" && issuerOutcome !== "ca_accepted") ||
        (issuerStatus && !isIssuerRevocationCheck && issuerOutcome !== "status_only") ||
        (isIssuerRevocationCheck && ((jobStatus === "succeeded") !== Boolean(issuerStatus) || jobStatus === "orphaned_unknown_effect"))) {
      throw serviceError("Invalid issuer revocation result", CERTOPS_AGENT_RESULT_STATUS_INVALID);
    }
    const receipt = outboxPassId && jobStatus === "succeeded" && isAdcsStoreOutboxJob(job)
      ? { client, agent, jobId: job.id, claimId: job.claim_id, attemptCount: job.attempt_count,
          passId: outboxPassId, kind: "result", payload: resultPayload(body) }
      : null;

    // Ownership re-proof: the reporting agent must still hold this claim.
    if (
      String(job.claimed_by_agent_id || "") !== String(agent.id) ||
      String(job.claim_id || "") !== String(body.claimId || "")
    ) {
      throw serviceError(
        "Result does not match the current claim for this job",
        CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
      );
    }

    const destinationResult = await checkDestinationResult({
      client, policy: deps.deploymentDestinationPolicy, agent, job, body, jobStatus,
    });
    const destinationObservation = job.operation === OBSERVE_DESTINATION;

    // A store installation is reconciled only from a live claim. Once the
    // lease expires, recovery must obtain its own claim and re-prove the same
    // installation; a late result cannot race the orphan reaper. Preserve the
    // normal idempotent replay of a terminal result already committed.
    if (job.payload?.target?.type === "windows-cert-store" &&
        ["claimed", "running"].includes(job.status) && job.lease_live !== true) {
      throw serviceError("Store installation claim has expired", CERTOPS_AGENT_LEASE_INVALID);
    }

    // B4: dry_run jobs must never terminate as succeeded; real jobs must
    // never terminate as dry_run_complete. Dry-run jobs also cannot report
    // orphaned_unknown_effect (they never mutate real-world state).
    const jobMode = job.mode || "real";
    if (jobMode === "dry_run" && jobStatus === "succeeded") {
      throw serviceError(
        "dry_run jobs must report dry_run_complete, never succeeded",
        CERTOPS_AGENT_RESULT_STATUS_INVALID,
      );
    }
    if (jobMode === "real" && jobStatus === "dry_run_complete") {
      throw serviceError(
        "dry_run_complete is only valid for dry_run jobs",
        CERTOPS_AGENT_RESULT_STATUS_INVALID,
      );
    }
    if (jobMode === "dry_run" && jobStatus === "orphaned_unknown_effect") {
      throw serviceError(
        "orphaned_unknown_effect is only valid for real jobs",
        CERTOPS_AGENT_RESULT_STATUS_INVALID,
      );
    }
    if (jobMode === "dry_run" && jobStatus === "awaiting_issuer") {
      throw serviceError(
        "awaiting_issuer is only valid for real jobs",
        CERTOPS_AGENT_RESULT_STATUS_INVALID,
      );
    }
    if (job.operation === "adcs-installation-proof" && (jobStatus === "awaiting_issuer" || body.enrollmentResult != null)) {
      throw serviceError("Proof-only jobs cannot update an enrollment", CERTOPS_AGENT_RESULT_STATUS_INVALID);
    }
    if (jobStatus === "awaiting_issuer" || body.enrollmentResult != null) {
      if (!job.enrollment_id) {
        throw serviceError(
          jobStatus === "awaiting_issuer"
            ? "awaiting_issuer requires a bound enrollment"
            : "enrollmentResult requires a bound enrollment",
          CERTOPS_AGENT_RESULT_STATUS_INVALID,
        );
      }
    }

    // Single-use nonce consumption (replay ledger), bound to the workspace
    // and the agent the nonce was issued to.
    const nonceOutcome = await consume({
      client,
      nonce: body.nonce,
      jobId: body.jobId,
      workspaceId: agent.workspaceId,
      agentRowId: agent.id,
    });
    if (!nonceOutcome?.consumed) {
      // Idempotent duplicate delivery: the same owner re-sending the exact
      // terminal outcome it already reported (e.g. a retry after a lost
      // response) is acknowledged instead of erroring. Anything else stays
      // a hard rejection.
      if (
        nonceOutcome?.code === CERTOPS_NONCE_REPLAYED &&
        job.status === jobStatus &&
        job.completed_at
      ) {
        // The exact committed observation receipt was verified above. An
        // outbox retry acknowledges delivery without returning job history.
        if (destinationObservation) return { ok: true, duplicate: true };
        if (isIssuerRevocation && (job.result_metadata?.issuerRevocationSubmissionOutcome ?? null) !== (issuerOutcome ?? null)) {
          throw serviceError("Replayed issuer submission differs from the committed result", CERTOPS_AGENT_RESULT_STATUS_INVALID);
        }
        if (job.payload?.certbotAccount && jobStatus === "succeeded") {
          await require("./acmeFileIssuanceReceipts").assertReplayedAcmeFileIssuanceReceipt({
            client, workspaceId: agent.workspaceId, jobId: job.id, receipt: body.fileAcmeIssuanceReceipt,
          });
        }
        if(job.payload?.materialCleanup && jobStatus==="succeeded"){
          await require("./materialCleanup").assertCommittedCleanupReceipt({client,workspaceId:agent.workspaceId,job,receipt:body.cleanupReceipt});
        }
        if(job.payload?.materialReconciliation && jobStatus==="succeeded"){
          if(!body.reconciliationReceipt || !job.result_metadata?.reconciliationReceiptHash ||
            require("./materialDistribution").hashIntent(body.reconciliationReceipt)!==job.result_metadata.reconciliationReceiptHash)
            throw serviceError("Replayed reconciliation receipt differs from committed proof","CERTOPS_RECONCILIATION_RECEIPT_MISMATCH");
        }
        if (receipt) await recordStoreOutboxReceipt({ ...receipt, duplicate: true });
        return {
          ok: true,
          jobId: String(job.id),
          status: job.status,
          errorCode: job.error_code || null,
          completedAt: dateToIso(job.completed_at),
          duplicate: true,
        };
      }
      const error = serviceError(
        "Result nonce was rejected",
        CERTOPS_AGENT_RESULT_NONCE_REJECTED,
      );
      error.nonceCode = nonceOutcome?.code || null;
      error.replayed = nonceOutcome?.code === CERTOPS_NONCE_REPLAYED;
      throw error;
    }

    // Sequence enforcement after the nonce replay ledger (route-family
    // check ordering: auth, nonce replay, sequence) and before the status
    // transition. A regression aborts the transaction, so the nonce
    // consumption above rolls back with it and the message is not
    // processed.
    await enforceSequence({ client, agentRowId: agent.id, envelope });

    if (job.status !== "claimed" && job.status !== "running") {
      throw serviceError(
        "Certificate job is not in a claimable-result state",
        CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
      );
    }

    // Apply issuer state only after nonce consumption and replay handling.
    // A duplicate terminal result must never mutate enrollment or preflight
    // facts with a different body under an already-consumed nonce.
    if (body.enrollmentResult != null) {
      const { recordEnrollmentResult } = require("./certificateEnrollments");
      await recordEnrollmentResult(client, {
        workspaceId: agent.workspaceId, job, enrollmentResult: body.enrollmentResult,
      });
    }
    if (body.preflightResult != null && job.operation === "adcs-preflight") {
      const { recordPreflightResult } = require("./certificateEnrollments");
      await recordPreflightResult(client, {
        workspaceId: agent.workspaceId, job, preflightResult: body.preflightResult, resultStatus: jobStatus,
      });
    }

    // An ordinary renewal is bound to no account: its evidence is optional.
    const optionalAccountEvidence = job.operation === "renew" && !job.payload?.certbotAccount;
    if (body.fileAcmeIssuanceReceipt && (jobStatus !== "succeeded" || !["issue", "renew"].includes(job.operation) ||
        !(job.payload?.certbotAccount || optionalAccountEvidence))) {
      throw serviceError("Unexpected ACME file issuance receipt", CERTOPS_AGENT_RESULT_STATUS_INVALID);
    }
    const materialJob = job.payload?.publication || job.payload?.materialDeployment || job.payload?.materialCleanup;
    if (!job.payload?.publication && (body.publicationReceipt || body.publicationCertificatePem) ||
        !job.payload?.materialDeployment && body.deploymentReceipt || !job.payload?.materialCleanup && body.cleanupReceipt ||
        !job.payload?.materialReconciliation && body.reconciliationReceipt) {
      throw serviceError("Unexpected material receipt", "CERTOPS_MATERIAL_RECEIPT_UNEXPECTED");
    }
    if(job.payload?.materialReconciliation){
      if(job.operation!=="reconcile-from-store")throw serviceError("Unexpected reconciliation payload","CERTOPS_MATERIAL_RECEIPT_UNEXPECTED");
      if(jobStatus==="succeeded"){
        if(!body.reconciliationReceipt)throw serviceError("Missing reconciliation receipt","CERTOPS_MATERIAL_RECEIPT_REQUIRED");
        await require("./materialReconciliation").acceptReceipt({client,workspaceId:agent.workspaceId,agentId:agent.id,job,receipt:body.reconciliationReceipt});
      }else if(body.reconciliationReceipt)throw serviceError("Unexpected reconciliation receipt","CERTOPS_MATERIAL_RECEIPT_UNEXPECTED");
    }
    if (jobStatus === "succeeded" && job.payload?.publication) {
      await require("./materialDistribution").acceptPublicationReceipt({ client, workspaceId: agent.workspaceId,
        agentId: agent.id, job, receipt: body.publicationReceipt, certificatePem: body.publicationCertificatePem });
    }
    let acceptedDeployment = null;
    let acceptedCleanup=false;
    if(jobStatus==="succeeded" && job.payload?.materialCleanup){
      await require("./materialCleanup").acceptCleanupReceipt({client,workspaceId:agent.workspaceId,agentId:agent.id,job,receipt:body.cleanupReceipt});acceptedCleanup=true;
    }else if(body.cleanupReceipt)throw serviceError("Unexpected cleanup receipt","CERTOPS_MATERIAL_RECEIPT_UNEXPECTED");
    if (body.deploymentReceipt) {
      acceptedDeployment = await require("./materialDistribution").acceptDeploymentReceipt({ client, workspaceId: agent.workspaceId,
        agentId: agent.id, job, receipt: body.deploymentReceipt, jobStatus, errorMessage: body.errorMessage });
    } else if (jobStatus === "succeeded" && job.payload?.materialDeployment) {
      throw serviceError("Missing deployment receipt", "CERTOPS_MATERIAL_RECEIPT_REQUIRED");
    } else if (job.payload?.materialDeployment && !["succeeded","dry_run_complete"].includes(jobStatus)) {
      const intent = job.payload.materialDeployment;
      await client.query(`UPDATE certops_consumer_deployments SET stage=$3,failure_code=$4
        WHERE workspace_id=$1 AND (job_id=$2 OR staging_job_id=$2)`, [agent.workspaceId,job.id,
        jobStatus === "orphaned_unknown_effect" ? jobStatus : "failed", require("./materialDistribution").publicFailureCode(body.errorMessage,jobStatus)]);
      await require("./materialDistribution").enqueueDistributionEvent(client,agent.workspaceId,
        "distribution_rollout_requested",`${intent.rolloutId}:${job.id}:${job.claim_id}`,
        {groupId:intent.groupId,rolloutId:intent.rolloutId});
    }
    const isFailure =
      jobStatus !== "succeeded" &&
      jobStatus !== "dry_run_complete" &&
      jobStatus !== "awaiting_issuer";
    // Terminal renew failures must persist error_code for the alerts stage.
    const rejectionReason = destinationObservation ? null : body.rejectionReason;
    const errorCode = isFailure
      ? rejectionReason ||
        (job.payload?.materialDeployment && body.errorMessage === "material_drift_detected"
          ? "CERTOPS_MATERIAL_DRIFT_DETECTED"
          : `AGENT_RESULT_${jobStatus.toUpperCase()}`)
      : null;
    // Agent-provided error text is untrusted: scrub private-key material
    // and generic secrets before it is stored, logged, audited or alerted.
    let errorMessage = null;
    if (isFailure && destinationObservation) {
      errorMessage = DESTINATION_OBSERVATION_ERROR_MESSAGES.has(body.errorMessage)
        ? body.errorMessage : "destination_observation_failed";
    } else if (isFailure && typeof body.errorMessage === "string") {
      errorMessage = redactGenericSecrets(redactPrivateKeyMaterial(body.errorMessage)).slice(0, 1024);
    }

    // A material retry is an explicit operator action. A validated publication
    // or current deployment receipt resolves that job's earlier uncertain
    // effect. Historical deployment evidence and other job families retain
    // their reconciliation fence.
    const clearMaterialReconciliation = jobStatus === "succeeded" &&
      (Boolean(job.payload?.publication) || acceptedDeployment?.historicalOnly === false || acceptedCleanup);
    let setNeedsReconciliation = acceptedDeployment?.retirementConflict === true;
    let reconciliationReason = setNeedsReconciliation ? "certificate_retirement_overlapped_execution" : null;
    if (jobStatus === "orphaned_unknown_effect") {
      setNeedsReconciliation = true;
      const parsed = parseReconciliationFromErrorMessage(body.errorMessage);
      reconciliationReason = boundReconciliationReason(
        parsed.reconciliationReason || FALLBACK_ORPHANED_RECONCILIATION_REASON,
      );
    }

    // Every real agent-reported outcome used to leave result_metadata at its
    // insert-time default ({}): this UPDATE set status/error columns but
    // never result_metadata, so 100% of distribute-trust/revoke-trust/deploy
    // jobs carried no result evidence at all. body?.trustResult is already
    // schema-validated (trust-result-contract.schema.json) for every trust-
    // anchor job by the time this runs; rejectionReason/keyRotated are
    // schema-validated generic resultBody fields (agent-protocol.schema.json)
    // available for every job family. null-only entries below are always
    // legitimate: e.g. a very early failure before the agent even attempted
    // the OS mutation may not have an observedFingerprintBefore.
    if (isIssuerRevocation) {
      await require("./issuerRevocationOutcomes").recordSubmission({
        client, workspaceId: agent.workspaceId, jobId: job.id, agentId: agent.id,
        claimId: job.claim_id, attemptCount: job.attempt_count,
        state: ISSUER_REVOCATION_SUBMISSION_STATES.get(issuerOutcome) ||
          (job.issuer_revocation_started_at || jobStatus === "orphaned_unknown_effect" ? "unknown" : "refused_before_send"),
      });
    }
    const trustResult = body?.trustResult || null;
    const enrollmentResult = body?.enrollmentResult || null;
    const resultMetadata = {
      ...destinationResult,
      // Server-owned dispatch context cannot be supplied or replaced by an
      // agent report. Retain it so an old-version result never qualifies a
      // newly confirmed issuer, even if transaction timestamps overlap.
      ...(job.operation === "adcs-preflight" && job.result_metadata?.preflightContext
        ? { preflightContext: job.result_metadata.preflightContext } : {}),
      ...(isIssuerRevocation && issuerOutcome ? { issuerRevocationSubmissionOutcome: issuerOutcome } : {}),
      ...(body.reconciliationReceipt ? {reconciliationReceiptHash:require("./materialDistribution").hashIntent(body.reconciliationReceipt)} : {}),
      ...(rejectionReason != null
        ? { rejectionReason }
        : {}),
      ...(body.keyRotated != null ? { keyRotated: body.keyRotated } : {}),
      ...(enrollmentResult ? { enrollmentResult } : {}),
      ...(body?.preflightResult && job.operation === "adcs-preflight"
        ? {
            preflightVerdict: {
              templateCheck: body.preflightResult.templateCheck?.verdict ?? null,
              caCheck: body.preflightResult.caCheck?.verdict ?? null,
              // What the agent checked. Readiness compares it with the
              // confirmed issuer version, so older evidence stops qualifying.
              caConfig: body.preflightResult.caConfig ?? null,
              template: body.preflightResult.template ?? null,
              caKeySha256s: (body.preflightResult.caCertificates ?? []).map(
                (ca) => ca.keySha256,
              ),
            },
          }
        : {}),
      ...(trustResult
        ? {
            outcome: trustResult.outcome ?? null,
            mutationAttempted: trustResult.mutationAttempted ?? null,
            mutationPerformed: trustResult.mutationPerformed ?? null,
            failureCategory: trustResult.failureCategory ?? null,
            observedFingerprintBefore:
              trustResult.observedFingerprintBefore ?? null,
            observedFingerprintAfter:
              trustResult.observedFingerprintAfter ?? null,
            store: trustResult.store ?? null,
            transitionGeneration: trustResult.transitionGeneration ?? null,
          }
        : {}),
    };

    const updated = await client.query(
      `UPDATE certificate_jobs
          SET status = $2,
              error_code = $3,
              error_message = $4,
              result_metadata = $7::jsonb,
              completed_at = COALESCE(completed_at, NOW()),
              lease_expires_at = NULL,
              needs_operator_reconciliation = CASE
                WHEN $5::boolean THEN TRUE
                WHEN $8::boolean THEN FALSE
                ELSE needs_operator_reconciliation
              END,
              reconciliation_reason = CASE
                WHEN $5::boolean THEN $6
                WHEN $8::boolean THEN NULL
                ELSE reconciliation_reason
              END,
              updated_at = NOW()
        WHERE id = $1${destinationResult ? " AND lease_expires_at > clock_timestamp()" : ""}
        RETURNING id, status, error_code, completed_at,
                  needs_operator_reconciliation, reconciliation_reason`,
      [
        job.id,
        jobStatus,
        errorCode,
        errorMessage,
        setNeedsReconciliation,
        reconciliationReason,
        JSON.stringify(resultMetadata),
        clearMaterialReconciliation,
      ],
    );

    const row = updated.rows[0];
    if (destinationResult && !row) throw serviceError("Destination claim expired", CERTOPS_AGENT_LEASE_INVALID);
    if (isIssuerRevocation) {
      await require("./issuerRevocationOutcomes").settleSubmission({ client, workspaceId: agent.workspaceId, jobId: job.id });
    }
    if (issuerStatus) {
      await require("./issuerRevocationVerification").recordObservation({
        client, workspaceId: agent.workspaceId, agentId: agent.id, sourceJob: job, status: issuerStatus,
        requestJobId: isIssuerRevocation ? job.id : job.subject_id,
      });
    }
    if (row && job.claim_id) {
      await closeClaimStreamSafely(client, {
        workspaceId: agent.workspaceId,
        jobId: String(job.id),
        claimId: String(job.claim_id),
      });
    }

    // certificate_job_log's schema is designed to record job.completed/
    // job.failed/job.progress lifecycle events, but until now only the
    // lease-reaper sweep's synthetic terminalizations ever wrote there --
    // never this path, which is where every *real* agent-reported outcome
    // lands. Mirrors insertJobLog's plain-INSERT shape in
    // apps/worker/src/certops-worker.js so the two writers stay consistent;
    // this transaction already holds job.id row-locked, so no existence
    // recheck is needed here either.
    await client.query(
      `INSERT INTO certificate_job_log (
         workspace_id, job_id, event_type, status, message, metadata
       )
       VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
      [
        agent.workspaceId,
        job.id,
        isFailure ? "job.failed" : "job.completed",
        jobStatus,
        isFailure
          ? errorMessage || `Agent reported result: ${jobStatus}`
          : `Agent reported result: ${jobStatus}`,
        JSON.stringify({
          agentId: agent.agentId || null,
          errorCode: errorCode || null,
          ...resultMetadata,
        }),
      ],
    );

    // ADR-0012 decision 20b/20e: trust-anchor jobs advance/unwind the
    // certops_trust_anchor_installations row from inside this same
    // transaction, so the job's terminal status and the installation's
    // state can never be observed apart. A successful result is validated
    // against trust-result-contract.schema.json and cross-checked against
    // the persisted job/installation row before the row is touched;
    // ingestTrustJobResult throws (rolling back this whole transaction) on
    // any mismatch or stale generation. dry_run_complete and
    // orphaned_unknown_effect are left untouched: a dry run never mutated
    // anything, and an unknown-effect report must surface for operator
    // reconciliation rather than being silently resolved either way.
    //
    // A terminal-negative envelope status (most commonly "failed") does not
    // always mean the OS-level mutation itself failed: the agent reports
    // mutationPerformed true whenever the install/remove genuinely
    // completed, even if its own local receipt-finalize write afterward hit
    // a conflict (packages/agent/src/trust-store/index.js's
    // RECEIPT_FINALIZE_CONFLICT case). Routing that result to
    // onTrustJobTerminalTransition's unwind would silently lose track of
    // trust material that is actually sitting in the machine store, so it
    // is instead routed to ingestTrustJobResult just like a real success.
    if (isTrustAnchorOperation(job.operation)) {
      const trustMutationGenuinelyPerformed = trustResult?.mutationPerformed === true;
      if (
        jobStatus === "succeeded" ||
        (TRUST_JOB_TERMINAL_NEGATIVE_STATUSES.has(jobStatus) && trustMutationGenuinelyPerformed)
      ) {
        // The typed result rides in its own envelope property; the rest of
        // `body` is the generic result shape every job family shares.
        const installation = await ingestTrustJobResult({
          client,
          job: { ...job, workspace_id: agent.workspaceId },
          result: trustResult,
        });
        // ADR-0012 decision 15: fires whenever the trust-store mutation
        // itself genuinely completed, whether the job envelope's own status
        // is "succeeded" or a terminal-negative status carrying a
        // RECEIPT_FINALIZE_CONFLICT failureCategory. The generic
        // CERTOPS_JOB_FAILED event below still fires too in the latter
        // case, recording the envelope-level failure alongside this
        // installation-level fact.
        await auditWriter({
          client,
          actorUserId: null,
          subjectUserId: null,
          action:
            job.operation === "distribute-trust"
              ? "CERTOPS_TRUST_ANCHOR_DISTRIBUTED"
              : "CERTOPS_TRUST_ANCHOR_REVOKED",
          targetType: "trust_anchor",
          targetId: installation.trustAnchorId,
          workspaceId: agent.workspaceId,
          metadata: {
            jobId: String(job.id),
            trustAnchorId: installation.trustAnchorId,
            installationId: installation.id,
            store: installation.store,
            host: installation.host,
            owner: installation.owner,
            transitionState: installation.transitionState,
            provenance: installation.provenance,
            agentId: agent.agentId || null,
            // Carried from the agent's own reported result (already
            // schema-validated by ingestTrustJobResult above), not just the
            // installation row, so the audit trail records what the agent
            // actually observed/did, not only where the row ended up.
            outcome: trustResult?.outcome ?? null,
            mutationPerformed: trustResult?.mutationPerformed ?? null,
            failureCategory: trustResult?.failureCategory ?? null,
            observedFingerprintBefore:
              trustResult?.observedFingerprintBefore ?? null,
            observedFingerprintAfter:
              trustResult?.observedFingerprintAfter ?? null,
          },
        });
      } else if (
        TRUST_JOB_TERMINAL_NEGATIVE_STATUSES.has(jobStatus) &&
        !trustMutationGenuinelyPerformed
      ) {
        // Only unwinds here when the mutation truly never completed (or
        // this isn't a trust job carrying a typed result at all); the
        // mutationPerformed:true case above already settled the row via
        // ingestTrustJobResult and must not also be unwound.
        await onTrustJobTerminalTransition({
          client,
          job: { ...job, status: jobStatus, workspace_id: agent.workspaceId },
        });
      }
    }

    // A successful result may be the moment a requested certificate first
    // really exists. Reconcile before the alert stage and inside this
    // transaction, so the job's terminal status and the certificate becoming
    // active are never observable apart.
    if (jobStatus === "succeeded" && !materialJob) {
      if (job.operation === "adcs-installation-proof" && !await loadReconciliationEvidence(client, agent.workspaceId, job, agent)) {
        throw serviceError("Proof-only result lacks matching claim-bound installation evidence", CERTOPS_AGENT_RESULT_STATUS_INVALID);
      }
      const provisioned = await reconcileProvisionedCertificate({
        client,
        workspaceId: agent.workspaceId,
        job,
        agent,
        log,
        auditWriter,
      });
      // null means "not a still-provisioning certificate" (already active, or
      // not a managed_certificate subject at all): try the refresh path
      // instead so an ordinary renewal of an already-active certificate still
      // advances its stored fingerprint/not_after. See
      // refreshRenewedCertificateEvidence for why this is required, not
      // optional. A revocation deploys nothing, so it has nothing to refresh.
      let refreshed = null;
      if (!provisioned && !isIssuerRevocation) {
        refreshed = await refreshRenewedCertificateEvidence({
          client,
          workspaceId: agent.workspaceId,
          job,
          agent,
        });
      }
      if (body.fileAcmeIssuanceReceipt) {
        assertNoPrivateKeyMaterial(body.fileAcmeIssuanceReceipt);
        const { acceptsAccountEvidence, admitAcmeFileIssuanceReceipt, recordAccountEvidence } = require("./acmeFileIssuanceReceipts");
        const usable = job.lease_live === true && Boolean(provisioned?.promoted || refreshed?.refreshed);
        const claim = { client, agent, jobId: String(job.id), claimId: String(job.claim_id),
          attemptCount: job.attempt_count, receipt: body.fileAcmeIssuanceReceipt };
        if (optionalAccountEvidence) {
          const accepted = usable && acceptsAccountEvidence({
            operation: job.operation, payload: job.payload, mode: job.mode, subjectType: job.subject_type, env,
          });
          if (!accepted || !await recordAccountEvidence(claim)) {
            log.warn?.("Certbot account evidence was not usable; the renewal result is unchanged", { jobId: String(job.id), workspaceId: agent.workspaceId });
          }
        } else if (!usable) {
          throw serviceError("ACME receipt requires a live claim and reconciled certificate", CERTOPS_AGENT_RESULT_STATUS_INVALID);
        } else {
          await admitAcmeFileIssuanceReceipt(claim);
        }
      }
      if (job.operation === "continue-enrollment" && !job.enrollment_id &&
          job.payload?.target?.type === "windows-cert-store" &&
          (provisioned?.promoted || refreshed?.refreshed)) {
        await require("./acmeStorePersistence").reconcileAcmeStoreRecoveryTx({
          client, workspaceId: agent.workspaceId, jobId: String(job.id), agentId: String(agent.id), audit: auditWriter,
        });
      }
      if (job.operation === "adcs-installation-proof") {
        if (!provisioned?.promoted && !refreshed?.refreshed) {
          throw serviceError("Proof-only result could not reconcile the certificate", CERTOPS_AGENT_RESULT_STATUS_INVALID);
        }
        const original = (await client.query(`SELECT old.id,e.snapshot_bytes FROM certops_adcs_proof_recovery_intents i
          JOIN certops_adcs_expected_identity_receipts r ON r.workspace_id=i.workspace_id AND r.id=i.receipt_id AND r.committed_seen_at IS NOT NULL
          JOIN certificate_jobs old ON old.workspace_id=r.workspace_id AND old.id=r.original_job_id
          JOIN certificate_enrollments e ON e.workspace_id=i.workspace_id AND e.id=i.enrollment_id AND e.current_job_id=old.id
          WHERE i.workspace_id=$1 AND i.proof_job_id=$2 AND old.status='orphaned_unknown_effect'
            AND old.needs_operator_reconciliation=TRUE FOR UPDATE OF old SKIP LOCKED`, [agent.workspaceId, job.id])).rows[0];
        if (!original) throw serviceError("Original job is busy or no longer uncertain", CERTOPS_AGENT_RESULT_STATUS_INVALID);
        const snapshot = JSON.parse(Buffer.from(original.snapshot_bytes).toString("utf8"));
        const iisRequiresReconciliation = Array.isArray(snapshot.iisConsumers) && snapshot.iisConsumers.length > 0;
        const reason = iisRequiresReconciliation ? "installation_verified_iis_reconciliation_required" : "installation_verified_by_proof";
        await client.query(`UPDATE certificate_jobs SET needs_operator_reconciliation=$3,
          reconciliation_reason=$4,updated_at=NOW() WHERE workspace_id=$1 AND id=$2`,
        [agent.workspaceId, original.id, iisRequiresReconciliation, reason]);
        await client.query(`UPDATE certificate_enrollments SET state='installed',updated_at=NOW()
          WHERE workspace_id=$1 AND id=$2::uuid AND agent_id=$3::uuid`, [agent.workspaceId, job.enrollment_id, agent.id]);
        await auditWriter({ client, workspaceId: agent.workspaceId, actorUserId: null, subjectUserId: null,
          action: "CERTOPS_ADCS_INSTALLATION_PROOF_RECONCILED", targetType: "certificate_enrollment", targetId: null,
          metadata: { enrollmentId: String(job.enrollment_id), originalJobId: String(original.id), proofJobId: String(job.id), iisRequiresReconciliation } });
      }
    }

    // Successes are not audited here: CERTOPS_CERTIFICATE_ISSUED already records
    // the outcome that matters, and a row per successful renewal per certificate
    // would bury the failures in the same log. Failures are audited because
    // certificate_jobs holds only the latest error, so a job that failed and was
    // then retried loses its own history, and orphaned_unknown_effect is the one
    // outcome where the real-world state is unknown and someone must intervene.
    if (isFailure) {
      // Symmetric with the success-path audit above: CERTOPS_JOB_FAILED used
      // to carry only the generic error code/message, dropping the same
      // trust-result fields (outcome/observedFingerprintBefore/After/
      // mutationPerformed/failureCategory/provenance) the success path
      // already includes. outcome/mutationPerformed/failureCategory/
      // fingerprints come from body.trustResult, already schema-validated
      // for every trust-anchor job; provenance is not part of that contract
      // (it is a server-derived installation-row field, same as on the
      // success path), so it is read from the installation row directly.
      // Fields the agent genuinely never reported (e.g. a failure before it
      // attempted the OS mutation) stay null rather than being invented.
      let trustResultAuditFields = {};
      if (isTrustAnchorOperation(job.operation)) {
        const installationLookup = await client.query(
          `SELECT provenance
             FROM certops_trust_anchor_installations
            WHERE workspace_id = $1 AND last_job_id = $2
            LIMIT 1`,
          [agent.workspaceId, job.id],
        );
        trustResultAuditFields = {
          outcome: trustResult?.outcome ?? null,
          mutationPerformed: trustResult?.mutationPerformed ?? null,
          failureCategory: trustResult?.failureCategory ?? null,
          observedFingerprintBefore:
            trustResult?.observedFingerprintBefore ?? null,
          observedFingerprintAfter:
            trustResult?.observedFingerprintAfter ?? null,
          provenance: installationLookup.rows[0]?.provenance ?? null,
        };
      }
      await auditWriter({
        client,
        actorUserId: null,
        subjectUserId: null,
        action: "CERTOPS_JOB_FAILED",
        targetType: "certificate_job",
        targetId: null,
        workspaceId: agent.workspaceId,
        metadata: {
          jobId: String(job.id),
          operation: job.operation || null,
          jobStatus,
          source: job.source || null,
          mode: jobMode,
          agentId: agent.agentId || null,
          claimId: job.claim_id ? String(job.claim_id) : null,
          errorCode: errorCode || null,
          // Already scrubbed of key material and generic secrets above.
          errorMessage,
          subjectType: job.subject_type || null,
          subjectId: job.subject_id ? String(job.subject_id) : null,
          needsOperatorReconciliation: Boolean(
            row.needs_operator_reconciliation,
          ),
          reconciliationReason: row.reconciliation_reason || null,
          ...trustResultAuditFields,
          ...windowsIisAuditFields(job.payload),
        },
      });
    }

    // Terminal transitions that warrant a notification record the intent in the
    // outbox as part of this transaction. Contact resolution and the
    // alert_queue insert happen later in the maintenance worker's drain sweep,
    // so a slow or failing alert path cannot affect result ingestion, and an
    // ingestion that commits can never lose the intent to alert.
    const classification = classifyTerminalTransition({
      operation: job.operation,
      status: jobStatus,
      origin: TRANSITION_ORIGINS.AGENT_RESULT,
    });
    if (classification.alertWorthy) {
      await recordOutboxEvent({
        client,
        workspaceId: agent.workspaceId,
        eventType: OUTBOX_EVENT_TYPES.RENEWAL_ALERT_REQUESTED,
        dedupeKey: String(job.id),
        payload: {
          jobId: String(job.id),
          operation: job.operation,
          jobStatus,
          origin: TRANSITION_ORIGINS.AGENT_RESULT,
          classificationReason: classification.reason,
          priority: classification.priority || null,
          errorCode: errorCode || null,
          subjectType: job.subject_type || null,
          subjectId: job.subject_id ? String(job.subject_id) : null,
        },
      });
    } else if (log?.debug) {
      log.debug("certops-renewal-alert-not-queued", {
        jobId: String(job.id),
        reason: classification.reason,
      });
    }

    if (receipt) await recordStoreOutboxReceipt({ ...receipt, duplicate: false });
    return {
      ok: true,
      jobId: String(row.id),
      status: row.status,
      errorCode: row.error_code || null,
      completedAt: dateToIso(row.completed_at),
    };
  });
}

// --- Evidence ownership (7.4) ---

/**
 * Evidence appends are workspace-scoped writes coming from a machine
 * credential, so they must be bound to a claim: the reporting agent must be
 * the agent that claimed the job (claimed_by_agent_id survives completion,
 * so post-result evidence from the same agent stays valid).
 *
 * Agent ownership alone is not enough for evidence that reconciliation will
 * trust. The same agent can legitimately hold the same job across more than one
 * attempt, so it must also prove WHICH attempt the evidence describes, or
 * evidence from a superseded attempt could be used to promote a certificate.
 * claimId is that proof: issued at dispatch, already carried in the protocol.
 * The server records the validated claim id together with its own attempt_count
 * rather than trusting any agent-supplied counter.
 *
 * Returns { claimId, attemptCount } for persistence. Throws
 * CERTOPS_AGENT_JOB_NOT_FOUND / CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH.
 */
async function assertEvidenceClaimOwnership({
  dbPool = pool,
  agent,
  jobId,
  claimId = null,
  allowTerminalStoreReplay = false,
  includeOutboxScope = false,
} = {}) {
  const result = await dbPool.query(
    `SELECT claimed_by_agent_id, claim_id, attempt_count, operation, payload, status, completed_at,
            mode, enrollment_id,
            (lease_expires_at > clock_timestamp()) AS lease_live
       FROM certificate_jobs
      WHERE id = $1
        AND workspace_id = $2
      FOR UPDATE
      LIMIT 1`,
    [jobId, agent.workspaceId],
  );
  const row = result.rows[0];
  if (!row) {
    throw serviceError(
      "Certificate job not found",
      CERTOPS_AGENT_JOB_NOT_FOUND,
    );
  }
  if (String(row.claimed_by_agent_id || "") !== String(agent.id)) {
    throw serviceError(
      "Evidence does not match the claim for this job",
      CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
    );
  }
  if (claimId != null && String(claimId) !== String(row.claim_id || "")) {
    throw serviceError(
      "Evidence claim does not match the current claim for this job",
      CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
    );
  }
  const outboxStep = getAdcsStoreOutboxEvidenceStep(row);
  const outboxScope = includeOutboxScope && outboxStep ? { adcsStoreOutboxEvidenceStep: outboxStep } : {};
  if (row.payload?.target?.type === "windows-cert-store") {
    if (!claimId || !row.claim_id) {
      throw serviceError("Store installation evidence requires the current claim", CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH);
    }
    if (allowTerminalStoreReplay === true && row.status === "succeeded" && row.completed_at) {
      return { claimId: row.claim_id, attemptCount: row.attempt_count, terminalReplayOnly: true,
        ...(outboxStep === "adcs-proof-only" && { adcsProofOnly: true }), ...outboxScope };
    }
    if (!["claimed", "running"].includes(row.status) || row.lease_live !== true) {
      throw serviceError("Store installation claim has expired", CERTOPS_AGENT_LEASE_INVALID);
    }
  }
  return {
    claimId: row.claim_id || null,
    attemptCount: Number.isSafeInteger(row.attempt_count)
      ? row.attempt_count
      : null,
    ...outboxScope,
  };
}

module.exports = {
  CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH,
  CERTOPS_AGENT_COMPATIBILITY_BLOCKED,
  CERTOPS_AGENT_DEPLOY_CERT_UNAVAILABLE,
  CERTOPS_AGENT_JOB_NOT_FOUND,
  CERTOPS_AGENT_LEASE_INVALID,
  CERTOPS_AGENT_CERTIFICATE_REVOKED,
  CERTOPS_AGENT_MESSAGE_INVALID,
  CERTOPS_AGENT_REGISTRATION_CONFLICT,
  CERTOPS_AGENT_REGISTRATION_UNAUTHORIZED,
  CERTOPS_AGENT_RESULT_NONCE_REJECTED,
  CERTOPS_AGENT_RESULT_STATUS_INVALID,
  CERTOPS_AGENT_RETIRED,
  CERTOPS_AGENT_SEQUENCE_REGRESSION,
  DEFAULT_JOB_LEASE_SECONDS,
  assertEvidenceClaimOwnership,
  claimJobs,
  enforceAgentSequence,
  ingestResult,
  jobLeaseSeconds,
  recordHeartbeat,
  registerAgent,
  renewJobLease,
  resolveDeployPublicCertificate,
  _test: {
    logStreamPolicy,
    DEFAULT_REGISTRATION_REPLAY_TTL_MS,
    FALLBACK_ORPHANED_RECONCILIATION_REASON,
    REGISTRATION_REPLAY_TTL_MS,
    RESULT_STATUS_TO_JOB_STATUS,
    RENEWAL_ALERTING_OPERATIONS,
    boundReconciliationReason,
    dateToIso,
    envelopeSequence,
    evaluateAgentJobEligibility,
    findRegistrationReplay,
    loadReconciliationEvidence,
    preserveRecoveredIssuanceIdentity,
    normalizeStringList,
    parseReconciliationFromErrorMessage,
    reconcileProvisionedCertificate,
    refreshRenewedCertificateEvidence,
    registrationReplayResponse,
    registrationReplayTtlMs,
    safeParseJson,
    serviceError,
    wireActionForOperation,
    ADCS_ENROLL_CAPABILITY,
    EVIDENCE_CLAIM_BINDING_CAPABILITY,
    TRUST_ANCHOR_DEPLOY_CAPABILITY,
    SIGNED_PAYLOAD_B64_CAPABILITY,
    hasFreshCapability,
    withTransaction,
  },
};
