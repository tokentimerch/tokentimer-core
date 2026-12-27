"use strict";

/**
 * What a workspace viewer reads from CertOps records.
 *
 * A viewer follows certificates, jobs and their results. Where a certificate
 * is installed and what works on it (agent and server names, paths, stores,
 * bindings, commands, clusters) starts at workspace manager, like the renewal
 * profile routes.
 *
 * Job payloads, results, log entries and evidence have no fixed shape, so only
 * the fields listed here pass: a field added later stays hidden from viewers
 * until someone lists it. Audit rows cover many actions, so there the known
 * location fields are removed instead.
 *
 * A record that lost a value carries `topologyRedacted`, because null alone
 * reads as "never recorded". Functions return copies. Stored rows and signed
 * payloads keep every field.
 */

const { hasAtLeastRole } = require("../rbac");
const { pendingWording } = require("../operator/readProjections");

// A number, a flag or one short word: enough for a state, a code or an id, too
// narrow for a sentence, a path, an address or a dotted host name.
const CODE = Symbol("code");
// A public certificate fact or a server-written value, kept as is.
const FACT = Symbol("fact");
const CODE_PATTERN = /^[A-Za-z0-9_+:-]{1,128}$/;

const CERTIFICATE_FACTS = Object.freeze({
  commonName: FACT,
  dnsNames: FACT,
  sans: FACT,
  subjectAltNames: FACT,
  subject: FACT,
  issuer: FACT,
  serialNumber: FACT,
  fingerprintSha256: FACT,
  certificatePemSha256: FACT,
  issuedAt: FACT,
  expiresAt: FACT,
  notBefore: FACT,
  notAfter: FACT,
  validFrom: FACT,
  validTo: FACT,
});

const PAYLOAD_FIELDS = Object.freeze({
  ...CERTIFICATE_FACTS,
  action: CODE,
  mode: CODE,
  schemaVersion: FACT,
  certificateId: CODE,
  tokenId: CODE,
  issuerKind: CODE,
  acmeKind: FACT,
  requestedAt: FACT,
  keyMode: CODE,
  keyRotation: CODE,
  keyAlgorithm: CODE,
  keySize: CODE,
  target: { type: CODE, fingerprintSha256: FACT, managedCertificateId: CODE, certificateInstanceId: CODE },
  deploymentTargets: { type: CODE },
  enrollment: { enrollmentId: CODE, attempt: CODE, terminalState: CODE },
  // The exact certificate and why, without the agent, the ACME account and the
  // address of the CA.
  issuerRevocation: { certificateSha256: CODE, issuerSha256: CODE, reason: CODE },
});

const METADATA_FIELDS = Object.freeze({
  ...CERTIFICATE_FACTS,
  // Progress and outcome.
  action: CODE,
  operation: CODE,
  attempt: CODE,
  attemptCount: CODE,
  maxAttempts: CODE,
  backoffMs: CODE,
  sweep: CODE,
  outcome: CODE,
  status: CODE,
  previousStatus: CODE,
  // Progress labels are supplied by the executor. Only show known values.
  stage: new Set([
    "addstore", "delkey", "delstore", "deploy", "keygen", "reload", "repairstore",
    "validate", "verify", "write",
  ]),
  step: new Set([
    "acme", "acme-store-receipt", "adcs-decision6", "adcs-proof-only", "adcs-safety",
    "adcs.expected-identity", "cng-accept", "cng-mirror", "deploy", "iis-bind",
    "multi-target", "pre-deploy-validate", "preflight", "reload", "rollback",
    "store-verify", "verify", "windows-store-iis-consumer",
  ]),
  code: CODE,
  exitCode: CODE,
  errorCode: CODE,
  rejectionReason: CODE,
  failureCategory: CODE,
  reconciliationReason: CODE,
  reconciliationJobId: CODE,
  needsOperatorReconciliation: CODE,
  dryRun: CODE,
  jobMode: CODE,
  mutationAttempted: CODE,
  mutationPerformed: CODE,
  rolledBack: CODE,
  restored: CODE,
  keyRotated: CODE,
  keyPresent: CODE,
  keyPossessionVerified: CODE,
  observedFingerprintBefore: CODE,
  observedFingerprintAfter: CODE,
  jobStatusTransitionApplied: CODE,
  jobStatusTransitionIgnored: CODE,
  jobStatusTransitionIgnoredReason: CODE,
  // Approval and alerting.
  approvalAuthority: CODE,
  approvedByUserId: CODE,
  rejectedByUserId: CODE,
  payloadHash: CODE,
  canonicalIntentHash: CODE,
  staleApprovedPayloadHash: CODE,
  currentPayloadHash: CODE,
  renewalAlert: CODE,
  groups: { id: CODE, name: FACT },
  channels: CODE,
  // Observed revocation, without its free-text detail.
  observedRevocationVerdict: CODE,
  observedRevocationState: CODE,
  observedRevocationReason: CODE,
  observedRevocationCheckedAt: FACT,
  observedRevocationValidUntil: FACT,
  revocationVerdict: CODE,
  revocationCheck: CODE,
  // Revocation at the CA.
  issuerRevocationSubmissionOutcome: CODE,
  observationId: CODE,
  sourceJobId: CODE,
  checkedAt: FACT,
  // Secret-redaction markers added before storage.
  redaction: { applied: CODE, count: CODE },
  redactionApplied: CODE,
  redactionCount: CODE,
  redacted: CODE,
  artifactRefs: { type: CODE, sha256: CODE },
});

// Location fields of CertOps audit metadata, at any depth.
const AUDIT_LOCATION_FIELDS = new Set([
  "agentId",
  "agentName",
  "binding",
  "bindingAddress",
  "boundAddress",
  "caConfig",
  "caEndpoint",
  "certPath",
  "certificateName",
  "clusterId",
  "commandRef",
  "declaredCommandProfileNames",
  "declaredTargetSelectors",
  "deployedCertPath",
  "deploymentReference",
  "detail",
  "dnsProvider",
  "dnsZone",
  "errorMessage",
  "filePath",
  "host",
  "hostname",
  "issuerRef",
  "keyLocality",
  "keyPath",
  "keyReference",
  "materialStoreRef",
  "namespace",
  "port",
  "previousBindingAddress",
  "reference",
  "secretName",
  "site",
  "sniHost",
  "sourceRef",
  "store",
  "targetHost",
  "windowsBindingPort",
  "windowsBindingSite",
  "windowsBindingSniHost",
  "windowsStore",
]);
// The same details under a longer name, such as `requestClusterId`.
const AUDIT_LOCATION_SUFFIX = /(?:ClusterId|CaConfigs?)$/;

function isAuditLocation(key) {
  return AUDIT_LOCATION_FIELDS.has(key) || AUDIT_LOCATION_SUFFIX.test(key);
}

// Agents write this sentence when they report no text of their own.
const AGENT_RESULT_MESSAGE = /^Agent reported result: [a-z_]+$/;

function isObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isRecorded(value) {
  if (value === null || value === undefined || value === "") return false;
  return typeof value !== "object" || Object.keys(value).length > 0;
}

/** Records whether anything was really hidden, so the marker stays truthful. */
function createHider() {
  let hidden = false;
  return {
    hide(value) {
      if (isRecorded(value)) hidden = true;
      return null;
    },
    mark(record) {
      return hidden ? { ...record, topologyRedacted: true } : record;
    },
  };
}

function isScalar(value, rule) {
  if (value === null || ["number", "boolean"].includes(typeof value)) return true;
  return typeof value === "string" && (rule === FACT || CODE_PATTERN.test(value));
}

/** Copies the listed fields of a free-form object. Anything else is hidden. */
function pick(value, fields, hider) {
  const kept = {};
  if (!isObject(value)) return kept;
  for (const [key, entry] of Object.entries(value)) {
    const rule = Object.hasOwn(fields, key) ? fields[key] : null;
    const list = Array.isArray(entry) ? entry : [entry];
    if (rule instanceof Set) {
      if (rule.has(entry)) kept[key] = entry;
      else hider.hide(entry);
    } else if (rule === CODE || rule === FACT) {
      const allowed = list.filter((item) => isScalar(item, rule));
      if (allowed.length < list.length) hider.hide(entry);
      if (Array.isArray(entry)) kept[key] = allowed;
      else if (allowed.length === 1) kept[key] = entry;
    } else if (rule && list.every(isObject)) {
      const nested = list.map((item) => pick(item, rule, hider));
      kept[key] = Array.isArray(entry) ? nested : nested[0];
    } else {
      hider.hide(entry);
    }
  }
  return kept;
}

function hideRevocationDetail(result, hider) {
  if (!result) return result;
  return {
    ...result,
    detail: hider.hide(result.detail),
    ...(result.lastVerified
      ? { lastVerified: { ...result.lastVerified, detail: hider.hide(result.lastVerified.detail) } }
      : {}),
  };
}

/** Fields that the certificate and the identity routes both add to a record. */
function hideRenewalAgents(record, hider) {
  const next = { ...record };
  if (record.observedRevocation) {
    next.observedRevocation = hideRevocationDetail(record.observedRevocation, hider);
  }
  // This is the only summary with a stored name: it quotes the deployment target.
  if (/"/.test(record.renewalPathSummary || "")) {
    hider.hide(record.renewalPathSummary);
    next.renewalPathSummary = "No registered agent currently declares support for this certificate's deployment target.";
  }
  if (Array.isArray(record.dependencies)) {
    next.dependencies = record.dependencies.map((agent) => ({
      ...agent,
      agentId: hider.hide(agent.agentId),
      agentName: hider.hide(agent.agentName),
      hostname: hider.hide(agent.hostname),
    }));
  }
  return next;
}

function certificateForViewer(certificate) {
  if (!certificate) return certificate;
  const hider = createHider();
  hider.hide(certificate.deployedCertPath);
  return hider.mark({
    ...hideRenewalAgents(certificate, hider),
    deployedCertPath: undefined,
    sourceRef: hider.hide(certificate.sourceRef),
    keyReference: hider.hide(certificate.keyReference),
  });
}

// A retained snapshot can still carry a discovery label after a later
// observation supplied a public name. Leave the underlying history intact.
function identitySnapshotForViewer(identity, hider) {
  const snapshot = identity.certificateSnapshot;
  if (!snapshot?.commonName || !identity.commonName || snapshot.commonName === identity.commonName ||
      !snapshot.fingerprintSha256 || snapshot.fingerprintSha256 !== identity.fingerprintSha256 ||
      snapshot.subjectAltNames?.length || /(?:^|\n|,\s*)CN\s*=/i.test(snapshot.subject || "")) {
    return snapshot;
  }
  const fromDiscovery = [...identity.sources, ...identity.locations].some((item) =>
    (item.source === "agent_filesystem" || item.source === "agent_windows") &&
    item.targetHostname === snapshot.commonName);
  if (!fromDiscovery) return snapshot;
  hider.hide(snapshot.commonName);
  return { ...snapshot, commonName: identity.commonName };
}

function identityForViewer(identity) {
  const hider = createHider();
  const source = (item) => {
    hider.hide(item.sourceRef);
    hider.hide(item.targetHostname);
    return { ...item, sourceRef: undefined, targetHostname: undefined };
  };
  const location = (item) => {
    hider.hide(item.deploymentReference);
    return { ...source(item), deploymentReference: undefined };
  };
  hider.hide(identity.keyReference);
  return hider.mark({
    ...hideRenewalAgents(identity, hider),
    ...(identity.certificateSnapshot
      ? { certificateSnapshot: identitySnapshotForViewer(identity, hider) }
      : {}),
    keyReference: undefined,
    sources: identity.sources.map(source),
    restartableSources: (identity.restartableSources || []).map(source),
    locations: identity.locations.map((item) => ({
      ...location(item),
      previousObservations: (item.previousObservations || []).map(location),
    })),
  });
}

function instanceForViewer(instance) {
  const hider = createHider();
  const reference = instance.deploymentReference || instance.target?.deploymentReference;
  return hider.mark({
    ...instance,
    sourceRef: hider.hide(instance.sourceRef),
    responsibleAgentId: hider.hide(instance.responsibleAgentId),
    deploymentReference: hider.hide(instance.deploymentReference),
    // Older rows show their kind only through the reference that is hidden here.
    locationKind: instance.locationKind ||
      (/^file:\/\//i.test(reference || "") ? "filesystem" : null),
    ...(instance.observedRevocation
      ? { observedRevocation: hideRevocationDetail(instance.observedRevocation, hider) }
      : {}),
    ...(instance.target
      ? {
          target: {
            ...instance.target,
            name: hider.hide(instance.target.name),
            hostname: hider.hide(instance.target.hostname),
            deploymentReference: hider.hide(instance.target.deploymentReference),
          },
        }
      : {}),
    ...(instance.agent
      ? {
          agent: {
            ...instance.agent,
            agentId: hider.hide(instance.agent.agentId),
            name: hider.hide(instance.agent.name),
            hostname: hider.hide(instance.agent.hostname),
          },
        }
      : {}),
  });
}

function targetForViewer(target) {
  const hider = createHider();
  return hider.mark({
    ...target,
    name: hider.hide(target.name),
    sourceRef: hider.hide(target.sourceRef),
    hostname: hider.hide(target.hostname),
    url: hider.hide(target.url),
    deploymentReference: hider.hide(target.deploymentReference),
    responsibleAgentId: hider.hide(target.responsibleAgentId),
  });
}

/** The CA address can name an internal server. The number of deployments stays. */
function issuerRevocationForViewer(view) {
  const hider = createHider();
  const { certificate, deployments } = view;
  hider.hide(deployments.items);
  return hider.mark({
    ...view,
    certificate: certificate && {
      ...certificate,
      directoryOrigin: hider.hide(certificate.directoryOrigin),
      agentName: hider.hide(certificate.agentName),
    },
    deployments: { ...deployments, items: [] },
    requests: view.requests.map((request) => ({
      ...request,
      confirmation: {
        ...request.confirmation,
        lastObservation: hideRevocationDetail(request.confirmation.lastObservation, hider),
      },
    })),
  });
}

/** Accepts a job list item or a full job. The error code always stays. */
function jobForViewer(job) {
  if (!job) return job;
  const hider = createHider();
  const next = { ...job, errorMessage: hider.hide(job.errorMessage) };
  if (job.pendingReason) {
    next.pendingReason = {
      code: job.pendingReason.code,
      message: pendingWording(job.pendingReason.code),
    };
  }
  if ("payload" in job) next.payload = pick(job.payload, PAYLOAD_FIELDS, hider);
  if ("resultMetadata" in job) {
    next.resultMetadata = pick(job.resultMetadata, METADATA_FIELDS, hider);
  }
  if ("claimedByControllerClusterId" in job) {
    next.claimedByControllerClusterId = hider.hide(job.claimedByControllerClusterId);
  }
  return hider.mark(next);
}

function metadataForViewer(metadata, hider) {
  return hider.mark(pick(metadata, METADATA_FIELDS, hider));
}

/** People's own messages stay. An agent's or executor's free text does not. */
function jobLogEntryForViewer(entry) {
  const hider = createHider();
  const byAgent = Boolean(entry.metadata?.agentId) &&
    !AGENT_RESULT_MESSAGE.test(entry.message || "");
  const message = entry.createdByApiTokenId || byAgent
    ? hider.hide(entry.message)
    : entry.message;
  return { ...entry, message, metadata: metadataForViewer(entry.metadata, hider) };
}

function evidenceForViewer(item) {
  return { ...item, metadata: metadataForViewer(item.metadata, createHider()) };
}

/**
 * Removes location fields from the metadata of one audit row. Returns the same
 * object when there was nothing to remove.
 */
function auditMetadataForViewer(metadata, extraFields = []) {
  if (!isObject(metadata)) return metadata;
  let removed = false;
  const clean = (value, top) => {
    if (Array.isArray(value)) return value.map((item) => clean(item, false));
    if (!isObject(value)) return value;
    return Object.fromEntries(Object.entries(value).flatMap(([key, entry]) => {
      if (isAuditLocation(key) || (top && extraFields.includes(key))) {
        removed = true;
        return [];
      }
      return [[key, clean(entry, false)]];
    }));
  };
  const kept = clean(metadata, true);
  return removed ? { ...kept, topologyRedacted: true } : metadata;
}

function canReadTopology(req) {
  return req.isWorkerCall === true || hasAtLeastRole(req.authz?.workspaceRole, "workspace_manager");
}

/** Applies a viewer projection to one record or a list, for viewers only. */
function forRole(req, value, project) {
  if (canReadTopology(req)) return value;
  return Array.isArray(value) ? value.map((item) => project(item)) : project(value);
}

module.exports = {
  auditMetadataForViewer,
  canReadTopology,
  certificateForViewer,
  evidenceForViewer,
  forRole,
  identityForViewer,
  instanceForViewer,
  issuerRevocationForViewer,
  jobForViewer,
  jobLogEntryForViewer,
  targetForViewer,
};
