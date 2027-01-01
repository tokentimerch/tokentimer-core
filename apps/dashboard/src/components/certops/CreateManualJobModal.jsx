import { useEffect, useRef, useState } from 'react';
import {
  Alert,
  AlertDescription,
  AlertIcon,
  AlertTitle,
  Button,
  ButtonGroup,
  Checkbox,
  Code,
  FormControl,
  FormHelperText,
  FormLabel,
  HStack,
  Input,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
  Select,
  SimpleGrid,
  Text,
  Textarea,
  VStack,
} from '@chakra-ui/react';
import {
  DashboardModalDescription,
  DashboardModalFrame,
  DashboardModalTitle,
  useDashboardModalProps,
} from '../DashboardModalFrame.jsx';
import { useDashboardThemeColors } from '../../hooks/useDashboardTheme';
import {
  CERTOPS_SUBJECT_TYPES,
  canIssueAcmeToWindowsStore,
  createJob,
} from './certopsJobsApi.js';
import AcmeStoreIssueDialog from './AcmeStoreIssueDialog.jsx';
import AcmeValidationFields from './AcmeValidationFields.jsx';
import {
  DNS_01,
  EMPTY_VALIDATION,
  HTTP_01,
  WEBROOT_NOT_DECLARED,
  hasWildcardConflict,
  isValidationComplete,
  lacksWebroot,
  validationPayload,
} from './acmeChallenge.js';
import {
  createControllerProvisionIntent,
  getCertificate,
  listCertificates,
  listCertificateTargets,
  listWorkspaceCertificateInstances,
} from './certopsApi.js';
import {
  getRenewalProfile,
  iisRenewalDestination,
} from './certopsRenewalApi.js';
import { RenewalTargetSummary } from './JobApprovalScope.jsx';
import {
  jobOperationLabel,
  subjectTypeLabel,
  truncateId,
} from './certopsJobsFormat';
import { useCertOpsAgents } from './useCertOpsAgents.js';
import AgentShellConsole from './AgentShellConsole.jsx';
import { useCertOpsControllerClusters } from './useCertOpsControllerClusters.js';
import {
  useCertOpsIsWorkspaceAdmin,
  useCertOpsWorkspaceKillSwitch,
} from './useCertOps.js';
import { useWorkspace } from '../../utils/WorkspaceContext.jsx';
import { showError, showSuccess } from '../../utils/toast.js';

/**
 * Client-side idempotency key for a job submission. `crypto.randomUUID`
 * is used when available. The fallback also supports HTTP installations
 * where the browser only exposes `crypto.getRandomValues`.
 */
function generateIdempotencyKey(prefix = 'trust') {
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.randomUUID === 'function'
  ) {
    return crypto.randomUUID();
  }
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.getRandomValues === 'function'
  ) {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    const hex = Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(
      ''
    );
    return `${prefix}-${hex}`;
  }
  throw new Error('Secure random is unavailable');
}

// Installation transitionStates that still represent a live reference; a
// 'removed' row has nothing left to revoke, so it is excluded from the
// revoke-trust owner picker (distribute's "existing owner" list still
// includes it, since re-distributing to a previously-removed owner is
// exactly re-establishing that reference).
const LIVE_INSTALLATION_STATES = new Set([
  'pending_install',
  'installed',
  'pending_remove',
]);

const SUBJECT_ID_MAX_LENGTH = 128;
const MANUAL_JOB_SUBJECT_SUGGESTIONS_LIST_ID =
  'certops-manual-job-subject-suggestions';

// Manual jobs are an exception path for driving certificate operations
// (renew/deploy/reload/revoke); "token" is declared in the shared
// CERTOPS_SUBJECT_TYPES enum for future use but nothing in the job/executor
// pipeline acts on it today (see apps/api/services/certops/jobs.js), so it's
// hidden here to avoid implying it triggers real automation. The remaining
// non-certificate types (domain, endpoint, external) stay available for
// manual audit trail jobs even though they're free text.
const MANUAL_JOB_SUBJECT_TYPES = CERTOPS_SUBJECT_TYPES.filter(
  type => type !== 'token'
);

// Operations a person can create from this form. The others exist, but
// another service creates them and this form cannot supply their payload:
// continue-enrollment and adcs-preflight (enrollment scheduler and issuer
// check), protocol_smoke (diagnostic bootstrap), distribute-trust and
// revoke-trust (the trust-anchor panel, which pins subject type trust_anchor).
const MANUAL_FORM_OPERATIONS = [
  'issue',
  'renew',
  'deploy',
  'reload',
  'revoke',
  'noop',
];

// trust_anchor is valid only for distribute-trust and revoke-trust.
const MANUAL_FORM_SUBJECT_TYPES = MANUAL_JOB_SUBJECT_TYPES.filter(
  type => type !== 'trust_anchor'
);

const MANAGED_CERTIFICATE_ID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const ADCS_RENEW_REFUSAL =
  'This certificate uses an AD CS renewal profile. Create job cannot renew it. Open Renewals. The renewal sweep creates the enrollment from that profile.';

const ADCS_RENEW_LOOKUP_REFUSAL =
  'This form could not confirm the renewal profile, so it will not submit a renew. Retry, or open Renewals if this certificate uses AD CS.';

// Per-subject-type hint for the free-text Subject ID input; shown for every
// subject type, whether or not a live suggestion list is available below.
const SUBJECT_ID_PLACEHOLDERS = {
  managed_certificate: 'e.g. a managed certificate ID',
  certificate_instance: 'e.g. a certificate instance ID',
  certificate_target: 'e.g. a certificate target ID',
  domain: 'e.g. example.com',
  endpoint: 'e.g. https://example.com or host:port',
  external: 'e.g. a reference from an external system',
};
const DEFAULT_SUBJECT_ID_PLACEHOLDER = 'e.g. a managed certificate ID';

// Subject types that are always free-text/manual references (a human typed
// them in, or they came from an external system): a job against one of
// these can never be claimed by an agent (agents only match against
// declared target selectors, which are certificate/instance/target-backed),
// so pinning an agent to them would be misleading and is hidden.
const MANUAL_ONLY_SUBJECT_TYPES = ['domain', 'endpoint', 'external'];

// Mirrors SUBJECT_REQUIRED_OPERATIONS in
// apps/api/services/certops/jobs.js: these operations act on an existing
// entity, so the API rejects them without a subjectType/subjectId pair.
// "issue" forbids a subject (nothing exists yet) and "noop" stays optional.
const SUBJECT_REQUIRED_OPERATIONS = new Set([
  'renew',
  'deploy',
  'reload',
  'revoke',
]);

// "Issue" via a controller hands a strict public desired state to a
// cert-manager controller instead of an agent (see
// apps/api/services/certops/controllerProvisioning.js); this is a distinct
// executor from the ACME/DNS-01 agent path below, with its own fields and
// its own API route (createControllerProvisionIntent), not the job payload.
const JOB_EXECUTORS = [
  { value: 'agent', label: 'Agent' },
  { value: 'controller', label: 'Controller (cluster)' },
];

// Mirrors the CertOpsProvisionIntentRequest.issuerRef.kind enum in
// openapi.yaml.
const CONTROLLER_ISSUER_KINDS = ['ClusterIssuer', 'Issuer'];
const DEFAULT_CONTROLLER_ISSUER_GROUP = 'cert-manager.io';

// Shown as the JSON textarea's placeholder for both "issue" (where these
// keys are required) and deploy/reload/revoke/noop (where they're optional
// but this is still the shape a deploy/reload job reads), so switching to
// JSON mode never loses the example that guided the structured fields.
// renew gets its own, much smaller placeholder below: its payload only
// accepts `reason`.
const PAYLOAD_JSON_EXAMPLE = `{
  "target": { "type": "domain", "reference": "example.com" },
  "sans": ["example.com"],
  "commandRef": "certbot-csr",
  "caEndpoint": "https://acme-v02.api.letsencrypt.org/directory",
  "dnsZone": "example.com",
  "dnsProvider": "cloudflare",
  "certPath": "/etc/ssl/example/example.com.pem"
}`;

const RENEW_PAYLOAD_JSON_EXAMPLE = `{
  "reason": "manual renewal requested by ops"
}`;

// Only subject types backed by an existing, workspace-scoped list endpoint
// get live suggestions; the rest (domain, endpoint, external) stay a plain
// text input by design, since they're free-form references.
const SUBJECT_ID_SUGGESTION_LOADERS = {
  managed_certificate: async (workspaceId, { signal } = {}) => {
    const data = await listCertificates(workspaceId, { limit: 100, signal });
    const items = Array.isArray(data?.items) ? data.items : [];
    return items.map(cert => ({
      id: cert.id,
      label: cert.commonName
        ? `${cert.commonName} (${truncateId(cert.id)})`
        : cert.id,
    }));
  },
  certificate_target: async (workspaceId, { signal } = {}) => {
    const data = await listCertificateTargets(workspaceId, {
      limit: 100,
      signal,
    });
    const items = Array.isArray(data?.items) ? data.items : [];
    return items.map(target => ({
      id: target.id,
      label: target.name
        ? `${target.name} (${truncateId(target.id)})`
        : target.id,
    }));
  },
  certificate_instance: async (workspaceId, { signal } = {}) => {
    const data = await listWorkspaceCertificateInstances(workspaceId, {
      limit: 100,
      signal,
    });
    const items = Array.isArray(data?.items) ? data.items : [];
    return items.map(instance => ({
      id: instance.id,
      label: instance.observedSubject
        ? `${instance.observedSubject} (${truncateId(instance.id)})`
        : instance.id,
    }));
  },
};

/**
 * Agent selector label: `name` (an operator-chosen label set at install
 * time, see the agent-configuration doc) when present, otherwise
 * `hostname`. Always appends the full, untruncated `agentId` in
 * parentheses: multiple agents can run on the same host (e.g. one per
 * environment or one per certificate domain) and share the same
 * name/hostname, and the part of a default `candidate-<hostname>-<pid>` id
 * that actually disambiguates them is the pid at the *end*, not the start,
 * so this deliberately does not truncate it the way short-id displays
 * elsewhere in the app do (a native <select>'s options aren't clipped the
 * way a table cell is, so there's no layout reason to shorten it).
 */
function agentSelectLabel(agent) {
  const id = agent?.agentId || agent?.id || '';
  const primary = agent?.name || agent?.hostname || id || 'Unnamed agent';
  const idSuffix = primary === id || !id ? '' : ` (${id})`;
  const offlineSuffix = agent?.status === 'offline' ? ' (offline)' : '';
  return `${primary}${idSuffix}${offlineSuffix}`;
}

// HTTP-01 is served from a Linux webroot, so a Windows agent cannot take it.
const HTTP01_NEEDS_LINUX =
  'HTTP-01 needs a Linux agent. This agent runs on Windows, so it cannot take this job.';
function isWindowsForHttp01(agent) {
  return agent?.platform === 'win32';
}

/**
 * True when `agent` didn't declare `operation` on its last successful
 * claim. Not proof of misconfiguration - a brand-new agent that hasn't
 * polled yet reads the same as a permanently observe-only one. Callers
 * must show this as an advisory warning, never a hard block.
 */
function agentMissingDeclaredCapability(agent, operation) {
  if (!agent) return false;
  const declared = Array.isArray(agent.supportedOperations)
    ? agent.supportedOperations
    : [];
  return !declared.includes(operation);
}

function createJobErrorMessage(err) {
  const code = err?.response?.data?.code;
  const status = err?.response?.status;
  if (status === 403 || code === 'INSUFFICIENT_ROLE') {
    return 'You need workspace manager permission to create a job. Trust-anchor operations need workspace admin.';
  }
  if (code === 'PRIVATE_KEY_MATERIAL_REJECTED') {
    return 'Private key or secret material is not accepted in job fields.';
  }
  if (code === 'CERTOPS_JOB_IDEMPOTENCY_CONFLICT') {
    return 'This idempotency key was already used with different job details.';
  }
  if (code === 'CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT') {
    return 'This idempotency key was already used with a different trust-anchor job. Retry to generate a new one.';
  }
  if (code === 'CERTOPS_TRUST_ANCHOR_NOT_ACTIVE') {
    return 'This trust anchor was retired and can no longer be distributed.';
  }
  if (code === 'CERTOPS_TARGET_AGENT_INVALID') {
    return 'The selected agent id is not well-formed.';
  }
  if (code === 'CERTOPS_TARGET_AGENT_NOT_FOUND') {
    return 'That agent was not found in this workspace. It may have been retired.';
  }
  if (code === 'CERTOPS_TRUST_ANCHOR_INVALID') {
    return (
      err?.response?.data?.error || 'This trust-anchor job request is invalid.'
    );
  }
  // Job validation codes: the API returns the service's field-specific
  // message. Prefer that over a generic toast so the operator knows what to fix.
  if (
    code === 'CERTOPS_JOB_INVALID' ||
    code === 'CERTOPS_JOB_OPERATION_INVALID' ||
    code === 'CERTOPS_JOB_METADATA_INVALID' ||
    code === 'CERTOPS_JOB_EXECUTION_FIELD_INVALID' ||
    code === 'CERTOPS_JOB_EXECUTION_FIELD_REQUIRED' ||
    code === 'CERTOPS_JOB_SOURCE_INVALID' ||
    code === 'CERTOPS_JOB_STATUS_INVALID'
  ) {
    return (
      err?.response?.data?.error ||
      'This job request is invalid. Check the operation, subject, and payload fields.'
    );
  }
  if (code === 'CERTOPS_CONTROLLER_PROVISIONING_TERMINAL_IDENTITY') {
    return 'This certificate/secret name was already retired in this namespace and cannot be reactivated by provisioning. Choose a different certificate or secret name.';
  }
  if (code === 'CERTOPS_CONTROLLER_PROVISIONING_INVALID') {
    return 'This provisioning request is invalid. Check the cluster, namespace, certificate/secret names, issuer reference, and DNS names.';
  }
  if (code === 'CERTOPS_WORKSPACE_PAUSED') {
    return 'Certificate operations are paused for this workspace, so no new job can be created.';
  }
  return err?.response?.data?.error || err?.message || 'Could not create job.';
}

const BLOCKING_RENEWAL_MESSAGES = new Map([
  [
    'CERTOPS_RENEWAL_ALREADY_IN_PROGRESS',
    'A renewal is already in progress for this certificate. Review that job before starting another renewal.',
  ],
  [
    'CERTOPS_PUBLICATION_UNRESOLVED',
    'Resolve the previous publication before requesting another renewal.',
  ],
]);

/**
 * Manual job creation modal: the exception path for creating
 * a CertOps job before the certops-scheduler exists. Always posts with
 * source "api"; the server never accepts a client-supplied source.
 *
 * `trustOp` puts the modal in its narrower trust-anchor mode: opened from
 * TrustAnchorsPanel with the anchor and operation already chosen, so this
 * modal never needs its own anchor picker. Shape:
 * `{ anchorId, anchorName, anchorFingerprint, operation, installations }`,
 * where `installations` is the panel's already-fetched list for that
 * anchor (this modal never fetches its own).
 */
export default function CreateManualJobModal({
  isOpen,
  onClose,
  onCreated,
  renewalTarget,
  renewalUnavailable = false,
  trustOp,
  offerAcmeStoreIssue = false,
}) {
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    primaryButtonProps,
  } = useDashboardModalProps();
  const { dashboard } = useDashboardThemeColors();
  const { workspaceId } = useWorkspace();
  const { agents } = useCertOpsAgents();
  const { clusters: controllerClusters } = useCertOpsControllerClusters();
  const isWorkspaceAdmin = useCertOpsIsWorkspaceAdmin();
  const { certOpsRequireApprovalAlways, certOpsPaused, jobApprovalMode } =
    useCertOpsWorkspaceKillSwitch();
  const soloConfirmation =
    jobApprovalMode === 'solo_confirmation' &&
    certOpsRequireApprovalAlways === false;
  const isTrustOp = Boolean(trustOp?.anchorId);
  const isDistributeTrust = trustOp?.operation === 'distribute-trust';
  const [operation, setOperation] = useState(renewalTarget ? 'renew' : '');
  const [renewalConflict, setRenewalConflict] = useState(null);
  const [jobMode, setJobMode] = useState('real');
  const [executor, setExecutor] = useState('agent');
  const [subjectType, setSubjectType] = useState(
    renewalTarget ? 'managed_certificate' : ''
  );
  const [subjectId, setSubjectId] = useState(
    renewalTarget ? renewalTarget.id : ''
  );
  const [review, setReview] = useState(null);
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const renewalIntent = useRef(null);
  const [assignedAgentId, setAssignedAgentId] = useState(
    renewalTarget ? renewalTarget.deployedAgentId : ''
  );
  const [payloadMode, setPayloadMode] = useState('fields');
  const [payloadText, setPayloadText] = useState('');
  const [payloadError, setPayloadError] = useState('');
  const [fieldTarget, setFieldTarget] = useState('');
  const [fieldSans, setFieldSans] = useState('');
  const [fieldCommandRef, setFieldCommandRef] = useState('');
  const [fieldCaEndpoint, setFieldCaEndpoint] = useState('');
  const [fieldValidation, setFieldValidation] = useState(EMPTY_VALIDATION);
  const [fieldCertPath, setFieldCertPath] = useState('');
  const [fieldReason, setFieldReason] = useState('');
  const [requiresApproval, setRequiresApproval] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [createdJobId, setCreatedJobId] = useState(null);
  const [subjectSuggestions, setSubjectSuggestions] = useState([]);
  const [controllerClusterId, setControllerClusterId] = useState('');
  const [controllerNamespace, setControllerNamespace] = useState('');
  const [controllerCertificateName, setControllerCertificateName] =
    useState('');
  const [controllerSecretName, setControllerSecretName] = useState('');
  const [controllerIssuerKind, setControllerIssuerKind] = useState(
    CONTROLLER_ISSUER_KINDS[0]
  );
  const [controllerIssuerName, setControllerIssuerName] = useState('');
  const [controllerDnsNames, setControllerDnsNames] = useState('');
  // Trust-op-only state: irrelevant (and left at defaults) outside isTrustOp.
  const [trustAgentId, setTrustAgentId] = useState('');
  const [trustOwnerMode, setTrustOwnerMode] = useState('existing');
  const [trustExistingOwner, setTrustExistingOwner] = useState('');
  const [trustNewOwner, setTrustNewOwner] = useState('');
  const [trustInstallationId, setTrustInstallationId] = useState('');
  const [trustKeyEdited, setTrustKeyEdited] = useState(false);

  // "issue" has no existing subject to act on (ADR-0008): the control
  // plane creates the managed_certificate row itself, so passing
  // subjectType/subjectId is a validation error. idempotencyKey is
  // mandatory on issue because the request has a side effect beyond the
  // job (the new inventory row) and must not be duplicated by a retry.
  const isIssue = operation === 'issue';
  const isAcmeStoreIssue = operation === 'issue-windows-store';

  // A manual/bulk renew job's payload is validated against
  // RENEWAL_MANUAL_OVERRIDE_FIELDS in
  // apps/api/services/certops/renewalProfile.js, which today only allows
  // `reason`: every other execution field (target, sans, commandRef,
  // caEndpoint, dnsZone, dnsProvider, certPath) is resolved server-side
  // from the certificate's stored renewal profile, so offering them here
  // would just produce a 400 CERTOPS_RENEWAL_OVERRIDE_INVALID.
  const isRenew = operation === 'renew';

  // The controller executor is only offered for "issue": renew/deploy/
  // reload/revoke against a controller-provisioned certificate are not
  // exposed by the provisioning API today (CertOpsProvisionIntentRequest is
  // issue-only), so switching away from issue always falls back to agent.
  const isControllerIssue = isIssue && executor === 'controller';

  useEffect(() => {
    if (!isIssue && executor === 'controller') setExecutor('agent');
  }, [isIssue, executor]);

  // renew/deploy/reload/revoke always act on something that already
  // exists, so the API requires subjectType+subjectId for these (see
  // SUBJECT_REQUIRED_OPERATIONS in services/certops/jobs.js). noop is the
  // only other operation that stays optional, since it exists purely to
  // exercise the pipeline without a real target.
  const subjectRequiredForOperation =
    SUBJECT_REQUIRED_OPERATIONS.has(operation);

  // Only agents that can still be handed a job: a retired agent can never
  // claim anything, so pinning to one would silently strand the job.
  const assignableAgents = agents.filter(agent => agent.status !== 'retired');

  // Selected distribute-trust target agent; revoke's equivalent is derived
  // below once trustSelectedInstallation exists (see
  // trustCapabilityCheckAgent).
  const selectedTrustAgent = assignableAgents.find(
    agent => agent.id === trustAgentId
  );

  // domain/endpoint/external subjects are free-text references an agent
  // can never match against (see MANUAL_ONLY_SUBJECT_TYPES above), so the
  // pin-to-agent control would imply a capability that doesn't exist here.
  // A controller-executed issue has no agent at all: cluster-side
  // provisioning is picked up by whichever controller watches that
  // clusterId, not by pinning a fleet agent.
  const hidesAgentField =
    isControllerIssue ||
    (!isIssue && MANUAL_ONLY_SUBJECT_TYPES.includes(subjectType));

  // Clears a stale pin left over from a previous subjectType selection so a
  // hidden field can never silently submit a leftover assignedAgentId.
  useEffect(() => {
    if (hidesAgentField) setAssignedAgentId('');
  }, [hidesAgentField]);

  useEffect(() => {
    if (subjectType && !MANUAL_FORM_SUBJECT_TYPES.includes(subjectType)) {
      setSubjectType('');
      setSubjectId('');
    }
  }, [subjectType]);

  // Distinct owner strings across every installation the panel handed in
  // for this anchor (any agent/store), for the "existing owner" picker on
  // distribute. Case preserved for display; collision detection below
  // folds case, matching the dangling-reference hazard this UI exists to
  // prevent (see plan: "Distribute as Team-A, revoke as team-a...").
  const trustExistingOwners = Array.from(
    new Set(
      (trustOp?.installations || []).map(row => row.owner).filter(Boolean)
    )
  );

  // revoke-trust only ever targets a still-live reference: a 'removed' row
  // has nothing left for a job to release, so offering it would just
  // produce a confusing no-op 200 ownershipReleased response.
  const trustRevocableInstallations = (trustOp?.installations || []).filter(
    row => LIVE_INSTALLATION_STATES.has(row.transitionState)
  );

  const trustSelectedInstallation = trustRevocableInstallations.find(
    row => row.id === trustInstallationId
  );

  // Advisory-only capability warning; never a hard block (see
  // agentMissingDeclaredCapability). Applies equally to distribute and
  // revoke: both pin a job to one specific agent with no fallback
  // claimant, so a missing capability declaration strands either the same
  // way. Distribute picks the agent directly; revoke picks an existing
  // installation row, so its agent comes from that row instead.
  const trustCapabilityCheckAgent = isDistributeTrust
    ? selectedTrustAgent
    : agents.find(agent => agent.id === trustSelectedInstallation?.agentId);
  const trustAgentMissingCapability =
    isTrustOp &&
    Boolean(trustCapabilityCheckAgent) &&
    agentMissingDeclaredCapability(
      trustCapabilityCheckAgent,
      trustOp.operation
    );

  // Resolves to the agentId/owner pair the request will actually submit:
  // for distribute, the separately-picked target agent plus either the
  // selected existing owner or the typed new owner; for revoke, both come
  // from the one installation row selected above (revoke always targets
  // an existing reference, never a free-typed owner).
  const trustResolvedAgentId = isDistributeTrust
    ? trustAgentId
    : trustSelectedInstallation?.agentId || '';
  const trustResolvedOwner = isDistributeTrust
    ? trustOwnerMode === 'new'
      ? trustNewOwner.trim()
      : trustExistingOwner
    : trustSelectedInstallation?.owner || '';

  // Case-insensitive near-duplicate warning, not a hard block: the same
  // owner label legitimately recurs across different agents, so only flag
  // it when it is not already the exact string being reused deliberately.
  const trustNewOwnerCollision =
    isDistributeTrust && trustOwnerMode === 'new' && trustNewOwner.trim()
      ? trustExistingOwners.find(
          existing =>
            existing.toLowerCase() === trustNewOwner.trim().toLowerCase() &&
            existing !== trustNewOwner.trim()
        )
      : null;

  // Re-seeds every trust-op field whenever the modal opens in trust mode,
  // or the panel hands it a different anchor/operation without a full
  // close/reopen (e.g. clicking Distribute on anchor B while the modal
  // instance persists across renders). Regenerating the idempotency key
  // here, not just on open, matters because 0.14.0 scopes a trust job's
  // conflict key to the full target tuple (operation+anchor+agent+owner):
  // reusing a stale key against a new tuple would just 409.
  useEffect(() => {
    if (!isOpen || !isTrustOp) return;
    setTrustAgentId('');
    setTrustOwnerMode('existing');
    setTrustExistingOwner('');
    setTrustNewOwner('');
    setTrustInstallationId('');
    setTrustKeyEdited(false);
    setIdempotencyKey(generateIdempotencyKey());
    setRequiresApproval(false);
  }, [isOpen, isTrustOp, trustOp?.anchorId, trustOp?.operation]);

  // Regenerates the auto-filled key as the target tuple changes, unless
  // the admin has already typed their own override (trustKeyEdited).
  useEffect(() => {
    if (!isOpen || !isTrustOp || trustKeyEdited) return;
    setIdempotencyKey(generateIdempotencyKey());
    // trustResolvedAgentId/Owner intentionally drive this effect even
    // though they are derived, not state: the key must track the actual
    // submission target, and re-deriving them here would duplicate the
    // resolution logic above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    isOpen,
    isTrustOp,
    trustKeyEdited,
    trustResolvedAgentId,
    trustResolvedOwner,
  ]);

  const trustCanSubmit =
    isTrustOp &&
    isWorkspaceAdmin &&
    Boolean(trustResolvedAgentId) &&
    Boolean(trustResolvedOwner) &&
    Boolean(idempotencyKey.trim()) &&
    !(isDistributeTrust && trustOwnerMode === 'new' && !trustNewOwner.trim());

  const resetForm = () => {
    renewalIntent.current = null;
    setRenewalConflict(null);
    setOperation('');
    setJobMode('real');
    setExecutor('agent');
    setSubjectType('');
    setSubjectId('');
    setIdempotencyKey('');
    setAssignedAgentId('');
    setPayloadMode('fields');
    setPayloadText('');
    setPayloadError('');
    setFieldTarget('');
    setFieldSans('');
    setFieldCommandRef('');
    setFieldCaEndpoint('');
    setFieldValidation(EMPTY_VALIDATION);
    setFieldCertPath('');
    setFieldReason('');
    setRequiresApproval(false);
    setControllerClusterId('');
    setControllerNamespace('');
    setControllerCertificateName('');
    setControllerSecretName('');
    setControllerIssuerKind(CONTROLLER_ISSUER_KINDS[0]);
    setControllerIssuerName('');
    setControllerDnsNames('');
    setSubjectSuggestions([]);
    setTrustAgentId('');
    setTrustOwnerMode('existing');
    setTrustExistingOwner('');
    setTrustNewOwner('');
    setTrustInstallationId('');
    setTrustKeyEdited(false);
  };

  const handleClose = () => {
    if (submitting) return;
    // Refresh again on close so a job created while the modal was open
    // (including while its assigned agent was offline) is visible in the
    // list behind the modal once the operator dismisses it.
    const createdWhileOpen = Boolean(createdJobId);
    setCreatedJobId(null);
    resetForm();
    onClose();
    if (createdWhileOpen) onCreated?.();
  };

  // Suggestions adapt to the selected subject type: each type with an
  // existing workspace-scoped list endpoint gets its own loader (see
  // SUBJECT_ID_SUGGESTION_LOADERS above); types without one (domain,
  // endpoint, external, certificate_instance, certificate_target) stay a
  // plain, unassisted text input. Loaded lazily, once per subject-type
  // change, native datalist, same pattern as the workspace-contacts
  // suggestions in TokenDetailModal.jsx.
  useEffect(() => {
    setSubjectSuggestions([]);
    const loadSuggestions = SUBJECT_ID_SUGGESTION_LOADERS[subjectType];
    if (!isOpen || !loadSuggestions || !workspaceId) return undefined;
    let cancelled = false;
    const controller = new AbortController();
    loadSuggestions(workspaceId, { signal: controller.signal })
      .then(items => {
        if (!cancelled) setSubjectSuggestions(items);
      })
      .catch(() => {
        // Suggestions are a convenience, not a requirement: a failed fetch
        // just leaves the field as a plain, unassisted text input.
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [isOpen, subjectType, workspaceId]);

  // Keep the review scoped to the exact lookup. A changed ID must not
  // briefly inherit the previous certificate's approval to submit.
  const certificateId = subjectId.trim();
  const reviewKey =
    isOpen &&
    isRenew &&
    subjectType === 'managed_certificate' &&
    MANAGED_CERTIFICATE_ID_PATTERN.test(certificateId)
      ? JSON.stringify([workspaceId, certificateId])
      : null;
  const currentReview = reviewKey && review?.key === reviewKey ? review : null;
  const adcsRenewalState = reviewKey
    ? currentReview?.state || 'checking'
    : 'idle';
  useEffect(() => {
    setReview(null);
    if (!reviewKey) return undefined;
    const controller = new AbortController();
    const { signal } = controller;
    getCertificate(workspaceId, certificateId, { signal })
      .then(async data => {
        const certificate = data?.certificate;
        if (
          !certificate ||
          (certificate.id && certificate.id !== certificateId)
        )
          throw new Error('Certificate mismatch');
        const profile = certificate.profileId
          ? await getRenewalProfile(workspaceId, certificate.profileId, {
              signal,
            })
          : null;
        if (
          certificate.profileId &&
          (!profile || (profile.id && profile.id !== certificate.profileId))
        )
          throw new Error('Profile mismatch');
        if (!signal.aborted)
          setReview({
            key: reviewKey,
            certificate,
            profile,
            state: profile?.issuerId ? 'blocked' : 'allowed',
          });
      })
      .catch(() => {
        if (!signal.aborted)
          setReview({ key: reviewKey, state: 'unavailable' });
      });
    return () => controller.abort();
  }, [reviewKey, certificateId, workspaceId]);

  const reviewed = currentReview?.certificate;
  const agent = assignableAgents.find(item => item.id === assignedAgentId);
  const targetChanged =
    renewalTarget &&
    (renewalUnavailable ||
      workspaceId !== renewalTarget.workspaceId ||
      (renewalTarget.iisKey &&
        (reviewed?.source !== 'agent_issuance' ||
          iisRenewalDestination(currentReview?.profile)?.key !==
            renewalTarget.iisKey)) ||
      !reviewed ||
      reviewed.id !== renewalTarget.id ||
      reviewed.status !== 'active' ||
      reviewed.profileId !== renewalTarget.profileId ||
      reviewed.deployedCertPath !== renewalTarget.deployedCertPath ||
      reviewed.fingerprintSha256 !== renewalTarget.fingerprintSha256 ||
      reviewed.deployedAgentId !== assignedAgentId ||
      !agent);

  const effectiveRequiresApproval =
    requiresApproval || certOpsRequireApprovalAlways === true;
  const renewalConflictKey = isRenew
    ? JSON.stringify([
        workspaceId,
        subjectType,
        certificateId,
        effectiveRequiresApproval,
      ])
    : null;
  const activeRenewalConflict =
    renewalConflictKey && renewalConflict?.key === renewalConflictKey
      ? renewalConflict
      : null;
  const renewalAgentUnavailable =
    isRenew &&
    currentReview?.state === 'allowed' &&
    reviewed?.renewalPathState === 'unavailable' &&
    !targetChanged &&
    certOpsPaused !== true;

  const subjectPairComplete =
    (!subjectType || Boolean(subjectId.trim())) &&
    (!subjectId.trim() || Boolean(subjectType)) &&
    (!subjectRequiredForOperation || Boolean(subjectType && subjectId.trim()));

  const sansList = fieldSans
    .split(/[\n,]+/)
    .map(value => value.trim())
    .filter(Boolean);
  const requestedNames = [fieldTarget, ...sansList];
  const isHttp01Issue =
    isIssue &&
    !isControllerIssue &&
    payloadMode === 'fields' &&
    fieldValidation.challenge === HTTP_01;

  // Agent-executed issue reads its shape from the payload fields (ACME
  // command, CA, domain validation, deploy path); controller-executed
  // issue never touches the payload at all (see handleSubmit) and is
  // validated by controllerFieldsMet instead.
  const fieldsRequiredForIssueMet =
    isControllerIssue ||
    payloadMode !== 'fields' ||
    !isIssue ||
    Boolean(
      fieldTarget.trim() &&
      fieldCommandRef.trim() &&
      fieldCaEndpoint.trim() &&
      isValidationComplete(fieldValidation) &&
      !hasWildcardConflict(fieldValidation, requestedNames) &&
      (!isHttp01Issue || assignedAgentId) &&
      !(isHttp01Issue && isWindowsForHttp01(agent)) &&
      fieldCertPath.trim()
    );

  // Mirrors the required fields of CertOpsProvisionIntentRequest in
  // openapi.yaml: clusterId, namespace, certificateName, secretName,
  // issuerRef{group,kind,name}, and at least one DNS name.
  const controllerDnsNamesList = controllerDnsNames
    .split(/[\n,]+/)
    .map(value => value.trim())
    .filter(Boolean);
  const controllerFieldsMet =
    !isControllerIssue ||
    Boolean(
      controllerClusterId.trim() &&
      controllerNamespace.trim() &&
      controllerCertificateName.trim() &&
      controllerSecretName.trim() &&
      controllerIssuerKind &&
      controllerIssuerName.trim() &&
      controllerDnsNamesList.length > 0
    );

  const canSubmit = isTrustOp
    ? trustCanSubmit && !submitting
    : Boolean(operation) &&
      Boolean(workspaceId) &&
      !submitting &&
      !targetChanged &&
      !activeRenewalConflict &&
      certOpsPaused !== true &&
      adcsRenewalState !== 'checking' &&
      adcsRenewalState !== 'blocked' &&
      adcsRenewalState !== 'unavailable' &&
      fieldsRequiredForIssueMet &&
      controllerFieldsMet &&
      (isIssue
        ? Boolean(idempotencyKey.trim()) &&
          (isControllerIssue || payloadMode === 'fields' || !payloadError)
        : subjectPairComplete && (payloadMode === 'fields' || !payloadError));

  const handlePayloadChange = event => {
    const text = event.target.value;
    setPayloadText(text);
    if (!text.trim()) {
      setPayloadError('');
      return;
    }
    try {
      JSON.parse(text);
      setPayloadError('');
    } catch {
      setPayloadError('Payload must be valid JSON.');
    }
  };

  // Structured fields cover the common execution payload shape (target,
  // SANs, ACME command/CA, domain validation, deploy path) so an operator
  // does not have to hand-write JSON for the everyday case; the JSON
  // textarea stays available for anything the fields do not cover (custom
  // metadata, less common execution keys, etc). renew is the one operation
  // whose payload only accepts `reason` (RENEWAL_MANUAL_OVERRIDE_FIELDS in
  // renewalProfile.js): every other execution field always comes from the
  // certificate's stored renewal profile, so the fields below are hidden
  // for it and this returns the reason-only shape instead.
  const buildFieldsPayload = () => {
    if (isRenew) {
      const payload = {};
      if (fieldReason.trim()) payload.reason = fieldReason.trim();
      return payload;
    }
    const payload = {};
    if (fieldTarget.trim()) {
      payload.target = { type: 'domain', reference: fieldTarget.trim() };
    }
    if (sansList.length) payload.sans = sansList;
    if (fieldCommandRef.trim()) payload.commandRef = fieldCommandRef.trim();
    if (fieldCaEndpoint.trim()) payload.caEndpoint = fieldCaEndpoint.trim();
    Object.assign(
      payload,
      validationPayload(
        isIssue ? fieldValidation : { ...fieldValidation, challenge: DNS_01 }
      )
    );
    if (fieldCertPath.trim()) payload.certPath = fieldCertPath.trim();
    return payload;
  };

  const handleOperationChange = event => {
    const nextOperation = event.target.value;
    setOperation(nextOperation);
    if (nextOperation === 'issue') {
      // A subject on issue is a validation error (ADR-0008): the
      // certificate does not exist yet, so there is nothing to point at.
      setSubjectType('');
      setSubjectId('');
    } else {
      setExecutor('agent');
    }
  };

  const confirmOnCreate =
    soloConfirmation &&
    Boolean(operation || isTrustOp) &&
    !requiresApproval &&
    !isControllerIssue;
  const createJobLabel = isTrustOp
    ? `${jobOperationLabel(trustOp.operation)} anchor`
    : 'Create job';

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSubmitting(true);
    try {
      if (isTrustOp) {
        const trustBody = {
          operation: trustOp.operation,
          subjectType: 'trust_anchor',
          subjectId: trustOp.anchorId,
          agentId: trustResolvedAgentId,
          owner: trustResolvedOwner,
          idempotencyKey: idempotencyKey.trim(),
          ...(confirmOnCreate ? { soloConfirm: true } : {}),
        };
        // Same approval gate as the manual-job path (checkbox + workspace kill-switch).
        if (requiresApproval || certOpsRequireApprovalAlways === true) {
          trustBody.requiresApproval = true;
        }
        const result = await createJob(workspaceId, trustBody);
        if (result?.ownershipReleased) {
          showSuccess(
            'Reference released, no agent job dispatched',
            'Another owner still references this anchor on this agent, so the OS trust store was not touched.'
          );
        } else {
          showSuccess(
            'Job created',
            result?.job?.id ? `Job ID: ${truncateId(result.job.id)}` : undefined
          );
          if (result?.job?.id) {
            setCreatedJobId(result.job.id);
            onCreated?.();
            return;
          }
        }
        resetForm();
        onClose();
        onCreated?.();
        return;
      }
      if (isControllerIssue) {
        const result = await createControllerProvisionIntent(workspaceId, {
          idempotencyKey: idempotencyKey.trim(),
          clusterId: controllerClusterId.trim(),
          namespace: controllerNamespace.trim(),
          certificateName: controllerCertificateName.trim(),
          secretName: controllerSecretName.trim(),
          issuerRef: {
            group: DEFAULT_CONTROLLER_ISSUER_GROUP,
            kind: controllerIssuerKind,
            name: controllerIssuerName.trim(),
          },
          dnsNames: controllerDnsNamesList,
        });
        showSuccess(
          result?.duplicate
            ? 'Provisioning intent already existed'
            : 'Provisioning intent created',
          result?.job?.id ? `Job ID: ${truncateId(result.job.id)}` : undefined
        );
        // Controller jobs have no agent console to watch.
        resetForm();
        onClose();
        onCreated?.();
        return;
      }
      const body = { operation };
      if (confirmOnCreate) body.soloConfirm = true;
      if (operation === 'noop' && jobMode === 'dry_run') body.mode = 'dry_run';
      if (!isIssue && subjectType) body.subjectType = subjectType;
      if (!isIssue && subjectId.trim()) body.subjectId = subjectId.trim();
      if (idempotencyKey.trim()) body.idempotencyKey = idempotencyKey.trim();
      if (assignedAgentId) body.assignedAgentId = assignedAgentId;
      const payload =
        payloadMode === 'fields'
          ? buildFieldsPayload()
          : JSON.parse(payloadText || '{}');
      if (Object.keys(payload).length) body.payload = payload;
      if (effectiveRequiresApproval) body.requiresApproval = true;
      if (operation === 'renew' && !body.idempotencyKey) {
        const intent = JSON.stringify(body);
        if (renewalIntent.current?.intent !== intent) {
          renewalIntent.current = {
            intent,
            key: generateIdempotencyKey('renewal'),
          };
        }
        body.idempotencyKey = renewalIntent.current.key;
      }
      const { job } = await createJob(workspaceId, body);
      showSuccess(
        'Job created',
        job?.id
          ? job.status === 'pending_approval' || effectiveRequiresApproval
            ? `Job ID: ${truncateId(job.id)} (${soloConfirmation ? 'awaiting confirmation' : 'awaiting approval'})`
            : `Job ID: ${truncateId(job.id)}`
          : undefined
      );
      if (job?.id) {
        setCreatedJobId(job.id);
        onCreated?.();
        return;
      }
      resetForm();
      onClose();
      onCreated?.();
    } catch (err) {
      const data = err?.response?.data;
      const message =
        renewalConflictKey && err?.response?.status === 409
          ? BLOCKING_RENEWAL_MESSAGES.get(data?.code)
          : null;
      if (message) {
        setRenewalConflict({
          key: renewalConflictKey,
          message,
          jobId: typeof data?.jobId === 'string' ? data.jobId : null,
        });
      } else {
        showError('Create failed', createJobErrorMessage(err));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const manualJobDialog = (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      isCentered
      scrollBehavior='inside'
    >
      <ModalOverlay {...overlayProps} />
      <DashboardModalFrame
        maxW={{
          base: 'calc(100vw - 24px)',
          md: createdJobId ? '720px' : '640px',
        }}
      >
        <ModalHeader {...headerProps}>
          <DashboardModalTitle>
            {createdJobId
              ? 'Job created'
              : isTrustOp
                ? // jobOperationLabel already ends in "trust" (e.g. "Distribute
                  // trust"), so appending the full "trust anchor" would stutter.
                  `${jobOperationLabel(trustOp.operation)} anchor`
                : 'Create manual job'}
          </DashboardModalTitle>
          <DashboardModalDescription>
            {createdJobId
              ? 'Agent output appears here when an agent executes this job. Jobs requiring approval must be approved first.'
              : isTrustOp
                ? `${trustOp.anchorName || 'Trust anchor'}${
                    trustOp.anchorFingerprint
                      ? ` (${truncateId(trustOp.anchorFingerprint, { head: 12, tail: 6 })})`
                      : ''
                  }. The job is recorded with source "api".`
                : 'Create a certificate job manually when you need an action outside the automatic renewal schedule.'}
          </DashboardModalDescription>
        </ModalHeader>
        <ModalCloseButton {...closeButtonProps} isDisabled={submitting} />
        <ModalBody {...bodyProps}>
          {createdJobId ? (
            <AgentShellConsole
              workspaceId={workspaceId}
              jobId={createdJobId}
              title='Agent output'
              onComplete={onCreated}
              maxHeight='360px'
            />
          ) : isTrustOp ? (
            <VStack align='stretch' spacing={4}>
              {!isWorkspaceAdmin ? (
                <Alert status='warning' variant='subtle' borderRadius='md'>
                  <AlertIcon boxSize={4} />
                  <AlertDescription fontSize='sm'>
                    Trust-anchor operations require workspace admin.
                  </AlertDescription>
                </Alert>
              ) : null}
              <FormControl isRequired>
                <FormLabel fontSize='sm'>Target agent</FormLabel>
                {isDistributeTrust ? (
                  <Select
                    size='sm'
                    placeholder='Select an agent'
                    value={trustAgentId}
                    onChange={event => setTrustAgentId(event.target.value)}
                  >
                    {assignableAgents.map(agent => (
                      <option key={agent.id} value={agent.id}>
                        {agentSelectLabel(agent)}
                        {agentMissingDeclaredCapability(
                          agent,
                          trustOp.operation
                        )
                          ? '; no distribute-trust capability declared'
                          : ''}
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Select
                    size='sm'
                    placeholder='Select an installation to revoke'
                    value={trustInstallationId}
                    onChange={event =>
                      setTrustInstallationId(event.target.value)
                    }
                  >
                    {trustRevocableInstallations.map(row => {
                      const agent = agents.find(a => a.id === row.agentId);
                      return (
                        <option key={row.id} value={row.id}>
                          {`${row.owner}: ${agent ? agentSelectLabel(agent) : row.host} (${row.store})`}
                          {agent &&
                          agentMissingDeclaredCapability(
                            agent,
                            trustOp.operation
                          )
                            ? '; no revoke-trust capability declared'
                            : ''}
                        </option>
                      );
                    })}
                  </Select>
                )}
                {trustAgentMissingCapability ? (
                  <Alert
                    status='warning'
                    variant='subtle'
                    borderRadius='md'
                    mt={2}
                  >
                    <AlertIcon boxSize={4} />
                    <AlertDescription fontSize='sm'>
                      This agent did not declare {trustOp.operation} support the
                      last time it claimed a job. If it is running in
                      observe-only mode (no execution block, or
                      execution.enabled is not true, in its config.json), this
                      job will sit at Pending indefinitely. A brand-new agent
                      that has not polled yet will look the same here - check
                      its logs if this persists.
                    </AlertDescription>
                  </Alert>
                ) : null}
                <FormHelperText>
                  {isDistributeTrust
                    ? 'The agent whose OS trust store will receive this anchor.'
                    : trustRevocableInstallations.length
                      ? 'Revoke always targets an existing installation reference, not a free-typed owner.'
                      : 'No live installations to revoke for this anchor.'}
                </FormHelperText>
              </FormControl>
              {isDistributeTrust ? (
                <FormControl isRequired>
                  <FormLabel fontSize='sm'>Owner</FormLabel>
                  <ButtonGroup size='sm' isAttached variant='outline' mb={2}>
                    <Button
                      colorScheme={
                        trustOwnerMode === 'existing' ? 'blue' : undefined
                      }
                      variant={
                        trustOwnerMode === 'existing' ? 'solid' : 'outline'
                      }
                      onClick={() => setTrustOwnerMode('existing')}
                      isDisabled={trustExistingOwners.length === 0}
                    >
                      Existing owner
                    </Button>
                    <Button
                      colorScheme={
                        trustOwnerMode === 'new' ? 'blue' : undefined
                      }
                      variant={trustOwnerMode === 'new' ? 'solid' : 'outline'}
                      onClick={() => setTrustOwnerMode('new')}
                    >
                      New owner
                    </Button>
                  </ButtonGroup>
                  {trustOwnerMode === 'existing' ? (
                    <Select
                      size='sm'
                      placeholder={
                        trustExistingOwners.length
                          ? 'Select an existing owner'
                          : 'No existing owners for this anchor yet'
                      }
                      value={trustExistingOwner}
                      onChange={event =>
                        setTrustExistingOwner(event.target.value)
                      }
                      isDisabled={trustExistingOwners.length === 0}
                    >
                      {trustExistingOwners.map(owner => (
                        <option key={owner} value={owner}>
                          {owner}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <Input
                      size='sm'
                      value={trustNewOwner}
                      onChange={event => setTrustNewOwner(event.target.value)}
                      placeholder='e.g. a team or system label'
                      maxLength={128}
                      autoComplete='off'
                    />
                  )}
                  <FormHelperText
                    color={
                      trustNewOwnerCollision
                        ? dashboard.state.warning
                        : undefined
                    }
                  >
                    {trustNewOwnerCollision
                      ? `Close to existing owner "${trustNewOwnerCollision}" (case differs only). Reference counting is exact-match, so this would create a separate, dangling reference. Consider reusing the existing owner instead.`
                      : 'Picked from an existing reference on this agent/anchor, or a new label. Reference counting matches this string exactly, including case.'}
                  </FormHelperText>
                </FormControl>
              ) : (
                <FormControl>
                  <FormLabel fontSize='sm'>Owner</FormLabel>
                  <Input
                    size='sm'
                    value={trustSelectedInstallation?.owner || ''}
                    isReadOnly
                    isDisabled
                  />
                  <FormHelperText>
                    Owner is fixed to the installation selected above.
                  </FormHelperText>
                </FormControl>
              )}
              <FormControl isRequired>
                <FormLabel fontSize='sm'>Idempotency key</FormLabel>
                <Input
                  size='sm'
                  value={idempotencyKey}
                  onChange={event => {
                    setTrustKeyEdited(true);
                    setIdempotencyKey(event.target.value);
                  }}
                  autoComplete='off'
                />
                <FormHelperText>
                  Auto-generated per target; regenerates while unedited if the
                  agent/owner selection changes. Override only if you need a
                  specific retry key.
                </FormHelperText>
              </FormControl>
              {!soloConfirmation && (
                <FormControl>
                  <Checkbox
                    size='sm'
                    isChecked={
                      requiresApproval || certOpsRequireApprovalAlways === true
                    }
                    isDisabled={certOpsRequireApprovalAlways === true}
                    onChange={event =>
                      setRequiresApproval(event.target.checked)
                    }
                  >
                    <Text as='span' fontSize='sm'>
                      Require approval before this job can run
                    </Text>
                  </Checkbox>
                  <FormHelperText>
                    {certOpsRequireApprovalAlways
                      ? 'Your workspace requires approval for all jobs.'
                      : 'The job starts at "Pending approval" instead of ' +
                        'claimable; an authorized workspace member other ' +
                        'than you must approve it before an agent can pick ' +
                        'it up.'}
                  </FormHelperText>
                </FormControl>
              )}
            </VStack>
          ) : (
            <VStack align='stretch' spacing={4}>
              {isRenew &&
              currentReview?.state === 'allowed' &&
              reviewed?.commonName ? (
                <RenewalTargetSummary
                  commonName={reviewed.commonName}
                  targetChanged={targetChanged}
                  plan={currentReview.profile?.renewalProfile}
                  agentLabel={
                    agent
                      ? agent.name || agent.hostname || agentSelectLabel(agent)
                      : assignedAgentId
                        ? 'Selected agent unavailable'
                        : ''
                  }
                />
              ) : (
                <Alert status='info' variant='subtle' borderRadius='md'>
                  <AlertIcon boxSize={4} />
                  <AlertDescription fontSize='sm'>
                    The job is recorded with source &quot;api&quot; and appears
                    at the start of the job&apos;s history.
                  </AlertDescription>
                </Alert>
              )}
              {activeRenewalConflict ? (
                <Alert status='error' variant='subtle' borderRadius='md'>
                  <AlertIcon />
                  <VStack align='stretch' spacing={1}>
                    <AlertTitle fontSize='sm'>Renewal blocked</AlertTitle>
                    <AlertDescription fontSize='sm'>
                      {activeRenewalConflict.message}
                    </AlertDescription>
                    {activeRenewalConflict.jobId && (
                      <Text fontSize='sm'>
                        Existing job ID{' '}
                        <Code overflowWrap='anywhere'>
                          {activeRenewalConflict.jobId}
                        </Code>
                      </Text>
                    )}
                  </VStack>
                </Alert>
              ) : renewalAgentUnavailable ? (
                <Alert status='warning' variant='subtle' borderRadius='md'>
                  <AlertIcon />
                  <AlertDescription fontSize='sm'>
                    No eligible agent is currently available. The renewal can
                    wait in the queue until an agent can take it.
                  </AlertDescription>
                </Alert>
              ) : null}
              <FormControl isRequired>
                <FormLabel fontSize='sm'>Operation</FormLabel>
                <Select
                  size='sm'
                  placeholder='Select an operation'
                  isDisabled={Boolean(renewalTarget)}
                  value={operation}
                  onChange={handleOperationChange}
                >
                  {MANUAL_FORM_OPERATIONS.map(op => (
                    <option key={op} value={op}>
                      {jobOperationLabel(op)}
                    </option>
                  ))}
                  {offerAcmeStoreIssue &&
                    agents.some(canIssueAcmeToWindowsStore) && (
                      <option value='issue-windows-store'>
                        Issue to Windows certificate store (ACME)
                      </option>
                    )}
                </Select>
                {isIssue ? (
                  <FormHelperText>
                    Issue creates a new managed certificate through ACME, or
                    through a cert-manager controller. TokenTimer assigns its ID
                    once the request is accepted, so subject fields below are
                    hidden. Active Directory Certificate Services is not created
                    here: on Renewals, confirm an issuer, then New AD CS
                    profile. That profile creates the enrollment.
                  </FormHelperText>
                ) : null}
              </FormControl>
              {!isControllerIssue && operation === 'noop' ? (
                <FormControl>
                  <FormLabel fontSize='sm'>Execution mode</FormLabel>
                  <Select
                    size='sm'
                    value={jobMode}
                    onChange={event => setJobMode(event.target.value)}
                  >
                    <option value='real'>Real</option>
                    <option value='dry_run'>Simulation (dry run)</option>
                  </Select>
                  <FormHelperText>
                    A simulation checks signed job dispatch without making
                    changes on the agent. The expected result is Dry-run
                    complete.
                  </FormHelperText>
                </FormControl>
              ) : null}
              {isIssue ? (
                <FormControl>
                  <FormLabel fontSize='sm'>Executor</FormLabel>
                  <ButtonGroup size='sm' isAttached variant='outline'>
                    {JOB_EXECUTORS.map(option => (
                      <Button
                        key={option.value}
                        colorScheme={
                          executor === option.value ? 'blue' : undefined
                        }
                        variant={
                          executor === option.value ? 'solid' : 'outline'
                        }
                        onClick={() => setExecutor(option.value)}
                      >
                        {option.label}
                      </Button>
                    ))}
                  </ButtonGroup>
                  <FormHelperText>
                    {isControllerIssue
                      ? 'Hands a strict public desired state (namespace, certificate/secret name, issuer, DNS names) to a controller bound to the chosen cluster. No manifest, Secret data, CSR, or private key material is ever sent.'
                      : `The default path: an agent runs the ACME/${fieldValidation.challenge === HTTP_01 ? 'HTTP-01' : 'DNS-01'} issuance below.`}
                  </FormHelperText>
                </FormControl>
              ) : null}
              {isControllerIssue ? (
                <>
                  <FormControl isRequired>
                    <FormLabel fontSize='sm'>Cluster</FormLabel>
                    <Select
                      size='sm'
                      placeholder={
                        controllerClusters.length
                          ? 'Select a cluster'
                          : 'No controller-bound clusters found'
                      }
                      value={controllerClusterId}
                      onChange={event =>
                        setControllerClusterId(event.target.value)
                      }
                      isDisabled={controllerClusters.length === 0}
                    >
                      {controllerClusters.map(clusterId => (
                        <option key={clusterId} value={clusterId}>
                          {clusterId}
                        </option>
                      ))}
                    </Select>
                    <FormHelperText>
                      {controllerClusters.length
                        ? 'Only clusters with an active API token scoped to certops:observations:write or certops:provision:execute appear here.'
                        : 'Create an API token scoped to a cluster on the API Tokens tab first, then come back here.'}
                    </FormHelperText>
                  </FormControl>
                  <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={2}>
                    <FormControl isRequired>
                      <FormLabel fontSize='sm'>Namespace</FormLabel>
                      <Input
                        size='sm'
                        value={controllerNamespace}
                        onChange={event =>
                          setControllerNamespace(event.target.value)
                        }
                        placeholder='e.g. default'
                        autoComplete='off'
                      />
                    </FormControl>
                    <FormControl isRequired>
                      <FormLabel fontSize='sm'>Certificate name</FormLabel>
                      <Input
                        size='sm'
                        value={controllerCertificateName}
                        onChange={event =>
                          setControllerCertificateName(event.target.value)
                        }
                        placeholder='e.g. example-web-tls'
                        autoComplete='off'
                      />
                    </FormControl>
                  </SimpleGrid>
                  <FormControl isRequired>
                    <FormLabel fontSize='sm'>Secret name</FormLabel>
                    <Input
                      size='sm'
                      value={controllerSecretName}
                      onChange={event =>
                        setControllerSecretName(event.target.value)
                      }
                      placeholder='e.g. example-web-tls'
                      autoComplete='off'
                    />
                    <FormHelperText>
                      The Kubernetes Secret the cert-manager Certificate will
                      write to. Only its metadata is ever read back by
                      TokenTimer.
                    </FormHelperText>
                  </FormControl>
                  <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={2}>
                    <FormControl isRequired>
                      <FormLabel fontSize='sm'>Issuer kind</FormLabel>
                      <Select
                        size='sm'
                        value={controllerIssuerKind}
                        onChange={event =>
                          setControllerIssuerKind(event.target.value)
                        }
                      >
                        {CONTROLLER_ISSUER_KINDS.map(kind => (
                          <option key={kind} value={kind}>
                            {kind}
                          </option>
                        ))}
                      </Select>
                    </FormControl>
                    <FormControl isRequired>
                      <FormLabel fontSize='sm'>Issuer name</FormLabel>
                      <Input
                        size='sm'
                        value={controllerIssuerName}
                        onChange={event =>
                          setControllerIssuerName(event.target.value)
                        }
                        placeholder='e.g. letsencrypt-prod'
                        autoComplete='off'
                      />
                    </FormControl>
                  </SimpleGrid>
                  <FormControl isRequired>
                    <FormLabel fontSize='sm'>DNS names</FormLabel>
                    <Textarea
                      size='sm'
                      rows={2}
                      value={controllerDnsNames}
                      onChange={event =>
                        setControllerDnsNames(event.target.value)
                      }
                      placeholder='Comma or newline separated, e.g. example.com, www.example.com'
                    />
                    <FormHelperText>
                      At least one DNS name is required; wildcards (e.g.
                      *.example.com) are accepted.
                    </FormHelperText>
                  </FormControl>
                </>
              ) : null}
              {isIssue ? null : (
                <>
                  <FormControl
                    isRequired={
                      subjectRequiredForOperation || Boolean(subjectId.trim())
                    }
                  >
                    <FormLabel fontSize='sm'>Subject type</FormLabel>
                    <Select
                      size='sm'
                      placeholder='No subject'
                      isDisabled={Boolean(renewalTarget)}
                      value={subjectType}
                      onChange={event => {
                        setSubjectType(event.target.value);
                        setSubjectId('');
                      }}
                    >
                      {MANUAL_FORM_SUBJECT_TYPES.map(type => (
                        <option key={type} value={type}>
                          {subjectTypeLabel(type)}
                        </option>
                      ))}
                    </Select>
                    <FormHelperText>
                      {subjectRequiredForOperation
                        ? 'Required for this operation, together with subject ID.'
                        : 'Required together with subject ID, or leave both empty.'}
                    </FormHelperText>
                  </FormControl>
                  <FormControl
                    isRequired={
                      subjectRequiredForOperation || Boolean(subjectType)
                    }
                  >
                    <FormLabel fontSize='sm'>Subject ID</FormLabel>
                    <Input
                      size='sm'
                      isDisabled={Boolean(renewalTarget)}
                      value={subjectId}
                      onChange={event => setSubjectId(event.target.value)}
                      maxLength={SUBJECT_ID_MAX_LENGTH}
                      placeholder={
                        SUBJECT_ID_PLACEHOLDERS[subjectType] ||
                        DEFAULT_SUBJECT_ID_PLACEHOLDER
                      }
                      list={
                        subjectSuggestions.length
                          ? MANUAL_JOB_SUBJECT_SUGGESTIONS_LIST_ID
                          : undefined
                      }
                      autoComplete='off'
                    />
                    <FormHelperText>
                      {subjectRequiredForOperation
                        ? 'Required for this operation, together with subject type.'
                        : 'Required together with subject type, or leave both empty.'}
                    </FormHelperText>
                    {adcsRenewalState === 'blocked' ||
                    adcsRenewalState === 'unavailable' ? (
                      <Alert status='warning' mt={2} borderRadius='md'>
                        <AlertIcon />
                        <AlertDescription fontSize='sm'>
                          {adcsRenewalState === 'blocked'
                            ? ADCS_RENEW_REFUSAL
                            : ADCS_RENEW_LOOKUP_REFUSAL}
                        </AlertDescription>
                      </Alert>
                    ) : null}
                    {subjectSuggestions.length ? (
                      <datalist id={MANUAL_JOB_SUBJECT_SUGGESTIONS_LIST_ID}>
                        {subjectSuggestions.map(item => (
                          <option
                            key={item.id}
                            value={item.id}
                            label={item.label}
                          />
                        ))}
                      </datalist>
                    ) : null}
                  </FormControl>
                </>
              )}
              {hidesAgentField ? null : (
                <FormControl isRequired={isHttp01Issue}>
                  <FormLabel fontSize='sm'>Agent</FormLabel>
                  <Select
                    size='sm'
                    placeholder={
                      isHttp01Issue
                        ? 'Select the agent on the web server'
                        : 'Any eligible agent (default)'
                    }
                    isDisabled={Boolean(renewalTarget)}
                    value={assignedAgentId}
                    onChange={event => setAssignedAgentId(event.target.value)}
                  >
                    {assignableAgents.map(agent => {
                      const windowsForHttp01 =
                        isHttp01Issue && isWindowsForHttp01(agent);
                      return (
                        <option
                          key={agent.id}
                          value={agent.id}
                          disabled={windowsForHttp01}
                        >
                          {agentSelectLabel(agent)}
                          {windowsForHttp01
                            ? '; Windows, HTTP-01 needs Linux'
                            : ''}
                        </option>
                      );
                    })}
                  </Select>
                  {renewalTarget ? (
                    <FormHelperText>
                      Pinned to the agent on this registration.
                    </FormHelperText>
                  ) : isHttp01Issue ? (
                    <FormHelperText>
                      {isWindowsForHttp01(agent)
                        ? HTTP01_NEEDS_LINUX
                        : lacksWebroot(agent)
                          ? WEBROOT_NOT_DECLARED
                          : 'HTTP-01 runs on the host that serves the webroot.'}
                    </FormHelperText>
                  ) : (
                    <FormHelperText>
                      Optional. Leave unset to let any agent whose declared
                      selectors/profiles/DNS providers match claim the job
                      first; pin to one agent to force a specific host to run
                      it.
                    </FormHelperText>
                  )}
                </FormControl>
              )}
              <FormControl isRequired={isIssue}>
                <FormLabel fontSize='sm'>Idempotency key</FormLabel>
                <Input
                  size='sm'
                  value={idempotencyKey}
                  onChange={event => setIdempotencyKey(event.target.value)}
                  placeholder='e.g. a client-generated request id'
                  autoComplete='off'
                />
                <FormHelperText>
                  {isIssue
                    ? 'Required for issue: a retried request with the same key returns the existing job instead of provisioning a second certificate.'
                    : isRenew
                      ? 'Optional. A key is generated when blank and reused while retrying the same request.'
                      : 'Optional. Reusing a key returns the existing job instead of creating a duplicate.'}
                </FormHelperText>
              </FormControl>
              {isControllerIssue ? null : (
                <FormControl
                  isInvalid={payloadMode === 'json' && Boolean(payloadError)}
                >
                  <HStack justify='space-between' align='center' mb={1}>
                    <FormLabel fontSize='sm' mb={0}>
                      Payload
                    </FormLabel>
                    <ButtonGroup size='sm' isAttached variant='outline'>
                      <Button
                        colorScheme={
                          payloadMode === 'fields' ? 'blue' : undefined
                        }
                        variant={payloadMode === 'fields' ? 'solid' : 'outline'}
                        onClick={() => setPayloadMode('fields')}
                      >
                        Fields
                      </Button>
                      <Button
                        colorScheme={
                          payloadMode === 'json' ? 'blue' : undefined
                        }
                        variant={payloadMode === 'json' ? 'solid' : 'outline'}
                        onClick={() => {
                          // Switching to JSON seeds the textarea from whatever
                          // was entered in the fields tab, so nothing is lost
                          // and an operator can start from the structured
                          // fields and drop into raw JSON only to add what the
                          // fields do not cover.
                          const seeded = buildFieldsPayload();
                          if (
                            Object.keys(seeded).length &&
                            !payloadText.trim()
                          ) {
                            setPayloadText(JSON.stringify(seeded, null, 2));
                          }
                          setPayloadMode('json');
                        }}
                      >
                        JSON
                      </Button>
                    </ButtonGroup>
                  </HStack>
                  {payloadMode === 'fields' ? (
                    isRenew ? (
                      <VStack align='stretch' spacing={2}>
                        <FormControl>
                          <FormLabel fontSize='xs' mb={0.5}>
                            Reason
                          </FormLabel>
                          <Input
                            size='sm'
                            value={fieldReason}
                            onChange={event =>
                              setFieldReason(event.target.value)
                            }
                            placeholder='e.g. manual renewal requested by ops'
                            autoComplete='off'
                          />
                        </FormControl>
                        <FormHelperText>
                          Optional. The only overridable field for a renew job:
                          target, SANs, ACME command, CA, domain validation, and
                          deploy path always come from the certificate&apos;s
                          stored renewal profile and cannot be set here. An AD
                          CS profile does not renew through this form. The
                          renewal sweep creates that enrollment from the profile
                          on Renewals.
                        </FormHelperText>
                      </VStack>
                    ) : (
                      <VStack align='stretch' spacing={2}>
                        <FormControl isRequired={isIssue}>
                          <FormLabel fontSize='xs' mb={0.5}>
                            Target domain
                          </FormLabel>
                          <Input
                            size='sm'
                            value={fieldTarget}
                            onChange={event =>
                              setFieldTarget(event.target.value)
                            }
                            placeholder='e.g. example.com'
                            autoComplete='off'
                          />
                        </FormControl>
                        <FormControl>
                          <FormLabel fontSize='xs' mb={0.5}>
                            SANs
                          </FormLabel>
                          <Input
                            size='sm'
                            value={fieldSans}
                            onChange={event => setFieldSans(event.target.value)}
                            placeholder='Comma or newline separated (defaults to target)'
                            autoComplete='off'
                          />
                        </FormControl>
                        <SimpleGrid columns={{ base: 1, sm: 2 }} spacing={2}>
                          <FormControl isRequired={isIssue}>
                            <FormLabel fontSize='xs' mb={0.5}>
                              Command ref
                            </FormLabel>
                            <Input
                              size='sm'
                              value={fieldCommandRef}
                              onChange={event =>
                                setFieldCommandRef(event.target.value)
                              }
                              placeholder='e.g. certbot-csr'
                              autoComplete='off'
                            />
                          </FormControl>
                          <FormControl isRequired={isIssue}>
                            <FormLabel fontSize='xs' mb={0.5}>
                              Cert file path
                            </FormLabel>
                            <Input
                              size='sm'
                              value={fieldCertPath}
                              onChange={event =>
                                setFieldCertPath(event.target.value)
                              }
                              placeholder='e.g. /etc/ssl/example.com.pem'
                              autoComplete='off'
                            />
                          </FormControl>
                        </SimpleGrid>
                        <FormControl isRequired={isIssue}>
                          <FormLabel fontSize='xs' mb={0.5}>
                            CA endpoint
                          </FormLabel>
                          <Input
                            size='sm'
                            value={fieldCaEndpoint}
                            onChange={event =>
                              setFieldCaEndpoint(event.target.value)
                            }
                            placeholder='e.g. https://acme-v02.api.letsencrypt.org/directory'
                            autoComplete='off'
                          />
                        </FormControl>
                        <AcmeValidationFields
                          value={fieldValidation}
                          onChange={setFieldValidation}
                          names={requestedNames}
                          allowHttp01={isIssue}
                          isRequired={isIssue}
                          labelSize='xs'
                        />
                        <FormHelperText>
                          {isIssue
                            ? 'Required for issue: target, command ref, cert path, CA endpoint, and domain validation.'
                            : 'Optional. Fills the same execution payload keys a deploy/reload job reads. Switch to JSON for anything not listed here.'}
                        </FormHelperText>
                      </VStack>
                    )
                  ) : (
                    <>
                      <Textarea
                        size='sm'
                        fontFamily='mono'
                        fontSize='xs'
                        rows={6}
                        value={payloadText}
                        onChange={handlePayloadChange}
                        placeholder={
                          isRenew
                            ? RENEW_PAYLOAD_JSON_EXAMPLE
                            : PAYLOAD_JSON_EXAMPLE
                        }
                      />
                      <FormHelperText>
                        {payloadError ||
                          (isIssue
                            ? 'Required: target, commandRef, caEndpoint, certPath, and either dnsZone with dnsProvider or challengeType http-01 with webrootRef and an agent. sans defaults to [target] when omitted.'
                            : isRenew
                              ? "Optional. Only 'reason' is accepted here; every other execution field comes from the certificate's stored renewal profile."
                              : 'Optional. Free-form JSON merged into the job payload.')}
                      </FormHelperText>
                    </>
                  )}
                </FormControl>
              )}
              {isControllerIssue ? null : (
                <FormControl>
                  <Checkbox
                    size='sm'
                    isChecked={
                      requiresApproval || certOpsRequireApprovalAlways === true
                    }
                    isDisabled={certOpsRequireApprovalAlways === true}
                    onChange={event =>
                      setRequiresApproval(event.target.checked)
                    }
                  >
                    <Text as='span' fontSize='sm'>
                      Require approval before this job can run
                    </Text>
                  </Checkbox>
                  <FormHelperText>
                    {certOpsRequireApprovalAlways
                      ? 'Your workspace requires approval for all jobs.'
                      : soloConfirmation
                        ? 'The job waits for approval in the job details before an agent can pick it up.'
                        : 'The job starts at "Pending approval" instead of ' +
                          'claimable; an authorized workspace member other ' +
                          'than you must approve it from this page before ' +
                          'an agent can pick it up.'}
                  </FormHelperText>
                </FormControl>
              )}
            </VStack>
          )}
        </ModalBody>
        <ModalFooter {...footerProps}>
          <Button
            {...outlineButtonProps}
            onClick={handleClose}
            isDisabled={submitting}
          >
            {createdJobId ? 'Close' : 'Cancel'}
          </Button>
          <Button
            {...primaryButtonProps}
            ml={{ base: 0, md: 3 }}
            mt={{ base: 2, md: 0 }}
            onClick={handleSubmit}
            isDisabled={!canSubmit || Boolean(createdJobId)}
            isLoading={submitting}
            loadingText='Creating'
          >
            {isControllerIssue
              ? 'Create provisioning intent'
              : confirmOnCreate
                ? `Confirm and ${createJobLabel.toLowerCase()}`
                : createJobLabel}
          </Button>
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );

  return (
    <>
      {!isAcmeStoreIssue && manualJobDialog}
      {offerAcmeStoreIssue && (
        <AcmeStoreIssueDialog
          key={workspaceId}
          isOpen={isOpen && isAcmeStoreIssue}
          onClose={handleClose}
          onBack={() => setOperation('')}
          onCreated={onCreated}
          workspaceId={workspaceId}
          agents={agents}
        />
      )}
    </>
  );
}
