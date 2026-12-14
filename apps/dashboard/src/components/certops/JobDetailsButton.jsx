import { useEffect, useState } from 'react';
import {
  Box,
  Button,
  Link,
  Popover,
  PopoverArrow,
  PopoverBody,
  PopoverContent,
  PopoverTrigger,
  SimpleGrid,
  Text,
  VStack,
  Icon,
} from '@chakra-ui/react';
import { FileSearch, Info } from 'lucide-react';
import { Link as RouterLink } from 'react-router';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { useWorkspace } from '../../utils/WorkspaceContext.jsx';
import CopyableId from '../CopyableId.jsx';
import AcmeStoreRecovery from './AcmeStoreRecovery.jsx';
import {
  formatDateTime,
  subjectTypeLabel,
  userFacingName,
} from './certopsJobsFormat';
import { agentDisplayName } from './certopsAgentLabel.js';
import { getCertificate } from './certopsApi.js';
import { listTrustAnchors } from './certopsTrustAnchorsApi.js';
import { jobAgentHref, jobSubjectHref } from './certopsResourceLinks.js';
import {
  useCertOpsCanManage,
  useCertOpsIsWorkspaceAdmin,
} from './useCertOps.js';

const TRUST_ANCHOR_ADMIN_ONLY = 'Only workspace admins can open trust anchors.';
const AGENT_MANAGE_ONLY = 'Only workspace managers can open the Agents page.';

function ApprovedByLine({ job }) {
  const { muted } = useDashboardTheme();
  const name = userFacingName(
    job?.approvedByUserId,
    job?.approvedByDisplayName
  );
  if (!name) return null;
  return (
    <Text fontSize='xs' color={muted}>
      Approved by {name}
    </Text>
  );
}

function MetadataField({ label, children }) {
  const { muted } = useDashboardTheme();
  return (
    <Box minW={0}>
      <Text fontSize='xs' color={muted} mb={0.5}>
        {label}
      </Text>
      {children}
    </Box>
  );
}

function AgentMetadataField({ id, label, agentsById }) {
  if (!id) return null;
  const agent = agentsById instanceof Map ? agentsById.get(String(id)) : null;
  const name = agentDisplayName(agent);
  return (
    <MetadataField label={label}>
      {name ? (
        <Text fontSize='xs' fontWeight='medium' noOfLines={1} title={name}>
          {name}
        </Text>
      ) : null}
      <CopyableId id={id} />
    </MetadataField>
  );
}

function attemptLabelFor(job) {
  if (typeof job?.attemptCount !== 'number') return null;
  if (typeof job.maxAttempts === 'number') {
    return `${job.attemptCount} of ${job.maxAttempts}`;
  }
  return String(job.attemptCount);
}

function resolveAgentId(job) {
  return job?.claimedByAgentId || job?.assignedAgentId || null;
}

/**
 * Advanced job identifiers for the Job details popover.
 * Always includes Job ID. Summary fields (source/subject/attempt/created)
 * stay in JobExecutionSummary when the row is expanded.
 */
function JobMetadataDetails({ job, agentsById }) {
  const { border, text } = useDashboardTheme();
  const attemptLabel = attemptLabelFor(job);

  return (
    <VStack align='stretch' spacing={3}>
      {job?.id ? (
        <MetadataField label='Job ID'>
          <CopyableId id={job.id} />
        </MetadataField>
      ) : null}
      {job?.source ? (
        <MetadataField label='Executor source'>
          <Text fontSize='xs'>{job.source}</Text>
        </MetadataField>
      ) : null}
      {job?.subjectId ? (
        <MetadataField label={subjectTypeLabel(job.subjectType) || 'Subject'}>
          <CopyableId id={job.subjectId} />
        </MetadataField>
      ) : null}
      {job?.claimId ? (
        <MetadataField label='Claim ID'>
          <CopyableId id={job.claimId} />
        </MetadataField>
      ) : null}
      <AgentMetadataField
        id={job?.claimedByAgentId}
        label='Claimed by agent'
        agentsById={agentsById}
      />
      {job?.assignedAgentId && job.assignedAgentId !== job.claimedByAgentId ? (
        <AgentMetadataField
          id={job.assignedAgentId}
          label='Assigned agent'
          agentsById={agentsById}
        />
      ) : null}
      {job?.claimedByControllerClusterId ? (
        <MetadataField label='Claimed by controller'>
          <CopyableId id={job.claimedByControllerClusterId} />
        </MetadataField>
      ) : null}
      {job?.claimedByAgentSigningKeyId ? (
        <MetadataField label="Agent's pinned signing key">
          <CopyableId id={job.claimedByAgentSigningKeyId} />
        </MetadataField>
      ) : null}
      <ApprovedByLine job={job} />
      <AcmeStoreRecovery job={job} />
      {job?.leaseExpiresAt ? (
        <MetadataField label='Lease expires'>
          <Text fontSize='xs'>{formatDateTime(job.leaseExpiresAt)}</Text>
        </MetadataField>
      ) : null}
      {attemptLabel ? (
        <MetadataField label='Attempt'>
          <Text fontSize='xs'>{attemptLabel}</Text>
        </MetadataField>
      ) : null}
      {job?.approvedAt ? (
        <MetadataField label='Approved'>
          <Text fontSize='xs'>{formatDateTime(job.approvedAt)}</Text>
        </MetadataField>
      ) : null}
      {job?.id ? (
        <Button
          as={RouterLink}
          to={`/audit?q=${encodeURIComponent(job.id)}`}
          size='sm'
          variant='outline'
          mt={1}
          w='100%'
          leftIcon={<Icon as={FileSearch} boxSize={3.5} />}
          color={text}
          borderColor={border}
          bg='transparent'
          _hover={{
            bg: 'transparent',
            borderColor: text,
            color: text,
          }}
          _active={{ bg: 'transparent' }}
        >
          View audit log
        </Button>
      ) : null}
    </VStack>
  );
}

/**
 * Outlined Job details control with advanced metadata popover.
 * Job ID is always included.
 */
export function JobDetailsButton({ job, agentsById }) {
  const { muted, border, text } = useDashboardTheme();

  if (!job) return null;

  return (
    // Fixed strategy: absolute popovers inside scrollable modal bodies get
    // height-clamped by Popper and clip the last fields (Attempt / audit CTA).
    <Popover
      placement='bottom-start'
      strategy='fixed'
      isLazy
      modifiers={[
        {
          name: 'flip',
          options: {
            fallbackPlacements: ['top-start', 'bottom-end', 'top-end'],
          },
        },
        {
          name: 'preventOverflow',
          options: { padding: 8, altAxis: true },
        },
      ]}
    >
      <PopoverTrigger>
        <Button
          aria-label='Job details'
          title='Job details'
          size='xs'
          variant='outline'
          fontWeight='medium'
          color={text}
          borderColor={border}
          leftIcon={
            <Icon as={Info} boxSize={4} strokeWidth={2.25} color={muted} />
          }
          px={2}
          h='28px'
          borderRadius='md'
          bg='transparent'
          _hover={{ bg: 'blackAlpha.50', borderColor: text }}
          _dark={{
            borderColor: 'whiteAlpha.300',
            _hover: { bg: 'whiteAlpha.100', borderColor: 'whiteAlpha.500' },
          }}
        >
          Job details
        </Button>
      </PopoverTrigger>
      <PopoverContent
        w='min(340px, calc(100vw - 32px))'
        maxH='min(70vh, 28rem)'
        overflowY='auto'
        borderColor={border}
        zIndex='popover'
      >
        <PopoverArrow />
        <PopoverBody py={3}>
          <JobMetadataDetails job={job} agentsById={agentsById} />
        </PopoverBody>
      </PopoverContent>
    </Popover>
  );
}

function SummaryCell({ label, children }) {
  const { muted } = useDashboardTheme();
  if (!children) return null;
  return (
    <Box minW={0}>
      <Text
        fontSize='10px'
        fontWeight='semibold'
        letterSpacing='0.04em'
        textTransform='uppercase'
        color={muted}
        mb={0.5}
      >
        {label}
      </Text>
      {children}
    </Box>
  );
}

function ResourceNavLink({ href, children }) {
  const { dashboard } = useDashboardTheme();
  const accent = dashboard?.accent?.interactiveForeground;
  if (!href) return children;
  return (
    <Link
      as={RouterLink}
      to={href}
      color={accent || 'blue.500'}
      fontWeight='medium'
      textDecoration='underline'
      textUnderlineOffset='2px'
      _hover={{ opacity: 0.85 }}
      noOfLines={1}
      title={typeof children === 'string' ? children : undefined}
    >
      {children}
    </Link>
  );
}

function useJobSubjectDisplay(job, { canOpenTrustAnchors = false } = {}) {
  const { workspaceId } = useWorkspace();
  const [label, setLabel] = useState(null);
  const [missing, setMissing] = useState(false);
  const [accessDenied, setAccessDenied] = useState(false);
  const subjectType = job?.subjectType ? String(job.subjectType) : '';
  // Deny trust-anchor navigation synchronously so the first paint never
  // briefly renders an "Open trust anchor" link for managers/viewers.
  const trustAnchorDenied =
    subjectType === 'trust_anchor' && !canOpenTrustAnchors;

  useEffect(() => {
    setLabel(null);
    setMissing(false);
    setAccessDenied(false);
    if (!workspaceId || !job?.subjectId || !subjectType || trustAnchorDenied) {
      return undefined;
    }
    let cancelled = false;
    const controller = new AbortController();
    const id = String(job.subjectId);

    const load = async () => {
      try {
        if (subjectType === 'managed_certificate') {
          const data = await getCertificate(workspaceId, id, {
            signal: controller.signal,
          });
          const cert = data?.certificate || data;
          const name =
            cert?.commonName ||
            cert?.sourceRef ||
            (Array.isArray(cert?.subjectAltNames)
              ? cert.subjectAltNames[0]
              : null);
          if (!cancelled) setLabel(name || null);
          return;
        }
        if (subjectType === 'trust_anchor') {
          // GET /certops/trust-anchors requires trust_anchor.manage (admin).
          const data = await listTrustAnchors(workspaceId, {
            signal: controller.signal,
          });
          const items = Array.isArray(data?.items) ? data.items : [];
          const anchor = items.find(item => String(item.id) === id);
          if (!cancelled) {
            if (!anchor) setMissing(true);
            else {
              setLabel(
                anchor.name ||
                  anchor.subjectCommonName ||
                  anchor.fingerprintSha256 ||
                  null
              );
            }
          }
        }
      } catch (err) {
        if (cancelled || err?.name === 'CanceledError') return;
        if (err?.response?.status === 403) {
          setAccessDenied(true);
          return;
        }
        if (err?.response?.status === 404) setMissing(true);
      }
    };
    load();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [workspaceId, job?.subjectId, subjectType, trustAnchorDenied]);

  return {
    label,
    missing,
    accessDenied: trustAnchorDenied || accessDenied,
  };
}

/**
 * Scannable execution context shown when a job row is expanded.
 */
function ApplianceHistory({ job, workspaceId }) {
  if (
    job.operation !== 'execute-deployment-destination' ||
    (job.workspaceId && job.workspaceId !== workspaceId) ||
    (job.mode && job.mode !== 'real')
  )
    return null;
  const execution = job.payload?.deploymentDestinationExecution;
  const linked = execution?.validationJobId;
  const link =
    workspaceId &&
    execution?.version === 1 &&
    linked !== job.id &&
    typeof linked === 'string' &&
    /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(linked);
  const steps = [
    ['Requested', job.createdAt],
    ['Approved', job.approvedAt],
    ['Execution started', job.startedAt],
    ['Job ended', job.completedAt],
  ].filter(
    ([, value]) =>
      typeof value === 'string' && Number.isFinite(Date.parse(value))
  );
  if (!link && !steps.length) return null;
  return (
    <Box gridColumn={{ sm: '1 / -1' }}>
      <SummaryCell label='Deployment history'>
        <VStack align='stretch' spacing={1} fontSize='sm'>
          {link && (
            <Link
              as={RouterLink}
              textDecoration='underline'
              to={`/certops/jobs?${new URLSearchParams({ workspace: workspaceId, job: linked })}`}
            >
              Review validation job
            </Link>
          )}
          {steps.map(([label, value]) => (
            <Box key={label}>
              <Text as='span' fontWeight='medium'>
                {label}
              </Text>{' '}
              <time dateTime={value}>{formatDateTime(value)}</time>
            </Box>
          ))}
          {(job.startedAt || job.completedAt) && (
            <Text>
              Import and binding times are not recorded separately. Check agent
              output for individual steps.
            </Text>
          )}
        </VStack>
      </SummaryCell>
    </Box>
  );
}

function ApplianceExecutionEvidence({ job, workspaceId }) {
  const { text } = useDashboardTheme();
  if (
    job.operation !== 'execute-deployment-destination' ||
    (job.workspaceId && job.workspaceId !== workspaceId) ||
    (job.mode && job.mode !== 'real')
  )
    return null;

  if (
    job.status === 'orphaned_unknown_effect' ||
    job.needsOperatorReconciliation
  ) {
    return (
      <SummaryCell label='Appliance distribution'>
        <Text fontSize='sm' color={text}>
          The appliance may have changed. Request a read-only observation of the
          current binding and served certificate. Compare the observed SHA-256
          and every listener with the validation job. If they differ, keep the
          change on hold and contact the appliance owner. Resolve ownership
          before submitting another change.
        </Text>
      </SummaryCell>
    );
  }

  const execution = job.resultMetadata?.deploymentDestinationExecution;
  const receipt = execution?.receipt;
  const outcome = receipt?.outcome;
  const services = outcome?.verifiedServiceRefs;
  const isDigest = value =>
    typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (
    job.status !== 'succeeded' ||
    execution?.version !== 1 ||
    receipt?.version !== 1 ||
    outcome?.state !== 'confirmed' ||
    !isDigest(outcome.verifiedFingerprintSha256) ||
    !isDigest(outcome.verificationSha256) ||
    !Array.isArray(services) ||
    services.length < 1 ||
    services.length > 8 ||
    new Set(services).size !== services.length ||
    !services.every(
      service =>
        typeof service === 'string' &&
        /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(service)
    )
  ) {
    return null;
  }

  const scope = job.payload?.deploymentDestination;
  const plan = job.payload?.deploymentDestinationExecution;
  const affected = plan?.receipt?.validation?.affectedServiceRefs;
  const hasPlan = scope !== undefined || plan !== undefined;
  const sameFingerprint =
    scope?.version === 1 &&
    scope.fingerprintSha256 === outcome.verifiedFingerprintSha256;
  const sameServices =
    plan?.version === 1 &&
    plan.receipt?.version === 1 &&
    Array.isArray(affected) &&
    affected.length === services.length &&
    services.every(service => affected.includes(service));
  if (hasPlan && (!sameFingerprint || !sameServices)) {
    return (
      <Box gridColumn={{ sm: '1 / -1' }}>
        <SummaryCell label='Appliance distribution'>
          <Text role='alert' fontSize='sm' color='dashboard.state.warning'>
            {sameFingerprint
              ? 'Verified services differ from the plan or the plan is incomplete.'
              : 'The served SHA-256 fingerprint differs from the plan or the expected fingerprint is missing.'}
          </Text>
          <Text fontSize='sm'>
            Review the validation job and check each listener before retrying.
          </Text>
        </SummaryCell>
      </Box>
    );
  }

  return (
    <Box gridColumn={{ sm: '1 / -1' }}>
      <SummaryCell label='Appliance distribution'>
        <VStack align='stretch' spacing={1} color={text}>
          <Text fontSize='sm' fontWeight='medium'>
            {hasPlan
              ? 'Served certificate matches the plan'
              : 'Served certificate verified'}
          </Text>
          {hasPlan ? (
            <Box as='ul' fontSize='sm' pl={4}>
              {services.map(service => (
                <Box as='li' key={service} overflowWrap='anywhere'>
                  <Text as='span' color='dashboard.state.success' mr={2}>
                    Verified
                  </Text>
                  <Text as='span'>{service}</Text>
                </Box>
              ))}
            </Box>
          ) : (
            <Text fontSize='xs' overflowWrap='anywhere'>
              Verified services {services.join(', ')}
            </Text>
          )}
          <Text fontSize='xs'>Certificate SHA-256 fingerprint</Text>
          <CopyableId id={outcome.verifiedFingerprintSha256} />
        </VStack>
      </SummaryCell>
    </Box>
  );
}

export function JobExecutionSummary({ job, agentsById }) {
  const { workspaceId } = useWorkspace();
  const { muted, text } = useDashboardTheme();
  const canOpenTrustAnchors = useCertOpsIsWorkspaceAdmin();
  const canOpenAgents = useCertOpsCanManage();
  const subjectDisplay = useJobSubjectDisplay(job, { canOpenTrustAnchors });
  if (!job) return null;

  const agentId = resolveAgentId(job);
  const agent =
    agentId && agentsById instanceof Map
      ? agentsById.get(String(agentId))
      : null;
  const agentName = agentDisplayName(agent);
  // Prefer the fleet row UUID so Agents can match data-agent-id after load.
  // Viewers can list jobs but not GET /certops/agents; hide the dead link.
  const agentHref = canOpenAgents
    ? jobAgentHref(agent?.id || agentId, workspaceId)
    : null;
  const attemptLabel = attemptLabelFor(job);
  const subjectLabel = subjectTypeLabel(job.subjectType) || 'Subject';
  const subjectHref =
    subjectDisplay.missing || subjectDisplay.accessDenied
      ? null
      : jobSubjectHref(job.subjectType, job.subjectId, workspaceId);

  const hasAny =
    agentId ||
    job.subjectId ||
    job.source ||
    attemptLabel ||
    job.createdAt ||
    job.operation === 'execute-deployment-destination';
  if (!hasAny) return null;

  return (
    <SimpleGrid
      columns={{ base: 1, sm: 2 }}
      spacing={3}
      data-testid='job-execution-summary'
    >
      <ApplianceHistory job={job} workspaceId={workspaceId} />
      <ApplianceExecutionEvidence job={job} workspaceId={workspaceId} />
      <SummaryCell label='Agent'>
        {agentId ? (
          <Box>
            <Box fontSize='sm'>
              {!canOpenAgents ? (
                <Text
                  fontSize='sm'
                  color={muted}
                  title={AGENT_MANAGE_ONLY}
                  data-testid='agent-access-denied'
                >
                  {agentName || AGENT_MANAGE_ONLY}
                </Text>
              ) : (
                <ResourceNavLink href={agentHref}>
                  {agentName || 'Open agent'}
                </ResourceNavLink>
              )}
            </Box>
            <CopyableId id={agentId} />
          </Box>
        ) : (
          <Text fontSize='sm' color={muted}>
            Not claimed yet
          </Text>
        )}
      </SummaryCell>
      <SummaryCell label={subjectLabel}>
        {job.subjectId ? (
          <Box>
            {subjectDisplay.accessDenied ? (
              <Text
                fontSize='sm'
                color={muted}
                title={TRUST_ANCHOR_ADMIN_ONLY}
                data-testid='trust-anchor-access-denied'
              >
                {TRUST_ANCHOR_ADMIN_ONLY}
              </Text>
            ) : subjectDisplay.label ? (
              <ResourceNavLink href={subjectHref}>
                {subjectDisplay.label}
              </ResourceNavLink>
            ) : subjectHref ? (
              <ResourceNavLink href={subjectHref}>
                Open {subjectLabel.toLowerCase()}
              </ResourceNavLink>
            ) : subjectDisplay.missing ? (
              <Text fontSize='sm' color={muted}>
                Resource unavailable
              </Text>
            ) : null}
            <CopyableId id={job.subjectId} />
          </Box>
        ) : (
          <Text fontSize='sm' color={muted}>
            —
          </Text>
        )}
      </SummaryCell>
      <SummaryCell label='Source'>
        <Text fontSize='sm' color={text}>
          {job.source || '—'}
        </Text>
      </SummaryCell>
      <SummaryCell label='Attempt'>
        <Text fontSize='sm' color={text}>
          {attemptLabel || '—'}
        </Text>
      </SummaryCell>
      <SummaryCell label='Created'>
        <Text fontSize='sm' color={text}>
          {job.createdAt ? formatDateTime(job.createdAt) : '—'}
        </Text>
      </SummaryCell>
    </SimpleGrid>
  );
}

export default JobDetailsButton;
