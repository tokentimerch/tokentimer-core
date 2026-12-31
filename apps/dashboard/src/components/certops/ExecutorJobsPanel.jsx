import CertOpsBadge from './CertOpsBadge.jsx';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useLocation } from 'react-router';
import {
  Box,
  Button,
  Collapse,
  HStack,
  Icon,
  Select,
  Text,
  Tooltip,
  VStack,
} from '@chakra-ui/react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { AssetSearchInput } from '../AssetFilters.jsx';
import ApprovalDecisionModal from './ApprovalDecisionModal.jsx';
import CreateManualJobModal from './CreateManualJobModal.jsx';
import EvidenceTimeline from './EvidenceTimeline.jsx';
import { JobDetailsButton } from './JobDetailsButton.jsx';
import JobStatusBadge from './JobStatusBadge.jsx';
import {
  approveJob,
  rejectJob,
  CERTOPS_JOB_STATUSES,
  CERTOPS_JOB_OPERATIONS,
  CERTOPS_JOB_CREATED_SINCE,
} from './certopsJobsApi.js';
import {
  formatDateTime,
  formatRelativeDateTime,
  jobListAdvisory,
  jobOperationLabel,
  jobStatusLabel,
  userFacingName,
} from './certopsJobsFormat';
import { useCertOpsCanManage } from './useCertOps.js';
import { useCertOpsJobs } from './useCertOpsJobs.js';
import { useCertOpsAgents } from './useCertOpsAgents.js';
import { formatAgentLabel, indexAgentsByAnyId } from './certopsAgentLabel.js';
import { agentShortName, jobSubjectText } from './jobSubject.js';
import DashboardPagination from '../DashboardPagination.jsx';
import {
  CERTOPS_JOB_FILTERS,
  CERTOPS_PAGE_SIZE_OPTIONS,
  useCertOpsListUrlState,
} from '../../hooks/useCertOpsUrlState.js';
import {
  DashboardActionButton,
  DashboardPanel,
  DashboardPanelHeader,
  DashboardState,
} from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { useWorkspace } from '../../utils/WorkspaceContext.jsx';
import { showError, showSuccess } from '../../utils/toast.js';

// A CA revocation is not available by default, so its two filters appear only
// once the workspace has one.
const CA_REVOCATION_OPERATIONS = [
  'revoke-from-issuer',
  'verify-issuer-revocation',
];

const JOB_SOURCE_OPTIONS = [
  'api',
  'executor',
  'system',
  'automation',
  'domain-monitor',
  'endpoint-monitor',
  'control-plane',
  'external',
  'controller_provisioning',
];

const PAUSED_CREATE_REASON =
  'Certificate operations are paused for this workspace, so new jobs are refused. Resume from the Settings tab first.';

// Statuses whose jobs are waiting on an agent claim: while the workspace is
// paused the control plane stops handing them out, so they sit in place
// rather than failing, and the row has to say so.
// Claimable wait states while paused (queued is not a JOB_STATUSES value).
const AWAITING_EXECUTION_STATUSES = new Set(['approved', 'pending', 'claimed']);

/**
 * Maps approve/reject failures to a message that explains the specific
 * gate that fired (see docs/certops's approvals guide: the non-requester
 * rule only applies to approve, and a job can legitimately race out of
 * pending_approval before the decision lands).
 */
function approvalDecisionErrorMessage(err, decision) {
  const code = err?.response?.data?.code;
  const status = err?.response?.status;
  if (code === 'CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN') {
    return 'You requested this job, so you cannot approve it yourself. Ask another workspace manager or admin to review it.';
  }
  if (code === 'CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL') {
    return 'This job already left "Pending approval" (someone else may have just decided it). Refreshing the list.';
  }
  if (status === 403 || code === 'INSUFFICIENT_ROLE') {
    return `You need workspace manager permission to ${decision} a job.`;
  }
  return (
    err?.response?.data?.error ||
    err?.message ||
    `Could not ${decision} this job.`
  );
}

function JobReasonChip({ advisory }) {
  if (!advisory) return null;
  return (
    <CertOpsBadge colorScheme={advisory.tone}>{advisory.label}</CertOpsBadge>
  );
}

/**
 * Executor-reported job list with expandable evidence timelines.
 * Read-only surface backed by the workspace job/log/evidence APIs, plus a
 * manager-only manual job creation entry point (exception path) and
 * manager-only approve/reject actions on jobs at `pending_approval`.
 *
 * `certOpsPaused` only gates job *creation*: the API refuses new work while a
 * workspace is paused, but leaves approve/reject open on purpose, because
 * rejecting a queued job is what an operator needs during the incident that
 * caused the pause.
 */
export default function ExecutorJobsPanel({
  certOpsPaused = false,
  currentUserId = null,
  jobApprovalMode,
}) {
  const location = useLocation();
  const linkedJobId = new URLSearchParams(location.search).get('job');
  const { text, muted, border, dashboard, inputBg } = useDashboardTheme();
  const rowHoverBg = dashboard.table.rowHover;
  const expandedBg = dashboard.bg.nested;
  const canManage = useCertOpsCanManage();
  const soloConfirmation = jobApprovalMode === 'solo_confirmation';
  const { agents } = useCertOpsAgents();
  const agentsById = useMemo(() => indexAgentsByAnyId(agents), [agents]);
  const { workspaceId } = useWorkspace();
  const {
    limit,
    offset,
    filters,
    setPage,
    setFilter,
    clearFilters,
    activeFilterLabels,
    hasActiveFilters,
  } = useCertOpsListUrlState({ filters: CERTOPS_JOB_FILTERS });
  const { jobs: caRevocations } = useCertOpsJobs({
    limit: 1,
    operation: CA_REVOCATION_OPERATIONS[0],
  });
  const { jobs, pagination, loading, error, refresh } = useCertOpsJobs({
    limit,
    offset,
    status: filters.status || undefined,
    operation: filters.operation || undefined,
    source: filters.source || undefined,
    q: filters.q || undefined,
    createdSince: filters.createdSince || undefined,
  });
  const hasCaRevocation = [...caRevocations, ...jobs].some(job =>
    CA_REVOCATION_OPERATIONS.includes(job.operation)
  );
  const operationOptions = CERTOPS_JOB_OPERATIONS.filter(
    value =>
      hasCaRevocation ||
      value === filters.operation ||
      !CA_REVOCATION_OPERATIONS.includes(value)
  );
  const visibleFilterLabels = activeFilterLabels.filter(
    entry => entry.key !== 'q'
  );
  const [expandedId, setExpandedId] = useState(linkedJobId);
  useEffect(() => {
    setExpandedId(linkedJobId);
  }, [linkedJobId, workspaceId]);
  const [createOpen, setCreateOpen] = useState(false);
  const [decisionTarget, setDecisionTarget] = useState(null);
  useEffect(() => {
    setDecisionTarget(null);
  }, [workspaceId]);
  const [searchResetSignal, setSearchResetSignal] = useState(0);
  // Bumped alongside the list refresh so an already-expanded row's
  // EvidenceTimeline (a separate hook instance, not something the list's own
  // refresh() touches) refetches too, instead of silently going stale while
  // the top-level "Refresh" button spins.
  const [timelineRefreshToken, setTimelineRefreshToken] = useState(0);

  const refreshAll = useCallback(() => {
    refresh();
    setTimelineRefreshToken(tick => tick + 1);
  }, [refresh]);

  const clearAllFilters = useCallback(() => {
    clearFilters();
    setSearchResetSignal(tick => tick + 1);
  }, [clearFilters]);

  const firstPage = () => setPage({ offset: 0 });
  const pageIsPastEnd = Boolean(
    pagination && pagination.total > 0 && offset >= pagination.total
  );

  const handleDecision = async (reason, reviewHash, soloReviewHash) => {
    if (!decisionTarget || !workspaceId) return;
    const { job, decision } = decisionTarget;
    const rejecting = decision === 'reject';
    const decide = rejecting ? rejectJob : approveJob;
    try {
      await decide(workspaceId, job.id, {
        reason,
        ...(reviewHash ? { reviewHash } : {}),
        ...(soloReviewHash ? { soloReviewHash } : {}),
      });
      showSuccess(
        rejecting
          ? 'Job rejected'
          : decision === 'confirm'
            ? 'Execution confirmed'
            : 'Job approved'
      );
      setDecisionTarget(null);
      refreshAll();
      return true;
    } catch (err) {
      showError(
        rejecting
          ? 'Reject failed'
          : decision === 'confirm'
            ? 'Confirmation failed'
            : 'Approve failed',
        approvalDecisionErrorMessage(err, decision)
      );
      if (
        err?.response?.data?.code ===
        'CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL'
      ) {
        setDecisionTarget(null);
        refreshAll();
      }
      return false;
    }
  };

  return (
    <DashboardPanel>
      <DashboardPanelHeader
        title='Jobs'
        description='Certificate work done by your agents or reported through the API'
        action={
          <HStack spacing={2}>
            {canManage ? (
              <Tooltip
                label={certOpsPaused ? PAUSED_CREATE_REASON : undefined}
                isDisabled={!certOpsPaused}
                shouldWrapChildren
              >
                <DashboardActionButton
                  colorScheme='blue'
                  onClick={() => setCreateOpen(true)}
                  isDisabled={certOpsPaused}
                >
                  Create manual job
                </DashboardActionButton>
              </Tooltip>
            ) : null}
            <DashboardActionButton
              variant='outline'
              onClick={refreshAll}
              isLoading={loading}
            >
              Refresh
            </DashboardActionButton>
          </HStack>
        }
      />
      {linkedJobId && !jobs.some(job => job.id === linkedJobId) ? (
        <Box mb={4} p={3} bg={expandedBg} borderRadius='md'>
          <Text fontSize='sm' fontWeight='semibold' mb={2}>
            Linked job
          </Text>
          <EvidenceTimeline
            key={`${workspaceId}:${linkedJobId}`}
            jobId={linkedJobId}
            refreshToken={timelineRefreshToken}
            onJobChanged={refresh}
          />
        </Box>
      ) : null}
      {canManage && certOpsPaused ? (
        <Text fontSize='xs' color={muted} mb={2}>
          {PAUSED_CREATE_REASON} You can still approve, reject, or cancel
          eligible jobs.
        </Text>
      ) : null}
      <HStack spacing={2} mb={3} flexWrap='wrap' align='center'>
        <AssetSearchInput
          value={filters.q}
          onCommit={value => setFilter('q', value)}
          resetSignal={searchResetSignal}
          inputBg={inputBg}
          inputBorder={border}
          placeholderColor={muted}
          searchIconColor={muted}
          placeholder='Search job ID, certificate, agent, trust anchor...'
        />
        <Select
          size='sm'
          maxW='180px'
          value={filters.status}
          onChange={event => setFilter('status', event.target.value)}
          aria-label='Filter by job status'
        >
          <option value=''>All statuses</option>
          {CERTOPS_JOB_STATUSES.map(value => (
            <option key={value} value={value}>
              {value === 'approved'
                ? 'Approved (queued)'
                : jobStatusLabel(value)}
            </option>
          ))}
        </Select>
        <Select
          size='sm'
          maxW='200px'
          value={filters.operation}
          onChange={event => setFilter('operation', event.target.value)}
          aria-label='Filter by job operation'
        >
          <option value=''>All operations</option>
          {operationOptions.map(value => (
            <option key={value} value={value}>
              {jobOperationLabel(value)}
            </option>
          ))}
        </Select>
        <Select
          size='sm'
          maxW='180px'
          value={filters.source}
          onChange={event => setFilter('source', event.target.value)}
          aria-label='Filter by job source'
        >
          <option value=''>All sources</option>
          {JOB_SOURCE_OPTIONS.map(value => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </Select>
        <Select
          size='sm'
          maxW='180px'
          value={filters.createdSince}
          onChange={event => setFilter('createdSince', event.target.value)}
          aria-label='Filter by created time'
        >
          <option value=''>Any time</option>
          {CERTOPS_JOB_CREATED_SINCE.map(entry => (
            <option key={entry.value} value={entry.value}>
              {entry.label}
            </option>
          ))}
        </Select>
      </HStack>
      {visibleFilterLabels.length > 0 || filters.q ? (
        <HStack spacing={2} mb={3} flexWrap='wrap' align='center'>
          <Text fontSize='xs' color={muted}>
            Filtered by{' '}
            {[
              ...(filters.q ? [{ label: 'Search', value: filters.q }] : []),
              ...visibleFilterLabels,
            ]
              .map(entry => `${entry.label}: ${entry.value}`)
              .join(', ')}
          </Text>
          <Button size='xs' variant='ghost' onClick={clearAllFilters}>
            Clear filters
          </Button>
        </HStack>
      ) : null}
      {loading && jobs.length === 0 ? (
        <DashboardState type='loading' title='Loading executor jobs...' />
      ) : error ? (
        <Text fontSize='sm' color={dashboard.state.danger}>
          {error}
        </Text>
      ) : jobs.length === 0 ? (
        pageIsPastEnd ? (
          // A shared link can outlive the page it pointed at. Saying "no jobs"
          // here would be a different claim than the one that is true.
          <DashboardState
            title='This page is past the end of the list'
            description='The jobs this link pointed at have moved or aged out.'
            py={6}
            action={
              <Button size='xs' variant='ghost' onClick={firstPage}>
                Back to the first page
              </Button>
            }
          />
        ) : (
          <DashboardState
            title={
              hasActiveFilters
                ? 'No jobs match these filters'
                : 'No certificate jobs yet'
            }
            description={
              hasActiveFilters
                ? 'Clear the filters above to see every job this workspace has recorded.'
                : 'Create a manual job, configure automatic renewal, or use your own executor to report certificate lifecycle work.'
            }
            py={6}
          />
        )
      ) : (
        <VStack align='stretch' spacing={1}>
          {jobs.map(job => {
            const isOpen = expandedId === job.id;
            const awaitingApproval = job.status === 'pending_approval';
            const approvalLabel =
              job.approvalAuthority === 'solo_confirmation'
                ? 'Confirmed'
                : 'Approved';
            const canReviewSolo =
              soloConfirmation && job.soloConfirmationEligible === true;
            const stalledByPause =
              certOpsPaused && AWAITING_EXECUTION_STATUSES.has(job.status);
            const agentId = job.assignedAgentId || job.claimedByAgentId;
            const agentName = agentShortName(agentId, agentsById);
            const agentLabel = formatAgentLabel(agentId, agentsById);
            const subject =
              jobSubjectText(job) ||
              (job.source ? `Source: ${job.source}` : '');
            const advisory = jobListAdvisory(job);
            const selfRequested =
              job.isAutomationTokenCreator ||
              (currentUserId != null &&
                job.requestedByUserId != null &&
                String(job.requestedByUserId) === String(currentUserId));
            const targetLine = [subject, agentLabel && `Agent: ${agentLabel}`]
              .filter(Boolean)
              .join(' · ');
            return (
              <Box key={job.id} borderColor={border}>
                <Box
                  px={2}
                  py={2}
                  borderRadius='md'
                  cursor='pointer'
                  _hover={{ bg: rowHoverBg }}
                  role='button'
                  tabIndex={0}
                  aria-expanded={isOpen}
                  onClick={() =>
                    setExpandedId(current =>
                      current === job.id ? null : job.id
                    )
                  }
                  onKeyDown={event => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      setExpandedId(current =>
                        current === job.id ? null : job.id
                      );
                    }
                  }}
                >
                  <HStack
                    w='full'
                    spacing={2}
                    align='center'
                    flexWrap={{ base: 'wrap', md: 'nowrap' }}
                  >
                    <Icon
                      as={isOpen ? ChevronDown : ChevronRight}
                      boxSize={3.5}
                      color={muted}
                      flexShrink={0}
                    />
                    <Text
                      fontSize='sm'
                      fontWeight='semibold'
                      flexShrink={0}
                      noOfLines={1}
                    >
                      {jobOperationLabel(job.operation)}
                    </Text>
                    <JobStatusBadge job={job} />
                    <Text
                      fontSize='xs'
                      color={muted}
                      flexShrink={0}
                      title={formatDateTime(job.createdAt)}
                    >
                      {formatRelativeDateTime(job.createdAt)}
                    </Text>
                    <Box flex='1' minW={0} />
                    {stalledByPause ? (
                      <Text fontSize='xs' color={muted} flexShrink={0}>
                        Not executable while paused
                      </Text>
                    ) : null}
                    {job.approvedByUserId ? (
                      <Tooltip
                        label={`${approvalLabel} by ${userFacingName(
                          job.approvedByUserId,
                          job.approvedByDisplayName
                        )}${
                          job.approvedAt
                            ? ` at ${formatDateTime(job.approvedAt)}`
                            : ''
                        }`}
                      >
                        <Text fontSize='xs' color={muted} flexShrink={0}>
                          {approvalLabel}
                        </Text>
                      </Tooltip>
                    ) : null}
                    {job.requestedViaAutomationToken ? (
                      <Text fontSize='xs'>Automation token request</Text>
                    ) : null}
                    {job.requestedByConnectionId ? (
                      <Text fontSize='xs'>Assistant request</Text>
                    ) : null}
                    {canManage && awaitingApproval ? (
                      <HStack
                        spacing={1}
                        flexShrink={0}
                        onClick={event => event.stopPropagation()}
                        onKeyDown={event => event.stopPropagation()}
                      >
                        <Button
                          size='xs'
                          colorScheme='green'
                          isDisabled={selfRequested && !canReviewSolo}
                          onClick={() =>
                            setDecisionTarget({
                              job,
                              decision: canReviewSolo ? 'confirm' : 'approve',
                            })
                          }
                        >
                          {canReviewSolo ? 'Confirm execution' : 'Approve'}
                        </Button>
                        <Button
                          size='xs'
                          colorScheme='red'
                          variant='outline'
                          onClick={() =>
                            setDecisionTarget({ job, decision: 'reject' })
                          }
                        >
                          Reject
                        </Button>
                      </HStack>
                    ) : null}
                    <Box
                      flexShrink={0}
                      onClick={event => event.stopPropagation()}
                      onKeyDown={event => event.stopPropagation()}
                    >
                      <JobDetailsButton job={job} agentsById={agentsById} />
                    </Box>
                  </HStack>
                  {targetLine ? (
                    <Text
                      ml={6}
                      mt={1}
                      fontSize='xs'
                      color={muted}
                      noOfLines={1}
                      title={targetLine}
                    >
                      <Text as='span' color={text} fontWeight='medium'>
                        {subject}
                      </Text>
                      {subject && agentName ? ' · ' : ''}
                      {agentName ? `Agent: ${agentName}` : ''}
                    </Text>
                  ) : null}
                  {canManage &&
                  awaitingApproval &&
                  selfRequested &&
                  !canReviewSolo ? (
                    <Text ml={6} mt={1} fontSize='xs' color={muted}>
                      {job.isAutomationTokenCreator
                        ? 'A different manager or admin must approve requests made with your token.'
                        : 'A different workspace manager or admin must approve your request.'}
                    </Text>
                  ) : null}
                  {!isOpen && advisory ? (
                    <Box ml={6} mt={1}>
                      <JobReasonChip advisory={advisory} />
                    </Box>
                  ) : null}
                </Box>
                <Collapse in={isOpen} animateOpacity>
                  <Box
                    mt={1}
                    mb={2}
                    ml={5}
                    pl={3}
                    py={2}
                    bg={expandedBg}
                    borderRadius='md'
                  >
                    {isOpen ? (
                      <EvidenceTimeline
                        jobId={job.id}
                        refreshToken={timelineRefreshToken}
                        onJobChanged={refresh}
                        embedded
                      />
                    ) : null}
                  </Box>
                </Collapse>
              </Box>
            );
          })}
          {pagination ? (
            <Box px={2} pt={2}>
              <DashboardPagination
                limit={pagination.limit || limit}
                offset={offset}
                total={pagination.total}
                pageSizeOptions={CERTOPS_PAGE_SIZE_OPTIONS}
                noun='jobs'
                onChange={setPage}
              />
            </Box>
          ) : null}
        </VStack>
      )}
      <CreateManualJobModal
        isOpen={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={refreshAll}
        offerAcmeStoreIssue
      />
      <ApprovalDecisionModal
        isOpen={Boolean(decisionTarget)}
        onClose={() => setDecisionTarget(null)}
        workspaceId={workspaceId}
        job={decisionTarget?.job}
        agentsById={agentsById}
        decision={decisionTarget?.decision}
        onDecide={handleDecision}
        certOpsPaused={certOpsPaused}
      />
    </DashboardPanel>
  );
}
