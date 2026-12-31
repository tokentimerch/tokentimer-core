import { useEffect, useId, useRef, useState } from 'react';
import {
  Box,
  Button,
  Checkbox,
  Alert,
  AlertIcon,
  FormControl,
  FormLabel,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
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
import { jobOperationLabel, truncateId } from './certopsJobsFormat';
import {
  agentShortName,
  decisionOutcomeText,
  jobSubjectText,
} from './jobSubject.js';
import JobApprovalScope, {
  cleanupScopeAvailable,
  RenewalTargetSummary,
} from './JobApprovalScope.jsx';
import AssistantApprovalReview from './AssistantApprovalReview.jsx';
import { getJob, getApprovalReview } from './certopsJobsApi.js';
import { formatAgentLabel } from './certopsAgentLabel.js';

/**
 * Confirm dialog for approving or rejecting a job at `pending_approval`.
 * `reason` is optional free text recorded on the approval/rejection job-log
 * entry and audit row (see docs/certops's approvals guide).
 */
export default function ApprovalDecisionModal({
  isOpen,
  onClose,
  job,
  agentsById,
  decision,
  onDecide,
  workspaceId,
  certOpsPaused = false,
}) {
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    dangerButtonProps,
    primaryButtonProps,
    fieldProps,
    labelProps,
  } = useDashboardModalProps();

  const reasonId = useId();
  const cancelRef = useRef(null);
  const [reload, setReload] = useState(0);
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const jobId = job?.id;
  const scopeKey = `${workspaceId}:${jobId}`;
  const [scopeState, setScopeState] = useState(null);

  useEffect(() => {
    if (!isOpen || !workspaceId || !jobId) {
      setScopeState(null);
      return undefined;
    }
    const controller = new AbortController();
    let cancelled = false;
    setScopeState({ key: scopeKey, loading: true });
    // The Jobs list deliberately omits payloads. Always fetch the immutable
    // detail for this decision instead of approving its abbreviated summary.
    getJob(workspaceId, jobId, { signal: controller.signal })
      .then(data => {
        const detail = data?.job || data;
        if (detail?.id !== jobId || detail?.workspaceId !== workspaceId) {
          throw new Error('Approval scope identity mismatch');
        }
        if (!cancelled) setScopeState({ key: scopeKey, job: detail });
      })
      .catch(() => {
        if (!cancelled) setScopeState({ key: scopeKey, error: true });
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [isOpen, workspaceId, jobId, scopeKey, reload]);
  const [reviewState, setReviewState] = useState(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [now, setNow] = useState(Date.now());
  const assistant = Boolean(job?.requestedByConnectionId);
  const confirming = decision === 'confirm';

  const reviewKey = JSON.stringify([
    workspaceId,
    job?.id,
    job?.requestedByConnectionId,
    decision,
  ]);

  useEffect(() => {
    setReviewState(null);
    setAcknowledged(false);
    if (!isOpen || (!assistant && !confirming) || !workspaceId || !job?.id)
      return;
    const controller = new AbortController();
    getApprovalReview(workspaceId, job.id, { signal: controller.signal })
      .then(result => {
        if (!controller.signal.aborted)
          setReviewState(
            (!assistant || result.review) && (!confirming || result.soloReview)
              ? {
                  key: reviewKey,
                  review: result.review,
                  soloReview: result.soloReview,
                }
              : { key: reviewKey, error: true }
          );
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setReviewState({ key: reviewKey, error: true });
      });
    return () => controller.abort();
  }, [isOpen, assistant, confirming, workspaceId, job?.id, reviewKey, reload]);

  useEffect(() => {
    if (!isOpen || !assistant) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [isOpen, assistant]);

  useEffect(() => {
    if (isOpen) {
      setReason('');
      setSubmitting(false);
    }
  }, [isOpen, jobId, workspaceId, reviewKey]);

  const approving = decision === 'approve' || confirming;
  const agentLabel = agentShortName(job?.assignedAgentId, agentsById);
  const currentScope = scopeState?.key === scopeKey ? scopeState : null;
  const scopeJob = currentScope?.job;
  const loadingScope = !currentScope || currentScope.loading;
  const jobNotPending = scopeJob && scopeJob.status !== 'pending_approval';
  const scopeUnavailable =
    approving && (!scopeJob || !cleanupScopeAvailable(scopeJob));
  const currentState = reviewState?.key === reviewKey ? reviewState : null;
  const review = currentState?.review;
  const soloReview = currentState?.soloReview;
  const soloReviewValid =
    soloReview?.canConfirm === true &&
    /^[a-f0-9]{64}$/.test(soloReview.reviewHash || '');
  const reviewValid =
    review?.canApprove === true &&
    /^[a-f0-9]{64}$/.test(review?.reviewHash || '') &&
    review?.effect &&
    review?.connection?.id === job?.requestedByConnectionId &&
    review?.current === true &&
    new Date(review.approvalExpiresAt).getTime() > now &&
    (review.connection?.expiresAt === null ||
      new Date(review.connection?.expiresAt).getTime() > now);
  const approvalBlocked =
    (assistant && !reviewValid) ||
    (confirming && !soloReviewValid) ||
    ((assistant || confirming) && !acknowledged);

  const handleClose = () => {
    if (submitting) return;
    onClose();
  };

  const handleConfirm = async () => {
    if (
      submitting ||
      scopeUnavailable ||
      jobNotPending ||
      (approving && approvalBlocked)
    )
      return;
    setSubmitting(true);
    try {
      const decisionReason = reason.trim() || undefined;
      const approvalReviewHash =
        approving && assistant ? review.reviewHash : undefined;
      const accepted = confirming
        ? await onDecide(
            decisionReason,
            approvalReviewHash,
            soloReview.reviewHash
          )
        : await onDecide(decisionReason, approvalReviewHash);
      if ((assistant || confirming) && accepted === false) {
        setReviewState({ key: reviewKey, error: true });
        setAcknowledged(false);
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      isCentered
      scrollBehavior='inside'
      initialFocusRef={cancelRef}
    >
      <ModalOverlay {...overlayProps} />
      <DashboardModalFrame
        type={approving ? 'standard' : 'danger'}
        maxW={{ base: 'calc(100vw - 24px)', md: assistant ? '880px' : '680px' }}
        maxH='calc(100vh - 48px)'
      >
        <ModalHeader {...headerProps}>
          <DashboardModalTitle>
            {confirming
              ? 'Confirm job execution'
              : approving
                ? 'Approve job'
                : 'Reject job'}
          </DashboardModalTitle>
          <DashboardModalDescription>
            {decisionOutcomeText({
              approving,
              confirming,
              agentLabel,
              paused: certOpsPaused,
            })}
          </DashboardModalDescription>
        </ModalHeader>
        <ModalCloseButton {...closeButtonProps} isDisabled={submitting} />
        <ModalBody {...bodyProps} overflowY='auto'>
          <VStack align='stretch' spacing={3}>
            {(assistant || confirming) && !currentState ? (
              <Text role='status'>
                {confirming
                  ? 'Loading confirmation review…'
                  : 'Loading assistant approval review…'}
              </Text>
            ) : null}
            {(assistant || confirming) && currentState?.error ? (
              <Alert status='warning' borderRadius='md' alignItems='flex-start'>
                <AlertIcon />
                <Box flex='1'>
                  <Text fontSize='sm'>
                    {confirming
                      ? 'The confirmation review could not load. Retry before confirming.'
                      : 'The assistant review could not load. Approval is unavailable; you can still reject this job.'}
                  </Text>
                  <Button
                    {...outlineButtonProps}
                    mt={2}
                    size='sm'
                    onClick={() => setReload(value => value + 1)}
                  >
                    Retry review
                  </Button>
                </Box>
              </Alert>
            ) : null}
            {review && !approving ? (
              <Box as='details'>
                <Box
                  as='summary'
                  cursor='pointer'
                  fontSize='sm'
                  fontWeight='semibold'
                >
                  {job?.operation === 'issue'
                    ? 'View issuance request'
                    : 'View renewal request'}
                </Box>
                <Box mt={3}>
                  <AssistantApprovalReview review={review} />
                </Box>
              </Box>
            ) : null}
            {review && approving ? (
              <AssistantApprovalReview review={review} />
            ) : null}
            {approving && review?.canApprove === false ? (
              <Text role='alert'>
                You requested this job. A different workspace manager or admin
                must approve it.
              </Text>
            ) : null}
            {approving &&
            review &&
            !reviewValid &&
            review.canApprove !== false ? (
              <Text role='alert'>
                This request cannot be approved. It changed, ended or expired,
                or its review is incomplete. Request a fresh preview.
              </Text>
            ) : null}
            {confirming && soloReview?.canConfirm === false ? (
              <Text role='alert'>
                This job is unavailable for solo confirmation. Refresh Jobs to
                review its current state.
              </Text>
            ) : null}
            {approving &&
            (assistant || confirming) &&
            (!assistant || reviewValid) &&
            (!confirming || soloReviewValid) ? (
              <Checkbox
                isChecked={acknowledged}
                onChange={event => setAcknowledged(event.target.checked)}
              >
                {confirming
                  ? 'I reviewed the exact job and authorize it to run.'
                  : 'I reviewed this request and its renewal settings and destinations.'}
              </Checkbox>
            ) : null}
            {job ? (
              <Box fontSize='sm' data-testid='approval-job'>
                <Text fontWeight='semibold' overflowWrap='anywhere'>
                  {[jobOperationLabel(job.operation), jobSubjectText(job)]
                    .filter(Boolean)
                    .join(' · ')}
                </Text>
                <Text fontSize='xs'>
                  {agentLabel ? `Agent: ${agentLabel} · ` : ''}Job{' '}
                  <Text as='span' fontFamily='mono'>
                    {truncateId(job.id)}
                  </Text>
                </Text>
              </Box>
            ) : null}
            {loadingScope ? (
              <Text fontSize='sm'>Loading approval scope...</Text>
            ) : currentScope.error ? (
              <Text role='alert' fontSize='sm'>
                Could not load exact approval scope. Close and reopen the dialog
                to retry.
              </Text>
            ) : (
              <>
                {scopeJob.operation === 'renew' &&
                scopeJob.payload?.renewalProfile ? (
                  <RenewalTargetSummary
                    plan={scopeJob.payload.renewalProfile}
                    agentLabel={formatAgentLabel(
                      scopeJob.assignedAgentId,
                      agentsById
                    )}
                  />
                ) : null}
                <JobApprovalScope job={scopeJob} />
              </>
            )}
            {jobNotPending ? (
              <Text role='alert' fontSize='sm'>
                This job is no longer pending approval. Refresh Jobs.
              </Text>
            ) : null}
            <FormControl>
              <FormLabel {...labelProps} htmlFor={reasonId}>
                Reason (optional)
              </FormLabel>
              <Textarea
                {...fieldProps}
                id={reasonId}
                maxLength={1024}
                size='sm'
                rows={2}
                value={reason}
                onChange={event => setReason(event.target.value)}
                placeholder={
                  approving
                    ? 'e.g. confirmed with the domain owner'
                    : 'e.g. wrong certificate target'
                }
              />
            </FormControl>
          </VStack>
        </ModalBody>
        <ModalFooter {...footerProps}>
          <Button
            {...outlineButtonProps}
            ref={cancelRef}
            onClick={handleClose}
            isDisabled={submitting}
          >
            Cancel
          </Button>
          <Button
            {...(approving ? primaryButtonProps : dangerButtonProps)}
            onClick={handleConfirm}
            isLoading={submitting}
            isDisabled={
              scopeUnavailable ||
              jobNotPending ||
              (approving && approvalBlocked)
            }
            loadingText={
              confirming ? 'Confirming' : approving ? 'Approving' : 'Rejecting'
            }
          >
            {confirming
              ? 'Confirm execution'
              : approving
                ? 'Approve'
                : 'Reject'}
          </Button>
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );
}
