import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  AlertDialog,
  AlertDialogBody,
  AlertDialogContent,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogOverlay,
  AlertIcon,
  Box,
  Button,
  HStack,
  Text,
  VStack,
} from '@chakra-ui/react';
import { ShieldAlert } from 'lucide-react';
import Section from '../DashboardDetailsSection.jsx';
import { cancelJob } from './certopsJobsApi.js';
import { jobStatusLabel } from './certopsJobsFormat.js';
import {
  checkIssuerRevocation,
  getIssuerRevocation,
  issuerRevocationErrorMessage,
} from './certopsIssuerRevocationApi.js';
import IssuerRevocationRequestDialog from './IssuerRevocationRequestDialog.jsx';
import {
  approvalStageText,
  caResponseText,
  CLEARED_FALLBACK_TEXT,
  confirmationText,
  directoryOriginOf,
  formatWhen,
  reasonLabel,
  requestStageText,
  revocationPollMs,
  verdictText,
} from './issuerRevocationFormat.js';

function Stage({ index, title, value, detail }) {
  return (
    <Box
      as='li'
      listStyleType='none'
      overflowWrap='anywhere'
      _notFirst={{
        borderTop: '1px solid',
        borderColor: 'dashboard.modal.border',
        pt: 2,
      }}
    >
      <Text fontSize='xs' fontWeight='semibold' textTransform='uppercase'>
        {index}. {title}
      </Text>
      <Text fontSize='sm'>{value}</Text>
      {detail ? (
        <Text fontSize='sm' color='dashboard.modal.muted'>
          {detail}
        </Text>
      ) : null}
    </Box>
  );
}

const REFUSAL_GUIDANCE = {
  issuer_policy_unavailable:
    'Check the agent revocation policy and allowed status origins.',
  issuer_identity_mismatch: 'Check the certificate and issuer fingerprints.',
  issuer_account_unavailable:
    'Check the agent account mapping and key permissions.',
  issuer_origin_denied: 'Check the approved CA directory origin.',
  issuer_ca_unreachable: 'Check connectivity from the agent to the CA.',
  issuer_pre_send_failure: 'Check the agent configuration before trying again.',
  issuer_ca_rejected:
    'Check the CA account and revocation reason with the issuer.',
};

function confirmationDetail(confirmation) {
  if (confirmation?.agentRetired && confirmation.state !== 'confirmed')
    return 'The issuing agent was retired. Check the status directly with the CA.';
  if (!confirmation || confirmation.state === 'not_started') return null;
  const observation = confirmation?.lastObservation;
  const parts = [];
  if (confirmation?.state === 'checking' && confirmation?.deadlineAt)
    parts.push(`Checking ends ${formatWhen(confirmation.deadlineAt)}.`);
  if (confirmation?.state === 'deadline_passed' && confirmation?.deadlineAt)
    parts.push(`Checking ended ${formatWhen(confirmation.deadlineAt)}.`);
  if (confirmation.checkInProgress)
    parts.push('A status check is queued or running.');
  else if (confirmation.state === 'checking' && confirmation.nextCheckAt)
    parts.push(`Next check ${formatWhen(confirmation.nextCheckAt)}.`);
  if (observation) {
    const detail = observation.detail ? ` (${observation.detail})` : '';
    parts.push(
      `Last check ${formatWhen(observation.checkedAt)}: ${verdictText(observation.verdict)}${detail}`
    );
  } else {
    parts.push('No check result yet.');
  }
  return parts.join(' ');
}

function RequestCard({ item, busy, onReconfirm, onCheckNow, onCancel }) {
  const { request, approval, caResponse, confirmation, actions = {} } = item;
  const cleared = request?.state === 'cleared' || approval?.state === 'cleared';
  const retired = confirmation?.agentRetired;
  const guidance = Object.hasOwn(REFUSAL_GUIDANCE, caResponse?.reasonCode)
    ? REFUSAL_GUIDANCE[caResponse.reasonCode]
    : null;
  return (
    <Box
      as='article'
      aria-label='CA revocation request'
      border='1px solid'
      borderColor='dashboard.modal.border'
      borderRadius='md'
      p={3}
      bg='dashboard.bg.nested'
    >
      <VStack align='stretch' spacing={3}>
        <Box fontSize='sm'>
          <Text fontWeight='semibold'>
            Reason: {reasonLabel(item.reason)}. Job status:{' '}
            {jobStatusLabel(item.jobStatus)}
          </Text>
          {item.replaced ? (
            <Text>
              This request concerns the previous certificate, identified by its
              fingerprint{' '}
              <Text as='span' fontFamily='mono' overflowWrap='anywhere'>
                {item.certificate?.fingerprintSha256 || '--'}
              </Text>
              . It does not concern the current certificate.
            </Text>
          ) : null}
        </Box>

        {cleared || request?.clearedMessage ? (
          <Alert status='warning' fontSize='sm' role='status'>
            <AlertIcon />
            {request?.clearedMessage || CLEARED_FALLBACK_TEXT}
          </Alert>
        ) : null}

        <Box as='ol' pl={0} display='grid' gap={2}>
          <Stage
            index={1}
            title='Request'
            value={
              caResponse?.state === 'not_sent'
                ? 'Ended before sending'
                : retired && request?.state === 'waiting'
                  ? 'The issuing agent was retired. Cancel this pending request.'
                  : requestStageText(request?.state)
            }
            detail={
              request?.by ? `By ${request.by}, ${formatWhen(request.at)}` : null
            }
          />
          <Stage
            index={2}
            title='Approval'
            value={approvalStageText(approval?.state)}
            detail={
              approval?.by
                ? `By ${approval.by}, ${formatWhen(approval.at)}`
                : null
            }
          />
          <Stage
            index={3}
            title='CA response'
            value={caResponseText(caResponse?.state)}
            detail={[
              caResponse?.at && `At ${formatWhen(caResponse.at)}`,
              guidance,
            ]
              .filter(Boolean)
              .join(' ')}
          />
          <Stage
            index={4}
            title='Confirmed revocation'
            value={
              retired && confirmation?.state !== 'confirmed'
                ? 'Automatic checks are unavailable.'
                : confirmationText(confirmation?.state)
            }
            detail={confirmationDetail(confirmation)}
          />
        </Box>

        {actions.reconfirm || actions.checkNow || actions.cancel ? (
          <HStack spacing={2} flexWrap='wrap'>
            {actions.reconfirm ? (
              <Button
                size='sm'
                onClick={() => onReconfirm(item)}
                isDisabled={busy}
              >
                Confirm again
              </Button>
            ) : null}
            {actions.checkNow && !retired ? (
              <Button
                size='sm'
                variant='outline'
                onClick={() => onCheckNow(item)}
                isDisabled={busy || confirmation?.checkInProgress === true}
              >
                Check status now
              </Button>
            ) : null}
            {actions.cancel ? (
              <Button
                size='sm'
                variant='outline'
                colorScheme='red'
                onClick={() => onCancel(item)}
                isDisabled={busy}
              >
                Cancel request
              </Button>
            ) : null}
          </HStack>
        ) : null}
      </VStack>
    </Box>
  );
}

export default function IssuerRevocationPanel({ workspaceId, certificateId }) {
  const [view, setView] = useState({
    status: 'loading',
    data: null,
    error: '',
  });
  const [dialog, setDialog] = useState(null);
  const [cancelTarget, setCancelTarget] = useState(null);
  const [busyJobId, setBusyJobId] = useState('');
  const [actionError, setActionError] = useState('');
  const latestRequestRef = useRef(0);
  const busyRef = useRef(false);
  const cancelRef = useRef(null);

  // Latest request wins: a stale response for a previous certificate or a
  // duplicate effect run in development is ignored.
  const reload = useCallback(async () => {
    const id = ++latestRequestRef.current;
    try {
      const data = await getIssuerRevocation(workspaceId, certificateId);
      if (id !== latestRequestRef.current) return;
      if (!data?.eligibility || !Array.isArray(data.requests)) {
        throw new Error('Unexpected response');
      }
      setView({ status: 'ready', data, error: '' });
    } catch (failure) {
      if (id !== latestRequestRef.current) return;
      if (failure?.response?.status === 404) {
        setView({ status: 'absent', data: null, error: '' });
      } else {
        setView(previous => ({
          status: 'error',
          data: previous.data,
          error: 'CA revocation status could not be loaded.',
        }));
      }
    }
  }, [workspaceId, certificateId]);

  useEffect(() => {
    setView({ status: 'loading', data: null, error: '' });
    setDialog(null);
    setCancelTarget(null);
    setActionError('');
    reload();
    return () => {
      latestRequestRef.current += 1;
    };
  }, [reload]);

  const pollMs =
    view.status === 'ready' ? revocationPollMs(view.data?.requests) : 0;

  useEffect(() => {
    if (!pollMs) return undefined;
    let timer = null;
    const stop = () => {
      clearInterval(timer);
      timer = null;
    };
    const start = () => {
      if (!timer)
        timer = setInterval(() => {
          if (document.visibilityState !== 'hidden') reload();
        }, pollMs);
    };
    const onVisibility = () => {
      if (document.visibilityState === 'hidden') {
        stop();
      } else {
        reload();
        start();
      }
    };
    if (document.visibilityState !== 'hidden') start();
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      stop();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [pollMs, reload]);

  if (view.status === 'absent') return null;
  if (!view.data) return null;
  // Without an issuance record or a request, CA revocation does not concern this
  // certificate: it was imported, or another kind of issuer or agent made it.
  if (
    !view.data.requests.length &&
    view.data.eligibility.reasons.some(({ code }) => code === 'receipt_missing')
  )
    return null;

  const runBusy = async (jobId, action) => {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusyJobId(jobId);
    setActionError('');
    try {
      await action();
      await reload();
    } catch (failure) {
      setActionError(
        issuerRevocationErrorMessage(
          failure,
          'The action could not be completed.'
        )
      );
    } finally {
      busyRef.current = false;
      setBusyJobId('');
    }
  };

  const onCheckNow = item =>
    runBusy(item.jobId, () =>
      checkIssuerRevocation(workspaceId, certificateId, item.jobId)
    );

  const onCancelConfirm = () => {
    const item = cancelTarget;
    setCancelTarget(null);
    if (item) runBusy(item.jobId, () => cancelJob(workspaceId, item.jobId));
  };

  const { data } = view;
  const certificate = data?.certificate;
  const reasons = data?.eligibility?.reasons || [];
  const eligible = data?.eligibility?.eligible === true;

  return (
    <Section
      title='CA revocation'
      enclosed
      icon={ShieldAlert}
      description='Ask the certificate authority to revoke this exact certificate. A revocation is only confirmed when the published CA status shows it.'
      contentBorder={false}
    >
      <Box data-detail-row py={2}>
        <VStack align='stretch' spacing={3}>
          {view.status === 'error' ? (
            <Alert status='error' fontSize='sm' role='alert'>
              <AlertIcon />
              <Text flex='1'>{view.error}</Text>
              <Button size='sm' onClick={reload} ml={3}>
                Retry
              </Button>
            </Alert>
          ) : null}

          {data?.topologyRedacted ? (
            <Text fontSize='xs' color='dashboard.modal.muted'>
              The CA address, agent and server names are visible to workspace
              managers.
            </Text>
          ) : data && certificate ? (
            <Text fontSize='sm' overflowWrap='anywhere'>
              CA directory:{' '}
              {directoryOriginOf(certificate.directoryOrigin) || '--'}.
              {certificate.agentName ? ` Agent: ${certificate.agentName}.` : ''}
            </Text>
          ) : null}

          {data && eligible ? (
            <Box>
              <Button
                size='sm'
                colorScheme='red'
                variant='outline'
                onClick={() => setDialog({ mode: 'request' })}
              >
                Request CA revocation
              </Button>
            </Box>
          ) : null}

          {data && !eligible && reasons.length ? (
            <Box fontSize='sm'>
              <Text fontWeight='semibold'>Not available now</Text>
              <Box as='ul' pl={5}>
                {reasons.map(reason => (
                  <li key={reason.code || reason.message}>{reason.message}</li>
                ))}
              </Box>
            </Box>
          ) : null}

          {actionError ? (
            <Alert status='error' fontSize='sm' role='alert'>
              <AlertIcon />
              {actionError}
            </Alert>
          ) : null}

          {data && data.requests.length ? (
            data.requests.map(item => (
              <RequestCard
                key={item.jobId}
                item={item}
                busy={busyJobId === item.jobId}
                onReconfirm={target =>
                  setDialog({ mode: 'review', request: target })
                }
                onCheckNow={onCheckNow}
                onCancel={setCancelTarget}
              />
            ))
          ) : data ? (
            <Text fontSize='sm' color='dashboard.modal.muted'>
              No CA revocation request for this certificate.
            </Text>
          ) : null}
        </VStack>

        {dialog ? (
          <IssuerRevocationRequestDialog
            mode={dialog.mode}
            workspaceId={workspaceId}
            certificateId={certificateId}
            overview={data}
            request={dialog.request}
            onClose={() => setDialog(null)}
            onDone={() => {
              setDialog(null);
              reload();
            }}
          />
        ) : null}

        <AlertDialog
          isOpen={Boolean(cancelTarget)}
          leastDestructiveRef={cancelRef}
          onClose={() => setCancelTarget(null)}
          isCentered
        >
          <AlertDialogOverlay />
          <AlertDialogContent>
            <AlertDialogHeader>Cancel this request?</AlertDialogHeader>
            <AlertDialogBody>
              TokenTimer stops further execution of this request. If it may
              already have reached the CA, the published CA status must still be
              checked.
            </AlertDialogBody>
            <AlertDialogFooter gap={3}>
              <Button ref={cancelRef} onClick={() => setCancelTarget(null)}>
                Keep request
              </Button>
              <Button colorScheme='red' onClick={onCancelConfirm}>
                Cancel request
              </Button>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </Box>
    </Section>
  );
}
