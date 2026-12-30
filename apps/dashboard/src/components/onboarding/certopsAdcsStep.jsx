import { useEffect, useState } from 'react';
import { FiRefreshCw } from 'react-icons/fi';
import { Link as RouterLink, useInRouterContext } from 'react-router';
import { Box, HStack, Text, VStack } from '@chakra-ui/react';
import { DashboardActionButton } from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import StepFrame from './StepFrame.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import { WAIT_POLL_MS, useSummaryPolling } from './useSummaryPolling.js';
import {
  chooseIssuer,
  reopenGuide,
  reopenStoreRequest,
  restoreWindowsIssueRequest,
  stashWindowsIssueRequest,
} from './certopsScope.js';
import { CopyBlock } from './blocks.jsx';
import { agentConfigPathFor, agentRestartCommandFor } from './certopsConfig.js';
import ExistingIssuerPick, { reusableIssuers } from './ExistingIssuerPick.jsx';
import {
  agentFitsSetup,
  agentOnPlatform,
  pickSetupAgent,
  windowsDestinationFor,
} from './certopsMatrix.js';
import {
  ADCS_REAL_ENROLLMENT_BLOCK,
  adcsFailureAdvice,
  adcsIssuerState,
  buildCaConfig,
  issuerExistedBefore,
  issuerNeedsRecheck,
  scopeAdcs,
  scopeStoreIssuance,
  storeIssuanceStage,
} from './adcsModel.js';
import {
  WORKER_NOTE,
  overdueEnrollmentsMessage,
} from './certopsWorkerMessages.js';
import WorkerWarning from './WorkerWarning.jsx';
import { ApprovalWaitPanel } from './approvalPolicy.jsx';
import JobActivity, { JobTimelineList } from './JobActivity.jsx';
import { Callout, StatusPanel, StatusTag, StepCard } from './panels.jsx';
import AdcsIssuerWizard from '../certops/AdcsIssuerWizard.jsx';
import AdcsProfileWizard from '../certops/AdcsProfileWizard.jsx';
import AdcsStoreIssueDialog from '../certops/AdcsStoreIssueDialog.jsx';
import { useAdcsStoreIssueAttempts } from '../certops/AdcsStoreIssueAttempts.jsx';
import {
  cancelEnrollment,
  enrollmentStateLabel,
  listIssuers,
} from '../certops/certopsEnrollmentsApi.js';
import { getWorkspaceCertOpsPauseState } from '../certops/certopsApi.js';
import { listAllIssuers } from '../certops/certopsFormat.js';
import { adcsRecheckLink } from '../certops/adcsIssuerLink.js';
import AdcsPostPinCheck from './AdcsPostPinCheck.jsx';

/**
 * Status of the part of AD CS setup the server can see. Enrollment itself
 * needs a real CA, so it is never reported as working from here.
 */
export function adcsStatus({ adcs, agentDeclares }) {
  const issuers = adcs?.issuers || [];
  const confirmed = issuers.filter(
    i => i.confirmed && i.safe && !issuerNeedsRecheck(i)
  );
  return {
    agent: Boolean(agentDeclares),
    issuer: confirmed.length > 0,
    unsafe: issuers.filter(i => i.confirmed === false && i.safe === false),
    profile: (adcs?.profiles || 0) > 0,
    // Whether a profile of these issuers is attached to a certificate. Null
    // when the server does not say, so nothing is claimed either way.
    attached: typeof adcs?.attached === 'number' ? adcs.attached > 0 : null,
  };
}

// Capability states in which this person cannot add an issuer here.
const BLOCKED_STATES = new Set([
  'role_handoff',
  'upgrade',
  'hidden',
  'runbook',
]);

function adcsBlocker(capabilities) {
  const cap = (capabilities?.items || []).find(c => c.id === 'certops.adcs');
  if (!cap || !BLOCKED_STATES.has(cap.state)) return null;
  return (
    cap.blockers?.[0]?.remediation ||
    'Ask a workspace manager or owner to complete this step.'
  );
}

function Row({ n, done, label, hint, children }) {
  const { muted } = useDashboardTheme();
  return (
    <StepCard n={n} title={label} status={done ? 'done' : undefined}>
      {done ? null : (
        <HStack align='start' spacing={2}>
          <StatusTag>To do</StatusTag>
          {hint ? (
            <Text fontSize='xs' color={muted}>
              {hint}
            </Text>
          ) : null}
        </HStack>
      )}
      {children}
    </StepCard>
  );
}

// The router is absent in some isolated renders; the link is only a shortcut.
// It takes its own line, also under the text of a panel.
function PageLink({ to, children }) {
  const inRouter = useInRouterContext();
  if (!inRouter) return null;
  return (
    <Box mt={2}>
      <DashboardActionButton
        as={RouterLink}
        to={to}
        variant='outline'
        size='sm'
      >
        {children}
      </DashboardActionButton>
    </Box>
  );
}

/** What the panel says for each stage of the store installation. */
function storeIssuancePanel(stage, issuance) {
  const state = issuance?.enrollmentState;
  switch (stage) {
    case 'installed':
      return {
        status: 'success',
        title: 'Installed in Windows store',
        text: 'The certificate and key were verified in LocalMachine\\My. Service activation is separate. Automatic renewal is off. To turn it on, open this certificate in Certificate Management and choose Set up automatic renewal.',
      };
    case 'closed':
      return {
        status: 'warning',
        title: 'The certificate is not installed',
        text: `The request is closed (${enrollmentStateLabel(state)}). Read what happened below and fix the cause, then request again.${
          state === 'denied'
            ? ''
            : ' If the request reached your CA, check there first that it did not issue a certificate.'
        }`,
      };
    case 'unsent':
      return issuance.jobStatus === 'blocked'
        ? {
            status: 'warning',
            title: 'The agent is still in dry run',
            text: 'The agent refused the request and sent nothing to your CA. Turn on real enrollment as shown above, restart the agent, then request again.',
          }
        : {
            status: 'warning',
            title: 'The request was not approved',
            text: 'Nothing was sent to your CA. Read the reason below, then request again.',
          };
    case 'open':
      return {
        status: 'warning',
        title: 'Check this request before you ask again',
        text: `This request stopped, but its enrollment is still open (${enrollmentStateLabel(state)}). Your CA may already have the request, so asking again could issue a second certificate. Open Renewals to see what you can do: the request is under AD CS issuers, in the Enrollments list. Before you cancel it, check that your CA did not issue a certificate. Then come back here.`,
      };
    case 'waiting':
      return {
        status: 'info',
        title: 'Waiting for your CA',
        text: 'The CA has the request and has not issued the certificate yet. If the template needs a CA manager to approve it, approve it on the CA. TokenTimer then installs the certificate.',
      };
    case 'retrying':
      return {
        status: 'info',
        title: 'TokenTimer will try again',
        text: 'The job below did not finish. TokenTimer continues this request on its own, with a new job. You can wait here.',
      };
    default:
      return {
        status: 'info',
        title: 'Issuance requested',
        text: 'The agent requests the certificate from your CA and installs it. You can follow the job here.',
      };
  }
}

/** The store installation of this setup: its state and its job, live. */
function StoreIssuance({
  workspaceId,
  jobId,
  issuance,
  onFinal,
  onAgain,
  againBusy,
  againError,
}) {
  const stage = storeIssuanceStage(issuance);
  const panel = storeIssuancePanel(stage, issuance);
  const status = issuance?.jobStatus;
  // Job approval holds the later attempts of a request too.
  const needsApproval =
    ['running', 'waiting', 'retrying'].includes(stage) &&
    (status === 'pending_approval' || issuance?.awaitingApproval === true);
  return (
    <>
      {needsApproval ? (
        <ApprovalWaitPanel job={{ status: 'pending_approval' }} />
      ) : (
        <StatusPanel
          status={panel.status}
          title={panel.title}
          testId='adcs-store-issuance'
        >
          {panel.text}
          {stage === 'open' ? (
            <PageLink
              to={adcsRecheckLink({
                workspaceId,
                issuerId: issuance.issuerId,
              })}
            >
              Open Renewals
            </PageLink>
          ) : null}
        </StatusPanel>
      )}
      {againError ? (
        <StatusPanel status='error' testId='adcs-store-again-error'>
          {againError}
        </StatusPanel>
      ) : null}
      {stage === 'closed' || stage === 'unsent' ? (
        <PrimaryButton onClick={onAgain} isLoading={againBusy}>
          Request again
        </PrimaryButton>
      ) : null}
      <JobActivity
        workspaceId={workspaceId}
        jobId={jobId}
        title='What happened to this request'
        knownStatus={status}
        onFinal={stage === 'installed' ? undefined : onFinal}
      />
      <PageLink
        to={`/certops/jobs?workspace=${encodeURIComponent(workspaceId)}&job=${encodeURIComponent(jobId)}`}
      >
        Open issuance job
      </PageLink>
    </>
  );
}

function IssuerBody({
  state,
  ready,
  ca,
  saved,
  agentName,
  disabledReason,
  onOpen,
  workspaceId,
  agent,
  onChanged,
}) {
  const { muted } = useDashboardTheme();
  // A check started here stays on screen once it passed, with its job.
  const [checkedId, setCheckedId] = useState('');
  if (ready) {
    const i = state.issuer;
    const pair =
      i.caConfig && i.template ? `${i.caConfig}, template ${i.template}` : '';
    return (
      <VStack align='stretch' spacing={3}>
        <Text fontSize='sm' data-testid='adcs-issuer-ready'>
          {i.name} passed the CA check and its CA certificate is pinned.
          {pair ? ` ${pair}.` : ''}
        </Text>
        {issuerNeedsRecheck(i) || checkedId === i.id ? (
          <AdcsPostPinCheck
            key={`${workspaceId}:${i.id}:${agent?.id || ''}`}
            workspaceId={workspaceId}
            issuer={i}
            agent={agent}
            disabledReason={disabledReason}
            onStarted={() => setCheckedId(i.id)}
            onChanged={onChanged}
          />
        ) : null}
      </VStack>
    );
  }
  const advice =
    state.kind === 'failed' ? adcsFailureAdvice(state.issuer) : null;
  return (
    <VStack align='stretch' spacing={3}>
      {advice ? (
        <StatusPanel
          status='warning'
          title={`${state.issuer.name} did not pass the check`}
          testId='adcs-issuer-failed'
        >
          {advice.pair ? `${advice.pair}. ` : ''}
          {advice.reasons.length > 0
            ? `Reason: ${advice.reasons.join('; ')}. `
            : 'The agent gave no reason. '}
          {advice.action}
        </StatusPanel>
      ) : null}
      {state.kind === 'pending' ? (
        <StatusPanel
          status='info'
          title='Waiting for the check'
          testId='adcs-issuer-pending'
        >
          {state.issuer.name} has not reported a verdict. Make sure the agent is
          online and its enrollment rule names this CA and template, then add
          the issuer again.
        </StatusPanel>
      ) : null}
      {state.kind === 'unpinned' ? (
        <StatusPanel
          status='info'
          title='Check passed, CA certificate not chosen'
          testId='adcs-issuer-unpinned'
        >
          Open this issuer in Renewals, verify its CA certificate independently,
          and choose Use this certificate to finish setting it up.
          <PageLink
            to={adcsRecheckLink({
              workspaceId,
              issuerId: state.issuer.id,
            })}
          >
            Open {state.issuer.name} in Renewals
          </PageLink>
        </StatusPanel>
      ) : null}
      <Callout
        kind='before'
        title='Have these ready'
        items={[
          ca.ok
            ? `CA: ${ca.caConfig}`
            : 'CA: the server name and CA name from the Certification Authority console',
          `Template: ${saved.template || 'WebServer'} (common name)`,
          `Agent: ${agentName || 'the Windows agent from the previous step'}, joined to the domain (not a domain controller), with adcs-enroll-v1, an enrollment rule for that CA and template, and Enroll on the template for its computer account`,
        ]}
      />
      <HStack justify='flex-end' flexWrap='wrap'>
        {disabledReason ? (
          <Text fontSize='xs' color={muted} data-testid='adcs-issuer-disabled'>
            {disabledReason}
          </Text>
        ) : null}
        <PrimaryButton
          onClick={onOpen}
          isDisabled={Boolean(disabledReason)}
          data-testid='adcs-add-issuer'
        >
          {state.kind === 'failed' ? 'Add the issuer again' : 'Add the issuer'}
        </PrimaryButton>
      </HStack>
    </VStack>
  );
}

export default function AdcsStep({ ctx }) {
  const { muted } = useDashboardTheme();
  const { attempts: storeIssueAttempts, attempt: storeIssueAttempt } =
    useAdcsStoreIssueAttempts(ctx.workspaceId);
  const saved = certopsProgress(ctx);
  const certops = ctx.summary?.certops;
  // Only agents on a Windows host can enroll; a Linux agent of the same
  // workspace is neither counted nor listed here.
  const agents = (certops?.agents?.items || []).filter(a =>
    agentOnPlatform(a, 'windows')
  );
  // Only an issuer made in this session counts, or the one the operator
  // chose with "My Microsoft CA issuer is already set up".
  const chosenIssuerId = saved.chosenIssuerId || '';
  const adcs = scopeAdcs(certops?.adcs, chosenIssuerId);
  const status = adcsStatus({
    adcs,
    agentDeclares: agents.some(
      a =>
        a.livenessState === 'live' &&
        (!saved.chosenAgentId || saved.chosenAgentId === a.id) &&
        (a.declaredCapabilities || []).includes('adcs-enroll-v1')
    ),
  });
  const reusable = reusableIssuers(certops?.adcs);
  // A request saves its issuer as the chosen one, also one made in this guide.
  const issuerMadeHere = (certops?.adcs?.issuers || []).some(
    i => i.id === chosenIssuerId && !issuerExistedBefore(i)
  );
  const [reuseTicked, setReuseTicked] = useState(Boolean(chosenIssuerId));
  const [choiceError, setChoiceError] = useState('');
  const state = adcsIssuerState(adcs);
  const [checking, setChecking] = useState(false);
  // Expire readiness even when this guide stays open without a summary reload.
  const [, setFreshnessTick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => setFreshnessTick(tick => tick + 1), 15000);
    return () => clearInterval(timer);
  }, []);
  const [issuerOpen, setIssuerOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [storeIssueOpen, setStoreIssueOpen] = useState(false);
  const [issuers, setIssuers] = useState([]);
  const [paused, setPaused] = useState(false);
  const ca = buildCaConfig(saved.caHost, saved.caName);
  const blocker = adcsBlocker(ctx.capabilities);
  // The agent from the earlier steps: the one that serves AD CS, or the
  // Windows agent whose gap the first row explains.
  // Explicit per session: an older session without the choice keeps IIS.
  const destination = windowsDestinationFor(saved);
  const storeOnly = destination === 'store';
  const chosen = pickSetupAgent(
    agents,
    'adcs',
    'windows',
    saved.chosenAgentId,
    destination
  );
  const agentName = chosen?.name || chosen?.hostname || '';
  const dialogAgents = agents.map(a => ({
    ...a,
    agentId: a.wireAgentId || a.agentId,
  }));

  // Same pause switch the Renewals page respects.
  useEffect(() => {
    if (!ctx.workspaceId) return undefined;
    let cancelled = false;
    getWorkspaceCertOpsPauseState(ctx.workspaceId)
      .then(data => {
        if (!cancelled) setPaused(Boolean(data?.certOpsPaused));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [ctx.workspaceId]);

  // The profile dialog picks from the pinned issuers; load them before it
  // opens so it never flashes "no issuer".
  useEffect(() => {
    if (!(status.issuer || profileOpen || storeIssueOpen) || !ctx.workspaceId)
      return undefined;
    let cancelled = false;
    listAllIssuers(listIssuers, ctx.workspaceId, { includeUnconfigured: false })
      .then(items => {
        if (!cancelled) setIssuers(items);
      })
      .catch(() => {
        if (!cancelled) setIssuers([]);
      });
    return () => {
      cancelled = true;
    };
  }, [status.issuer, profileOpen, storeIssueOpen, ctx.workspaceId]);

  // The setup summary only carries each agent's last check-in.
  const agentEvents = agents
    .filter(a => a.lastSeenAt)
    .slice(0, 3)
    .map(a => ({
      id: `agent-${a.id}`,
      at: a.lastSeenAt,
      label: `Agent ${a.hostname || a.name || 'check-in'} last seen`,
      status: a.livenessState === 'live' ? 'done' : 'waiting',
    }));
  const overdueMessage = overdueEnrollmentsMessage(certops);

  // The agent, the CA check and the attachment all show up on the server
  // without a click here: keep reading until every row is done. Dialogs read
  // on their own when they close.
  const storeIssuance = scopeStoreIssuance(adcs, saved);
  const lastRowDone = storeOnly
    ? storeIssuance?.installed === true
    : status.profile && status.attached !== false;
  useSummaryPolling(
    ctx.refresh,
    !issuerOpen &&
      !profileOpen &&
      !storeIssueOpen &&
      !(status.agent && status.issuer && lastRowDone),
    WAIT_POLL_MS
  );
  const check = async () => {
    setChecking(true);
    try {
      await ctx.refresh();
    } finally {
      setChecking(false);
    }
  };
  const refreshQuietly = () => Promise.resolve(ctx.refresh?.()).catch(() => {});

  // Reusing an issuer is the operator's choice; Continue confirms it.
  const saveIssuerChoice = async id => {
    setChoiceError('');
    try {
      await ctx.controller.update(session =>
        reopenGuide({
          ...session.progress,
          certops: chooseIssuer(session.progress?.certops, 'adcs', id),
        })
      );
      await ctx.refresh();
    } catch (e) {
      setChoiceError(e.message || 'Could not save your choice.');
    }
  };
  const confirmIssuer = async () => {
    setChoiceError('');
    // This click finishes the step, so the page must not wait for another.
    ctx.release?.();
    try {
      await saveCertops(ctx, { chosenIssuerConfirmed: chosenIssuerId });
    } catch (e) {
      setChoiceError(e.message || 'Could not save your progress.');
    }
  };
  const confirmed =
    Boolean(chosenIssuerId) && saved.chosenIssuerConfirmed === chosenIssuerId;
  const scopedIds = new Set((adcs?.issuers || []).map(i => i.id));
  const storeAgentLive =
    chosen?.livenessState === 'live' &&
    agentFitsSetup(chosen, 'adcs', 'windows', 'store');
  const [againBusy, setAgainBusy] = useState(false);
  const [againError, setAgainError] = useState('');
  // The stopped request is closed on the server first, so it can never install
  // a certificate next to the one of the new request.
  const requestStoreAgain = async () => {
    const issuance = storeIssuance;
    if (againBusy || !issuance) return;
    setAgainBusy(true);
    setAgainError('');
    try {
      if (storeIssuanceStage(issuance) === 'unsent') {
        await cancelEnrollment(ctx.workspaceId, issuance.enrollmentId);
      }
      const keepIssuer = (certops?.adcs?.issuers || []).some(
        i => i.id === issuance.issuerId && issuerExistedBefore(i)
      );
      await saveCertops(ctx, current => {
        if (current.storeIssueJobId !== issuance.jobId) {
          throw new Error('The request changed. Choose Check again first.');
        }
        return reopenStoreRequest(current, { keepIssuer });
      });
      // The dialog keeps an accepted request until it is closed. Without this,
      // leaving the page with it open would show the old request again.
      if (storeIssueAttempts?.get(ctx.workspaceId)?.status === 'accepted') {
        storeIssueAttempts.set(ctx.workspaceId, null);
      }
      setReuseTicked(keepIssuer);
      // Otherwise the row says what is missing before a new request.
      if (storeAgentLive && status.issuer && !profileDisabled) {
        setStoreIssueOpen(true);
      }
    } catch (e) {
      setAgainError(
        e?.response?.data?.error ||
          e.message ||
          'Could not prepare a new request.'
      );
      await refreshQuietly();
    } finally {
      setAgainBusy(false);
    }
  };
  const certificatesPath = `/certops/certificates${ctx.workspaceId ? `?workspace=${encodeURIComponent(ctx.workspaceId)}` : ''}`;

  const issuerDisabled = blocker
    ? blocker
    : paused
      ? 'Certificate operations are paused for this workspace. Resume them in CertOps settings first.'
      : !status.agent
        ? 'Waiting for the agent in row 1.'
        : '';
  const profileDisabled = blocker
    ? blocker
    : paused
      ? 'Certificate operations are paused for this workspace.'
      : '';

  return (
    <StepFrame
      kind='ui'
      title='Connect your Microsoft CA'
      description='The agent authenticates as its computer account. TokenTimer never stores CA credentials.'
      docs={[
        ...ctx.docs('certops.adcs', 'Microsoft AD CS guide'),
        ...ctx.docs('certops.worker', 'Check the CertOps worker'),
      ]}
      actions={
        <>
          <DashboardActionButton
            leftIcon={<FiRefreshCw />}
            variant='outline'
            onClick={check}
            isLoading={checking}
          >
            Check again
          </DashboardActionButton>
          {/* For the store, the installation confirms the issuer. */}
          {chosenIssuerId && !confirmed && !storeOnly ? (
            <PrimaryButton
              onClick={confirmIssuer}
              isDisabled={!(status.issuer && status.profile)}
              data-testid='adcs-use-issuer'
            >
              Continue
            </PrimaryButton>
          ) : null}
        </>
      }
    >
      <VStack align='stretch' spacing={3}>
        <StatusPanel status='info' title='What this guide can see'>
          Prepare the issuer for the destination chosen at the start. Follow the
          job to confirm the result. Store-only installation does not activate a
          service or turn on renewal.
        </StatusPanel>
        {overdueMessage ? (
          <WorkerWarning testId='adcs-overdue-warning'>
            {overdueMessage}
          </WorkerWarning>
        ) : null}
        <Row
          n={1}
          done={status.agent}
          label='Agent connected and able to enroll'
          hint='Needs a live agent on a domain-joined Windows host that reports adcs-enroll-v1. If it was installed before the rule was saved, restart TokenTimerAgent.'
        />
        <Row
          n={2}
          done={status.issuer}
          label={
            chosenIssuerId && !issuerMadeHere
              ? 'Issuer chosen and CA certificate pinned'
              : 'Issuer created and CA certificate pinned'
          }
        >
          {choiceError ? (
            <StatusPanel status='error' testId='adcs-choice-error'>
              {choiceError}
            </StatusPanel>
          ) : null}
          {!saved.storeIssueJobId && !saved.adcsStoreRequest ? (
            <ExistingIssuerPick
              issuers={reusable}
              ticked={reuseTicked && reusable.length > 0}
              issuerId={chosenIssuerId}
              onTick={on => {
                setReuseTicked(on);
                if (!on) saveIssuerChoice(null);
              }}
              onIssuer={saveIssuerChoice}
            />
          ) : null}
          {!reuseTicked &&
          reusable.length > 0 &&
          !saved.storeIssueJobId &&
          !saved.adcsStoreRequest ? (
            <Text
              fontSize='xs'
              color={muted}
              data-testid='existing-issuers-note'
            >
              {reusable.length === 1
                ? '1 issuer is already in this workspace. Add a new one below, or tick the box to use it.'
                : `${reusable.length} issuers are already in this workspace. Add a new one below, or tick the box to use one.`}
            </Text>
          ) : null}
          <IssuerBody
            workspaceId={ctx.workspaceId}
            state={state}
            ready={state.kind === 'ready'}
            ca={ca}
            saved={saved}
            agentName={agentName}
            disabledReason={issuerDisabled}
            onOpen={() => setIssuerOpen(true)}
            agent={chosen}
            onChanged={ctx.refresh}
          />
        </Row>
        {/* Before the request: an agent in dry run refuses it. */}
        {status.issuer && !storeIssuance?.installed ? (
          <Callout
            kind='next'
            title='Turn on real enrollment'
            testId='adcs-real-enrollment'
          >
            <VStack align='stretch' spacing={2}>
              <Text fontSize='sm'>
                The agent starts in dry run: the CA check works, but real
                enrollment is refused. Now that the issuer has passed its check,
                merge this into the execution block of{' '}
                <code>{agentConfigPathFor('windows')}</code> and restart the
                agent.
              </Text>
              <CopyBlock
                label='execution block (merge into config.json, do not replace the file)'
                text={ADCS_REAL_ENROLLMENT_BLOCK}
                language='json'
              />
              <CopyBlock
                label='Restart the agent'
                text={agentRestartCommandFor('windows')}
                prompt
              />
            </VStack>
          </Callout>
        ) : null}
        <Row
          n={3}
          done={storeOnly ? storeIssuance?.installed === true : status.profile}
          label={
            storeOnly
              ? 'Certificate installed in the Windows certificate store'
              : 'AD CS renewal profile created'
          }
          hint={
            storeOnly
              ? 'Request the certificate from the issuer above. No renewal profile, IIS site or binding is needed, and renewal stays off until you turn it on.'
              : 'For IIS, choose the confirmed issuer, site binding and certificate name.'
          }
        >
          {storeOnly && saved.storeIssueJobId && !storeIssueOpen ? (
            <StoreIssuance
              workspaceId={ctx.workspaceId}
              jobId={saved.storeIssueJobId}
              issuance={storeIssuance}
              onFinal={refreshQuietly}
              onAgain={requestStoreAgain}
              againBusy={againBusy}
              againError={againError}
            />
          ) : null}
          {storeOnly &&
          !storeAgentLive &&
          !storeIssueAttempt &&
          !saved.adcsStoreRequest ? (
            <Text fontSize='xs' color={muted} data-testid='adcs-store-agent'>
              Waiting for a live Windows agent that declares
              windows-store-only-adcs-v1. Store-only needs that capability.
            </Text>
          ) : null}
          {storeOnly && !saved.storeIssueJobId ? (
            storeIssueAttempt || saved.adcsStoreRequest ? (
              <PrimaryButton onClick={() => setStoreIssueOpen(true)}>
                Resume Windows store request
              </PrimaryButton>
            ) : storeAgentLive ? (
              <PrimaryButton
                onClick={() => setStoreIssueOpen(true)}
                isDisabled={!status.issuer || Boolean(profileDisabled)}
              >
                Issue into Windows store
              </PrimaryButton>
            ) : null
          ) : null}
          {storeOnly || status.profile ? null : (
            <HStack justify='flex-end' flexWrap='wrap'>
              {!status.issuer || profileDisabled ? (
                <Text
                  fontSize='xs'
                  color={muted}
                  data-testid='adcs-profile-disabled'
                >
                  {profileDisabled || 'Add the issuer first.'}
                </Text>
              ) : null}
              <PrimaryButton
                onClick={() => setProfileOpen(true)}
                isDisabled={!status.issuer || Boolean(profileDisabled)}
                data-testid='adcs-add-profile'
              >
                Create the renewal profile
              </PrimaryButton>
            </HStack>
          )}
        </Row>
        {!storeOnly && status.profile && status.attached !== null ? (
          <Row
            n={4}
            done={status.attached}
            label='Profile attached to a certificate'
            hint='For IIS, attach the profile to the site certificate. For store issuance, follow the job until installation is verified. Renewal must be enabled explicitly.'
          >
            {status.attached ? (
              <Text fontSize='sm' data-testid='adcs-attached'>
                Attached. Watch the first enrollment in Certificate Management.
              </Text>
            ) : null}
            <HStack>
              <PageLink to={certificatesPath}>
                Open Certificate Management
              </PageLink>
            </HStack>
          </Row>
        ) : null}
        {agentEvents.length > 0 ? (
          <JobTimelineList label='Agent timeline' events={agentEvents} />
        ) : null}
        <Text fontSize='xs' color={muted} data-testid='adcs-worker-note'>
          {WORKER_NOTE}
        </Text>
      </VStack>
      {issuerOpen ? (
        <AdcsIssuerWizard
          isOpen
          setupGuide
          onClose={() => {
            setIssuerOpen(false);
            refreshQuietly();
          }}
          workspaceId={ctx.workspaceId}
          agents={dialogAgents}
          paused={paused}
          onChanged={ctx.refresh}
          initialName={ca.ok ? saved.caName : ''}
          initialAgentId={chosen?.id || ''}
          initialCaConfig={ca.ok ? ca.caConfig : ''}
          initialTemplate={saved.template || ''}
        />
      ) : null}
      {profileOpen ? (
        <AdcsProfileWizard
          isOpen
          onClose={() => {
            setProfileOpen(false);
            refreshQuietly();
          }}
          workspaceId={ctx.workspaceId}
          issuers={issuers.filter(i => scopedIds.has(i.id))}
          onCreated={ctx.refresh}
        />
      ) : null}
      {storeIssueOpen ? (
        <AdcsStoreIssueDialog
          isOpen
          onClose={() => {
            setStoreIssueOpen(false);
            refreshQuietly();
          }}
          workspaceId={ctx.workspaceId}
          issuers={issuers.filter(i => scopedIds.has(i.id))}
          requiredAgentId={chosen?.id}
          pendingRequest={restoreWindowsIssueRequest(saved.adcsStoreRequest)}
          onPrepared={body =>
            saveCertops(
              ctx,
              current => {
                if (
                  windowsDestinationFor(current) !== 'store' ||
                  current.chosenAgentId !== saved.chosenAgentId ||
                  current.chosenIssuerId !== saved.chosenIssuerId ||
                  current.storeIssueJobId ||
                  (current.adcsStoreRequest &&
                    current.adcsStoreRequest.idempotencyKey !==
                      body.idempotencyKey)
                ) {
                  throw new Error(
                    'The Windows setup changed. Review the current request before continuing.'
                  );
                }
                return { adcsStoreRequest: stashWindowsIssueRequest(body) };
              },
              { refresh: false }
            )
          }
          onRejected={body =>
            saveCertops(
              ctx,
              current =>
                current.adcsStoreRequest?.idempotencyKey === body.idempotencyKey
                  ? { adcsStoreRequest: null }
                  : {},
              { refresh: false }
            )
          }
          onCreated={async ({ job, agentId, issuerId, idempotencyKey }) => {
            await saveCertops(ctx, current => {
              if (current.adcsStoreRequest?.idempotencyKey !== idempotencyKey) {
                throw new Error(
                  'The request was saved in Jobs. Refresh the guide before continuing.'
                );
              }
              return {
                storeIssueJobId: job.id,
                adcsStoreRequest: null,
                chosenAgentId: agentId,
                chosenAgentConfirmed: agentId,
                chosenIssuerId: issuerId,
                chosenIssuerConfirmed: issuerId,
              };
            });
          }}
        />
      ) : null}
    </StepFrame>
  );
}
