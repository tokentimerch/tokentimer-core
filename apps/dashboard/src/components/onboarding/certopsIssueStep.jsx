import { useEffect, useState } from 'react';
import { FiRefreshCw } from 'react-icons/fi';
import { Link as RouterLink, useInRouterContext } from 'react-router';
import { Checkbox, Link, Text, VStack } from '@chakra-ui/react';
import { DashboardActionButton } from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { createJob, getJob } from '../certops/certopsJobsApi.js';
import StepFrame from './StepFrame.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { CopyBlock } from './blocks.jsx';
import {
  agentsFor,
  effectiveInfrastructure,
  pickGoalAgent,
  windowsDestinationFor,
} from './certopsMatrix.js';
import JobActivity from './JobActivity.jsx';
import { Callout, FactsList, StatusPanel, StatusTag } from './panels.jsx';
import {
  AGENT_KEYS_DIR,
  agentConfigPathFor,
  agentRestartCommandFor,
  buildIssueJob,
  buildServerSnippet,
  issueIdempotencyKey,
  keyPathFor,
  RELOAD_SERVICES,
  STAGING_CA,
} from './certopsConfig.js';
import {
  restoreWindowsIssueRequest,
  scopeAcmeStoreIssuance,
  stashWindowsIssueRequest,
} from './certopsScope.js';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import {
  ApprovalPolicyNote,
  ApprovalWaitPanel,
  useJobApprovalPolicy,
} from './approvalPolicy.jsx';

const ACTIVE = new Set([
  'pending_approval',
  'approved',
  'pending',
  'claimed',
  'running',
]);

export const NO_CLAIM_AFTER_MS = 3 * 60 * 1000;

/**
 * Said once a request has been queued for a while and no agent has claimed
 * it. The API cannot cancel an approved request, so the text says that
 * instead of offering a button that would do nothing.
 */
export function issueWaitNotice({ status, since, now = Date.now() }) {
  if (status !== 'pending' || !since) return null;
  const waited = now - Date.parse(since);
  if (!(waited >= NO_CLAIM_AFTER_MS)) return null;
  return (
    'No agent has taken this request. Check that the agent is online and that its config.json lists the DNS provider you chose, the target names and the command profiles this request needs, then restart it. ' +
    'You cannot cancel this request from here, and until it ends its certificate file path stays locked, so asking again is not possible. Once the agent declares what it needs, it takes this same request.'
  );
}

/**
 * What the user should see for the issuance job, from server state only.
 * Nothing here is inferred from a stored flag.
 */
export function issueView(job) {
  if (!job) return { tone: 'gray', label: 'Not requested', active: false };
  if (job.status === 'succeeded' && job.mode === 'real') {
    return { tone: 'green', label: 'Issued', active: false, done: true };
  }
  if (ACTIVE.has(job.status)) {
    const label =
      job.status === 'pending_approval'
        ? 'Waiting for approval'
        : job.status === 'pending'
          ? 'Waiting for the agent'
          : 'In progress';
    return { tone: 'blue', label, active: true };
  }
  if (job.status === 'orphaned_unknown_effect') {
    return {
      tone: 'orange',
      label: 'Needs review',
      active: false,
      noRetry: true,
    };
  }
  return {
    tone: 'red',
    label: 'Did not complete',
    active: false,
    failed: true,
  };
}

/**
 * What the ACME store-only step shows for the installation of its order. The
 * order can succeed before the certificate is installed (a later continuation
 * job installs it), so only an enrollment in state installed completes it.
 * `lookup` is the by-job response, or `error` when the lookup failed.
 */
export function acmeStoreStepView(lookup, error) {
  if (error) {
    // No enrollment row yet is progress, not a failure.
    if (error?.response?.status === 404) {
      return { kind: 'progress', state: '' };
    }
    return { kind: 'error', state: '' };
  }
  if (!lookup) return { kind: 'progress', state: '' };
  const state = String(lookup.state || '');
  // Uncertain: the install may have happened. Never complete, never retry here.
  if (lookup.outcomeUncertain === true || state === 'uncertain') {
    return { kind: 'recovery', state };
  }
  if (state === 'installed') return { kind: 'installed', state };
  // Cancelled before any effect: safe to request again.
  if (state === 'cancelled_no_effect') return { kind: 'retry', state };
  return { kind: 'progress', state };
}

/** The issue job's view, replaced by the installation state for ACME store. */
export function acmeStoreOrderView(kind) {
  switch (kind) {
    case 'installed':
      return { tone: 'green', label: 'Installed', active: false, done: true };
    case 'retry':
      return {
        tone: 'red',
        label: 'Not installed',
        active: false,
        failed: true,
      };
    case 'recovery':
      return {
        tone: 'orange',
        label: 'Needs review',
        active: false,
        recovery: true,
      };
    case 'error':
      return { tone: 'orange', label: 'Checking installation', active: true };
    default:
      return {
        tone: 'blue',
        label: 'Installing in the Windows store',
        active: true,
      };
  }
}

export function canRequestIssue({ agents, dryRun, saved }) {
  const missing = [];
  if (!(agents?.live > 0)) missing.push('a live agent');
  if (agents?.executionEnabled !== true) missing.push('execution enabled');
  if (dryRun?.status !== 'dry_run_complete') missing.push('a passing dry run');
  // Windows hands the certificate to IIS, so it needs the ACME client rather
  // than a file path.
  const target =
    saved.infrastructure === 'windows' ? saved.acmeClientPath : saved.certPath;
  if (!saved.zone || !saved.dnsProvider || !target || !saved.names) {
    missing.push('the saved agent configuration');
  }
  return { ok: missing.length === 0, missing };
}

export default function IssueStep({ ctx }) {
  const inRouter = useInRouterContext();
  const { muted } = useDashboardTheme();
  const saved = certopsProgress(ctx);
  const certops = ctx.summary?.certops;
  const destination = windowsDestinationFor(saved);
  const agent = pickGoalAgent(
    certops?.agents?.items,
    saved.objective,
    effectiveInfrastructure(saved.objective, saved.infrastructure),
    saved.chosenAgentId ||
      (saved.infrastructure === 'windows' ? saved.dryRunRequestAgentId : null),
    destination
  );
  const windows = saved.infrastructure === 'windows';
  const storeOnly = windows && destination === 'store';
  const candidate = certops?.issueJob;
  const expectedTarget = storeOnly ? 'windows-cert-store' : 'windows-iis';
  const job =
    !windows ||
    (saved.issueJobId &&
      candidate?.id === saved.issueJobId &&
      candidate.targetType === expectedTarget &&
      (!saved.chosenAgentId || candidate.agentId === saved.chosenAgentId))
      ? candidate
      : null;
  const enrollment = scopeAcmeStoreIssuance(certops, saved);
  const storeOrder =
    storeOnly &&
    (Boolean(enrollment) ||
      (job?.status === 'succeeded' && job?.mode === 'real'));
  const storeKind = acmeStoreStepView(
    enrollment && {
      state: enrollment.installed
        ? 'installed'
        : enrollment.enrollmentState === 'installed'
          ? null
          : enrollment.enrollmentState,
      outcomeUncertain: enrollment.outcomeUncertain,
    }
  ).kind;
  const [priorJobId, setPriorJobId] = useState(null);
  const priorStoreJob = storeOrder && !enrollment && priorJobId === job?.id;
  // The same request returned an order placed before this guide session.
  const priorOrder =
    !storeOnly &&
    job?.existedBeforeSession === true &&
    issueView(job).done === true;
  const priorJob = priorStoreJob || priorOrder;
  const view = priorJob
    ? { tone: 'orange', label: 'Review existing job', active: false }
    : storeOrder
      ? acmeStoreOrderView(storeKind)
      : issueView(job);
  const existingRequest =
    windows && restoreWindowsIssueRequest(saved.issueRequest);
  const resumeRequest = Boolean(existingRequest && !saved.issueJobId);
  const missingJob = windows && Boolean(saved.issueJobId) && !job;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [acknowledged, setAcknowledged] = useState(false);
  const { required: approvalRequired } = useJobApprovalPolicy(ctx.workspaceId);
  const gate = canRequestIssue({
    agents: agentsFor(certops?.agents, agent),
    dryRun:
      !windows ||
      (saved.dryRunJobId === certops?.dryRun?.id &&
        agent?.id === certops?.dryRun?.agentId)
        ? certops?.dryRun
        : null,
    saved,
  });
  const configPath = agentConfigPathFor(windows ? 'windows' : 'linux');
  const restartCommand = agentRestartCommandFor(windows ? 'windows' : 'linux');
  const names = (saved.names || '').split(/[\s,]+/).filter(Boolean);
  const attempt = Math.max(
    saved.issueAttempt || 1,
    (saved.windowsJobHistory?.length || 0) + 1
  );
  const caEndpoint = saved.caEndpoint || STAGING_CA;
  const staging = caEndpoint === STAGING_CA;
  const reloadLabel = RELOAD_SERVICES[saved.reloadService]?.label || '';
  // Orders made before this was recorded fall back to the current choice.
  const jobReloadService = saved.issueReloadService ?? saved.reloadService;
  const jobReloadLabel = RELOAD_SERVICES[jobReloadService]?.label || '';
  const { refresh } = ctx;

  // The job detail also identifies a replay from before this guide session.
  const [queuedAt, setQueuedAt] = useState(null);
  const detailJobId =
    job?.status === 'pending' ||
    (storeOrder && !enrollment && ctx.session?.createdAt)
      ? job?.id
      : null;
  const sessionCreatedAt = ctx.session?.createdAt;
  useEffect(() => {
    let cancelled = false;
    setQueuedAt(null);
    setPriorJobId(null);
    if (!detailJobId) return undefined;
    Promise.resolve()
      .then(() => getJob(ctx.workspaceId, detailJobId))
      .then(res => {
        const detail = res?.job || res;
        if (cancelled || !detail) return;
        setQueuedAt(detail.queuedAt || detail.createdAt || null);
        const jobTime = Date.parse(detail.createdAt);
        const sessionTime = Date.parse(sessionCreatedAt);
        if (
          Number.isFinite(jobTime) &&
          Number.isFinite(sessionTime) &&
          jobTime < sessionTime
        ) {
          setPriorJobId(detailJobId);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [detailJobId, ctx.workspaceId, sessionCreatedAt]);
  const waitNotice = issueWaitNotice({ status: job?.status, since: queuedAt });
  useEffect(() => {
    if (!view.active) return undefined;
    const t = setInterval(() => refresh(), 5000);
    return () => clearInterval(t);
  }, [view.active, refresh]);

  const request = async () => {
    if (busy || missingJob) return;
    setBusy(true);
    setError('');
    try {
      const requestBody =
        existingRequest ||
        buildIssueJob({
          os: windows ? 'windows' : 'linux',
          names,
          zone: saved.zone,
          dnsProvider: saved.dnsProvider,
          certPath: windows ? undefined : saved.certPath,
          caEndpoint,
          reloadService: windows ? '' : saved.reloadService || '',
          iisSite: saved.iisSite || 'Default Web Site',
          iisPort: saved.iisPort || 443,
          iisAddress: saved.iisAddress || '',
          sniHost: saved.sniHost || '',
          destination,
          assignedAgentId: agent.id,
          idempotencyKey: issueIdempotencyKey({
            names,
            zone: saved.zone,
            certPath: storeOnly
              ? `store:My:${names[0] || ''}`
              : windows
                ? `iis:${saved.iisSite || 'Default Web Site'}:${saved.iisPort || 443}${saved.iisAddress?.trim() && !['*', '0.0.0.0'].includes(saved.iisAddress.trim()) ? `@${saved.iisAddress.trim()}` : ''}`
                : saved.certPath,
            caEndpoint,
            reloadService: saved.reloadService || '',
            attempt,
            agentId: agent.id,
          }),
        });
      const key = requestBody.idempotencyKey;
      if (windows) {
        await saveCertops(
          ctx,
          current => {
            if (
              current.infrastructure !== saved.infrastructure ||
              windowsDestinationFor(current) !== destination ||
              current.chosenAgentId !== saved.chosenAgentId ||
              current.dryRunJobId !== saved.dryRunJobId ||
              current.issueJobId ||
              (current.issueRequest &&
                current.issueRequest.idempotencyKey !== key)
            ) {
              throw new Error(
                'The Windows setup changed. Review the current request before continuing.'
              );
            }
            return { issueRequest: stashWindowsIssueRequest(requestBody) };
          },
          { refresh: false }
        );
      }
      let res;
      try {
        res = await createJob(ctx.workspaceId, requestBody);
      } catch (error) {
        // A first submission rejected by validation cannot have run. Keep the
        // original key if an earlier response was lost.
        if (
          windows &&
          !resumeRequest &&
          error?.response?.status === 400 &&
          ['CERTOPS_JOB_INVALID', 'CERTOPS_ACME_STORE_INVALID'].includes(
            error.response.data?.code
          )
        ) {
          await saveCertops(
            ctx,
            current =>
              current.issueRequest?.idempotencyKey === key &&
              !current.issueJobId
                ? { issueRequest: null }
                : {},
            { refresh: false }
          );
        }
        throw error;
      }
      const created = res.job || res;
      const result = {
        issueJobId: created.id,
        issueReloadService: windows ? '' : saved.reloadService || '',
      };
      await saveCertops(
        ctx,
        windows
          ? current => {
              if (current.issueRequest?.idempotencyKey !== key) {
                throw new Error(
                  'The request was saved in Jobs. Refresh the guide before continuing.'
                );
              }
              return { ...result, issueRequest: null };
            }
          : result
      );
    } catch (e) {
      // The server explains a taken path itself (409), so show it as is.
      setError(
        e?.response?.data?.error || e.message || 'Could not request the order.'
      );
    } finally {
      setBusy(false);
    }
  };

  const askAgain = () =>
    saveCertops(ctx, {
      issueJobId: null,
      issueAttempt: attempt + 1,
      ...(windows && job?.id
        ? {
            windowsJobHistory: [
              ...(saved.windowsJobHistory || []),
              { destination, agentId: job.agentId || null, issueJobId: job.id },
            ],
          }
        : {}),
    });
  const recoveryLink = enrollment?.currentJobId
    ? `/certops/jobs?workspace=${encodeURIComponent(ctx.workspaceId)}&job=${encodeURIComponent(enrollment.currentJobId)}`
    : null;

  return (
    <StepFrame
      kind='verify'
      title='Request your first certificate'
      description={
        storeOnly
          ? `The agent places one ${staging ? 'test order with the Let’s Encrypt staging CA' : 'order with the configured ACME CA'} and installs the result in the Windows machine certificate store. No IIS site is needed.`
          : windows
            ? `The agent places one ${staging ? 'test order with the Let’s Encrypt staging CA' : 'order with the configured ACME CA'}, stores the result in the machine certificate store and binds it to your HTTPS listener.`
            : `The agent places one ${staging ? 'test order with the Let’s Encrypt staging CA' : 'order with the configured ACME CA'} and writes the result to the path you chose.`
      }
      docs={[
        ...ctx.docs('certops.dns', 'DNS providers'),
        ...ctx.docs('certops.agentConfig', 'Agent configuration'),
      ]}
      actions={
        missingJob ? (
          <DashboardActionButton variant='outline' onClick={() => refresh()}>
            Check existing request
          </DashboardActionButton>
        ) : !job ? (
          <PrimaryButton
            onClick={request}
            isLoading={busy}
            isDisabled={!resumeRequest && (!gate.ok || !agent || !acknowledged)}
          >
            {resumeRequest
              ? 'Resume existing request'
              : staging
                ? 'Request a staging certificate'
                : 'Request a certificate'}
          </PrimaryButton>
        ) : view.failed ? (
          <DashboardActionButton
            leftIcon={<FiRefreshCw />}
            variant='outline'
            onClick={askAgain}
          >
            Request again
          </DashboardActionButton>
        ) : view.noRetry ? (
          <>
            <DashboardActionButton
              leftIcon={<FiRefreshCw />}
              variant='outline'
              onClick={() => refresh()}
            >
              Check again
            </DashboardActionButton>
            <DashboardActionButton
              wrapLabel
              variant='outline'
              onClick={askAgain}
            >
              I reviewed the job log, request again
            </DashboardActionButton>
          </>
        ) : priorOrder ? (
          <DashboardActionButton wrapLabel variant='outline' onClick={askAgain}>
            I reviewed the job, request again
          </DashboardActionButton>
        ) : (
          <DashboardActionButton
            leftIcon={<FiRefreshCw />}
            variant='outline'
            onClick={() => refresh()}
          >
            Check again
          </DashboardActionButton>
        )
      }
    >
      <VStack align='stretch' spacing={4}>
        <FactsList
          testId='issue-facts'
          items={[
            {
              label: 'Status',
              value: <StatusTag tone={view.tone}>{view.label}</StatusTag>,
            },
            {
              label: 'Names',
              value: names.join(', ') || 'No names saved yet',
            },
            { label: 'DNS provider', value: saved.dnsProvider },
            storeOnly
              ? {
                  label: 'Destination',
                  value: 'Windows certificate store (LocalMachine\\My)',
                }
              : windows
                ? {
                    label: 'HTTPS binding',
                    value: `${saved.iisSite || 'Default Web Site'}, port ${saved.iisPort || 443}`,
                  }
                : {
                    label: 'Certificate file',
                    value: saved.certPath,
                    mono: true,
                  },
          ]}
        />
        {!gate.ok ? (
          <StatusPanel status='warning' title='Not ready yet'>
            Needs {gate.missing.join(', ')} first.
          </StatusPanel>
        ) : null}
        {!job ? (
          <StatusPanel
            status='warning'
            title='Before you request'
            testId='dryrun-ack-warning'
          >
            <VStack align='stretch' spacing={2} flex='1' minW={0}>
              <Text fontSize='sm'>
                While <code>execution.dryRun</code> is <code>true</code> the
                agent refuses real orders, and this page cannot see that
                setting. Open <code>{configPath}</code> on the server, set{' '}
                <code>dryRun</code> to <code>false</code> in the execution block
                (keep the other keys, do not replace the file) and restart the
                agent.
              </Text>
              <CopyBlock
                label='Restart the agent'
                text={restartCommand}
                prompt
                inheritLabelColor
              />
              <Checkbox
                size='sm'
                isChecked={acknowledged}
                onChange={e => setAcknowledged(e.target.checked)}
                data-testid='dryrun-ack'
              >
                I set dryRun to false and restarted the agent
              </Checkbox>
              {!acknowledged ? (
                <Text fontSize='xs' color='inherit' data-testid='ack-hint'>
                  The request button stays disabled until you tick this box
                  {gate.ok ? '.' : ` and ${gate.missing.join(', ')} are ready.`}
                </Text>
              ) : null}
            </VStack>
          </StatusPanel>
        ) : null}
        {!job ? (
          <ApprovalPolicyNote required={approvalRequired} noun='request' />
        ) : null}
        <ApprovalWaitPanel
          job={job}
          title='The request is waiting for approval'
        />
        {waitNotice ? (
          <StatusPanel
            status='warning'
            title='No agent has taken this request'
            testId='issue-wait'
          >
            {waitNotice}
          </StatusPanel>
        ) : null}
        {job?.errorCode === 'AGENT_RESULT_BLOCKED' ? (
          <StatusPanel status='warning' title='The agent is still in dry run'>
            The agent refused the order because it is still in dry run. Set{' '}
            <code>execution.dryRun</code> to <code>false</code>, restart it with{' '}
            <code>{restartCommand}</code>, then request again.
          </StatusPanel>
        ) : null}
        {job?.errorMessage ? (
          <StatusPanel status='error' title='The order did not complete'>
            {job.errorMessage}
            {job.errorCode ? ` (code: ${job.errorCode})` : ''}
          </StatusPanel>
        ) : null}
        {view.failed && storeOnly ? (
          <StatusPanel status='info' title='What to do next'>
            Check the job log, then request again. The ACME client path must
            exist on the host and the agent must be allowed to run it. The
            issuing intermediate must be in LocalMachine\CA and the root in
            LocalMachine\Root before the certificate can be installed.
          </StatusPanel>
        ) : null}
        {view.failed && windows && !storeOnly ? (
          <StatusPanel status='info' title='What to do next'>
            Check the job log, then request again. The ACME client path and the
            HTTPS listener (usually an IIS site) must exist on the host, and the
            agent must be allowed to run that client.
          </StatusPanel>
        ) : null}
        {view.failed && !windows ? (
          <StatusPanel status='info' title='What to do next'>
            The certificate file <code>{saved.certPath}</code> can stay reserved
            by an earlier request until that request ends. If asking again with
            the same file path is refused, the message names what holds it. You
            can retire that certificate, or choose a different file name in the
            same folder (go back to the configuration step), then request again.
          </StatusPanel>
        ) : null}
        {priorJob ? (
          <StatusPanel status='warning' title='Review the existing request'>
            This request returned a job created before this guide session.
            Review the job and its installation evidence before continuing.{' '}
            <Link
              as={inRouter ? RouterLink : 'a'}
              {...(inRouter
                ? {
                    to: `/certops/jobs?workspace=${encodeURIComponent(ctx.workspaceId)}&job=${encodeURIComponent(job.id)}`,
                  }
                : {
                    href: `/certops/jobs?workspace=${encodeURIComponent(ctx.workspaceId)}&job=${encodeURIComponent(job.id)}`,
                  })}
            >
              Open the existing job
            </Link>
          </StatusPanel>
        ) : null}
        {storeOrder && storeKind === 'recovery' ? (
          <StatusPanel
            status='warning'
            title='Installation needs review'
            testId='acme-store-recovery'
          >
            <Text fontSize='sm'>
              The certificate may already be in the Windows store. Review the
              existing job before requesting another certificate.
            </Text>
            {recoveryLink ? (
              <Link
                as={inRouter ? RouterLink : 'a'}
                {...(inRouter ? { to: recoveryLink } : { href: recoveryLink })}
              >
                {enrollment.recoveryAvailable
                  ? 'Open the job to recover on the original agent'
                  : 'Review the installation job'}
              </Link>
            ) : null}
          </StatusPanel>
        ) : null}
        {storeOrder && storeKind === 'retry' ? (
          <StatusPanel
            status='info'
            title='The installation was cancelled'
            testId='acme-store-retry'
          >
            The agent cancelled the installation before it changed the store, so
            nothing was installed. Request again to retry.
          </StatusPanel>
        ) : null}
        {storeOrder && storeKind === 'error' ? (
          <StatusPanel status='warning' title='Installation not confirmed'>
            The installation status could not be read. Check again; the order
            itself is not repeated.
          </StatusPanel>
        ) : null}
        {view.noRetry ? (
          <StatusPanel status='warning' title='Needs review'>
            {jobReloadService
              ? `The certificate may already be on disk, but the ${jobReloadLabel} check or reload failed, so the server was not reloaded and nothing was rolled back. Fix the ${jobReloadLabel} configuration, then check the job log before asking again.`
              : 'The agent may have placed the order before the result was lost. Review the job log before asking again.'}
          </StatusPanel>
        ) : null}
        {error ? (
          <StatusPanel status='error' title='Could not request the order'>
            {error}
          </StatusPanel>
        ) : null}
        {view.done ? (
          <StatusPanel status='success' title='Certificate issued'>
            {storeOnly
              ? 'The certificate and its key were installed in LocalMachine\\My. Automatic renewal is off. To turn it on, open this certificate in Certificate Management and choose Set up automatic renewal.'
              : windows
                ? `The certificate was issued and bound to the HTTPS binding ${saved.iisSite || 'Default Web Site'}.`
                : `The certificate was issued and written to ${saved.certPath}, with its key in ${keyPathFor(saved.certPath)}.`}{' '}
            {storeOnly
              ? ''
              : 'Installing it into a web server and renewal are separate steps.'}
          </StatusPanel>
        ) : null}
        {job?.id ? (
          <JobActivity
            workspaceId={ctx.workspaceId}
            jobId={job.id}
            title='What happened to this request'
          />
        ) : null}
        <Callout kind='next' testId='issue-next'>
          <Text fontSize='sm' data-testid='reload-note'>
            {storeOnly
              ? 'The agent stores the certificate and its key in the machine certificate store (LocalMachine\\My) and does not bind or reload anything.'
              : windows
                ? `The agent stores the certificate in the ${saved.iisStore || 'My'} machine store and binds it to the HTTPS binding ${saved.iisSite || 'Default Web Site'} (usually an IIS site) on port ${saved.iisPort || 443}, replacing the certificate currently bound there.`
                : saved.reloadService
                  ? `After writing the certificate, the agent checks that ${reloadLabel} is running and then reloads it with systemctl. The unit's own reload tests the configuration as root, so a broken configuration is not loaded.`
                  : 'The certificate is written to the path above. Nothing is reloaded; you can choose a web server to reload in the configuration step.'}
          </Text>
          <Text fontSize='xs' color={muted} mt={2}>
            CA: {caEndpoint}.{' '}
            {staging
              ? 'Staging certificates are not trusted by browsers; that is intended for a first run. '
              : ''}
            Asking again places a new order, and CAs rate limit repeated orders.
          </Text>
        </Callout>
        {!windows && saved.reloadService ? (
          <Callout kind='before' title='Start the web server first'>
            <Text fontSize='sm' data-testid='server-running-note'>
              Start {reloadLabel} before you request, for example with its
              default site. The agent checks that the unit is active before it
              reloads, and a stopped server ends the order as Needs review even
              though the certificate was written. Add the lines below to a TLS
              server block once the files exist.
            </Text>
          </Callout>
        ) : null}
        {!windows && keyPathFor(saved.certPath) ? (
          <Callout kind='check' title='Files and web server settings'>
            <VStack align='stretch' spacing={3}>
              <Text fontSize='sm' data-testid='key-note'>
                The private key is written next to the certificate, to{' '}
                <code>{keyPathFor(saved.certPath)}</code> (mode 0600, owned by
                the agent user tokentimer-agent). A copy also stays in the agent
                key store under <code>{AGENT_KEYS_DIR}</code>. A web server
                reads its certificate files as root when it starts or reloads,
                so it can read the key. Leave the owner and mode alone, or the
                next renewal cannot replace the file.
              </Text>
              <CopyBlock
                label='Point your web server at these files'
                text={buildServerSnippet({
                  reloadService: saved.reloadService,
                  certPath: saved.certPath,
                })}
              />
            </VStack>
          </Callout>
        ) : null}
      </VStack>{' '}
    </StepFrame>
  );
}
