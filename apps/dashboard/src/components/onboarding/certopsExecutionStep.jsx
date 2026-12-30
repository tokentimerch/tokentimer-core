import { useCallback, useEffect, useRef, useState } from 'react';
import { Text, VStack } from '@chakra-ui/react';
import { DashboardErrorAlert } from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import StepFrame from './StepFrame.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { CopyBlock } from './blocks.jsx';
import JobActivity from './JobActivity.jsx';
import { isJobFinal } from './jobTimeline.js';
import { Callout, StatusPanel, StatusTag, StepCard } from './panels.jsx';
import { GOALS } from './modules.js';
import {
  agentConfigPathFor,
  agentRestartCommandFor,
  buildDryRunJob,
} from './certopsConfig.js';
import {
  agentsFor,
  effectiveInfrastructure,
  pickGoalAgent,
  windowsDestinationFor,
} from './certopsMatrix.js';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import { useSummaryPolling } from './useSummaryPolling.js';
import { createJob, getJob } from '../certops/certopsJobsApi.js';
import { jobStatusLabel } from '../certops/certopsJobsFormat.js';
import {
  ApprovalPolicyNote,
  ApprovalWaitPanel,
  useJobApprovalPolicy,
} from './approvalPolicy.jsx';

// Shown as a block to merge: pasting it over the file would drop agentId.
const EXECUTION_BLOCK = `"execution": {
  "enabled": true,
  "dryRun": true
}`;

// Three stages, each proven by observed state rather than assumed.
export const EXECUTION_STAGES = [
  {
    id: 'observe',
    label: 'Observe only',
    hint: 'The agent reports but never runs jobs.',
  },
  {
    id: 'enabled',
    label: 'Execution enabled (dry run)',
    hint: 'The agent polls for jobs but refuses real work.',
  },
  {
    id: 'dryrun',
    label: 'Signed dry run completed',
    hint: `A signed test job ended as ${jobStatusLabel('dry_run_complete')}.`,
  },
];

/** Where the agent is, from what the server actually saw. */
export function executionStage({ agents, dryRunJob }) {
  const live = (agents?.live || 0) > 0;
  if (!live) return { stage: 'none', done: [] };
  const done = ['observe'];
  if (agents.executionEnabled) done.push('enabled');
  if (dryRunJob?.status === 'dry_run_complete') done.push('dryrun');
  return { stage: done[done.length - 1], done };
}

export function ExecutionStep({ ctx }) {
  const { muted } = useDashboardTheme();
  const saved = certopsProgress(ctx);
  const allAgents = ctx.summary?.certops?.agents;
  const agent = pickGoalAgent(
    allAgents?.items,
    saved.objective,
    effectiveInfrastructure(saved.objective, saved.infrastructure),
    saved.chosenAgentId ||
      (saved.infrastructure === 'windows' ? saved.dryRunRequestAgentId : null),
    windowsDestinationFor(saved)
  );
  const agents = agentsFor(allAgents, agent);
  const [job, setJob] = useState(null);
  const [error, setError] = useState('');
  // Kept apart: the next successful read clears it, not the error of an action.
  const [readError, setReadError] = useState('');
  const [busy, setBusy] = useState(false);
  const [attemptId] = useState(() => globalThis.crypto.randomUUID());
  const { required: approvalRequired } = useJobApprovalPolicy(ctx.workspaceId);
  const goal = GOALS[ctx.session.intent?.goal];
  const needsExecution = goal?.certopsObjective !== 'observe';

  // Read through refs so a new ctx object on every render does not restart
  // the polling effect below.
  const latest = useRef(ctx);
  latest.current = ctx;
  const shownJobId = useRef(null);

  const loadJob = useCallback(async () => {
    if (!saved.dryRunJobId) return;
    try {
      const res = await getJob(ctx.workspaceId, saved.dryRunJobId);
      // A new test may have replaced this one while the answer was on its way.
      if (shownJobId.current !== saved.dryRunJobId) return;
      const next = res.job || res;
      setJob(next);
      setReadError('');
      // The journey is planned from the workspace summary, so it has to be
      // re-read once the test job reaches its final state or the guide would
      // keep showing this step after it passed.
      const { current } = latest;
      if (
        next?.status === 'dry_run_complete' &&
        current.summary?.certops?.dryRun?.status !== 'dry_run_complete'
      ) {
        await current.refresh();
      }
    } catch (e) {
      if (shownJobId.current !== saved.dryRunJobId) return;
      setReadError(e.message);
    }
  }, [ctx.workspaceId, saved.dryRunJobId]);

  useEffect(() => {
    shownJobId.current = saved.dryRunJobId || null;
    setJob(shown => (shown?.id === saved.dryRunJobId ? shown : null));
    setReadError('');
    loadJob();
    if (!saved.dryRunJobId) return undefined;
    const t = setInterval(loadJob, 5000);
    return () => clearInterval(t);
  }, [loadJob, saved.dryRunJobId]);

  const state = executionStage({ agents, dryRunJob: job });
  // The agent turns execution on by itself once restarted, so keep reading
  // until the server has seen it.
  useSummaryPolling(
    ctx.refresh,
    needsExecution && Boolean(agent) && !agents?.executionEnabled
  );
  const os = saved.infrastructure === 'windows' ? 'windows' : 'linux';
  const configPath = agentConfigPathFor(os);
  const restartCommand = agentRestartCommandFor(os);

  if (!needsExecution) {
    return (
      <StepFrame
        kind='verify'
        title='Execution stays off'
        description='You chose to observe only.'
      >
        <Text fontSize='sm'>
          The agent reports what it finds and cannot run jobs. You can enable
          execution later from this guide.
        </Text>
        <PrimaryButton
          mt={3}
          onClick={() => saveCertops(ctx, { executionAcknowledged: true })}
        >
          Continue
        </PrimaryButton>
      </StepFrame>
    );
  }

  const testStopped =
    isJobFinal(job?.status) && job.status !== 'dry_run_complete';

  const createDryRun = async () => {
    // A test job changes nothing on the server, so one that stopped can
    // always be sent again, as a new job.
    const stoppedId = testStopped ? saved.dryRunJobId : null;
    if (busy || !agent || (saved.dryRunJobId && !stoppedId)) return;
    setBusy(true);
    setError('');
    try {
      const assignedAgentId =
        (os === 'windows' && !stoppedId && saved.dryRunRequestAgentId) ||
        agent.id;
      const requestKey = stoppedId
        ? `wizard-dryrun-${assignedAgentId}-${globalThis.crypto.randomUUID()}`
        : saved.dryRunRequestAgentId === assignedAgentId &&
            saved.dryRunRequestKey
          ? saved.dryRunRequestKey
          : `wizard-dryrun-${assignedAgentId}-${attemptId}`;
      // Save before submission: retries after a lost response recover the
      // same request, while Start over and another agent get a fresh key.
      const preparation = {
        dryRunRequestKey: requestKey,
        dryRunRequestAgentId: assignedAgentId,
        ...(stoppedId ? { dryRunJobId: null } : {}),
      };
      await saveCertops(
        ctx,
        os === 'windows'
          ? current => {
              if (
                current.infrastructure !== saved.infrastructure ||
                windowsDestinationFor(current) !==
                  windowsDestinationFor(saved) ||
                current.chosenAgentId !== saved.chosenAgentId ||
                (current.dryRunJobId || null) !== stoppedId ||
                (!stoppedId &&
                  current.dryRunRequestKey &&
                  current.dryRunRequestKey !== requestKey)
              ) {
                throw new Error(
                  'The Windows setup changed. Review its existing test job first.'
                );
              }
              return preparation;
            }
          : preparation,
        { refresh: false }
      );
      const res = await createJob(
        ctx.workspaceId,
        buildDryRunJob({
          assignedAgentId,
          idempotencyKey: requestKey,
        })
      );
      const created = res.job || res;
      await saveCertops(
        ctx,
        os === 'windows'
          ? current => {
              if (current.dryRunRequestKey !== requestKey) {
                throw new Error(
                  'The test job was saved in Jobs. Refresh the guide before continuing.'
                );
              }
              return { dryRunJobId: created.id };
            }
          : { dryRunJobId: created.id }
      );
    } catch (e) {
      setError(
        e?.response?.data?.error ||
          e.message ||
          'Could not create the test job.'
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <StepFrame
      kind='verify'
      title='Turn on execution safely'
      description='Three stages, each confirmed by what the server observed. Real work only starts after the dry run passes.'
      docs={ctx.docs(
        saved.infrastructure === 'windows'
          ? 'certops.dryRunWindows'
          : 'certops.dryRun',
        'Dry-run guide'
      )}
      actions={
        agent && (!saved.dryRunJobId || testStopped) ? (
          <PrimaryButton
            onClick={createDryRun}
            isLoading={busy}
            isDisabled={!state.done.includes('enabled')}
          >
            {testStopped ? 'Send a new test job' : 'Send a test job'}
          </PrimaryButton>
        ) : null
      }
    >
      <VStack align='stretch' spacing={4}>
        {error || readError ? (
          <DashboardErrorAlert>{error || readError}</DashboardErrorAlert>
        ) : null}
        <VStack
          as='ol'
          align='stretch'
          spacing={2}
          listStyleType='none'
          m={0}
          p={0}
          aria-label='Execution stages'
        >
          {EXECUTION_STAGES.map((s, index) => (
            <li key={s.id}>
              <StepCard
                n={index + 1}
                title={s.label}
                description={s.hint}
                status={state.done.includes(s.id) ? 'done' : undefined}
                testId={`stage-${s.id}`}
              >
                {state.done.includes(s.id) ? null : (
                  <StatusTag tone='gray' alignSelf='flex-start'>
                    Waiting
                  </StatusTag>
                )}
              </StepCard>
            </li>
          ))}
        </VStack>
        {!state.done.includes('enabled') ? (
          <Callout kind='before' title='Turn on execution on the server'>
            <VStack align='stretch' spacing={3}>
              <Text fontSize='sm'>
                Open <code>{configPath}</code> on the server. Do not replace the
                file: keep <code>agentId</code>, your policy and the other keys
                in the execution block, and set only these two values. Then
                restart the agent.
              </Text>
              <CopyBlock
                label='execution block (merge into config.json, do not replace the file)'
                text={EXECUTION_BLOCK}
                language='json'
              />
              <CopyBlock
                label='Restart the agent'
                text={restartCommand}
                prompt
              />
              {agent && !saved.dryRunJobId ? (
                <Text fontSize='xs' color={muted} data-testid='send-test-hint'>
                  Send a test job stays disabled until the agent checks in again
                  with execution enabled. This page re-checks every 15 seconds.
                </Text>
              ) : null}
            </VStack>
          </Callout>
        ) : null}
        {agent && !saved.dryRunJobId && state.done.includes('enabled') ? (
          <ApprovalPolicyNote required={approvalRequired} noun='test job' />
        ) : null}
        <ApprovalWaitPanel
          job={job}
          title='The test job is waiting for approval'
        />
        {testStopped ? (
          <StatusPanel status='warning' title='The test job has not passed'>
            The test job ended as {jobStatusLabel(job.status)}. A passing test
            ends as {jobStatusLabel('dry_run_complete')}. Fix the cause shown
            below, then send a new test job.
          </StatusPanel>
        ) : null}
        {saved.dryRunJobId ? (
          <JobActivity
            workspaceId={ctx.workspaceId}
            jobId={saved.dryRunJobId}
            title='What happened to the test job'
          />
        ) : null}
        {state.done.includes('dryrun') ? (
          <StatusPanel status='success' title='The dry run passed'>
            When you are ready for real work, set <code>dryRun</code> to{' '}
            <code>false</code> in the same execution block of{' '}
            <code>{configPath}</code> and restart the agent with{' '}
            <code>{restartCommand}</code>.
          </StatusPanel>
        ) : null}
      </VStack>{' '}
    </StepFrame>
  );
}
