import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ObjectiveStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { mergeCertops } from '../../src/components/onboarding/certopsScope.js';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import { SessionController } from '../../src/components/onboarding/sessionController.js';
import {
  clearGoal,
  isJourneyFinished,
  progressForGoalChange,
} from '../../src/components/onboarding/sessionTransitions.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { realAgent, WINDOWS_0_18_0 } from './helpers/realAgentPayload.js';
afterEach(cleanup);
const WS = 'workspace-1';
const GOAL = {
  observe: 'certops_observe',
  automate: 'certops_automate',
  adcs: 'certops_adcs',
};
// One clock for the session, agents, issuers and jobs, as on the server.
let now;
const tick = () => {
  now += 60000;
  return new Date(now).toISOString();
};
const agent = id => ({
  ...realAgent('win32', {
    id,
    name: id,
    hostname: id,
    commandProfiles: ['acme-windows'],
    supportedOperations: ['discover', 'issue'],
    declaredCapabilities: [
      ...WINDOWS_0_18_0,
      'windows-store-only-acme-v1',
      'windows-store-only-adcs-v1',
    ],
  }),
  createdAt: tick(),
});
function api(first) {
  let stored = first;
  const blank = () => ({
    exists: false,
    revision: 0,
    createdAt: null,
    intent: {},
    progress: {},
    operationRefs: {},
    status: 'in_progress',
  });
  return {
    getSession: () => Promise.resolve(stored || blank()),
    resetSession: () => {
      stored = null;
      return Promise.resolve();
    },
    putSession: (_w, _f, { expectedRevision, ...patch }) => {
      const base = stored || { ...blank(), createdAt: tick() };
      stored = {
        ...base,
        ...patch,
        exists: true,
        revision: expectedRevision + 1,
      };
      return Promise.resolve(stored);
    },
  };
}
function reality(session, world) {
  const c = session.progress.certops || {};
  const before = item =>
    Boolean(session.createdAt) && item.createdAt < session.createdAt;
  const items = world.agents.map(a => ({
    ...a,
    existedBeforeSession: before(a),
  }));
  const usable = c.chosenAgentId
    ? [c.chosenAgentId]
    : items.filter(a => !a.existedBeforeSession).map(a => a.id);
  const job = id => {
    const j = world.jobs?.find(x => x.id === id);
    return j ? { ...j, existedBeforeSession: before(j) } : null;
  };
  const issueJob = job(c.issueJobId);
  const storeJob = job(c.storeIssueJobId);
  return {
    alerts: {
      smtpConfigured: true,
      contactGroups: { defaultHasRecipient: true },
    },
    references: { tokenGroups: {} },
    monitors: { items: [] },
    certops: {
      agents: { live: items.length, executionEnabled: true, items },
      certificates: { observed: 3, total: 3 },
      controllers: { clusters: [] },
      dryRun: job(c.dryRunJobId),
      issueJob,
      acmeStoreIssuance:
        c.windowsDestination === 'store' &&
        issueJob?.targetType === 'windows-cert-store' &&
        !issueJob.existedBeforeSession
          ? {
              jobId: issueJob.id,
              agentId: issueJob.agentId,
              enrollmentId: 'e',
              certificateId: 'c',
              installed: true,
              outcomeUncertain: false,
            }
          : null,
      adcs: {
        issuers: (world.issuers || []).map(i => ({
          ...i,
          existedBeforeSession: before(i),
          checkedAfterPin: usable.includes('win-1'),
        })),
        profiles: 1,
        storeIssuance:
          storeJob &&
          !storeJob.existedBeforeSession &&
          storeJob.agentId === c.chosenAgentId
            ? {
                jobId: storeJob.id,
                agentId: storeJob.agentId,
                issuerId: c.chosenIssuerId,
                installed: true,
              }
            : null,
      },
    },
  };
}
const PATHS = [
  ['Discover', 'observe', undefined],
  ['ACME with IIS', 'automate', 'iis'],
  ['ACME store-only', 'automate', 'store'],
  ['AD CS with IIS', 'adcs', 'iis'],
  ['AD CS store-only', 'adcs', 'store'],
].map(([name, objective, destination]) => ({ name, objective, destination }));
// A journey finished on win-1, a server installed during that journey.
function finishedOn(path, extra = {}) {
  now = Date.parse('2026-12-25T08:00:00Z');
  const createdAt = tick();
  const world = {
    agents: [agent('win-1')],
    issuers:
      path.objective === 'adcs'
        ? [
            {
              id: 'issuer-1',
              confirmed: true,
              safe: true,
              profileCount: 1,
              createdAt: tick(),
            },
          ]
        : [],
    jobs: [
      {
        id: 'dry',
        status: 'dry_run_complete',
        agentId: 'win-1',
        createdAt: tick(),
      },
      {
        id: 'order',
        status: 'succeeded',
        mode: 'real',
        agentId: 'win-1',
        certificateId: 'c',
        targetType:
          path.destination === 'store' ? 'windows-cert-store' : 'windows-iis',
        createdAt: tick(),
      },
    ],
  };
  const marks =
    path.objective === 'observe'
      ? { executionAcknowledged: true }
      : path.objective === 'automate'
        ? {
            dryRunJobId: 'dry',
            dryRunRequestAgentId: 'win-1',
            issueJobId: 'order',
          }
        : path.destination === 'store'
          ? {
              storeIssueJobId: 'order',
              chosenAgentId: 'win-1',
              chosenAgentConfirmed: 'win-1',
              chosenIssuerId: 'issuer-1',
              chosenIssuerConfirmed: 'issuer-1',
            }
          : {};
  const session = {
    exists: true,
    revision: 9,
    createdAt,
    status: 'completed',
    operationRefs: {},
    intent: { goal: GOAL[path.objective] },
    progress: {
      verified: true,
      recipientsConfirmedFor: GOAL[path.objective],
      certops: {
        objective: path.objective,
        infrastructure: 'windows',
        configReviewed: true,
        ...(path.destination ? { windowsDestination: path.destination } : {}),
        ...marks,
        ...extra,
      },
    },
  };
  const controller = new SessionController({
    api: api(session),
    workspaceId: WS,
    flow: 'mega',
  });
  return { world, controller };
}
const plan = ({ controller, world }) =>
  planJourney({
    ...controller.session,
    reality: reality(controller.session, world),
  });
const done = run =>
  plan(run)
    .steps.filter(s => s.id !== 'goal' && s.status === 'done')
    .map(s => s.id);
const save = (run, objective, patch) =>
  run.controller.update(s => ({
    progress: {
      ...s.progress,
      certops: mergeCertops(s.progress.certops, objective, patch),
    },
  }));
function objectiveStep(run) {
  const { controller, world } = run;
  const summary = reality(controller.session, world);
  const ctx = {
    workspaceId: WS,
    controller,
    session: controller.session,
    summary,
    docs: () => [],
    refresh: vi.fn(() => Promise.resolve(reality(controller.session, world))),
    release: vi.fn(),
    onDone: vi.fn(),
    journeyFinished: isJourneyFinished(controller.session, plan(run)),
  };
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <ObjectiveStep ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
  return ctx;
}
const DEST = {
  store: /Windows Certificate Store only/,
  iis: /with an IIS HTTPS binding/,
};
async function pickWindows(run, path, { agentId, untick } = {}) {
  const ctx = objectiveStep(run);
  const platform = screen.getByRole('radio', { name: /Windows Server/ });
  if (!platform.checked) fireEvent.click(platform);
  if (path.destination)
    fireEvent.click(
      screen.getByRole('radio', { name: DEST[path.destination] })
    );
  const box = screen.getByRole('checkbox', {
    name: 'My agent is already set up',
  });
  if (untick && box.checked) fireEvent.click(box);
  if (agentId) {
    if (!box.checked) fireEvent.click(box);
    fireEvent.change(screen.getByLabelText('Choose your agent'), {
      target: { value: agentId },
    });
  }
  const review = screen.queryByRole('checkbox', {
    name: /I reviewed the previous jobs/,
  });
  if (review) fireEvent.click(review);
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
  cleanup();
}
async function again(run, path) {
  await run.controller.load();
  expect(isJourneyFinished(run.controller.session, plan(run))).toBe(true);
  await run.controller.restart(s => ({
    intent: { ...s.intent, goal: GOAL[path.objective] },
    progress: progressForGoalChange(s.progress, GOAL[path.objective]),
  }));
}
describe('a finished Windows journey, set up again for another server', () => {
  it.each(PATHS)(
    '$name: nothing is done after the same goal is chosen again',
    async path => {
      const run = finishedOn(path);
      await again(run, path);
      expect(done(run)).toEqual([]);
    }
  );
  it.each(PATHS)(
    '$name: without a ticked agent, the first server never finishes a step',
    async path => {
      const run = finishedOn(path);
      await again(run, path);
      await pickWindows(run, path);
      expect(done(run)).toEqual(['certops_objective']);
      await save(run, path.objective, { configReviewed: true });
      expect(done(run)).toEqual(['certops_objective', 'certops_config']);
      run.world.agents.push(agent('win-2'));
      const after = done(run);
      expect(after.slice(0, 3)).toEqual([
        'certops_objective',
        'certops_config',
        'certops_agent',
      ]);
      expect(after).not.toContain('certops_adcs');
      expect(after).not.toContain('recipients');
      expect(after).not.toContain('verify');
      if (path.objective !== 'observe') expect(after).toHaveLength(3);
    }
  );
  it('ACME with IIS: the same request on the same server does not finish the step', async () => {
    const path = PATHS[1];
    const run = finishedOn(path);
    await again(run, path);
    await pickWindows(run, path, { agentId: 'win-1' });
    run.world.jobs.push({
      id: 'dry-2',
      status: 'dry_run_complete',
      agentId: 'win-1',
      createdAt: tick(),
    });
    await save(run, 'automate', {
      configReviewed: true,
      chosenAgentConfirmed: 'win-1',
      dryRunJobId: 'dry-2',
      issueJobId: 'order',
    });
    expect(done(run)).toEqual([
      'certops_objective',
      'certops_config',
      'certops_agent',
      'certops_execution',
    ]);
  });
});
describe('an AD CS store journey with a second request, set up again', () => {
  const path = PATHS[4];
  // "Request again" keeps the stopped request in the history. The answer to
  // the second one never came back.
  const second = {
    adcsStoreRequest: { idempotencyKey: 'second', assignedAgentId: 'win-1' },
    windowsJobHistory: [
      {
        destination: 'store',
        agentId: 'win-1',
        issuerId: 'issuer-1',
        storeIssueJobId: 'stopped',
      },
    ],
  };
  const certops = run => run.controller.session.progress.certops;

  it('starts clean for the same server and issuer', async () => {
    const run = finishedOn(path, second);
    await again(run, path);
    expect(certops(run)).toEqual({});
    expect(done(run)).toEqual([]);
    await pickWindows(run, path, { agentId: 'win-1' });
    await save(run, 'adcs', {
      configReviewed: true,
      chosenAgentConfirmed: 'win-1',
      chosenIssuerId: 'issuer-1',
      chosenIssuerConfirmed: 'issuer-1',
    });
    expect(done(run)).toEqual([
      'certops_objective',
      'certops_config',
      'certops_agent',
    ]);
    expect(certops(run)).not.toHaveProperty('adcsStoreRequest');
    expect(certops(run)).not.toHaveProperty('windowsJobHistory');
  });

  it('does not reach the goal that is chosen after it', async () => {
    const run = finishedOn(path, { ...second, storeIssueJobId: null });
    await run.controller.load();
    await run.controller.update(clearGoal);
    await run.controller.update(session => ({
      intent: { ...session.intent, goal: GOAL.automate },
      progress: progressForGoalChange(session.progress, GOAL.automate),
    }));
    await pickWindows(run, PATHS[2], { agentId: 'win-1' });
    expect(done(run)).toEqual(['certops_objective']);
    expect(certops(run)).not.toHaveProperty('adcsStoreRequest');
    expect(certops(run)).not.toHaveProperty('windowsJobHistory');
  });
});
describe('a finished Windows journey, step 2 reopened', () => {
  it.each(PATHS)('$name: another agent ticked', async path => {
    const run = finishedOn(path);
    run.world.agents.push(agent('win-2'));
    await run.controller.load();
    await pickWindows(run, path, { agentId: 'win-2' });
    expect(done(run)).toEqual(['certops_objective']);
    expect(run.controller.session.progress.verified).not.toBe(true);
    expect(
      run.controller.session.progress.recipientsConfirmedFor
    ).toBeUndefined();
  });
  it('AD CS store-only: the agent the guide recorded is unticked, for a new server', async () => {
    const path = PATHS[4];
    const run = finishedOn(path);
    await run.controller.load();
    await pickWindows(run, path, { untick: true });
    await save(run, 'adcs', { configReviewed: true });
    expect(done(run)).toEqual(['certops_objective', 'certops_config']);
  });
});

describe('an identical ACME request on Linux after a restart', () => {
  it.each([
    [true, false],
    [false, true],
  ])(
    'order placed before the session: %s, finishes the step: %s',
    (existedBeforeSession, finishes) => {
      const certops = {
        objective: 'automate',
        infrastructure: 'linux',
        chosenAgentId: 'web-1',
        chosenAgentConfirmed: 'web-1',
        configReviewed: true,
        dryRunJobId: 'd',
        issueJobId: 'order',
      };
      const web = realAgent('linux', {
        id: 'web-1',
        commandProfiles: ['certbot'],
        supportedOperations: ['issue'],
      });
      const facts = {
        alerts: { smtpConfigured: true },
        certops: {
          agents: { live: 1, executionEnabled: true, items: [web] },
          certificates: { observed: 0 },
          dryRun: { id: 'd', status: 'dry_run_complete' },
          issueJob: {
            id: 'order',
            status: 'succeeded',
            mode: 'real',
            agentId: 'web-1',
            existedBeforeSession,
          },
        },
      };
      const first = planJourney({
        intent: { goal: 'certops_automate' },
        progress: { certops },
        reality: facts,
      }).steps.find(x => x.id === 'certops_first');
      expect(first.status === 'done').toBe(finishes);
    }
  );
});

const LINUX = /Linux/;
async function pickLinux(run) {
  const ctx = objectiveStep(run);
  fireEvent.click(screen.getAllByRole('radio', { name: LINUX })[0]);
  const review = screen.queryByRole('checkbox', {
    name: /I reviewed the previous jobs/,
  });
  if (review) fireEvent.click(review);
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
  cleanup();
}
// What the person sees once they get past the configuration step.
async function pastConfig(run, objective) {
  await save(run, objective, { configReviewed: true });
  return done(run);
}
const SETUP = ['certops_objective', 'certops_config'];
describe('a finished Windows journey, another platform, method or goal', () => {
  it.each(PATHS.filter(p => p.objective !== 'adcs'))(
    'c. $name: Linux, then Windows again',
    async path => {
      const run = finishedOn(path);
      await run.controller.load();
      await pickLinux(run);
      await pickWindows(run, path);
      expect(done(run)).toEqual(['certops_objective']);
      expect(await pastConfig(run, path.objective)).toEqual(SETUP);
    }
  );
  it.each(PATHS.filter(p => p.destination))(
    'e. $name: the other destination, for a new server',
    async path => {
      const run = finishedOn(path);
      await run.controller.load();
      await pickWindows(
        run,
        { ...path, destination: path.destination === 'iis' ? 'store' : 'iis' },
        { untick: true }
      );
      expect(done(run)).toEqual(['certops_objective']);
      expect(await pastConfig(run, path.objective)).toEqual(SETUP);
    }
  );
  it.each(PATHS)('d. $name: another goal, then this one again', async path => {
    const run = finishedOn(path);
    const other = path.objective === 'observe' ? PATHS[1] : PATHS[0];
    await again(run, other);
    await pickWindows(run, other);
    expect(await pastConfig(run, other.objective)).toEqual(SETUP);
    await run.controller.update(clearGoal);
    await run.controller.update(session => ({
      intent: { ...session.intent, goal: GOAL[path.objective] },
      progress: progressForGoalChange(session.progress, GOAL[path.objective]),
    }));
    expect(done(run)).toEqual([]);
    await pickWindows(run, path);
    expect(await pastConfig(run, path.objective)).toEqual(SETUP);
  });
});
