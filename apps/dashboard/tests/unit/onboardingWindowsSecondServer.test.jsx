import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

const { getJob } = vi.hoisted(() => ({ getJob: vi.fn() }));
vi.mock('../../src/components/certops/certopsJobsApi.js', async original => ({
  ...(await original()),
  getJob,
  createJob: vi.fn(),
  listJobEvents: vi.fn().mockResolvedValue({ items: [] }),
}));

import IssueStep from '../../src/components/onboarding/certopsIssueStep.jsx';
import { ObjectiveStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import {
  chooseInfrastructure,
  windowsJobRefs,
} from '../../src/components/onboarding/certopsScope.js';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import {
  clearGoal,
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

const server = (id, extra = {}) =>
  realAgent('win32', {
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
    ...extra,
  });

const JOBS = {
  dry: { id: 'dry', status: 'dry_run_complete', agentId: 'win-1' },
  iis: {
    id: 'iis',
    status: 'succeeded',
    mode: 'real',
    agentId: 'win-1',
    targetType: 'windows-iis',
  },
  store: {
    id: 'store',
    status: 'succeeded',
    mode: 'real',
    agentId: 'win-1',
    targetType: 'windows-cert-store',
    certificateId: 'cert-1',
  },
};

/**
 * What the API reports for the saved progress. Jobs are read by their saved id
 * and the CA check is the one of the agent this setup may use, as the server
 * does.
 */
function reality(certops = {}, agents, checkedBy = 'win-1') {
  const issueJob = JOBS[certops.issueJobId] || null;
  const usable = certops.chosenAgentId
    ? [certops.chosenAgentId]
    : agents.filter(a => !a.existedBeforeSession).map(a => a.id);
  return {
    alerts: { smtpConfigured: true },
    certops: {
      agents: {
        live: agents.length,
        total: agents.length,
        executionEnabled: true,
        items: agents,
      },
      certificates: { observed: 3, total: 3 },
      controllers: { clusters: [] },
      dryRun: JOBS[certops.dryRunJobId] || null,
      issueJob,
      acmeStoreIssuance:
        certops.windowsDestination === 'store' && issueJob
          ? {
              jobId: issueJob.id,
              agentId: 'win-1',
              enrollmentId: 'enrollment-1',
              certificateId: 'cert-1',
              installed: true,
              outcomeUncertain: false,
            }
          : null,
      adcs: {
        issuers: [
          {
            id: 'issuer-1',
            confirmed: true,
            safe: true,
            profileCount: 1,
            existedBeforeSession: false,
            checkedAfterPin: usable.includes(checkedBy),
          },
        ],
        profiles: 1,
        storeIssuance:
          certops.storeIssueJobId && certops.chosenAgentId === 'win-1'
            ? {
                jobId: certops.storeIssueJobId,
                agentId: 'win-1',
                issuerId: 'issuer-1',
                installed: true,
              }
            : null,
      },
    },
  };
}

// A finished run on the first server, for every Windows path.
const issued = { dryRunJobId: 'dry', dryRunRequestAgentId: 'win-1' };
const FINISHED = [
  ['Discover', 'observe', undefined, { executionAcknowledged: true }],
  ['ACME with IIS', 'automate', 'iis', { ...issued, issueJobId: 'iis' }],
  ['ACME store-only', 'automate', 'store', { ...issued, issueJobId: 'store' }],
  ['AD CS with IIS', 'adcs', 'iis', {}],
  [
    'AD CS store-only',
    'adcs',
    'store',
    {
      storeIssueJobId: 'adcs-store',
      chosenIssuerId: 'issuer-1',
      chosenIssuerConfirmed: 'issuer-1',
    },
  ],
].map(([name, objective, destination, extra]) => ({
  name,
  objective,
  destination,
  certops: {
    objective,
    infrastructure: 'windows',
    chosenAgentId: 'win-1',
    chosenAgentConfirmed: 'win-1',
    configReviewed: true,
    ...(destination ? { windowsDestination: destination } : {}),
    ...extra,
  },
}));

function setupStepsDone(objective, certops, agents) {
  return planJourney({
    intent: { goal: GOAL[objective] },
    progress: { certops },
    reality: reality(certops, agents),
  })
    .steps.filter(s => s.id.startsWith('certops_') && s.status === 'done')
    .map(s => s.id);
}

const setUpAgain = (path, agentId, destination = path.destination) =>
  chooseInfrastructure(path.certops, path.objective, 'windows', agentId, {
    destination,
    reviewedJobIds: Object.values(windowsJobRefs(path.certops)),
  });

describe('setting up a second Windows server', () => {
  const first = server('win-1', { existedBeforeSession: true });
  const second = server('win-2', { existedBeforeSession: true });

  it.each(FINISHED)('$name was complete on the first server', path => {
    expect(
      setupStepsDone(path.objective, path.certops, [first]).length
    ).toBeGreaterThan(3);
  });

  it.each(FINISHED)(
    '$name: choosing another agent opens every later step',
    path => {
      expect(
        setupStepsDone(path.objective, setUpAgain(path, 'win-2'), [
          first,
          second,
        ])
      ).toEqual(['certops_objective']);
    }
  );

  it.each(FINISHED)(
    '$name: a new agent opens every later step until it connects',
    path => {
      expect(
        setupStepsDone(path.objective, setUpAgain(path, null), [first])
      ).toEqual(['certops_objective']);
    }
  );

  it.each(FINISHED.filter(p => p.objective !== 'observe'))(
    '$name: a new agent that connects finishes only its installation',
    path => {
      const added = server('win-3', { existedBeforeSession: false });
      const certops = { ...setUpAgain(path, null), configReviewed: true };
      expect(setupStepsDone(path.objective, certops, [first, added])).toEqual([
        'certops_objective',
        'certops_config',
        'certops_agent',
      ]);
    }
  );

  it.each(FINISHED.filter(p => p.destination))(
    '$name: the other destination on the same agent opens every later step',
    path => {
      const other = path.destination === 'iis' ? 'store' : 'iis';
      expect(
        setupStepsDone(path.objective, setUpAgain(path, 'win-1', other), [
          first,
        ])
      ).toEqual(['certops_objective']);
    }
  );

  it('the package and token instructions never finish the installation', () => {
    const certops = {
      objective: 'observe',
      infrastructure: 'windows',
      configReviewed: true,
      tokenCreatedAt: '2026-12-25T10:00:00.000Z',
      agentLaterAt: '2026-12-25T10:05:00.000Z',
    };
    expect(setupStepsDone('observe', certops, [first])).toEqual([
      'certops_objective',
      'certops_config',
    ]);
  });
});

function context(certops, { goal = 'certops_automate', agents, job } = {}) {
  const session = {
    createdAt: '2026-12-25T08:00:00.000Z',
    intent: { goal },
    progress: { certops },
  };
  const summary = reality(certops, agents || [server('win-1')]);
  if (job) summary.certops.issueJob = job;
  return {
    workspaceId: WS,
    session,
    summary,
    docs: () => [],
    refresh: vi.fn().mockResolvedValue(summary),
    release: vi.fn(),
    onDone: vi.fn(),
    controller: {
      update: vi.fn(mutate => {
        Object.assign(session, mutate(session));
        return Promise.resolve(session);
      }),
    },
  };
}

const mount = element =>
  render(
    <ChakraProvider>
      <DashboardThemeProvider>{element}</DashboardThemeProvider>
    </ChakraProvider>
  );

describe('Discover on Windows, then another goal', () => {
  const discovered = FINISHED[0].certops;
  const next = goal => {
    const session = clearGoal({
      intent: { goal: 'certops_observe' },
      progress: { certops: discovered },
    });
    return progressForGoalChange(session.progress, goal).certops;
  };

  it.each(['certops_automate', 'certops_adcs'])(
    '%s asks where the certificate goes',
    async goal => {
      const ctx = context(next(goal), { goal });
      mount(<ObjectiveStep ctx={ctx} />);
      const choice = screen.getByTestId('windows-destination');
      expect(choice.querySelector('input:checked')).toBeNull();
      const proceed = screen.getByRole('button', { name: 'Continue' });
      expect(proceed.disabled).toBe(true);

      fireEvent.click(
        screen.getByRole('radio', { name: /Windows Certificate Store only/ })
      );
      fireEvent.click(proceed);
      await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
      expect(ctx.session.progress.certops.windowsDestination).toBe('store');
    }
  );

  it('an IIS setup saved before the choice existed keeps IIS selected', () => {
    mount(
      <ObjectiveStep
        ctx={context({ objective: 'automate', infrastructure: 'windows' })}
      />
    );
    const choice = screen.getByTestId('windows-destination');
    expect(choice.querySelector('input:checked').value).toBe('iis');
  });
});

describe('an IIS order placed before this guide session', () => {
  const saved = {
    ...FINISHED[1].certops,
    names: 'app.example.com',
    zone: 'example.com',
    dnsProvider: 'cloudflare',
    acmeClientPath: 'C:\\acme\\acme.sh',
  };
  const earlier = { ...JOBS.iis, existedBeforeSession: true };
  const firstStep = job => {
    const facts = reality(saved, [server('win-1')]);
    facts.certops.issueJob = job;
    return planJourney({
      intent: { goal: 'certops_automate' },
      progress: { certops: saved },
      reality: facts,
    }).steps.find(s => s.id === 'certops_first').status;
  };

  it('does not finish the first certificate step', () => {
    expect(firstStep(earlier)).toBe('current');
  });

  it.each([{ ...earlier, existedBeforeSession: false }, JOBS.iis])(
    'an order of this session, or of unknown date, still finishes it',
    job => {
      expect(firstStep(job)).toBe('done');
    }
  );

  it('is shown for review and can be asked again as a new order', async () => {
    getJob.mockResolvedValue({ job: earlier });
    const ctx = context(saved, { job: earlier });
    mount(<IssueStep ctx={ctx} />);
    expect(screen.getByText('Review existing job')).toBeTruthy();
    expect(
      screen
        .getByRole('link', { name: 'Open the existing job' })
        .getAttribute('href')
    ).toBe(`/certops/jobs?workspace=${WS}&job=iis`);
    expect(screen.queryByText('Certificate issued')).toBeNull();

    const again = screen.getByRole('button', {
      name: 'I reviewed the job, request again',
    });
    // On a phone the label wraps instead of leaving the button.
    expect(again).toHaveStyle({ whiteSpace: 'normal' });
    fireEvent.click(again);
    await waitFor(() =>
      expect(ctx.session.progress.certops.issueJobId).toBeNull()
    );
    expect(ctx.session.progress.certops.issueAttempt).toBe(2);
  });
});
