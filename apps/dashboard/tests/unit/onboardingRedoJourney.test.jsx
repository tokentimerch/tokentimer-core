import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  installerOptionsFor,
  installerOptionsKey,
} from '../../src/components/onboarding/certopsConfig.js';
import { chooseSetup } from '../../src/components/onboarding/certopsScope.js';
import { saveSetup } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import { progressForGoalChange } from '../../src/components/onboarding/sessionTransitions.js';
import { realAgent } from './helpers/realAgentPayload.js';

// Doing a journey again, for another agent or another case, must not show
// steps as done because of the previous one. The page, the session controller,
// the planner and the steps run for real; only the API is played here.
const server = vi.hoisted(() => ({
  session: null,
  summary: null,
  resets: 0,
  now: 0,
}));

vi.mock('../../src/components/DashboardShell', () => ({
  default: ({ children }) => <div>{children}</div>,
}));
vi.mock('../../src/hooks/useDashboardShellProps', () => ({
  useDashboardShellProps: () => ({}),
}));
vi.mock('../../src/components/SEO.jsx', () => ({ default: () => null }));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1' }),
}));
vi.mock('../../src/utils/apiClient', async importOriginal => ({
  ...(await importOriginal()),
  default: { get: async () => ({ data: {} }) },
}));
vi.mock('../../src/utils/onboardingApi.js', () => {
  const clone = v => JSON.parse(JSON.stringify(v));
  const empty = () => ({
    exists: false,
    revision: 0,
    status: 'in_progress',
    intent: {},
    progress: {},
    operationRefs: {},
    createdAt: null,
  });
  class RevisionConflictError extends Error {}
  return {
    RevisionConflictError,
    onboardingAPI: {
      getCapabilities: async () => ({
        docsBaseUrl: 'https://tokentimer.ch/docs/self-hosted',
        items: [],
      }),
      getSession: async () => clone(server.session || empty()),
      putSession: async (_w, _f, body) => {
        const s = server.session || { ...empty(), createdAt: server.now };
        if (body.expectedRevision !== s.revision) {
          throw new Error('stale revision');
        }
        server.session = {
          ...s,
          exists: true,
          intent: body.intent || s.intent,
          progress: body.progress || s.progress,
          operationRefs: body.operation_refs || s.operationRefs,
          status: body.status || s.status,
          revision: s.revision + 1,
        };
        return clone(server.session);
      },
      resetSession: async (_workspace, _flow, displayed) => {
        if (server.delay) await server.delay;
        if (displayed.id && displayed.id !== server.session?.id) {
          throw Object.assign(new RevisionConflictError(), {
            name: 'RevisionConflictError',
            current: clone(server.session),
          });
        }
        server.session = null;
        server.resets += 1;
        return true;
      },
      // As the API does: an agent is new to the guide when it was registered
      // after the session started.
      getSummary: async () => {
        const summary = clone(server.summary);
        const since = server.session?.createdAt;
        for (const a of summary.certops?.agents?.items || []) {
          a.existedBeforeSession = since ? a.registered < since : false;
        }
        return summary;
      },
    },
  };
});

import OnboardingPage from '../../src/components/onboarding/OnboardingPage.jsx';

const agent = (id, registered) =>
  realAgent('linux', {
    id,
    wireAgentId: id,
    livenessState: 'live',
    registered,
  });

const summary = (agents = [], certops = {}) => ({
  assets: { total: 4 },
  monitors: { items: [{ id: 'm1', url: 'https://shop.example.com' }] },
  alerts: {
    smtpConfigured: true,
    contactGroups: { defaultHasRecipient: true },
  },
  references: {
    tokenIds: { existing: [7] },
    tokenGroups: { 7: ['1'] },
  },
  certops: {
    agents: { live: agents.length, total: agents.length, items: agents },
    certificates: { total: 3, observed: 3 },
    ...certops,
  },
});

const finishedObserve = {
  exists: true,
  revision: 6,
  status: 'completed',
  createdAt: 100,
  intent: { goal: 'certops_observe' },
  progress: {
    verified: true,
    recipientsConfirmedFor: 'certops_observe',
    certops: {
      objective: 'observe',
      infrastructure: 'linux',
      directories: '/etc/ssl/certs',
      configReviewed: true,
      executionAcknowledged: true,
    },
  },
  operationRefs: {},
};

const finishedMonitor = {
  ...finishedObserve,
  intent: { goal: 'monitor_https' },
  progress: { verified: true, recipientsConfirmedFor: 'monitor_https' },
  operationRefs: {
    monitorUrl: 'https://shop.example.com',
    monitorIds: ['m1'],
    tokenIds: [7],
  },
};

const statusOf = plan =>
  Object.fromEntries(
    plan.steps.filter(s => s.id !== 'goal').map(s => [s.id, s.status])
  );
const serverPlan = goal =>
  statusOf(
    planJourney({
      intent: { goal },
      progress: server.session.progress,
      operationRefs: server.session.operationRefs,
      reality: server.summary,
    })
  );

function mount(path = '/onboarding') {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter initialEntries={[path]}>
          <OnboardingPage
            session={{ email: 'ana@example.com', name: 'Ana' }}
            onLogout={() => {}}
            onAccountClick={() => {}}
          />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

const pressFirst = async name =>
  fireEvent.click(
    (await screen.findAllByRole('button', { name, hidden: true }))[0]
  );
const choose = async label => {
  await screen.findByRole('heading', { name: 'What do you want to do first?' });
  fireEvent.click(screen.getByRole('radio', { name: label }));
  await pressFirst('Continue');
};
// Badges of the rail, by step title.
const badges = () =>
  Object.fromEntries(
    [
      ...screen
        .getAllByRole('list', { name: 'Setup steps', hidden: true })[0]
        .querySelectorAll('li'),
    ].map(li => {
      const badge = li.querySelector('.chakra-badge').textContent;
      return [li.textContent.slice(0, -badge.length), badge];
    })
  );

vi.setConfig({ testTimeout: 30000 });

beforeEach(() => {
  server.delay = null;
  server.resets = 0;
  server.now = 500;
  window.matchMedia = vi.fn(query => ({
    matches: false,
    media: query,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  }));
});

describe('a finished journey done again', () => {
  it('disables both restart actions while the first request is pending', async () => {
    server.session = structuredClone(finishedObserve);
    server.summary = summary([agent('web-01', 200)]);
    let release;
    server.delay = new Promise(resolve => {
      release = resolve;
    });
    mount();
    const action = await screen.findByRole('button', {
      name: 'Track something else',
    });
    const rail = screen.getAllByRole('button', {
      name: 'Change what I am setting up',
      hidden: true,
    })[0];
    fireEvent.click(action);
    expect(action.disabled).toBe(true);
    expect(rail.disabled).toBe(true);
    fireEvent.click(action);
    fireEvent.click(rail);
    release();
    await screen.findByRole('heading', {
      name: 'What do you want to do first?',
    });
    expect(server.resets).toBe(1);
  });

  it.each(['Track something else', 'Change what I am setting up'])(
    'shows the other tab’s progress after a stale reset via %s',
    async button => {
      server.session = { ...structuredClone(finishedObserve), id: 'previous' };
      server.summary = summary([agent('web-01', 200)]);
      mount();
      await screen.findByRole('button', { name: 'Track something else' });
      server.session = {
        ...server.session,
        id: 'new',
        status: 'in_progress',
        intent: { goal: 'certops_observe' },
        progress: {
          certops: { objective: 'observe', infrastructure: 'linux' },
        },
      };
      const toggle = screen
        .getAllByRole('button', { hidden: true })
        .find(
          item =>
            item.hasAttribute('aria-controls') &&
            /^Step /.test(item.textContent)
        );
      if (button === 'Change what I am setting up') {
        fireEvent.click(toggle);
        expect(toggle.getAttribute('aria-expanded')).toBe('true');
      }
      await pressFirst(button);
      await screen.findByText(/Setup changed in another tab/);
      await screen.findByRole('heading', {
        name: 'Prepare the agent configuration',
      });
      expect(toggle.getAttribute('aria-expanded')).toBe('false');
      expect(server.session.id).toBe('new');
      expect(server.resets).toBe(0);
    }
  );

  const OBSERVE = /Discover certificates/i;
  const MONITOR = /website/i;

  for (const button of [
    'Track something else',
    'Change what I am setting up',
  ]) {
    it(`starts the same certificate goal with nothing done (${button})`, async () => {
      server.session = structuredClone(finishedObserve);
      // Installed by the first journey, so older than the second one.
      server.summary = summary([agent('web-01', 200)]);
      mount();
      await pressFirst(button);
      await choose(OBSERVE);
      await screen.findByRole('heading', {
        name: 'Where will the certificates live?',
      });
      expect(server.resets).toBe(1);
      expect(server.session.createdAt).toBe(500);
      expect(server.session.progress.certops).toEqual({});
      expect(Object.values(badges())).toEqual([
        'Done',
        'Now',
        'Next',
        'Next',
        'Next',
        'Next',
        'Next',
        'Next',
      ]);

      // The platform is chosen: the first agent does not install the next one.
      fireEvent.click(screen.getByRole('radio', { name: /Linux/ }));
      await pressFirst('Continue');
      await waitFor(() =>
        expect(server.session.progress.certops.infrastructure).toBe('linux')
      );
      await waitFor(() =>
        expect(Object.values(badges())).toEqual([
          'Done',
          'Done',
          'Now',
          'Next',
          'Next',
          'Next',
          'Next',
          'Next',
        ])
      );
    });

    it(`asks for another website (${button})`, async () => {
      server.session = structuredClone(finishedMonitor);
      server.summary = summary();
      mount();
      await pressFirst(button);
      await choose(MONITOR);
      await waitFor(() =>
        expect(server.session?.intent?.goal).toBe('monitor_https')
      );
      expect(server.session.operationRefs).toEqual({});
      expect(serverPlan('monitor_https')).toEqual({
        monitor: 'current',
        recipients: 'upcoming',
        verify: 'upcoming',
      });
    });
  }

  it('starts again when the goal step is reopened from the list', async () => {
    server.session = structuredClone(finishedMonitor);
    server.summary = summary();
    mount();
    await pressFirst(/^What do you want to do first\?, review$/);
    await choose(MONITOR);
    await waitFor(() => expect(server.resets).toBe(1));
    await waitFor(() =>
      expect(server.session?.intent?.goal).toBe('monitor_https')
    );
    expect(serverPlan('monitor_https').monitor).toBe('current');
  });

  it.each([
    ['completed', 'What do you want to do first?'],
    ['in_progress', 'Prepare the agent configuration'],
  ])(
    'opens a link to the goal of a journey that is %s',
    async (status, title) => {
      server.session = {
        ...structuredClone(finishedObserve),
        status,
        intent: { goal: 'certops_vault' },
        progress: { certops: { objective: 'vault' } },
      };
      server.summary = summary();
      mount('/onboarding?area=certops&goal=certops_vault');
      await screen.findByRole('heading', { name: title });
    }
  );

  it('imports again when the import was the whole journey', () => {
    const progress = {
      imported: [
        { step: 'integration', provider: 'github', count: 4 },
        { step: 'file_import', count: 2 },
      ],
    };
    const statuses = (goal, guided) =>
      statusOf(
        planJourney({
          intent: { goal },
          progress: progressForGoalChange(progress, goal, guided),
          reality: summary(),
          guidedImportSteps: guided,
        })
      );
    expect(statuses('import_integration', false).integration).toBe('current');
    expect(statuses('import_file', false).file_import).toBe('current');
    // With recipients still to choose, the import is a step of an unfinished
    // journey and stays done.
    expect(statuses('import_integration', true).integration).toBe('done');
  });
});

describe('a journey left halfway', () => {
  it('is resumed where it stopped, without a reset', async () => {
    server.session = {
      ...structuredClone(finishedObserve),
      status: 'in_progress',
    };
    server.session.progress.verified = false;
    server.session.progress.certops.executionAcknowledged = false;
    server.summary = summary([agent('web-01', 200)]);
    mount();
    await pressFirst('Change what I am setting up');
    await choose(/Discover certificates/i);
    await waitFor(() =>
      expect(server.session.intent.goal).toBe('certops_observe')
    );
    expect(server.resets).toBe(0);
    expect(serverPlan('certops_observe')).toMatchObject({
      certops_objective: 'done',
      certops_config: 'done',
      certops_agent: 'done',
      certops_execution: 'current',
    });
  });
});

describe('another agent on the same system', () => {
  const linux = {
    objective: 'automate',
    infrastructure: 'linux',
    zone: 'example.com',
    names: 'shop.example.com',
    certPath: '/etc/ssl/shop.pem',
    configReviewed: true,
    chosenAgentId: 'web-01',
    chosenAgentConfirmed: 'web-01',
    dryRunJobId: 'd1',
    dryRunRequestKey: 'k1',
    dryRunRequestAgentId: 'web-01',
    issueJobId: 'i1',
    issueReloadService: 'nginx',
  };
  const session = {
    status: 'completed',
    intent: { goal: 'certops_automate' },
    progress: {
      verified: true,
      skipped: ['notifications'],
      recipientsConfirmedFor: 'certops_automate',
      certops: linux,
    },
  };

  it('keeps what was typed and drops every mark of the first agent', () => {
    const next = chooseSetup(session, 'automate', 'linux', 'web-02');
    expect(next).toEqual({
      status: 'in_progress',
      progress: {
        skipped: [],
        verified: false,
        certops: {
          objective: 'automate',
          infrastructure: 'linux',
          zone: 'example.com',
          names: 'shop.example.com',
          certPath: '/etc/ssl/shop.pem',
          chosenAgentId: 'web-02',
          issueAttempt: 2,
        },
      },
    });
  });

  it('shows none of the later steps as done, even with the first job in the summary', () => {
    const { progress } = chooseSetup(session, 'automate', 'linux', 'web-02');
    const plan = planJourney({
      intent: session.intent,
      progress,
      reality: summary([agent('web-01', 1), agent('web-02', 1)], {
        dryRun: { id: 'd1', status: 'dry_run_complete', agentId: 'web-01' },
        issueJob: {
          id: 'i1',
          status: 'succeeded',
          mode: 'real',
          agentId: 'web-01',
        },
      }),
    });
    expect(statusOf(plan)).toEqual({
      certops_objective: 'done',
      certops_config: 'current',
      certops_agent: 'upcoming',
      certops_execution: 'upcoming',
      certops_first: 'upcoming',
      recipients: 'upcoming',
      verify: 'upcoming',
    });
  });

  it('changes nothing when the same agent is picked again', () => {
    expect(chooseSetup(session, 'automate', 'linux', 'web-01')).toEqual({
      progress: session.progress,
    });
  });
});

describe('another certificate on the same agent', () => {
  it('reopens the steps after the configuration and the end of the guide', async () => {
    server.session = {
      ...structuredClone(finishedObserve),
      intent: { goal: 'certops_automate' },
      progress: {
        verified: true,
        recipientsConfirmedFor: 'certops_automate',
        certops: {
          objective: 'automate',
          infrastructure: 'linux',
          names: 'www.example.com',
          zone: 'example.com',
          dnsProvider: 'cloudflare',
          certPath: '/etc/ssl/tokentimer/www.pem',
          caEndpoint: 'https://acme-staging-v02.api.letsencrypt.org/directory',
          reloadService: '',
          installerKey: installerOptionsKey(
            installerOptionsFor({
              objective: 'automate',
              certPath: '/etc/ssl/tokentimer/www.pem',
            })
          ),
          configReviewed: true,
          dryRunJobId: 'd1',
          issueJobId: 'i1',
        },
      },
    };
    server.summary = summary(
      [
        {
          ...agent('web-01', 200),
          commandProfiles: ['certbot'],
          supportedOperations: ['discover', 'issue', 'reload'],
        },
      ],
      {
        dryRun: { id: 'd1', status: 'dry_run_complete', agentId: 'web-01' },
        issueJob: {
          id: 'i1',
          status: 'succeeded',
          mode: 'real',
          agentId: 'web-01',
        },
      }
    );
    server.summary.certops.agents.executionEnabled = true;
    mount();
    await pressFirst(/^Prepare the agent configuration, review$/);
    fireEvent.change(await screen.findByLabelText(/^Names/), {
      target: { value: 'shop.example.com' },
    });
    await pressFirst('I saved this file');
    await waitFor(() =>
      expect(server.session.progress.certops.names).toBe('shop.example.com')
    );
    expect(server.resets).toBe(0);
    expect(server.session.status).toBe('in_progress');
    expect(server.session.progress).toMatchObject({
      skipped: [],
      verified: false,
      certops: { dryRunJobId: null, issueJobId: null, issueAttempt: 2 },
    });
    expect(server.session.progress).not.toHaveProperty(
      'recipientsConfirmedFor'
    );
    await waitFor(() =>
      expect(Object.values(badges())).toEqual([
        'Done',
        'Done',
        'Done',
        'Done',
        'Now',
        'Next',
        'Next',
        'Next',
      ])
    );
  });
});

describe('another setup after a finished journey', () => {
  const ctxWith = journeyFinished => ({
    journeyFinished,
    session: {
      intent: { goal: 'certops_automate' },
      progress: { certops: { names: 'a' }, imported: [{ step: 'asset' }] },
    },
    controller: { update: vi.fn(), restart: vi.fn() },
  });
  const change = ({ progress }) => ({
    progress: { ...progress, certops: { names: 'b' }, verified: false },
    status: 'in_progress',
  });

  it('is a new session that keeps only the goal and the certificate values', async () => {
    const ctx = ctxWith(true);
    await saveSetup(ctx, change, true);
    expect(ctx.controller.update).not.toHaveBeenCalled();
    expect(ctx.controller.restart.mock.calls[0][0]()).toEqual({
      intent: { goal: 'certops_automate' },
      progress: { certops: { names: 'b' } },
    });
  });

  it('leaves the finished journey as it is when the choice is refused', async () => {
    const ctx = ctxWith(true);
    const refuse = () => {
      throw new Error('Review the previous jobs');
    };
    await expect(saveSetup(ctx, refuse, true)).rejects.toThrow('Review');
    expect(ctx.controller.restart).not.toHaveBeenCalled();
  });

  it.each([
    [false, true],
    [true, false],
  ])(
    'only updates the session otherwise (finished: %s, another: %s)',
    async (finished, another) => {
      const ctx = ctxWith(finished);
      await saveSetup(ctx, change, another);
      expect(ctx.controller.update).toHaveBeenCalledWith(change);
      expect(ctx.controller.restart).not.toHaveBeenCalled();
    }
  );
});
