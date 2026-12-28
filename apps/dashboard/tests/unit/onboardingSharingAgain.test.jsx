import { ChakraProvider } from '@chakra-ui/react';
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ObjectiveStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { MaterialConsumerStep } from '../../src/components/onboarding/materialConsumerStep.jsx';
import { MaterialStoreStep } from '../../src/components/onboarding/materialStoreStep.jsx';
import { materialSetupPatch } from '../../src/components/onboarding/materialSetupModel.js';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  CONSUMER,
  GROUP,
  ISSUER,
  materialContext,
} from './materialOnboardingFixtures.js';

const OTHER = '66666666-6666-4666-8666-666666666666';
const OTHER_GROUP = '77777777-7777-4777-8777-777777777777';
const FIRST = '2026-12-20T10:00:00.000Z';
const LATER = '2026-12-20T11:00:00.000Z';

/** A finished distribution to a Linux server, issued by the first agent. */
function finished() {
  const ctx = materialContext();
  ctx.onDone = vi.fn();
  ctx.capabilities.items.push({
    id: 'certops.windows_material_store',
    qualified: true,
    authorized: true,
    state: 'ready',
  });
  const { certops } = ctx.summary;
  certops.agents.executionEnabled = true;
  for (const agent of certops.agents.items) agent.executionEnabled = true;
  certops.agents.items.push({
    ...certops.agents.items[0],
    id: OTHER,
    wireAgentId: 'other-wire',
    name: 'Other issuer',
    existedBeforeSession: true,
  });
  Object.assign(certops.distribution.items[0], {
    completed: true,
    lastCompletedAt: FIRST,
  });
  certops.distribution.items.push({
    ...certops.distribution.items[0],
    id: OTHER_GROUP,
  });
  certops.dryRun = {
    id: 'dry',
    agentId: ISSUER,
    status: 'dry_run_complete',
  };
  Object.assign(ctx.session.progress.certops, {
    infrastructure: 'linux',
    materialDestination: 'linux',
    configReviewed: true,
    dryRunJobId: 'dry',
    vaultIssuerAgentId: ISSUER,
    vaultPublishJobId: 'publish',
    vaultPublishRequestKey: 'publish-key',
    materialPublicationRequest: { names: ['web.example.test'] },
    vaultConsumers: [{ agentId: CONSUMER, bindingId: 'b' }],
    vaultRolloutJobId: 'rollout',
    vaultRolloutRequestKey: 'rollout-key',
  });
  return ctx;
}

// Done, or already satisfied behind a step that is still open.
const done = ctx =>
  planJourney({
    intent: ctx.session.intent,
    progress: ctx.session.progress,
    reality: ctx.summary,
  })
    .steps.filter(s => s.status === 'done' || s.satisfied)
    .map(s => s.id);

const show = (Step, ctx) =>
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <Step ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
const press = name => fireEvent.click(screen.getByRole('button', { name }));
const chooseWindows = async ctx => {
  show(ObjectiveStep, ctx);
  fireEvent.click(screen.getByRole('radio', { name: /Windows Server/ }));
  press('Continue');
  await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
  cleanup();
};

describe('sharing a certificate again', () => {
  beforeEach(() => {
    vi.stubGlobal('matchMedia', query => ({
      media: query,
      matches: false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
    }));
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('starts from a finished first distribution', () => {
    expect(done(finished())).toEqual(
      expect.arrayContaining(['certops_material_store', 'certops_consumers'])
    );
  });

  it('asks for the Windows installation after a finished Linux one', async () => {
    const ctx = finished();
    await chooseWindows(ctx);
    // The published certificate is shared; its installation is not.
    expect(done(ctx)).toContain('certops_material_store');
    expect(done(ctx)).not.toContain('certops_consumers');
    ctx.summary.certops.distribution.items[0].lastCompletedAt = LATER;
    expect(done(ctx)).toContain('certops_consumers');
  });

  it('does the same when the destination changes on the servers step', async () => {
    const ctx = finished();
    show(MaterialConsumerStep, ctx);
    fireEvent.change(screen.getByLabelText('Consumer destination'), {
      target: { value: 'windows-store' },
    });
    await waitFor(() =>
      expect(ctx.session.progress.certops.materialDestination).toBe(
        'windows-store'
      )
    );
    expect(done(ctx)).not.toContain('certops_consumers');
  });

  it('keeps a finished installation when the destination is only saved again', async () => {
    const ctx = finished();
    show(ObjectiveStep, ctx);
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(done(ctx)).toContain('certops_consumers');
  });

  it('counts earlier installations only when the operator says so', async () => {
    const ctx = finished();
    await chooseWindows(ctx);
    show(MaterialConsumerStep, ctx);
    // On a phone the label wraps instead of leaving its panel.
    expect(
      screen.getByRole('button', { name: 'Use the servers already installed' })
    ).toHaveStyle({ whiteSpace: 'normal' });
    press('Use the servers already installed');
    await waitFor(() => expect(done(ctx)).toContain('certops_consumers'));
    expect(ctx.session.progress.certops.materialDestination).toBe('linux');
  });

  it('forgets the first distribution when another issuing agent is chosen', async () => {
    const ctx = finished();
    show(ObjectiveStep, ctx);
    fireEvent.click(
      screen.getByRole('checkbox', { name: /agent is already set up/ })
    );
    fireEvent.change(screen.getByLabelText('Choose your agent'), {
      target: { value: OTHER },
    });
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    const steps = done(ctx);
    expect(steps).not.toContain('certops_material_store');
    expect(steps).not.toContain('certops_consumers');
    const { certops } = ctx.session.progress;
    for (const key of [
      'materialSetup',
      'vaultPublishJobId',
      'vaultPublishRequestKey',
      'vaultIssuerAgentId',
      'materialPublicationRequest',
      'vaultConsumers',
      'vaultRolloutJobId',
    ])
      expect(certops).not.toHaveProperty(key);
    // The names stay proposed, and the store step is open for the new agent.
    expect(certops.names).toBe('web.example.test');
    cleanup();
    show(MaterialStoreStep, ctx);
    expect(screen.getByLabelText('Issuing agent')).toHaveValue(OTHER);
    expect(screen.getByLabelText('Issuing agent')).toBeEnabled();
  });

  it('keeps a publication whose answer was lost until it is resolved', async () => {
    const ctx = finished();
    delete ctx.session.progress.certops.vaultPublishJobId;
    show(ObjectiveStep, ctx);
    fireEvent.click(
      screen.getByRole('checkbox', { name: /agent is already set up/ })
    );
    fireEvent.change(screen.getByLabelText('Choose your agent'), {
      target: { value: OTHER },
    });
    press('Continue');
    await screen.findByText(/Finish the publication you started/);
    expect(ctx.onDone).not.toHaveBeenCalled();
    expect(ctx.session.progress.certops.vaultPublishRequestKey).toBe(
      'publish-key'
    );
  });

  it('asks for a new publication when another store is chosen', () => {
    const ctx = finished();
    const saved = ctx.session.progress.certops;
    Object.assign(
      saved,
      materialSetupPatch(saved, {
        ...saved.materialSetup,
        provider: 'openbao-kv2',
        groupId: '',
      })
    );
    const steps = done(ctx);
    expect(steps).not.toContain('certops_material_store');
    expect(steps).not.toContain('certops_consumers');
  });

  it('does not count the servers of an existing publication picked for a new one', async () => {
    const ctx = finished();
    const { certops } = ctx.session.progress;
    for (const key of [
      'materialSetup',
      'vaultPublishJobId',
      'vaultPublishRequestKey',
      'materialPublicationRequest',
    ])
      delete certops[key];
    show(MaterialStoreStep, ctx);
    fireEvent.change(screen.getByLabelText('Use an existing publication'), {
      target: { value: GROUP },
    });
    press('Save public references');
    await waitFor(() =>
      expect(ctx.session.progress.certops.materialSetup?.groupId).toBe(GROUP)
    );
    expect(done(ctx)).toContain('certops_material_store');
    expect(done(ctx)).not.toContain('certops_consumers');
  });

  const pickAgent = id => {
    fireEvent.click(
      screen.getByRole('checkbox', { name: /agent is already set up/ })
    );
    fireEvent.change(screen.getByLabelText('Choose your agent'), {
      target: { value: id },
    });
  };
  const unanswered = () => {
    const ctx = finished();
    delete ctx.session.progress.certops.vaultPublishJobId;
    const { agents } = ctx.summary.certops;
    agents.items = agents.items.filter(a => a.id !== ISSUER);
    agents.total = agents.items.length;
    return ctx;
  };

  it('lets go of an unanswered publication once its agent is removed', async () => {
    const ctx = unanswered();
    show(ObjectiveStep, ctx);
    pickAgent(OTHER);
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(ctx.session.progress.certops).not.toHaveProperty(
      'vaultPublishRequestKey'
    );
  });

  it('lets go of it for a new agent too', async () => {
    const ctx = unanswered();
    show(ObjectiveStep, ctx);
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(ctx.session.progress.certops).not.toHaveProperty(
      'vaultPublishRequestKey'
    );
  });

  it('keeps it when the list of agents is not complete', async () => {
    const ctx = unanswered();
    ctx.summary.certops.agents.total = 11;
    show(ObjectiveStep, ctx);
    pickAgent(OTHER);
    press('Continue');
    await screen.findByText(/Finish the publication you started/);
    expect(ctx.session.progress.certops.vaultPublishRequestKey).toBe(
      'publish-key'
    );
  });

  it('keeps the distribution when the same pick is saved again', async () => {
    const ctx = finished();
    Object.assign(ctx.session.progress.certops, {
      chosenAgentId: OTHER,
      chosenAgentConfirmed: OTHER,
    });
    show(ObjectiveStep, ctx);
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(ctx.session.progress.certops.materialSetup.groupId).toBe(GROUP);
  });

  it('starts a new distribution when a finished guide reuses the same agent', async () => {
    const ctx = finished();
    ctx.journeyFinished = true;
    ctx.controller.restart = vi.fn(async mutate => {
      ctx.session = { ...mutate() };
    });
    ctx.summary.certops.agents.items[0].existedBeforeSession = true;
    show(ObjectiveStep, ctx);
    pickAgent(ISSUER);
    press('Continue');
    await waitFor(() => expect(ctx.onDone).toHaveBeenCalled());
    expect(ctx.controller.restart).toHaveBeenCalled();
    expect(ctx.session.progress.certops).toMatchObject({
      chosenAgentId: ISSUER,
      names: 'web.example.test',
    });
    expect(ctx.session.progress.certops).not.toHaveProperty('materialSetup');
  });

  it.each([
    ['the first step', chooseWindows],
    [
      'the servers step',
      async ctx => {
        show(MaterialConsumerStep, ctx);
        fireEvent.change(screen.getByLabelText('Consumer destination'), {
          target: { value: 'windows-store' },
        });
        await waitFor(() =>
          expect(ctx.session.progress.certops.materialDestination).toBe(
            'windows-store'
          )
        );
      },
    ],
  ])(
    'asks for recipients and the final check again from %s',
    async (_label, change) => {
      const ctx = finished();
      ctx.session.status = 'completed';
      Object.assign(ctx.session.progress, {
        verified: true,
        recipientsConfirmedFor: 'certops_vault',
      });
      await change(ctx);
      expect(ctx.session.status).toBe('in_progress');
      expect(ctx.session.progress.verified).toBe(false);
      expect(ctx.session.progress).not.toHaveProperty('recipientsConfirmedFor');
    }
  );
});
