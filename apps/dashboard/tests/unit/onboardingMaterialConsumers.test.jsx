import { ChakraProvider } from '@chakra-ui/react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  cleanup,
} from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MaterialConsumerStep } from '../../src/components/onboarding/materialConsumerStep.jsx';
import { getJob } from '../../src/components/certops/certopsJobsApi.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  requestRollout,
  assignConsumer,
  readDistribution,
} from '../../src/components/onboarding/vaultGuideApi.js';
import {
  materialContext,
  WS,
  GROUP,
  VERSION,
  CONSUMER,
} from './materialOnboardingFixtures.js';
vi.mock('../../src/components/onboarding/vaultGuideApi.js', () => ({
  readDistribution: vi.fn(),
  assignConsumer: vi.fn(),
  requestRollout: vi.fn(),
  retryDeployment: vi.fn(),
  resumeRollout: vi.fn(),
}));
vi.mock('../../src/components/certops/certopsJobsApi.js', () => ({
  createJob: vi.fn(),
  getJob: vi
    .fn()
    .mockResolvedValue({ job: { id: 'verify', status: 'pending_approval' } }),
}));
vi.mock('../../src/components/onboarding/JobActivity.jsx', () => ({
  default: ({ title }) => <div>{title}</div>,
}));
vi.mock(
  '../../src/components/onboarding/approvalPolicy.jsx',
  async original => ({
    ...(await original()),
    useJobApprovalPolicy: () => ({ required: true }),
  })
);
const show = ctx =>
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MaterialConsumerStep ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
const mockDistribution = (consumers = []) =>
  readDistribution.mockResolvedValue({
    versions: [
      {
        id: VERSION,
        state: 'published',
        valid_to: new Date(Date.now() + 86400000).toISOString(),
      },
    ],
    consumers,
  });
const mockAssignedConsumer = (agentId = CONSUMER) =>
  mockDistribution([
    {
      binding_id: 'active-binding',
      binding_state: 'active',
      assigned_agent_id: agentId,
    },
  ]);
const verificationButton = () =>
  screen.getByRole('button', {
    name: 'Check installed material (no deployment)',
  });
const requestVerification = async () => {
  await waitFor(() => expect(verificationButton()).toBeEnabled());
  fireEvent.click(verificationButton());
};
beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal('matchMedia', query => ({
    media: query,
    matches: false,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
  }));
  getJob.mockResolvedValue({
    job: { id: 'verify', status: 'pending_approval' },
  });
  mockDistribution();
  requestRollout.mockResolvedValue({
    job: { id: 'verify', status: 'pending_approval' },
  });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
describe('Connect and validate consumers', () => {
  it('keeps the qualification notice and store choice on compact screens', async () => {
    show(materialContext());
    await screen.findByText('No consumer assigned');
    expect(
      screen.getByRole('option', { name: 'IIS (needs qualification)' })
    ).toHaveValue('win32');
    expect(
      screen.getByRole('option', { name: 'Windows machine store' })
    ).toHaveValue('windows-store');
  });
  it('blocks installed-material verification until a consumer is assigned', async () => {
    show(materialContext());
    expect(verificationButton()).toBeDisabled();
    await screen.findByText('No consumer assigned');
    expect(verificationButton()).toBeDisabled();
    fireEvent.click(verificationButton());
    expect(requestRollout).not.toHaveBeenCalled();
  });
  it('does not verify another consumer when the selected agent is unassigned', async () => {
    const ctx = materialContext();
    const otherAgentId = '66666666-6666-4666-8666-666666666666';
    ctx.summary.certops.agents.items.push({
      ...ctx.summary.certops.agents.items[1],
      id: otherAgentId,
      wireAgentId: 'other-consumer',
      name: 'Other consumer',
    });
    mockAssignedConsumer(otherAgentId);
    show(ctx);
    expect(verificationButton()).toBeDisabled();
    await screen.findByText('Selected consumer is not assigned');
    expect(verificationButton()).toBeDisabled();
    fireEvent.click(verificationButton());
    expect(requestRollout).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText('First consumer'), {
      target: { value: otherAgentId },
    });
    await waitFor(() => expect(verificationButton()).toBeEnabled());
  });
  it('blocks verification when consumer assignments cannot be read', async () => {
    readDistribution.mockRejectedValue(new Error('Read failed'));
    show(materialContext());
    await screen.findByText(/Consumer assignments could not be read/);
    expect(verificationButton()).toBeDisabled();
    expect(requestRollout).not.toHaveBeenCalled();
  });
  it('shows missing capabilities only for the selected consumer', async () => {
    const ctx = materialContext('openbao-kv2');
    ctx.summary.certops.agents.items.push({
      ...ctx.summary.certops.agents.items[1],
      id: 'outdated-consumer',
      wireAgentId: 'outdated-wire',
      name: 'Outdated consumer',
      declaredCapabilities: [],
    });
    show(ctx);
    expect(
      screen.queryByText(/Outdated consumer: requirements not met/)
    ).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('First consumer'), {
      target: { value: 'outdated-consumer' },
    });
    expect(
      await screen.findByText('Outdated consumer: requirements not met')
    ).toBeVisible();
    expect(
      screen.getByText('Missing capability: material-store-openbao-kv2-v1')
    ).toBeVisible();
  });
  it('persists the exact consumer intent before authorization can take effect', async () => {
    const ctx = materialContext();
    let finish;
    assignConsumer.mockImplementation(
      () =>
        new Promise(resolve => {
          finish = resolve;
        })
    );
    const view = show(ctx);
    fireEvent.change(
      screen.getByLabelText('Customer-local store HTTPS address'),
      { target: { value: 'https://store.example.test' } }
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Assign Consumer' })
    );
    await waitFor(() => expect(assignConsumer).toHaveBeenCalledOnce());
    const [, , bindingId, body] = assignConsumer.mock.calls[0];
    const saved = structuredClone(
      ctx.session.progress.certops.vaultConsumers || []
    );
    view.unmount();
    finish({
      binding: {
        id: bindingId,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 1,
      },
    });
    expect(saved).toEqual([
      expect.objectContaining({
        bindingId,
        agentId: CONSUMER,
        deploymentProfileRef: 'certificate-files',
      }),
    ]);
  });
  it('does not authorize a consumer when its intent cannot be saved', async () => {
    const ctx = materialContext();
    assignConsumer.mockImplementation(async (_ws, _group, id, body) => ({
      binding: {
        id,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 1,
      },
    }));
    ctx.controller.update.mockRejectedValueOnce(
      new Error('Guide progress unavailable')
    );
    show(ctx);
    fireEvent.change(
      screen.getByLabelText('Customer-local store HTTPS address'),
      { target: { value: 'https://store.example.test' } }
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Assign Consumer' })
    );
    await screen.findByText('Guide progress unavailable');
    expect(assignConsumer).not.toHaveBeenCalled();
  });
  it('authorizes the chosen first consumer when another registered host sorts first', async () => {
    const ctx = materialContext();
    const consumer = ctx.summary.certops.agents.items[1];
    ctx.summary.certops.agents.items.splice(1, 0, {
      ...consumer,
      id: '66666666-6666-4666-8666-666666666666',
      wireAgentId: 'other-host',
      name: 'Other host',
    });
    assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
      binding: {
        id,
        group_id: groupId,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 1,
        verification_policy: body.verificationPolicy,
        state: 'active',
      },
    }));
    show(ctx);
    fireEvent.change(
      screen.getByLabelText('Customer-local store HTTPS address'),
      {
        target: { value: 'https://store.example.test' },
      }
    );
    fireEvent.change(screen.getByLabelText('First consumer'), {
      target: { value: CONSUMER },
    });
    fireEvent.click(
      await screen.findByRole('button', { name: 'Assign Consumer' })
    );
    await waitFor(() => expect(assignConsumer).toHaveBeenCalledTimes(1));
    expect(assignConsumer.mock.calls[0][3].agentId).toBe(CONSUMER);
    await waitFor(() =>
      expect(ctx.session.progress.certops.vaultConsumers).toHaveLength(1)
    );
    cleanup();
    show(ctx);
    expect(screen.getByLabelText('First consumer')).toHaveValue(CONSUMER);
    expect(screen.getByLabelText('First consumer')).toBeDisabled();
  });
  it('lets a manager bootstrap the first consumer before any consumer has registered', () => {
    const ctx = materialContext('openbao-kv2');
    ctx.summary.certops.agents.items = ctx.summary.certops.agents.items.slice(
      0,
      1
    );
    const view = show(ctx);
    expect(
      screen.getByRole('button', { name: 'Create a consumer bootstrap token' })
    ).toBeEnabled();
    view.unmount();
    ctx.capabilities.viewer.workspaceRole = 'viewer';
    show(ctx);
    expect(
      screen.queryByRole('button', {
        name: 'Create a consumer bootstrap token',
      })
    ).not.toBeInTheDocument();
  });
  it('prepares a discovery-only consumer binding before enabling execution, while real deployment stays disabled', async () => {
    const ctx = materialContext();
    ctx.summary.certops.agents.items[1].supportedOperations = [];
    assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
      binding: {
        id,
        group_id: groupId,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 3,
        verification_policy: body.verificationPolicy,
        state: 'active',
      },
    }));
    show(ctx);
    fireEvent.change(
      screen.getByLabelText('Customer-local store HTTPS address'),
      { target: { value: 'https://store.example.test' } }
    );
    const assign = screen.getByRole('button', { name: 'Assign Consumer' });
    expect(assign).toBeEnabled();
    fireEvent.click(assign);
    const configuration = await screen.findByRole('group', {
      name: /Consumer configuration/,
    });
    expect(configuration.textContent).toContain('"enabled": true');
    expect(configuration.textContent).toContain('"dryRun": true');
    fireEvent.click(
      screen.getByLabelText(
        'Configuration saved and agent restarted for Consumer'
      )
    );
    await waitFor(() =>
      expect(
        ctx.session.progress.certops.vaultConsumers[0].confirmedRevision
      ).toBe(3)
    );
    fireEvent.change(screen.getByLabelText('Published certificate version'), {
      target: { value: VERSION },
    });
    expect(
      screen.getByRole('button', { name: 'Deploy the selected version' })
    ).toBeDisabled();
    expect(requestRollout).not.toHaveBeenCalled();
  });
  it('uses a fresh request identity for an explicitly new verification after the previous one finishes', async () => {
    mockAssignedConsumer();
    const ctx = materialContext();
    getJob.mockResolvedValue({ job: { id: 'verify', status: 'succeeded' } });
    const view = show(ctx);
    await requestVerification();
    const another = await screen.findByRole('button', {
      name: 'Prepare another verification',
    });
    await waitFor(() => expect(another).toBeEnabled());
    fireEvent.click(another);
    await waitFor(() =>
      expect(ctx.session.progress.certops.materialVerification).toBeNull()
    );
    view.rerender(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MaterialConsumerStep ctx={ctx} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );
    await requestVerification();
    await waitFor(() => expect(requestRollout).toHaveBeenCalledTimes(2));
    expect(requestRollout.mock.calls[1][3]).not.toBe(
      requestRollout.mock.calls[0][3]
    );
    expect(requestRollout.mock.calls[1][2].verificationOnly).toBe(true);
  });
  it('sends an explicit verification-only intent and preserves approval handling', async () => {
    mockAssignedConsumer();
    const ctx = materialContext();
    show(ctx);
    // On a phone the label wraps instead of being cut.
    expect(verificationButton()).toHaveStyle({ whiteSpace: 'normal' });
    await requestVerification();
    await waitFor(() => expect(requestRollout).toHaveBeenCalledTimes(1));
    expect(requestRollout).toHaveBeenCalledWith(
      WS,
      GROUP,
      { materialVersionId: VERSION, maxParallel: 1, verificationOnly: true },
      expect.any(String)
    );
    await screen.findByText('Waiting for approval');
    expect(ctx.session.progress.certops).not.toHaveProperty('verified');
    expect(assignConsumer).not.toHaveBeenCalled();
  });
  it('retries a lost verification request with the original version and key', async () => {
    mockAssignedConsumer();
    const ctx = materialContext();
    requestRollout.mockRejectedValueOnce(new Error('lost'));
    const view = show(ctx);
    await requestVerification();
    await screen.findByText(/request could not be completed/);
    ctx.summary.certops.distribution.items[0].publication.materialVersionId =
      '66666666-6666-4666-8666-666666666666';
    view.unmount();
    show(ctx);
    await requestVerification();
    await waitFor(() => expect(requestRollout).toHaveBeenCalledTimes(2));
    expect(requestRollout.mock.calls[1]).toEqual(requestRollout.mock.calls[0]);
  });
  it.each([
    ['viewer', true],
    ['workspace_manager', false],
  ])(
    'requires the right workspace role and a qualified provider (%s, %s)',
    (workspaceRole, azureQualified) => {
      const ctx = materialContext('azure-key-vault', { azureQualified });
      ctx.capabilities.viewer.workspaceRole = workspaceRole;
      show(ctx);
      expect(
        screen.getByRole('button', {
          name: 'Check installed material (no deployment)',
        })
      ).toBeDisabled();
      expect(requestRollout).not.toHaveBeenCalled();
    }
  );
  it('reports missing consumer capabilities without submitting a deployment', () => {
    const ctx = materialContext();
    ctx.summary.certops.agents.items[1].declaredCapabilities = [];
    show(ctx);
    expect(
      screen.getByText(/Missing capability: deploy-from-store-v1/)
    ).toBeInTheDocument();
    expect(requestRollout).not.toHaveBeenCalled();
  });
  it('shows the missing-agent requirement and preserves the distinct assurance policies', () => {
    const ctx = materialContext();
    ctx.summary.certops.agents.items = ctx.summary.certops.agents.items.slice(
      0,
      1
    );
    show(ctx);
    expect(screen.getByText(/No Linux consumer agents/)).toBeInTheDocument();
    expect(
      screen.getByRole('option', { name: /Installed files only/ })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('option', { name: /Served —/ })
    ).toBeInTheDocument();
    expect(screen.getByRole('option', { name: /Trust —/ })).toBeInTheDocument();
  });
  it.each([
    ['openbao-kv2', 'https://bao.example.test', 'certops.openbaoDistribution'],
    [
      'azure-key-vault',
      'https://customer.vault.azure.net',
      'certops.azureDistribution',
    ],
  ])(
    'uses the binding API and provider guide for %s installed-only Linux destinations',
    async (provider, address, docKey) => {
      const ctx = materialContext(provider);
      ctx.docs = vi.fn(() => []);
      assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
        binding: {
          id,
          group_id: groupId,
          assigned_agent_id: body.agentId,
          deployment_profile_ref: body.deploymentProfileRef,
          profile_revision: 1,
          authorization_revision: 3,
          verification_policy: body.verificationPolicy,
          state: 'active',
        },
      }));
      show(ctx);
      fireEvent.change(
        screen.getByLabelText('Customer-local store HTTPS address'),
        { target: { value: address } }
      );
      fireEvent.click(
        await screen.findByRole('button', { name: 'Assign Consumer' })
      );
      await waitFor(() => expect(assignConsumer).toHaveBeenCalledTimes(1));
      expect(assignConsumer.mock.calls[0][3]).toMatchObject({
        agentId: CONSUMER,
        verificationPolicy: 'installed',
      });
      expect(
        screen.getByRole('group', { name: /Consumer configuration/ })
          .textContent
      ).toContain(provider);
      expect(
        screen.getByRole('group', { name: /Consumer configuration/ })
          .textContent
      ).not.toContain('reloadService');
      expect(ctx.docs).toHaveBeenCalledWith(docKey, expect.any(String));
    }
  );
  it('gives a Linux server the names and key type of an existing publication', async () => {
    const ctx = materialContext();
    Object.assign(ctx.summary.certops.distribution.items[0].publication, {
      names: ['published.example.test'],
      keyAlgorithm: 'rsa',
    });
    assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
      binding: {
        id,
        group_id: groupId,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 1,
        verification_policy: body.verificationPolicy,
        state: 'active',
      },
    }));
    show(ctx);
    fireEvent.change(
      screen.getByLabelText('Customer-local store HTTPS address'),
      { target: { value: 'https://store.example.test' } }
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Assign Consumer' })
    );
    const block = await screen.findByRole('group', {
      name: /Consumer configuration/,
    });
    const config = JSON.parse(block.querySelector('pre').textContent);
    expect(config.materialStores.customer.groups[GROUP]).toMatchObject({
      sans: ['published.example.test'],
      keyAlgorithm: 'rsa',
    });
  });
  it('keeps Windows gated despite all advertised connector capabilities', () => {
    const ctx = materialContext();
    ctx.docs = vi.fn(ctx.docs);
    Object.assign(ctx.summary.certops.agents.items[1], {
      platform: 'win32',
      declaredCapabilities: [
        ...ctx.summary.certops.agents.items[1].declaredCapabilities,
        'windows-material-iis-v1',
        'windows-cert-store-v1',
        'iis-binding-v1',
      ],
    });
    show(ctx);
    fireEvent.change(screen.getByLabelText('Consumer destination'), {
      target: { value: 'win32' },
    });
    expect(ctx.docs).toHaveBeenCalledWith(
      'certops.installWindows',
      'Install a consumer agent'
    );
    expect(
      screen.getByText(
        'Windows/IIS shared import is implemented but production-gated'
      )
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Authorize IIS binding' })
    ).toBeDisabled();
    expect(
      screen.getByRole('button', { name: 'Request real IIS deployment' })
    ).toBeDisabled();
    expect(
      screen.getByRole('button', {
        name: 'Check installed material (no deployment)',
      })
    ).toBeDisabled();
  });
  it('uses only trust assurance and the typed connector on a qualification-enabled IIS fixture', async () => {
    const ctx = materialContext();
    readDistribution.mockResolvedValue({
      versions: [],
      consumers: [
        {
          binding_id: 'existing-iis',
          binding_state: 'active',
          assigned_agent_id: CONSUMER,
          agent_platform: 'win32',
          agent_name: 'IIS fixture',
          profile_revision: 1,
          authorization_revision: 4,
          latest_deployment: {
            stage: 'orphaned_unknown_effect',
            failureCode: 'material_windows_deployment_failed',
            jobId: 'original-deployment',
          },
        },
      ],
    });
    getJob.mockResolvedValue({ job: { id: 'verify', status: 'succeeded' } });
    ctx.capabilities.items.find(
      c => c.id === 'certops.windows_material_iis'
    ).qualified = true;
    ctx.capabilities.items.find(
      c => c.id === 'certops.windows_material_iis'
    ).state = 'ready';
    Object.assign(ctx.summary.certops.agents.items[1], {
      platform: 'win32',
      declaredCapabilities: [
        ...ctx.summary.certops.agents.items[1].declaredCapabilities,
        'windows-material-iis-v1',
        'windows-cert-store-v1',
        'iis-binding-v1',
      ],
    });
    assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
      binding: {
        id,
        group_id: groupId,
        assigned_agent_id: body.agentId,
        deployment_profile_ref: body.deploymentProfileRef,
        profile_revision: 1,
        authorization_revision: 4,
        verification_policy: body.verificationPolicy,
      },
    }));
    show(ctx);
    fireEvent.change(screen.getByLabelText('Consumer destination'), {
      target: { value: 'win32' },
    });
    fireEvent.change(screen.getByLabelText('Windows consumer agent'), {
      target: { value: CONSUMER },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Authorize IIS binding' })
    );
    const config = await screen.findByRole('group', {
      name: /Typed IIS binding/,
    });
    expect(config.textContent).toContain('windows-material-iis-v1');
    expect(config.textContent).toContain('windows-iis');
    const generated = JSON.parse(config.querySelector('pre').textContent);
    const bindingId = assignConsumer.mock.calls[0][2];
    expect(generated.declaredTargetSelectors).toEqual([
      bindingId,
      'iis-public',
    ]);
    expect(generated.materialBindings[bindingId].target.reference).toBe(
      'iis-public'
    );
    expect(assignConsumer.mock.calls[0][3].verificationPolicy).toBe('trust');
    expect(
      screen.getByRole('button', { name: 'Request real IIS deployment' })
    ).toBeDisabled();
    expect(requestRollout).not.toHaveBeenCalled();
    await screen.findByText('material_windows_deployment_failed');
    expect(screen.getByText('IIS consumer deployment')).toBeInTheDocument();
    fireEvent.click(
      screen.getByLabelText(
        'I applied the exact authorized binding configuration and enabled real execution on the consumer'
      )
    );
    const deploy = screen.getByRole('button', {
      name: 'Request real IIS deployment',
    });
    await waitFor(() => expect(deploy).toBeEnabled());
    fireEvent.click(deploy);
    await waitFor(() => expect(requestRollout).toHaveBeenCalledTimes(1));
    expect(requestRollout.mock.calls[0][2]).toMatchObject({
      materialVersionId: VERSION,
      verificationOnly: false,
    });
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Prepare another IIS rollout' })
      ).toBeDisabled()
    );
  });
  it('authorizes the Windows personal store with installed assurance and no IIS settings', async () => {
    const ctx = materialContext();
    const connector = 'windows-material-store-only-v1';
    ctx.capabilities.items.push({
      id: 'certops.windows_material_store',
      qualified: true,
      authorized: true,
      state: 'ready',
    });
    const agent = ctx.summary.certops.agents.items[1];
    agent.platform = 'win32';
    agent.declaredCapabilities.push(connector, 'windows-cert-store-v1');
    assignConsumer.mockImplementation(
      async (_workspace, groupId, id, body) => ({
        binding: {
          id,
          group_id: groupId,
          assigned_agent_id: body.agentId,
          connector: body.connector,
          deployment_profile_ref: body.deploymentProfileRef,
          profile_revision: 1,
          authorization_revision: 1,
          verification_policy: body.verificationPolicy,
        },
      })
    );
    show(ctx);
    fireEvent.change(screen.getByLabelText('Consumer destination'), {
      target: { value: 'windows-store' },
    });
    fireEvent.change(screen.getByLabelText('Windows store consumer agent'), {
      target: { value: CONSUMER },
    });
    await waitFor(() =>
      expect(
        screen.getByRole('button', {
          name: 'Authorize Windows store installation',
        })
      ).toBeEnabled()
    );
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Authorize Windows store installation',
      })
    );
    fireEvent.change(
      await screen.findByLabelText('Customer-local store HTTPS address'),
      { target: { value: 'https://store.example.test:8200' } }
    );
    const config = await screen.findByRole('group', {
      name: /Windows store binding/,
    });
    const generated = JSON.parse(config.querySelector('pre').textContent);
    const bindingId = assignConsumer.mock.calls[0][2];
    expect(assignConsumer.mock.calls[0][3]).toMatchObject({
      connector,
      verificationPolicy: 'installed',
    });
    expect(generated.materialBindings[bindingId].target).toEqual({
      type: 'windows-cert-store',
      reference: bindingId,
      store: 'My',
    });
    expect(generated.materialBindings[bindingId]).not.toHaveProperty('probes');
    expect(requestRollout).not.toHaveBeenCalled();
  });
  describe('a Windows server chosen on the first screen', () => {
    const connector = 'windows-material-store-only-v1';
    const windowsContext = (certops = {}) => {
      const ctx = materialContext('openbao-kv2');
      ctx.capabilities.items.push({
        id: 'certops.windows_material_store',
        qualified: true,
        authorized: true,
        state: 'ready',
      });
      const agent = ctx.summary.certops.agents.items[1];
      agent.platform = 'win32';
      agent.declaredCapabilities = [
        ...agent.declaredCapabilities,
        connector,
        'windows-cert-store-v1',
      ];
      // Installed with execution off: it reports no operation yet.
      agent.supportedOperations = [];
      Object.assign(ctx.session.progress.certops, {
        materialDestination: 'windows-store',
        ...certops,
      });
      return ctx;
    };
    const address = () =>
      screen.findByLabelText('Customer-local store HTTPS address');

    it('opens on Windows and authorizes an agent whose execution is still off', async () => {
      const ctx = windowsContext();
      assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
        binding: {
          id,
          group_id: groupId,
          assigned_agent_id: body.agentId,
          connector: body.connector,
          deployment_profile_ref: body.deploymentProfileRef,
          profile_revision: 1,
          authorization_revision: 2,
          verification_policy: body.verificationPolicy,
        },
      }));
      show(ctx);
      expect(screen.getByLabelText('Consumer destination')).toHaveValue(
        'windows-store'
      );
      fireEvent.change(screen.getByLabelText('Windows store consumer agent'), {
        target: { value: CONSUMER },
      });
      const authorize = screen.getByRole('button', {
        name: 'Authorize Windows store installation',
      });
      await waitFor(() => expect(authorize).toBeEnabled());
      fireEvent.click(authorize);
      fireEvent.change(await address(), {
        target: { value: 'https://store.example.test:8200' },
      });
      const block = await screen.findByRole('group', {
        name: /Windows store binding/,
      });
      const config = JSON.parse(block.querySelector('pre').textContent);
      const id = assignConsumer.mock.calls[0][2];
      expect(config).toMatchObject({
        declaredTargetSelectors: [id],
        execution: { enabled: true, dryRun: false },
        policy: { allowedTargetSelectors: [id] },
        materialStores: {
          customer: {
            provider: 'openbao-kv2',
            address: 'https://store.example.test:8200',
            mount: 'secret',
            tokenFile:
              'C:\\ProgramData\\TokenTimerAgent\\state\\material-store-token',
            groups: {
              [GROUP]: {
                prefix: `tokentimer/${WS}/${GROUP}`,
                sans: ['web.example.test'],
              },
            },
          },
        },
        materialBindings: { [id]: { authorizationRevision: 2 } },
      });
      expect(
        screen.getByText(/turn on execution and turn off dry run/)
      ).toBeVisible();
      // Installing still waits for the agent to report the operation.
      expect(
        screen.getByRole('button', { name: 'Review rollout in Distribution' })
      ).toBeDisabled();
      expect(requestRollout).not.toHaveBeenCalled();
    });

    it('shows the installation job of the server live', async () => {
      const row = (extra = {}) => ({
        binding_id: '66666666-6666-4666-8666-666666666666',
        binding_state: 'active',
        assigned_agent_id: CONSUMER,
        agent_platform: 'win32',
        connector,
        profile_revision: 1,
        authorization_revision: 1,
        ...extra,
      });
      mockDistribution([
        row({ latest_deployment: { jobId: 'install-1', stage: 'running' } }),
        // An IIS consumer of the same group belongs to the IIS path.
        row({
          binding_id: '77777777-7777-4777-8777-777777777777',
          agent_name: 'iis-01',
          connector: null,
          latest_deployment: { jobId: 'iis-1', stage: 'running' },
        }),
      ]);
      const ctx = windowsContext();
      Object.assign(ctx.summary.certops.agents.items[1], {
        name: '',
        hostname: 'web-win-01',
      });
      show(ctx);
      expect(
        await screen.findByText('Windows store: web-win-01')
      ).toBeInTheDocument();
      expect(screen.getByText('Windows store installation')).toBeVisible();
      expect(screen.queryByText(/iis-01/)).toBeNull();
      expect(screen.queryByText('IIS consumer deployment')).toBeNull();
    });

    it('names the server and uses the names and key type of an existing publication', async () => {
      const id = '66666666-6666-4666-8666-666666666666';
      const ctx = windowsContext();
      Object.assign(ctx.summary.certops.agents.items[1], {
        name: '',
        hostname: 'web-win-01',
      });
      Object.assign(ctx.summary.certops.distribution.items[0].publication, {
        names: ['published.example.test'],
        keyAlgorithm: 'rsa',
      });
      mockDistribution([
        {
          binding_id: id,
          binding_state: 'active',
          assigned_agent_id: CONSUMER,
          connector,
          deployment_profile_ref: `windows-store-${id}`,
          profile_revision: 1,
          authorization_revision: 1,
        },
      ]);
      show(ctx);
      const picker = screen.getByLabelText('Windows store consumer agent');
      expect(picker).toHaveTextContent('web-win-01');
      fireEvent.change(picker, { target: { value: CONSUMER } });
      fireEvent.change(await address(), {
        target: { value: 'https://store.example.test' },
      });
      const block = await screen.findByRole('group', {
        name: /Windows store binding/,
      });
      const config = JSON.parse(block.querySelector('pre').textContent);
      expect(config.materialStores.customer.groups[GROUP]).toMatchObject({
        sans: ['published.example.test'],
        keyAlgorithm: 'rsa',
      });
      // Authorizing again would reset settings changed in Distribution.
      expect(
        screen.getByText('This agent is already authorized.')
      ).toBeVisible();
      expect(
        screen.queryByRole('button', {
          name: 'Authorize Windows store installation',
        })
      ).not.toBeInTheDocument();
    });

    it('shows an existing authorization again after a reload', async () => {
      const id = '66666666-6666-4666-8666-666666666666';
      const ctx = windowsContext({
        materialWindowsStoreBinding: {
          groupId: GROUP,
          agentId: CONSUMER,
          bindingId: id,
          deploymentProfileRef: `windows-store-${id}`,
        },
      });
      ctx.summary.certops.agents.items[1].supportedOperations = [
        'deploy-from-store',
      ];
      mockDistribution([
        {
          binding_id: id,
          binding_state: 'active',
          assigned_agent_id: CONSUMER,
          connector,
          deployment_profile_ref: `windows-store-${id}`,
          profile_revision: 1,
          authorization_revision: 4,
        },
      ]);
      show(ctx);
      fireEvent.change(await address(), {
        target: { value: 'https://store.example.test' },
      });
      const block = await screen.findByRole('group', {
        name: /Windows store binding/,
      });
      expect(
        JSON.parse(block.querySelector('pre').textContent).materialBindings[id]
          .authorizationRevision
      ).toBe(4);
      expect(
        screen.getByRole('link', { name: 'Review rollout in Distribution' })
      ).toBeInTheDocument();
      expect(assignConsumer).not.toHaveBeenCalled();
    });

    it('gives a second server its own binding and keeps the first', async () => {
      const ctx = windowsContext();
      const second = '77777777-7777-4777-8777-777777777777';
      const { items } = ctx.summary.certops.agents;
      items.push({
        ...items[1],
        id: second,
        wireAgentId: 'second-wire',
        name: 'Second',
      });
      const first = '66666666-6666-4666-8666-666666666666';
      mockDistribution([
        {
          binding_id: first,
          binding_state: 'active',
          assigned_agent_id: CONSUMER,
          connector,
          deployment_profile_ref: `windows-store-${first}`,
          profile_revision: 1,
          authorization_revision: 1,
        },
      ]);
      assignConsumer.mockImplementation(async (_ws, groupId, id, body) => ({
        binding: {
          id,
          group_id: groupId,
          assigned_agent_id: body.agentId,
          connector: body.connector,
          deployment_profile_ref: body.deploymentProfileRef,
          profile_revision: 1,
          authorization_revision: 1,
          verification_policy: body.verificationPolicy,
        },
      }));
      show(ctx);
      const pick = value =>
        fireEvent.change(
          screen.getByLabelText('Windows store consumer agent'),
          { target: { value } }
        );
      const shownBinding = async () => {
        const block = await screen.findByRole('group', {
          name: /Windows store binding/,
        });
        return Object.keys(
          JSON.parse(block.querySelector('pre').textContent).materialBindings
        );
      };
      pick(second);
      const authorize = screen.getByRole('button', {
        name: 'Authorize Windows store installation',
      });
      await waitFor(() => expect(authorize).toBeEnabled());
      fireEvent.click(authorize);
      fireEvent.change(await address(), {
        target: { value: 'https://store.example.test' },
      });
      const assigned = assignConsumer.mock.calls[0][2];
      expect(assigned).not.toBe(first);
      expect(await shownBinding()).toEqual([assigned]);
      pick(CONSUMER);
      expect(await shownBinding()).toEqual([first]);
    });

    it('does not authorize while existing servers cannot be read', async () => {
      const ctx = windowsContext();
      readDistribution.mockRejectedValue(new Error('unavailable'));
      show(ctx);
      fireEvent.change(screen.getByLabelText('Windows store consumer agent'), {
        target: { value: CONSUMER },
      });
      await screen.findByText(/Could not read the servers already authorized/);
      expect(
        screen.getByRole('button', {
          name: 'Authorize Windows store installation',
        })
      ).toBeDisabled();
    });

    it('remembers a destination changed on this step', async () => {
      const ctx = windowsContext();
      show(ctx);
      fireEvent.change(screen.getByLabelText('Consumer destination'), {
        target: { value: 'linux' },
      });
      await waitFor(() =>
        expect(ctx.session.progress.certops.materialDestination).toBe('linux')
      );
    });
  });
});
