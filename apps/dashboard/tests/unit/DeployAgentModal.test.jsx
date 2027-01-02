import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  act,
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import DeployAgentModal from '../../src/components/certops/DeployAgentModal.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  buildPackageCommand,
  buildWindowsPackageLinks,
  buildWindowsPackageSteps,
  WINDOWS_INSTALLER,
} from '../../src/components/onboarding/certopsConfig.js';

const {
  useWorkspaceMock,
  useCertOpsCanManageMock,
  useCertOpsAgentsMock,
  createBootstrapTokenMock,
  listAgentsMock,
  listBootstrapTokensMock,
  getAlertSettingsMock,
} = vi.hoisted(() => ({
  useWorkspaceMock: vi.fn(),
  useCertOpsCanManageMock: vi.fn(),
  useCertOpsAgentsMock: vi.fn(),
  createBootstrapTokenMock: vi.fn(),
  listAgentsMock: vi.fn(),
  listBootstrapTokensMock: vi.fn(),
  getAlertSettingsMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: useWorkspaceMock,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: useCertOpsCanManageMock,
}));

vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: useCertOpsAgentsMock,
}));

vi.mock('../../src/components/certops/certopsAgentsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsAgentsApi.js'
  );
  return {
    ...actual,
    createBootstrapToken: createBootstrapTokenMock,
    listAgents: listAgentsMock,
    listBootstrapTokens: listBootstrapTokensMock,
  };
});

vi.mock('../../src/utils/apiClient', async () => {
  const actual = await vi.importActual('../../src/utils/apiClient');
  return {
    ...actual,
    workspaceAPI: {
      ...actual.workspaceAPI,
      getAlertSettings: getAlertSettingsMock,
    },
  };
});

function renderModal(props = {}) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <DeployAgentModal isOpen onClose={vi.fn()} {...props} />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

function agentsState(overrides = {}) {
  return {
    enabled: true,
    agents: [],
    pagination: { limit: null, offset: 0, total: 0 },
    loading: false,
    error: '',
    refresh: vi.fn(),
    ...overrides,
  };
}

/** Agent-list envelope as the server sends it when no page was requested. */
function agentListResponse(items = []) {
  return {
    items,
    pagination: { limit: null, offset: 0, total: items.length },
  };
}

/** Bootstrap-token list envelope, as the server sends it without a page size. */
function bootstrapTokenListResponse(items = []) {
  return {
    items,
    pagination: { limit: null, offset: 0, total: items.length },
  };
}

/** Runs the step-2 flow: fill the name, create the token, acknowledge it. */
async function createTokenAndAcknowledge() {
  fireEvent.change(screen.getByLabelText(/^Name/), {
    target: { value: 'dc1-edge' },
  });
  fireEvent.click(
    screen.getByRole('button', { name: 'Create bootstrap token' })
  );
  await screen.findByText(/shown only once and registers exactly one agent/);
  fireEvent.click(
    screen.getByRole('button', { name: 'I have saved this token' })
  );
}

describe('DeployAgentModal', () => {
  beforeEach(() => {
    useWorkspaceMock.mockReset();
    useCertOpsCanManageMock.mockReset();
    useCertOpsAgentsMock.mockReset();
    createBootstrapTokenMock.mockReset();
    listAgentsMock.mockReset();
    listBootstrapTokensMock.mockReset();
    getAlertSettingsMock.mockReset();
    getAlertSettingsMock.mockResolvedValue({
      contact_groups: [
        { id: 'g1', name: 'On-call' },
        { id: 'g2', name: 'Security' },
      ],
      default_contact_group_id: 'g1',
    });
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
    useCertOpsAgentsMock.mockReturnValue(agentsState());
    listAgentsMock.mockResolvedValue(agentListResponse([]));
    listBootstrapTokensMock.mockResolvedValue(bootstrapTokenListResponse([]));
  });

  it('renders nothing for a viewer without manager permission', () => {
    useCertOpsCanManageMock.mockReturnValue(false);

    const { container } = renderModal();

    expect(container.textContent).toBe('');
  });

  it('shows the guided steps with accessible labels for a manager', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    expect(
      screen.getAllByText(/^Step \d:/).map(step => step.textContent)
    ).toEqual([
      'Step 1: Create a bootstrap token',
      'Step 2: Install the agent on the server',
    ]);
    expect(screen.getByText(/install-agent\.sh/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Name/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Expires/)).toBeInTheDocument();
  });

  it('warns before the token is created when the API address is plain http', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    const warning = screen.getByText(/Agents need an HTTPS address/);
    expect(warning.textContent).toMatch(/plain http/);
    const create = screen.getByRole('button', {
      name: 'Create bootstrap token',
    });
    expect(
      warning.compareDocumentPosition(create) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it('shows no address warning when the API address is https', () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    window.__ENV__ = { API_URL: 'https://tokentimer.example.com' };

    try {
      renderModal();

      expect(
        screen.getByRole('button', { name: 'Create bootstrap token' })
      ).toBeInTheDocument();
      expect(screen.queryByText(/Agents need an HTTPS address/)).toBeNull();
    } finally {
      delete window.__ENV__;
    }
  });

  it('says where the Linux package comes from before the install command', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    const download = screen
      .getByRole('group', {
        name: 'Download, verify and extract the agent package (command)',
      })
      .querySelector('pre');
    expect(download.textContent).toBe(buildPackageCommand('linux'));
    expect(download.textContent).toContain('sha256sum -c');
    expect(screen.getByText(/Node\.js 22 or 24/)).toBeInTheDocument();
    // The command starts in the extracted folder, so no other path is named.
    expect(screen.queryByText(/packages\/agent/)).toBeNull();
    expect(
      download.compareDocumentPosition(screen.getByText(/install-agent\.sh/)) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it('creates a token, shows the one-time secret, and keeps it out of the install command', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });

    renderModal();

    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'dc1-edge' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );

    await waitFor(() => {
      expect(createBootstrapTokenMock).toHaveBeenCalledTimes(1);
    });
    const [wsArg, payload] = createBootstrapTokenMock.mock.calls[0];
    expect(wsArg).toBe('ws-1');
    expect(payload.name).toBe('dc1-edge');
    expect(typeof payload.expiresAt).toBe('string');
    // Downtime alerts default to enabled with the workspace default group.
    expect(payload.downtimeAlertsEnabled).toBe(true);
    expect(payload.contactGroupId).toBe(null);
    expect(payload.contactGroupIds).toEqual([]);

    expect(
      await screen.findByText(/shown only once and registers exactly one agent/)
    ).toBeInTheDocument();
    expect(screen.getAllByText(/ttboot_secret_value/)).toHaveLength(1);

    const commandBlock = screen.getByText(/install-agent\.sh/);
    expect(commandBlock.textContent).toContain('--api-url');
    expect(commandBlock.textContent).toContain("--workspace-id 'ws-1'");
    expect(commandBlock.textContent).toContain(
      'sudo bash ./scripts/install-agent.sh'
    );
    expect(commandBlock.textContent).toContain('--trust-store');
    expect(commandBlock.textContent).not.toContain('ttboot_secret_value');
    expect(commandBlock.textContent).not.toContain('--bootstrap-token');
  });

  it('refuses to close while the secret is unacknowledged, via the footer button and the Modal itself', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    const onClose = vi.fn();

    renderModal({ onClose });

    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'dc1-edge' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await screen.findByText(/shown only once and registers exactly one agent/);

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole('button', { name: 'I have saved this token' })
    );
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('confirms only the agent that the created token records as used', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    useCertOpsAgentsMock.mockReturnValue(
      agentsState({
        agents: [{ id: 'row-existing', agentId: 'agent-existing' }],
      })
    );
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listBootstrapTokensMock.mockResolvedValue(
      bootstrapTokenListResponse([
        { id: 'bt-1', status: 'used', usedByAgentId: 'row-new' },
      ])
    );
    listAgentsMock.mockResolvedValue(
      agentListResponse([
        {
          id: 'row-existing',
          agentId: 'agent-existing',
          name: 'old-agent',
          status: 'active',
          livenessState: 'live',
        },
        {
          id: 'row-new',
          agentId: 'agent-new',
          name: 'dc1-edge',
          status: 'active',
          livenessState: 'live',
        },
      ])
    );

    renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    expect(await screen.findByText(/is now connected/)).toBeInTheDocument();
    expect(screen.getByText(/dc1-edge/)).toBeInTheDocument();
    expect(screen.queryByText(/old-agent/)).not.toBeInTheDocument();
  });

  it.each([
    [
      'stale',
      'offline',
      'Agent registered, not connected',
      /stopped reporting/,
    ],
    ['retired', 'retired', 'Agent registered, then retired', /takes no jobs/],
  ])(
    'does not call a %s agent connected',
    async (livenessState, status, title, text) => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listBootstrapTokensMock.mockResolvedValue(
        bootstrapTokenListResponse([
          { id: 'bt-1', status: 'used', usedByAgentId: 'row-new' },
        ])
      );
      listAgentsMock.mockResolvedValue(
        agentListResponse([
          { id: 'row-new', name: 'dc1-edge', status, livenessState },
        ])
      );
      renderModal();

      await createTokenAndAcknowledge();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );

      expect(await screen.findByText(title)).toBeInTheDocument();
      expect(screen.getByText(text)).toHaveTextContent('dc1-edge');
      expect(screen.queryByText(/is now connected/)).toBeNull();
    }
  );

  it.each([
    ['Linux', /^In the same terminal/],
    ['Windows', /^Run the dry run/],
  ])(
    'repeats the plain http advice before the first %s command',
    async (os, firstStep) => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      renderModal();
      await createTokenAndAcknowledge();
      fireEvent.click(screen.getByRole('button', { name: os }));

      const warning = screen.getByText(/Agents need an HTTPS address/);
      expect(warning).toHaveTextContent(
        /the dry run and the install command fail.*add --allow-insecure-local-http to both/
      );
      expect(
        warning.compareDocumentPosition(screen.getByText(firstStep)) &
          Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy();
      expect(
        screen
          .getByText('Step 2: Install the agent on the server')
          .compareDocumentPosition(warning) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy();
    }
  );

  it('does not confirm another agent that registers while the token is unused', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    // Our token is still unused; a parallel installation used its own token.
    listBootstrapTokensMock.mockResolvedValue(
      bootstrapTokenListResponse([
        {
          id: 'bt-1',
          status: 'active',
          livenessState: 'live',
          usedByAgentId: null,
        },
        { id: 'bt-2', status: 'used', usedByAgentId: 'row-other' },
      ])
    );
    listAgentsMock.mockResolvedValue(
      agentListResponse([
        { id: 'row-other', agentId: 'agent-other', name: 'sud-agent' },
      ])
    );

    renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    await waitFor(() =>
      expect(listBootstrapTokensMock).toHaveBeenCalledTimes(1)
    );
    expect(listAgentsMock).not.toHaveBeenCalled();
    expect(screen.queryByText(/is now connected/)).not.toBeInTheDocument();
    expect(screen.getByText(/Checking every 10s/)).toBeInTheDocument();
  });

  it('keeps waiting, and confirms nobody, when the token list cannot be read', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listBootstrapTokensMock.mockRejectedValue(new Error('network down'));
    listAgentsMock.mockResolvedValue(
      agentListResponse([{ id: 'row-x', agentId: 'agent-x', name: 'other' }])
    );

    renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    await waitFor(() =>
      expect(listBootstrapTokensMock).toHaveBeenCalledTimes(1)
    );
    expect(listAgentsMock).not.toHaveBeenCalled();
    expect(screen.queryByText(/is now connected/)).not.toBeInTheDocument();
    expect(screen.getByText(/Checking every 10s/)).toBeInTheDocument();
  });

  it('stops waiting and says why when the token was revoked before use', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listBootstrapTokensMock.mockResolvedValue(
      bootstrapTokenListResponse([
        { id: 'bt-1', status: 'revoked', usedByAgentId: null },
      ])
    );

    renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    expect(
      await screen.findByText(/This token was revoked before any agent used it/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Checking every 10s/)).not.toBeInTheDocument();
  });

  it('locks the token settings once the token exists and offers a new token', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });

    renderModal();

    await createTokenAndAcknowledge();

    expect(screen.getByLabelText(/^Name/)).toBeDisabled();
    expect(screen.getByLabelText(/^Expires/)).toBeDisabled();
    expect(
      screen.getByText(/This one stays valid until it expires or you revoke it/)
    ).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', { name: 'Create another token' })
    );

    expect(screen.getByLabelText(/^Name/)).toBeEnabled();
    expect(screen.getByLabelText(/^Name/)).toHaveValue('');
    expect(screen.queryByText(/ttboot_secret_value/)).not.toBeInTheDocument();
  });

  it('calls onAgentRegistered once the token records its agent, so the fleet panel can refetch immediately', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listBootstrapTokensMock.mockResolvedValue(
      bootstrapTokenListResponse([
        { id: 'bt-1', status: 'used', usedByAgentId: 'row-1' },
      ])
    );
    listAgentsMock.mockResolvedValue(
      agentListResponse([
        {
          id: 'row-1',
          agentId: 'agent-1',
          name: 'dc1-edge',
          status: 'active',
          livenessState: 'live',
        },
      ])
    );
    const onAgentRegistered = vi.fn();

    renderModal({ onAgentRegistered });

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    await screen.findByText(/is now connected/);
    expect(onAgentRegistered).toHaveBeenCalledTimes(1);
  });

  it('resets the wizard for a second deployment via "Deploy another agent"', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listBootstrapTokensMock.mockResolvedValue(
      bootstrapTokenListResponse([
        { id: 'bt-1', status: 'used', usedByAgentId: 'row-1' },
      ])
    );
    listAgentsMock.mockResolvedValue(
      agentListResponse([
        {
          id: 'row-1',
          agentId: 'agent-1',
          name: 'dc1-edge',
          status: 'active',
          livenessState: 'live',
        },
      ])
    );

    renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );
    await screen.findByText(/is now connected/);

    fireEvent.click(
      screen.getByRole('button', { name: 'Deploy another agent' })
    );

    expect(screen.queryByText(/is now connected/)).not.toBeInTheDocument();
    expect(screen.getByLabelText(/^Name/)).toHaveValue('');
  });

  it('cancels the registration poll on unmount', async () => {
    const clearIntervalSpy = vi.spyOn(window, 'clearInterval');
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });
    listAgentsMock.mockResolvedValue(agentListResponse([]));

    const { unmount } = renderModal();

    await createTokenAndAcknowledge();
    fireEvent.click(
      screen.getByRole('button', { name: 'I pasted the token, start watching' })
    );

    await waitFor(() =>
      expect(listBootstrapTokensMock).toHaveBeenCalledTimes(1)
    );
    const callsBeforeUnmount = listBootstrapTokensMock.mock.calls.length;

    unmount();
    expect(clearIntervalSpy).toHaveBeenCalled();

    // Any poll already in flight must not schedule further work once
    // unmounted; a stray tick here would mean the interval outlived the
    // component.
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(listBootstrapTokensMock).toHaveBeenCalledTimes(callsBeforeUnmount);

    clearIntervalSpy.mockRestore();
  });

  it('switches step 1 to the Windows install command when the Windows toggle is selected', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    expect(screen.getByText(/install-agent\.sh/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Windows' }));

    const links = within(
      screen.getByTestId('windows-release-links')
    ).getAllByRole('link');
    expect(links.map(link => link.getAttribute('href'))).toEqual(
      buildWindowsPackageLinks().map(link => link.url)
    );
    const packageSteps = buildWindowsPackageSteps();
    if (packageSteps.guide) {
      expect(
        screen.getByRole('link', {
          name: 'Windows verification guide for this release',
        })
      ).toHaveAttribute('href', packageSteps.guide);
    }
    for (const [label, command] of packageSteps.guide
      ? [['Check the checksum', packageSteps.checksum]]
      : [
          ['Check the script signature', packageSteps.checkSigner],
          ['Check the package', packageSteps.checkPackage],
        ]) {
      const block = screen.getByRole('group', { name: `${label} (command)` });
      expect(
        within(block).getByRole('button', { name: `Copy ${label}` })
      ).toBeInTheDocument();
      expect(block.querySelector('pre').textContent).toBe(command);
    }
    const dryRunBlock = screen.getByRole('group', {
      name: 'Dry-run command (command)',
    });
    const installBlock = screen.getByRole('group', {
      name: 'Install command (command)',
    });
    expect(
      within(dryRunBlock).getByRole('button', { name: 'Copy Dry-run command' })
    ).toBeInTheDocument();
    expect(
      within(installBlock).getByRole('button', { name: 'Copy Install command' })
    ).toBeInTheDocument();
    const dryRun = dryRunBlock.querySelector('pre').textContent;
    const install = installBlock.querySelector('pre').textContent;
    for (const command of [dryRun, install]) {
      expect(command.startsWith(WINDOWS_INSTALLER)).toBe(true);
      expect(command).toContain('--api-url');
      expect(command).toContain("--workspace-id 'ws-1'");
      expect(command).toContain('--trust-store');
      expect(command).not.toContain('ttboot_');
    }
    expect(dryRun).toBe(`${install} --dry-run`);

    fireEvent.click(screen.getByRole('button', { name: 'Linux' }));
    expect(screen.getByText(/install-agent\.sh/)).toBeInTheDocument();
  });

  it('states the package check requirements before the Windows download', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();
    fireEvent.click(screen.getByRole('button', { name: 'Windows' }));

    const requirement = screen.getByText(
      /package check needs Windows Server 2019/
    );
    expect(requirement.textContent).toMatch(/64-bit/);
    expect(requirement.textContent).toMatch(/tar\.exe/);
    expect(
      requirement.compareDocumentPosition(
        screen.getByTestId('windows-release-links')
      ) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it('offers the install guide as a real link for the selected OS', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    const panel = screen.getByRole('note', { name: 'Learn more' });
    const linux = within(panel).getByRole('link', {
      name: 'Install guide (Linux)',
    });
    expect(linux).toHaveAttribute(
      'href',
      'https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install#install'
    );
    expect(linux).toHaveAttribute('target', '_blank');
    expect(linux.getAttribute('rel')).toMatch(/noopener/);
    expect(linux.getAttribute('rel')).toMatch(/noreferrer/);

    fireEvent.click(screen.getByRole('button', { name: 'Windows' }));

    const windows = within(
      screen.getByRole('note', { name: 'Learn more' })
    ).getByRole('link', { name: 'Install guide (Windows)' });
    expect(windows).toHaveAttribute(
      'href',
      'https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows#windows-install'
    );
  });

  it('disables new-token creation while paused but keeps the flow otherwise visible', () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal({ certOpsPaused: true });

    expect(
      screen.getByText(/Certificate operations are paused for this workspace/)
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    ).toBeDisabled();
  });

  it('shows the downtime alert checkbox checked by default with a contact group selector', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);

    renderModal();

    const checkbox = screen.getByRole('checkbox', {
      name: 'Agent downtime alerts',
    });
    expect(checkbox).toBeChecked();
    await waitFor(() => {
      expect(getAlertSettingsMock).toHaveBeenCalledWith('ws-1');
    });
    expect(
      await screen.findByRole('button', { name: 'Contact groups' })
    ).toBeInTheDocument();
  });

  it('keeps the contact groups for discovered certificates when downtime alerts are off', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });

    renderModal();

    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Agent downtime alerts' })
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Contact groups' })
    );
    fireEvent.pointerDown(await screen.findByText(/^Security$/));
    expect(
      screen.getByText(/New certificates this agent discovers start with/)
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'dc1-edge' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );

    await waitFor(() => {
      expect(createBootstrapTokenMock).toHaveBeenCalledTimes(1);
    });
    const [, payload] = createBootstrapTokenMock.mock.calls[0];
    expect(payload.downtimeAlertsEnabled).toBe(false);
    expect(payload.contactGroupIds).toEqual(['g2']);
  });

  it('sends the explicitly selected contact group ids', async () => {
    useCertOpsCanManageMock.mockReturnValue(true);
    createBootstrapTokenMock.mockResolvedValue({
      token: { id: 'bt-1', name: 'dc1-edge' },
      plaintextToken: 'ttboot_secret_value',
    });

    renderModal();

    await screen.findByRole('button', { name: 'Contact groups' });
    fireEvent.click(screen.getByRole('button', { name: 'Contact groups' }));
    fireEvent.pointerDown(
      screen.getByText(/On-call \(workspace default group\)/)
    );
    fireEvent.pointerDown(screen.getByText(/^Security$/));
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'dc1-edge' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );

    await waitFor(() => {
      expect(createBootstrapTokenMock).toHaveBeenCalledTimes(1);
    });
    const [, payload] = createBootstrapTokenMock.mock.calls[0];
    expect(payload.contactGroupIds).toEqual(['g1', 'g2']);
    expect(payload.contactGroupId).toBe('g1');
  });

  describe('registration-wait escalation hint', () => {
    // Mirrors the component's own WAIT_POLL_INTERVAL_MS /
    // MISSED_CYCLES_WARNING_THRESHOLD; not exported, so kept in sync here.
    const WAIT_POLL_INTERVAL_MS = 10000;
    const MISSED_CYCLES_WARNING_THRESHOLD = 3;

    afterEach(() => {
      vi.useRealTimers();
    });

    /**
     * Creates and acknowledges a token under real timers (so the existing
     * `findByText` helper still works), then switches to fake timers and
     * starts watching, flushing the immediate poll tick that fires on entry
     * to 'waiting'.
     */
    async function beginWaitingWithNoFreshAgent() {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listAgentsMock.mockResolvedValue(agentListResponse([]));

      renderModal();
      await createTokenAndAcknowledge();

      vi.useFakeTimers();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
    }

    async function advanceOnePollTick() {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(WAIT_POLL_INTERVAL_MS);
      });
    }

    it('keeps the hint hidden before the missed-cycle threshold', async () => {
      await beginWaitingWithNoFreshAgent();

      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD - 1; i++) {
        await advanceOnePollTick();
      }

      expect(screen.getByText(/Checking every 10s/)).toBeInTheDocument();
      expect(screen.queryByText(/Still waiting after/)).not.toBeInTheDocument();
    });

    it('shows the hint after the threshold is reached, at the actual ~30s elapsed rather than one cycle early', async () => {
      await beginWaitingWithNoFreshAgent();

      // The immediate tick fires at t=0 and must not count; only the
      // MISSED_CYCLES_WARNING_THRESHOLD real interval ticks below should.
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD - 1; i++) {
        await advanceOnePollTick();
        expect(
          screen.queryByText(/Still waiting after/)
        ).not.toBeInTheDocument();
      }
      await advanceOnePollTick();

      const warning = screen.getByText(/Still waiting after/);
      expect(warning.textContent).toContain(
        `Still waiting after ${(MISSED_CYCLES_WARNING_THRESHOLD * WAIT_POLL_INTERVAL_MS) / 1000}s`
      );
      expect(warning.textContent).toContain('--api-url');
      expect(warning.textContent).toContain('bootstrap token has expired');
      expect(warning.textContent).toContain('--ca-bundle');
      expect(warning.textContent).toContain(
        'systemctl status tokentimer-agent'
      );
      expect(warning.textContent).toContain(
        'journalctl -u tokentimer-agent -f'
      );
    });

    it('escalates on repeated poll failures too, not just repeated empty results', async () => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listAgentsMock.mockResolvedValue(agentListResponse([]));

      renderModal();
      await createTokenAndAcknowledge();

      vi.useFakeTimers();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });

      // A persistently broken API path (the exact case this hint exists to
      // catch) must still escalate, not spin silently forever.
      listBootstrapTokensMock.mockRejectedValue(new Error('network error'));
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }

      expect(screen.getByText(/Still waiting after/)).toBeInTheDocument();
      expect(screen.getByText(/Checking every 10s/)).toBeInTheDocument();
    });

    it('shows the Windows log command instead when targetOs is windows', async () => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listAgentsMock.mockResolvedValue(agentListResponse([]));

      renderModal();
      fireEvent.click(screen.getByRole('button', { name: 'Windows' }));
      await createTokenAndAcknowledge();

      vi.useFakeTimers();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }

      const warning = screen.getByText(/Still waiting after/);
      expect(warning.textContent).toContain('Get-Service TokenTimerAgent');
      expect(warning.textContent).toContain(
        'Get-Content "C:\\ProgramData\\TokenTimerAgent\\state\\host.log" -Wait -Tail 20'
      );
      expect(warning.textContent).not.toContain('systemctl');
    });

    it('clears the hint once the agent registers late, replacing the wait step with the success alert', async () => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listAgentsMock.mockResolvedValue(agentListResponse([]));

      renderModal();
      await createTokenAndAcknowledge();

      vi.useFakeTimers();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }
      expect(screen.getByText(/Still waiting after/)).toBeInTheDocument();

      listBootstrapTokensMock.mockResolvedValue(
        bootstrapTokenListResponse([
          { id: 'bt-1', status: 'used', usedByAgentId: 'row-late' },
        ])
      );
      listAgentsMock.mockResolvedValue(
        agentListResponse([
          {
            id: 'row-late',
            agentId: 'agent-late',
            name: 'dc1-edge',
            status: 'active',
            livenessState: 'live',
          },
        ])
      );
      await advanceOnePollTick();

      expect(screen.getByText(/is now connected/)).toBeInTheDocument();
      expect(screen.queryByText(/Still waiting after/)).not.toBeInTheDocument();
    });

    it('resets the missed-cycle count when starting a second deployment via "Deploy another agent"', async () => {
      useCertOpsCanManageMock.mockReturnValue(true);
      createBootstrapTokenMock.mockResolvedValue({
        token: { id: 'bt-1', name: 'dc1-edge' },
        plaintextToken: 'ttboot_secret_value',
      });
      listBootstrapTokensMock.mockResolvedValue(
        bootstrapTokenListResponse([
          { id: 'bt-1', status: 'used', usedByAgentId: 'row-1' },
        ])
      );
      listAgentsMock.mockResolvedValue(
        agentListResponse([
          {
            id: 'row-1',
            agentId: 'agent-1',
            name: 'dc1-edge',
            status: 'active',
            livenessState: 'live',
          },
        ])
      );

      renderModal();
      await createTokenAndAcknowledge();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await screen.findByText(/is now connected/);

      fireEvent.click(
        screen.getByRole('button', { name: 'Deploy another agent' })
      );

      listBootstrapTokensMock.mockResolvedValue(bootstrapTokenListResponse([]));
      listAgentsMock.mockResolvedValue(agentListResponse([]));
      await createTokenAndAcknowledge();
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );

      expect(screen.queryByText(/Still waiting after/)).not.toBeInTheDocument();
    });

    it('resets the missed-cycle count when stopping and restarting the wait', async () => {
      await beginWaitingWithNoFreshAgent();
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }
      expect(screen.getByText(/Still waiting after/)).toBeInTheDocument();

      fireEvent.click(screen.getByRole('button', { name: 'Stop waiting' }));
      fireEvent.click(
        screen.getByRole('button', {
          name: 'I pasted the token, start watching',
        })
      );
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });

      expect(screen.queryByText(/Still waiting after/)).not.toBeInTheDocument();

      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }
      expect(screen.getByText(/Still waiting after/)).toBeInTheDocument();
    });

    it('keeps the spinner and "Stop waiting" button visible alongside the hint', async () => {
      await beginWaitingWithNoFreshAgent();
      for (let i = 0; i < MISSED_CYCLES_WARNING_THRESHOLD; i++) {
        await advanceOnePollTick();
      }

      expect(screen.getByText(/Still waiting after/)).toBeInTheDocument();
      expect(screen.getByRole('status')).toBeInTheDocument();
      expect(
        screen.getByRole('button', { name: 'Stop waiting' })
      ).toBeInTheDocument();
    });
  });
});
