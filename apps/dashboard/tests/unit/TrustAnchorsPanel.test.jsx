import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

import TrustAnchorsPanel from '../../src/components/certops/TrustAnchorsPanel.jsx';

const {
  useWorkspaceMock,
  useCertOpsTrustAnchorsMock,
  useCertOpsTrustAnchorInstallationsMock,
  useCertOpsAgentsMock,
  createTrustAnchorMock,
  retireTrustAnchorMock,
  createJobMock,
} = vi.hoisted(() => ({
  useWorkspaceMock: vi.fn(),
  useCertOpsTrustAnchorsMock: vi.fn(),
  useCertOpsTrustAnchorInstallationsMock: vi.fn(),
  useCertOpsAgentsMock: vi.fn(),
  createTrustAnchorMock: vi.fn(),
  retireTrustAnchorMock: vi.fn(),
  createJobMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: useWorkspaceMock,
}));

vi.mock('../../src/components/certops/useCertOpsTrustAnchors.js', () => ({
  useCertOpsTrustAnchors: useCertOpsTrustAnchorsMock,
  useCertOpsTrustAnchorInstallations: useCertOpsTrustAnchorInstallationsMock,
}));

vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: useCertOpsAgentsMock,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: () => true,
  useCertOpsEnabled: () => true,
  useCertOpsIsWorkspaceAdmin: () => true,
  useCertOpsWorkspaceKillSwitch: () => ({
    certOpsRequireApprovalAlways: false,
  }),
}));

vi.mock('../../src/components/certops/certopsTrustAnchorsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsTrustAnchorsApi.js'
  );
  return {
    ...actual,
    createTrustAnchor: createTrustAnchorMock,
    retireTrustAnchor: retireTrustAnchorMock,
  };
});

vi.mock('../../src/components/certops/certopsJobsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsJobsApi.js'
  );
  return {
    ...actual,
    createJob: createJobMock,
  };
});

function renderPanel() {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <TrustAnchorsPanel />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

function anchorsState(overrides = {}) {
  return {
    enabled: true,
    isAdmin: true,
    anchors: [],
    loading: false,
    error: '',
    refresh: vi.fn(),
    ...overrides,
  };
}

function installationsState(overrides = {}) {
  return {
    installations: [],
    loading: false,
    error: '',
    refresh: vi.fn(),
    ...overrides,
  };
}

function sampleAnchor(overrides = {}) {
  return {
    id: 'anchor-1',
    name: 'Internal Root CA',
    anchorType: 'root',
    fingerprintSha256: 'aa'.repeat(32),
    status: 'active',
    source: 'api',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe('TrustAnchorsPanel', () => {
  beforeEach(() => {
    useWorkspaceMock.mockReset();
    useCertOpsTrustAnchorsMock.mockReset();
    useCertOpsTrustAnchorInstallationsMock.mockReset();
    useCertOpsAgentsMock.mockReset();
    createTrustAnchorMock.mockReset();
    retireTrustAnchorMock.mockReset();
    createJobMock.mockReset();

    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState()
    );
    useCertOpsAgentsMock.mockReturnValue({
      agents: [{ id: 'agent-a', name: 'Agent A', status: 'active' }],
    });
  });

  it('renders nothing while CertOps is disabled', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ enabled: false })
    );
    const { container } = renderPanel();
    expect(container.textContent).toBe('');
  });

  it('keeps the panel visible for a non-admin and names the admin-only bar', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ isAdmin: false })
    );
    renderPanel();

    expect(screen.getByText('Trust anchors')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Only workspace admins can create and manage trust anchors.'
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Approve a trust anchor' })
    ).not.toBeInTheDocument();
  });

  it('shows an empty state pointing to the approve action', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(anchorsState());

    renderPanel();

    expect(
      screen.getByText('No trust anchors approved yet.')
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Approve a trust anchor' })
    ).toBeInTheDocument();
  });

  it('lists anchors with type, fingerprint, and status', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );

    renderPanel();

    expect(screen.getByText('Internal Root CA')).toBeInTheDocument();
    expect(screen.getByText('Root')).toBeInTheDocument();
    expect(screen.getByText('Active')).toBeInTheDocument();
  });

  it('keeps keyboard actions on Retire independent of row expansion', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    renderPanel();
    const row = screen.getByRole('button', { name: /Internal Root CA/ });
    fireEvent.keyDown(screen.getByRole('button', { name: 'Retire' }), {
      key: 'Enter',
    });
    expect(row).toHaveAttribute('aria-expanded', 'false');
    fireEvent.keyDown(row, { key: 'Enter' });
    expect(row).toHaveAttribute('aria-expanded', 'true');
  });

  it('hides the Retire action for an already-revoked anchor', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor({ status: 'revoked' })] })
    );

    renderPanel();

    expect(screen.getByText('Revoked')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Retire' })
    ).not.toBeInTheDocument();
  });

  it('expands a row to show its installations, empty state included', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(
      screen.getByText('Not distributed to any agent yet.')
    ).toBeInTheDocument();
  });

  it('renders installation rows with owner, host, store, and state', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'installed',
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('team-a')).toBeInTheDocument();
    expect(screen.getByText('host-a')).toBeInTheDocument();
    expect(screen.getByText('Installed')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Revoke', hidden: true })
    ).toBeInTheDocument();
  });

  it('shows the Needs attention badge and mapped message for a stalled reconciliation, not the raw code', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'pending_install',
            nextReconcileAt: null,
            lastError: 'reconciliation_stale_job_pending',
            staleReason: {
              code: 'reconciliation_stale_job_pending',
              message:
                "Check the agent's connectivity/heartbeat, then retry manually.",
            },
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('Pending install')).toBeInTheDocument();
    expect(screen.getByText('Needs attention')).toBeInTheDocument();
    expect(screen.getByText('Claim timed out')).toBeInTheDocument();
    expect(
      screen.queryByText(
        "Check the agent's connectivity/heartbeat, then retry manually."
      )
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText('reconciliation_stale_job_pending')
    ).not.toBeInTheDocument();
  });

  it('does not show Needs attention for a row still actively retrying', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'pending_install',
            nextReconcileAt: new Date(Date.now() + 60_000).toISOString(),
            lastError: null,
            staleReason: null,
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('Pending install')).toBeInTheDocument();
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument();
  });

  it('still shows the raw last_error text for a genuine unrelated error, without the stalled badge', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'pending_install',
            nextReconcileAt: null,
            lastError: 'agent unreachable',
            staleReason: null,
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('agent unreachable')).toBeInTheDocument();
    expect(screen.queryByText('Needs attention')).not.toBeInTheDocument();
  });

  it('opens the trust-op modal in distribute mode with the anchor pre-set', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));
    fireEvent.click(
      screen.getByRole('button', {
        name: 'Distribute to an agent',
        hidden: true,
      })
    );

    expect(
      screen.getByText('Distribute trust anchor', { selector: 'p' })
    ).toBeInTheDocument();
  });

  it('places Refresh beside Distribute to an agent', () => {
    const refreshInstallations = vi.fn();
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({ refresh: refreshInstallations })
    );
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    const distribute = screen.getByRole('button', {
      name: 'Distribute to an agent',
      hidden: true,
    });
    const refresh = screen.getByRole('button', {
      name: 'Refresh',
      hidden: true,
    });
    expect(distribute.parentElement).toBe(refresh.parentElement);

    fireEvent.click(refresh);
    expect(refreshInstallations).toHaveBeenCalled();
  });

  it('keeps the expanded installation table visible while Refresh is in flight', () => {
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        loading: true,
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'installed',
          },
        ],
      })
    );
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({
        anchors: [
          sampleAnchor(),
          sampleAnchor({ id: 'anchor-2', name: 'Intermediate CA' }),
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('team-a')).toBeInTheDocument();
    expect(screen.getByText('Intermediate CA')).toBeInTheDocument();
    expect(
      screen.queryByText('Loading installations...')
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText('Loading trust anchors...')
    ).not.toBeInTheDocument();
  });

  it('keeps the anchor list mounted while a later refresh is in flight', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({
        loading: true,
        anchors: [
          sampleAnchor(),
          sampleAnchor({ id: 'anchor-2', name: 'Intermediate CA' }),
        ],
      })
    );

    renderPanel();

    expect(screen.getByText('Internal Root CA')).toBeInTheDocument();
    expect(screen.getByText('Intermediate CA')).toBeInTheDocument();
    expect(
      screen.queryByText('Loading trust anchors...')
    ).not.toBeInTheDocument();
  });

  it('opens the trust-op modal in revoke mode from an installation row', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'installed',
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));
    fireEvent.click(
      screen.getByRole('button', { name: 'Revoke', hidden: true })
    );

    expect(
      screen.getByText('Revoke trust anchor', { selector: 'p' })
    ).toBeInTheDocument();
  });

  it('disables distribute for a retired anchor', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor({ status: 'revoked' })] })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(
      screen.getByRole('button', {
        name: 'Distribute to an agent',
        hidden: true,
      })
    ).toBeDisabled();
  });

  it('approves a new trust anchor and refreshes the list', async () => {
    const refresh = vi.fn();
    useCertOpsTrustAnchorsMock.mockReturnValue(anchorsState({ refresh }));
    createTrustAnchorMock.mockResolvedValue({
      trustAnchor: sampleAnchor(),
    });

    renderPanel();
    fireEvent.click(
      screen.getByRole('button', { name: 'Approve a trust anchor' })
    );

    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'Internal Root CA' },
    });
    fireEvent.change(screen.getByLabelText(/^CA certificate/), {
      target: {
        value: '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----',
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Approve anchor' }));

    await waitFor(() => {
      expect(createTrustAnchorMock).toHaveBeenCalledWith('ws-1', {
        name: 'Internal Root CA',
        anchorType: 'root',
        pem: '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----',
      });
      expect(refresh).toHaveBeenCalled();
    });
  });

  it('surfaces a friendly message for an invalid PEM', async () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(anchorsState());
    createTrustAnchorMock.mockRejectedValue({
      response: {
        status: 400,
        data: { code: 'CERTOPS_TRUST_ANCHOR_PEM_INVALID' },
      },
    });

    renderPanel();
    fireEvent.click(
      screen.getByRole('button', { name: 'Approve a trust anchor' })
    );
    fireEvent.change(screen.getByLabelText(/^Name/), {
      target: { value: 'Bad cert' },
    });
    fireEvent.change(screen.getByLabelText(/^CA certificate/), {
      target: { value: 'not a cert' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Approve anchor' }));

    expect(
      await screen.findByText(/does not look like a single CA certificate/)
    ).toBeInTheDocument();
  });

  it('surfaces a pendingReason as advisory text under a stuck-pending installation instead of a bare badge', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'pending_install',
            lastError: null,
            pendingReason: {
              code: 'agent_retired',
              message:
                'This agent has been retired and can no longer be assigned any job.',
            },
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('Agent retired')).toBeInTheDocument();
    expect(
      screen.queryByText(
        'This agent has been retired and can no longer be assigned any job.'
      )
    ).not.toBeInTheDocument();
  });

  it('prefers a real lastError over pendingReason when both are present on a row', () => {
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()] })
    );
    useCertOpsTrustAnchorInstallationsMock.mockReturnValue(
      installationsState({
        installations: [
          {
            id: 'install-1',
            agentId: 'agent-a',
            owner: 'team-a',
            host: 'host-a',
            store: 'root',
            transitionState: 'pending_install',
            lastError: 'agent unreachable',
            pendingReason: {
              code: 'agent_retired',
              message: 'This agent has been retired.',
            },
          },
        ],
      })
    );

    renderPanel();
    fireEvent.click(screen.getByText('Internal Root CA'));

    expect(screen.getByText('agent unreachable')).toBeInTheDocument();
    expect(
      screen.queryByText('This agent has been retired.')
    ).not.toBeInTheDocument();
  });

  it('retires an anchor through the confirm modal and refreshes', async () => {
    const refresh = vi.fn();
    useCertOpsTrustAnchorsMock.mockReturnValue(
      anchorsState({ anchors: [sampleAnchor()], refresh })
    );
    retireTrustAnchorMock.mockResolvedValue({
      trustAnchor: sampleAnchor({ status: 'revoked' }),
      retiredNow: true,
    });

    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Retire' }));
    expect(
      await screen.findByText(/no longer approved for new distribute-trust/)
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retire anchor' }));

    await waitFor(() => {
      expect(retireTrustAnchorMock).toHaveBeenCalledWith('ws-1', 'anchor-1', {
        reason: undefined,
      });
      expect(refresh).toHaveBeenCalled();
    });
  });
});
