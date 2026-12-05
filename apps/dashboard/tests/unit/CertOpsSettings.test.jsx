import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import CertOpsSettings from '../../src/pages/certops/CertOpsSettings.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  useCertOpsCanManageMock,
  useCertOpsIsWorkspaceAdminMock,
  useCertOpsWorkspaceKillSwitchMock,
  useOutletContextMock,
} = vi.hoisted(() => ({
  useCertOpsCanManageMock: vi.fn(),
  useCertOpsIsWorkspaceAdminMock: vi.fn(),
  useCertOpsWorkspaceKillSwitchMock: vi.fn(),
  useOutletContextMock: vi.fn(),
}));

vi.mock('react-router', async () => {
  const actual = await vi.importActual('react-router');
  return {
    ...actual,
    useOutletContext: useOutletContextMock,
  };
});

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'workspace-a' }),
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: useCertOpsCanManageMock,
  useCertOpsIsWorkspaceAdmin: useCertOpsIsWorkspaceAdminMock,
  useCertOpsWorkspaceKillSwitch: useCertOpsWorkspaceKillSwitchMock,
}));

vi.mock('../../src/components/certops/ApiTokenList.jsx', () => ({
  default: () => <div>Machine token inventory</div>,
}));

vi.mock('../../src/components/certops/ApiTokenModal.jsx', () => ({
  default: () => null,
}));

vi.mock('../../src/components/certops/AssistantWorkspacePolicyRow.jsx', () => ({
  default: () => <div>Workspace MCP renewal policy</div>,
}));

// Has its own tests; this page only needs to place it.
vi.mock('../../src/components/onboarding/CertopsQuickstartCard.jsx', () => ({
  default: () => <div>Quickstart card</div>,
}));

function renderPage() {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <CertOpsSettings />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

beforeEach(() => {
  useCertOpsCanManageMock.mockReset();
  useCertOpsIsWorkspaceAdminMock.mockReset();
  useCertOpsWorkspaceKillSwitchMock.mockReset();
  useOutletContextMock.mockReset();
  useOutletContextMock.mockReturnValue({ certOpsPaused: false });
  useCertOpsCanManageMock.mockReturnValue(true);
  useCertOpsIsWorkspaceAdminMock.mockReturnValue(true);
  useCertOpsWorkspaceKillSwitchMock.mockReturnValue({
    certOpsRequireApprovalAlways: false,
    loading: false,
    error: '',
    saving: false,
    setRequireApprovalAlways: vi.fn(),
  });
});

describe('CertOpsSettings job approval policy', () => {
  it('places the quickstart card on the page', () => {
    renderPage();
    expect(screen.getByText('Quickstart card')).toBeInTheDocument();
  });
  it('shows the always-require-approval control and explains every creation path', () => {
    renderPage();

    expect(screen.getByText('Job approval')).toBeInTheDocument();
    expect(
      screen.getByText(/Require a different approver before new jobs can run/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Scheduled renewals also wait for approval/)
    ).toBeInTheDocument();
    expect(screen.getByText(/Applies to all job sources/)).toBeInTheDocument();
    expect(
      screen.getByLabelText('Require approval for every new job')
    ).toBeInTheDocument();
  });

  it('keeps job approval visible for a non-admin and names the admin-only bar', () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);

    renderPage();

    expect(screen.getByText('Job approval')).toBeInTheDocument();
    expect(screen.getByText('Off')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Only workspace admins can enable or disable job approval.'
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByLabelText('Require approval for every new job')
    ).not.toBeInTheDocument();
  });

  it('uses the layout policy controller for the admin switch in solo mode', async () => {
    const setRequireApprovalAlways = vi.fn().mockResolvedValue({});
    useOutletContextMock.mockReturnValue({
      certOpsPaused: false,
      killSwitch: {
        certOpsPaused: false,
        certOpsRequireApprovalAlways: true,
        jobApprovalMode: 'solo_confirmation',
        loading: false,
        error: '',
        saving: false,
        setRequireApprovalAlways,
      },
    });

    renderPage();

    expect(screen.getByText('Solo confirmation')).toBeInTheDocument();
    expect(screen.getByText('On')).toBeInTheDocument();
    expect(
      screen.getByText(/Turn it off before enabling automatic distribution/)
    ).toBeInTheDocument();
    const workspaceSwitch = screen.getByLabelText('Workspace Job approval');
    expect(workspaceSwitch).toBeChecked();
    fireEvent.click(workspaceSwitch);
    await waitFor(() =>
      expect(setRequireApprovalAlways).toHaveBeenCalledWith(false)
    );
    expect(useCertOpsWorkspaceKillSwitchMock).not.toHaveBeenCalled();
  });

  it('lets an admin turn the policy on', async () => {
    const setRequireApprovalAlways = vi.fn().mockResolvedValue({});
    useCertOpsWorkspaceKillSwitchMock.mockReturnValue({
      certOpsRequireApprovalAlways: false,
      loading: false,
      error: '',
      saving: false,
      setRequireApprovalAlways,
    });

    renderPage();
    fireEvent.click(
      screen.getByLabelText('Require approval for every new job')
    );

    await waitFor(() => {
      expect(setRequireApprovalAlways).toHaveBeenCalledWith(true);
    });
  });
});
