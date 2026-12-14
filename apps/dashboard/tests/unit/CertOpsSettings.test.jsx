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
  it('explains workspace job approval and the independent gates', () => {
    renderPage();

    expect(screen.getByText('Job approval')).toBeInTheDocument();
    expect(
      screen.getByText(/scheduled renewals, wait for a different approver/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Exact-version cleanup, reconciliation/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Diagnostic smoke checks run without approval/)
    ).toBeInTheDocument();
    expect(
      screen.getByLabelText('Require workspace job approval')
    ).toBeInTheDocument();
  });

  it('keeps job approval visible for a non-admin and names the admin-only bar', () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);

    renderPage();

    expect(screen.getByText('Job approval')).toBeInTheDocument();
    expect(screen.getByText('Off')).toBeInTheDocument();
    expect(
      screen.getByText(
        /Only workspace admins can enable or disable job approval/
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByLabelText('Require workspace job approval')
    ).not.toBeInTheDocument();
  });

  it('uses the layout policy controller for the admin switch in solo mode', async () => {
    const setRequireApprovalAlways = vi.fn().mockResolvedValue({});
    useOutletContextMock.mockReturnValue({
      certOpsPaused: false,
      killSwitch: {
        certOpsPaused: false,
        certOpsRequireApprovalAlways: false,
        jobApprovalMode: 'solo_confirmation',
        loading: false,
        error: '',
        saving: false,
        setRequireApprovalAlways,
      },
    });

    renderPage();

    expect(screen.getByText('Solo confirmation')).toBeInTheDocument();
    expect(screen.getByText('Off')).toBeInTheDocument();
    expect(
      screen.getByText(/authorized operator can confirm eligible jobs/)
    ).toBeInTheDocument();
    const workspaceSwitch = screen.getByLabelText('Require workspace job approval');
    expect(workspaceSwitch).not.toBeChecked();
    fireEvent.click(workspaceSwitch);
    await waitFor(() =>
      expect(setRequireApprovalAlways).toHaveBeenCalledWith(true)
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
    fireEvent.click(screen.getByLabelText('Require workspace job approval'));

    await waitFor(() => {
      expect(setRequireApprovalAlways).toHaveBeenCalledWith(true);
    });
  });
});
