import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import CertOpsAdcs from '../../src/pages/certops/CertOpsAdcs.jsx';
import { ENROLLMENT_STATE_LABELS } from '../../src/components/certops/certopsEnrollmentsApi.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  canManageMock,
  listIssuersMock,
  listEnrollmentsMock,
  retryMock,
  showSuccessMock,
  showErrorMock,
} = vi.hoisted(() => ({
  canManageMock: vi.fn(),
  listIssuersMock: vi.fn(),
  listEnrollmentsMock: vi.fn(),
  retryMock: vi.fn(),
  showSuccessMock: vi.fn(),
  showErrorMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1', selectWorkspace: vi.fn() }),
}));

vi.mock('../../src/utils/toast.js', () => ({
  showSuccess: showSuccessMock,
  showError: showErrorMock,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: canManageMock,
  useCertOpsManagementState: () => ({
    status: 'ready',
    canManage: canManageMock(),
    retry: vi.fn(),
  }),
}));

vi.mock('../../src/components/certops/certopsAgentsApi.js', () => ({
  listAgents: vi.fn().mockResolvedValue({ items: [] }),
}));

vi.mock('../../src/components/certops/certopsEnrollmentsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsEnrollmentsApi.js'
  );
  return {
    ...actual,
    listIssuers: listIssuersMock,
    listEnrollments: listEnrollmentsMock,
    retryEnrollmentInstallation: retryMock,
  };
});

const CA = 'ca01.corp.example.com\\Corp Issuing CA 01';
const ENR = 'a24bf631-19c7-4257-918f-e84e22d79b41';

function renderPage() {
  return render(
    <MemoryRouter>
      <ChakraProvider>
        <DashboardThemeProvider>
          <CertOpsAdcs />
        </DashboardThemeProvider>
      </ChakraProvider>
    </MemoryRouter>
  );
}

beforeEach(() => {
  canManageMock.mockReset().mockReturnValue(true);
  listIssuersMock.mockReset().mockResolvedValue({ items: [] });
  listEnrollmentsMock.mockReset();
  retryMock.mockReset();
  showSuccessMock.mockReset();
  showErrorMock.mockReset();
});

describe('AD CS installation retry action', () => {
  it('offers retry only for a failed installation and confirms before posting', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [
        {
          id: ENR,
          state: 'install_failed',
          caConfig: CA,
          template: 'T',
          jobStatus: 'failed',
        },
      ],
    });
    retryMock.mockResolvedValue({ jobId: 'job-2', created: true });
    renderPage();

    fireEvent.click(
      await screen.findByRole('button', { name: /Retry installation/ })
    );
    expect(retryMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/The agent, CA, template, key and target stay the same/)
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm retry installation/ })
    );

    await waitFor(() => expect(retryMock).toHaveBeenCalledWith('ws-1', ENR));
    expect(showSuccessMock).toHaveBeenCalledWith(
      'Installation retry queued on the original agent.'
    );
  });

  it('reports an already running retry as such', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: ENR, state: 'install_failed', jobStatus: 'failed' }],
    });
    retryMock.mockResolvedValue({ jobId: 'job-2', created: false });
    renderPage();

    fireEvent.click(
      await screen.findByRole('button', { name: /Retry installation/ })
    );
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm retry installation/ })
    );
    await waitFor(() =>
      expect(showSuccessMock).toHaveBeenCalledWith(
        'An installation retry is already running on the original agent.'
      )
    );
  });

  it('shows the server error message when the retry is refused', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: ENR, state: 'install_failed', jobStatus: 'failed' }],
    });
    retryMock.mockRejectedValue({
      response: {
        data: { error: 'Certificate lifecycle blocks this operation' },
      },
    });
    renderPage();

    fireEvent.click(
      await screen.findByRole('button', { name: /Retry installation/ })
    );
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm retry installation/ })
    );
    await waitFor(() =>
      expect(showErrorMock).toHaveBeenCalledWith(
        'Certificate lifecycle blocks this operation'
      )
    );
    expect(showSuccessMock).not.toHaveBeenCalled();
  });

  it('does not offer retry while an attempt is running', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: ENR, state: 'install_failed', jobStatus: 'running' }],
    });
    renderPage();

    expect(
      await screen.findByText(/An installation attempt is running/)
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Retry installation/ })
    ).not.toBeInTheDocument();
  });

  it.each([
    'requested',
    'submission_uncertain',
    'installed',
    'issued',
    'cancelled',
  ])('does not offer retry in the %s state', async state => {
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: ENR, state, jobStatus: 'failed' }],
    });
    renderPage();

    if (state === 'installed' || state === 'cancelled') {
      // Finished enrollments are hidden until the operator asks for them.
      fireEvent.click(
        (
          await screen.findByRole('checkbox', { name: /^Show finished/ })
        ).closest('label')
      );
    }
    // The row must render, so the absence check below is meaningful.
    await screen.findAllByText(ENROLLMENT_STATE_LABELS[state]);
    await waitFor(() => expect(listEnrollmentsMock).toHaveBeenCalled());
    expect(
      screen.queryByRole('button', { name: /Retry installation/ })
    ).not.toBeInTheDocument();
  });

  it('hides the enrollment list, and so the retry action, from users without management access', async () => {
    canManageMock.mockReturnValue(false);
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: ENR, state: 'install_failed', jobStatus: 'failed' }],
    });
    renderPage();

    expect(
      await screen.findByText(/requires a workspace manager or owner/)
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Retry installation/ })
    ).not.toBeInTheDocument();
    expect(listEnrollmentsMock).not.toHaveBeenCalled();
  });

  it('explains that orphaned outcomes are API-only, without offering a recovery button', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [
        { id: ENR, state: 'installing', jobStatus: 'orphaned_unknown_effect' },
      ],
    });
    renderPage();

    expect(
      await screen.findByText(
        /Recovery is available through the API only for now/
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Recover/ })
    ).not.toBeInTheDocument();
  });
});
