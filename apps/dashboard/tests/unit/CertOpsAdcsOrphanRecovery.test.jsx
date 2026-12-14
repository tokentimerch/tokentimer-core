import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import CertOpsAdcs from '../../src/pages/certops/CertOpsAdcs.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  canManageMock,
  listIssuersMock,
  listEnrollmentsMock,
  verifyMock,
  recoverMock,
  showSuccessMock,
  showErrorMock,
} = vi.hoisted(() => ({
  canManageMock: vi.fn(),
  listIssuersMock: vi.fn(),
  listEnrollmentsMock: vi.fn(),
  verifyMock: vi.fn(),
  recoverMock: vi.fn(),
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
    recoverEnrollmentInstallationProof: verifyMock,
    recoverEnrollment: recoverMock,
  };
});

const CA = 'ca01.corp.example.com\\Corp Issuing CA 01';
const ENR = 'a24bf631-19c7-4257-918f-e84e22d79b41';
const JOB = '6a1f0d2e-7c3b-4e8a-9f1d-2b3c4d5e6f70';

function orphanRow(overrides = {}) {
  return {
    id: ENR,
    state: 'installing',
    caConfig: CA,
    template: 'TokenTimerWebServer',
    currentJobId: JOB,
    jobStatus: 'orphaned_unknown_effect',
    ...overrides,
  };
}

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

async function openForm(name) {
  fireEvent.click(await screen.findByRole('button', { name }));
}

beforeEach(() => {
  canManageMock.mockReset().mockReturnValue(true);
  listIssuersMock.mockReset().mockResolvedValue({ items: [] });
  listEnrollmentsMock.mockReset();
  verifyMock.mockReset();
  recoverMock.mockReset();
  showSuccessMock.mockReset();
  showErrorMock.mockReset();
});

describe('AD CS orphaned installation recovery', () => {
  it('shows both actions for an uncertain row and posts nothing until confirmed', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    renderPage();

    await openForm(/Verify installation/);
    expect(verifyMock).not.toHaveBeenCalled();
    expect(
      screen.getByText(/does not reinstall the certificate/)
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Cancel$/ }));
    await openForm(/Recover enrollment/);
    expect(
      screen.getByText(
        /then proves the outcome. The original job keeps its unknown-effect flag/
      )
    ).toBeInTheDocument();
    expect(recoverMock).not.toHaveBeenCalled();
  });

  it('verifies with orphanedJobId from currentJobId and the entered reason', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    verifyMock.mockResolvedValue({
      state: 'queued',
      created: true,
      job: { id: 'job-p' },
    });
    renderPage();

    await openForm(/Verify installation/);
    fireEvent.change(screen.getByLabelText(/Reason for verification/), {
      target: { value: '  Checked the store  ' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );

    await waitFor(() =>
      expect(verifyMock).toHaveBeenCalledWith('ws-1', ENR, {
        orphanedJobId: JOB,
        reason: '  Checked the store  ',
      })
    );
    expect(showSuccessMock).toHaveBeenCalledWith(
      'Verification queued on the original agent. It inspects the store and does not reinstall.'
    );
  });

  it.each([
    [
      { state: 'queued', created: false },
      'success',
      'A verification is already running on the original agent.',
    ],
    [
      { state: 'completed' },
      'success',
      'The earlier verification completed. Its result stands and no new inspection was queued.',
    ],
    [
      { state: 'transport_unavailable', created: false },
      'error',
      'The original agent cannot take the verification right now. Retry when the agent is online.',
    ],
    [
      { state: 'expected_identity_unavailable' },
      'error',
      'The installed certificate cannot be proven from a witnessed receipt. An audited reconciliation is required before any other action.',
    ],
  ])('maps verification state %o to feedback', async (result, kind, text) => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    verifyMock.mockResolvedValue(result);
    renderPage();

    await openForm(/Verify installation/);
    fireEvent.change(screen.getByLabelText(/Reason for verification/), {
      target: { value: 'Checked' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );

    await waitFor(() =>
      expect(
        kind === 'error' ? showErrorMock : showSuccessMock
      ).toHaveBeenCalledWith(text)
    );
  });

  it('shows the server error for a refused verification', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    verifyMock.mockRejectedValue({
      response: {
        data: {
          error:
            'Recovery requires the exact enrollment-bound orphaned job awaiting reconciliation',
        },
      },
    });
    renderPage();

    await openForm(/Verify installation/);
    fireEvent.change(screen.getByLabelText(/Reason for verification/), {
      target: { value: 'Checked' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );
    await waitFor(() =>
      expect(showErrorMock).toHaveBeenCalledWith(
        'Recovery requires the exact enrollment-bound orphaned job awaiting reconciliation'
      )
    );
  });

  it('requires a reason before verification', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    renderPage();

    await openForm(/Verify installation/);
    fireEvent.change(screen.getByLabelText(/Reason for verification/), {
      target: { value: '   ' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );
    expect(
      await screen.findByText(
        'Enter a reason of 1 to 500 printable characters.'
      )
    ).toBeInTheDocument();
    expect(verifyMock).not.toHaveBeenCalled();
  });

  it('rejects a reason with control characters or over 500 characters', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    renderPage();

    await openForm(/Verify installation/);
    const input = screen.getByLabelText(/Reason for verification/);
    fireEvent.change(input, { target: { value: 'bad\u0007reason' } });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );
    expect(
      await screen.findByText(
        'Enter a reason of 1 to 500 printable characters.'
      )
    ).toBeInTheDocument();
    fireEvent.change(input, { target: { value: 'x'.repeat(501) } });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm verify installation/ })
    );
    expect(verifyMock).not.toHaveBeenCalled();
  });

  it('requires the acknowledgement before recovery and sends acknowledgeUnknownEffect', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    recoverMock.mockResolvedValue({ jobId: 'job-r', created: true });
    renderPage();

    await openForm(/Recover enrollment/);
    fireEvent.change(screen.getByLabelText(/Reason for recovery/), {
      target: { value: 'Checked the CA' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm recover enrollment/ })
    );
    expect(
      await screen.findByText(
        'Confirm that the original outcome may be unknown.'
      )
    ).toBeInTheDocument();
    expect(recoverMock).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole('checkbox', {
        name: /I understand the original outcome may be unknown/,
      })
    );
    fireEvent.click(
      screen.getByRole('button', { name: /Confirm recover enrollment/ })
    );
    await waitFor(() =>
      expect(recoverMock).toHaveBeenCalledWith('ws-1', ENR, {
        orphanedJobId: JOB,
        reason: 'Checked the CA',
        acknowledgeUnknownEffect: true,
      })
    );
    expect(showSuccessMock).toHaveBeenCalledWith(
      'Recovery queued on the original agent. It retrieves and installs the certificate, then proves the outcome.'
    );
  });

  it('reports an already running recovery and shows the server error when refused', async () => {
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    recoverMock.mockResolvedValueOnce({ jobId: 'job-r', created: false });
    renderPage();

    const fill = async () => {
      fireEvent.change(screen.getByLabelText(/Reason for recovery/), {
        target: { value: 'Checked' },
      });
      fireEvent.click(screen.getByRole('checkbox', { name: /I understand/ }));
      fireEvent.click(
        screen.getByRole('button', { name: /Confirm recover enrollment/ })
      );
    };
    await openForm(/Recover enrollment/);
    await fill();
    await waitFor(() =>
      expect(showSuccessMock).toHaveBeenCalledWith(
        'A recovery is already running on the original agent.'
      )
    );

    recoverMock.mockRejectedValueOnce({
      response: {
        data: {
          error: 'Another enrollment attempt has superseded the orphaned job',
        },
      },
    });
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    await openForm(/Recover enrollment/);
    await fill();
    await waitFor(() =>
      expect(showErrorMock).toHaveBeenCalledWith(
        'Another enrollment attempt has superseded the orphaned job'
      )
    );
  });

  it('hides both actions when the job is not orphaned or no job is linked', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [
        orphanRow({ jobStatus: 'running' }),
        orphanRow({
          id: 'b24bf631-19c7-4257-918f-e84e22d79b41',
          currentJobId: null,
        }),
      ],
    });
    renderPage();

    await screen.findAllByText('Installing');
    expect(
      screen.queryByRole('button', { name: /Verify installation/ })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Recover enrollment/ })
    ).not.toBeInTheDocument();
  });

  it('hides verification for terminal enrollments and recovery outside the recoverable states', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [orphanRow({ state: 'abandoned' })],
    });
    renderPage();
    // Finished enrollments are hidden until the operator asks for them.
    fireEvent.click(
      (await screen.findByRole('checkbox', { name: /^Show finished/ })).closest(
        'label'
      )
    );
    await screen.findAllByText('Abandoned');
    expect(
      screen.queryByRole('button', { name: /Verify installation/ })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Recover enrollment/ })
    ).not.toBeInTheDocument();
  });

  it('offers verification but not recovery for install failed rows', async () => {
    listEnrollmentsMock.mockResolvedValue({
      items: [orphanRow({ state: 'install_failed' })],
    });
    renderPage();
    expect(
      await screen.findByRole('button', { name: /Verify installation/ })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Recover enrollment/ })
    ).not.toBeInTheDocument();
  });

  it('hides the recovery actions from users without management access', async () => {
    canManageMock.mockReturnValue(false);
    listEnrollmentsMock.mockResolvedValue({ items: [orphanRow()] });
    renderPage();
    expect(
      await screen.findByText(/requires a workspace manager or owner/)
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Verify installation/ })
    ).not.toBeInTheDocument();
  });
});
