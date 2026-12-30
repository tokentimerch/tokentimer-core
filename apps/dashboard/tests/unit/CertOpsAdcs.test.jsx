import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
  act,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import CertOpsAdcs from '../../src/pages/certops/CertOpsAdcs.jsx';
import AdcsIssuerWizard from '../../src/components/certops/AdcsIssuerWizard.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  canManageMock,
  listIssuersMock,
  listEnrollmentsMock,
  listAgentsMock,
  createIssuerMock,
  dispatchIssuerPreflightMock,
  discardIssuerMock,
  cancelEnrollmentMock,
  proposeEnrollmentRequestIdMock,
  confirmIssuerKeyMock,
  getJobMock,
  showSuccessMock,
  showErrorMock,
  outletMock,
} = vi.hoisted(() => ({
  canManageMock: vi.fn(),
  listIssuersMock: vi.fn(),
  listEnrollmentsMock: vi.fn(),
  listAgentsMock: vi.fn(),
  createIssuerMock: vi.fn(),
  dispatchIssuerPreflightMock: vi.fn(),
  discardIssuerMock: vi.fn(),
  cancelEnrollmentMock: vi.fn(),
  proposeEnrollmentRequestIdMock: vi.fn(),
  confirmIssuerKeyMock: vi.fn(),
  getJobMock: vi.fn(),
  showSuccessMock: vi.fn(),
  showErrorMock: vi.fn(),
  outletMock: vi.fn(),
}));

vi.mock('react-router', async importOriginal => ({
  ...(await importOriginal()),
  useOutletContext: outletMock,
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
  listAgents: listAgentsMock,
}));

vi.mock('../../src/components/certops/certopsJobsApi.js', () => ({
  getJob: getJobMock,
}));
// It reads the job on its own; onboardingJobActivity covers its content.
vi.mock('../../src/components/onboarding/JobActivity.jsx', () => ({
  default: ({ jobId, title }) => (
    <div data-testid='live-job'>
      {jobId}
      {title}
    </div>
  ),
}));

vi.mock('../../src/components/certops/certopsEnrollmentsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsEnrollmentsApi.js'
  );
  return {
    ...actual,
    listIssuers: listIssuersMock,
    listEnrollments: listEnrollmentsMock,
    listAgents: listAgentsMock,
    createIssuer: createIssuerMock,
    discardIssuer: discardIssuerMock,
    cancelEnrollment: cancelEnrollmentMock,
    dispatchIssuerPreflight: dispatchIssuerPreflightMock,
    proposeEnrollmentRequestId: proposeEnrollmentRequestIdMock,
    confirmIssuerKey: confirmIssuerKeyMock,
  };
});

const KEY = 'ab'.repeat(32);

/** The dialog keeps a passed check on screen until the operator continues. */
async function continueAfterCheck(timeout = 6000) {
  await screen.findByText(/CA and template checks passed/, {}, { timeout });
  expect(
    screen.queryByRole('button', { name: 'Use this certificate' })
  ).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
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

function issuer(overrides = {}) {
  return {
    id: 'issuer-1',
    kind: 'adcs',
    name: 'Issuing CA',
    currentVersion: 2,
    revalidationRequired: true,
    lastPreflight: {
      caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
      template: 'TokenTimerWebServer',
      templateCheck: { verdict: 'safe' },
      caCheck: { verdict: 'unsafe' },
      caCertificates: [
        {
          keySha256: KEY,
          thumbprintSha1: 'AABBCCDDEEFF00112233445566778899AABBCCDD',
        },
      ],
    },
    ...overrides,
  };
}

beforeEach(() => {
  outletMock.mockReset();
  canManageMock.mockReset();
  listIssuersMock.mockReset();
  listEnrollmentsMock.mockReset();
  listAgentsMock.mockReset();
  createIssuerMock.mockReset();
  dispatchIssuerPreflightMock.mockReset();
  getJobMock.mockReset().mockResolvedValue({ job: { status: 'running' } });
  discardIssuerMock.mockReset();
  cancelEnrollmentMock.mockReset().mockResolvedValue(undefined);
  proposeEnrollmentRequestIdMock.mockReset();
  showErrorMock.mockReset();
  confirmIssuerKeyMock.mockReset();
  confirmIssuerKeyMock.mockResolvedValue({});
  showSuccessMock.mockReset();
  listAgentsMock.mockResolvedValue({ items: [] });
  listIssuersMock.mockResolvedValue({ items: [] });
  listEnrollmentsMock.mockResolvedValue({ items: [] });
});

describe('CertOpsAdcs', () => {
  it('resumes an existing safe draft and confirms its exact checked pair without creating or rerunning', async () => {
    canManageMock.mockReturnValue(true);
    const candidate = issuer({
      currentVersion: 0,
      revalidationRequired: false,
      lastPreflightJobId: 'job-1',
      lastPreflight: {
        ...issuer().lastPreflight,
        caCheck: { verdict: 'safe' },
      },
    });
    listIssuersMock.mockResolvedValue({ items: [candidate] });
    renderPage();
    await screen.findByRole('button', { name: 'Collapse Issuing CA' });
    expect(
      screen.getAllByText(/ca01\.corp\.example\.com\\Corp Issuing CA 01/).length
    ).toBeGreaterThan(0);
    await screen.findByRole('button', {
      name: /Use this certificate abababababab/,
    });
    expect(createIssuerMock).not.toHaveBeenCalled();
    expect(dispatchIssuerPreflightMock).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole('button', { name: /Use this certificate abababababab/ })
    );
    expect(showErrorMock).not.toHaveBeenCalled();
    await waitFor(() =>
      expect(confirmIssuerKeyMock).toHaveBeenCalledWith('ws-1', 'issuer-1', {
        caKeySha256: KEY,
        caConfig: candidate.lastPreflight.caConfig,
        template: candidate.lastPreflight.template,
      })
    );
    expect(createIssuerMock).not.toHaveBeenCalled();
    expect(dispatchIssuerPreflightMock).not.toHaveBeenCalled();
  });

  it('does not expose raw, incomplete or unsafe drafts for confirmation', async () => {
    canManageMock.mockReturnValue(true);
    const safe = { ...issuer().lastPreflight, caCheck: { verdict: 'safe' } };
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          id: 'raw',
          name: 'Raw draft',
          currentVersion: 0,
          lastPreflight: null,
        }),
        issuer({
          id: 'no-job',
          name: 'Missing job',
          currentVersion: 0,
          lastPreflight: safe,
        }),
        issuer({
          id: 'no-pair',
          name: 'Missing pair',
          currentVersion: 0,
          lastPreflightJobId: 'job-1',
          lastPreflight: { ...safe, template: '' },
        }),
        issuer({
          id: 'no-key',
          name: 'Missing key',
          currentVersion: 0,
          lastPreflightJobId: 'job-2',
          lastPreflight: { ...safe, caCertificates: [{ keySha256: 'bad' }] },
        }),
        issuer({
          id: 'unsafe',
          name: 'Unsafe draft',
          currentVersion: 0,
          lastPreflightJobId: 'job-3',
        }),
      ],
    });
    renderPage();
    await screen.findByRole('checkbox', { name: /Show 1 unsafe issuer/ });
    for (const name of [
      'Raw draft',
      'Missing job',
      'Missing pair',
      'Missing key',
      'Unsafe draft',
    ])
      expect(
        screen.queryByRole('button', { name: `Expand ${name}` })
      ).not.toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('checkbox', { name: /Show 1 unsafe issuer/ })
    );
    fireEvent.click(
      await screen.findByRole('button', { name: 'Expand Unsafe draft' })
    );
    expect(
      screen.queryByRole('button', { name: /Use this certificate/ })
    ).not.toBeInTheDocument();
    expect(confirmIssuerKeyMock).not.toHaveBeenCalled();
  });

  it('shows the resumable draft but disables confirmation when operations are paused', async () => {
    canManageMock.mockReturnValue(true);
    outletMock.mockReturnValue({
      killSwitchResolved: true,
      certOpsPaused: true,
    });
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          currentVersion: 0,
          revalidationRequired: false,
          lastPreflightJobId: 'job-1',
          lastPreflight: {
            ...issuer().lastPreflight,
            caCheck: { verdict: 'safe' },
          },
        }),
      ],
    });
    renderPage();
    await screen.findByRole('button', { name: 'Collapse Issuing CA' });
    expect(
      await screen.findByRole('button', {
        name: /Use this certificate abababababab/,
      })
    ).toBeDisabled();
    expect(confirmIssuerKeyMock).not.toHaveBeenCalled();
  });
  it('shows the exact installed enrollment and its status together after Show finished', async () => {
    canManageMock.mockReturnValue(true);
    const id = 'a24bf631-19c7-4257-918f-e84e22d79b41';
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id, state: 'installed', requestId: 42 }],
    });
    renderPage();
    const checkbox = await screen.findByRole('checkbox', {
      name: /^Show finished/,
    });
    expect(
      screen.queryByText(id.slice(0, 8), { exact: true })
    ).not.toBeInTheDocument();
    fireEvent.click(checkbox.closest('label'));
    const marker = await screen.findByText(id.slice(0, 8), { exact: true });
    expect(marker.parentElement).toHaveTextContent('Installed');
    expect(checkbox).toBeChecked();
  });
  it('rejects a RequestId above the signed 32-bit CA range before calling the API', async () => {
    canManageMock.mockReturnValue(true);
    listEnrollmentsMock.mockResolvedValue({
      items: [{ id: 'enr-2', state: 'submission_uncertain', requestId: null }],
    });
    proposeEnrollmentRequestIdMock.mockResolvedValue({});
    renderPage();
    const input = await screen.findByLabelText(/RequestId for enr-2/);
    const submit = screen.getByRole('button', { name: /^Reconcile/ });
    for (const bad of ['2147483648', '4294967295']) {
      fireEvent.change(input, { target: { value: bad } });
      fireEvent.click(submit);
      await waitFor(() =>
        expect(showErrorMock).toHaveBeenCalledWith(
          'RequestId must be an integer from 1 to 2147483647.'
        )
      );
      showErrorMock.mockClear();
    }
    expect(proposeEnrollmentRequestIdMock).not.toHaveBeenCalled();
    fireEvent.change(input, { target: { value: '2147483647' } });
    fireEvent.click(submit);
    await waitFor(() =>
      expect(proposeEnrollmentRequestIdMock).toHaveBeenCalledTimes(1)
    );
    expect(showErrorMock).not.toHaveBeenCalled();
  });

  it('hides issuer management from a viewer', () => {
    canManageMock.mockReturnValue(false);

    renderPage();

    expect(
      screen.getByText(
        'AD CS issuer management requires a workspace manager or owner'
      )
    ).toBeInTheDocument();
    expect(listIssuersMock).not.toHaveBeenCalled();
  });

  it('shows approval, an uncertain RequestId, and a stale CA-key notice', async () => {
    canManageMock.mockReturnValue(true);
    listIssuersMock.mockResolvedValue({ items: [issuer()] });
    listEnrollmentsMock.mockResolvedValue({
      items: [
        {
          id: 'enr-1',
          state: 'pending_issuance',
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
          requestId: 42,
          caKeySha256: KEY,
          snapshotStale: true,
          issuerVersion: 1,
          issuerCurrentVersion: 2,
          revalidationRequired: true,
          lastErrorCode: 'ADCS_CA_KEY_CHANGED',
        },
        {
          id: 'enr-requested',
          state: 'requested',
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
          jobStatus: 'failed',
          jobErrorMessage: 'helper binary is not installed',
        },
        {
          id: 'enr-cancelled',
          state: 'cancelled',
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
        },
        {
          id: 'enr-2',
          state: 'submission_uncertain',
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
          requestId: null,
          caKeySha256: KEY,
          snapshotStale: false,
          revalidationRequired: false,
        },
      ],
    });

    renderPage();

    expect(await screen.findByText('Awaiting CA approval')).toBeInTheDocument();
    expect(screen.getByText(/RequestId\s+42/)).toBeInTheDocument();
    expect(
      screen.getByText(
        /^CA ca01\.corp\.example\.com\\Corp Issuing CA 01 · RequestId\s+42/
      )
    ).toBeInTheDocument();
    expect(screen.getAllByText(/key prefix abababababab/)).toHaveLength(2);
    expect(screen.getByText(/stays on issuer version 1/)).toBeInTheDocument();
    expect(screen.queryByText(/Cancel and re-enroll/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/CA key changed/).length).toBeGreaterThan(0);
    expect(screen.getByText('Submission uncertain')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /Reconcile/ })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Use this certificate/ })
    ).not.toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: /Abandon/ })).toHaveLength(1);
    // Not started and install-failed rows are visible by default.
    expect(
      screen.getByText(/Your CA may already have this request/)
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /Cancel enrollment/ })
    ).toBeInTheDocument();
    expect(
      screen.getByText(/helper binary is not installed/)
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('checkbox', {
        name: /Show not started or install failed \(1\)/,
      })
    );
    expect(
      screen.queryByText(/Your CA may already have this request/)
    ).not.toBeInTheDocument();
    expect(screen.queryByText('Cancelled')).not.toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('checkbox', { name: /Show finished \(1\)/ })
    );
    expect(screen.getByText('Cancelled')).toBeInTheDocument();
    expect(screen.queryByText(/MIIB/)).not.toBeInTheDocument();
  });

  const CA_MAY_HAVE_IT = [
    /Your CA may already have this request\. Check there before you cancel/,
    'Enrollment cancelled. Check on your CA that it did not issue a certificate for this request.',
  ];
  it.each([
    [
      'nothing was sent',
      { jobStatus: 'rejected', nothingSent: true },
      /The CA has not accepted this request/,
      'Enrollment cancelled.',
    ],
    [
      'an attempt failed',
      { jobStatus: 'failed', nothingSent: false },
      ...CA_MAY_HAVE_IT,
    ],
    [
      // The recovery is a new job that waits for the agent.
      'a recovery follows a lost attempt',
      { jobStatus: 'pending', nothingSent: false },
      ...CA_MAY_HAVE_IT,
    ],
    ['the server does not say', { jobStatus: 'failed' }, ...CA_MAY_HAVE_IT],
  ])('says what cancelling means when %s', async (_, attempt, notice, done) => {
    canManageMock.mockReturnValue(true);
    listEnrollmentsMock.mockResolvedValue({
      items: [
        {
          id: 'enrollment-7',
          state: 'requested',
          currentJobId: 'job-7',
          ...attempt,
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
        },
      ],
    });

    renderPage();

    expect(await screen.findByText(notice)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Cancel enrollment/ }));
    await waitFor(() => expect(showSuccessMock).toHaveBeenCalledWith(done));
    expect(cancelEnrollmentMock).toHaveBeenCalledExactlyOnceWith(
      'ws-1',
      'enrollment-7'
    );
  });

  it('offers key confirmation only after a safe preflight', async () => {
    canManageMock.mockReturnValue(true);
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          lastPreflight: {
            ...issuer().lastPreflight,
            caCheck: { verdict: 'safe' },
          },
        }),
      ],
    });

    renderPage();

    expect(
      await screen.findByRole('button', {
        name: /Use this certificate abababababab/,
      })
    ).toBeInTheDocument();
  });

  it('does not create an issuer until the CA check starts', async () => {
    canManageMock.mockReturnValue(true);
    createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-2' } });

    renderPage();
    await screen.findByText(/No enrollments yet/);
    fireEvent.click(screen.getByRole('button', { name: 'New issuer' }));
    fireEvent.change(screen.getByLabelText('Issuer name'), {
      target: { value: 'Corp CA' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));

    expect(createIssuerMock).not.toHaveBeenCalled();
    expect(discardIssuerMock).not.toHaveBeenCalled();
    expect(screen.getByLabelText('CA config')).toBeInTheDocument();
    expect(
      screen.getByText(/Template name, not the display name/)
    ).toBeInTheDocument();
    const panel = screen.getByRole('note', { name: 'Learn more' });
    expect(
      within(panel).getByRole('link', { name: 'Where the CA name comes from' })
    ).toHaveAttribute('href', expect.stringContaining('#ca-config'));
    expect(
      within(panel).getByRole('link', {
        name: 'Where the template name comes from',
      })
    ).toHaveAttribute('href', expect.stringContaining('#certificate-template'));
    expect(
      within(panel).getByRole('link', { name: 'How the agent allows this CA' })
    ).toHaveAttribute('href', expect.stringContaining('#enrollment-rules'));
    expect(screen.getAllByRole('note', { name: 'Learn more' })).toHaveLength(1);
  });

  it('discards the draft when the wizard closes before confirm', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-draft' } });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-1' } });
    discardIssuerMock.mockResolvedValue(undefined);

    renderPage();
    await screen.findByText(/No enrollments yet/);
    fireEvent.click(screen.getByRole('button', { name: 'New issuer' }));
    fireEvent.change(screen.getByLabelText('Issuer name'), {
      target: { value: 'Corp CA' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    fireEvent.change(screen.getByLabelText('Preflight agent'), {
      target: { value: 'agent-1' },
    });
    fireEvent.change(screen.getByLabelText('CA config'), {
      target: { value: 'ca01.example.com\\Corp CA' },
    });
    fireEvent.change(screen.getByLabelText('Template'), {
      target: { value: 'WebServer' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run check' }));
    await waitFor(() => expect(createIssuerMock).toHaveBeenCalled());
    const closeButtons = screen.getAllByRole('button', { name: 'Close' });
    fireEvent.click(
      closeButtons.find(button => button.textContent === 'Close')
    );
    await waitFor(() =>
      expect(discardIssuerMock).toHaveBeenCalledWith('ws-1', 'issuer-draft')
    );
  });

  it('hides an AD CS issuer that has no chosen certificate', async () => {
    canManageMock.mockReturnValue(true);
    listIssuersMock.mockResolvedValue({
      items: [issuer({ currentVersion: 0, name: 'Draft CA' }), issuer()],
    });

    renderPage();

    expect(await screen.findByText('Issuing CA')).toBeInTheDocument();
    expect(screen.queryByText('Draft CA')).not.toBeInTheDocument();
  });

  it('keeps asking for a preflight verdict after dispatch', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [
        { id: 'agent-1', name: 'member-1' },
        { id: 'win', name: 'Windows member', platform: 'win32' },
        { id: 'linux', name: 'Linux member', platform: 'linux' },
      ],
    });
    listIssuersMock.mockResolvedValue({ items: [issuer()] });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderPage();
    await screen.findByRole('button', { name: /Run check for Issuing CA/ });
    expect(
      screen.getByRole('option', { name: 'Windows member' })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('option', { name: 'Linux member' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByLabelText('CA config for Issuing CA')
    ).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Agent for Issuing CA'), {
      target: { value: 'agent-1' },
    });
    fireEvent.submit(
      screen
        .getByRole('button', { name: /Run check for Issuing CA/ })
        .closest('form')
    );

    await waitFor(() => expect(dispatchIssuerPreflightMock).toHaveBeenCalled());
    expect(dispatchIssuerPreflightMock).toHaveBeenCalledWith(
      'ws-1',
      'issuer-1',
      expect.objectContaining({
        agentId: 'agent-1',
        caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
        template: 'TokenTimerWebServer',
      })
    );
    expect(
      await screen.findByText(
        /Waiting for Issuing CA to report the preflight verdict/
      )
    ).toBeInTheDocument();
  });

  it('stops waiting when a later preflight supersedes the completed check', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    listIssuersMock.mockResolvedValue({
      items: [issuer({ lastPreflightJobId: 'job-later' })],
    });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-older' } });
    getJobMock.mockResolvedValue({ job: { status: 'succeeded' } });
    renderPage();
    await screen.findByRole('button', { name: /Run check for Issuing CA/ });
    fireEvent.change(screen.getByLabelText('Agent for Issuing CA'), {
      target: { value: 'agent-1' },
    });
    fireEvent.submit(
      screen
        .getByRole('button', { name: /Run check for Issuing CA/ })
        .closest('form')
    );
    expect(
      await screen.findByText(
        /verdict is not the current result/,
        {},
        { timeout: 6000 }
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Waiting for Issuing CA to report/)
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: /Run check for Issuing CA/ })
    ).toBeEnabled();
  }, 12000);

  it('does not offer a new CA or template on a confirmed issuer', async () => {
    canManageMock.mockReturnValue(true);
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          revalidationRequired: false,
          caConfig: 'ca01.corp.example.com\\Corp Issuing CA 01',
          template: 'TokenTimerWebServer',
        }),
      ],
    });

    renderPage();

    expect(
      await screen.findByText(/A different pair is a new issuer/)
    ).toBeInTheDocument();
    expect(
      screen.queryByLabelText('Agent for Issuing CA')
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    expect(screen.getByLabelText('Agent for Issuing CA')).toBeInTheDocument();
    expect(
      screen.queryByLabelText('CA config for Issuing CA')
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /Use this certificate/ })
    ).not.toBeInTheDocument();
  });

  it.each(['succeeded', 'failed', 'cancelled', 'running'])(
    'handles a %s check when a newer issuer verdict is retained',
    async status => {
      const intervals = vi.spyOn(globalThis, 'setInterval');
      try {
        canManageMock.mockReturnValue(true);
        listAgentsMock.mockResolvedValue({
          items: [{ id: 'agent-1', name: 'member-1' }],
        });
        listIssuersMock.mockResolvedValue({ items: [issuer()] });
        dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-1' } });
        getJobMock.mockResolvedValue({ job: { id: 'job-1', status } });

        const view = renderPage();
        await screen.findByLabelText('Agent for Issuing CA');
        fireEvent.change(screen.getByLabelText('Agent for Issuing CA'), {
          target: { value: 'agent-1' },
        });
        fireEvent.submit(
          screen
            .getByRole('button', { name: /Run check for Issuing CA/ })
            .closest('form')
        );
        await screen.findByText(
          /Waiting for Issuing CA to report the preflight verdict/
        );
        listIssuersMock.mockResolvedValue({
          items: [
            issuer({
              lastPreflightJobId: 'job-newer',
              lastPreflight: {
                ...issuer().lastPreflight,
                template: 'NewerTemplate',
              },
            }),
          ],
        });
        const tick = intervals.mock.calls.find(
          ([, delay]) => delay === 3000
        )[0];
        await act(async () => tick());

        expect(screen.getAllByText(/NewerTemplate/).length).toBeGreaterThan(0);
        const button = screen.getByRole('button', {
          name: /Run check for Issuing CA/,
        });
        if (status === 'running') {
          expect(button).toBeDisabled();
          expect(
            screen.getByText(/Waiting for Issuing CA/)
          ).toBeInTheDocument();
        } else {
          expect(button).not.toBeDisabled();
          expect(
            screen.queryByText(/Waiting for Issuing CA/)
          ).not.toBeInTheDocument();
          const callsAfterCompletion = getJobMock.mock.calls.length;
          await act(async () => tick());
          expect(getJobMock).toHaveBeenCalledTimes(callsAfterCompletion);
        }
        view.unmount();
      } finally {
        intervals.mockRestore();
      }
    }
  );

  it.each([false, true])(
    'gives the correct next step after pinning (setup guide: %s)',
    async setupGuide => {
      canManageMock.mockReturnValue(true);
      listAgentsMock.mockResolvedValue({
        items: [{ id: 'agent-1', name: 'member-1' }],
      });
      createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-new' } });
      dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-1' } });
      listIssuersMock.mockResolvedValue({
        items: [
          issuer({
            id: 'issuer-new',
            name: 'Corp CA',
            currentVersion: 0,
            lastPreflight: {
              ...issuer().lastPreflight,
              caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
              template: 'WebServer',
              caCheck: { verdict: 'safe' },
              templateCheck: { verdict: 'safe' },
            },
            lastPreflightJobId: 'job-1',
          }),
        ],
      });

      if (setupGuide) {
        render(
          <ChakraProvider>
            <DashboardThemeProvider>
              <AdcsIssuerWizard
                isOpen
                setupGuide
                workspaceId='ws-1'
                agents={[{ id: 'agent-1', name: 'member-1' }]}
                onClose={vi.fn()}
              />
            </DashboardThemeProvider>
          </ChakraProvider>
        );
      } else {
        renderPage();
        await screen.findByText(/No enrollments yet/);
        fireEvent.click(screen.getByRole('button', { name: 'New issuer' }));
      }
      fireEvent.change(screen.getByLabelText('Issuer name'), {
        target: { value: 'Corp CA' },
      });
      fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
      fireEvent.change(screen.getByLabelText('Preflight agent'), {
        target: { value: 'agent-1' },
      });
      fireEvent.change(screen.getByLabelText('CA config'), {
        target: { value: 'ca01.corp.example.com\\Corp Issuing CA' },
      });
      fireEvent.change(screen.getByLabelText('Template'), {
        target: { value: 'WebServer' },
      });
      fireEvent.click(screen.getByRole('button', { name: 'Run check' }));

      await continueAfterCheck();
      fireEvent.click(
        screen.getByRole('button', { name: 'Use this certificate' })
      );

      expect(confirmIssuerKeyMock).toHaveBeenCalledWith(
        'ws-1',
        'issuer-new',
        expect.objectContaining({ caKeySha256: KEY })
      );
      if (setupGuide) {
        expect(
          await screen.findByText(
            /Close this dialog to return to the setup guide/
          )
        ).toBeInTheDocument();
        expect(
          screen.queryByText(/shared list, above/)
        ).not.toBeInTheDocument();
        return;
      }
      expect(await screen.findByText(/New AD CS profile/)).toBeInTheDocument();
      expect(
        screen.getByText(/attach it to a certificate already in inventory/)
      ).toBeInTheDocument();
    }
  );

  it('loads the next page of issuers past the first 100', async () => {
    canManageMock.mockReturnValue(true);
    const firstPage = Array.from({ length: 100 }, (_, index) =>
      issuer({ id: `issuer-${index}`, name: `CA ${index}` })
    );
    listIssuersMock
      .mockResolvedValueOnce({ items: firstPage, pagination: { total: 101 } })
      .mockResolvedValueOnce({
        items: [issuer({ id: 'issuer-100', name: 'CA 100' })],
        pagination: { total: 101 },
      });

    renderPage();

    expect(
      await screen.findByText('Showing 100 of 101 issuers.')
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Load more issuers' }));

    await waitFor(() => {
      expect(listIssuersMock).toHaveBeenLastCalledWith('ws-1', {
        limit: 100,
        offset: 100,
        includeUnconfigured: true,
      });
    });
    expect(await screen.findByText('CA 100')).toBeInTheDocument();
    expect(
      screen.queryByText(/Showing \d+ of \d+ issuers/)
    ).not.toBeInTheDocument();
  });

  it('finishes Check again when the new preflight repeats the same safe verdict', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    const safe = {
      ...issuer().lastPreflight,
      caCheck: { verdict: 'safe' },
      templateCheck: { verdict: 'safe' },
    };
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          revalidationRequired: false,
          caConfig: safe.caConfig,
          template: safe.template,
          lastPreflight: safe,
          lastPreflightJobId: 'job-old',
        }),
      ],
      pagination: { total: 1 },
    });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-new' } });

    renderPage();
    await screen.findByRole('button', { name: 'Check again' });
    fireEvent.click(screen.getByRole('button', { name: 'Check again' }));
    fireEvent.change(screen.getByLabelText('Agent for Issuing CA'), {
      target: { value: 'agent-1' },
    });
    listIssuersMock.mockResolvedValue({
      items: [
        issuer({
          revalidationRequired: false,
          caConfig: safe.caConfig,
          template: safe.template,
          lastPreflight: safe,
          lastPreflightJobId: 'job-new',
        }),
      ],
      pagination: { total: 1 },
    });
    fireEvent.submit(
      screen
        .getByRole('button', { name: /Run check for Issuing CA/ })
        .closest('form')
    );
    expect(
      await screen.findByRole(
        'button',
        { name: /Use this certificate/ },
        { timeout: 6000 }
      )
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/has not reported a preflight verdict yet/)
    ).not.toBeInTheDocument();
  }, 12000);

  it('confirms the later CA pair when an older preflight finishes first', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-new' } });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-b' } });
    const older = issuer({
      id: 'issuer-new',
      name: 'Corp CA',
      currentVersion: 0,
      lastPreflightJobId: 'job-a',
      lastPreflight: {
        ...issuer().lastPreflight,
        caConfig: 'old.example.com\\Old CA',
        template: 'OldTemplate',
        caCheck: { verdict: 'safe' },
        templateCheck: { verdict: 'safe' },
      },
    });
    const newer = issuer({
      ...older,
      lastPreflightJobId: 'job-b',
      lastPreflight: {
        ...older.lastPreflight,
        caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
        template: 'WebServer',
      },
    });
    let phase = 'old';
    listIssuersMock.mockImplementation(() =>
      Promise.resolve({
        items: [phase === 'old' ? older : newer],
        pagination: { total: 1 },
      })
    );

    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'New issuer' }));
    fireEvent.change(screen.getByLabelText('Issuer name'), {
      target: { value: 'Corp CA' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    fireEvent.change(screen.getByLabelText('Preflight agent'), {
      target: { value: 'agent-1' },
    });
    fireEvent.change(screen.getByLabelText('CA config'), {
      target: { value: 'ca01.corp.example.com\\Corp Issuing CA' },
    });
    fireEvent.change(screen.getByLabelText('Template'), {
      target: { value: 'WebServer' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run check' }));
    await waitFor(() => expect(dispatchIssuerPreflightMock).toHaveBeenCalled());
    await new Promise(resolve => setTimeout(resolve, 3200));
    expect(
      screen.queryByRole('button', { name: /Use this certificate/ })
    ).not.toBeInTheDocument();
    phase = 'new';
    await continueAfterCheck();
    fireEvent.click(
      screen.getByRole('button', { name: /Use this certificate/ })
    );
    expect(confirmIssuerKeyMock).toHaveBeenCalledWith(
      'ws-1',
      'issuer-new',
      expect.objectContaining({
        caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
        template: 'WebServer',
      })
    );
  }, 15000);

  it('reads an issuer that sorts past the first page before confirming it', async () => {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-late' } });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-late' } });
    const filler = Array.from({ length: 100 }, (_, index) =>
      issuer({
        id: `other-${index}`,
        name: `Other ${index}`,
        currentVersion: 1,
      })
    );
    const late = issuer({
      id: 'issuer-late',
      name: 'Late CA',
      currentVersion: 0,
      lastPreflightJobId: 'job-late',
      lastPreflight: {
        ...issuer().lastPreflight,
        caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
        template: 'WebServer',
        caCheck: { verdict: 'safe' },
        templateCheck: { verdict: 'safe' },
      },
    });
    listIssuersMock.mockImplementation((_workspaceId, options = {}) => {
      if (options.offset >= 100) {
        return Promise.resolve({ items: [late], pagination: { total: 101 } });
      }
      return Promise.resolve({ items: filler, pagination: { total: 101 } });
    });

    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'New issuer' }));
    fireEvent.change(screen.getByLabelText('Issuer name'), {
      target: { value: 'Late CA' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    fireEvent.change(screen.getByLabelText('Preflight agent'), {
      target: { value: 'agent-1' },
    });
    fireEvent.change(screen.getByLabelText('CA config'), {
      target: { value: 'ca01.corp.example.com\\Corp Issuing CA' },
    });
    fireEvent.change(screen.getByLabelText('Template'), {
      target: { value: 'WebServer' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run check' }));
    await waitFor(
      () => {
        expect(listIssuersMock).toHaveBeenCalledWith(
          'ws-1',
          expect.objectContaining({
            limit: 100,
            offset: 100,
            includeUnconfigured: true,
          })
        );
      },
      { timeout: 6000 }
    );
    await continueAfterCheck();
    expect(
      screen.getByRole('button', { name: /Use this certificate/ })
    ).toBeInTheDocument();
  }, 15000);
  async function runCheck() {
    canManageMock.mockReturnValue(true);
    listAgentsMock.mockResolvedValue({
      items: [{ id: 'agent-1', name: 'member-1' }],
    });
    createIssuerMock.mockResolvedValue({ issuer: { id: 'issuer-new' } });
    dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-r' } });
    listIssuersMock.mockResolvedValue({
      items: [issuer({ id: 'issuer-new', currentVersion: 0 })],
      pagination: { total: 1 },
    });
    renderPage();
    fireEvent.click(await screen.findByRole('button', { name: 'New issuer' }));
    fireEvent.change(screen.getByLabelText('Issuer name'), {
      target: { value: 'Corp CA' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    fireEvent.change(screen.getByLabelText('Preflight agent'), {
      target: { value: 'agent-1' },
    });
    fireEvent.change(screen.getByLabelText('CA config'), {
      target: { value: 'ca01.corp.example.com\\Corp Issuing CA' },
    });
    fireEvent.change(screen.getByLabelText('Template'), {
      target: { value: 'WebServer' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run check' }));
    await waitFor(() => expect(dispatchIssuerPreflightMock).toHaveBeenCalled());
  }

  it('shows the check live in the dialog while the agent works', async () => {
    getJobMock.mockResolvedValue({ job: { status: 'running' } });
    await runCheck();
    const dialog = screen.getByRole('dialog');
    expect(await within(dialog).findByTestId('live-job')).toHaveTextContent(
      'job-rCA check activity'
    );
    expect(within(dialog).getByTestId('adcs-check-facts')).toHaveTextContent(
      'member-1'
    );
    // The form gives way to the check, and the button says what goes on.
    expect(within(dialog).queryByLabelText('CA config')).toBeNull();
    expect(
      within(dialog).getByRole('button', { name: /Checking the CA/ })
    ).toBeDisabled();
  }, 15000);

  it('drops the verdict of the previous check while a new one runs', async () => {
    const intervals = vi.spyOn(globalThis, 'setInterval');
    try {
      await runCheck();
      await screen.findByTestId('live-job');
      const tick = () =>
        intervals.mock.calls
          .filter(call => call[1] === 3000)
          .at(-1)[0]();
      listIssuersMock.mockResolvedValue({
        items: [
          issuer({
            id: 'issuer-new',
            currentVersion: 0,
            lastPreflightJobId: 'job-r',
            lastPreflight: {
              ...issuer().lastPreflight,
              caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
              template: 'WebServer',
            },
          }),
        ],
        pagination: { total: 1 },
      });
      await act(async () => tick());
      expect(screen.getByText(/CA check is unsafe/)).toBeInTheDocument();

      dispatchIssuerPreflightMock.mockResolvedValue({ job: { id: 'job-s' } });
      fireEvent.click(screen.getByRole('button', { name: 'Run check' }));
      await waitFor(() =>
        expect(screen.getByTestId('live-job')).toHaveTextContent('job-s')
      );
      expect(screen.queryByText(/CA check is unsafe/)).toBeNull();
      await act(async () => tick());
      expect(screen.queryByText(/CA check is unsafe/)).toBeNull();
    } finally {
      intervals.mockRestore();
    }
  }, 20000);

  it('starts the minute once an approver has let the check go', async () => {
    getJobMock.mockResolvedValue({ job: { status: 'pending_approval' } });
    const intervals = vi.spyOn(globalThis, 'setInterval');
    try {
      await runCheck();
      await screen.findByTestId('live-job');
      const ticks = async count => {
        for (let i = 0; i < count; i += 1) {
          // eslint-disable-next-line no-await-in-loop
          await act(async () =>
            intervals.mock.calls
              .filter(call => call[1] === 3000)
              .at(-1)[0]()
          );
        }
      };
      await ticks(30);
      getJobMock.mockResolvedValue({ job: { status: 'running' } });
      await ticks(19);
      expect(
        screen.getByRole('button', { name: /Checking the CA/ })
      ).toBeDisabled();
      expect(screen.queryByText(/has not reported a verdict/)).toBeNull();
      await ticks(1);
      expect(
        screen.getByText(/has not reported a verdict yet/)
      ).toBeInTheDocument();
    } finally {
      intervals.mockRestore();
    }
  }, 20000);

  it('gives the form back after a minute and still takes a later verdict', async () => {
    getJobMock.mockResolvedValue({ job: { status: 'running' } });
    const intervals = vi.spyOn(globalThis, 'setInterval');
    try {
      await runCheck();
      await screen.findByTestId('live-job');
      const tick = () =>
        intervals.mock.calls
          .filter(call => call[1] === 3000)
          .at(-1)[0]();
      for (let i = 0; i < 20; i += 1) {
        // eslint-disable-next-line no-await-in-loop
        await act(async () => tick());
      }
      expect(
        screen.getByText(/The agent has not reported a verdict yet/)
      ).toBeInTheDocument();
      expect(screen.getByLabelText('CA config')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Run check' })).toBeEnabled();

      listIssuersMock.mockResolvedValue({
        items: [
          issuer({
            id: 'issuer-new',
            currentVersion: 0,
            lastPreflightJobId: 'job-r',
            lastPreflight: {
              ...issuer().lastPreflight,
              caConfig: 'ca01.corp.example.com\\Corp Issuing CA',
              template: 'WebServer',
              caCheck: { verdict: 'safe' },
              templateCheck: { verdict: 'safe' },
            },
          }),
        ],
        pagination: { total: 1 },
      });
      await act(async () => tick());
      expect(
        screen.getByText(/CA and template checks passed/)
      ).toBeInTheDocument();
      expect(
        screen.queryByText(/has not reported a verdict/)
      ).not.toBeInTheDocument();
    } finally {
      intervals.mockRestore();
    }
  }, 20000);

  it('waits for a slow answer before it reads again', async () => {
    const intervals = vi.spyOn(globalThis, 'setInterval');
    try {
      await runCheck();
      await screen.findByTestId('live-job');
      const tick = () =>
        intervals.mock.calls
          .filter(call => call[1] === 3000)
          .at(-1)[0]();
      let answer;
      getJobMock.mockReset().mockReturnValue(
        new Promise(resolve => {
          answer = resolve;
        })
      );
      await act(async () => {
        tick();
      });
      await act(async () => {
        tick();
      });
      expect(getJobMock).toHaveBeenCalledTimes(1);
      await act(async () => answer({ job: { status: 'running' } }));
      await act(async () => tick());
      expect(getJobMock).toHaveBeenCalledTimes(2);
    } finally {
      intervals.mockRestore();
    }
  }, 20000);

  it('says why the agent refused a check instead of waiting for a verdict', async () => {
    getJobMock.mockResolvedValue({
      job: { status: 'rejected', errorCode: 'issuer_not_allowlisted' },
    });
    await runCheck();
    expect(
      await screen.findByText(
        /refused the check before it contacted the CA/,
        {},
        {
          timeout: 6000,
        }
      )
    ).toBeInTheDocument();
  }, 15000);

  it('keeps waiting for the verdict when the job cannot be read', async () => {
    getJobMock.mockRejectedValue(
      new Error('Request failed with status code 404')
    );
    await runCheck();
    await waitFor(() => expect(getJobMock).toHaveBeenCalled(), {
      timeout: 6000,
    });
    expect(
      screen.queryByText(/Could not refresh the preflight verdict/)
    ).not.toBeInTheDocument();
  }, 15000);
});
