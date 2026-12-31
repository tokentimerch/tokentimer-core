import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import ExecutorJobsPanel from '../../src/components/certops/ExecutorJobsPanel.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  useCertOpsJobsMock,
  useCertOpsCanManageMock,
  useCertOpsJobTimelineMock,
  useCertOpsAgentsMock,
  createJobMock,
  approveJobMock,
  rejectJobMock,
  getJobMock,
  getApprovalReviewMock,
  listCertificatesMock,
  listCertificateTargetsMock,
  listWorkspaceCertificateInstancesMock,
} = vi.hoisted(() => ({
  useCertOpsJobsMock: vi.fn(),
  useCertOpsCanManageMock: vi.fn(),
  useCertOpsJobTimelineMock: vi.fn(() => ({
    job: null,
    logEntries: [],
    evidence: [],
    loading: false,
    error: '',
  })),
  useCertOpsAgentsMock: vi.fn(() => ({
    enabled: true,
    agents: [],
    pagination: null,
    loading: false,
    error: '',
    refresh: vi.fn(),
  })),
  createJobMock: vi.fn(),
  approveJobMock: vi.fn(),
  rejectJobMock: vi.fn(),
  getJobMock: vi.fn(),
  getApprovalReviewMock: vi.fn(),
  listCertificatesMock: vi.fn(),
  listCertificateTargetsMock: vi.fn(),
  listWorkspaceCertificateInstancesMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1', selectWorkspace: vi.fn() }),
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: useCertOpsCanManageMock,
  useCertOpsEnabled: () => true,
  useCertOpsIsWorkspaceAdmin: () => false,
  useCertOpsWorkspaceKillSwitch: () => ({
    certOpsRequireApprovalAlways: false,
  }),
}));

vi.mock('../../src/components/certops/certopsJobsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsJobsApi.js'
  );
  return {
    ...actual,
    createJob: createJobMock,
    approveJob: approveJobMock,
    rejectJob: rejectJobMock,
    getJob: getJobMock,
    getApprovalReview: getApprovalReviewMock,
  };
});

vi.mock('../../src/components/certops/certopsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsApi.js'
  );
  return {
    ...actual,
    listCertificates: listCertificatesMock,
    listCertificateTargets: listCertificateTargetsMock,
    listWorkspaceCertificateInstances: listWorkspaceCertificateInstancesMock,
  };
});

vi.mock('../../src/components/certops/useCertOpsJobs.js', () => ({
  useCertOpsJobs: useCertOpsJobsMock,
  useCertOpsJobTimeline: useCertOpsJobTimelineMock,
}));

vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: useCertOpsAgentsMock,
}));

function renderPanel(props = {}, initialEntries = ['/']) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter initialEntries={initialEntries}>
          <ExecutorJobsPanel {...props} />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

it('opens the job from a deep link even outside the current page and filters', async () => {
  useCertOpsJobsMock.mockReturnValue(jobsState());
  renderPanel({}, ['/certops/jobs?job=linked-job&status=failed&offset=40']);
  await waitFor(() =>
    expect(useCertOpsJobTimelineMock).toHaveBeenCalledWith(
      'linked-job',
      expect.anything()
    )
  );
});

it('expands a linked job already on the page', async () => {
  useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()] }));
  renderPanel({}, ['/certops/jobs?job=job-1']);
  await waitFor(() =>
    expect(document.querySelector('[aria-expanded="true"]')).toBeTruthy()
  );
});

function jobsState(overrides = {}) {
  return {
    enabled: true,
    jobs: [],
    pagination: null,
    loading: false,
    error: '',
    refresh: vi.fn(),
    ...overrides,
  };
}

function job(overrides = {}) {
  return {
    id: 'job-1',
    operation: 'renew',
    status: 'succeeded',
    source: 'scheduler',
    createdAt: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

beforeEach(() => {
  useCertOpsJobsMock.mockReset();
  useCertOpsCanManageMock.mockReset();
  useCertOpsJobTimelineMock.mockClear();
  useCertOpsJobTimelineMock.mockReturnValue({
    job: null,
    logEntries: [],
    evidence: [],
    loading: false,
    error: '',
  });
  createJobMock.mockReset();
  approveJobMock.mockReset();
  rejectJobMock.mockReset();
  getJobMock.mockReset();
  getApprovalReviewMock.mockReset();
  getJobMock.mockResolvedValue({
    job: job({ workspaceId: 'ws-1', status: 'pending_approval' }),
  });
  listCertificatesMock.mockReset();
  listCertificatesMock.mockResolvedValue({ items: [] });
  listCertificateTargetsMock.mockReset();
  listCertificateTargetsMock.mockResolvedValue({ items: [] });
  listWorkspaceCertificateInstancesMock.mockReset();
  listWorkspaceCertificateInstancesMock.mockResolvedValue({ items: [] });
  useCertOpsCanManageMock.mockReturnValue(true);
  useCertOpsAgentsMock.mockReset();
  useCertOpsAgentsMock.mockReturnValue({
    enabled: true,
    agents: [],
    pagination: null,
    loading: false,
    error: '',
    refresh: vi.fn(),
  });
  useCertOpsJobsMock.mockReturnValue(jobsState());
});

describe('ExecutorJobsPanel manual job creation', () => {
  it('does not show the create button for a non-manager viewer', () => {
    useCertOpsCanManageMock.mockReturnValue(false);

    renderPanel();

    expect(
      screen.queryByRole('button', { name: 'Create manual job' })
    ).not.toBeInTheDocument();
  });

  it('disables creation with the reason stated while the workspace is paused', () => {
    renderPanel({ certOpsPaused: true });

    expect(
      screen.getByRole('button', { name: 'Create manual job' })
    ).toBeDisabled();
    expect(
      screen.getByText(/Certificate operations are paused for this workspace/)
    ).toBeInTheDocument();
  });

  it('opens the modal, submits it, and refreshes the job list', async () => {
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(jobsState({ refresh }));
    createJobMock.mockResolvedValue({
      job: { id: 'job-new', operation: 'noop', status: 'pending' },
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    expect(
      screen.getByRole('dialog', { name: /Create manual job/ })
    ).toBeInTheDocument();

    const createButton = screen.getByRole('button', { name: 'Create job' });
    expect(createButton).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Operation/), {
      target: { value: 'noop' },
    });
    expect(createButton).not.toBeDisabled();

    fireEvent.click(createButton);

    await waitFor(() => expect(createJobMock).toHaveBeenCalledTimes(1));
    expect(createJobMock).toHaveBeenCalledWith('ws-1', { operation: 'noop' });
    await waitFor(() => expect(refresh).toHaveBeenCalledTimes(1));
  });

  it('requires a subject ID once a subject type is chosen', () => {
    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Operation/), {
      target: { value: 'noop' },
    });
    const createButton = screen.getByRole('button', { name: 'Create job' });
    expect(createButton).not.toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    expect(createButton).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: 'cert-1' },
    });
    expect(createButton).not.toBeDisabled();
  });

  it('requires a subject pair for an operation that acts on an existing entity', () => {
    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Operation/), {
      target: { value: 'renew' },
    });

    expect(screen.getByRole('button', { name: 'Create job' })).toBeDisabled();
  });

  it('offers managed-certificate suggestions once that subject type is chosen', async () => {
    listCertificatesMock.mockResolvedValue({
      items: [
        { id: 'cert-uuid-1', commonName: 'example.com' },
        { id: 'cert-uuid-2', commonName: null },
      ],
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    expect(listCertificatesMock).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });

    await waitFor(() =>
      expect(listCertificatesMock).toHaveBeenCalledWith(
        'ws-1',
        expect.objectContaining({ limit: 100 })
      )
    );

    const subjectIdInput = await screen.findByLabelText(/^Subject ID/);
    await waitFor(() => expect(subjectIdInput).toHaveAttribute('list'));
    const datalist = document.getElementById(
      subjectIdInput.getAttribute('list')
    );
    expect(datalist.querySelectorAll('option')).toHaveLength(2);
  });

  it('switches the suggestion source when the subject type changes', async () => {
    listCertificatesMock.mockResolvedValue({
      items: [{ id: 'cert-uuid-1', commonName: 'example.com' }],
    });
    listCertificateTargetsMock.mockResolvedValue({
      items: [
        { id: 'target-uuid-1', name: 'prod-lb-01' },
        { id: 'target-uuid-2', name: null },
      ],
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    await waitFor(() => expect(listCertificatesMock).toHaveBeenCalledTimes(1));

    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'certificate_target' },
    });

    await waitFor(() =>
      expect(listCertificateTargetsMock).toHaveBeenCalledWith(
        'ws-1',
        expect.objectContaining({ limit: 100 })
      )
    );
    expect(listCertificatesMock).toHaveBeenCalledTimes(1);
  });

  it('offers certificate instance suggestions for that subject type', async () => {
    listWorkspaceCertificateInstancesMock.mockResolvedValue({
      items: [
        { id: 'instance-uuid-1', observedSubject: 'example.com' },
        { id: 'instance-uuid-2', observedSubject: null },
      ],
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'certificate_instance' },
    });

    await waitFor(() =>
      expect(listWorkspaceCertificateInstancesMock).toHaveBeenCalledWith(
        'ws-1',
        expect.objectContaining({ limit: 100 })
      )
    );
    const subjectIdInput = await screen.findByLabelText(/^Subject ID/);
    await waitFor(() => expect(subjectIdInput).toHaveAttribute('list'));
  });

  it('does not offer "token" as a subject type, since no job logic acts on it', () => {
    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));

    const optionValues = Array.from(
      screen.getByLabelText(/^Subject type/).options
    ).map(option => option.value);
    expect(optionValues).not.toContain('token');
    expect(optionValues).toEqual(
      expect.arrayContaining([
        'managed_certificate',
        'certificate_instance',
        'certificate_target',
        'domain',
        'endpoint',
        'external',
      ])
    );
  });

  it('falls back to a plain input for subject types with no suggestion source', async () => {
    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'domain' },
    });

    const subjectIdInput = await screen.findByLabelText(/^Subject ID/);
    expect(subjectIdInput).not.toHaveAttribute('list');
    expect(listCertificatesMock).not.toHaveBeenCalled();
    expect(listCertificateTargetsMock).not.toHaveBeenCalled();
    expect(listWorkspaceCertificateInstancesMock).not.toHaveBeenCalled();
  });

  it('keeps the modal open when creation fails so the manager can retry', async () => {
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(jobsState({ refresh }));
    createJobMock.mockRejectedValue({
      response: { status: 403, data: { code: 'INSUFFICIENT_ROLE' } },
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Operation/), {
      target: { value: 'noop' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));

    await waitFor(() => expect(createJobMock).toHaveBeenCalledTimes(1));
    expect(
      screen.getByRole('dialog', { name: /Create manual job/ })
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('sends requiresApproval when the checkbox is checked', async () => {
    createJobMock.mockResolvedValue({
      job: { id: 'job-new', operation: 'noop', status: 'pending_approval' },
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Create manual job' }));
    fireEvent.change(screen.getByLabelText(/^Operation/), {
      target: { value: 'noop' },
    });
    fireEvent.click(
      screen.getByText('Require approval before this job can run')
    );
    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));

    await waitFor(() =>
      expect(createJobMock).toHaveBeenCalledWith('ws-1', {
        operation: 'noop',
        requiresApproval: true,
      })
    );
  });
});

describe('ExecutorJobsPanel approvals', () => {
  const pendingJob = job({ status: 'pending_approval' });

  it('loads the full immutable scope when the Jobs list supplies its normal payload-free summary', async () => {
    const summary = job({
      operation: 'cleanup-from-store',
      status: 'pending_approval',
    });
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [summary] }));
    getJobMock.mockResolvedValue({
      job: {
        ...summary,
        workspaceId: 'ws-1',
        payload: {
          materialCleanup: {
            groupId: 'owned-group',
            materialVersionId: 'exact-reviewed-version',
            provider: 'vault-kv2',
            operation: 'soft-delete',
            materialStoreRef: 'approved-store',
            providerVersion: 1,
            profileRevision: 1,
            policyRevision: 2,
            scopeHash: 'exact-reviewed-scope',
            expiresAt: '2026-11-04T00:00:00Z',
          },
        },
      },
    });
    renderPanel();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    const dialog = within(
      await screen.findByRole('dialog', { name: /Approve job/ })
    );
    expect(
      await dialog.findByText('exact-reviewed-version')
    ).toBeInTheDocument();
    expect(dialog.getByText('exact-reviewed-scope')).toBeInTheDocument();
    expect(getJobMock).toHaveBeenCalledWith(
      'ws-1',
      'job-1',
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    );
    expect(dialog.getByRole('button', { name: 'Approve' })).toBeEnabled();
  });

  it.each([true, false])(
    'shows the automation origin and reserves approval for a different manager (creator %s)',
    isAutomationTokenCreator => {
      useCertOpsJobsMock.mockReturnValue(
        jobsState({
          jobs: [
            {
              ...pendingJob,
              requestedByUserId: null,
              requestedViaAutomationToken: true,
              isAutomationTokenCreator,
              soloConfirmationEligible: false,
            },
          ],
        })
      );
      renderPanel({ currentUserId: 42, soloConfirmation: true });
      expect(screen.getByText('Automation token request')).toBeInTheDocument();
      const approve = screen.getByRole('button', { name: 'Approve' });
      if (isAutomationTokenCreator) expect(approve).toBeDisabled();
      else expect(approve).toBeEnabled();
      expect(screen.getByRole('button', { name: 'Reject' })).toBeEnabled();
    }
  );

  it('shows the requester why approval needs a different person while leaving rejection available', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          {
            ...pendingJob,
            requestedByUserId: 42,
            requestedByConnectionId: 'assistant-one',
          },
        ],
      })
    );
    const { unmount } = renderPanel({ currentUserId: '42' });
    expect(
      screen.getByRole('button', { name: 'Approve', exact: true })
    ).toBeDisabled();
    expect(
      screen.getByRole('button', { name: 'Reject', exact: true })
    ).toBeEnabled();
    expect(
      screen.getByText(
        'A different workspace manager or admin must approve your request.'
      )
    ).toBeInTheDocument();
    unmount();
    renderPanel({ currentUserId: 43 });
    expect(
      screen.getByRole('button', { name: 'Approve', exact: true })
    ).toBeEnabled();
    expect(
      screen.queryByText(
        'A different workspace manager or admin must approve your request.'
      )
    ).not.toBeInTheDocument();
  });

  it('shows Approve/Reject only for a manager on a job pending approval', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [pendingJob] }));

    const { unmount } = renderPanel();
    expect(screen.getByRole('button', { name: 'Approve' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reject' })).toBeInTheDocument();
    unmount();

    useCertOpsCanManageMock.mockReturnValue(false);
    renderPanel();
    expect(
      screen.queryByRole('button', { name: 'Approve' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Reject' })
    ).not.toBeInTheDocument();
  });

  it('does not show Approve/Reject on a job not pending approval', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [job({ status: 'pending' })] })
    );

    renderPanel();

    expect(
      screen.queryByRole('button', { name: 'Approve' })
    ).not.toBeInTheDocument();
  });

  it('keeps approve and reject available while the workspace is paused', () => {
    // Deliberate: rejecting a queued job is what an operator needs during the
    // incident that caused the pause.
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [pendingJob] }));

    renderPanel({ certOpsPaused: true });

    expect(screen.getByRole('button', { name: 'Approve' })).not.toBeDisabled();
    expect(screen.getByRole('button', { name: 'Reject' })).not.toBeDisabled();
  });

  it('says that an approved job waits while the workspace is paused', async () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [pendingJob] }));

    renderPanel({ certOpsPaused: true });
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));

    const dialog = await screen.findByRole('dialog', { name: /Approve job/ });
    expect(dialog).toHaveTextContent('Once approved, this job waits.');
    expect(dialog).not.toHaveTextContent('next check-in');
  });

  it('labels an approved job as not executable while the workspace is paused', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [job({ status: 'approved' })] })
    );

    renderPanel({ certOpsPaused: true });

    expect(screen.getByText('Not executable while paused')).toBeInTheDocument();
  });

  it('approves a job through the confirm modal with an optional reason', async () => {
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [pendingJob], refresh })
    );
    approveJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog', { name: /Approve job/ });

    fireEvent.change(
      screen.getByPlaceholderText('e.g. confirmed with the domain owner'),
      { target: { value: 'confirmed with the owner' } }
    );
    fireEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));

    await waitFor(() => {
      expect(approveJobMock).toHaveBeenCalledWith('ws-1', 'job-1', {
        reason: 'confirmed with the owner',
      });
      expect(refresh).toHaveBeenCalledTimes(1);
    });
  });

  it('requires explicit, scoped confirmation before running the operator’s own held job', async () => {
    const soloReviewHash = 'a'.repeat(64);
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          {
            ...pendingJob,
            requestedByUserId: 42,
            soloConfirmationEligible: true,
          },
        ],
      })
    );
    getApprovalReviewMock.mockResolvedValue({
      soloReview: { canConfirm: true, reviewHash: soloReviewHash },
    });
    approveJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderPanel({ currentUserId: 42, jobApprovalMode: 'solo_confirmation' });

    fireEvent.click(screen.getByRole('button', { name: 'Confirm execution' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Confirm job execution/,
    });
    const confirm = within(dialog).getByRole('button', {
      name: 'Confirm execution',
    });
    const acknowledgement = await within(dialog).findByRole('checkbox', {
      name: 'I reviewed the exact job and authorize it to run.',
    });
    expect(confirm).toBeDisabled();
    expect(approveJobMock).not.toHaveBeenCalled();

    fireEvent.click(acknowledgement);
    fireEvent.click(confirm);

    await waitFor(() =>
      expect(approveJobMock).toHaveBeenCalledWith('ws-1', 'job-1', {
        reason: undefined,
        soloReviewHash,
      })
    );
  });

  it('keeps independent approval for jobs excluded by server eligibility in solo mode', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          {
            ...pendingJob,
            requestedByConnectionId: 'assistant',
            soloConfirmationEligible: false,
          },
          {
            ...pendingJob,
            id: 'machine-job',
            requestedByApiTokenId: 'token',
            soloConfirmationEligible: false,
          },
          {
            ...pendingJob,
            id: 'controller-job',
            source: 'controller_provisioning',
            requestedByUserId: 9,
            soloConfirmationEligible: false,
          },
        ],
      })
    );

    renderPanel({ jobApprovalMode: 'solo_confirmation' });

    const approvals = screen.getAllByRole('button', { name: 'Approve' });
    expect(approvals).toHaveLength(3);
    for (const approve of approvals) expect(approve).toBeEnabled();
    expect(
      screen.queryByRole('button', { name: 'Confirm execution' })
    ).not.toBeInTheDocument();
  });

  it('rejects a job through the confirm modal', async () => {
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [pendingJob], refresh })
    );
    rejectJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Reject' }));
    const dialog = await screen.findByRole('dialog', { name: /Reject job/ });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Reject' }));

    await waitFor(() => {
      expect(rejectJobMock).toHaveBeenCalledWith('ws-1', 'job-1', {
        reason: undefined,
      });
      expect(refresh).toHaveBeenCalledTimes(1);
    });
  });

  it('keeps the job listed and the modal open on a refused approval', async () => {
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [pendingJob], refresh })
    );
    approveJobMock.mockRejectedValue({
      response: {
        status: 403,
        data: { code: 'CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN' },
      },
    });

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));
    const dialog = await screen.findByRole('dialog', { name: /Approve job/ });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));

    await waitFor(() => expect(approveJobMock).toHaveBeenCalledTimes(1));
    expect(
      screen.getByRole('dialog', { name: /Approve job/ })
    ).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });

  it('shows the "Approved" indicator on a row for a job with approval attribution', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            status: 'succeeded',
            approvedByUserId: 9,
            approvedByDisplayName: 'Alice Admin',
            approvedAt: '2026-01-05T00:00:00.000Z',
          }),
        ],
      })
    );

    renderPanel();

    expect(
      screen.getByRole('option', { name: 'Approved (queued)' })
    ).toBeInTheDocument();
    expect(screen.getByText('Approved', { exact: true })).toBeInTheDocument();
  });

  it('does not show the "Approved" indicator on a row with no approval attribution', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()] }));

    renderPanel();

    expect(
      screen.getByRole('option', { name: 'Approved (queued)' })
    ).toBeInTheDocument();
    expect(screen.queryByText('Approved', { exact: true })).toBeNull();
  });
});

describe('ExecutorJobsPanel list states', () => {
  it('shows a loading state distinct from the empty state', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ loading: true }));

    renderPanel();

    expect(screen.getByText('Loading executor jobs...')).toBeInTheDocument();
    expect(
      screen.queryByText('No certificate jobs yet')
    ).not.toBeInTheDocument();
  });

  it('shows an empty state when there are no jobs', () => {
    renderPanel();

    expect(screen.getByText('No certificate jobs yet')).toBeInTheDocument();
  });

  it('shows an error message distinct from the loading and empty states', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ error: 'Could not load certificate operations jobs.' })
    );

    renderPanel();

    expect(
      screen.getByText('Could not load certificate operations jobs.')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('No certificate jobs yet')
    ).not.toBeInTheDocument();
  });

  it('expands a row to reveal its evidence timeline on click', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()] }));

    renderPanel();

    const row = screen.getByRole('button', { name: /Renew/i });
    expect(row).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(row);
    expect(row).toHaveAttribute('aria-expanded', 'true');
  });

  it('refetches an expanded row\'s evidence timeline when "Refresh" is clicked', () => {
    // Regression test: the top-level "Refresh" button used to only call the
    // job list's own refresh(), leaving an already-expanded row's
    // EvidenceTimeline (a separate hook instance/fetch) stale - a manager
    // watching a mid-renewal job never saw newer log/evidence entries land
    // without collapsing and re-expanding the row.
    const refresh = vi.fn();
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()], refresh }));

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: /Renew/i }));
    const firstCallCount = useCertOpsJobTimelineMock.mock.calls.length;
    const firstRefreshToken =
      useCertOpsJobTimelineMock.mock.calls[firstCallCount - 1][1];

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));

    expect(refresh).toHaveBeenCalledTimes(1);
    const lastCallCount = useCertOpsJobTimelineMock.mock.calls.length;
    const lastRefreshToken =
      useCertOpsJobTimelineMock.mock.calls[lastCallCount - 1][1];
    expect(lastRefreshToken).not.toBe(firstRefreshToken);
  });

  it('renders a page control, not a caption, when more jobs exist than are shown', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [job()],
        pagination: { limit: 20, offset: 0, total: 57 },
      })
    );

    renderPanel();

    // The caption this replaced told the operator rows existed without giving
    // them any way to reach them.
    expect(screen.queryByText('Showing 1 of 57 jobs')).not.toBeInTheDocument();
    expect(
      screen.getByRole('navigation', { name: 'jobs pagination' })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Next page of jobs' })
    ).toBeEnabled();
    expect(screen.getByText('Showing 1 to 20 of 57 jobs')).toBeInTheDocument();
  });

  it('keeps the page control but disables both arrows when one page holds everything', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [job()],
        pagination: { limit: 20, offset: 0, total: 1 },
      })
    );

    renderPanel();

    expect(
      screen.getByRole('button', { name: 'Next page of jobs' })
    ).toBeDisabled();
    expect(
      screen.getByRole('button', { name: 'Previous page of jobs' })
    ).toBeDisabled();
  });

  it('pages forward and back through the URL', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [job()],
        pagination: { limit: 20, offset: 0, total: 57 },
      })
    );

    renderPanel();

    fireEvent.click(screen.getByRole('button', { name: 'Next page of jobs' }));
    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ limit: 20, offset: 20 })
    );

    fireEvent.click(
      screen.getByRole('button', { name: 'Previous page of jobs' })
    );
    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ limit: 20, offset: 0 })
    );
  });

  it('resets the offset to the first page when a filter changes', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [job()],
        pagination: { limit: 20, offset: 40, total: 57 },
      })
    );

    renderPanel({}, ['/?status=failed&offset=40']);

    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 40, status: 'failed' })
    );

    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }));

    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 0, status: undefined })
    );
  });

  it('restores a filtered, paged view from the URL on load', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [job()],
        pagination: { limit: 50, offset: 50, total: 300 },
      })
    );

    renderPanel({}, ['/?status=failed&source=scheduler&limit=50&offset=50']);

    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({
        limit: 50,
        offset: 50,
        status: 'failed',
        source: 'scheduler',
      })
    );
    expect(screen.getByText(/Filtered by/)).toBeInTheDocument();
    expect(
      screen.getByText('Showing 51 to 100 of 300 jobs')
    ).toBeInTheDocument();
  });

  it.each([
    ['no CA revocation exists', {}, '/', false],
    [
      'a CA revocation exists on another page',
      { requested: [job({ operation: 'revoke-from-issuer' })] },
      '/',
      true,
    ],
    [
      'the list shows a CA revocation check',
      { listed: [job({ operation: 'verify-issuer-revocation' })] },
      '/',
      true,
    ],
    [
      'a link selects that operation',
      {},
      '/?operation=revoke-from-issuer',
      true,
    ],
  ])('when %s', (_case, { requested = [], listed = [] }, url, offered) => {
    useCertOpsJobsMock.mockImplementation(({ limit }) =>
      jobsState({ jobs: limit === 1 ? requested : listed })
    );
    renderPanel({}, [url]);
    const filter = screen.getByLabelText('Filter by job operation');
    expect(
      Boolean(
        within(filter).queryByRole('option', { name: 'Request CA revocation' })
      )
    ).toBe(offered);
    // The other operations stay available without any job.
    expect(within(filter).getByRole('option', { name: 'Renew' })).toBeTruthy();
  });

  it('forwards search and createdSince filters to the jobs query', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()] }));

    renderPanel({}, ['/?q=web-01&createdSince=7d&operation=renew']);

    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({
        q: 'web-01',
        createdSince: '7d',
        operation: 'renew',
      })
    );
    expect(screen.getByText(/Search: web-01/)).toBeInTheDocument();
  });

  it('distinguishes filtered empty results from an empty workspace', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [],
        pagination: { limit: 20, offset: 0, total: 0 },
      })
    );

    renderPanel({}, ['/?status=failed']);

    expect(screen.getByText('No jobs match these filters')).toBeInTheDocument();
    expect(
      screen.queryByText('No certificate jobs yet')
    ).not.toBeInTheDocument();
  });

  it('offers a way back instead of claiming the list is empty when the URL page is past the end', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [],
        pagination: { limit: 20, offset: 200, total: 3 },
      })
    );

    renderPanel({}, ['/?offset=200']);

    expect(
      screen.getByText('This page is past the end of the list')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('No certificate jobs yet')
    ).not.toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('button', { name: 'Back to the first page' })
    );
    expect(useCertOpsJobsMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 0 })
    );
  });

  it('names the certificate or trust anchor and the agent on the job row', () => {
    useCertOpsAgentsMock.mockReturnValue({
      enabled: true,
      agents: [
        {
          id: 'agent-row-1',
          agentId: 'candidate-tt-trustvfy-5100',
          hostname: 'tt-trustvfy',
        },
      ],
      pagination: null,
      loading: false,
      error: '',
      refresh: vi.fn(),
    });
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            operation: 'distribute-trust',
            assignedAgentId: 'agent-row-1',
            subjectType: 'trust_anchor',
            subjectId: 'anchor-1',
            subjectName: 'Corporate root',
          }),
        ],
      })
    );

    renderPanel();

    const line = screen.getByText('Corporate root').parentElement;
    expect(line).toHaveTextContent('Corporate root · Agent: tt-trustvfy');
    // The ids stay available on hover for support.
    expect(line).toHaveAttribute(
      'title',
      'Corporate root · Agent: tt-trustvfy (agent-row-1)'
    );
  });
});

describe('ExecutorJobsPanel manual-reconciliation visibility', () => {
  it('shows the "Needs reconciliation" badge for an orphaned_unknown_effect job', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({ jobs: [job({ status: 'orphaned_unknown_effect' })] })
    );

    renderPanel();

    // Status filter option and row badge share the same label.
    expect(
      screen
        .getAllByText('Needs reconciliation')
        .some(node => node.tagName === 'SPAN')
    ).toBe(true);
  });

  it('shows a verified outcome as reconciled and keeps the open one flagged', () => {
    const unknown = { status: 'orphaned_unknown_effect' };
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({ ...unknown, id: 'verified', needsOperatorReconciliation: false }),
          job({ ...unknown, id: 'open', needsOperatorReconciliation: true }),
        ],
      })
    );

    renderPanel();

    expect(screen.getAllByText('Reconciled')).toHaveLength(1);
    expect(
      screen
        .getAllByText('Needs reconciliation')
        .filter(node => node.tagName !== 'OPTION')
    ).toHaveLength(1);
    expect(screen.getAllByText('Needs review')).toHaveLength(1);
  });

  it('shows the advisory line for a job needing reconciliation with no errorMessage', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            status: 'orphaned_unknown_effect',
            needsOperatorReconciliation: true,
          }),
        ],
      })
    );

    renderPanel();

    expect(screen.getByText('Needs review')).toBeInTheDocument();
    expect(
      screen.queryByText(/could not be confirmed and need manual review/)
    ).not.toBeInTheDocument();
  });

  it('prefers a real errorMessage over the reconciliation advisory line', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            status: 'orphaned_unknown_effect',
            needsOperatorReconciliation: true,
            errorMessage: 'Lease expired after renew; side effects unknown',
          }),
        ],
      })
    );

    renderPanel();

    expect(screen.getByText('Needs review')).toBeInTheDocument();
    expect(
      screen.queryByText('Lease expired after renew; side effects unknown')
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/could not be confirmed and need manual review/)
    ).not.toBeInTheDocument();
  });

  it('shows no second line under the badge for a job that needs no reconciliation', () => {
    useCertOpsJobsMock.mockReturnValue(jobsState({ jobs: [job()] }));

    renderPanel();

    expect(
      screen.queryByText(/could not be confirmed and need manual review/)
    ).not.toBeInTheDocument();
  });

  it('shows pendingReason on a pending job that does not need reconciliation', () => {
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            status: 'pending',
            pendingReason: {
              code: 'operation_unsupported',
              message:
                'The assigned agent has declared support for issue, deploy, but not for distribute-trust.',
            },
          }),
        ],
      })
    );

    renderPanel();

    expect(screen.getByText('Agent cannot run this job')).toBeInTheDocument();
    expect(
      screen.queryByText(
        /declared support for issue, deploy, but not for distribute-trust/
      )
    ).not.toBeInTheDocument();
  });

  it('does not show errorMessage for a failed job that does not need reconciliation', () => {
    // Regression guard: errorMessage is common on ordinary failed/rejected
    // jobs too. The advisory VStack must stay scoped to jobs actually
    // flagged needsOperatorReconciliation, not to "has an errorMessage".
    useCertOpsJobsMock.mockReturnValue(
      jobsState({
        jobs: [
          job({
            status: 'failed',
            needsOperatorReconciliation: false,
            errorMessage: 'Deploy target rejected the certificate',
          }),
        ],
      })
    );

    renderPanel();

    expect(
      screen.queryByText('Deploy target rejected the certificate')
    ).not.toBeInTheDocument();
  });
});
