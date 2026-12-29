import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import EvidenceTimeline from '../../src/components/certops/EvidenceTimeline.jsx';
import { setTimelineOrder } from '../../src/components/certops/timelineOrderPreference.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  useCertOpsJobTimelineMock,
  useCertOpsAgentsMock,
  getCertificateMock,
  listTrustAnchorsMock,
  cancelJobMock,
  getJobProgressMock,
  showWarningMock,
} = vi.hoisted(() => ({
  useCertOpsJobTimelineMock: vi.fn(),
  useCertOpsAgentsMock: vi.fn(() => ({
    enabled: true,
    agents: [],
    pagination: null,
    loading: false,
    error: '',
    refresh: vi.fn(),
  })),
  getCertificateMock: vi.fn(),
  listTrustAnchorsMock: vi.fn(),
  cancelJobMock: vi.fn(),
  getJobProgressMock: vi.fn(),
  showWarningMock: vi.fn(),
}));

vi.mock('../../src/components/certops/useCertOpsJobs.js', () => ({
  useCertOpsJobTimeline: useCertOpsJobTimelineMock,
}));

vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: useCertOpsAgentsMock,
}));

vi.mock('../../src/components/certops/AgentShellConsole.jsx', () => ({
  default: () => <span>Console mounted</span>,
}));

vi.mock(
  '../../src/components/certops/certopsJobsApi.js',
  async importOriginal => ({
    ...(await importOriginal()),
    cancelJob: cancelJobMock,
    getJob: getJobProgressMock,
  })
);

vi.mock('../../src/utils/toast.js', async importOriginal => ({
  ...(await importOriginal()),
  showWarning: showWarningMock,
}));

vi.mock('../../src/components/certops/certopsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsApi.js'
  );
  return {
    ...actual,
    getCertificate: getCertificateMock,
  };
});

vi.mock('../../src/components/certops/certopsTrustAnchorsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsTrustAnchorsApi.js'
  );
  return {
    ...actual,
    listTrustAnchors: listTrustAnchorsMock,
  };
});

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1' }),
}));

// JobExecutionSummary gates agent / trust-anchor links on these hooks.
vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: () => true,
  useCertOpsCanManage: () => true,
}));

function renderWithProviders(ui) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>{ui}</MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

/** Metadata label for the approval timestamp (value is a separate date node). */
function approvedAtLabel(content) {
  return content === 'Approved';
}

function baseJob(overrides = {}) {
  return {
    id: 'job-1',
    operation: 'renew',
    status: 'succeeded',
    source: 'scheduler',
    subjectType: 'certificate',
    subjectId: 'cert-1',
    ...overrides,
  };
}

describe('EvidenceTimeline', () => {
  beforeEach(() => {
    window.localStorage.removeItem('tt_certops_timeline_order');
    useCertOpsJobTimelineMock.mockReset();
    useCertOpsAgentsMock.mockReset();
    getCertificateMock.mockReset();
    listTrustAnchorsMock.mockReset();
    cancelJobMock.mockReset();
    getJobProgressMock.mockReset();
    showWarningMock.mockReset();
    getCertificateMock.mockResolvedValue({
      certificate: { commonName: 'app.example.com' },
    });
    listTrustAnchorsMock.mockResolvedValue({ items: [] });
    useCertOpsAgentsMock.mockReturnValue({
      enabled: true,
      agents: [],
      pagination: null,
      loading: false,
      error: '',
      refresh: vi.fn(),
    });
  });

  it('distinguishes a queued renewal alert from recorded delivery results', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ status: 'failed' }),
      logEntries: [
        {
          id: 'alert-request-1',
          eventType: 'alert.requested',
          message: 'Alert requested.',
          createdAt: '2026-09-18T08:00:00Z',
        },
        {
          id: 'alert-queue-1',
          eventType: 'alert.queued',
          message: 'Eligible groups: Operations; channels: email.',
          createdAt: '2026-09-18T08:01:00Z',
        },
        {
          id: 'alert-receipt-1',
          eventType: 'alert.delivery',
          message: 'email: failed.',
          createdAt: '2026-09-18T08:02:00Z',
        },
      ],
      evidence: [],
      refresh: vi.fn(),
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(screen.getByText('Alert requested')).toBeInTheDocument();
    expect(screen.getByText('Alert queued')).toBeInTheDocument();
    expect(screen.getByText('Alert delivery attempt')).toBeInTheDocument();
    expect(screen.getByText('email: failed.')).toBeInTheDocument();
  });

  it('resumes the console after pickup without an operator refresh', async () => {
    vi.useFakeTimers();
    try {
      const queued = baseJob({
        status: 'approved',
        executorKind: 'agent',
        assignedAgentId: 'edge',
        attemptCount: 0,
      });
      const running = { ...queued, status: 'running', attemptCount: 1 };
      const refresh = vi.fn();
      const changed = vi.fn();
      const timeline = { job: queued, logEntries: [], evidence: [], refresh };
      useCertOpsJobTimelineMock.mockReturnValue(timeline);
      useCertOpsAgentsMock.mockReturnValue({
        agents: [{ id: 'edge', livenessState: 'live', lastSeenAt: null }],
        refresh: vi.fn(),
      });
      getJobProgressMock.mockResolvedValue({ job: running });
      const view = renderWithProviders(
        <EvidenceTimeline jobId='job-1' onJobChanged={changed} />
      );
      expect(screen.getByText('Contact unknown')).toBeInTheDocument();
      expect(screen.queryByText('Console mounted')).toBeNull();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(refresh).toHaveBeenCalledOnce();
      expect(changed).toHaveBeenCalledOnce();
      view.unmount();
      useCertOpsJobTimelineMock.mockReturnValue({ ...timeline, job: running });
      const active = renderWithProviders(<EvidenceTimeline jobId='job-1' />);
      expect(screen.getByText('Console mounted')).toBeInTheDocument();
      active.unmount();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(10000);
      });
      expect(getJobProgressMock).toHaveBeenCalledOnce();
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not overlap reads or refresh a job after leaving its workspace', async () => {
    vi.useFakeTimers();
    try {
      let resolve;
      getJobProgressMock.mockReturnValue(
        new Promise(done => {
          resolve = done;
        })
      );
      const refresh = vi.fn();
      useCertOpsJobTimelineMock.mockReturnValue({
        job: baseJob({
          status: 'pending',
          executorKind: 'agent',
          attemptCount: 0,
        }),
        logEntries: [],
        evidence: [],
        refresh,
      });
      const view = renderWithProviders(<EvidenceTimeline jobId='job-1' />);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(15000);
      });
      expect(getJobProgressMock).toHaveBeenCalledOnce();
      view.unmount();
      await act(async () => {
        resolve({ job: baseJob() });
      });
      expect(refresh).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('refreshes approval and agent contact without opening a stream before pickup', () => {
    const refresh = vi.fn();
    const refreshAgents = vi.fn();
    useCertOpsAgentsMock.mockReturnValue({
      agents: [
        {
          id: 'row',
          agentId: 'edge',
          livenessState: 'stale',
          lastSeenAt: '2026-09-18T08:12:00Z',
        },
      ],
      refresh: refreshAgents,
    });
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        status: 'pending_approval',
        executorKind: 'agent',
        assignedAgentId: 'edge',
        attemptCount: 0,
      }),
      logEntries: [],
      evidence: [],
      refresh,
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(screen.getByText('Waiting for approval')).toBeInTheDocument();
    expect(screen.getByText('Contact overdue')).toBeInTheDocument();
    expect(screen.queryByText('Console mounted')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }));
    expect(refresh).toHaveBeenCalledOnce();
    expect(refreshAgents).toHaveBeenCalledOnce();
  });

  it.each([
    [{}, 'Waiting for pickup'],
    [{ scheduledFor: '2099-01-01T00:00:00Z' }, 'Scheduled for pickup'],
    [{ attemptCount: 1 }, 'Console mounted'],
    [{ status: 'claimed' }, 'Console mounted'],
    [{ needsOperatorReconciliation: true }, 'Console mounted'],
    [{ executorKind: 'controller' }, 'Console mounted'],
  ])(
    'preserves output outside the initial agent queue (%j)',
    (override, expected) => {
      useCertOpsJobTimelineMock.mockReturnValue({
        job: baseJob({
          status: 'approved',
          executorKind: 'agent',
          attemptCount: 0,
          ...override,
        }),
        logEntries: [
          {
            id: 'entry',
            eventType: 'approval.granted',
            message: 'Decision received',
            createdAt: '2026-09-18T08:12:00Z',
          },
        ],
        evidence: [],
      });
      renderWithProviders(<EvidenceTimeline jobId='job-1' />);
      expect(screen.getByText(expected)).toBeInTheDocument();
      expect(screen.getByText('Decision received')).toBeInTheDocument();
    }
  );

  it('shows a loading spinner while the timeline is loading', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: null,
      logEntries: [],
      evidence: [],
      loading: true,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Loading...')).toBeInTheDocument();
  });

  it('shows frozen distribution destinations in a linked job even before execution has produced events', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        operation: 'noop',
        status: 'pending_approval',
        payload: {
          distributionRollout: {
            materialVersionId: 'frozen-material-version',
            materialStoreRef: 'customer-vault',
            providerVersion: 1,
            verificationOnly: true,
            bindings: [
              {
                bindingId: 'frozen-binding',
                agentId: 'approved-agent',
                profileRef: 'approved-profile',
                profileRevision: 2,
                authorizationRevision: 3,
                required: false,
                wave: 0,
                verificationPolicy: 'installed',
              },
            ],
          },
        },
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(
      screen.getByRole('region', { name: 'Immutable approval scope' })
    ).toBeInTheDocument();
    for (const value of [
      'frozen-material-version',
      'frozen-binding',
      'approved-agent',
      'approved-profile',
      'Verification only',
    ]) {
      expect(screen.getByText(value, { exact: true })).toBeInTheDocument();
    }
    expect(
      screen.getByText('No timeline events recorded yet.')
    ).toBeInTheDocument();
  });

  it('shows an error message distinct from loading/empty states', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: null,
      logEntries: [],
      evidence: [],
      loading: false,
      error: 'Could not load certificate operations job timeline.',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText('Could not load certificate operations job timeline.')
    ).toBeInTheDocument();
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('shows a not-found message when the job is missing (404 case)', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: null,
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText('Job not found or no longer available.')
    ).toBeInTheDocument();
  });

  it('shows an empty timeline message when the job has no events', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText('No timeline events recorded yet.')
    ).toBeInTheDocument();
  });

  it('persists order across jobs and keeps retry labels tied to chronological starts', () => {
    const job = baseJob();
    const logEntries = [
      {
        id: 'b',
        eventType: 'job.started',
        createdAt: '2026-01-02T00:00:00Z',
        message: 'Second start',
      },
      {
        id: 'a',
        eventType: 'job.started',
        createdAt: '2026-01-02T00:00:00Z',
        message: 'First start',
      },
      { id: 'unknown', eventType: 'job.created', message: 'Undated event' },
    ];
    const evidence = [
      {
        id: 'evidence',
        evidenceType: 'deployment.updated',
        observedAt: '2026-01-03T00:00:00Z',
        subjectId: 'Deployment evidence',
      },
    ];
    useCertOpsJobTimelineMock.mockReturnValue({
      job,
      logEntries,
      evidence,
      loading: false,
      error: '',
    });
    const visibleOrder = () =>
      screen
        .getAllByText(
          /^(?:Undated event|First start|Second start|Deployment evidence|Newly received event)$/
        )
        .map(node => node.textContent);
    const { unmount } = renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(
      screen.queryByRole('combobox', { name: 'Timeline order' })
    ).not.toBeInTheDocument();
    expect(visibleOrder()).toEqual([
      'Undated event',
      'First start',
      'Second start',
      'Deployment evidence',
    ]);
    const initialAttempt = screen.getByText('Attempt 2').closest('div');
    expect(initialAttempt.parentElement).toHaveTextContent('Second start');

    act(() => setTimelineOrder('newest-first'));
    expect(visibleOrder()).toEqual([
      'Deployment evidence',
      'Second start',
      'First start',
      'Undated event',
    ]);
    expect(
      screen.getByText('Attempt 2').closest('div').parentElement
    ).toHaveTextContent('Second start');
    unmount();

    useCertOpsJobTimelineMock.mockReturnValue({
      job: { ...job, id: 'job-2' },
      logEntries: [
        ...logEntries,
        {
          id: 'new',
          eventType: 'job.progress',
          createdAt: '2026-01-04T00:00:00Z',
          message: 'Newly received event',
        },
      ],
      evidence,
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-2' refreshToken={1} />);
    expect(visibleOrder()[0]).toBe('Newly received event');
    act(() => setTimelineOrder('oldest-first'));
    expect(visibleOrder().at(-1)).toBe('Newly received event');
    expect(window.localStorage.getItem('tt_certops_timeline_order')).toBeNull();
  });

  it('warns about uncertain host effects before and after cancelling a running job', async () => {
    const refresh = vi.fn();
    const onJobChanged = vi.fn();
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ status: 'running', canCancel: true }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
      refresh,
    });
    cancelJobMock.mockResolvedValue({
      jobId: 'job-1',
      status: 'orphaned_unknown_effect',
      needsOperatorReconciliation: true,
    });

    renderWithProviders(
      <EvidenceTimeline jobId='job-1' onJobChanged={onJobChanged} />
    );
    fireEvent.click(screen.getByRole('button', { name: 'Cancel job' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent(
      /job that changes the host may finish or leave changes/i
    );
    expect(cancelJobMock).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel job' }));
    await waitFor(() => expect(refresh).toHaveBeenCalledOnce());
    expect(cancelJobMock).toHaveBeenCalledWith('ws-1', 'job-1');
    expect(showWarningMock).toHaveBeenCalledWith(
      'Host verification required',
      expect.stringMatching(/verify the host before retrying/i)
    );
    expect(onJobChanged).toHaveBeenCalledOnce();
  });

  it('shows a job whose outcome was verified later as reconciled', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        status: 'orphaned_unknown_effect',
        needsOperatorReconciliation: false,
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(screen.getByText('Reconciled')).toBeInTheDocument();
    expect(screen.queryByText('Needs reconciliation')).not.toBeInTheDocument();
  });

  it('does not offer cancellation on a completed job', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(
      screen.queryByRole('button', { name: 'Cancel job' })
    ).not.toBeInTheDocument();
  });

  it('withholds controls while the hook still holds a previous job snapshot', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ status: 'pending', canCancel: true }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-2' />);
    expect(
      screen.queryByRole('button', { name: 'Cancel job' })
    ).not.toBeInTheDocument();
  });

  it('distinguishes a retained late report from the cancelled job outcome', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ status: 'cancelled', canCancel: false }),
      logEntries: [
        {
          id: 'cancelled',
          eventType: 'job.cancelled',
          createdAt: '2026-01-01T00:00:00Z',
        },
        {
          id: 'late',
          eventType: 'job.completed',
          status: 'succeeded',
          createdAt: '2026-01-02T00:00:00Z',
          metadata: { jobStatusTransitionIgnoredReason: 'terminal_regression' },
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });
    renderWithProviders(<EvidenceTimeline jobId='job-1' />);
    expect(screen.getByText('Job cancelled')).toBeInTheDocument();
    expect(screen.getByText('Late report').parentElement).toHaveTextContent(
      'Job completed'
    );
  });

  it('renders an unknown future evidence/event type as a safe fallback without a raw JSON dump or secret leak', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.some_future_event_type_v9',
          createdAt: '2026-01-01T00:00:00.000Z',
          message: 'Unrecognized event occurred',
          metadata: {
            apiKey: 'sk_live_should_never_render_1234567890',
            nested: { password: 'super-secret-password' },
          },
        },
      ],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'future.unknown_evidence_kind',
          observedAt: '2026-01-02T00:00:00.000Z',
          subjectType: 'certificate',
          subjectId: 'cert-1',
          metadata: {
            token: 'ttagent_should_never_render_abcdef',
            credential: { secret: 'do-not-leak-me' },
          },
        },
      ],
      loading: false,
      error: '',
    });

    // Must not throw for an unrecognized type.
    expect(() =>
      renderWithProviders(<EvidenceTimeline jobId='job-1' />)
    ).not.toThrow();

    // Falls back to the raw type string as a label (bounded fallback), not a crash or blank render.
    expect(
      screen.getAllByText('job.some_future_event_type_v9').length
    ).toBeGreaterThan(0);
    expect(
      screen.getAllByText('future.unknown_evidence_kind').length
    ).toBeGreaterThan(0);

    // Never dumps the raw metadata object (which would include the key names/JSON braces).
    expect(screen.queryByText(/apiKey/)).not.toBeInTheDocument();
    expect(screen.queryByText(/credential/)).not.toBeInTheDocument();
    expect(screen.queryByText(/\{.*apiKey.*\}/)).not.toBeInTheDocument();

    // Never leaks the actual secret values anywhere in the rendered output.
    expect(
      screen.queryByText(/sk_live_should_never_render/)
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/super-secret-password/)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/ttagent_should_never_render/)
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/do-not-leak-me/)).not.toBeInTheDocument();
  });

  it('renders merged log and evidence items in chronological order', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.completed',
          createdAt: '2026-01-03T00:00:00.000Z',
          message: 'Job finished',
        },
        {
          id: 'log-2',
          eventType: 'job.started',
          createdAt: '2026-01-01T00:00:00.000Z',
          message: 'Job kicked off',
        },
      ],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'validation.passed',
          observedAt: '2026-01-02T00:00:00.000Z',
          subjectType: 'certificate',
          subjectId: 'cert-1',
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    const matches = screen
      .getAllByText(/^(Job started|Validation passed|Job completed)$/)
      .map(node => node.textContent);
    const titles = matches.filter((text, index) => text !== matches[index - 1]);
    expect(titles).toEqual([
      'Job started',
      'Validation passed',
      'Job completed',
    ]);
  });

  it('renders distinguishable content for different event and evidence types', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.started',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
        {
          id: 'log-2',
          eventType: 'job.failed',
          createdAt: '2026-01-02T00:00:00.000Z',
        },
      ],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'validation.passed',
          observedAt: '2026-01-03T00:00:00.000Z',
        },
        {
          id: 'ev-2',
          evidenceType: 'validation.failed',
          observedAt: '2026-01-04T00:00:00.000Z',
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Job started')).toBeInTheDocument();
    expect(screen.getByText('Job failed')).toBeInTheDocument();
    expect(screen.getAllByText('Validation passed')).toHaveLength(1);
    expect(screen.getAllByText('Validation failed')).toHaveLength(1);
  });

  it('renders metadata.summary as the detail line for evidence without a subject', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'deployment.updated',
          observedAt: '2026-01-01T00:00:00.000Z',
          metadata: {
            summary: 'Certificate my-cert created in namespace tokentimer',
          },
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText('Certificate my-cert created in namespace tokentimer')
    ).toBeInTheDocument();
    expect(screen.queryByText('No subject recorded')).not.toBeInTheDocument();
  });

  it('synthesizes a detail line from metadata fields when summary is absent', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'deployment.updated',
          observedAt: '2026-01-01T00:00:00.000Z',
          metadata: {
            certificateName: 'my-cert',
            operation: 'created',
            namespace: 'tokentimer',
          },
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText('Certificate my-cert created in namespace tokentimer')
    ).toBeInTheDocument();
  });

  it('falls back to "No subject recorded" when evidence has neither summary nor subject', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'deployment.updated',
          observedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('No subject recorded')).toBeInTheDocument();
  });

  it('keeps the redaction explanation accessible from its badge without exposing removed values', async () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'evidence.attached',
          createdAt: '2026-01-01T00:00:00.000Z',
          metadata: { redactionApplied: true },
        },
        {
          id: 'log-2',
          eventType: 'job.started',
          createdAt: '2026-01-02T00:00:00.000Z',
          metadata: {},
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getAllByText('Redacted')).toHaveLength(1);
    fireEvent.pointerEnter(screen.getByText('Redacted'), {
      pointerType: 'mouse',
    });
    expect(await screen.findByRole('tooltip')).toHaveTextContent(
      'Sensitive values were removed before storage.'
    );
  });

  it('shows the redaction marker for the nested server-owned metadata shape', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'certificate.observed',
          observedAt: '2026-01-01T00:00:00.000Z',
          metadata: { redaction: { applied: true, count: 2 } },
        },
        {
          id: 'ev-2',
          evidenceType: 'certificate.observed',
          observedAt: '2026-01-02T00:00:00.000Z',
          metadata: {},
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getAllByText('Redacted')).toHaveLength(1);
  });

  it('shows the Claim ID chip when the API returns claimId (admin/owner viewer)', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ claimId: '22222222-2222-4222-8222-222222222222' }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText('Claim ID')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    expect(screen.getByText('Claim ID')).toBeInTheDocument();
    expect(
      screen.getByText('22222222-2222-4222-8222-222222222222')
    ).toBeInTheDocument();
  });

  it('hides the Claim ID chip when the API omits claimId (non-admin viewer)', () => {
    // The API omits `claimId` entirely for non-admin/owner workspace members;
    // this mirrors that redacted response shape rather than sending it and
    // hiding it client-side.
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    expect(screen.queryByText('Claim ID')).not.toBeInTheDocument();
  });

  it('shows "Approved by" with the display name and an "Approved" date line', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        approvedByUserId: 9,
        approvedByDisplayName: 'Alice Admin',
        approvedAt: '2026-01-05T00:00:00.000Z',
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    expect(screen.getByText('Approved by Alice Admin')).toBeInTheDocument();
    expect(screen.queryByText('9')).not.toBeInTheDocument();
    expect(screen.getByText(approvedAtLabel)).toBeInTheDocument();
  });

  it('falls back to the user id when no display name is available', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        approvedByUserId: 'user-42',
        approvedAt: '2026-01-05T00:00:00.000Z',
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    expect(screen.getByText('Approved by user-42')).toBeInTheDocument();
  });

  it('hides the "Approved by user" chip and date line when the job has no approval attribution', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText(/Approved by/)).not.toBeInTheDocument();
    expect(screen.queryByText(approvedAtLabel)).not.toBeInTheDocument();
  });

  it('renders friendly labels for approval.granted, approval.rejected, and approval.invalidated log entries', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'approval.granted',
          createdAt: '2026-01-01T00:00:00.000Z',
          createdByUserId: 'user-42',
        },
        {
          id: 'log-2',
          eventType: 'approval.rejected',
          createdAt: '2026-01-02T00:00:00.000Z',
          createdByUserId: 'user-99',
        },
        {
          id: 'log-3',
          eventType: 'approval.invalidated',
          createdAt: '2026-01-03T00:00:00.000Z',
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Approval granted')).toBeInTheDocument();
    expect(screen.getByText('Approval rejected')).toBeInTheDocument();
    expect(screen.getByText('Approval invalidated')).toBeInTheDocument();
  });

  it('shows a "Decided by" line with the approver\'s display name for an approval.granted entry', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'approval.granted',
          createdAt: '2026-01-01T00:00:00.000Z',
          createdByUserId: 9,
          createdByDisplayName: 'Alice Admin',
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Decided by Alice Admin')).toBeInTheDocument();
    expect(screen.queryByText('9')).not.toBeInTheDocument();
  });

  it('shows a "Decided by" line with the rejecter\'s display name for an approval.rejected entry', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'approval.rejected',
          createdAt: '2026-01-01T00:00:00.000Z',
          createdByUserId: 11,
          createdByDisplayName: 'Bob Reviewer',
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Decided by Bob Reviewer')).toBeInTheDocument();
    expect(screen.queryByText('11')).not.toBeInTheDocument();
  });

  it('does not show a "Decided by user" line for an approval.invalidated entry (system-detected, no human actor)', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'approval.invalidated',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText(/Decided by/)).not.toBeInTheDocument();
  });

  it('renders the failure reason for a failed job', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        status: 'failed',
        errorCode: 'CERTOPS_RENEW_TIMEOUT',
        errorMessage: 'Executor did not respond in time.',
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Failure reason')).toBeInTheDocument();
    expect(screen.getByText('CERTOPS_RENEW_TIMEOUT')).toBeInTheDocument();
    expect(
      screen.getByText('Executor did not respond in time.')
    ).toBeInTheDocument();
  });

  it('tells a viewer which job details are visible to managers', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        operation: 'cleanup-from-store',
        status: 'failed',
        errorCode: 'AGENT_RESULT_FAILED',
        errorMessage: null,
        payload: {},
        topologyRedacted: true,
      }),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.failed',
          status: 'failed',
          message: null,
          metadata: { topologyRedacted: true },
          createdAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'validation.failed',
          observedAt: '2026-01-01T00:00:00.000Z',
          metadata: { topologyRedacted: true },
        },
      ],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('AGENT_RESULT_FAILED')).toBeInTheDocument();
    expect(
      screen.getByText(
        'Server names, paths and agent messages are visible to workspace managers.'
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText('Details are visible to workspace managers.')
    ).toBeInTheDocument();
    expect(screen.queryByText('No subject recorded')).toBeNull();
    expect(screen.queryByText(/Refresh Jobs before approving/)).toBeNull();
    // Nothing was removed before storage, so the storage badge stays away.
    expect(screen.queryByText('Redacted')).toBeNull();
  });

  it('does not repeat the failure message on a job.failed log that says the same thing', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        status: 'failed',
        errorCode: 'CERTOPS_RENEW_TIMEOUT',
        errorMessage: 'Executor did not respond in time.',
      }),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.failed',
          message: 'Executor did not respond in time.',
          createdAt: '2026-01-02T00:00:00.000Z',
        },
      ],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getAllByText('Executor did not respond in time.')
    ).toHaveLength(1);
    expect(screen.getByText('Job failed')).toBeInTheDocument();
  });

  it('renders a waiting explanation once for a pending job', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        status: 'pending',
        pendingReason: {
          code: 'agent_offline',
          message:
            'The assigned agent is offline and cannot claim this job until it heartbeats again.',
        },
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Agent offline')).toBeInTheDocument();
    expect(
      screen.getByText(
        'The assigned agent is offline and cannot claim this job until it heartbeats again.'
      )
    ).toBeInTheDocument();
    expect(screen.queryByText('Failure reason')).not.toBeInTheDocument();
  });

  it('does not repeat the job title or Job details control in embedded mode', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        operation: 'distribute-trust',
        claimedByAgentId: 'agent-1',
        attemptCount: 1,
        maxAttempts: 3,
        createdAt: '2026-01-02T03:04:05.000Z',
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' embedded />);

    expect(screen.queryByText('Distribute trust')).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Job details' })
    ).not.toBeInTheDocument();
    expect(screen.getByTestId('job-execution-summary')).toBeInTheDocument();
    expect(screen.getByText('Source')).toBeInTheDocument();
    expect(screen.getByText('scheduler')).toBeInTheDocument();
  });

  it('links managed certificates and agents from the execution summary', async () => {
    const certId = '11111111-1111-4111-8111-111111111111';
    const agentId = '22222222-2222-4222-8222-222222222222';
    useCertOpsAgentsMock.mockReturnValue({
      enabled: true,
      agents: [
        {
          id: agentId,
          agentId: 'edge-1',
          name: 'edge-agent',
          hostname: 'edge-1',
        },
      ],
      pagination: null,
      loading: false,
      error: '',
      refresh: vi.fn(),
    });
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        subjectType: 'managed_certificate',
        subjectId: certId,
        claimedByAgentId: agentId,
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' embedded />);

    const certLink = await screen.findByRole('link', {
      name: 'app.example.com',
    });
    expect(certLink).toHaveAttribute(
      'href',
      `/certops/certificates?certificateId=${certId}&workspace=ws-1`
    );
    const agentLink = screen.getByRole('link', { name: 'edge-agent' });
    expect(agentLink).toHaveAttribute(
      'href',
      `/certops/agents?agentId=${agentId}&workspace=ws-1`
    );
  });

  it('does not link a missing trust anchor', async () => {
    const anchorId = '33333333-3333-4333-8333-333333333333';
    listTrustAnchorsMock.mockResolvedValue({ items: [] });
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        subjectType: 'trust_anchor',
        subjectId: anchorId,
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' embedded />);

    expect(await screen.findByText('Resource unavailable')).toBeInTheDocument();
    expect(
      screen.queryByRole('link', { name: /trust anchor/i })
    ).not.toBeInTheDocument();
  });

  it('does not render a failure reason block for a successful job', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText('Failure reason')).not.toBeInTheDocument();
  });

  it('renders a "View audit log" link pointing at /audit?q=<jobId>', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({ id: 'job-abc-123' }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-abc-123' />);

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    const link = screen.getByText('View audit log').closest('a');
    expect(link).toHaveAttribute('href', '/audit?q=job-abc-123');
  });

  it('keeps job and executor identifiers in a secondary metadata action', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        id: 'job-compact-123',
        claimId: 'claim-compact-123',
        claimedByAgentId: 'agent-compact-123',
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-compact-123' compact />);

    expect(screen.queryByText('Technical details')).not.toBeInTheDocument();
    expect(screen.queryByText('Job ID')).not.toBeInTheDocument();
    expect(screen.queryByText('Claim ID')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));

    expect(screen.getByText('Job ID')).toBeInTheDocument();
    expect(screen.getByText('Claim ID')).toBeInTheDocument();
    expect(screen.getByText('Claimed by agent')).toBeInTheDocument();
    expect(screen.getByText('View audit log')).toBeInTheDocument();
  });

  it('renders the close button with an accessible name when onClose is provided', () => {
    const onClose = vi.fn();
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' onClose={onClose} />);

    expect(
      screen.getByRole('button', { name: 'Close timeline' })
    ).toBeInTheDocument();
  });

  it('shows "Showing X of Y" indicators when log/evidence pagination reports more items', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.started',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      logPagination: { limit: 100, offset: 0, total: 240 },
      evidence: [
        {
          id: 'ev-1',
          evidenceType: 'validation.passed',
          observedAt: '2026-01-02T00:00:00.000Z',
        },
      ],
      evidencePagination: { limit: 100, offset: 0, total: 130 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText(/Showing 1 of 240 log entries/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Showing 1 of 130 evidence items/)
    ).toBeInTheDocument();
  });

  it('shows a "first N" indicator when a full page is returned without a total', () => {
    const logEntries = Array.from({ length: 100 }, (_, i) => ({
      id: `log-${i}`,
      eventType: 'job.started',
      createdAt: '2026-01-01T00:00:00.000Z',
    }));
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries,
      logPagination: { limit: 100, offset: 0 },
      evidence: [],
      evidencePagination: { limit: 100, offset: 0 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(
      screen.getByText(/Showing first 100 log entries/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/evidence items/)).not.toBeInTheDocument();
  });

  it('hides truncation indicators when everything fits in one page', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.started',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      logPagination: { limit: 100, offset: 0 },
      evidence: [],
      evidencePagination: { limit: 100, offset: 0 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText(/Showing/)).not.toBeInTheDocument();
  });

  it('shows exact "Attempt N" labels when the log list is not truncated', () => {
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        {
          id: 'log-1',
          eventType: 'job.started',
          createdAt: '2026-01-01T00:00:00.000Z',
        },
        {
          id: 'log-2',
          eventType: 'job.started',
          createdAt: '2026-01-02T00:00:00.000Z',
        },
        {
          id: 'log-3',
          eventType: 'job.started',
          createdAt: '2026-01-03T00:00:00.000Z',
        },
      ],
      logPagination: { limit: 100, offset: 0 },
      evidence: [],
      evidencePagination: { limit: 100, offset: 0 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Attempt 2')).toBeInTheDocument();
    expect(screen.getByText('Attempt 3')).toBeInTheDocument();
    expect(screen.queryByText('Later attempt')).not.toBeInTheDocument();
  });

  it('does not show absolute attempt numbers derived from a truncated log list', () => {
    // 100-entry full page (truncated: older entries missing). Two visible
    // job.started entries are really later attempts of unknown rank.
    const filler = Array.from({ length: 98 }, (_, i) => ({
      id: `log-filler-${i}`,
      eventType: 'job.progress',
      createdAt: `2026-01-05T00:00:${String(i % 60).padStart(2, '0')}.000Z`,
    }));
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        ...filler,
        {
          id: 'log-started-a',
          eventType: 'job.started',
          createdAt: '2026-01-06T00:00:00.000Z',
        },
        {
          id: 'log-started-b',
          eventType: 'job.started',
          createdAt: '2026-01-07T00:00:00.000Z',
        },
      ],
      logPagination: { limit: 100, offset: 0 },
      evidence: [],
      evidencePagination: { limit: 100, offset: 0 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.queryByText(/^Attempt \d+$/)).not.toBeInTheDocument();
    expect(screen.getByText('Later attempt')).toBeInTheDocument();
  });

  it('uses the executor-reported metadata.attempt counter even when truncated', () => {
    const filler = Array.from({ length: 98 }, (_, i) => ({
      id: `log-filler-${i}`,
      eventType: 'job.progress',
      createdAt: `2026-01-05T00:00:${String(i % 60).padStart(2, '0')}.000Z`,
    }));
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob(),
      logEntries: [
        ...filler,
        {
          id: 'log-started-a',
          eventType: 'job.started',
          createdAt: '2026-01-06T00:00:00.000Z',
          metadata: { attempt: 4 },
        },
        {
          id: 'log-started-b',
          eventType: 'job.started',
          createdAt: '2026-01-07T00:00:00.000Z',
          metadata: { attempt: 5 },
        },
      ],
      logPagination: { limit: 100, offset: 0 },
      evidence: [],
      evidencePagination: { limit: 100, offset: 0 },
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    expect(screen.getByText('Attempt 4')).toBeInTheDocument();
    expect(screen.getByText('Attempt 5')).toBeInTheDocument();
    expect(screen.queryByText('Later attempt')).not.toBeInTheDocument();
  });

  it('keeps agent hostname and id stacked in the Job details popover', () => {
    useCertOpsAgentsMock.mockReturnValue({
      enabled: true,
      agents: [
        {
          id: 'agent-row-1',
          agentId: 'candidate-DESKTOP-J85DKKR-153006',
          hostname: 'DESKTOP-J85DKKR',
        },
      ],
      pagination: null,
      loading: false,
      error: '',
      refresh: vi.fn(),
    });
    useCertOpsJobTimelineMock.mockReturnValue({
      job: baseJob({
        claimedByAgentId: 'agent-row-1',
        attemptCount: 1,
        maxAttempts: 3,
      }),
      logEntries: [],
      evidence: [],
      loading: false,
      error: '',
    });

    renderWithProviders(<EvidenceTimeline jobId='job-1' />);

    // Summary surfaces agent/attempt for scanning; claim label stays in popover.
    expect(screen.getByTestId('job-execution-summary')).toBeInTheDocument();
    expect(screen.getByText('DESKTOP-J85DKKR')).toBeInTheDocument();
    expect(screen.getByText('1 of 3')).toBeInTheDocument();
    expect(screen.queryByText('Claimed by agent')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
    expect(screen.getByText('Claimed by agent')).toBeInTheDocument();
    expect(screen.getByText('Job ID')).toBeInTheDocument();
    expect(screen.getAllByText('agent-row-1').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Attempt').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('1 of 3').length).toBeGreaterThanOrEqual(1);
  });
});
