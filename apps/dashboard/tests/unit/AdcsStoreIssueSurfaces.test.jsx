import { ChakraProvider } from '@chakra-ui/react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  AdcsStoreIssueAttemptsProvider,
  useAdcsStoreIssueAttemptStore,
} from '../../src/components/certops/AdcsStoreIssueAttempts.jsx';
import RenewalProfilesPanel from '../../src/components/certops/RenewalProfilesPanel.jsx';
import AdcsStep from '../../src/components/onboarding/certopsAdcsStep.jsx';
import { restoreWindowsIssueRequest } from '../../src/components/onboarding/certopsScope.js';

const { cancelEnrollment, createJob, listAgents, listIssuers } = vi.hoisted(
  () => ({
    cancelEnrollment: vi.fn(),
    createJob: vi.fn(),
    listAgents: vi.fn(),
    listIssuers: vi.fn(),
  })
);

// It reads the job on its own; onboardingJobActivity covers its content.
vi.mock('../../src/components/onboarding/JobActivity.jsx', () => ({
  default: ({ jobId }) => <div data-testid='live-job'>{jobId}</div>,
  JobTimelineList: () => null,
}));
vi.mock('../../src/components/certops/certopsJobsApi', async original => ({
  ...(await original()),
  createJob,
}));
vi.mock('../../src/components/certops/certopsAgentsApi', async original => ({
  ...(await original()),
  listAgents,
}));
vi.mock(
  '../../src/components/certops/certopsEnrollmentsApi',
  async original => ({
    ...(await original()),
    cancelEnrollment,
    listIssuers,
  })
);
vi.mock('../../src/components/certops/certopsApi.js', async original => ({
  ...(await original()),
  getWorkspaceCertOpsPauseState: async () => ({}),
}));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'workspace-1' }),
}));
vi.mock('../../src/components/certops/useCertOps.js', async original => ({
  ...(await original()),
  useCertOpsCanManage: () => true,
}));
vi.mock('../../src/components/certops/useCertOpsRenewals.js', () => ({
  useCertOpsRenewalProfiles: () => ({
    profiles: [],
    loading: false,
    refresh: () => {},
  }),
  useUpdateRenewalProfile: () => ({ errors: {}, savingIds: new Set() }),
}));
vi.mock('../../src/components/certops/RenewalProfileDetailsModal.jsx', () => ({
  default: () => null,
  namesForProfile: () => [],
  useBoundCertificates: () => ({ certificates: [] }),
}));

const issuer = {
  id: 'issuer-1',
  name: 'Corp CA',
  kind: 'adcs',
  currentVersion: 1,
  confirmed: true,
  safe: true,
};
const agent = {
  id: 'agent-1',
  name: 'Server',
  status: 'active',
  livenessState: 'live',
  platform: 'win32',
  declaredCapabilities: [
    'windows-store-only-adcs-v1',
    'adcs-enroll-v1',
    'evidence-claim-binding-v1',
  ],
};

function onboardingContext(agents = [agent], certops = {}) {
  const session = {
    intent: { goal: 'certops_adcs' },
    progress: {
      certops: {
        objective: 'adcs',
        infrastructure: 'windows',
        chosenIssuerId: issuer.id,
        chosenIssuerConfirmed: issuer.id,
        windowsDestination: 'store',
        ...certops,
      },
    },
  };
  return {
    workspaceId: 'workspace-1',
    docs: () => [],
    refresh: vi.fn().mockResolvedValue(undefined),
    session,
    controller: {
      update: vi.fn(mutate =>
        Promise.resolve(Object.assign(session, mutate(session)))
      ),
    },
    summary: {
      certops: {
        agents: { items: agents },
        adcs: { issuers: [issuer], profiles: 0 },
      },
    },
  };
}

function TestAccount({ children }) {
  const attempts = useAdcsStoreIssueAttemptStore('account-1');
  return (
    <AdcsStoreIssueAttemptsProvider attempts={attempts}>
      {children}
    </AdcsStoreIssueAttemptsProvider>
  );
}

function show(children) {
  return (
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <TestAccount>{children}</TestAccount>
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

beforeEach(() => {
  listAgents.mockReset().mockResolvedValue({ items: [agent] });
  listIssuers.mockReset().mockResolvedValue({ items: [issuer] });
  createJob
    .mockReset()
    .mockRejectedValueOnce(new Error('response lost'))
    .mockResolvedValueOnce({ job: { id: 'job-1' } });
});

const tryUnload = () =>
  window.dispatchEvent(new Event('beforeunload', { cancelable: true }));

async function fillAndSend(openLabel) {
  fireEvent.click(screen.getByRole('button', { name: openLabel }));
  const dialog = within(await screen.findByRole('dialog'));
  await dialog.findByRole('option', { name: agent.name });
  await dialog.findByRole('option', { name: issuer.name });
  fireEvent.change(dialog.getByLabelText('Confirmed AD CS issuer'), {
    target: { value: issuer.id },
  });
  fireEvent.change(dialog.getByLabelText('Windows agent'), {
    target: { value: agent.id },
  });
  fireEvent.change(dialog.getByLabelText('Certificate DNS name'), {
    target: { value: 'store.example.test' },
  });
  fireEvent.change(dialog.getByLabelText('Change ticket reference'), {
    target: { value: 'CHG-1' },
  });
  fireEvent.click(dialog.getByRole('button', { name: 'Issue certificate' }));
  return dialog;
}

async function submitFrom(openLabel) {
  const dialog = await fillAndSend(openLabel);
  await dialog.findByText(/outcome is unknown/i);
  fireEvent.click(dialog.getByRole('button', { name: 'Close for now' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(tryUnload()).toBe(false);
}

async function resumeFrom(label) {
  fireEvent.click(screen.getByRole('button', { name: label }));
  const dialog = within(await screen.findByRole('dialog'));
  await dialog.findByText(/outcome is unknown for store.example.test/i);
  expect(dialog.queryByLabelText('Certificate DNS name')).toBeNull();
  fireEvent.click(
    dialog.getByRole('button', { name: 'Retry original request' })
  );
  await dialog.findByText(/Issuance requested/);
  expect(tryUnload()).toBe(true);
  expect(createJob).toHaveBeenCalledTimes(2);
  expect(createJob.mock.calls[1][0]).toBe('workspace-1');
  expect(createJob.mock.calls[1][1]).toBe(createJob.mock.calls[0][1]);
}

it('resumes an unknown request after the Renewal profiles modal unmounts', async () => {
  render(show(<RenewalProfilesPanel />));
  await submitFrom('Issue from Microsoft CA');
  await resumeFrom('Resume Microsoft CA request');
});

it('resumes an unknown request in onboarding even after the agent disappears', async () => {
  const { rerender } = render(show(<AdcsStep ctx={onboardingContext()} />));
  await submitFrom('Issue into Windows store');
  listAgents.mockResolvedValue({ items: [] });
  rerender(show(<AdcsStep ctx={onboardingContext([])} />));
  await resumeFrom('Resume Windows store request');
});

it('shares the original request with the other surface in the same account', async () => {
  const { rerender } = render(show(<RenewalProfilesPanel />));
  await submitFrom('Issue from Microsoft CA');
  rerender(show(<AdcsStep ctx={onboardingContext([])} />));
  await resumeFrom('Resume Windows store request');
});

it('resumes the same AD CS request after the account provider and guide are remounted', async () => {
  const original = onboardingContext();
  const { unmount } = render(show(<AdcsStep ctx={original} />));
  await submitFrom('Issue into Windows store');
  const request = JSON.parse(
    JSON.stringify(original.session.progress.certops.adcsStoreRequest)
  );
  expect(restoreWindowsIssueRequest(request)).toEqual(
    createJob.mock.calls[0][1]
  );
  unmount();

  const resumed = onboardingContext([], { adcsStoreRequest: request });
  render(show(<AdcsStep ctx={resumed} />));
  fireEvent.click(
    screen.getByRole('button', { name: 'Resume Windows store request' })
  );
  const dialog = within(await screen.findByRole('dialog'));
  fireEvent.click(
    dialog.getByRole('button', { name: 'Retry original request' })
  );
  await dialog.findByText(/Issuance requested/);
  expect(createJob.mock.calls[1]).toEqual([
    'workspace-1',
    restoreWindowsIssueRequest(request),
    expect.anything(),
  ]);
  await waitFor(() =>
    expect(resumed.session.progress.certops).toMatchObject({
      storeIssueJobId: 'job-1',
      adcsStoreRequest: null,
    })
  );
});

it('keeps a late answer out of a journey that started in the meantime', async () => {
  let answer;
  createJob.mockReset().mockReturnValue(
    new Promise(resolve => {
      answer = resolve;
    })
  );
  const ctx = onboardingContext();
  render(show(<AdcsStep ctx={ctx} />));
  const dialog = await fillAndSend('Issue into Windows store');
  await waitFor(() => expect(createJob).toHaveBeenCalled());
  expect(ctx.session.progress.certops.adcsStoreRequest).toBeTruthy();

  // The guide starts again for the same server and issuer, in another tab.
  ctx.session.progress = onboardingContext().session.progress;
  answer({ job: { id: 'job-1' } });
  await dialog.findByText(/Issuance requested/);
  await waitFor(() => expect(ctx.controller.update).toHaveBeenCalledTimes(2));
  expect(ctx.session.progress).toEqual(onboardingContext().session.progress);
});

describe('the requested certificate in the setup guide', () => {
  const requested = {
    chosenAgentId: agent.id,
    chosenAgentConfirmed: agent.id,
    storeIssueJobId: 'job-9',
  };
  const guide = issuance => {
    const ctx = onboardingContext([agent], requested);
    ctx.summary.certops.adcs.storeIssuance = issuance && {
      jobId: 'job-9',
      agentId: agent.id,
      issuerId: issuer.id,
      requested: true,
      installed: false,
      ...issuance,
    };
    render(show(<AdcsStep ctx={ctx} />));
  };
  const panel = () => screen.getByTestId('adcs-store-issuance');

  it('can be requested as soon as an existing issuer is picked', () => {
    const picked = { ...requested, chosenIssuerConfirmed: undefined };
    delete picked.storeIssueJobId;
    render(show(<AdcsStep ctx={onboardingContext([agent], picked)} />));
    expect(
      screen.getByRole('button', { name: 'Issue into Windows store' })
    ).toBeEnabled();
  });

  it('shows its job live, even before the summary knows it', () => {
    guide(null);
    expect(panel()).toHaveTextContent('Issuance requested');
    expect(screen.getByTestId('adcs-real-enrollment')).toBeInTheDocument();
    expect(screen.getByTestId('live-job')).toHaveTextContent('job-9');
  });

  it('keeps the job and the link under the text once installed', () => {
    guide({ jobStatus: 'succeeded', installed: true });
    expect(panel()).toHaveTextContent('Installed in Windows store');
    // Real enrollment just worked, so nothing is left to turn on.
    expect(screen.queryByTestId('adcs-real-enrollment')).toBeNull();
    expect(screen.getByTestId('live-job')).toHaveTextContent('job-9');
    const link = screen.getByRole('link', { name: 'Open issuance job' });
    expect(panel()).not.toContainElement(link);
    expect(link).toHaveAttribute(
      'href',
      '/certops/jobs?workspace=workspace-1&job=job-9'
    );
  });

  it('does not call a succeeded job installed before the store is checked', () => {
    guide({ jobStatus: 'succeeded' });
    expect(panel()).toHaveTextContent('Issuance requested');
  });

  it('warns before a second request while the enrollment is still open', () => {
    // The CA answered, then a later job failed: the first one never says so.
    guide({
      jobStatus: 'awaiting_issuer',
      enrollmentState: 'install_failed',
      stalled: true,
    });
    expect(panel()).toHaveTextContent(
      'Check this request before you ask again'
    );
    expect(panel()).toHaveTextContent('Install failed');
    // The list shows these rows from the start: there is no box to tick.
    expect(panel()).toHaveTextContent('in the Enrollments list. Before you');
    expect(screen.getByRole('link', { name: 'Open Renewals' })).toHaveAttribute(
      'href',
      // Opens the AD CS issuers section, just above the enrollment list.
      `/certops/renewals?workspace=workspace-1&action=check-adcs-issuer&issuerId=${issuer.id}`
    );
    expect(screen.queryByRole('button', { name: 'Request again' })).toBeNull();
  });

  it('says that the server tries again on its own', () => {
    guide({ jobStatus: 'failed', enrollmentState: 'submitting' });
    expect(panel()).toHaveTextContent('TokenTimer will try again');
    expect(screen.queryByRole('button', { name: 'Request again' })).toBeNull();
    expect(screen.queryByRole('link', { name: 'Open Renewals' })).toBeNull();
  });

  it('says that the CA has to issue the certificate', () => {
    guide({
      jobStatus: 'awaiting_issuer',
      enrollmentState: 'pending_issuance',
    });
    expect(panel()).toHaveTextContent('Waiting for your CA');
    expect(screen.queryByRole('button', { name: 'Request again' })).toBeNull();
  });

  it('shows how to turn on real enrollment before the request', () => {
    guide({ jobStatus: 'pending' });
    const box = screen.getByTestId('adcs-real-enrollment');
    expect(
      box.compareDocumentPosition(panel()) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it.each([
    ['the first job', { jobStatus: 'pending_approval' }],
    [
      'the installation after the CA answered',
      {
        jobStatus: 'awaiting_issuer',
        enrollmentState: 'pending_issuance',
        awaitingApproval: true,
      },
    ],
    [
      'another attempt',
      {
        jobStatus: 'failed',
        enrollmentState: 'submitting',
        awaitingApproval: true,
      },
    ],
  ])('guides the approval while %s waits for one', (_, issuance) => {
    guide(issuance);
    expect(screen.getByTestId('approval-wait')).toBeInTheDocument();
    expect(screen.queryByTestId('adcs-store-issuance')).toBeNull();
    expect(screen.getByTestId('live-job')).toHaveTextContent('job-9');
  });

  it('keeps the outcome of a closed request while its cleanup waits', () => {
    guide({
      jobStatus: 'awaiting_issuer',
      enrollmentState: 'expired',
      awaitingApproval: true,
    });
    expect(screen.queryByTestId('approval-wait')).toBeNull();
    expect(panel()).toHaveTextContent('The certificate is not installed');
  });
});

describe('asking for the certificate again', () => {
  const stopped = {
    jobId: 'job-9',
    agentId: agent.id,
    issuerId: issuer.id,
    enrollmentId: 'enrollment-9',
    requested: true,
    installed: false,
  };
  const denied = {
    ...stopped,
    jobStatus: 'failed',
    enrollmentState: 'denied',
    neverSubmitted: false,
  };
  const unsent = {
    ...stopped,
    jobStatus: 'rejected',
    enrollmentState: 'requested',
    neverSubmitted: true,
  };

  // Redraws after each save, as the page does.
  function Guide({ ctx }) {
    const [, redraw] = useState(0);
    const update = async mutate => {
      await ctx.save(mutate);
      redraw(n => n + 1);
    };
    return <AdcsStep ctx={{ ...ctx, controller: { update } }} />;
  }
  const guide = (issuance, { existing = true, certops = {} } = {}) => {
    const ctx = onboardingContext([agent], {
      chosenAgentId: agent.id,
      chosenAgentConfirmed: agent.id,
      storeIssueJobId: 'job-9',
      ...certops,
    });
    ctx.summary.certops.adcs = {
      issuers: [{ ...issuer, existedBeforeSession: existing }],
      profiles: 0,
      storeIssuance: issuance,
    };
    ctx.save = vi.fn(async mutate => {
      ctx.session = { ...ctx.session, ...mutate(ctx.session) };
    });
    const { rerender } = render(show(<Guide key='first' ctx={ctx} />));
    ctx.leave = () => rerender(show(<Guide key='second' ctx={ctx} />));
    return ctx;
  };
  const again = () =>
    fireEvent.click(screen.getByRole('button', { name: 'Request again' }));
  const saved = ctx => ctx.session.progress.certops;

  beforeEach(() => {
    cancelEnrollment.mockReset().mockResolvedValue({});
    createJob.mockReset().mockResolvedValue({ job: { id: 'job-10' } });
  });

  it.each([
    ['chosen', true],
    ['created', false],
  ])('keeps saying that the issuer was %s', (word, existing) => {
    guide(denied, { existing });
    expect(
      screen.getByText(`Issuer ${word} and CA certificate pinned`)
    ).toBeInTheDocument();
  });

  it('opens a new request once the CA has denied the first one', async () => {
    const ctx = guide(denied);
    expect(screen.getByTestId('adcs-store-issuance')).toHaveTextContent(
      'The request is closed (Denied)'
    );
    expect(screen.getByTestId('adcs-store-issuance')).toHaveTextContent(
      'Read what happened below and fix the cause. Then request again.'
    );
    again();
    await screen.findByRole('dialog');
    // Closed already: nothing to cancel on the server.
    expect(cancelEnrollment).not.toHaveBeenCalled();
    expect(saved(ctx)).toMatchObject({
      storeIssueJobId: null,
      chosenIssuerId: issuer.id,
      windowsJobHistory: [
        {
          destination: 'store',
          agentId: agent.id,
          issuerId: issuer.id,
          storeIssueJobId: 'job-9',
        },
      ],
    });
  });

  it('says to check the CA when a closed request may have reached it', () => {
    guide({ ...denied, enrollmentState: 'abandoned' });
    expect(screen.getByTestId('adcs-store-issuance')).toHaveTextContent(
      'If the request reached your CA, check there that it did not issue a certificate. Then request again.'
    );
  });

  it('sends a request of its own, even if the first dialog was never closed', async () => {
    const ctx = guide(denied, { certops: { storeIssueJobId: undefined } });
    createJob.mockResolvedValueOnce({ job: { id: 'job-9' } });
    await fillAndSend('Issue into Windows store');
    await waitFor(() => expect(saved(ctx).storeIssueJobId).toBe('job-9'));
    // Leaving the page keeps the accepted request in memory; coming back shows
    // the row, since the dialog is not open any more.
    ctx.leave();
    again();
    await screen.findByRole('dialog');
    expect(screen.queryByText(/Issuance requested/)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await fillAndSend('Issue into Windows store');
    await waitFor(() => expect(saved(ctx).storeIssueJobId).toBe('job-10'));
    const keys = createJob.mock.calls.map(call => call[1].idempotencyKey);
    expect(new Set(keys).size).toBe(2);
  });

  it('cancels a request that never left before it asks again', async () => {
    const ctx = guide(unsent);
    expect(screen.getByTestId('adcs-store-issuance')).toHaveTextContent(
      'The request was not approved'
    );
    let savedFirst = false;
    cancelEnrollment.mockImplementation(async () => {
      savedFirst = ctx.save.mock.calls.length > 0;
    });
    again();
    await screen.findByRole('dialog');
    expect(cancelEnrollment).toHaveBeenCalledExactlyOnceWith(
      'workspace-1',
      'enrollment-9'
    );
    expect(savedFirst).toBe(false);
    expect(saved(ctx).storeIssueJobId).toBeNull();
  });

  it('names the dry run when the agent refused for that reason', () => {
    guide({ ...unsent, jobStatus: 'blocked' });
    expect(screen.getByTestId('adcs-store-issuance')).toHaveTextContent(
      'The agent is still in dry run'
    );
  });

  it('keeps the first request when the server refuses to cancel it', async () => {
    const ctx = guide(unsent);
    cancelEnrollment.mockRejectedValue({
      response: {
        data: { error: 'an attempt is still running on the agent' },
      },
    });
    again();
    expect(
      await screen.findByTestId('adcs-store-again-error')
    ).toHaveTextContent('an attempt is still running on the agent');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(ctx.save).not.toHaveBeenCalled();
    expect(saved(ctx).storeIssueJobId).toBe('job-9');
    // Read again, so the row shows what the server knows now.
    expect(ctx.refresh).toHaveBeenCalled();
  });

  it('can finish after a save that failed once the request was cancelled', async () => {
    const ctx = guide(unsent);
    ctx.save.mockRejectedValueOnce(new Error('Could not save'));
    ctx.refresh.mockImplementation(async () => {
      ctx.summary.certops.adcs.storeIssuance = {
        ...unsent,
        enrollmentState: 'cancelled',
        neverSubmitted: false,
      };
    });
    again();
    expect(
      await screen.findByTestId('adcs-store-again-error')
    ).toHaveTextContent('Could not save');
    again();
    await screen.findByRole('dialog');
    expect(cancelEnrollment).toHaveBeenCalledTimes(1);
    expect(saved(ctx).storeIssueJobId).toBeNull();
  });

  it.each([
    ['picked by the operator', true],
    ['made in this guide', false],
  ])('lets the issuer change when it was %s', async (_, existing) => {
    const ctx = guide(denied, { existing });
    again();
    await screen.findByRole('dialog');
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(saved(ctx).chosenIssuerId ?? null).toBe(existing ? issuer.id : null);
    if (!existing) return;
    fireEvent.click(
      await screen.findByRole('checkbox', {
        name: /My Microsoft CA issuer is already set up/,
        hidden: true,
      })
    );
    await waitFor(() =>
      expect(saved(ctx)).not.toHaveProperty('chosenIssuerId')
    );
    expect(screen.queryByTestId('adcs-choice-error')).toBeNull();
  });
});
