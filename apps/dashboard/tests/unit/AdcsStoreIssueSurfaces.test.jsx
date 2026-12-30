import { ChakraProvider } from '@chakra-ui/react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  AdcsStoreIssueAttemptsProvider,
  useAdcsStoreIssueAttemptStore,
} from '../../src/components/certops/AdcsStoreIssueAttempts.jsx';
import RenewalProfilesPanel from '../../src/components/certops/RenewalProfilesPanel.jsx';
import AdcsStep from '../../src/components/onboarding/certopsAdcsStep.jsx';
import { restoreWindowsIssueRequest } from '../../src/components/onboarding/certopsScope.js';

const { createJob, listAgents, listIssuers } = vi.hoisted(() => ({
  createJob: vi.fn(),
  listAgents: vi.fn(),
  listIssuers: vi.fn(),
}));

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

async function submitFrom(openLabel) {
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

  it('says that nothing is installed when the job stops', () => {
    guide({ jobStatus: 'failed' });
    expect(panel()).toHaveTextContent('The certificate is not installed');
    expect(panel()).toHaveTextContent('The job ended as Failed');
  });

  it('guides the approval while the job waits for one', () => {
    guide({ jobStatus: 'pending_approval' });
    expect(screen.getByTestId('approval-wait')).toBeInTheDocument();
    expect(screen.queryByTestId('adcs-store-issuance')).toBeNull();
    expect(screen.getByTestId('live-job')).toHaveTextContent('job-9');
  });
});
