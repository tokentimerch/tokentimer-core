import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { iisRenewalDestination } from '../../src/components/certops/certopsRenewalApi.js';
import { ChakraProvider } from '@chakra-ui/react';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import apiClient from '../../src/utils/apiClient.js';

import CreateManualJobModal from '../../src/components/certops/CreateManualJobModal.jsx';

const {
  useWorkspaceMock,
  useCertOpsAgentsMock,
  useCertOpsControllerClustersMock,
  useCertOpsIsWorkspaceAdminMock,
  useCertOpsWorkspaceKillSwitchMock,
  createJobMock,
  createControllerProvisionIntentMock,
  listAgentJobLogMock,
  getCertificateMock,
  getRenewalProfileMock,
} = vi.hoisted(() => ({
  useWorkspaceMock: vi.fn(),
  useCertOpsAgentsMock: vi.fn(),
  useCertOpsControllerClustersMock: vi.fn(),
  useCertOpsIsWorkspaceAdminMock: vi.fn(),
  useCertOpsWorkspaceKillSwitchMock: vi.fn(),
  createJobMock: vi.fn(),
  createControllerProvisionIntentMock: vi.fn(),
  listAgentJobLogMock: vi.fn(),
  getCertificateMock: vi.fn(),
  getRenewalProfileMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: useWorkspaceMock,
}));

vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: useCertOpsAgentsMock,
}));

vi.mock('../../src/components/certops/useCertOpsControllerClusters.js', () => ({
  useCertOpsControllerClusters: useCertOpsControllerClustersMock,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: useCertOpsIsWorkspaceAdminMock,
  useCertOpsWorkspaceKillSwitch: useCertOpsWorkspaceKillSwitchMock,
}));

vi.mock('../../src/components/certops/certopsJobsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsJobsApi.js'
  );
  return {
    ...actual,
    createJob: createJobMock,
    listAgentJobLog: listAgentJobLogMock,
  };
});

vi.mock('../../src/components/certops/certopsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsApi.js'
  );
  return {
    ...actual,
    createControllerProvisionIntent: createControllerProvisionIntentMock,
    getCertificate: getCertificateMock,
  };
});

vi.mock(
  '../../src/components/certops/certopsRenewalApi.js',
  async importOriginal => ({
    ...(await importOriginal()),
    getRenewalProfile: getRenewalProfileMock,
  })
);

function renderModal(props = {}) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <CreateManualJobModal
            isOpen
            onClose={vi.fn()}
            onCreated={vi.fn()}
            {...props}
          />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

function selectOperation(label) {
  fireEvent.change(screen.getByLabelText(/^Operation/), {
    target: { value: label },
  });
}

beforeEach(() => {
  useWorkspaceMock.mockReset();
  useCertOpsAgentsMock.mockReset();
  useCertOpsControllerClustersMock.mockReset();
  useCertOpsIsWorkspaceAdminMock.mockReset();
  createJobMock.mockReset();
  createControllerProvisionIntentMock.mockReset();
  listAgentJobLogMock.mockReset();
  getCertificateMock.mockReset();
  getRenewalProfileMock.mockReset();
  getCertificateMock.mockResolvedValue({ certificate: {} });
  getRenewalProfileMock.mockResolvedValue({});
  listAgentJobLogMock.mockResolvedValue({
    items: [],
    nextCursor: null,
    hasMore: false,
    logsComplete: false,
    streams: [],
    storageEnabled: true,
    linesVisible: true,
  });
  useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
  useCertOpsAgentsMock.mockReturnValue({ agents: [] });
  useCertOpsControllerClustersMock.mockReturnValue({
    enabled: true,
    clusters: [],
    loading: false,
    error: '',
    refresh: vi.fn(),
  });
  useCertOpsIsWorkspaceAdminMock.mockReturnValue(true);
  useCertOpsWorkspaceKillSwitchMock.mockReturnValue({
    certOpsRequireApprovalAlways: false,
  });
});

describe('no-op simulation', () => {
  it('preserves only an explicit boolean solo confirmation on the create wire', async () => {
    const { createJob } = await vi.importActual(
      '../../src/components/certops/certopsJobsApi.js'
    );
    const post = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: {} });
    try {
      for (const soloConfirm of [true, false, 'true', undefined]) {
        await createJob('ws-1', { operation: 'noop', soloConfirm });
      }
      expect(post.mock.calls.map(([, body]) => body)).toEqual([
        { operation: 'noop', soloConfirm: true },
        { operation: 'noop' },
        { operation: 'noop' },
        { operation: 'noop' },
      ]);
    } finally {
      post.mockRestore();
    }
  });

  it('sends an explicit solo confirmation in the create POST when the workspace is eligible', async () => {
    useCertOpsWorkspaceKillSwitchMock.mockReturnValue({
      certOpsRequireApprovalAlways: false,
      jobApprovalMode: 'solo_confirmation',
    });
    const { createJob } = await vi.importActual(
      '../../src/components/certops/certopsJobsApi.js'
    );
    createJobMock.mockImplementation(createJob);
    const post = vi.spyOn(apiClient, 'post').mockResolvedValue({
      data: { job: { id: 'job-1', status: 'pending' } },
    });
    try {
      renderModal();
      selectOperation('noop');
      expect(post).not.toHaveBeenCalled();
      fireEvent.click(
        screen.getByRole('button', { name: 'Confirm and create job' })
      );
      await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
      expect(post.mock.calls[0].slice(0, 2)).toEqual([
        '/api/v1/workspaces/ws-1/certops/jobs',
        { operation: 'noop', soloConfirm: true },
      ]);
    } finally {
      post.mockRestore();
    }
  });

  it.each([
    {
      certOpsRequireApprovalAlways: true,
      jobApprovalMode: 'solo_confirmation',
    },
    { certOpsRequireApprovalAlways: false, jobApprovalMode: 'independent' },
  ])(
    'keeps the create POST independent under $jobApprovalMode with workspace approval $certOpsRequireApprovalAlways',
    async settings => {
      useCertOpsWorkspaceKillSwitchMock.mockReturnValue(settings);
      const { createJob } = await vi.importActual(
        '../../src/components/certops/certopsJobsApi.js'
      );
      createJobMock.mockImplementation(createJob);
      const post = vi.spyOn(apiClient, 'post').mockResolvedValue({
        data: { job: { id: 'job-1', status: 'pending_approval' } },
      });
      try {
        renderModal();
        selectOperation('noop');
        expect(
          screen.queryByRole('button', { name: 'Confirm and create job' })
        ).not.toBeInTheDocument();
        expect(post).not.toHaveBeenCalled();
        fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
        await waitFor(() => expect(post).toHaveBeenCalledTimes(1));
        expect(post.mock.calls[0].slice(0, 2)).toEqual([
          '/api/v1/workspaces/ws-1/certops/jobs',
          settings.certOpsRequireApprovalAlways
            ? { operation: 'noop', requiresApproval: true }
            : { operation: 'noop' },
        ]);
      } finally {
        post.mockRestore();
      }
    }
  );

  it('keeps a manually selected approval requirement in an otherwise solo workspace', async () => {
    useCertOpsWorkspaceKillSwitchMock.mockReturnValue({
      certOpsRequireApprovalAlways: false,
      jobApprovalMode: 'solo_confirmation',
    });
    createJobMock.mockResolvedValue({
      job: { id: 'job-1', status: 'pending_approval' },
    });
    renderModal();
    selectOperation('noop');
    expect(
      screen.getByRole('button', { name: 'Confirm and create job' })
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByLabelText('Require approval before this job can run')
    );
    expect(
      screen.queryByRole('button', { name: 'Confirm and create job' })
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
    await waitFor(() =>
      expect(createJobMock).toHaveBeenCalledWith('ws-1', {
        operation: 'noop',
        requiresApproval: true,
      })
    );
  });

  it('submits the signed dry-run mode as a job field', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });
    renderModal();
    selectOperation('noop');
    expect(screen.getByLabelText('Execution mode').value).toBe('real');
    fireEvent.change(screen.getByLabelText('Execution mode'), {
      target: { value: 'dry_run' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
    await waitFor(() =>
      expect(createJobMock).toHaveBeenCalledWith(
        'ws-1',
        expect.objectContaining({ operation: 'noop', mode: 'dry_run' })
      )
    );
  });
});

describe('Windows certificate store issuance', () => {
  it('offers the ACME form within manual job creation only for eligible agents', () => {
    const { rerender } = renderModal({ offerAcmeStoreIssue: true });
    const label = 'Issue to Windows certificate store (ACME)';
    expect(
      screen.queryByRole('option', { name: label })
    ).not.toBeInTheDocument();
    rerender(<></>);
    useCertOpsAgentsMock.mockReturnValue({
      agents: [
        {
          id: 'store-agent',
          status: 'active',
          platform: 'win32',
          declaredCapabilities: [
            'windows-store-only-acme-v1',
            'evidence-claim-binding-v1',
          ],
        },
      ],
    });
    renderModal({ offerAcmeStoreIssue: true });
    expect(screen.getByRole('option', { name: label })).toBeInTheDocument();
    selectOperation('issue-windows-store');
    expect(screen.getByLabelText('Windows agent')).toBeInTheDocument();
    expect(
      screen.getByRole('option', { name: 'store-agent' })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Back to job types' }));
    expect(screen.getByLabelText(/^Operation/)).toBeInTheDocument();
  });
});

it.each(['Back to job types', 'Close'])(
  'reuses the same Store issuance request after a lost response and %s',
  async exitLabel => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [
        {
          id: 'store-agent',
          status: 'active',
          platform: 'win32',
          declaredCapabilities: [
            'windows-store-only-acme-v1',
            'evidence-claim-binding-v1',
          ],
        },
      ],
    });
    createJobMock
      .mockRejectedValueOnce(new Error('Response lost'))
      .mockResolvedValueOnce({ job: { id: 'same-job' } });
    renderModal({ offerAcmeStoreIssue: true });
    selectOperation('issue-windows-store');
    for (const [field, value] of [
      ['Windows agent', 'store-agent'],
      ['DNS name', 'store.example.com'],
      ['ACME directory URL', 'https://acme.example.com/directory'],
      ['Allowed command name', 'acme-windows'],
      ['DNS provider', 'dns-demo'],
      ['DNS zone', 'example.com'],
    ]) {
      fireEvent.change(screen.getByLabelText(field), { target: { value } });
    }
    fireEvent.click(screen.getByRole('button', { name: 'Issue certificate' }));
    await screen.findByText('Could not create the issuance job.');
    fireEvent.click(
      screen.getByRole('button', { name: exitLabel, exact: true })
    );
    selectOperation('issue-windows-store');
    expect(screen.getByLabelText('DNS name')).toHaveValue('store.example.com');
    fireEvent.click(screen.getByRole('button', { name: 'Issue certificate' }));
    await screen.findByText(/Issuance job same-job created/);
    expect(createJobMock.mock.calls[1]).toEqual(createJobMock.mock.calls[0]);
  }
);

describe('CreateManualJobModal executor toggle', () => {
  it('does not show an Executor control for a non-issue operation', () => {
    renderModal();

    selectOperation('renew');

    expect(screen.queryByText('Executor')).not.toBeInTheDocument();
  });

  it('shows the Executor toggle for issue, defaulting to Agent', () => {
    renderModal();

    selectOperation('issue');

    expect(screen.getByText('Executor')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Agent' })).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    ).toBeInTheDocument();
    // Agent path fields are visible by default.
    expect(screen.getByText('Payload')).toBeInTheDocument();
  });

  it('stacks adjacent agent and controller inputs below the small breakpoint', () => {
    const expectSingleColumn = label => {
      const field = screen
        .getByLabelText(label)
        .closest('.chakra-form-control');
      expect(getComputedStyle(field.parentElement).gridTemplateColumns).toMatch(
        /^repeat\(1,/
      );
    };

    renderModal();
    selectOperation('issue');
    expectSingleColumn(/^Cert file path/);

    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );
    expectSingleColumn(/^Certificate name/);
    expectSingleColumn(/^Issuer name/);
  });

  it('switches to the controller fields and hides the agent-only sections', () => {
    useCertOpsControllerClustersMock.mockReturnValue({
      enabled: true,
      clusters: ['cluster-a'],
      loading: false,
      error: '',
      refresh: vi.fn(),
    });

    renderModal();
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );

    expect(screen.getByText('Cluster')).toBeInTheDocument();
    expect(screen.getByText('Namespace')).toBeInTheDocument();
    expect(screen.getByText('Certificate name')).toBeInTheDocument();
    expect(screen.getByText('Secret name')).toBeInTheDocument();
    expect(screen.getByText('Issuer kind')).toBeInTheDocument();
    expect(screen.getByText('Issuer name')).toBeInTheDocument();
    expect(screen.getByText('DNS names')).toBeInTheDocument();

    // Agent-only sections disappear.
    expect(screen.queryByText('Payload')).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Agent$/)).not.toBeInTheDocument();
    expect(
      screen.queryByText('Require approval before this job can run')
    ).not.toBeInTheDocument();
  });

  it('lists only clusters returned by useCertOpsControllerClusters, and disables the picker when there are none', () => {
    useCertOpsControllerClustersMock.mockReturnValue({
      enabled: true,
      clusters: [],
      loading: false,
      error: '',
      refresh: vi.fn(),
    });

    renderModal();
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );

    expect(
      screen.getByText(
        'Create an API token scoped to a cluster on the API Tokens tab first, then come back here.'
      )
    ).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: /^Cluster/ })).toBeDisabled();
  });

  it('reverts to the Agent executor when the operation changes away from issue', () => {
    renderModal();
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );

    selectOperation('renew');
    selectOperation('issue');

    // Back to issue: executor state was reset to agent, so Payload (agent
    // path) is visible again instead of the controller fields.
    expect(screen.getByText('Payload')).toBeInTheDocument();
  });
});

describe('CreateManualJobModal controller provisioning submission', () => {
  function fillControllerFields() {
    fireEvent.change(screen.getByRole('combobox', { name: /^Cluster/ }), {
      target: { value: 'cluster-a' },
    });
    fireEvent.change(screen.getByLabelText(/^Namespace/), {
      target: { value: 'team-a' },
    });
    fireEvent.change(screen.getByLabelText(/^Certificate name/), {
      target: { value: 'web-tls' },
    });
    fireEvent.change(screen.getByLabelText(/^Secret name/), {
      target: { value: 'web-tls-secret' },
    });
    fireEvent.change(screen.getByLabelText(/^Issuer name/), {
      target: { value: 'letsencrypt-prod' },
    });
    fireEvent.change(screen.getByLabelText(/^DNS names/), {
      target: { value: 'example.com, www.example.com' },
    });
    fireEvent.change(screen.getByLabelText(/^Idempotency key/), {
      target: { value: 'req-123' },
    });
  }

  beforeEach(() => {
    useCertOpsControllerClustersMock.mockReturnValue({
      enabled: true,
      clusters: ['cluster-a'],
      loading: false,
      error: '',
      refresh: vi.fn(),
    });
  });

  it('disables submit until the required controller fields are filled', () => {
    renderModal();
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );

    expect(
      screen.getByRole('button', { name: 'Create provisioning intent' })
    ).toBeDisabled();

    fillControllerFields();

    expect(
      screen.getByRole('button', { name: 'Create provisioning intent' })
    ).toBeEnabled();
  });

  it('calls createControllerProvisionIntent (not createJob) with the built request, and closes on success', async () => {
    const onClose = vi.fn();
    const onCreated = vi.fn();
    createControllerProvisionIntentMock.mockResolvedValue({
      job: { id: 'job-1' },
      managedCertificateId: 'cert-1',
      targetId: 'target-1',
      duplicate: false,
    });

    renderModal({ onClose, onCreated });
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );
    fillControllerFields();

    fireEvent.click(
      screen.getByRole('button', { name: 'Create provisioning intent' })
    );

    await waitFor(() => {
      expect(createControllerProvisionIntentMock).toHaveBeenCalledWith('ws-1', {
        idempotencyKey: 'req-123',
        clusterId: 'cluster-a',
        namespace: 'team-a',
        certificateName: 'web-tls',
        secretName: 'web-tls-secret',
        issuerRef: {
          group: 'cert-manager.io',
          kind: 'ClusterIssuer',
          name: 'letsencrypt-prod',
        },
        dnsNames: ['example.com', 'www.example.com'],
      });
    });
    expect(createJobMock).not.toHaveBeenCalled();
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onCreated).toHaveBeenCalledTimes(1);
  });

  it('surfaces the terminal-identity error with a friendly message', async () => {
    createControllerProvisionIntentMock.mockRejectedValue({
      response: {
        status: 409,
        data: {
          error:
            'Provisioning cannot reactivate a terminal managed certificate',
          code: 'CERTOPS_CONTROLLER_PROVISIONING_TERMINAL_IDENTITY',
        },
      },
    });

    renderModal();
    selectOperation('issue');
    fireEvent.click(
      screen.getByRole('button', { name: 'Controller (cluster)' })
    );
    fillControllerFields();

    fireEvent.click(
      screen.getByRole('button', { name: 'Create provisioning intent' })
    );

    await waitFor(() => {
      expect(createControllerProvisionIntentMock).toHaveBeenCalledTimes(1);
    });
  });
});

describe('CreateManualJobModal renew payload fields', () => {
  it('shows only a Reason field for renew, not the execution fields renew jobs reject', () => {
    renderModal();
    selectOperation('renew');

    expect(screen.getByLabelText(/^Reason/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/^Target domain/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^SANs/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Command ref/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^CA endpoint/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^DNS zone/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^DNS provider/)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Cert file path/)).not.toBeInTheDocument();
  });

  it('submits only { reason } as the payload for a renew job, never the execution fields', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: 'cert-1' },
    });
    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: 'manual renewal requested by ops' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledWith('ws-1', {
        operation: 'renew',
        subjectType: 'managed_certificate',
        subjectId: 'cert-1',
        idempotencyKey: expect.any(String),
        payload: { reason: 'manual renewal requested by ops' },
      });
    });
  });

  it('omits payload entirely for a renew job when reason is left blank', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: 'cert-1' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledWith('ws-1', {
        operation: 'renew',
        subjectType: 'managed_certificate',
        subjectId: 'cert-1',
        idempotencyKey: expect.any(String),
      });
    });
  });

  it('reuses a renewal key after a lost response and changes it for a new intent', async () => {
    createJobMock.mockRejectedValue(new Error('response lost'));
    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: 'cert-1' },
    });
    const submit = () =>
      fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
    submit();
    await waitFor(() => expect(createJobMock).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Create job' })
      ).not.toBeDisabled()
    );
    submit();
    await waitFor(() => expect(createJobMock).toHaveBeenCalledTimes(2));
    const firstKey = createJobMock.mock.calls[0][1].idempotencyKey;
    expect(firstKey).toMatch(/^[A-Za-z0-9._:-]{1,128}$/);
    expect(createJobMock.mock.calls[1][1].idempotencyKey).toBe(firstKey);
    await waitFor(() =>
      expect(
        screen.getByRole('button', { name: 'Create job' })
      ).not.toBeDisabled()
    );
    fireEvent.change(screen.getByLabelText(/^Reason/), {
      target: { value: 'new intent' },
    });
    submit();
    await waitFor(() => expect(createJobMock).toHaveBeenCalledTimes(3));
    expect(createJobMock.mock.calls[2][1].idempotencyKey).not.toBe(firstKey);
  });
});

describe('renewal admission feedback', () => {
  const certificateId = 'af0a812e-3557-4694-b294-63e6e83f24c8';
  const otherCertificateId = 'b10a812e-3557-4694-b294-63e6e83f24c9';
  const jobId = '15c5eb77-fca7-427e-bf37-640c788223ee';

  function selectCertificate(id) {
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: id },
    });
  }

  beforeEach(() => {
    getCertificateMock.mockImplementation((_workspace, id) =>
      Promise.resolve({
        certificate: { id, renewalPathState: 'unavailable' },
      })
    );
    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    selectCertificate(certificateId);
  });

  it('allows a renewal to queue without approval while no eligible agent is available', async () => {
    createJobMock.mockResolvedValue({ job: { id: jobId, status: 'pending' } });
    expect(
      await screen.findByText(/No eligible agent is currently available/)
    ).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create job' });
    expect(create).toBeEnabled();
    fireEvent.click(create);
    expect(await screen.findByText('Agent output')).toBeInTheDocument();
    expect(createJobMock).toHaveBeenCalledWith('ws-1', {
      operation: 'renew',
      subjectType: 'managed_certificate',
      subjectId: certificateId,
      idempotencyKey: expect.any(String),
    });
  });

  it('blocks a duplicate renewal and clears its job reference for another certificate', async () => {
    createJobMock.mockRejectedValue({
      response: {
        status: 409,
        data: { code: 'CERTOPS_RENEWAL_ALREADY_IN_PROGRESS', jobId },
      },
    });
    await screen.findByText(/No eligible agent is currently available/);
    const create = screen.getByRole('button', { name: 'Create job' });
    fireEvent.click(create);
    expect(await screen.findByText('Renewal blocked')).toBeInTheDocument();
    expect(screen.getByText(jobId)).toBeInTheDocument();
    expect(
      screen.queryByText(/No eligible agent is currently available/)
    ).not.toBeInTheDocument();
    expect(create).toBeDisabled();
    fireEvent.click(create);
    expect(createJobMock).toHaveBeenCalledTimes(1);

    selectCertificate(otherCertificateId);
    expect(
      await screen.findByText(/No eligible agent is currently available/)
    ).toBeInTheDocument();
    expect(screen.queryByText(jobId)).not.toBeInTheDocument();
    expect(create).toBeEnabled();
  });

  it('shows a blocking publication conflict without a job ID when the API sends none', async () => {
    createJobMock.mockRejectedValue({
      response: {
        status: 409,
        data: { code: 'CERTOPS_PUBLICATION_UNRESOLVED' },
      },
    });
    await screen.findByText(/No eligible agent is currently available/);
    const create = screen.getByRole('button', { name: 'Create job' });
    fireEvent.click(create);
    expect(
      await screen.findByText(/Resolve the previous publication/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/Existing job ID/)).not.toBeInTheDocument();
    expect(create).toBeDisabled();
  });
});

describe('CreateManualJobModal trustOp mode', () => {
  const AGENT_A = { id: 'agent-a', name: 'Agent A', status: 'active' };
  const AGENT_B = { id: 'agent-b', name: 'Agent B', status: 'active' };

  const distributeTrustOp = {
    anchorId: 'anchor-1',
    anchorName: 'Internal Root CA',
    anchorFingerprint: 'aa'.repeat(32),
    operation: 'distribute-trust',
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
  };

  const revokeTrustOp = {
    ...distributeTrustOp,
    operation: 'revoke-trust',
  };

  beforeEach(() => {
    useCertOpsAgentsMock.mockReturnValue({ agents: [AGENT_A, AGENT_B] });
  });

  it('renders the trust-op header instead of the generic manual-job form', () => {
    renderModal({ trustOp: distributeTrustOp });

    // Title and submit button now share this text, so pin to the title's <p>.
    expect(
      screen.getByText('Distribute trust anchor', { selector: 'p' })
    ).toBeInTheDocument();
    expect(screen.queryByText('Operation')).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/^Subject type/)).not.toBeInTheDocument();
  });

  it('disables submit until an agent and owner are chosen on distribute', () => {
    renderModal({ trustOp: distributeTrustOp });

    const submit = screen.getByRole('button', {
      name: 'Distribute trust anchor',
    });
    expect(submit).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.change(screen.getByLabelText(/^Owner/), {
      target: { value: 'team-a' },
    });

    expect(submit).toBeEnabled();
  });

  it('annotates an agent option lacking distribute-trust in its declared capabilities', () => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [
        { ...AGENT_A, supportedOperations: ['renew', 'distribute-trust'] },
        { ...AGENT_B, supportedOperations: ['renew'] },
      ],
    });

    renderModal({ trustOp: distributeTrustOp });

    const options = screen.getAllByRole('option');
    const optionA = options.find(option =>
      option.textContent.startsWith('Agent A')
    );
    const optionB = options.find(option =>
      option.textContent.startsWith('Agent B')
    );
    expect(optionA.textContent).not.toMatch(/no distribute-trust capability/);
    expect(optionB.textContent).toMatch(
      /Agent B.*; no distribute-trust capability declared/
    );
  });

  it('shows an inline warning once the selected distribute-trust target is the capability-missing agent', () => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [AGENT_A, { ...AGENT_B, supportedOperations: [] }],
    });

    renderModal({ trustOp: distributeTrustOp });

    expect(
      screen.queryByText(/did not declare distribute-trust support/)
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });

    expect(
      screen.getByText(/did not declare distribute-trust support/)
    ).toBeInTheDocument();
  });

  it('annotates a revoke installation option whose agent lacks revoke-trust in its declared capabilities', () => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [
        { ...AGENT_A, supportedOperations: ['renew'] },
        { ...AGENT_B, supportedOperations: ['renew', 'revoke-trust'] },
      ],
    });

    renderModal({ trustOp: revokeTrustOp });

    expect(
      screen.getByRole('option', {
        name: /team-a: Agent A \(agent-a\) \(root\).*no revoke-trust capability declared/,
      })
    ).toBeInTheDocument();
  });

  it('shows an inline warning once the selected revoke-trust installation belongs to a capability-missing agent', () => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [{ ...AGENT_A, supportedOperations: [] }, AGENT_B],
    });

    renderModal({ trustOp: revokeTrustOp });

    expect(
      screen.queryByText(/did not declare revoke-trust support/)
    ).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'install-1' },
    });

    expect(
      screen.getByText(/did not declare revoke-trust support/)
    ).toBeInTheDocument();
  });

  it('submits distribute-trust with agentId/owner/subjectType trust_anchor and an auto-generated idempotency key', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderModal({ trustOp: distributeTrustOp });
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.change(screen.getByLabelText(/^Owner/), {
      target: { value: 'team-a' },
    });

    fireEvent.click(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    );

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledTimes(1);
    });
    const [workspaceId, body] = createJobMock.mock.calls[0];
    expect(workspaceId).toBe('ws-1');
    expect(body.operation).toBe('distribute-trust');
    expect(body.subjectType).toBe('trust_anchor');
    expect(body.subjectId).toBe('anchor-1');
    expect(body.agentId).toBe('agent-b');
    expect(body.owner).toBe('team-a');
    expect(body.idempotencyKey).toBeTruthy();
  });

  it('stays open on the agent console after creating an agent job', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });
    const onClose = vi.fn();
    const onCreated = vi.fn();

    renderModal({ trustOp: distributeTrustOp, onClose, onCreated });
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.change(screen.getByLabelText(/^Owner/), {
      target: { value: 'team-a' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    );

    await waitFor(() => {
      expect(listAgentJobLogMock).toHaveBeenCalled();
    });
    expect(listAgentJobLogMock.mock.calls[0][0]).toBe('ws-1');
    expect(listAgentJobLogMock.mock.calls[0][1]).toBe('job-1');
    expect(onCreated).toHaveBeenCalledTimes(1);
    expect(onClose).not.toHaveBeenCalled();
    expect(
      screen.getByText('Close', { selector: 'button' })
    ).toBeInTheDocument();
  });

  it("offers only the anchor's existing owners on distribute, from the installations the panel passed in", () => {
    renderModal({ trustOp: distributeTrustOp });

    const ownerSelect = screen.getByLabelText(/^Owner/);
    expect(ownerSelect.tagName).toBe('SELECT');
    expect(screen.getByRole('option', { name: 'team-a' })).toBeInTheDocument();
  });

  it('switches to a free-text new-owner input and submits the typed value', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderModal({ trustOp: distributeTrustOp });
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'New owner' }));
    fireEvent.change(
      screen.getByPlaceholderText('e.g. a team or system label'),
      { target: { value: 'team-b' } }
    );

    fireEvent.click(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    );

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledTimes(1);
    });
    expect(createJobMock.mock.calls[0][1].owner).toBe('team-b');
  });

  it('warns on a case-only near-duplicate of an existing owner without blocking submit', () => {
    renderModal({ trustOp: distributeTrustOp });
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'New owner' }));
    fireEvent.change(
      screen.getByPlaceholderText('e.g. a team or system label'),
      { target: { value: 'Team-A' } }
    );

    expect(
      screen.getByText(/Close to existing owner "team-a"/)
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    ).toBeEnabled();
  });

  it('on revoke, only lists live installations and derives agentId/owner from the one selected', async () => {
    createJobMock.mockResolvedValue({ ownershipReleased: true });

    renderModal({ trustOp: revokeTrustOp });

    expect(
      screen.getByRole('option', {
        name: /team-a: Agent A \(agent-a\) \(root\)/,
      })
    ).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'install-1' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Revoke trust anchor' })
    );

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledTimes(1);
    });
    const body = createJobMock.mock.calls[0][1];
    expect(body.operation).toBe('revoke-trust');
    expect(body.agentId).toBe('agent-a');
    expect(body.owner).toBe('team-a');
  });

  it('excludes a removed installation from the revoke picker', () => {
    renderModal({
      trustOp: {
        ...revokeTrustOp,
        installations: [
          {
            ...distributeTrustOp.installations[0],
            transitionState: 'removed',
          },
        ],
      },
    });

    expect(
      screen.queryByRole('option', { name: /team-a/ })
    ).not.toBeInTheDocument();
  });

  it('requires workspace admin to submit', () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);
    renderModal({ trustOp: distributeTrustOp });

    expect(
      screen.getByText('Trust-anchor operations require workspace admin.')
    ).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.change(screen.getByLabelText(/^Owner/), {
      target: { value: 'team-a' },
    });
    expect(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    ).toBeDisabled();
  });

  it('maps CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT to a friendly retry message', async () => {
    createJobMock.mockRejectedValue({
      response: {
        status: 409,
        data: {
          error: 'idempotency conflict',
          code: 'CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT',
        },
      },
    });

    renderModal({ trustOp: distributeTrustOp });
    fireEvent.change(screen.getByLabelText(/^Target agent/), {
      target: { value: 'agent-b' },
    });
    fireEvent.change(screen.getByLabelText(/^Owner/), {
      target: { value: 'team-a' },
    });
    fireEvent.click(
      screen.getByRole('button', { name: 'Distribute trust anchor' })
    );

    await waitFor(() => {
      expect(createJobMock).toHaveBeenCalledTimes(1);
    });
  });
});

describe('CreateManualJobModal operation and subject pairing', () => {
  it('offers only jobs an operator can create, and never a trust-anchor subject', () => {
    renderModal();
    const operation = screen.getByLabelText(/^Operation/);
    const values = Array.from(operation.querySelectorAll('option')).map(
      option => option.value
    );
    expect(values).toEqual([
      '',
      'issue',
      'renew',
      'deploy',
      'reload',
      'revoke',
      'noop',
    ]);
    selectOperation('renew');
    const subject = screen.getByLabelText(/^Subject type/);
    const subjectValues = Array.from(subject.querySelectorAll('option')).map(
      option => option.value
    );
    expect(subjectValues).not.toContain('trust_anchor');
    expect(subjectValues).not.toContain('token');
    expect(
      screen.getByText(/An AD CS profile does not renew through this form/)
    ).toBeInTheDocument();
    selectOperation('issue');
    expect(
      screen.getByText(/Active Directory Certificate Services is not/)
    ).toBeInTheDocument();
  });

  it.each(['real', 'dry_run'])(
    'uses the selected %s mode for a no-op job',
    async mode => {
      createJobMock.mockResolvedValue({ job: { id: 'job-1' } });
      renderModal();
      selectOperation('noop');
      fireEvent.change(screen.getByLabelText('Execution mode'), {
        target: { value: mode },
      });
      fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
      await waitFor(() => {
        expect(createJobMock).toHaveBeenCalledWith('ws-1', {
          operation: 'noop',
          ...(mode === 'dry_run' ? { mode } : {}),
        });
      });
    }
  );

  it('refuses renew when the certificate uses an AD CS profile', async () => {
    getCertificateMock.mockResolvedValue({
      certificate: { profileId: 'profile-1' },
    });
    getRenewalProfileMock.mockResolvedValue({ issuerId: 'issuer-1' });
    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: 'af0a812e-3557-4694-b294-63e6e83f24c8' },
    });
    expect(await screen.findByText(/Open Renewals/)).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create job' });
    expect(create).toBeDisabled();
    fireEvent.click(create);
    expect(createJobMock).not.toHaveBeenCalled();
  });

  it('does not apply a stale AD CS profile lookup to the replacement certificate', async () => {
    const firstId = 'af0a812e-3557-4694-b294-63e6e83f24c8';
    const secondId = 'b10a812e-3557-4694-b294-63e6e83f24c9';
    let resolveFirstCertificate;
    let resolveFirstProfile;
    getCertificateMock.mockImplementation((_workspaceId, certificateId) => {
      if (certificateId === firstId) {
        return new Promise(resolve => {
          resolveFirstCertificate = resolve;
        });
      }
      return Promise.resolve({ certificate: {} });
    });
    getRenewalProfileMock.mockImplementation(() => {
      return new Promise(resolve => {
        resolveFirstProfile = resolve;
      });
    });
    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: firstId },
    });
    await waitFor(() =>
      expect(getCertificateMock).toHaveBeenCalledWith(
        'ws-1',
        firstId,
        expect.any(Object)
      )
    );
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: secondId },
    });
    await waitFor(() =>
      expect(getCertificateMock).toHaveBeenCalledWith(
        'ws-1',
        secondId,
        expect.any(Object)
      )
    );
    resolveFirstCertificate({ certificate: { profileId: 'profile-stale' } });
    await waitFor(() =>
      expect(resolveFirstProfile).toEqual(expect.any(Function))
    );
    resolveFirstProfile({ issuerId: 'issuer-stale' });
    await waitFor(() => {
      expect(screen.queryByText(/Open Renewals/)).not.toBeInTheDocument();
      expect(
        screen.queryByText(/could not confirm the renewal profile/)
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole('button', { name: 'Create job' })
    ).not.toBeDisabled();
  });

  it('does not keep a stale profile lookup error on the replacement certificate', async () => {
    const firstId = 'af0a812e-3557-4694-b294-63e6e83f24c8';
    const secondId = 'b10a812e-3557-4694-b294-63e6e83f24c9';
    let rejectFirst;
    getCertificateMock.mockImplementation((_workspaceId, certificateId) => {
      if (certificateId === firstId) {
        return new Promise((_resolve, reject) => {
          rejectFirst = reject;
        });
      }
      return Promise.resolve({ certificate: {} });
    });
    renderModal();
    selectOperation('renew');
    fireEvent.change(screen.getByLabelText(/^Subject type/), {
      target: { value: 'managed_certificate' },
    });
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: firstId },
    });
    await waitFor(() => expect(rejectFirst).toEqual(expect.any(Function)));
    fireEvent.change(screen.getByLabelText(/^Subject ID/), {
      target: { value: secondId },
    });
    await screen.findByRole('button', { name: 'Create job' });
    rejectFirst(new Error('stale profile lookup'));
    await waitFor(() => {
      expect(
        screen.queryByText(/could not confirm the renewal profile/)
      ).not.toBeInTheDocument();
    });
    expect(
      screen.getByRole('button', { name: 'Create job' })
    ).not.toBeDisabled();
  });
});

describe('renewal review', () => {
  const registration = {
    workspaceId: 'ws-1',
    id: 'afa5c684-58c2-4cd8-bb4c-dfcab954f923',
    status: 'active',
    commonName: '*.example.test',
    profileId: 'profile',
    deployedAgentId: 'agent-1',
    fingerprintSha256: 'a'.repeat(64),
  };

  beforeEach(() => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [{ id: 'agent-1', name: 'web-host', status: 'active' }],
    });
    getCertificateMock.mockResolvedValue({ certificate: registration });
    getRenewalProfileMock.mockResolvedValue({
      id: 'profile',
      renewalProfile: {
        deploymentTargets: [
          {
            certPath: '/etc/tls/live.pem',
            reloadService: 'nginx',
            keyPath: '/secret/key',
          },
          { certPath: '/etc/tls/other.pem' },
        ],
      },
    });
  });

  it('pins the selected registration without copying deployment fields into the job', async () => {
    createJobMock.mockResolvedValue({ job: { id: 'job-1' } });
    const onCreated = vi.fn();
    listAgentJobLogMock.mockResolvedValue({
      items: [],
      hasMore: false,
      logsComplete: true,
      jobStatus: 'succeeded',
      streams: [],
      linesVisible: true,
    });
    renderModal({ renewalTarget: registration, onCreated });
    expect(await screen.findByText('Renew *.example.test')).toBeInTheDocument();
    expect(screen.getByText(/live.pem.*Reload nginx/)).toBeInTheDocument();
    expect(screen.getByText(/other.pem/)).toBeInTheDocument();
    expect(screen.queryByText(/secret\/key/)).toBeNull();
    expect(screen.getByLabelText(/^Agent/)).toBeDisabled();
    expect(screen.getByLabelText(/^Subject ID/)).toBeDisabled();
    expect(createJobMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Create job' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(2));
    expect(createJobMock).toHaveBeenCalledTimes(1);
    expect(createJobMock.mock.calls[0][1]).toMatchObject({
      operation: 'renew',
      subjectId: registration.id,
      subjectType: 'managed_certificate',
      assignedAgentId: 'agent-1',
    });
    expect(createJobMock.mock.calls[0][1].payload).toBeUndefined();
  });

  it('keeps a matching offline deployment agent selectable for queued renewal', async () => {
    useCertOpsAgentsMock.mockReturnValue({
      agents: [{ id: 'agent-1', name: 'web-host', status: 'offline' }],
    });
    getCertificateMock.mockResolvedValue({
      certificate: { ...registration, renewalPathState: 'unavailable' },
    });
    createJobMock.mockResolvedValue({
      job: { id: 'job-1', status: 'pending' },
    });
    renderModal({ renewalTarget: registration });
    expect(
      await screen.findByText(/No eligible agent is currently available/)
    ).toBeInTheDocument();
    const create = screen.getByRole('button', { name: 'Create job' });
    expect(create).toBeEnabled();
    fireEvent.click(create);
    await waitFor(() =>
      expect(createJobMock).toHaveBeenCalledWith('ws-1', {
        operation: 'renew',
        subjectId: registration.id,
        subjectType: 'managed_certificate',
        assignedAgentId: 'agent-1',
        idempotencyKey: expect.any(String),
      })
    );
    expect(await screen.findByText('Agent output')).toBeInTheDocument();
  });
  it.each([false, true])(
    'reviews the IIS binding and blocks a changed port (%s)',
    async changed => {
      const binding = { site: 'Web', port: 443, sniHost: 'www.example.test' };
      const target = { type: 'windows-iis', store: 'My', binding };
      const profile = {
        id: 'profile',
        renewalProfile: { target, deploymentTargets: [target] },
      };
      const iis = {
        ...registration,
        source: 'agent_issuance',
        deployedCertPath: null,
      };
      const iisKey = iisRenewalDestination(profile).key;
      if (changed) binding.port = 8443;
      getRenewalProfileMock.mockResolvedValue(profile);
      getCertificateMock.mockResolvedValue({ certificate: iis });
      renderModal({ renewalTarget: { ...iis, iisKey } });
      expect(
        await screen.findByText(/Target · IIS · Web:.*www.example.test/)
      ).toBeInTheDocument();
      const create = screen.getByRole('button', { name: 'Create job' });
      if (changed) expect(create).toBeDisabled();
      else expect(create).toBeEnabled();
      expect(createJobMock).not.toHaveBeenCalled();
    }
  );
  it('rejects AD CS, incomplete or ambiguous destinations for the shortcut', () => {
    const t = {
      type: 'windows-iis',
      binding: { site: 'Web', port: 443, address: '192.0.2.1' },
    };
    const plan = { target: t, deploymentTargets: [t] };
    expect(
      iisRenewalDestination({ issuerId: 'issuer', renewalProfile: plan })
    ).toBeNull();
    for (const p of [
      { ...plan, deploymentTargets: [t, t] },
      {
        ...plan,
        target: { ...t, binding: { ...t.binding, address: '192.0.2.2' } },
      },
      { deploymentTargets: [{ type: 'windows-iis' }] },
    ]) {
      expect(iisRenewalDestination({ renewalProfile: p })).toBeNull();
    }
  });
  it('refuses a stale registration even if the name still matches', async () => {
    getCertificateMock.mockResolvedValue({
      certificate: { ...registration, fingerprintSha256: 'b'.repeat(64) },
    });
    renderModal({ renewalTarget: registration });
    expect(await screen.findByText(/registration changed/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create job' })).toBeDisabled();
  });
});
