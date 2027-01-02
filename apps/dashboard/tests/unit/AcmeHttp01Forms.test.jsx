import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import CreateManualJobModal from '../../src/components/certops/CreateManualJobModal.jsx';
import SetupRenewalModal from '../../src/components/certops/SetupRenewalModal.jsx';

const mocks = vi.hoisted(() => ({
  killSwitch: vi.fn(),
  agents: vi.fn(),
  createJob: vi.fn(),
  setUpCertificateRenewal: vi.fn(),
  listRenewalProfiles: vi.fn(),
  listAgents: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1' }),
}));
vi.mock('../../src/components/certops/useCertOpsAgents.js', () => ({
  useCertOpsAgents: mocks.agents,
}));
vi.mock('../../src/components/certops/useCertOpsControllerClusters.js', () => ({
  useCertOpsControllerClusters: () => ({ clusters: [] }),
}));
vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: () => false,
  useCertOpsWorkspaceKillSwitch: mocks.killSwitch,
}));
vi.mock('../../src/components/certops/AgentShellConsole.jsx', () => ({
  default: () => <div data-testid='agent-shell-console' />,
}));
vi.mock(
  '../../src/components/certops/certopsJobsApi.js',
  async importOriginal => ({
    ...(await importOriginal()),
    createJob: mocks.createJob,
  })
);
vi.mock('../../src/components/certops/certopsApi.js', async importOriginal => ({
  ...(await importOriginal()),
  setUpCertificateRenewal: mocks.setUpCertificateRenewal,
}));
vi.mock(
  '../../src/components/certops/certopsRenewalApi.js',
  async importOriginal => ({
    ...(await importOriginal()),
    listRenewalProfiles: mocks.listRenewalProfiles,
  })
);
vi.mock(
  '../../src/components/certops/certopsAgentsApi.js',
  async importOriginal => ({
    ...(await importOriginal()),
    listAgents: mocks.listAgents,
  })
);

const CA = 'https://acme.example.com/directory';
const WILDCARD_MESSAGE = /HTTP-01 cannot validate wildcard names/;
const NOT_DECLARED = /has not declared a webroot/;

function show(modal) {
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>{modal}</MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

const fill = (label, value) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

beforeEach(() => {
  vi.clearAllMocks();
  mocks.killSwitch.mockReturnValue({ certOpsPaused: false });
  const agents = [
    {
      id: 'web-agent',
      status: 'active',
      supportedOperations: ['issue', 'renew'],
      declaredCapabilities: ['acme-http01-webroot-v1'],
    },
    {
      id: 'old-agent',
      status: 'active',
      supportedOperations: ['issue', 'renew'],
      declaredCapabilities: [],
    },
  ];
  mocks.agents.mockReturnValue({ agents });
  mocks.listAgents.mockResolvedValue({ items: agents });
  mocks.createJob.mockResolvedValue({ job: { id: 'job-1' } });
  mocks.setUpCertificateRenewal.mockResolvedValue({ job: { id: 'job-1' } });
  mocks.listRenewalProfiles.mockResolvedValue({ items: [] });
});

describe('solo issue', () => {
  it.each(['http-01', 'dns-01'])(
    'submits %s only after explicit confirmation',
    async challenge => {
      mocks.killSwitch.mockReturnValue({
        certOpsPaused: false,
        certOpsRequireApprovalAlways: false,
        jobApprovalMode: 'solo_confirmation',
      });
      show(<CreateManualJobModal isOpen onClose={vi.fn()} />);
      fill(/^Operation/, 'issue');
      fill(/^Idempotency key/, 'key-1');
      const confirm = screen.getByRole('button', {
        name: 'Confirm and create job',
      });
      expect(confirm).toBeDisabled();
      fill(/^Target domain/, 'www.example.com');
      fill(/^Command ref/, 'certbot-csr');
      fill(/^CA endpoint/, CA);
      fill(/^Cert file path/, '/etc/ssl/www.pem');
      fill(/^Agent/, 'web-agent');
      if (challenge === 'http-01') {
        fill(/^Domain validation/, 'http-01');
        fill(/^Webroot name/, 'site');
      } else {
        fill(/^DNS provider/, 'cloudflare');
        fill(/^DNS zone/, 'example.com');
      }
      expect(mocks.createJob).not.toHaveBeenCalled();
      expect(confirm).toBeEnabled();
      fireEvent.click(confirm);
      await waitFor(() => expect(mocks.createJob).toHaveBeenCalledTimes(1));
      const body = mocks.createJob.mock.calls[0][1];
      expect(body).toMatchObject({
        operation: 'issue',
        assignedAgentId: 'web-agent',
        soloConfirm: true,
      });
      expect(body.payload).toEqual({
        target: { type: 'domain', reference: 'www.example.com' },
        commandRef: 'certbot-csr',
        caEndpoint: CA,
        certPath: '/etc/ssl/www.pem',
        ...(challenge === 'http-01'
          ? { challengeType: 'http-01', webrootRef: 'site' }
          : { dnsProvider: 'cloudflare', dnsZone: 'example.com' }),
      });
    }
  );
});

describe('manual issue job', () => {
  const create = () => screen.getByRole('button', { name: 'Create job' });

  beforeEach(() => {
    show(<CreateManualJobModal isOpen onClose={vi.fn()} />);
    fill(/^Operation/, 'issue');
    fill(/^Idempotency key/, 'key-1');
    fill(/^Target domain/, 'www.example.com');
    fill(/^Command ref/, 'certbot-csr');
    fill(/^CA endpoint/, CA);
    fill(/^Cert file path/, '/etc/ssl/www.pem');
  });

  it('keeps DNS-01 as the default and sends no challenge type', async () => {
    expect(create()).toBeDisabled();
    fill(/^DNS provider/, 'cloudflare');
    fill(/^DNS zone/, 'example.com');
    fireEvent.click(create());
    await waitFor(() => expect(mocks.createJob).toHaveBeenCalledTimes(1));
    expect(mocks.createJob.mock.calls[0][1].payload).toEqual({
      target: { type: 'domain', reference: 'www.example.com' },
      commandRef: 'certbot-csr',
      caEndpoint: CA,
      certPath: '/etc/ssl/www.pem',
      dnsProvider: 'cloudflare',
      dnsZone: 'example.com',
    });
  });

  it('requires an agent for HTTP-01 and sends no DNS field', async () => {
    fill(/^DNS provider/, 'cloudflare');
    fill(/^DNS zone/, 'example.com');
    fill(/^Domain validation/, 'http-01');
    fill(/^Webroot name/, 'site');
    expect(create()).toBeDisabled();

    fill(/^Agent/, 'old-agent');
    expect(screen.getByText(NOT_DECLARED)).toBeInTheDocument();
    fill(/^Agent/, 'web-agent');
    expect(screen.queryByText(NOT_DECLARED)).toBeNull();

    fireEvent.click(create());
    await waitFor(() => expect(mocks.createJob).toHaveBeenCalledTimes(1));
    const body = mocks.createJob.mock.calls[0][1];
    expect(body.assignedAgentId).toBe('web-agent');
    expect(body.payload).toEqual({
      target: { type: 'domain', reference: 'www.example.com' },
      commandRef: 'certbot-csr',
      caEndpoint: CA,
      certPath: '/etc/ssl/www.pem',
      challengeType: 'http-01',
      webrootRef: 'site',
    });
  });

  it('refuses a wildcard with HTTP-01 and accepts it with DNS-01', () => {
    fill(/^SANs/, '*.example.com');
    fill(/^Domain validation/, 'http-01');
    fill(/^Webroot name/, 'site');
    fill(/^Agent/, 'web-agent');
    expect(screen.getByText(WILDCARD_MESSAGE)).toBeInTheDocument();
    expect(create()).toBeDisabled();

    fill(/^Domain validation/, 'dns-01');
    fill(/^DNS provider/, 'cloudflare');
    fill(/^DNS zone/, 'example.com');
    expect(screen.queryByText(WILDCARD_MESSAGE)).toBeNull();
    expect(create()).toBeEnabled();
  });

  it('offers HTTP-01 only for issue jobs', () => {
    fill(/^Domain validation/, 'http-01');
    fill(/^Operation/, 'deploy');
    expect(screen.queryByLabelText(/^Domain validation/)).toBeNull();
    expect(screen.getByLabelText(/^DNS zone/)).toBeInTheDocument();
  });
});

describe('renewal setup', () => {
  const confirm = () =>
    screen.getByRole('button', { name: 'Renew and set up' });
  const setUp = certificate =>
    show(
      <SetupRenewalModal
        isOpen
        onClose={vi.fn()}
        workspaceId='ws-1'
        certificate={{
          id: 'cert-1',
          commonName: 'www.example.com',
          deployedCertPath: '/etc/ssl/www.pem',
          ...certificate,
        }}
      />
    );
  const profile = {
    id: 'profile-http',
    name: 'Site over HTTP-01',
    renewalProfile: {
      acme: { commandRef: 'certbot-csr' },
      ca: { endpoint: CA },
      challenge: { type: 'http-01', webrootRef: 'site' },
      deploymentTargets: [{ certPath: '/etc/ssl/www.pem' }],
    },
  };
  const http01Payload = {
    sans: ['www.example.com'],
    commandRef: 'certbot-csr',
    caEndpoint: CA,
    challengeType: 'http-01',
    webrootRef: 'site',
  };

  it('sends a webroot name entered by hand', async () => {
    setUp();
    await screen.findByLabelText(/^ACME command profile/);
    fill(/^ACME command profile/, 'certbot-csr');
    fill(/^CA endpoint/, CA);
    fill(/^Domain validation/, 'http-01');
    expect(confirm()).toBeDisabled();
    fill(/^Webroot name/, 'site');
    fireEvent.click(confirm());
    await waitFor(() =>
      expect(mocks.setUpCertificateRenewal).toHaveBeenCalledWith(
        'ws-1',
        'cert-1',
        { payload: http01Payload }
      )
    );
  });

  it('copies validation settings while keeping the discovered names', async () => {
    mocks.listRenewalProfiles.mockResolvedValue({ items: [profile] });
    setUp({
      subjectAltNames: ['DNS:WWW.example.com', 'DNS:api.example.com'],
    });
    expect(
      await screen.findByText('www.example.com, api.example.com')
    ).toBeInTheDocument();
    expect(await screen.findByText(/HTTP-01 webroot/)).toHaveTextContent(
      'site'
    );
    fireEvent.click(confirm());
    await waitFor(() =>
      expect(mocks.setUpCertificateRenewal).toHaveBeenCalledWith(
        'ws-1',
        'cert-1',
        {
          payload: {
            ...http01Payload,
            sans: ['www.example.com', 'api.example.com'],
          },
        }
      )
    );
  });

  it('directs a pending setup to another manager instead of opening a live console', async () => {
    mocks.listRenewalProfiles.mockResolvedValue({ items: [profile] });
    mocks.setUpCertificateRenewal.mockResolvedValueOnce({
      job: { id: 'job-1', status: 'pending_approval' },
    });
    setUp();
    await screen.findByText(/HTTP-01 webroot/);
    fireEvent.click(confirm());
    expect(
      await screen.findByText('Renewal awaiting approval')
    ).toBeInTheDocument();
    expect(screen.getByText(/another workspace manager/)).toBeInTheDocument();
    expect(screen.getByText(/Job ID job-1/)).toBeInTheDocument();
    expect(screen.queryByTestId('agent-shell-console')).toBeNull();
  });

  it('refuses to copy an HTTP-01 profile for a wildcard certificate', async () => {
    mocks.listRenewalProfiles.mockResolvedValue({ items: [profile] });
    setUp({ subjectAltNames: ['www.example.com', '*.example.com'] });
    expect(await screen.findByText(WILDCARD_MESSAGE)).toBeInTheDocument();
    expect(confirm()).toBeDisabled();
  });

  it.each([
    ['web-agent', false],
    ['old-agent', true],
  ])('checks that %s declared a webroot', async (deployedAgentId, warns) => {
    mocks.listRenewalProfiles.mockResolvedValue({ items: [profile] });
    setUp({ deployedAgentId });
    await waitFor(() => expect(mocks.listAgents).toHaveBeenCalledWith('ws-1'));
    await act(async () => {});
    expect(screen.queryAllByText(NOT_DECLARED)).toHaveLength(warns ? 1 : 0);
    // Advice only: the operator can configure the agent while the job waits.
    expect(confirm()).toBeEnabled();
  });

  it.each([
    ['a copied profile', 'win32', true, /Pick a DNS-01 profile/],
    ['manual entry', 'win32', false, /Select DNS-01 above/],
    ['manual entry', 'darwin', false, /Select DNS-01 above/],
  ])(
    'blocks HTTP-01 from %s on a %s agent',
    async (_source, platform, preset, advice) => {
      mocks.listRenewalProfiles.mockResolvedValue({
        items: preset ? [profile] : [],
      });
      mocks.listAgents.mockResolvedValue({
        items: [
          {
            id: 'other-agent',
            platform,
            declaredCapabilities: ['acme-http01-webroot-v1'],
          },
        ],
      });
      setUp({ deployedAgentId: 'other-agent' });
      if (!preset) {
        await screen.findByLabelText(/^ACME command profile/);
        fill(/^ACME command profile/, 'certbot-csr');
        fill(/^CA endpoint/, CA);
        fill(/^Domain validation/, 'http-01');
        fill(/^Webroot name/, 'site');
      }
      const message = await screen.findByText(/does not run on Linux/);
      expect(message).toHaveTextContent(advice);
      expect(confirm()).toBeDisabled();
      if (preset) return;
      fill(/^Domain validation/, 'dns-01');
      fill(/^DNS provider/, 'cloudflare');
      fill(/^DNS zone/, 'example.com');
      await waitFor(() => expect(confirm()).toBeEnabled());
      expect(screen.queryByText(/does not run on Linux/)).toBeNull();
    }
  );

  it('explains which agent must serve the webroot when setup is refused', async () => {
    const error = 'Check the recorded deployment agent for this webroot.';
    mocks.listRenewalProfiles.mockResolvedValue({ items: [profile] });
    mocks.setUpCertificateRenewal.mockRejectedValueOnce({
      response: {
        status: 409,
        data: { code: 'CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE', error },
      },
    });
    setUp();
    await screen.findByText(/HTTP-01 webroot/);
    fireEvent.click(confirm());
    expect(await screen.findByText(error)).toBeInTheDocument();
    expect(confirm()).toBeEnabled();
  });

  it('warns only while HTTP-01 is selected', async () => {
    setUp({ deployedAgentId: 'old-agent' });
    await screen.findByLabelText(/^Domain validation/);
    expect(mocks.listAgents).not.toHaveBeenCalled();
    fill(/^Domain validation/, 'http-01');
    expect(await screen.findByText(NOT_DECLARED)).toBeInTheDocument();
    fill(/^Domain validation/, 'dns-01');
    await waitFor(() => expect(screen.queryByText(NOT_DECLARED)).toBeNull());
  });
});

describe('HTTP-01 with agents on other systems', () => {
  const NEEDS_LINUX = /HTTP-01 needs a Linux agent/;

  beforeEach(() => {
    const agents = [
      {
        id: 'win-agent',
        platform: 'win32',
        status: 'active',
        supportedOperations: ['issue'],
        declaredCapabilities: ['acme-http01-webroot-v1'],
      },
      {
        id: 'mac-agent',
        platform: 'darwin',
        status: 'active',
        supportedOperations: ['issue'],
        declaredCapabilities: ['acme-http01-webroot-v1'],
      },
      {
        id: 'web-agent',
        platform: 'linux',
        status: 'active',
        supportedOperations: ['issue'],
        declaredCapabilities: ['acme-http01-webroot-v1'],
      },
    ];
    mocks.agents.mockReturnValue({ agents });
    mocks.listAgents.mockResolvedValue({ items: agents });
    show(<CreateManualJobModal isOpen onClose={vi.fn()} />);
    fill(/^Operation/, 'issue');
    fill(/^Idempotency key/, 'key-1');
    fill(/^Target domain/, 'app.example.test');
    fill(/^Command ref/, 'certbot-csr');
    fill(/^CA endpoint/, CA);
    fill(/^Cert file path/, '/etc/ssl/app.pem');
    fill(/^Domain validation/, 'http-01');
    fill(/^Webroot name/, 'site');
  });

  it('offers only Linux agents for an HTTP-01 job', () => {
    const refused = screen.getAllByRole('option', {
      name: /HTTP-01 needs Linux/,
    });
    expect(refused.map(option => option.value)).toEqual([
      'win-agent',
      'mac-agent',
    ]);
    refused.forEach(option => expect(option).toBeDisabled());
    fill(/^Agent/, 'web-agent');
    expect(screen.queryByText(NEEDS_LINUX)).toBeNull();
    expect(screen.getByRole('button', { name: 'Create job' })).toBeEnabled();
  });

  it('blocks Create job with a reason when the chosen agent runs on Windows', () => {
    fill(/^Agent/, 'web-agent');
    expect(screen.getByRole('button', { name: 'Create job' })).toBeEnabled();
    // A Windows agent cannot be chosen, so a saved Windows choice must block.
    fireEvent.change(screen.getByLabelText(/^Agent/), {
      target: { value: 'win-agent' },
    });
    expect(screen.getByText(NEEDS_LINUX)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create job' })).toBeDisabled();
  });
});
