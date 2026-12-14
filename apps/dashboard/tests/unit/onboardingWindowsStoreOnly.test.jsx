import { AGENT_PACKAGE_VERSION } from '../../src/components/onboarding/agentRelease.js';
import { fireEvent, render, screen } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { describe, expect, it, vi } from 'vitest';
import { waitFor } from '@testing-library/react';
import { createJob, getJob } from '../../src/components/certops/certopsJobsApi.js';
import IssueStep from '../../src/components/onboarding/certopsIssueStep.jsx';
import {
  ConfigStep,
  ObjectiveStep,
} from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { describeAgent } from '../../src/components/onboarding/certopsAgentStep.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import {
  agentMismatch,
  capabilityGap,
  requiredCapabilities,
  windowsDestinationFor,
} from '../../src/components/onboarding/certopsMatrix.js';
import {
  buildIssueJob,
  WINDOWS_ACME_PROFILE,
} from '../../src/components/onboarding/certopsConfig.js';
import { isStepSatisfied } from '../../src/components/onboarding/journeyPlanner.js';
import {
  scopeCertops,
  stashWindowsIssueRequest,
} from '../../src/components/onboarding/certopsScope.js';

vi.mock('../../src/components/certops/certopsJobsApi.js', () => ({
  createJob: vi.fn(),
  getJob: vi.fn(),
}));
vi.mock(
  '../../src/components/onboarding/approvalPolicy.jsx',
  async importOriginal => ({
    ...(await importOriginal()),
    useJobApprovalPolicy: () => ({ required: false }),
  })
);

const WS = '045d89e4-3c97-4029-ab18-fa6f200ebe96';
const docs = () => [];
const ACME_STORE_CAPS = [
  'windows-store-only-acme-v1',
  'evidence-claim-binding-v1',
];
const ADCS_STORE_CAPS = [
  'windows-store-only-adcs-v1',
  'adcs-enroll-v1',
  'evidence-claim-binding-v1',
];

const winAgent = (declaredCapabilities, extra = {}) => ({
  id: 'agent-1',
  platform: 'win32',
  status: 'active',
  livenessState: 'live',
  commandProfiles: [WINDOWS_ACME_PROFILE],
  declaredCapabilities,
  ...extra,
});

describe('destination defaults and saved sessions', () => {
  it('treats a session saved before the choice existed as IIS', () => {
    expect(windowsDestinationFor(undefined)).toBe('iis');
    expect(windowsDestinationFor({ objective: 'automate' })).toBe('iis');
    expect(windowsDestinationFor({ windowsDestination: 'bogus' })).toBe('iis');
    expect(windowsDestinationFor({ windowsDestination: 'store' })).toBe(
      'store'
    );
  });

  it('keeps an old IIS session on the IIS job and the IIS requirements', () => {
    const legacy = scopeCertops(
      {
        objective: 'automate',
        infrastructure: 'windows',
        iisSite: 'Default Web Site',
        iisPort: '443',
      },
      'automate'
    );
    const destination = windowsDestinationFor(legacy);
    expect(destination).toBe('iis');
    expect(requiredCapabilities('automate', 'windows', destination)).toEqual([
      'windows-cert-store-v1',
      'iis-binding-v1',
    ]);
    const job = buildIssueJob({
      os: 'windows',
      names: ['app.example.com'],
      zone: 'example.com',
      dnsProvider: 'cloudflare',
      iisSite: 'Default Web Site',
      iisPort: 443,
      destination,
      idempotencyKey: 'k',
    });
    expect(job.payload.target).toEqual({
      type: 'windows-iis',
      reference: 'app.example.com',
      store: 'My',
      binding: { site: 'Default Web Site', port: 443 },
    });
  });
});

describe('capability gating for store-only', () => {
  it('ACME store-only needs its native capability and claim-bound evidence, not IIS', () => {
    expect(requiredCapabilities('automate', 'windows', 'store')).toEqual(
      ACME_STORE_CAPS
    );
    expect(requiredCapabilities('automate', 'windows', 'store')).not.toContain(
      'iis-binding-v1'
    );
    expect(
      agentMismatch(winAgent(ACME_STORE_CAPS), 'automate', 'windows', 'store')
    ).toBeNull();
  });

  it('AD CS store-only needs windows-store-only-adcs-v1 with adcs-enroll-v1 and evidence', () => {
    expect(requiredCapabilities('adcs', 'windows', 'store')).toEqual(
      ADCS_STORE_CAPS
    );
    expect(
      agentMismatch(
        winAgent(['adcs-enroll-v1', 'evidence-claim-binding-v1']),
        'adcs',
        'windows',
        'store'
      )
    ).toMatch(/Missing capability: windows-store-only-adcs-v1/);
  });

  it('an ACME agent without windows-store-only-acme-v1 is not eligible, with the reason', () => {
    const reason = agentMismatch(
      winAgent(['evidence-claim-binding-v1']),
      'automate',
      'windows',
      'store'
    );
    expect(reason).toBe('Missing capability: windows-store-only-acme-v1');
  });

  it('an ACME agent without evidence-claim-binding-v1 is not eligible, with the reason', () => {
    expect(
      capabilityGap(
        'automate',
        'windows',
        ['windows-store-only-acme-v1'],
        'store'
      )
    ).toEqual(['evidence-claim-binding-v1']);
    expect(
      agentMismatch(
        winAgent(['windows-store-only-acme-v1']),
        'automate',
        'windows',
        'store'
      )
    ).toBe('Missing capability: evidence-claim-binding-v1');
  });

  it('the IIS destination still requires the IIS binding and does not need the store capability', () => {
    expect(
      agentMismatch(
        winAgent(['windows-cert-store-v1', 'iis-binding-v1']),
        'automate',
        'windows',
        'iis'
      )
    ).toBeNull();
    expect(
      agentMismatch(winAgent(ACME_STORE_CAPS), 'automate', 'windows', 'iis')
    ).toMatch(/windows-cert-store-v1, iis-binding-v1/);
  });
});

describe('store-only issue job', () => {
  const store = buildIssueJob({
    os: 'windows',
    names: ['app.example.com'],
    zone: 'example.com',
    dnsProvider: 'cloudflare',
    caEndpoint: 'https://acme-staging-v02.api.letsencrypt.org/directory',
    destination: 'store',
    assignedAgentId: 'agent-1',
    idempotencyKey: 'key-1',
  });

  it('targets the native machine store with no binding, site or consumer', () => {
    expect(store.operation).toBe('issue');
    expect(store.payload.target).toEqual({
      type: 'windows-cert-store',
      reference: 'app.example.com',
      store: 'My',
    });
    const text = JSON.stringify(store);
    expect(text).not.toMatch(/binding|iis|site|certPath/i);
  });

  it('sends only fields the server ACME store admission accepts', () => {
    const allowed = [
      'target',
      'sans',
      'caEndpoint',
      'commandRef',
      'dnsProvider',
      'dnsZone',
      'keyAlgorithm',
      'keySize',
      'acmeKind',
      'preferredChain',
      'eabRef',
      'accountRef',
    ];
    for (const key of Object.keys(store.payload)) {
      expect(allowed).toContain(key);
    }
    expect(store.payload.commandRef).toBe(WINDOWS_ACME_PROFILE);
    expect(store.payload.acmeKind).toBe('acme.sh');
    expect(store.assignedAgentId).toBe('agent-1');
  });
});

describe('completion of store-only setups', () => {
  const progress = {
    objective: 'adcs',
    infrastructure: 'windows',
    windowsDestination: 'store',
    storeIssueJobId: 'job-1',
    chosenAgentId: 'agent-1',
    chosenIssuerId: 'issuer-1',
    chosenIssuerConfirmed: 'issuer-1',
  };
  const adcsReality = storeIssuance => ({
    certops: {
      adcs: {
        issuers: [
          {
            id: 'issuer-1',
            name: 'CA',
            confirmed: true,
            safe: true,
            checked: true,
            checkedAfterPin: true,
          },
        ],
        // No renewal profile and no IIS attachment exist.
        profiles: 0,
        attached: 0,
        storeIssuance,
      },
    },
  });
  const installed = {
    requested: true,
    installed: true,
    jobId: 'job-1',
    agentId: 'agent-1',
    issuerId: 'issuer-1',
    jobStatus: 'succeeded',
  };

  it('AD CS store-only completes once the certificate is verified in the store, without IIS or renewal', () => {
    expect(
      isStepSatisfied('certops_adcs', {
        reality: adcsReality(installed),
        progress: { certops: progress },
        objective: 'adcs',
        goal: 'certops_adcs',
      })
    ).toBe(true);
  });

  it('AD CS store-only is not complete while the job is still running or failed', () => {
    for (const status of ['running', 'failed']) {
      expect(
        isStepSatisfied('certops_adcs', {
          reality: adcsReality({
            ...installed,
            installed: false,
            jobStatus: status,
          }),
          progress: { certops: progress },
          objective: 'adcs',
          goal: 'certops_adcs',
        })
      ).toBe(false);
    }
  });

  it('the IIS path keeps requiring a renewal profile, so a legacy session does not change', () => {
    const legacy = { ...progress, windowsDestination: undefined };
    expect(
      isStepSatisfied('certops_adcs', {
        reality: adcsReality(installed),
        progress: { certops: legacy },
        objective: 'adcs',
        goal: 'certops_adcs',
      })
    ).toBe(false);
  });

  const acmeProgress = {
    objective: 'automate',
    infrastructure: 'windows',
    windowsDestination: 'store',
    chosenAgentId: 'agent-1',
    issueJobId: 'job-2',
  };
  const acmeReality = (
    status,
    enrollment = null,
    targetType = 'windows-cert-store'
  ) => ({
    certops: {
      issueJob: {
        status,
        mode: 'real',
        id: 'job-2',
        targetType,
        agentId: 'agent-1',
        certificateId: 'cert-2',
      },
      acmeStoreIssuance: enrollment,
    },
  });
  const acmeInstalled = {
    jobId: 'job-2',
    agentId: 'agent-1',
    certificateId: 'cert-2',
    enrollmentId: 'enrollment-2',
    installed: true,
  };
  const satisfied = (reality, certops = acmeProgress) =>
    isStepSatisfied('certops_first', {
      reality,
      progress: { certops },
      objective: 'automate',
      goal: 'certops_automate',
    });

  it('ACME store-only does not complete from an old marker and a succeeded order alone', () => {
    expect(
      satisfied(acmeReality('succeeded'), {
        ...acmeProgress,
        acmeStoreInstalledJobId: 'job-2',
      })
    ).toBe(false);
  });

  it('a resumed ACME store session completes from the currently installed enrollment', () => {
    expect(
      satisfied(
        acmeReality('succeeded', acmeInstalled),
        JSON.parse(JSON.stringify(acmeProgress))
      )
    ).toBe(true);
  });

  it.each([
    { jobId: 'other-job' },
    { agentId: 'other-agent' },
    { certificateId: 'other-certificate' },
    { enrollmentId: null },
    { installed: false },
  ])('ACME requires exact evidence from its own enrollment (%s)', changes => {
    expect(
      satisfied(acmeReality('succeeded', { ...acmeInstalled, ...changes }))
    ).toBe(false);
  });

  it('IIS ACME completion requires its own job and target', () => {
    const progress = { ...acmeProgress, windowsDestination: undefined };
    expect(satisfied(acmeReality('succeeded', acmeInstalled), progress)).toBe(
      false
    );
    expect(
      satisfied(acmeReality('succeeded', null, 'windows-iis'), progress)
    ).toBe(true);
    expect(
      satisfied(acmeReality('succeeded', null, 'windows-iis'), {
        ...progress,
        issueJobId: 'other-job',
      })
    ).toBe(false);
  });

  it.each(['failed', 'orphaned_unknown_effect', 'pending', 'approved'])(
    'ACME store-only with a %s order does not complete the journey',
    status => {
      expect(
        isStepSatisfied('certops_first', {
          reality: acmeReality(status),
          progress: { certops: acmeProgress },
          objective: 'automate',
          goal: 'certops_automate',
        })
      ).toBe(false);
    }
  );
});

describe('the configuration uses the selected destination', () => {
  const ctxFor = certops => {
    const session = {
      intent: { goal: 'certops_automate' },
      progress: { certops },
    };
    return {
      session,
      workspaceId: WS,
      apiUrl: 'https://tt.example.com',
      docs,
      refresh: vi.fn().mockResolvedValue(undefined),
      controller: {
        update: vi.fn(mutate => {
          Object.assign(session, mutate(session));
          return Promise.resolve();
        }),
      },
    };
  };
  const base = {
    objective: 'automate',
    infrastructure: 'windows',
    names: 'app.example.com',
    zone: 'example.com',
    dnsProvider: 'cloudflare',
    acmeClientPath: 'C:\\acme\\acme.sh',
    acmeShellPath: 'C:\\Program Files\\Git\\bin\\bash.exe',
    caEndpoint: 'https://acme-staging-v02.api.letsencrypt.org/directory',
  };
  const mount = ctx =>
    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <ConfigStep ctx={ctx} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );

  it('preselects IIS for a session with no choice and shows the IIS fields', () => {
    mount(ctxFor(base));
    expect(screen.getByText('HTTPS binding (IIS site)')).toBeTruthy();
    expect(screen.queryByTestId('store-only-prerequisites')).toBeNull();
  });

  it('store-only hides IIS and names the certificate-store prerequisites', () => {
    const ctx = ctxFor({ ...base, windowsDestination: 'store' });
    mount(ctx);
    expect(screen.queryByText('HTTPS binding (IIS site)')).toBeNull();
    const prereq = screen.getByTestId('store-only-prerequisites').textContent;
    expect(prereq).toMatch(/LocalMachine\\CA/);
    expect(prereq).toMatch(/LocalMachine\\Root/);
    fireEvent.click(screen.getByText('I saved this file'));
    expect(ctx.session.progress.certops.windowsDestination).toBe('store');
  });
});

describe('Windows destination and agent reuse', () => {
  it.each([
    ['automate', ACME_STORE_CAPS],
    ['adcs', ADCS_STORE_CAPS],
  ])(
    'selects the Store destination before offering a qualified %s agent',
    async (objective, caps) => {
      const saved = { objective, infrastructure: 'windows' };
      const session = {
        intent: { goal: 'certops_' + objective },
        progress: { certops: saved },
      };
      const ctx = {
        session,
        workspaceId: WS,
        docs,
        summary: { certops: { agents: { items: [winAgent(caps)] } } },
        refresh: vi.fn().mockResolvedValue(undefined),
        controller: {
          update: vi.fn(mutate =>
            Promise.resolve(Object.assign(session, mutate(session)))
          ),
        },
      };
      render(
        <ChakraProvider>
          <DashboardThemeProvider>
            <ObjectiveStep ctx={ctx} />
          </DashboardThemeProvider>
        </ChakraProvider>
      );
      expect(screen.getByTestId('no-fitting-agent')).toBeTruthy();
      fireEvent.click(
        screen.getByRole('radio', { name: /Windows Certificate Store only/ })
      );
      fireEvent.click(screen.getByText('My agent is already set up'));
      fireEvent.change(screen.getByLabelText('Choose your agent'), {
        target: { value: 'agent-1' },
      });
      fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
      await waitFor(() =>
        expect(session.progress.certops).toMatchObject({
          windowsDestination: 'store',
          chosenAgentId: 'agent-1',
        })
      );
    }
  );
});

describe('issue step for ACME store-only', () => {
  const storeAgent = {
    id: 'a1',
    wireAgentId: 'agent-1',
    livenessState: 'live',
    platform: 'win32',
    commandProfiles: [WINDOWS_ACME_PROFILE],
    declaredCapabilities: ACME_STORE_CAPS,
    supportedOperations: ['issue'],
  };
  const storeSaved = {
    objective: 'automate',
    infrastructure: 'windows',
    windowsDestination: 'store',
    names: 'app.example.com',
    zone: 'example.com',
    dnsProvider: 'cloudflare',
    acmeClientPath: 'C:\\acme\\acme.sh',
    configReviewed: true,
    issueJobId: 'job-1',
    dryRunJobId: 'dry-1',
  };
  const succeeded = {
    id: 'job-1',
    status: 'succeeded',
    mode: 'real',
    agentId: 'a1',
    targetType: 'windows-cert-store',
    certificateId: 'cert-1',
  };
  const storeFacts = {
    jobId: 'job-1',
    agentId: 'a1',
    certificateId: 'cert-1',
    enrollmentId: 'enrollment-1',
    currentJobId: 'continuation-1',
  };
  const ctxFor = (saved, job = succeeded, enrollment = null) => {
    const session = {
      intent: { goal: 'certops_automate' },
      progress: { certops: saved },
    };
    return {
      session,
      workspaceId: WS,
      apiUrl: 'https://tt.example.com',
      docs,
      refresh: vi.fn().mockResolvedValue(undefined),
      summary: {
        certops: {
          agents: {
            live: 1,
            total: 1,
            executionEnabled: true,
            items: [storeAgent],
          },
          dryRun: { id: 'dry-1', agentId: 'a1', status: 'dry_run_complete' },
          issueJob: job,
          acmeStoreIssuance: enrollment,
        },
      },
      controller: {
        update: vi.fn(mutate => {
          Object.assign(session, mutate(session));
          return Promise.resolve();
        }),
      },
    };
  };
  const mount = ctx =>
    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <IssueStep ctx={ctx} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );
  it('names the configured ACME CA rather than staging', () => {
    mount(
      ctxFor(
        {
          ...storeSaved,
          issueJobId: null,
          caEndpoint: 'https://pki.example.test/directory',
        },
        null
      )
    );
    expect(
      screen.getByRole('button', { name: 'Request a certificate' })
    ).toBeTruthy();
    expect(document.body.textContent).toContain('configured ACME CA');
    expect(document.body.textContent).not.toContain('Let’s Encrypt staging');
    expect(document.body.textContent).not.toContain(
      'Staging certificates are not trusted'
    );
  });
  it('keeps the staging wording for the Let’s Encrypt staging directory', () => {
    mount(
      ctxFor(
        {
          ...storeSaved,
          issueJobId: null,
          caEndpoint: 'https://acme-staging-v02.api.letsencrypt.org/directory',
        },
        null
      )
    );
    expect(
      screen.getByRole('button', { name: 'Request a staging certificate' })
    ).toBeTruthy();
    expect(document.body.textContent).toContain('Let’s Encrypt staging CA');
  });
  it('succeeded order with an installing enrollment is not complete', () => {
    const ctx = ctxFor(storeSaved, succeeded, {
      ...storeFacts,
      enrollmentState: 'installing',
    });
    mount(ctx);
    expect(screen.getByText('Installing in the Windows store')).toBeTruthy();
    expect(screen.queryByText('Certificate issued')).toBeNull();
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('directs an earlier replayed Store job to Jobs without claiming installation or retrying', async () => {
    getJob.mockReset().mockResolvedValue({ job: { id: 'job-1', createdAt: '2026-12-09T08:00:00Z' } });
    const ctx = ctxFor(storeSaved);
    ctx.session.createdAt = '2026-12-10T08:00:00Z';
    mount(ctx);
    const link = await screen.findByRole('link', { name: 'Open the existing job' });
    expect(link.getAttribute('href')).toBe(`/certops/jobs?workspace=${WS}&job=job-1`);
    expect(screen.getByText('Review existing job')).toBeTruthy();
    expect(screen.queryByText('Installing in the Windows store')).toBeNull();
    expect(screen.queryByText('Certificate issued')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Request again' })).toBeNull();
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it.each(['2026-12-10T09:00:00Z', null])('does not infer a prior job from current or missing creation time (%s)', async createdAt => {
    getJob.mockReset().mockResolvedValue({ job: { id: 'job-1', createdAt } });
    const ctx = ctxFor(storeSaved);
    ctx.session.createdAt = '2026-12-10T08:00:00Z';
    mount(ctx);
    await waitFor(() => expect(getJob).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('link', { name: 'Open the existing job' })).toBeNull();
    expect(screen.getByText('Installing in the Windows store')).toBeTruthy();
    expect(screen.queryByText('Certificate issued')).toBeNull();
  });

  it('installed enrollment completes without a session marker or IIS', () => {
    const ctx = ctxFor(storeSaved, succeeded, {
      ...storeFacts,
      enrollmentState: 'installed',
      installed: true,
    });
    mount(ctx);
    expect(screen.getByText('Certificate issued')).toBeTruthy();
    expect(document.body.textContent).toContain('Automatic renewal is off');
    expect(document.body.textContent).not.toContain('HTTPS binding');
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('cancelled_no_effect offers an explicit new request', () => {
    mount(
      ctxFor(storeSaved, succeeded, {
        ...storeFacts,
        enrollmentState: 'cancelled_no_effect',
      })
    );
    expect(screen.getByTestId('acme-store-retry')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Request again' })).toBeTruthy();
  });

  it.each([true, false])(
    'routes uncertain work to the current job and represents its recovery gate (%s)',
    recoveryAvailable => {
      mount(
        ctxFor(
          storeSaved,
          { ...succeeded, status: 'orphaned_unknown_effect' },
          {
            ...storeFacts,
            enrollmentState: 'uncertain',
            outcomeUncertain: true,
            recoveryAvailable,
          }
        )
      );
      const link = screen.getByRole('link', {
        name: recoveryAvailable
          ? 'Open the job to recover on the original agent'
          : 'Review the installation job',
      });
      expect(link.getAttribute('href')).toBe(
        '/certops/jobs?workspace=' + WS + '&job=continuation-1'
      );
      expect(screen.queryByText('Certificate issued')).toBeNull();
      expect(
        screen.queryByRole('button', { name: 'Request again' })
      ).toBeNull();
    }
  );

  it('an incomplete summary cannot make another request available for an existing job', () => {
    mount(ctxFor(storeSaved, null));
    expect(
      screen.getByRole('button', { name: 'Check existing request' })
    ).toBeTruthy();
    expect(
      screen.queryByRole('button', { name: 'Request a staging certificate' })
    ).toBeNull();
  });

  it('resubmits only the exact saved Windows request after an ambiguous response', async () => {
    const body = buildIssueJob({
      os: 'windows',
      names: ['app.example.com'],
      zone: 'example.com',
      dnsProvider: 'cloudflare',
      destination: 'store',
      assignedAgentId: 'a1',
      idempotencyKey: 'original-attempt',
    });
    createJob.mockReset().mockResolvedValue({ job: { id: 'adopted-job' } });
    const ctx = ctxFor(
      {
        ...storeSaved,
        issueJobId: null,
        issueRequest: stashWindowsIssueRequest(body),
      },
      null
    );
    mount(ctx);
    fireEvent.click(
      screen.getByRole('button', { name: 'Resume existing request' })
    );
    await waitFor(() =>
      expect(ctx.session.progress.certops.issueJobId).toBe('adopted-job')
    );
    expect(createJob).toHaveBeenCalledExactlyOnceWith(WS, body);
    expect(ctx.session.progress.certops.issueRequest).toBeNull();
  });

  it.each(['CERTOPS_JOB_INVALID', 'CERTOPS_ACME_STORE_INVALID'])(
    'releases a fresh Windows request rejected by server validation (%s)',
    async code => {
      createJob.mockReset().mockRejectedValue({
        response: {
          status: 400,
          data: { code, error: 'Fix the destination' },
        },
      });
      const ctx = ctxFor({ ...storeSaved, issueJobId: null }, null);
      mount(ctx);
      fireEvent.click(screen.getByTestId('dryrun-ack'));
      fireEvent.click(
        screen.getByRole('button', { name: 'Request a staging certificate' })
      );
      await screen.findByText('Fix the destination');
      expect(ctx.session.progress.certops.issueRequest).toBeNull();
      expect(ctx.session.progress.certops.issueJobId).toBeNull();
    }
  );

  it('IIS keeps completion independent of Store enrollment', () => {
    mount(
      ctxFor(
        {
          ...storeSaved,
          windowsDestination: undefined,
          iisSite: 'Default Web Site',
          iisPort: 443,
        },
        { ...succeeded, targetType: 'windows-iis' }
      )
    );
    expect(screen.getByText('Certificate issued')).toBeTruthy();
  });
});

describe('missing capability wording names who declares it', () => {
  const agent = winAgent([]);
  it('a Windows Store capability points to the current native agent', () => {
    const text = describeAgent(agent, [
      'windows-store-only-acme-v1',
    ]).problems.join(' ');
    expect(text).toMatch(/Missing capabilities: windows-store-only-acme-v1/);
    expect(text).toContain(
      `native Windows AMD64 agent ${AGENT_PACKAGE_VERSION} or later declares windows-store-only-acme-v1`
    );
  });
  it('an older capability keeps the 0.18.0 minimum', () => {
    const text = describeAgent(agent, ['iis-binding-v1']).problems.join(' ');
    expect(text).toMatch(/Agent 0\.18\.0 or later declares iis-binding-v1/);
    expect(text).not.toContain(AGENT_PACKAGE_VERSION);
  });
});
