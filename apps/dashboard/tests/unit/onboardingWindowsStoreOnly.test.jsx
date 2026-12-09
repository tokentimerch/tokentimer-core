import { fireEvent, render, screen } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { describe, expect, it, vi } from 'vitest';
import { waitFor } from '@testing-library/react';
import { getAcmeStoreEnrollmentByJob } from '../../src/components/certops/certopsEnrollmentsApi.js';
import IssueStep, {
  acmeStoreOrderView,
  acmeStoreStepView,
} from '../../src/components/onboarding/certopsIssueStep.jsx';
import { ConfigStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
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
import { scopeCertops } from '../../src/components/onboarding/certopsScope.js';

vi.mock('../../src/components/certops/certopsEnrollmentsApi.js', () => ({
  getAcmeStoreEnrollmentByJob: vi.fn(),
}));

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

  const acmeReality = status => ({
    certops: { issueJob: { status, mode: 'real', id: 'job-2' } },
  });
  const acmeProgress = {
    objective: 'automate',
    infrastructure: 'windows',
    windowsDestination: 'store',
  };

  it('ACME store-only does not complete from a succeeded order alone', () => {
    // The continuation that installs the certificate may still be pending.
    expect(
      isStepSatisfied('certops_first', {
        reality: acmeReality('succeeded'),
        progress: { certops: acmeProgress },
        objective: 'automate',
        goal: 'certops_automate',
      })
    ).toBe(false);
  });

  it('ACME store-only completes once the enrollment of this order is installed', () => {
    expect(
      isStepSatisfied('certops_first', {
        reality: acmeReality('succeeded'),
        progress: {
          certops: { ...acmeProgress, acmeStoreInstalledJobId: 'job-2' },
        },
        objective: 'automate',
        goal: 'certops_automate',
      })
    ).toBe(true);
  });

  it('a record for another order does not complete this one', () => {
    expect(
      isStepSatisfied('certops_first', {
        reality: acmeReality('succeeded'),
        progress: {
          certops: { ...acmeProgress, acmeStoreInstalledJobId: 'job-old' },
        },
        objective: 'automate',
        goal: 'certops_automate',
      })
    ).toBe(false);
  });

  it('IIS ACME completion is unchanged by the installation record', () => {
    expect(
      isStepSatisfied('certops_first', {
        reality: acmeReality('succeeded'),
        progress: {
          certops: { objective: 'automate', infrastructure: 'windows' },
        },
        objective: 'automate',
        goal: 'certops_automate',
      })
    ).toBe(true);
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

describe('the configuration step offers both destinations', () => {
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
    expect(
      screen.getByRole('radio', {
        name: /explicitly consented IIS consumers/,
      }).checked
    ).toBe(true);
    expect(screen.getByText('HTTPS binding (IIS site)')).toBeTruthy();
    expect(screen.queryByTestId('store-only-prerequisites')).toBeNull();
  });

  it('store-only hides IIS, names the certificate-store prerequisites and saves the choice', () => {
    const ctx = ctxFor(base);
    mount(ctx);
    fireEvent.click(
      screen.getByRole('radio', { name: /Windows Certificate Store only/ })
    );
    expect(screen.queryByText('HTTPS binding (IIS site)')).toBeNull();
    const prereq = screen.getByTestId('store-only-prerequisites').textContent;
    expect(prereq).toMatch(/LocalMachine\\CA/);
    expect(prereq).toMatch(/LocalMachine\\Root/);
    fireEvent.click(screen.getByText('I saved this file'));
    expect(ctx.session.progress.certops.windowsDestination).toBe('store');
  });
});

describe('ACME store-only installation state', () => {
  it('maps each enrollment state to exactly one outcome', () => {
    expect(
      acmeStoreStepView({ state: 'installed', outcomeUncertain: false }).kind
    ).toBe('installed');
    expect(
      acmeStoreStepView({ state: 'installing', outcomeUncertain: false }).kind
    ).toBe('progress');
    expect(acmeStoreStepView({ state: 'cancelled_no_effect' }).kind).toBe(
      'retry'
    );
    expect(acmeStoreStepView({ state: 'uncertain' }).kind).toBe('recovery');
    // Installed but uncertain is never complete.
    expect(
      acmeStoreStepView({ state: 'installed', outcomeUncertain: true }).kind
    ).toBe('recovery');
    expect(acmeStoreStepView(null, { response: { status: 404 } }).kind).toBe(
      'progress'
    );
    expect(acmeStoreStepView(null, { response: { status: 500 } }).kind).toBe(
      'error'
    );
  });

  it('never shows an installed order as done unless the enrollment is installed', () => {
    expect(acmeStoreOrderView('progress').done).toBeUndefined();
    expect(acmeStoreOrderView('recovery').done).toBeUndefined();
    expect(acmeStoreOrderView('retry').failed).toBe(true);
    expect(acmeStoreOrderView('installed').done).toBe(true);
  });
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
  };
  const succeeded = { id: 'job-1', status: 'succeeded', mode: 'real' };
  const ctxFor = (saved, job = succeeded) => {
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
          dryRun: { status: 'dry_run_complete' },
          issueJob: job,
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
  const lookup = value =>
    getAcmeStoreEnrollmentByJob.mockReset().mockResolvedValue(value);

  it('succeeded order with an installing enrollment is not complete', async () => {
    lookup({
      enrollmentId: 'e1',
      state: 'installing',
      outcomeUncertain: false,
    });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByText('Installing in the Windows store')).toBeTruthy()
    );
    expect(document.body.textContent).not.toContain('Certificate issued');
    expect(ctx.controller.update).not.toHaveBeenCalled();
    expect(getAcmeStoreEnrollmentByJob).toHaveBeenCalledWith(WS, 'job-1');
  });

  it('installed enrollment completes without IIS and without renewal', async () => {
    lookup({ enrollmentId: 'e1', state: 'installed', outcomeUncertain: false });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByText('Certificate issued')).toBeTruthy()
    );
    expect(document.body.textContent).toContain('Automatic renewal is off');
    expect(document.body.textContent).not.toContain('HTTPS binding');
    await waitFor(() =>
      expect(ctx.session.progress.certops.acmeStoreInstalledJobId).toBe('job-1')
    );
    const planned = isStepSatisfied('certops_first', {
      reality: { certops: { issueJob: succeeded } },
      progress: { certops: ctx.session.progress.certops },
      objective: 'automate',
      goal: 'certops_automate',
    });
    expect(planned).toBe(true);
  });

  it('cancelled_no_effect is not complete and offers a new request', async () => {
    lookup({
      enrollmentId: 'e1',
      state: 'cancelled_no_effect',
      outcomeUncertain: false,
    });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByTestId('acme-store-retry')).toBeTruthy()
    );
    expect(document.body.textContent).not.toContain('Certificate issued');
    expect(screen.getByRole('button', { name: 'Request again' })).toBeTruthy();
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('uncertain outcome is not complete and points to the certificate recovery', async () => {
    lookup({
      enrollmentId: 'e1',
      state: 'uncertain',
      outcomeUncertain: true,
      recoveryAvailable: true,
    });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByTestId('acme-store-recovery')).toBeTruthy()
    );
    expect(document.body.textContent).toContain('Certificate Management');
    expect(document.body.textContent).not.toContain('Certificate issued');
    expect(screen.queryByRole('button', { name: 'Request again' })).toBeNull();
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('a 404 lookup is progress, not a crash and not complete', async () => {
    getAcmeStoreEnrollmentByJob
      .mockReset()
      .mockRejectedValue({ response: { status: 404 } });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByText('Installing in the Windows store')).toBeTruthy()
    );
    expect(document.body.textContent).not.toContain('Certificate issued');
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('a failed lookup is not complete and says so', async () => {
    getAcmeStoreEnrollmentByJob
      .mockReset()
      .mockRejectedValue({ response: { status: 500 } });
    const ctx = ctxFor(storeSaved);
    mount(ctx);
    await waitFor(() =>
      expect(screen.getByText('Installation not confirmed')).toBeTruthy()
    );
    expect(document.body.textContent).not.toContain('Certificate issued');
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('IIS keeps its own completion and does not read the store enrollment', () => {
    getAcmeStoreEnrollmentByJob.mockReset();
    const ctx = ctxFor({
      ...storeSaved,
      windowsDestination: undefined,
      iisSite: 'Default Web Site',
      iisPort: 443,
    });
    mount(ctx);
    expect(document.body.textContent).toContain('Certificate issued');
    expect(getAcmeStoreEnrollmentByJob).not.toHaveBeenCalled();
  });
});

describe('missing capability wording names who declares it', () => {
  const agent = winAgent([]);
  it('a Windows Store capability points to the native 0.21.0 agent', () => {
    const text = describeAgent(agent, [
      'windows-store-only-acme-v1',
    ]).problems.join(' ');
    expect(text).toMatch(/Missing capabilities: windows-store-only-acme-v1/);
    expect(text).toMatch(
      /native Windows AMD64 agent 0\.21\.0 or later declares windows-store-only-acme-v1/
    );
  });
  it('an older capability keeps the 0.18.0 minimum', () => {
    const text = describeAgent(agent, ['iis-binding-v1']).problems.join(' ');
    expect(text).toMatch(/Agent 0\.18\.0 or later declares iis-binding-v1/);
    expect(text).not.toMatch(/0\.21\.0/);
  });
});
