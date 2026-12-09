import { fireEvent, render, screen } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { describe, expect, it, vi } from 'vitest';
import { ConfigStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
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

const WS = '045d89e4-3c97-4029-ab18-fa6f200ebe96';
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

  it('ACME store-only completes only when the order succeeded', () => {
    expect(
      isStepSatisfied('certops_first', {
        reality: acmeReality('succeeded'),
        progress: { certops: acmeProgress },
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
  const docs = () => [];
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
