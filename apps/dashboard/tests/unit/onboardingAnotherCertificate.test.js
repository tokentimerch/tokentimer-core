import { describe, expect, it } from 'vitest';

import {
  confirmConfig,
  replacedOrder,
} from '../../src/components/onboarding/certopsOrderChange.js';
import {
  installerOptionsFor,
  installerOptionsKey,
} from '../../src/components/onboarding/certopsConfig.js';
import { mergeCertops } from '../../src/components/onboarding/certopsScope.js';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import { realAgent, WINDOWS_0_18_0 } from './helpers/realAgentPayload.js';

// A finished setup is used for another certificate on the same server. The
// steps come from the real planner, never from expected key names.

const agent = platform =>
  realAgent(platform, {
    id: 'a1',
    commandProfiles: platform === 'win32' ? ['acme-windows'] : ['certbot'],
    supportedOperations: ['discover', 'issue', 'reload'],
    declaredCapabilities: [
      ...WINDOWS_0_18_0,
      'windows-store-only-acme-v1',
      'windows-store-only-adcs-v1',
    ],
    existedBeforeSession: false,
  });

const PATHS = {
  Linux: {
    goal: 'certops_automate',
    target: 'file',
    saved: {
      objective: 'automate',
      infrastructure: 'linux',
      certPath: '/etc/ssl/tokentimer/www.pem',
      reloadService: 'nginx',
      issueJobId: 'j1',
      issueReloadService: 'nginx',
    },
  },
  'Windows with IIS': {
    goal: 'certops_automate',
    target: 'windows-iis',
    saved: {
      objective: 'automate',
      infrastructure: 'windows',
      windowsDestination: 'iis',
      iisSite: 'Default Web Site',
      iisPort: '443',
      issueJobId: 'j1',
    },
  },
  'Windows store': {
    goal: 'certops_automate',
    target: 'windows-cert-store',
    saved: {
      objective: 'automate',
      infrastructure: 'windows',
      windowsDestination: 'store',
      issueJobId: 'j1',
    },
  },
  'Microsoft CA, Windows store': {
    goal: 'certops_adcs',
    saved: {
      objective: 'adcs',
      infrastructure: 'windows',
      windowsDestination: 'store',
      caHost: 'ca01.corp.example.com',
      caName: 'Corp CA',
      template: 'WebServer',
      chosenAgentId: 'a1',
      chosenAgentConfirmed: 'a1',
      chosenIssuerId: 'issuer-1',
      chosenIssuerConfirmed: 'issuer-1',
      storeIssueJobId: 'j1',
    },
  },
};

const finished = path => {
  const saved = {
    names: 'www.example.com',
    zone: 'example.com',
    dnsProvider: 'cloudflare',
    caEndpoint: 'https://acme-staging-v02.api.letsencrypt.org/directory',
    configReviewed: true,
    dryRunJobId: 'd1',
    dryRunRequestKey: 'k1',
    dryRunRequestAgentId: 'a1',
    ...PATHS[path].saved,
  };
  const { objective, infrastructure, certPath, reloadService } = saved;
  return {
    ...saved,
    installerKey: installerOptionsKey(
      installerOptionsFor({
        objective,
        infrastructure,
        certPath,
        reloadService,
      })
    ),
  };
};

/** What the API reports: it looks up the job ids saved in the session. */
function reality(path, saved, status = 'succeeded') {
  const windows = saved.infrastructure === 'windows';
  const order = saved.issueJobId
    ? {
        id: saved.issueJobId,
        status,
        mode: 'real',
        agentId: 'a1',
        certificateId: 'c1',
        targetType: PATHS[path].target,
      }
    : null;
  const refused = saved.storeIssueJobId ? 'refused' : 'cancelled_no_effect';
  const installed = {
    jobId: 'j1',
    agentId: 'a1',
    issuerId: 'issuer-1',
    enrollmentId: 'e1',
    certificateId: 'c1',
    installed: status === 'succeeded',
    enrollmentState: status === 'succeeded' ? 'installed' : refused,
    outcomeUncertain: false,
  };
  return {
    alerts: { smtpConfigured: true },
    certops: {
      agents: {
        live: 1,
        total: 1,
        executionEnabled: true,
        items: [agent(windows ? 'win32' : 'linux')],
      },
      certificates: { observed: 1, total: 1 },
      dryRun: saved.dryRunJobId
        ? { id: 'd1', status: 'dry_run_complete', agentId: 'a1' }
        : null,
      issueJob: order,
      acmeStoreIssuance:
        order && PATHS[path].target === 'windows-cert-store' ? installed : null,
      adcs: {
        issuers: [
          {
            id: 'issuer-1',
            confirmed: true,
            safe: true,
            profileCount: 1,
            checkedAfterPin: true,
          },
        ],
        profiles: 1,
        storeIssuance: saved.storeIssueJobId ? installed : null,
      },
    },
  };
}

const LATER = [
  'certops_agent',
  'certops_execution',
  'certops_first',
  'certops_adcs',
];
const open = (path, saved, summary = reality(path, saved)) =>
  planJourney({
    intent: { goal: PATHS[path].goal },
    progress: { certops: saved },
    reality: summary,
  })
    .steps.filter(s => LATER.includes(s.id) && s.status !== 'done')
    .map(s => s.id);

const confirm = (path, saved, values, summary = reality(path, saved)) =>
  mergeCertops(
    saved,
    saved.objective,
    confirmConfig(
      saved,
      { names: saved.names, caEndpoint: saved.caEndpoint, ...values },
      summary.certops
    )
  );

describe.each(Object.keys(PATHS))('another certificate: %s', path => {
  const last =
    PATHS[path].goal === 'certops_adcs' ? 'certops_adcs' : 'certops_first';

  it('starts from a finished setup', () => {
    expect(open(path, finished(path))).toEqual([]);
  });

  it('reopens the test and the request for another name', () => {
    const before = finished(path);
    const next = confirm(path, before, { names: 'shop.example.com' });
    expect(open(path, next)).toContain(last);
    if (last === 'certops_first')
      expect(open(path, next)).toContain('certops_execution');
    // Before the page has read the server again.
    expect(open(path, next, reality(path, before))).toContain(last);
    // The next request must never replay the previous one.
    expect(next.issueAttempt).toBe(2);
  });

  it('changes nothing when the same page is confirmed again', () => {
    const next = confirm(path, finished(path), { names: ' WWW.example.com, ' });
    expect(open(path, next)).toEqual([]);
    expect(next.issueAttempt).toBeUndefined();
  });

  it('keeps the test when the first request did not succeed', () => {
    const before = finished(path);
    const failed = reality(path, before, 'failed');
    const next = confirm(path, before, { names: 'shop.example.com' }, failed);
    expect(next).toMatchObject({ dryRunJobId: 'd1', issueAttempt: 2 });
    expect(next.issueJobId ?? next.storeIssueJobId ?? null).toBeNull();
  });
});

describe('what counts as another certificate', () => {
  it('includes the move from the staging CA to the production CA', () => {
    const before = finished('Linux');
    const next = confirm('Linux', before, {
      caEndpoint: 'https://acme-v02.api.letsencrypt.org/directory',
    });
    expect(open('Linux', next)).toEqual(['certops_execution', 'certops_first']);
  });

  it('does not include folders or revocation addresses', () => {
    expect(
      replacedOrder(
        finished('Linux'),
        { directories: '/srv', revocationOrigins: 'http://crl.example.com' },
        null
      )
    ).toBe('');
  });

  it.each([
    ['still running', { issueJobId: 'j1' }],
    ['sent without an answer', { issueJobId: null, issueRequest: { id: 1 } }],
  ])('is refused while a Windows request is %s', (_, request) => {
    const path = 'Windows with IIS';
    const before = { ...finished(path), ...request };
    const { certops } = reality(path, before, 'running');
    expect(() =>
      confirmConfig(before, { names: 'shop.example.com' }, certops)
    ).toThrow('still open');
    // The page itself can be confirmed again, and folders can change.
    expect(
      confirmConfig(before, { names: before.names, directories: 'x' }, certops)
    ).toEqual({ names: before.names, directories: 'x', configReviewed: true });
  });

  it('keeps the previous Windows work in the history', () => {
    const next = confirm('Windows with IIS', finished('Windows with IIS'), {
      names: 'shop.example.com',
    });
    expect(next.windowsJobHistory).toEqual([
      {
        destination: 'iis',
        agentId: null,
        issuerId: null,
        dryRunJobId: 'd1',
        issueJobId: 'j1',
      },
    ]);
  });

  it.each(['observe', 'vault'])(
    'leaves a goal without its own request alone (%s)',
    objective => {
      const saved = { ...finished('Linux'), objective };
      expect(confirmConfig(saved, { names: 'shop.example.com' }, null)).toEqual(
        { names: 'shop.example.com', configReviewed: true }
      );
    }
  );
});
