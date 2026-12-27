import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { get } = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../../src/utils/apiClient', () => ({ default: { get } }));

import { FirstCertificateStep } from '../../src/components/onboarding/certopsFinalSteps.jsx';
import { ConfigStep } from '../../src/components/onboarding/certopsSetupSteps.jsx';
import { chooseInfrastructure } from '../../src/components/onboarding/certopsScope.js';
import { planJourney } from '../../src/components/onboarding/journeyPlanner.js';
import { progressForGoalChange } from '../../src/components/onboarding/sessionTransitions.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { realAgent } from './helpers/realAgentPayload.js';

const FIRST = 'http://crl.first.example';
const SECOND = 'http://crl.second.example';

const enrolled = (platform, name, extra = {}) =>
  realAgent(platform, {
    id: `${name}-row`,
    wireAgentId: name,
    name,
    hostname: name,
    ...extra,
  });
// What the revocation address list returns for one agent.
const reported = (name, address, platform = 'linux') => ({
  agentId: name,
  name,
  platform,
  status: 'active',
  monitoring: 'enabled',
  reportsAddresses: true,
  approvedOriginCount: 1,
  reportedAt: '2026-01-01T00:00:00Z',
  origins: [
    {
      origin: address,
      approval: 'approved',
      kinds: ['crl'],
      certificateAuthorities: [],
      outcomes: ['good'],
      certificateCount: 1,
    },
  ],
});

function mount(Component, { goal = 'certops_observe', certops, items = [] }) {
  const summary = {
    certops: {
      agents: { live: items.length, total: items.length, items },
      certificates: { observed: 3, total: 3 },
    },
  };
  const session = { intent: { goal }, progress: { certops } };
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <Component
          ctx={{
            session,
            summary,
            workspaceId: 'w1',
            apiUrl: 'https://tt.example.com',
            docs: () => [],
            refresh: vi.fn().mockResolvedValue(undefined),
            controller: { update: vi.fn().mockResolvedValue(undefined) },
          }}
        />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

const configStatus = (certops, goal = 'certops_observe') =>
  planJourney({
    intent: { goal },
    progress: { certops },
    reality: { alerts: { smtpConfigured: true }, certops: {} },
  }).steps.find(step => step.id === 'certops_config').status;

const originsField = () =>
  screen.getByPlaceholderText('http://pki.example.com');

beforeEach(() => {
  get.mockReset();
  get.mockResolvedValue({ data: { items: [reported('web-01', FIRST)] } });
});
afterEach(cleanup);

describe('approved addresses in the configuration step', () => {
  const finished = (infrastructure, extra = {}) => ({
    objective: 'observe',
    infrastructure,
    configReviewed: true,
    executionAcknowledged: true,
    revocationOrigins: FIRST,
    ...extra,
  });

  it('shows them again when the same setup is resumed', () => {
    mount(ConfigStep, { certops: finished('linux') });
    expect(originsField().value).toBe(FIRST);
  });

  it.each([
    ['another platform', finished('linux'), ['windows']],
    [
      'another agent',
      finished('windows', {
        chosenAgentId: 'web-01-row',
        chosenAgentConfirmed: 'web-01-row',
      }),
      ['windows', 'web-02-row'],
    ],
    [
      'a new agent',
      finished('windows', {
        chosenAgentId: 'web-01-row',
        chosenAgentConfirmed: 'web-01-row',
      }),
      ['windows', null],
    ],
  ])('asks for them again with %s', async (_name, before, pick) => {
    const certops = chooseInfrastructure(before, 'observe', ...pick);
    expect(configStatus(before)).toBe('done');
    expect(configStatus(certops)).not.toBe('done');
    mount(ConfigStep, { certops });
    const known = await screen.findByRole('checkbox', { name: FIRST });
    expect(known.checked).toBe(false);
    expect(originsField().value).toBe('');
    expect(document.body.textContent).toContain('"allowedOrigins": []');
  });

  it('never carries them to another goal, and restores them on the way back', () => {
    const away = progressForGoalChange(
      { certops: finished('linux') },
      'certops_automate'
    );
    expect(configStatus(away.certops, 'certops_automate')).not.toBe('done');
    mount(ConfigStep, { goal: 'certops_automate', certops: away.certops });
    expect(originsField().value).toBe('');
    cleanup();
    const back = progressForGoalChange(away, 'certops_observe');
    mount(ConfigStep, { certops: back.certops });
    expect(originsField().value).toBe(FIRST);
  });
});

describe('the revocation panel of the first certificate step', () => {
  const linux = { objective: 'observe', infrastructure: 'linux' };
  const old = enrolled('linux', 'web-01', { existedBeforeSession: true });
  const fresh = enrolled('linux', 'web-02', { existedBeforeSession: false });
  const panel = () => screen.getByTestId('onboarding-revocation');
  const box = name => screen.queryByRole('checkbox', { name, hidden: true });

  it('follows the agent this setup installed, not one that was there before', async () => {
    get.mockResolvedValue({
      data: { items: [reported('web-01', FIRST), reported('web-02', SECOND)] },
    });
    mount(FirstCertificateStep, { certops: linux, items: [fresh, old] });
    await waitFor(() => expect(box(/crl\.second/)).not.toBeNull());
    expect(box(/crl\.first/)).toBeNull();
    expect(panel().textContent).toContain('web-02');
    expect(panel().textContent).not.toContain('web-01');
  });

  it('waits for that agent instead of showing the previous one', async () => {
    mount(FirstCertificateStep, { certops: linux, items: [fresh, old] });
    await screen.findByText(
      /No revocation report is available for this selection/
    );
    expect(box(/crl\.first/)).toBeNull();
    expect(panel().textContent).toContain('web-02');
  });

  it('follows the newest agent when both joined during this guide', async () => {
    get.mockResolvedValue({
      data: { items: [reported('web-01', FIRST), reported('web-02', SECOND)] },
    });
    // The summary lists the newest agent first.
    mount(FirstCertificateStep, {
      certops: linux,
      items: [fresh, { ...old, existedBeforeSession: false }],
    });
    await waitFor(() => expect(box(/crl\.second/)).not.toBeNull());
    expect(box(/crl\.first/)).toBeNull();
  });

  it('ignores an agent of another platform', async () => {
    get.mockResolvedValue({
      data: {
        items: [reported('win-01', FIRST, 'win32'), reported('web-02', SECOND)],
      },
    });
    mount(FirstCertificateStep, {
      certops: linux,
      items: [enrolled('win32', 'win-01'), fresh],
    });
    await waitFor(() => expect(box(/crl\.second/)).not.toBeNull());
    expect(box(/crl\.first/)).toBeNull();
  });

  it('follows the existing agent the operator chose', async () => {
    get.mockResolvedValue({
      data: { items: [reported('web-01', FIRST), reported('web-02', SECOND)] },
    });
    mount(FirstCertificateStep, {
      certops: {
        ...linux,
        chosenAgentId: old.id,
        chosenAgentConfirmed: old.id,
      },
      items: [fresh, old],
    });
    await waitFor(() => expect(box(/crl\.first/)).not.toBeNull());
    expect(box(/crl\.second/)).toBeNull();
    expect(panel().textContent).toContain('web-01');
  });
});
