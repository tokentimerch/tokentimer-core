import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const { get } = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../../src/utils/apiClient.js', async importOriginal => ({
  ...(await importOriginal()),
  default: { get },
}));

import ReadinessPanel from '../../src/components/control-center/ReadinessPanel.jsx';
import { useCapabilityReadiness } from '../../src/hooks/useCapabilityReadiness.js';
import {
  coverageGapPath,
  readinessActionPath,
} from '../../src/utils/readinessLinks.js';

const WS = '11111111-1111-4111-8111-111111111111';

function capability(overrides) {
  return {
    id: 'agents',
    title: 'Agents',
    availability: { available: true, reason: null },
    state: 'ready',
    reason: { code: 'agent_verified', summary: 'Works.', subject: null },
    evidence: {
      configured: true,
      executed: true,
      verified: true,
      lastVerifiedAt: '2026-12-01T00:00:00.000Z',
    },
    lastCheckedAt: '2026-12-02T00:00:00.000Z',
    expiresAt: null,
    reference: null,
    action: null,
    counts: { total: 1, ready: 1 },
    checks: [],
    ...overrides,
  };
}

function action(overrides) {
  return {
    kind: 'review',
    label: 'Open the job',
    page: 'jobs',
    params: { jobId: 'job-1' },
    requiredRole: 'workspace_manager',
    allowed: true,
    ...overrides,
  };
}

function renderPanel(data, state = {}) {
  const refetch = vi.fn();
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        {' '}
        <MemoryRouter>
          <ReadinessPanel
            readiness={{ data, error: '', loading: false, refetch, ...state }}
            workspaceId={WS}
          />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
  return { refetch };
}

const report = (capabilities, extra = {}) => ({
  contractVersion: 1,
  capabilities,
  coverage: null,
  generatedAt: '2026-12-02T00:00:00.000Z',
  isComplete: true,
  ...extra,
});

describe('ReadinessPanel', () => {
  it('puts what needs action first and links to the screen that fixes it', () => {
    renderPanel(
      report([
        capability({ id: 'renewals', title: 'Renewals' }),
        capability({
          state: 'needs_attention',
          reason: {
            code: 'agent_job_failed',
            summary: "The agent's last job failed.",
            subject: { id: 'a', name: 'edge-1' },
          },
          reference: 'job-1',
          counts: { total: 3, ready: 2 },
          action: action(),
        }),
      ])
    );
    const cards = screen.getAllByRole('listitem');
    expect(within(cards[0]).getByText('Needs attention')).toBeVisible();
    expect(within(cards[0]).getByText('edge-1')).toBeVisible();
    expect(within(cards[0]).getByText('Reference job-1')).toBeVisible();
    expect(within(cards[0]).getByText('2 of 3 ready')).toBeVisible();
    // The success can belong to another agent than the one named above.
    expect(
      within(cards[0]).getByText(/^Last success in this workspace .*\d:\d\d/)
    ).toBeVisible();
    expect(within(cards[1]).getByText('Ready')).toBeVisible();
    expect(
      screen.getByRole('link', { name: 'Open the job, Agents' })
    ).toHaveAttribute('href', `/certops/jobs?workspace=${WS}&job=job-1`);
  });

  it('says "Never checked" only for what nobody has run yet', () => {
    const undated = {
      lastCheckedAt: null,
      evidence: { configured: true, executed: false, lastVerifiedAt: null },
    };
    renderPanel(
      report([
        capability({ ...undated, state: 'needs_attention' }),
        capability({ ...undated, id: 'issuers', state: 'not_verified' }),
      ])
    );
    const cards = screen.getAllByRole('listitem');
    expect(within(cards[0]).queryByText('Never checked')).toBeNull();
    expect(within(cards[1]).getByText('Never checked')).toBeVisible();
  });

  it('says who can act instead of linking to a page the viewer cannot open', () => {
    renderPanel(
      report([
        capability({
          id: 'alert_channels',
          title: 'Alert channels',
          state: 'needs_attention',
          action: action({
            label: 'Configure the provider',
            page: 'system_settings',
            requiredRole: 'system_admin',
            allowed: false,
          }),
        }),
      ])
    );
    expect(
      screen.getByText('Configure the provider: ask a system administrator.')
    ).toBeVisible();
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('shows an unavailable capability without giving it a state', () => {
    renderPanel(
      report([
        capability({
          availability: {
            available: false,
            reason: {
              code: 'not_in_edition',
              summary: 'Not available in this edition.',
            },
          },
          state: null,
          reason: null,
          evidence: null,
          counts: null,
        }),
      ])
    );
    expect(screen.getByText('Unavailable')).toBeVisible();
    expect(screen.getByText('Not available in this edition.')).toBeVisible();
    expect(screen.queryByText('Not configured')).toBeNull();
  });

  it('displays a capability, reason and page this version does not know', () => {
    renderPanel(
      report([
        capability({
          id: 'something_new',
          title: 'Something new',
          state: 'not_verified',
          reason: {
            code: 'brand_new',
            summary: 'Server wording.',
            subject: null,
          },
          action: action({ page: 'a_future_page', label: 'Look at it' }),
        }),
      ])
    );
    expect(screen.getByText('Server wording.')).toBeVisible();
    expect(screen.getByText('Look at it')).toBeVisible();
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('links each coverage gap to the matching certificates, with its reasons', () => {
    renderPanel(
      report([], {
        coverage: {
          total: 8,
          gaps: [
            {
              code: 'no_failure_alerts',
              title: 'No renewal failure alerts',
              count: 3,
              filter: 'noFailureAlerts',
              reasons: [
                { code: 'no_channel', summary: 'No channel', count: 3 },
              ],
            },
            {
              code: 'no_renewal_profile',
              title: 'No renewal profile',
              count: 0,
              filter: 'noRenewalProfile',
              reasons: [],
            },
          ],
        },
      })
    );
    expect(
      screen.getByRole('link', { name: 'No renewal failure alerts: 3' })
    ).toHaveAttribute(
      'href',
      `/certops/certificates?workspace=${WS}&coverage=noFailureAlerts`
    );
    expect(screen.getByText('No channel: 3')).toBeVisible();
    expect(screen.queryByText(/No renewal profile/)).toBeNull();
  });

  it('refreshes from the panel and states when the view is partial', () => {
    const { refetch } = renderPanel(report([], { isComplete: false }));
    expect(screen.getByRole('status')).toHaveTextContent('partial');
    fireEvent.click(screen.getByRole('button', { name: 'Refresh readiness' }));
    expect(refetch).toHaveBeenCalledTimes(1);
  });
});

describe('readiness links', () => {
  it('opens the exact auto-sync connection', () => {
    expect(
      readinessActionPath(
        action({
          page: 'auto_sync',
          params: { provider: 'gitlab', autoSyncConfigId: 'c1' },
        }),
        WS
      )
    ).toBe(
      `/dashboard?workspace=${WS}&import=gitlab&autoSyncConfigId=c1&autoSyncManage=1`
    );
  });

  it.each([
    ['auto_sync', {}, '&import=github'],
    ['audit', { auditAction: 'TOKENS_IMPORTED' }, '&q=TOKENS_IMPORTED'],
    ['renewals', { issuerId: 'i1' }, '&action=check-adcs-issuer&issuerId=i1'],
    ['renewals', {}, ''],
  ])('opens %s where the next step can be done: %o', (page, params, query) => {
    const path = readinessActionPath(action({ page, params }), WS);
    expect(path.endsWith(`?workspace=${WS}${query}`)).toBe(true);
  });

  it('keeps the workspace on the way to the alert preferences', () => {
    // /alert-preferences redirects here and drops the query string.
    expect(
      readinessActionPath(action({ page: 'alert_preferences', params: {} }), WS)
    ).toBe(`/workspace-preferences?workspace=${WS}`);
  });

  it('never follows a page name inherited from Object', () => {
    expect(readinessActionPath(action({ page: 'constructor' }), WS)).toBeNull();
    expect(coverageGapPath('renewalDisabled', '')).toBe(
      '/certops/certificates?coverage=renewalDisabled'
    );
  });
});

describe('useCapabilityReadiness', () => {
  beforeEach(() => get.mockReset());
  afterEach(() => vi.restoreAllMocks());

  it('does not call the API without a readable workspace', () => {
    renderHook(() => useCapabilityReadiness(null));
    expect(get).not.toHaveBeenCalled();
  });

  it('drops an old answer when a refresh fails', async () => {
    get.mockResolvedValueOnce({ data: report([]) });
    const { result } = renderHook(() => useCapabilityReadiness(WS));
    await waitFor(() => expect(result.current.data).not.toBeNull());
    get.mockRejectedValueOnce(new Error('offline'));
    await act(() => result.current.refetch());
    expect(result.current.data).toBeNull();
    expect(result.current.error).toMatch(/could not be loaded/);
  });

  it('ignores the answer of the workspace that was left', async () => {
    let finishFirst;
    get.mockImplementationOnce(
      () => new Promise(resolve => (finishFirst = resolve))
    );
    get.mockResolvedValueOnce({ data: report([capability()]) });
    const { result, rerender } = renderHook(
      ({ id }) => useCapabilityReadiness(id),
      { initialProps: { id: WS } }
    );
    rerender({ id: '22222222-2222-4222-8222-222222222222' });
    await waitFor(() =>
      expect(result.current.data?.capabilities).toHaveLength(1)
    );
    await act(() => finishFirst({ data: report([]) }));
    expect(result.current.data.capabilities).toHaveLength(1);
  });
});
