import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ControlCenter from '../../src/pages/ControlCenter.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import apiClient, { workspaceAPI } from '../../src/utils/apiClient';

window.scrollTo = vi.fn();
beforeEach(() => {
  vi.spyOn(workspaceAPI, 'getAlertSettings').mockResolvedValue({
    email_alerts_enabled: true,
    smtp_configured: true,
    contact_groups: [{ email_contact_ids: [1] }],
  });
  vi.spyOn(workspaceAPI, 'getNotifications').mockResolvedValue({
    unreadCount: 0,
    items: [],
  });
});
afterEach(() => vi.restoreAllMocks());

const { access, loadMoreMock, changeEligibilityPageMock } = vi.hoisted(() => ({
  access: { manager: true },
  loadMoreMock: vi.fn(),
  changeEligibilityPageMock: vi.fn(),
}));

vi.mock('../../src/components/DashboardShell', () => ({
  default: ({
    children,
    dashboardNotifications = [],
    dashboardUnreadCount,
  }) => (
    <div>
      <output data-testid='shell-notification-count'>
        {dashboardUnreadCount}
      </output>
      {dashboardNotifications.map(item => (
        <span key={item.id}>{item.text}</span>
      ))}
      {children}
    </div>
  ),
}));

vi.mock('../../src/components/SEO.jsx', () => ({ default: () => null }));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({
    workspaceId: 'workspace-1',
    selectWorkspace: vi.fn(),
  }),
}));

vi.mock('../../src/hooks/useControlCenterStats', () => ({
  useControlCenterStats: () => ({
    data: {
      totalAssets: 1,
      buckets: { healthy: 1 },
      sources: [],
      needsAttention: [],
      neverExpires: [],
      neverExpiresHasMore: false,
      privilegeHighlights: [],
      privilegeHighlightsTotal: 0,
      privilegeHighlightsHasMore: false,
      autoSync: [],
    },
    isLoading: false,
    isRefreshing: false,
    isError: false,
    isPartial: false,
    error: '',
    refetch: vi.fn(),
  }),
  useControlCenterListPage: () => ({
    items: [],
    hasMore: false,
    isLoadingMore: false,
    loadMore: vi.fn(),
  }),
}));

vi.mock('../../src/hooks/useControlCenterData', () => ({
  ALERT_ELIGIBILITY_PAGE_SIZE_OPTIONS: [5, 10, 20, 50, 100],
  useControlCenterData: () => ({
    loading: false,
    refreshing: false,
    error: '',
    unauthorized: false,
    partial: false,
    noEligibleAccess: false,
    queue: [],
    eligibilityAssets: [],
    eligibilitySummary: {
      outside_threshold: 11,
      due: 2,
      suppressed: 1,
    },
    eligibilityTotal: 14,
    eligibilityLimit: 10,
    eligibilityOffset: 0,
    eligibilityLoading: false,
    eligibilityError: '',
    changeEligibilityPage: changeEligibilityPageMock,
    stats: { byChannel: [], monthUsage: 0, allMonthSuccesses: 0 },
    orgStats: { monthUsage: 0 },
    orgWorkspaceCount: 1,
    orgTokenCount: 1,
    workspaceMemberCount: 1,
    workspaces: [{ id: 'workspace-1', name: 'Workspace', role: 'admin' }],
    selectedWorkspaceId: 'workspace-1',
    setSelectedWorkspaceId: vi.fn(),
    isAdminAny: true,
    hasManagerOrViewerRole: true,
    planInfo: { plan: 'oss', alertLimitMonth: 0, memberCount: 1 },
    workspaceTokenCount: 1,
    retryHintDate: null,
    eligibleWorkspaces: access.manager
      ? [{ id: 'workspace-1', name: 'Workspace', role: 'admin' }]
      : [],
    queueSummary: {},
    canRequeue: true,
    requeueDisabledReason: '',
    requeueAlerts: vi.fn(),
    refresh: vi.fn(),
    alertActivity: [
      {
        id: 'delivery:1',
        type: 'delivery_failed',
        occurred_at: new Date().toISOString(),
        token_id: 17,
        token_name: 'Production key',
        workspace_id: 'workspace-1',
        alert_id: 9,
        threshold_days: 7,
        channel: 'email',
        status: 'failed',
        reason: 'delivery_error',
        error_message: 'SMTP timeout',
        metadata: {},
        source: 'alert_delivery_log',
      },
    ],
    alertActivityLoading: false,
    alertActivityLoadingMore: false,
    alertActivityError: '',
    alertActivityHasMore: true,
    loadMoreAlertActivity: loadMoreMock,
  }),
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsAvailability: () => ({ ready: true, enabled: false }),
  useWorkspaceCertOps: () => ({ items: [], loading: false }),
}));

describe('Control Center readiness', () => {
  afterEach(() => {
    access.manager = true;
  });

  it.each([true, false])(
    'reads and shows readiness only for a manager (%s)',
    async manager => {
      access.manager = manager;
      const get = vi.spyOn(apiClient, 'get').mockResolvedValue({
        data: { capabilities: [], coverage: null, isComplete: true },
      });
      render(
        <ChakraProvider>
          <DashboardThemeProvider>
            <MemoryRouter>
              <ControlCenter session={{ displayName: 'Admin' }} />
            </MemoryRouter>
          </DashboardThemeProvider>
        </ChakraProvider>
      );
      // Without a workspace to manage, the page shows its other sections.
      await waitFor(() =>
        expect(screen.getByTestId('shell-notification-count')).toBeVisible()
      );
      const reads = () =>
        get.mock.calls.filter(([url]) => /\/readiness$/.test(url));
      if (manager) {
        const panel = await screen.findByText('Workspace readiness');
        expect(panel).toBeVisible();
        // The asset overview comes first, then readiness, then alert delivery.
        const follows = (first, second) =>
          Boolean(
            first.compareDocumentPosition(second) &
            Node.DOCUMENT_POSITION_FOLLOWING
          );
        expect(follows(screen.getByText('Total assets'), panel)).toBe(true);
        expect(follows(screen.getByText('Never expires'), panel)).toBe(true);
        expect(
          follows(panel, screen.getByText('Alert delivery (this month)'))
        ).toBe(true);
        await waitFor(() => expect(reads()).toHaveLength(1));
        expect(reads()[0][0]).toContain('/workspace-1/');
      } else {
        expect(screen.queryByText('Workspace readiness')).toBeNull();
        expect(reads()).toHaveLength(0);
      }
    }
  );
});

describe('Control Center recent alert activity', () => {
  it('passes persisted notifications and unread count to its shell', async () => {
    workspaceAPI.getNotifications.mockResolvedValue({
      unreadCount: 1,
      items: [
        {
          id: 'incident-1',
          text: 'Delivery blocked for Production key',
          persisted: true,
          isRead: false,
        },
      ],
    });

    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MemoryRouter>
            <ControlCenter session={{ displayName: 'Admin', isAdmin: true }} />
          </MemoryRouter>
        </DashboardThemeProvider>
      </ChakraProvider>
    );

    await waitFor(() =>
      expect(
        screen.getByText('Delivery blocked for Production key')
      ).toBeInTheDocument()
    );
    expect(screen.getByTestId('shell-notification-count')).toHaveTextContent(
      '1'
    );
  });

  it('renders dedicated workspace events with an asset deep link', () => {
    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MemoryRouter>
            <ControlCenter
              session={{ displayName: 'Admin', email: 'admin@example.test' }}
              onLogout={vi.fn()}
              onAccountClick={vi.fn()}
            />
          </MemoryRouter>
        </DashboardThemeProvider>
      </ChakraProvider>
    );

    expect(screen.getByText('Workspace alerting')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Recent alert activity' }));
    expect(screen.getByText(/Delivery failed/)).toBeInTheDocument();
    expect(screen.getByText('SMTP timeout')).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: 'Production key' })
    ).toHaveAttribute('href', '/dashboard?workspace=workspace-1&token-id=17');
  });

  it('keeps global eligibility counters and uses Dashboard asset pagination', () => {
    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MemoryRouter>
            <ControlCenter session={{ displayName: 'Admin' }} />
          </MemoryRouter>
        </DashboardThemeProvider>
      </ChakraProvider>
    );
    fireEvent.click(
      screen.getByRole('tab', { name: 'Alert eligibility (workspace)' })
    );
    expect(screen.getByText('Outside threshold')).toBeInTheDocument();
    expect(screen.getByText('11')).toBeInTheDocument();
    expect(
      screen.getByRole('navigation', { name: 'assets pagination' })
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: 'Next page of assets' })
    );
    expect(changeEligibilityPageMock).toHaveBeenCalledWith({
      limit: 10,
      offset: 10,
    });
    fireEvent.change(
      screen.getByRole('combobox', { name: 'assets per page' }),
      {
        target: { value: '20' },
      }
    );
    expect(changeEligibilityPageMock).toHaveBeenCalledWith({
      limit: 20,
      offset: 0,
    });
  });

  it('keeps eligibility, activity and queue in one panel without losing queue actions', () => {
    render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MemoryRouter>
            <ControlCenter session={{ displayName: 'Admin' }} />
          </MemoryRouter>
        </DashboardThemeProvider>
      </ChakraProvider>
    );

    const tabList = screen.getByRole('tablist');
    expect(
      Array.from(tabList.querySelectorAll('[role="tab"]'), tab =>
        tab.textContent.trim()
      )
    ).toEqual(['Queue', 'Eligibility', 'Activity']);
    expect(tabList).toContainElement(
      screen.getByRole('tab', { name: 'Alert eligibility (workspace)' })
    );
    expect(tabList).toContainElement(
      screen.getByRole('tab', { name: 'Recent alert activity' })
    );
    expect(
      screen.getByRole('tab', { name: 'Alert queue (workspace)' })
    ).toHaveAttribute('aria-selected', 'true');
    expect(
      screen.getByRole('button', { name: 'Requeue blocked/failed' })
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('tab', { name: 'Alert eligibility (workspace)' })
    );
    expect(screen.getByText('11')).toBeInTheDocument();
    expect(
      screen.getByRole('navigation', { name: 'assets pagination' })
    ).toBeInTheDocument();
  });
});
