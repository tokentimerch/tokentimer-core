import { ChakraProvider } from '@chakra-ui/react';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import EndpointSslMonitorModal from '../../src/components/EndpointSslMonitorModal.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { SessionContext } from '../../src/utils/SessionContext.js';

const {
  listMonitors,
  postRequest,
  showSuccessMessage,
  breakpoint,
  toastError,
  isWorkspaceAdmin,
} = vi.hoisted(() => ({
  listMonitors: vi.fn(),
  postRequest: vi.fn(),
  showSuccessMessage: vi.fn(),
  breakpoint: vi.fn(),
  toastError: vi.fn(),
  isWorkspaceAdmin: vi.fn(() => false),
}));

vi.mock('@chakra-ui/react', async importOriginal => ({
  ...(await importOriginal()),
  useBreakpointValue: breakpoint,
}));

const workspace = vi.hoisted(() => ({ workspaceId: 'ws-1' }));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => workspace,
}));

vi.mock('../../src/utils/apiClient', async importOriginal => ({
  getRequestReference: (await importOriginal()).getRequestReference,
  default: { get: listMonitors, post: postRequest },
  showSuccessMessage,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: isWorkspaceAdmin,
}));

vi.mock('../../src/utils/toast.js', () => ({
  showError: toastError,
  showSuccess: showSuccessMessage,
}));

beforeEach(() => {
  workspace.workspaceId = 'ws-1';
  toastError.mockClear();
  postRequest.mockReset();
  listMonitors.mockReset();
  showSuccessMessage.mockClear();
  isWorkspaceAdmin.mockReturnValue(false);
});

const requestReference = '0b9a286d-fae1-4871-9aff-e57f3d09f1a4';

const monitor = {
  id: 'monitor-1',
  url: 'https://blocked.example.test',
  check_interval: 'hourly',
  last_health_status: 'healthy',
  last_health_status_code: 200,
  last_health_response_ms: 145,
  last_health_check_at: '2026-11-19T08:00:00Z',
};

function renderMonitor(overrides, props, session = null) {
  listMonitors.mockResolvedValue({
    data: { items: [{ ...monitor, ...overrides }] },
  });
  return render(monitorTree(props, session));
}

function monitorTree(props, session = null) {
  return (
    <ChakraProvider>
      <DashboardThemeProvider>
        <SessionContext.Provider value={session}>
          <EndpointSslMonitorModal
            isOpen
            onClose={vi.fn()}
            contactGroups={[]}
            TOKEN_CATEGORIES={[]}
            {...props}
          />
        </SessionContext.Provider>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

it('keeps keyboard focus and ignores repeated clicks during a check', async () => {
  breakpoint.mockReturnValue(true);
  renderMonitor();
  await waitFor(() => expect(screen.getByRole('dialog')).toHaveFocus());
  const check = await screen.findByRole('button', { name: 'Check now' });
  check.closest('table').parentElement.scrollLeft = 170;
  let respond;
  postRequest.mockReturnValueOnce(
    new Promise(resolve => {
      respond = resolve;
    })
  );
  check.focus();
  fireEvent.click(check, { detail: 0 });
  expect(check).toHaveAttribute('aria-busy', 'true');
  expect(check).toHaveFocus();
  fireEvent.click(check, { detail: 0 });
  expect(postRequest).toHaveBeenCalledTimes(1);
  respond({ data: { status: 'healthy', responseMs: 84 } });
  await waitFor(() => expect(check).toHaveAttribute('aria-busy', 'false'));
  expect(check).toHaveFocus();
  expect(check.closest('table').parentElement.scrollLeft).toBe(170);
});

it('exposes the active endpoint sort and its direction to the keyboard', async () => {
  breakpoint.mockReturnValue(true);
  renderMonitor();
  const sort = await screen.findByRole('button', { name: 'Sort by SSL' });
  expect(
    screen.getByRole('button', { name: 'Sort by Endpoint' }).closest('th')
  ).toHaveAttribute('aria-sort', 'ascending');
  sort.focus();
  fireEvent.click(sort);
  expect(sort.closest('th')).toHaveAttribute('aria-sort', 'ascending');
  fireEvent.click(sort);
  expect(sort.closest('th')).toHaveAttribute('aria-sort', 'descending');
  expect(sort).toHaveFocus();
});

function expectHealthVisible(visible) {
  for (const value of ['healthy', '145ms']) {
    const detail = screen.queryByText(value, { exact: true });
    if (visible) expect(detail).toBeVisible();
    else expect(detail).not.toBeInTheDocument();
  }
}

describe.each([
  ['desktop', true],
  ['mobile', false],
])('%s endpoint monitor controls', (_layout, isDesktop) => {
  beforeEach(() => {
    breakpoint.mockReturnValue(isDesktop);
  });

  it.each([
    ['both', true, 'Blocked by outbound policy'],
    ['manual only', false, 'Manual check blocked by outbound policy'],
  ])(
    'shows the policy block for %s checks when listed',
    async (_scope, scheduledBlocked, description) => {
      renderMonitor({
        health_check_enabled: scheduledBlocked,
        outbound_policy_blocked: scheduledBlocked,
        outbound_manual_check_blocked: true,
      });

      expect(await screen.findByText(description)).toBeVisible();
      expect(screen.getByText('blocked.example.test')).toBeVisible();
      expect(
        screen.getByText(/Ask your administrator to review/)
      ).toBeVisible();
      expect(listMonitors).toHaveBeenCalledWith(
        '/api/v1/workspaces/ws-1/domains'
      );
      expectHealthVisible(!scheduledBlocked);
      const check = screen.getByRole('button', { name: 'Check now' });
      expect(check).toHaveAccessibleDescription(description);
      expect(check).toBeDisabled();
      fireEvent.click(check);
      expect(postRequest).not.toHaveBeenCalled();
    }
  );

  it.each([
    ['scheduled HTTP monitoring', true, 'Blocked by outbound policy'],
    [
      'scheduled TLS monitoring only',
      false,
      'Manual check blocked by outbound policy',
    ],
  ])(
    'updates a denied manual check for %s',
    async (_monitoring, healthEnabled, description) => {
      renderMonitor({ health_check_enabled: healthEnabled });
      postRequest.mockRejectedValueOnce({
        response: {
          status: 403,
          data: { code: 'OUTBOUND_POLICY_DENIED' },
          headers: { 'x-request-id': requestReference },
        },
      });

      expect(await screen.findByText('healthy')).toBeVisible();
      const check = screen.getByRole('button', { name: 'Check now' });
      expect(check).toBeEnabled();
      fireEvent.click(check);
      expect(await screen.findByText(description)).toBeVisible();
      expect(postRequest).toHaveBeenCalledExactlyOnceWith(
        '/api/v1/workspaces/ws-1/domains/monitor-1/check'
      );
      const blockedCheck = screen.getByRole('button', { name: 'Check now' });
      expect(blockedCheck).toHaveAccessibleDescription(description);
      expect(blockedCheck).toBeDisabled();
      expectHealthVisible(!healthEnabled);
      expect(toastError).toHaveBeenCalledWith(
        expect.stringContaining(`Request reference ${requestReference}.`)
      );
    }
  );
});

it.each([
  [
    'an HTTP failure',
    { status: 'unhealthy', statusCode: 503, error: 'HTTP 503' },
    'Endpoint returned HTTP 503.',
  ],
  [
    'an unreachable endpoint',
    { status: 'error', statusCode: null, error: 'Request timeout' },
    'The endpoint check failed: Request timeout.',
  ],
])(
  'gives the cause and the request reference after %s',
  async (_name, data, cause) => {
    breakpoint.mockReturnValue(true);
    renderMonitor();
    postRequest.mockResolvedValueOnce({
      data: { ...data, responseMs: 12 },
      headers: { 'x-request-id': requestReference },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
    await waitFor(() =>
      expect(toastError).toHaveBeenCalledWith(
        `${cause} Verify the endpoint is reachable from TokenTimer, then check again. Request reference ${requestReference}.`
      )
    );
  }
);

it.each([
  ['a manager', true, { showDiagnostics: true }, 'unhealthy', true],
  ['a manager', false, { showDiagnostics: true }, 'unhealthy', true],
  ['a viewer', true, { showDiagnostics: false }, 'unhealthy', false],
  ['a viewer', false, { showDiagnostics: false }, 'unhealthy', false],
  ['a healthy monitor', true, { showDiagnostics: true }, 'healthy', false],
  ['a healthy monitor', false, { showDiagnostics: true }, 'healthy', false],
])(
  'limits the monitor reference to failures that the user can act on: %s (desktop: %s)',
  async (_name, isDesktop, props, status, visible) => {
    breakpoint.mockReturnValue(isDesktop);
    renderMonitor({ last_health_status: status }, props);
    expect(await screen.findByText(status)).toBeVisible();
    const reference = screen.queryByText(/Monitor reference monitor-1/);
    if (visible) expect(reference).toBeVisible();
    else expect(reference).not.toBeInTheDocument();
  }
);

it.each([
  [
    'a workspace manager',
    false,
    false,
    'Share this reference and the check time with your administrator.',
  ],
  [
    'a workspace admin',
    false,
    true,
    'Share this reference and the check time with your administrator.',
  ],
  [
    'a System admin who is a workspace manager',
    true,
    false,
    'Search the worker logs for this reference.',
  ],
])(
  'tells %s how to find why a check failed',
  async (_name, isSystemAdmin, isAdminOfWorkspace, nextStep) => {
    isWorkspaceAdmin.mockReturnValue(isAdminOfWorkspace);
    breakpoint.mockReturnValue(true);
    renderMonitor(
      { last_health_status: 'error' },
      { showDiagnostics: true },
      { isAdmin: isSystemAdmin }
    );
    expect(
      await screen.findByText(/Monitor reference monitor-1/)
    ).toHaveTextContent(
      `Monitor reference monitor-1. Verify the endpoint is reachable from TokenTimer. Cause unclear? ${nextStep}`
    );
  }
);

it('gives a recovery step when the endpoint check has no HTTP response', async () => {
  breakpoint.mockReturnValue(true);
  renderMonitor();
  postRequest.mockRejectedValueOnce(new Error('Network error'));
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  await waitFor(() =>
    expect(toastError).toHaveBeenCalledWith(
      'Health check failed. Check your connection to TokenTimer, then try again.'
    )
  );
});

it.each([
  [
    'rate limit with punctuation',
    false,
    429,
    { error: 'Too many API requests, please try again later.' },
    'Too many API requests, please try again later. Share this request reference with your administrator if the error persists.',
  ],
  [
    'rate limit without punctuation',
    true,
    429,
    { error: 'Too many API requests, please try again later' },
    'Too many API requests, please try again later. If the error persists, search the API logs for this request reference.',
  ],
  [
    'server error',
    false,
    500,
    { error: 'Health check failed' },
    'Health check failed. Share this request reference with your administrator if the error persists.',
  ],
  [
    'server error',
    true,
    500,
    { error: 'Health check failed' },
    'Health check failed. If the error persists, search the API logs for this request reference.',
  ],
  [
    'outbound policy',
    false,
    403,
    { code: 'OUTBOUND_POLICY_DENIED' },
    'Health check blocked by outbound policy. Ask your administrator to review the outbound policy.',
  ],
  [
    'outbound policy',
    true,
    403,
    { code: 'OUTBOUND_POLICY_DENIED' },
    'Health check blocked by outbound policy. Review the outbound policy.',
  ],
])(
  'gives the request reference and the next step after a %s (System admin: %s)',
  async (_cause, isSystemAdmin, status, data, advice) => {
    breakpoint.mockReturnValue(true);
    renderMonitor({}, {}, { isAdmin: isSystemAdmin });
    postRequest.mockRejectedValueOnce({
      response: { status, data, headers: { 'x-request-id': requestReference } },
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
    await waitFor(() =>
      expect(toastError).toHaveBeenCalledWith(
        `${advice} Request reference ${requestReference}.`
      )
    );
  }
);

it.each([
  ['completed', '3 endpoint monitors blocked by outbound policy.'],
  ['rejected', '2 endpoint monitors blocked by outbound policy.'],
  [
    'disconnected',
    '2 endpoint monitors blocked by outbound policy in completed batches.',
  ],
])(
  'reports blocked monitors when the final import batch is %s',
  async (finalBatch, feedback) => {
    breakpoint.mockReturnValue(true);
    renderMonitor();
    const hosts = Array.from({ length: 26 }, (_, index) => ({
      id: String(index),
      name: `sub-${index}.example.test`,
    }));
    postRequest
      .mockResolvedValueOnce({ data: { items: hosts } })
      .mockResolvedValueOnce({
        data: {
          imported: hosts
            .slice(0, 25)
            .map(host => ({ certificateId: host.id })),
          monitors: { created: 23, blocked: 2 },
        },
      });
    if (finalBatch === 'completed') {
      postRequest.mockResolvedValueOnce({
        data: {
          imported: [{ certificateId: hosts[25].id }],
          monitors: { blocked: 1 },
        },
      });
    } else {
      postRequest.mockRejectedValueOnce(
        finalBatch === 'rejected'
          ? { response: { status: 500 } }
          : new Error('Connection closed')
      );
    }

    fireEvent.change(screen.getByRole('textbox', { name: 'Root domain' }), {
      target: { value: 'example.test' },
    });
    await act(async () => {
      fireEvent.click(
        screen.getByRole('button', { name: 'Discover subdomains' })
      );
    });
    const importButton = screen.getByRole('button', {
      name: 'Import selected (26)',
    });
    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Also create endpoint monitors' })
    );
    const modalBody = document.querySelector('[data-endpoint-ssl-modal-body]');
    modalBody.scrollTo = vi.fn();
    await act(async () => {
      fireEvent.click(importButton);
    });

    expect(
      screen.getByText(
        `${feedback} After the outbound policy allows the hosts, add their monitors individually.`
      )
    ).toBeVisible();
    expect(postRequest).toHaveBeenNthCalledWith(
      2,
      '/api/v1/workspaces/ws-1/domain-checker/import',
      expect.objectContaining({
        monitorOptions: expect.objectContaining({ enabled: true }),
      }),
      expect.any(Object)
    );
    expect(postRequest).toHaveBeenCalledTimes(3);
    if (finalBatch === 'completed') {
      expect(showSuccessMessage).toHaveBeenCalledWith(
        'Imported 26 SSL tokens (23 new monitors, 3 monitors blocked by outbound policy).'
      );
    }
  }
);

it.each([true, false])(
  'shows a manual result separately from scheduled health (mobile %s)',
  async mobile => {
    breakpoint.mockReturnValue(mobile);
    renderMonitor({}, { showDiagnostics: true });
    postRequest.mockResolvedValueOnce({
      data: {
        status: 'unhealthy',
        statusCode: 503,
        responseMs: 12,
        checkedAt: '2026-11-19T08:03:00Z',
      },
      headers: {},
    });
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
    expect(
      await screen.findByText(/Manual check .*unhealthy .*HTTP 503 .*12ms/)
    ).toBeVisible();
    expectHealthVisible(true);
    expect(
      screen.getByText(/Health and alerts follow scheduled checks/)
    ).toBeVisible();
    expect(screen.getByText(/Monitor reference monitor-1/)).toBeVisible();
  }
);

it.each(['reopening', 'switching workspaces'])(
  'ignores a late manual response after %s',
  async action => {
    breakpoint.mockReturnValue(true);
    const previous = Promise.withResolvers();
    postRequest.mockReturnValueOnce(previous.promise);
    const view = renderMonitor();
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
    if (action === 'reopening') view.rerender(monitorTree({ isOpen: false }));
    else workspace.workspaceId = 'ws-2';
    view.rerender(monitorTree());
    await screen.findByText('healthy');
    await act(async () => {
      previous.resolve({ data: { status: 'unhealthy', statusCode: 503 } });
    });
    expect(
      screen.queryByText(/Manual check .*HTTP 503/)
    ).not.toBeInTheDocument();
    expect(toastError).not.toHaveBeenCalled();
  }
);

it('does not let a late policy rejection block a newer check after reopening', async () => {
  breakpoint.mockReturnValue(false);
  const previous = Promise.withResolvers();
  postRequest.mockReturnValueOnce(previous.promise).mockResolvedValueOnce({
    data: { status: 'healthy', statusCode: 200, responseMs: 8 },
  });
  const view = renderMonitor();
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  view.rerender(monitorTree({ isOpen: false }));
  view.rerender(monitorTree());
  const check = await screen.findByRole('button', { name: 'Check now' });
  expect(check).toBeEnabled();
  fireEvent.click(check);
  await screen.findByText(/Manual check .*HTTP 200/);
  await act(async () => {
    previous.reject({
      response: { status: 403, data: { code: 'OUTBOUND_POLICY_DENIED' } },
    });
  });
  expect(screen.getByText(/Manual check .*HTTP 200/)).toBeVisible();
  expect(screen.getByRole('button', { name: 'Check now' })).toBeEnabled();
  expect(toastError).not.toHaveBeenCalled();
});

it('keeps the manual result on the current page of monitors', async () => {
  breakpoint.mockReturnValue(false);
  listMonitors.mockResolvedValueOnce({
    data: {
      items: Array.from({ length: 41 }, (_, n) => ({
        ...monitor,
        id: `monitor-${n}`,
        url: `https://monitor-${String(n).padStart(2, '0')}.example.test`,
      })),
    },
  });
  postRequest.mockResolvedValueOnce({
    data: { status: 'healthy', statusCode: 200 },
  });
  renderMonitor();
  fireEvent.click(await screen.findByRole('button', { name: 'Next' }));
  fireEvent.click(screen.getByRole('button', { name: 'Check now' }));
  expect(await screen.findByText(/Manual check .*HTTP 200/)).toBeVisible();
  expect(screen.getByText(/Showing 41–41 of 41/)).toBeVisible();
});

it('keeps only the new result when a late failure follows a successful retry', async () => {
  breakpoint.mockReturnValue(true);
  const previous = Promise.withResolvers();
  postRequest.mockReturnValueOnce(previous.promise).mockResolvedValueOnce({
    data: { status: 'healthy', statusCode: 200, responseMs: 8 },
  });
  const view = renderMonitor();
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  view.rerender(monitorTree({ isOpen: false }));
  view.rerender(monitorTree());
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  await screen.findByText(/Manual check .*HTTP 200/);
  await act(async () => {
    previous.resolve({ data: { status: 'unhealthy', statusCode: 503 } });
  });
  expect(screen.getByText(/Manual check .*HTTP 200/)).toBeVisible();
  expect(toastError).not.toHaveBeenCalled();
});

it('preserves a scheduled outage and its reference after a healthy manual check', async () => {
  breakpoint.mockReturnValue(true);
  renderMonitor({ last_health_status: 'unhealthy' }, { showDiagnostics: true });
  postRequest.mockResolvedValueOnce({
    data: { status: 'healthy', statusCode: 200 },
  });
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  expect(await screen.findByText(/Manual check .*HTTP 200/)).toBeVisible();
  expect(screen.getByText('unhealthy')).toBeVisible();
  expect(screen.getByText(/Monitor reference monitor-1/)).toBeVisible();
});

it('directs a system admin to the API request when only a manual check failed', async () => {
  breakpoint.mockReturnValue(false);
  renderMonitor({}, { showDiagnostics: true }, { isAdmin: true });
  postRequest.mockResolvedValueOnce({
    data: { status: 'error', error: 'Request timeout' },
    headers: { 'x-request-id': requestReference },
  });
  fireEvent.click(await screen.findByRole('button', { name: 'Check now' }));
  const hint = await screen.findByText(/Monitor reference monitor-1/);
  expect(hint).toHaveTextContent('Search the API logs');
  expect(hint).toHaveTextContent(requestReference);
  expect(hint).not.toHaveTextContent('worker logs');
});
