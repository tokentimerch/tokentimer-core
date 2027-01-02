import { describe, it, expect, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation, useNavigate } from 'react-router';

import {
  WorkspaceProvider,
  useWorkspace,
} from '../../src/utils/WorkspaceContext.jsx';
import { writeLastWorkspaceId } from '../../src/utils/lastWorkspacePreference.js';

const { workspaceListMock, apiGetMock } = vi.hoisted(() => ({
  workspaceListMock: vi.fn(),
  apiGetMock: vi.fn(),
}));

vi.mock('../../src/utils/apiClient', () => ({
  default: { get: apiGetMock },
  API_ENDPOINTS: { WORKSPACE: id => `/api/v1/workspaces/${id}` },
  workspaceAPI: {
    list: workspaceListMock,
  },
}));

// The first page holds 50 workspaces. Rank 51 and the rest sit on page 2.
const PAGE_ONE = Array.from({ length: 50 }, (_, i) => ({
  id: `p-${i + 1}`,
  name: `Page one ${i + 1}`,
  role: 'viewer',
}));
const RANK_51 = { id: 'p-51', name: 'Rank 51', role: 'admin' };

function Probe() {
  const { workspaceId, selectWorkspace, linkRefused } = useWorkspace();
  const location = useLocation();
  const navigate = useNavigate();
  return (
    <div>
      <span data-testid='ws'>{workspaceId || ''}</span>
      <span data-testid='search'>{location.search}</span>
      <span data-testid='refused'>{String(linkRefused)}</span>
      <button onClick={() => selectWorkspace('p-3')}>Choose</button>
      <button
        onClick={() =>
          selectWorkspace(workspaceId, { replace: true, confirm: true })
        }
      >
        Continue
      </button>
      <button onClick={() => navigate('/audit')}>Leave</button>
      <button onClick={() => navigate('/automation-tokens')}>Return</button>
    </div>
  );
}

function renderAt(path, accountId = 'user-a') {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <WorkspaceProvider accountId={accountId}>
        <Probe />
      </WorkspaceProvider>
    </MemoryRouter>
  );
}

function httpError(status) {
  return Object.assign(new Error(`HTTP ${status}`), {
    response: { status },
  });
}

describe('WorkspaceProvider with more workspaces than one page', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    workspaceListMock.mockReset();
    apiGetMock.mockReset();
    workspaceListMock.mockResolvedValue({ items: PAGE_ONE });
  });

  it('keeps a direct link to rank 51 when the server confirms it', async () => {
    apiGetMock.mockResolvedValue({ data: RANK_51 });
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() =>
      expect(apiGetMock).toHaveBeenCalledWith('/api/v1/workspaces/p-51')
    );
    await waitFor(() =>
      expect(screen.getByTestId('search').textContent).toContain(
        'workspace=p-51'
      )
    );
    expect(screen.getByTestId('ws').textContent).toBe('p-51');
  });

  it('restores a last-used workspace that sits on page 2', async () => {
    apiGetMock.mockResolvedValue({ data: RANK_51 });
    writeLastWorkspaceId('user-a', 'p-51');
    renderAt('/dashboard');

    await waitFor(() =>
      expect(screen.getByTestId('ws').textContent).toBe('p-51')
    );
    expect(apiGetMock).toHaveBeenCalledWith('/api/v1/workspaces/p-51');
  });

  it('falls back to the last-used workspace when the URL one is refused with 403', async () => {
    apiGetMock.mockImplementation(async url => {
      if (url.endsWith('/p-51')) throw httpError(403);
      return { data: { id: 'p-2', role: 'viewer' } };
    });
    writeLastWorkspaceId('user-a', 'p-2');
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() =>
      expect(screen.getByTestId('ws').textContent).toBe('p-2')
    );
    expect(screen.getByTestId('search').textContent).toContain('workspace=p-2');
  });

  it('falls back to the first workspace when the URL one is not found (404)', async () => {
    apiGetMock.mockRejectedValue(httpError(404));
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() =>
      expect(screen.getByTestId('ws').textContent).toBe('p-1')
    );
  });

  it('reports a refused link until the user chooses a workspace', async () => {
    apiGetMock.mockRejectedValue(httpError(403));
    renderAt('/automation-tokens?workspace=p-51');

    await waitFor(() =>
      expect(screen.getByTestId('refused').textContent).toBe('true')
    );
    expect(screen.getByTestId('ws').textContent).toBe('p-1');
    fireEvent.click(screen.getByText('Choose'));
    await waitFor(() =>
      expect(screen.getByTestId('refused').textContent).toBe('false')
    );
    expect(screen.getByTestId('ws').textContent).toBe('p-3');
  });

  async function openRefusedLink() {
    apiGetMock.mockRejectedValue(httpError(403));
    const view = renderAt('/automation-tokens?workspace=p-51');
    await waitFor(() =>
      expect(screen.getByTestId('refused').textContent).toBe('true')
    );
    return view;
  }

  async function settle() {
    await waitFor(() => expect(workspaceListMock).toHaveBeenCalled());
    await new Promise(resolve => setTimeout(resolve, 0));
  }

  it('still reports the refused link from the first render after a reload', async () => {
    (await openRefusedLink()).unmount();
    workspaceListMock.mockClear();
    renderAt('/automation-tokens?workspace=p-1');

    expect(screen.getByTestId('refused').textContent).toBe('true');
    await settle();
    expect(screen.getByTestId('refused').textContent).toBe('true');
  });

  it('still reports it when the page opens again without a workspace', async () => {
    (await openRefusedLink()).unmount();
    renderAt('/automation-tokens');

    await waitFor(() =>
      expect(screen.getByTestId('search').textContent).toBe('?workspace=p-1')
    );
    await settle();
    expect(screen.getByTestId('refused').textContent).toBe('true');
  });

  it('still reports it after a visit to another page', async () => {
    await openRefusedLink();
    for (const step of ['Leave', 'Return']) {
      workspaceListMock.mockClear();
      fireEvent.click(screen.getByText(step));
      await settle();
    }
    expect(screen.getByTestId('search').textContent).toBe('?workspace=p-1');
    expect(screen.getByTestId('refused').textContent).toBe('true');
  });

  it('forgets the refused link once the user continues', async () => {
    const view = await openRefusedLink();
    fireEvent.click(screen.getByText('Continue'));
    await waitFor(() =>
      expect(screen.getByTestId('refused').textContent).toBe('false')
    );
    view.unmount();
    workspaceListMock.mockClear();
    renderAt('/automation-tokens?workspace=p-1');
    await settle();
    expect(screen.getByTestId('refused').textContent).toBe('false');
  });

  it('forgets the refused link once another workspace opens', async () => {
    (await openRefusedLink()).unmount();
    for (const id of ['p-2', 'p-1']) {
      workspaceListMock.mockClear();
      const view = renderAt(`/automation-tokens?workspace=${id}`);
      await settle();
      expect(screen.getByTestId('ws').textContent).toBe(id);
      expect(screen.getByTestId('refused').textContent).toBe('false');
      view.unmount();
    }
  });

  it('does not report the refused link of another account', async () => {
    (await openRefusedLink()).unmount();
    renderAt('/automation-tokens?workspace=p-1', 'user-b');
    await settle();
    expect(screen.getByTestId('refused').textContent).toBe('false');
  });

  it.each([
    ['a link that opens', '/dashboard?workspace=p-51', { data: RANK_51 }],
    ['no link', '/dashboard', { data: RANK_51 }],
  ])('reports no refusal for %s', async (_case, path, answer) => {
    apiGetMock.mockResolvedValue(answer);
    renderAt(path);

    await waitFor(() =>
      expect(screen.getByTestId('search').textContent).toContain('workspace=p-')
    );
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(screen.getByTestId('refused').textContent).toBe('false');
  });

  it('falls back when the rank 51 workspace is frozen', async () => {
    apiGetMock.mockResolvedValue({ data: { ...RANK_51, is_frozen: true } });
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() =>
      expect(screen.getByTestId('ws').textContent).toBe('p-1')
    );
  });

  it('keeps the requested workspace on a 503 and does not switch silently', async () => {
    apiGetMock.mockRejectedValue(httpError(503));
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() => expect(apiGetMock).toHaveBeenCalled());
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(screen.getByTestId('ws').textContent).toBe('p-51');
    expect(screen.getByTestId('search').textContent).toContain(
      'workspace=p-51'
    );
  });

  it('keeps the requested workspace on a network error', async () => {
    apiGetMock.mockRejectedValue(new Error('Network Error'));
    renderAt('/dashboard?workspace=p-51');

    await waitFor(() => expect(apiGetMock).toHaveBeenCalled());
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(screen.getByTestId('ws').textContent).toBe('p-51');
  });

  it('does not confirm a workspace that page 1 already shows as accessible', async () => {
    renderAt('/dashboard?workspace=p-7');

    await waitFor(() =>
      expect(screen.getByTestId('ws').textContent).toBe('p-7')
    );
    expect(apiGetMock).not.toHaveBeenCalled();
  });
});
