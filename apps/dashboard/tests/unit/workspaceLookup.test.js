import { beforeEach, describe, expect, it, vi } from 'vitest';

const { get, list } = vi.hoisted(() => ({ get: vi.fn(), list: vi.fn() }));
vi.mock('../../src/utils/apiClient', () => ({
  default: { get },
  API_ENDPOINTS: { WORKSPACE: id => `/api/v1/workspaces/${id}` },
  workspaceAPI: { list },
}));

import {
  hasManagerRoleAnywhere,
  loadWorkspaceSelection,
  lookUpWorkspace,
} from '../../src/utils/workspaceLookup.js';

const page = (from, count, role = 'viewer') =>
  Array.from({ length: count }, (_, i) => ({
    id: `ws-${from + i}`,
    name: `Workspace ${from + i}`,
    role,
  }));
const refuse = status => () => Promise.reject({ response: { status } });

describe('workspaceLookup', () => {
  beforeEach(() => {
    get.mockReset();
    list.mockReset();
  });

  it.each([
    [403, 'gone'],
    [404, 'gone'],
    [503, 'unknown'],
  ])('reads status %s as %s', async (status, state) => {
    get.mockImplementation(refuse(status));
    expect((await lookUpWorkspace('ws-60')).state).toBe(state);
  });

  it('reads a network error as unknown and a frozen workspace as gone', async () => {
    get.mockRejectedValueOnce(new Error('Network Error'));
    expect((await lookUpWorkspace('ws-60')).state).toBe('unknown');
    get.mockResolvedValueOnce({ data: { id: 'ws-60', is_frozen: true } });
    expect((await lookUpWorkspace('ws-60')).state).toBe('gone');
  });

  it('selects the requested workspace when it is past the first page', async () => {
    list.mockResolvedValue({ items: page(1, 50) });
    get.mockResolvedValue({ data: { id: 'ws-51', name: 'Workspace 51' } });
    const { workspaces, selected } = await loadWorkspaceSelection({
      requestedId: 'ws-51',
      lastWorkspaceId: 'ws-2',
    });
    expect(selected.name).toBe('Workspace 51');
    expect(workspaces).toHaveLength(51);
  });

  it('names no other workspace when the requested one cannot be read', async () => {
    list.mockResolvedValue({ items: page(1, 50) });
    get.mockImplementation(refuse(503));
    const { selected } = await loadWorkspaceSelection({
      requestedId: 'ws-51',
      lastWorkspaceId: 'ws-2',
    });
    expect(selected).toBeNull();
  });

  it('falls back to the last workspace when the requested one is refused', async () => {
    list.mockResolvedValue({ items: page(1, 50) });
    get.mockImplementation(refuse(403));
    const { selected } = await loadWorkspaceSelection({
      requestedId: 'ws-51',
      lastWorkspaceId: 'ws-2',
    });
    expect(selected.id).toBe('ws-2');
  });

  it('finds a manager role on a later page and stops there', async () => {
    list
      .mockResolvedValueOnce({ items: page(1, 100) })
      .mockResolvedValueOnce({ items: page(101, 3, 'workspace_manager') });
    await expect(hasManagerRoleAnywhere()).resolves.toBe(true);
    expect(list.mock.calls).toEqual([
      [100, 0],
      [100, 100],
    ]);
  });
});
