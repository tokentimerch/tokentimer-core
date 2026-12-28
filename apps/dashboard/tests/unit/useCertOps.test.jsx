import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act, renderHook, waitFor } from '@testing-library/react';

const {
  useWorkspaceMock,
  loadCertOpsInventoryIndexMock,
  getManagedCertificatesForTokenMock,
  getCertificateInstancesMock,
  probeCertOpsEnabledMock,
  getCachedCertOpsEnabledMock,
  invalidateCertOpsInventoryCacheMock,
  getWorkspaceCertOpsPauseStateMock,
  updateWorkspaceCertOpsPauseStateMock,
  workspaceAPIGetMock,
} = vi.hoisted(() => ({
  useWorkspaceMock: vi.fn(),
  loadCertOpsInventoryIndexMock: vi.fn(),
  getManagedCertificatesForTokenMock: vi.fn(),
  getCertificateInstancesMock: vi.fn(),
  probeCertOpsEnabledMock: vi.fn(),
  // Always "no cache entry yet" by default so existing tests keep exercising
  // the async probe path; the caching behavior itself has its own tests.
  getCachedCertOpsEnabledMock: vi.fn().mockReturnValue(null),
  invalidateCertOpsInventoryCacheMock: vi.fn(),
  getWorkspaceCertOpsPauseStateMock: vi.fn(),
  updateWorkspaceCertOpsPauseStateMock: vi.fn(),
  workspaceAPIGetMock: vi.fn().mockResolvedValue({ role: 'admin' }),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: useWorkspaceMock,
}));

vi.mock('../../src/utils/apiClient', () => ({
  workspaceAPI: { get: workspaceAPIGetMock },
}));

vi.mock('../../src/components/certops/certopsApi', () => ({
  loadCertOpsInventoryIndex: loadCertOpsInventoryIndexMock,
  getManagedCertificatesForToken: getManagedCertificatesForTokenMock,
  getCertificateInstances: getCertificateInstancesMock,
  probeCertOpsEnabled: probeCertOpsEnabledMock,
  getCachedCertOpsEnabled: getCachedCertOpsEnabledMock,
  invalidateCertOpsInventoryCache: invalidateCertOpsInventoryCacheMock,
  getWorkspaceCertOpsPauseState: getWorkspaceCertOpsPauseStateMock,
  updateWorkspaceCertOpsPauseState: updateWorkspaceCertOpsPauseStateMock,
}));

import {
  useCertOpsAvailability,
  useWorkspaceCertOps,
  useCertOpsForToken,
  useCertOpsCanManage,
  useCertOpsIsWorkspaceAdmin,
  useCertOpsManagementState,
  useCertOpsWorkspaceKillSwitch,
  invalidateWorkspaceRoleCache,
} from '../../src/components/certops/useCertOps.js';

describe('useCertOpsAvailability cached-verdict revalidation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
    getCachedCertOpsEnabledMock.mockReturnValue(null);
  });

  it('surfaces a probe failure as an error when there is no cached verdict', async () => {
    probeCertOpsEnabledMock.mockRejectedValue(
      Object.assign(new Error('network down'), {
        response: { status: 500, data: { error: 'Internal error' } },
      })
    );

    const { result } = renderHook(() => useCertOpsAvailability());

    await waitFor(() => expect(result.current.error).toBe('Internal error'));
    expect(result.current.ready).toBe(true);
    expect(result.current.enabled).toBe(null);
  });

  it('keeps serving a cached enabled verdict through a failed revalidation', async () => {
    getCachedCertOpsEnabledMock.mockReturnValue({ enabled: true });
    probeCertOpsEnabledMock.mockRejectedValue(
      Object.assign(new Error('network down'), {
        response: { status: 503, data: { error: 'Service unavailable' } },
      })
    );

    const { result } = renderHook(() => useCertOpsAvailability());

    expect(result.current.ready).toBe(true);
    expect(result.current.enabled).toBe(true);
    await waitFor(() => expect(probeCertOpsEnabledMock).toHaveBeenCalled());
    // The failed revalidation must not tear down the working verdict: the
    // gated screens' own requests are what surface a real outage.
    expect(result.current.ready).toBe(true);
    expect(result.current.enabled).toBe(true);
    expect(result.current.error).toBe(null);
  });

  it('does not let a cached disabled verdict mask a revalidation outage as "feature off"', async () => {
    getCachedCertOpsEnabledMock.mockReturnValue({ enabled: false });
    probeCertOpsEnabledMock.mockRejectedValue(
      Object.assign(new Error('network down'), {
        response: { status: 503, data: { error: 'Service unavailable' } },
      })
    );

    const { result } = renderHook(() => useCertOpsAvailability());

    // Cached verdict is served first...
    expect(result.current.enabled).toBe(false);
    // ...but once revalidation fails, only a 404 may mean disabled, so the
    // outage must surface as an error instead of "CertOps is not enabled".
    await waitFor(() =>
      expect(result.current.error).toBe('Service unavailable')
    );
    expect(result.current.ready).toBe(true);
    expect(result.current.enabled).toBe(null);
  });

  it('replaces a cached disabled verdict when revalidation resolves enabled', async () => {
    getCachedCertOpsEnabledMock.mockReturnValue({ enabled: false });
    probeCertOpsEnabledMock.mockResolvedValue({ enabled: true });

    const { result } = renderHook(() => useCertOpsAvailability());

    expect(result.current.enabled).toBe(false);
    await waitFor(() => expect(result.current.enabled).toBe(true));
    expect(result.current.error).toBe(null);
  });
});

describe('useWorkspaceCertOps fail-closed resolution', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
    probeCertOpsEnabledMock.mockResolvedValue({ enabled: true });
  });

  it('is not resolved while the inventory is loading', async () => {
    let resolveLoad;
    loadCertOpsInventoryIndexMock.mockImplementation(
      () =>
        new Promise(resolve => {
          resolveLoad = resolve;
        })
    );

    const { result } = renderHook(() => useWorkspaceCertOps());

    await waitFor(() => expect(result.current.enabled).toBe(true));
    expect(result.current.loading).toBe(true);
    expect(result.current.resolved).toBe(false);

    resolveLoad({ byTokenId: new Map(), items: [] });
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.resolved).toBe(true);
    expect(result.current.error).toBe('');
  });

  it('stays unresolved with an error when the inventory fetch fails', async () => {
    loadCertOpsInventoryIndexMock.mockRejectedValue(
      Object.assign(new Error('boom'), {
        response: { status: 500, data: { error: 'Internal error' } },
      })
    );

    const { result } = renderHook(() => useWorkspaceCertOps());

    await waitFor(() => expect(result.current.error).toBe('Internal error'));
    expect(result.current.loading).toBe(false);
    expect(result.current.resolved).toBe(false);
    expect(result.current.byTokenId.size).toBe(0);
  });

  it('resolves immediately when CertOps is disabled (nothing is managed)', async () => {
    probeCertOpsEnabledMock.mockResolvedValue({ enabled: false });

    const { result } = renderHook(() => useWorkspaceCertOps());

    await waitFor(() => expect(result.current.enabled).toBe(false));
    expect(result.current.resolved).toBe(true);
    expect(loadCertOpsInventoryIndexMock).not.toHaveBeenCalled();
  });
});

describe('useCertOpsForToken instance error handling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
    probeCertOpsEnabledMock.mockResolvedValue({ enabled: true });
    getManagedCertificatesForTokenMock.mockResolvedValue([
      { id: 'cert-1', status: 'active' },
    ]);
  });

  it('treats 404 as instances unavailable without an error', async () => {
    getCertificateInstancesMock.mockRejectedValue(
      Object.assign(new Error('not found'), { response: { status: 404 } })
    );

    const { result } = renderHook(() => useCertOpsForToken(42));

    await waitFor(() => expect(result.current.instancesAvailable).toBe(false));
    expect(result.current.instancesError).toBe('');
  });

  it('surfaces non-404 instance failures as instancesError instead of an empty list', async () => {
    getCertificateInstancesMock.mockRejectedValue(
      Object.assign(new Error('server error'), {
        response: { status: 500, data: { error: 'Internal error' } },
      })
    );

    const { result } = renderHook(() => useCertOpsForToken(42));

    await waitFor(() =>
      expect(result.current.instancesError).toBe('Internal error')
    );
    expect(result.current.instances).toEqual([]);
  });

  it('returns instances with no error on success', async () => {
    getCertificateInstancesMock.mockResolvedValue({
      items: [{ id: 'inst-1' }],
    });

    const { result } = renderHook(() => useCertOpsForToken(42));

    await waitFor(() =>
      expect(result.current.instances).toEqual([{ id: 'inst-1' }])
    );
    expect(result.current.instancesAvailable).toBe(true);
    expect(result.current.instancesError).toBe('');
  });

  it('loads the selected source certificate when a token has several certificates', async () => {
    getManagedCertificatesForTokenMock.mockResolvedValue([
      { id: 'cert-1', status: 'active' },
      { id: 'cert-2', status: 'active' },
    ]);
    getCertificateInstancesMock.mockResolvedValue({ items: [] });

    const { result } = renderHook(() => useCertOpsForToken(42, 'cert-2'));

    await waitFor(() => expect(result.current.certificate?.id).toBe('cert-2'));
    expect(getCertificateInstancesMock).toHaveBeenCalledWith(
      'ws-1',
      'cert-2',
      expect.any(Object)
    );
  });

  it('refreshes the shown certificate in place', async () => {
    getCertificateInstancesMock.mockResolvedValue({
      items: [{ id: 'inst-1' }],
    });
    const seen = [];
    const { result } = renderHook(() => {
      const value = useCertOpsForToken(42);
      seen.push(value.certificate?.status);
      return value;
    });
    await waitFor(() => expect(result.current.instances).toHaveLength(1));
    getManagedCertificatesForTokenMock.mockResolvedValue([
      { id: 'cert-1', status: 'revoked' },
    ]);
    seen.length = 0;
    await act(() => result.current.refresh());
    expect(invalidateCertOpsInventoryCacheMock).toHaveBeenCalledWith('ws-1');
    expect(result.current.certificate.status).toBe('revoked');
    expect(seen).not.toContain(undefined);

    getManagedCertificatesForTokenMock.mockRejectedValue(new Error('offline'));
    await act(() => result.current.refresh());
    expect(result.current.certificate.status).toBe('revoked');
  });

  it('does not load B locations when retired A and active B share a token', async () => {
    getManagedCertificatesForTokenMock.mockResolvedValue([
      { id: 'cert-a', fingerprintSha256: 'a'.repeat(64), status: 'revoked' },
      { id: 'cert-b', fingerprintSha256: 'b'.repeat(64), status: 'active' },
    ]);
    const { result } = renderHook(() => useCertOpsForToken(42));
    await waitFor(() => expect(result.current.ambiguousLink).toBe(true));
    expect(result.current.certificate).toBeNull();
    expect(result.current.certificateCount).toBe(2);
    expect(getCertificateInstancesMock).not.toHaveBeenCalled();
  });

  it('allows an explicit A source selection even when B is active on the same token', async () => {
    getManagedCertificatesForTokenMock.mockResolvedValue([
      { id: 'cert-a', fingerprintSha256: 'a'.repeat(64), status: 'revoked' },
      { id: 'cert-b', fingerprintSha256: 'b'.repeat(64), status: 'active' },
    ]);
    getCertificateInstancesMock.mockResolvedValue({
      items: [{ id: 'location-a' }],
    });
    const { result } = renderHook(() => useCertOpsForToken(42, 'cert-a'));
    await waitFor(() => expect(result.current.certificate?.id).toBe('cert-a'));
    expect(result.current.ambiguousLink).toBe(false);
    expect(getCertificateInstancesMock).toHaveBeenCalledWith(
      'ws-1',
      'cert-a',
      expect.any(Object)
    );
  });

  it('requires an explicit source selection for same-fingerprint registrations', async () => {
    getManagedCertificatesForTokenMock.mockResolvedValue([
      {
        id: 'cert-a',
        fingerprintSha256: 'a'.repeat(64),
        status: 'active',
        updatedAt: '2026-01-01',
      },
      {
        id: 'cert-agent',
        fingerprintSha256: 'A:'.repeat(63) + 'A',
        status: 'active',
        updatedAt: '2026-02-01',
      },
    ]);
    getCertificateInstancesMock.mockResolvedValue({ items: [] });
    const { result } = renderHook(() => useCertOpsForToken(42));
    await waitFor(() => expect(result.current.certificateCount).toBe(2));
    expect(result.current.certificate).toBeNull();
    expect(result.current.ambiguousLink).toBe(true);
    expect(result.current.certificateCount).toBe(2);
    expect(getCertificateInstancesMock).not.toHaveBeenCalled();
    act(() => result.current.selectCertificate('cert-a'));
    await waitFor(() => expect(result.current.certificate?.id).toBe('cert-a'));
    expect(result.current.ambiguousLink).toBe(false);
    expect(getCertificateInstancesMock).toHaveBeenCalledWith(
      'ws-1',
      'cert-a',
      expect.anything()
    );
  });
});

describe('useCertOpsIsWorkspaceAdmin', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    invalidateWorkspaceRoleCache();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
  });

  it('is true only for the admin role', async () => {
    workspaceAPIGetMock.mockResolvedValue({ role: 'admin' });

    const { result } = renderHook(() => useCertOpsIsWorkspaceAdmin());

    await waitFor(() => expect(result.current).toBe(true));
  });

  it('is false for workspace_manager and viewer roles', async () => {
    workspaceAPIGetMock.mockResolvedValue({ role: 'workspace_manager' });

    const { result } = renderHook(() => useCertOpsIsWorkspaceAdmin());

    await waitFor(() => expect(workspaceAPIGetMock).toHaveBeenCalled());
    expect(result.current).toBe(false);
  });

  it('is false when the workspace lookup fails', async () => {
    workspaceAPIGetMock.mockRejectedValue(new Error('boom'));

    const { result } = renderHook(() => useCertOpsIsWorkspaceAdmin());

    await waitFor(() => expect(workspaceAPIGetMock).toHaveBeenCalled());
    expect(result.current).toBe(false);
  });

  it('shares a single workspace fetch across concurrent callers instead of one per hook instance', async () => {
    let resolveGet;
    workspaceAPIGetMock.mockImplementation(
      () =>
        new Promise(resolve => {
          resolveGet = resolve;
        })
    );

    // Mirrors the Agents tab: several components each call a role hook
    // for the same workspace on the same mount.
    const { result: admin } = renderHook(() => useCertOpsIsWorkspaceAdmin());
    const { result: manager } = renderHook(() => useCertOpsCanManage());
    const { result: manager2 } = renderHook(() => useCertOpsCanManage());

    expect(workspaceAPIGetMock).toHaveBeenCalledTimes(1);

    resolveGet({ role: 'admin' });
    await waitFor(() => expect(admin.current).toBe(true));
    expect(manager.current).toBe(true);
    expect(manager2.current).toBe(true);
    expect(workspaceAPIGetMock).toHaveBeenCalledTimes(1);
  });

  it('serves a second mount from cache without refetching within the TTL', async () => {
    workspaceAPIGetMock.mockResolvedValue({ role: 'workspace_manager' });

    const { result: first } = renderHook(() => useCertOpsCanManage());
    await waitFor(() => expect(first.current).toBe(true));
    expect(workspaceAPIGetMock).toHaveBeenCalledTimes(1);

    const { result: second } = renderHook(() => useCertOpsCanManage());
    await waitFor(() => expect(second.current).toBe(true));
    expect(workspaceAPIGetMock).toHaveBeenCalledTimes(1);
  });
});

describe('useCertOpsWorkspaceKillSwitch', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-1' });
  });

  it('loads the workspace pause state', async () => {
    getWorkspaceCertOpsPauseStateMock.mockResolvedValue({
      workspaceId: 'ws-1',
      certOpsPaused: false,
      certOpsEnabled: true,
      certOpsActive: true,
    });

    const { result } = renderHook(() => useCertOpsWorkspaceKillSwitch());

    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(result.current.certOpsPaused).toBe(false);
    expect(result.current.certOpsActive).toBe(true);
    expect(result.current.error).toBe('');
  });

  it('surfaces a load failure', async () => {
    getWorkspaceCertOpsPauseStateMock.mockRejectedValue(
      Object.assign(new Error('boom'), {
        response: { data: { error: 'Internal error' } },
      })
    );

    const { result } = renderHook(() => useCertOpsWorkspaceKillSwitch());

    await waitFor(() => expect(result.current.error).toBe('Internal error'));
    expect(result.current.loading).toBe(false);
  });

  it('setPaused calls the update endpoint and applies the returned state', async () => {
    getWorkspaceCertOpsPauseStateMock.mockResolvedValue({
      workspaceId: 'ws-1',
      certOpsPaused: false,
      certOpsEnabled: true,
      certOpsActive: true,
    });
    updateWorkspaceCertOpsPauseStateMock.mockResolvedValue({
      workspaceId: 'ws-1',
      certOpsPaused: true,
      certOpsEnabled: true,
      certOpsActive: false,
      changed: true,
    });

    const { result } = renderHook(() => useCertOpsWorkspaceKillSwitch());
    await waitFor(() => expect(result.current.loading).toBe(false));

    await result.current.setPaused(true, 'incident');

    expect(updateWorkspaceCertOpsPauseStateMock).toHaveBeenCalledWith('ws-1', {
      certOpsPaused: true,
      reason: 'incident',
    });
    await waitFor(() => expect(result.current.certOpsPaused).toBe(true));
    expect(result.current.certOpsActive).toBe(false);
  });
});

describe('useCertOpsManagementState', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    invalidateWorkspaceRoleCache();
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-setup' });
  });

  it.each(['workspace_manager', 'admin'])(
    'allows %s without granting the owner-only controls',
    async role => {
      workspaceAPIGetMock.mockResolvedValue({ role });
      const { result } = renderHook(() => ({
        management: useCertOpsManagementState(),
        owner: useCertOpsIsWorkspaceAdmin(),
      }));
      await waitFor(() =>
        expect(result.current.management.status).toBe('ready')
      );
      expect(result.current.management.canManage).toBe(true);
      expect(result.current.owner).toBe(role === 'admin');
    }
  );

  it('denies a viewer', async () => {
    workspaceAPIGetMock.mockResolvedValue({ role: 'viewer' });
    const { result } = renderHook(() => useCertOpsManagementState());
    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.canManage).toBe(false);
  });

  it('drops the previous workspace permission before the next role resolves', async () => {
    let resolveViewer;
    workspaceAPIGetMock
      .mockResolvedValueOnce({ role: 'workspace_manager' })
      .mockImplementationOnce(
        () =>
          new Promise(resolve => {
            resolveViewer = resolve;
          })
      );
    const observations = [];
    const { result, rerender } = renderHook(() => {
      const state = useCertOpsManagementState();
      observations.push({ status: state.status, canManage: state.canManage });
      return state;
    });
    await waitFor(() => expect(result.current.canManage).toBe(true));
    observations.length = 0;
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-viewer' });
    rerender();
    expect(
      observations.every(
        state => state.status === 'loading' && !state.canManage
      )
    ).toBe(true);
    await act(async () => resolveViewer({ role: 'viewer' }));
    expect(result.current.status).toBe('ready');
    expect(result.current.canManage).toBe(false);
  });

  it('ignores a previous workspace role that arrives after switching', async () => {
    let resolvePrevious;
    workspaceAPIGetMock
      .mockImplementationOnce(
        () =>
          new Promise(resolve => {
            resolvePrevious = resolve;
          })
      )
      .mockResolvedValueOnce({ role: 'viewer' });
    const { result, rerender } = renderHook(() => useCertOpsManagementState());
    useWorkspaceMock.mockReturnValue({ workspaceId: 'ws-viewer' });
    rerender();
    await waitFor(() => expect(result.current.status).toBe('ready'));
    await act(async () => resolvePrevious({ role: 'admin' }));
    expect(result.current.canManage).toBe(false);
  });

  it('keeps a failed role lookup closed and permits retry', async () => {
    workspaceAPIGetMock
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce({ role: 'workspace_manager' });
    const { result } = renderHook(() => useCertOpsManagementState());
    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.canManage).toBe(false);
    act(() => result.current.retry());
    await waitFor(() => expect(result.current.status).toBe('ready'));
    expect(result.current.canManage).toBe(true);
  });
});
