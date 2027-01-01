import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router';

import RequireManagerRoute from '../../src/components/RequireManagerRoute.jsx';

const { workspaceListMock } = vi.hoisted(() => ({
  workspaceListMock: vi.fn(),
}));

vi.mock('../../src/utils/apiClient', () => ({
  default: {},
  workspaceAPI: {
    get: vi.fn(),
    list: workspaceListMock,
  },
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'p-1', selectWorkspace: vi.fn() }),
}));

const session = { isAdmin: false };

// Page 1 is full (100 workspaces, viewer only). The manager role is on page 2.
function pagedWorkspaces(pageOneRole, pageTwoRole) {
  const pageOne = Array.from({ length: 100 }, (_, i) => ({
    id: `p-${i + 1}`,
    role: pageOneRole,
  }));
  const pageTwo = pageTwoRole ? [{ id: 'p-101', role: pageTwoRole }] : [];
  return async (limit, offset) => ({
    items: offset === 0 ? pageOne : pageTwo,
  });
}

function renderGuard() {
  return render(
    <MemoryRouter initialEntries={['/workspaces']}>
      <Routes>
        <Route
          path='/workspaces'
          element={
            <RequireManagerRoute session={session}>
              <div>Workspaces content</div>
            </RequireManagerRoute>
          }
        />
        <Route path='/dashboard' element={<div>Dashboard fallback</div>} />
        <Route path='/login' element={<div>Login page</div>} />
      </Routes>
    </MemoryRouter>
  );
}

describe('RequireManagerRoute with a manager role beyond the first page', () => {
  beforeEach(() => {
    workspaceListMock.mockReset();
  });

  it('lets a user through when the manager role is only on page 2', async () => {
    workspaceListMock.mockImplementation(
      pagedWorkspaces('viewer', 'workspace_manager')
    );
    renderGuard();

    await waitFor(() =>
      expect(screen.getByText('Workspaces content')).toBeInTheDocument()
    );
    expect(workspaceListMock).toHaveBeenCalledWith(100, 100);
  });

  it('redirects when no page holds a manager or admin role', async () => {
    workspaceListMock.mockImplementation(pagedWorkspaces('viewer', 'viewer'));
    renderGuard();

    await waitFor(() =>
      expect(screen.getByText('Dashboard fallback')).toBeInTheDocument()
    );
    expect(screen.queryByText('Workspaces content')).not.toBeInTheDocument();
  });
});
