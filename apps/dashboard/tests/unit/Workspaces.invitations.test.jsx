import { useState } from 'react';
import { ChakraProvider } from '@chakra-ui/react';
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { HelmetProvider } from 'react-helmet-async';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Workspaces from '../../src/pages/Workspaces.jsx';
import { workspaceAPI } from '../../src/utils/apiClient';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const { listWorkspaces, listMembers, listInvitations, inviteMember } =
  vi.hoisted(() => ({
    listWorkspaces: vi.fn(),
    listMembers: vi.fn(),
    listInvitations: vi.fn(),
    inviteMember: vi.fn(),
  }));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => {
    const [workspaceId, selectWorkspace] = useState('ws-a');
    return { workspaceId, selectWorkspace };
  },
}));
vi.mock('../../src/components/DashboardPageLayout', () => ({
  default: ({ children }) => <main>{children}</main>,
}));
vi.mock('../../src/utils/apiClient', () => ({
  default: {
    get: vi.fn(() => ({
      data: { plan: 'oss', manualInvitesDisabled: false },
    })),
  },
  API_ENDPOINTS: {
    ACCOUNT_PLAN: '/plan',
    AUTH_FEATURES: '/auth-features',
    GET_TOKENS: '/tokens',
  },
  workspaceAPI: {
    transferTokens: vi.fn(),
    list: listWorkspaces,
    listMembers,
    listInvitations,
    inviteMember,
    removeMember: vi.fn(),
    cancelInvitation: vi.fn(),
    changeRole: vi.fn(),
  },
  adminAPI: { setSystemAdmin: vi.fn() },
}));

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}

function show() {
  return render(
    <HelmetProvider>
      <MemoryRouter initialEntries={['/workspaces']}>
        <ChakraProvider>
          <DashboardThemeProvider>
            <Workspaces session={{ id: 41, isAdmin: true }} />
          </DashboardThemeProvider>
        </ChakraProvider>
      </MemoryRouter>
    </HelmetProvider>
  );
}

const member = name => ({
  user_id: name,
  display_name: name,
  email: `${name}@example.test`,
  role: 'workspace_manager',
});
const invite = (id, email = `${id}@example.test`) => ({
  id,
  email,
  role: 'viewer',
  created_at: '2026-02-03T00:00:00Z',
});

const alpha = { id: 'ws-a', name: 'Alpha', role: 'admin' };
const beta = { id: 'ws-b', name: 'Beta', role: 'admin' };

function paginate(rows) {
  return (_id, limit, offset) => ({
    items: rows.slice(offset, offset + limit),
    pagination: { limit, offset },
  });
}

function switchTo(name) {
  fireEvent.change(screen.getByLabelText('Workspace'), {
    target: { value: name === 'Beta' ? 'ws-b' : 'ws-a' },
  });
}

describe('workspace member and invitation lists', () => {
  beforeEach(() => {
    listWorkspaces.mockReset().mockResolvedValue({ items: [alpha, beta] });
    listMembers.mockReset().mockResolvedValue({ items: [] });
    listInvitations.mockReset().mockResolvedValue({ items: [] });
    inviteMember.mockReset().mockResolvedValue({});
  });
  afterEach(cleanup);

  it('clears the invitation draft and role when another workspace is selected', async () => {
    show();
    await screen.findByLabelText('Workspace');
    await waitFor(() => expect(listInvitations).toHaveBeenCalled());
    fireEvent.change(screen.getByLabelText('Invite by email'), {
      target: { value: 'lead@example.test' },
    });
    fireEvent.change(screen.getByLabelText('Invitation role'), {
      target: { value: 'workspace_manager' },
    });

    switchTo('Beta');

    await waitFor(() =>
      expect(listInvitations).toHaveBeenCalledWith('ws-b', 100, 0)
    );
    expect(screen.getByLabelText('Invite by email')).toHaveValue('');
    expect(screen.getByLabelText('Invitation role')).toHaveValue('viewer');
    expect(
      screen.getByText('Invitations are sent to Beta.')
    ).toBeInTheDocument();
  });

  it('sends the invitation to the workspace that was selected on click', async () => {
    show();
    await waitFor(() => expect(listInvitations).toHaveBeenCalled());
    fireEvent.change(screen.getByLabelText('Invite by email'), {
      target: { value: 'lead@example.test' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Invite' }));
    await waitFor(() =>
      expect(inviteMember).toHaveBeenCalledWith('ws-a', {
        email: 'lead@example.test',
        role: 'viewer',
      })
    );
  });

  it('ignores a late invitation reply from the workspace left behind', async () => {
    const pending = deferred();
    let alphaCalls = 0;
    listInvitations.mockImplementation(id => {
      if (id === 'ws-b') return { items: [invite('beta-only')] };
      alphaCalls += 1;
      if (alphaCalls === 1) return { items: [] };
      return pending.promise;
    });
    show();
    await waitFor(() => expect(alphaCalls).toBe(1));
    fireEvent.change(screen.getByLabelText('Invite by email'), {
      target: { value: 'lead@example.test' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Invite' }));
    await waitFor(() => expect(alphaCalls).toBe(2));

    switchTo('Beta');
    await screen.findAllByText('beta-only@example.test');
    await act(() => pending.resolve({ items: [invite('alpha-only')] }));

    expect(screen.getByLabelText('Workspace')).toHaveValue('ws-b');
    expect(
      screen.getAllByText('beta-only@example.test').length
    ).toBeGreaterThan(0);
    expect(screen.queryAllByText('alpha-only@example.test')).toHaveLength(0);
  });

  it('loads the next page of members and pending invitations', async () => {
    const members = Array.from({ length: 101 }, (_, i) =>
      member(`User${i + 1}`)
    );
    const invites = Array.from({ length: 101 }, (_, i) =>
      invite(`inv-${i + 1}`, `invite${i + 1}@example.test`)
    );
    listMembers.mockImplementation(paginate(members));
    listInvitations.mockImplementation(paginate(invites));
    show();

    await screen.findByText('Showing 100 members');
    expect(screen.queryAllByText('User101')).toHaveLength(0);
    expect(screen.queryAllByText('invite101@example.test')).toHaveLength(0);

    fireEvent.click(screen.getByRole('button', { name: 'Show more members' }));
    await screen.findAllByText('User101');
    expect(listMembers).toHaveBeenCalledWith('ws-a', 100, 100);
    expect(
      screen.queryByRole('button', { name: 'Show more members' })
    ).toBeNull();
    expect(screen.getAllByText('User100').length).toBeGreaterThan(0);

    fireEvent.click(
      screen.getByRole('button', { name: 'Show more invitations' })
    );
    await screen.findAllByText('invite101@example.test');
    expect(listInvitations).toHaveBeenCalledWith('ws-a', 100, 100);
    expect(
      screen.queryByRole('button', { name: 'Show more invitations' })
    ).toBeNull();
  }, 30000);

  it('keeps the list right when the last row of the last page is removed', async () => {
    const members = Array.from({ length: 101 }, (_, i) =>
      member(`User${i + 1}`)
    );
    let current = members;
    listMembers.mockImplementation((_id, limit, offset) => ({
      items: current.slice(offset, offset + limit),
      pagination: { limit, offset },
    }));
    workspaceAPI.removeMember.mockImplementation(() => {
      current = current.filter(m => m.user_id !== 'User101');
    });
    show();

    fireEvent.click(
      await screen.findByRole('button', { name: 'Show more members' })
    );
    await screen.findAllByText('User101');

    // The table is hidden in jsdom, so the mobile cards are the reachable rows.
    const removeButtons = screen.getAllByRole('button', { name: 'Remove' });
    fireEvent.click(removeButtons[removeButtons.length - 1]);
    const dialog = within(await screen.findByRole('alertdialog'));
    fireEvent.click(dialog.getByRole('button', { name: 'Remove' }));

    await waitFor(() =>
      expect(listMembers).toHaveBeenLastCalledWith('ws-a', 101, 0)
    );
    await waitFor(() =>
      expect(screen.queryAllByText('User101')).toHaveLength(0)
    );
    expect(screen.getAllByText('User100').length).toBeGreaterThan(0);
    expect(
      screen.queryByRole('button', { name: 'Show more members' })
    ).toBeNull();
    expect(screen.queryByText('Showing 100 members')).toBeNull();
  }, 30000);
});
