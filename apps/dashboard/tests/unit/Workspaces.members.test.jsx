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
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { HelmetProvider } from 'react-helmet-async';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Workspaces from '../../src/pages/Workspaces.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const { listWorkspaces, listMembers, listInvitations, setSystemAdmin } =
  vi.hoisted(() => ({
    listWorkspaces: vi.fn(),
    listMembers: vi.fn(),
    listInvitations: vi.fn(),
    setSystemAdmin: vi.fn(),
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
    get: vi.fn(async () => ({
      data: { plan: 'oss', manualInvitesDisabled: true },
    })),
  },
  API_ENDPOINTS: { ACCOUNT_PLAN: '/plan', AUTH_FEATURES: '/auth-features' },
  workspaceAPI: {
    list: listWorkspaces,
    listMembers,
    listInvitations,
  },
  adminAPI: { setSystemAdmin },
}));

function deferred() {
  let resolve;
  const promise = new Promise(done => {
    resolve = done;
  });
  return { promise, resolve };
}
function AutomationDestination() {
  const { search } = useLocation();
  return <p>Token workspace: {new URLSearchParams(search).get('workspace')}</p>;
}

function show() {
  return render(
    <HelmetProvider>
      <MemoryRouter initialEntries={['/workspaces']}>
        <ChakraProvider>
          <DashboardThemeProvider>
            <Routes>
              <Route
                path='/workspaces'
                element={<Workspaces session={{ isAdmin: true }} />}
              />
              <Route
                path='/automation-tokens'
                element={<AutomationDestination />}
              />
            </Routes>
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

describe('workspace member loading', () => {
  beforeEach(() => {
    listWorkspaces.mockReset().mockResolvedValue({
      items: [
        { id: 'ws-a', name: 'Alpha', role: 'workspace_manager' },
        { id: 'ws-b', name: 'Beta', role: 'workspace_manager' },
      ],
    });
    listMembers.mockReset();
    listInvitations.mockReset().mockResolvedValue({ items: [] });
  });
  afterEach(cleanup);

  it('shows members from the initial URL selection without switching workspaces', async () => {
    const request = deferred();
    listMembers.mockReturnValue(request.promise);
    show();
    await waitFor(() =>
      expect(listMembers).toHaveBeenCalledWith('ws-a', 100, 0)
    );
    await waitFor(() =>
      expect(screen.getByText('workspace_manager')).toBeTruthy()
    );
    await act(async () => {});
    await act(async () => request.resolve({ items: [member('Alpha member')] }));
    await waitFor(() =>
      expect(screen.getAllByText('Alpha member').length).toBeGreaterThan(0)
    );
    expect(listInvitations).toHaveBeenCalledWith('ws-a', 100, 0);
  });

  it('does not let a late previous-workspace response overwrite the selected members', async () => {
    const alpha = deferred();
    listMembers.mockImplementation(id =>
      id === 'ws-a'
        ? alpha.promise
        : Promise.resolve({ items: [member('Beta member')] })
    );
    show();
    await waitFor(() =>
      expect(listMembers).toHaveBeenCalledWith('ws-a', 100, 0)
    );
    fireEvent.change(
      screen.getByRole('combobox', { name: 'Workspace', exact: true }),
      { target: { value: 'ws-b' } }
    );
    await waitFor(() =>
      expect(screen.getAllByText('Beta member').length).toBeGreaterThan(0)
    );
    await act(async () => alpha.resolve({ items: [member('Alpha member')] }));
    expect(screen.queryByText('Alpha member')).toBeNull();
    expect(screen.getAllByText('Beta member').length).toBeGreaterThan(0);
  });

  it('opens automation tokens for the selected workspace only when its role allows management', async () => {
    listWorkspaces.mockResolvedValue({
      items: [
        { id: 'ws-a', name: 'Alpha', role: 'workspace_manager' },
        { id: 'ws-b', name: 'Beta', role: 'viewer' },
        { id: 'ws-c', name: 'Gamma', role: 'admin' },
      ],
    });
    listMembers.mockResolvedValue({ items: [] });
    show();

    await screen.findByRole('button', {
      name: 'Manage automation tokens for Alpha',
    });
    const picker = screen.getByRole('combobox', { name: 'Workspace' });
    fireEvent.change(picker, { target: { value: 'ws-b' } });
    expect(
      screen.queryByRole('button', { name: /manage automation tokens/i })
    ).toBeNull();

    fireEvent.change(picker, { target: { value: 'ws-c' } });
    fireEvent.click(
      screen.getByRole('button', { name: 'Manage automation tokens for Gamma' })
    );
    expect(await screen.findByText('Token workspace: ws-c')).toBeTruthy();
  });
});

describe('system admin switch', () => {
  const systemAdmin = { ...member('Pat'), is_admin: true };

  beforeEach(() => {
    listWorkspaces.mockReset().mockResolvedValue({
      items: [{ id: 'ws-a', name: 'Alpha', role: 'admin' }],
    });
    listMembers.mockReset().mockResolvedValue({ items: [systemAdmin] });
    listInvitations.mockReset().mockResolvedValue({ items: [] });
    setSystemAdmin.mockReset().mockResolvedValue({});
  });
  afterEach(cleanup);

  // The table and the mobile cards each have their own switch.
  const switches = () =>
    screen.findAllByRole('checkbox', {
      name: 'System admin for Pat',
      hidden: true,
    });

  describe.each([
    ['table', 0],
    ['mobile card', 1],
  ])('%s', (_, index) => {
    async function turnOff() {
      show();
      const control = (await switches())[index];
      control.focus();
      fireEvent.click(control);
      const dialog = await screen.findByRole('alertdialog', {
        name: /Remove System Admin/,
      });
      return { control, dialog };
    }

    it('changes nothing until the removal is confirmed', async () => {
      const { control, dialog } = await turnOff();
      expect(dialog.textContent).toContain('Pat@example.test');
      expect(dialog.textContent).toContain(
        'Pat will no longer administer this installation, and will lose the Manager access this role gave them in every workspace.'
      );
      expect(dialog.textContent).toContain('People they invited keep theirs.');
      expect(
        within(dialog)
          .getByRole('link', { name: 'Read the role guide' })
          .getAttribute('href')
      ).toBe(
        'https://tokentimer.ch/docs/self-hosted/authentication#system-admin-vs-owner'
      );
      expect(dialog.textContent).not.toContain('Alpha');
      const cancel = within(dialog).getByRole('button', { name: 'Cancel' });
      await waitFor(() => expect(document.activeElement).toBe(cancel));

      fireEvent.click(cancel);
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(setSystemAdmin).not.toHaveBeenCalled();
      expect(control.checked).toBe(true);
      // Focus cannot return to the table, which jsdom hides as on a phone.
      if (index === 1)
        await waitFor(() => expect(document.activeElement).toBe(control));
    });

    it('closes with Escape without removing the role', async () => {
      const { control, dialog } = await turnOff();
      fireEvent.keyDown(dialog, { key: 'Escape' });
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(setSystemAdmin).not.toHaveBeenCalled();
      expect(control.checked).toBe(true);
    });

    it('removes the role once and reloads the members', async () => {
      const { dialog } = await turnOff();
      listMembers.mockResolvedValue({ items: [] });
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Remove role' })
      );
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      expect(setSystemAdmin.mock.calls).toEqual([['Pat', false]]);
      expect(screen.queryByText(/still has Manager access/)).toBeNull();
      expect(screen.queryByText('Pat')).toBeNull();
    });

    it('says where the person is still Manager until the message is closed', async () => {
      const { dialog } = await turnOff();
      const names = ['Alpha', 'Beta', 'Gamma', 'Delta', 'Epsilon', 'Zeta'];
      setSystemAdmin.mockResolvedValue({
        manager_access_to_review: names.map(name => ({
          workspace_id: name,
          workspace_name: name,
        })),
      });
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Remove role' })
      );
      const message = (
        await screen.findByText('Pat still has Manager access in 6 workspaces')
      ).closest('[role="alert"]');
      expect(message.textContent).toContain(
        'Alpha, Beta, Gamma, Delta, Epsilon and 1 more.'
      );
      await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
      await waitFor(() => expect(document.activeElement).toBe(message));
      fireEvent.click(
        within(message).getByRole('button', {
          name: 'Close the message about remaining access',
        })
      );
      expect(screen.queryByText(/still has Manager access/)).toBeNull();
    });

    it('keeps the dialog open when the removal fails', async () => {
      const { control, dialog } = await turnOff();
      setSystemAdmin.mockRejectedValue(new Error('Last system admin'));
      const confirm = within(dialog).getByRole('button', {
        name: 'Remove role',
      });
      fireEvent.click(confirm);
      await waitFor(() => expect(setSystemAdmin).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(confirm.disabled).toBe(false));
      expect(screen.getByRole('alertdialog')).toBe(dialog);
      expect(control.checked).toBe(true);
    });

    it('gives the role in one click', async () => {
      listMembers.mockResolvedValue({
        items: [{ ...systemAdmin, is_admin: false }],
      });
      show();
      fireEvent.click((await switches())[index]);
      await waitFor(() =>
        expect(setSystemAdmin.mock.calls).toEqual([['Pat', true]])
      );
      expect(screen.queryByRole('alertdialog')).toBeNull();
    });
  });
});
