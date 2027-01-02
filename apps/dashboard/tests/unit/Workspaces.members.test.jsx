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
import apiClient, { workspaceAPI } from '../../src/utils/apiClient';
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
    get: vi.fn(async url =>
      url === '/tokens'
        ? {
            data: {
              items: [
                { id: 11, name: 'Vault scan' },
                { id: 12, name: 'Backup rotation' },
              ],
            },
          }
        : {
            data: { plan: 'oss', manualInvitesDisabled: true },
          }
    ),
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

function show(id = 41) {
  return render(
    <HelmetProvider>
      <MemoryRouter initialEntries={['/workspaces']}>
        <ChakraProvider>
          <DashboardThemeProvider>
            <Routes>
              <Route
                path='/workspaces'
                element={<Workspaces session={{ id, isAdmin: true }} />}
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

  it('marks blocked records and lets the operator retry with the rest', async () => {
    listWorkspaces.mockResolvedValue({
      items: [
        { id: 'ws-a', name: 'Alpha', role: 'admin' },
        { id: 'ws-b', name: 'Beta', role: 'admin' },
      ],
    });
    listMembers.mockResolvedValue({ items: [] });
    workspaceAPI.transferTokens
      .mockRejectedValueOnce({ expiryIds: [11] })
      .mockResolvedValueOnce({});
    show();
    fireEvent.click(
      await screen.findByRole('button', { name: 'Transfer tokens' })
    );
    const dialog = within(await screen.findByRole('alertdialog'));
    await dialog.findByText('Vault scan');
    expect(
      dialog.getByRole('region', { name: 'Transferable assets' })
    ).toHaveAttribute('tabindex', '0');
    await waitFor(() => {
      expect(
        dialog.getByRole('combobox', { name: 'From workspace' })
      ).toBeVisible();
      expect(
        dialog.getByRole('combobox', { name: 'To workspace' })
      ).toBeVisible();
    });
    fireEvent.click(
      dialog.getByRole('checkbox', { name: 'Select all filtered assets' })
    );
    const send = dialog.getByRole('button', { name: 'Transfer selected' });
    fireEvent.click(send);
    expect(await dialog.findByText(/Deselect the marked/)).toBeTruthy();
    expect(
      dialog.getByText(/Automation token expiry/).closest('tr').textContent
    ).toContain('Vault scan');
    fireEvent.click(
      dialog.getByRole('checkbox', { name: 'Select Vault scan' })
    );
    expect(dialog.queryByText(/Deselect the marked/)).toBeNull();
    fireEvent.click(send);
    await waitFor(() =>
      expect(workspaceAPI.transferTokens).toHaveBeenLastCalledWith(
        'ws-b',
        'ws-a',
        [12]
      )
    );
  });

  it('finds an older workspace after the first page without loading another team', async () => {
    const recent = Array.from({ length: 50 }, (_, id) => ({
      id: String(id),
      name: 'Team ' + id,
      role: 'viewer',
    }));
    const older = { id: 'ws-a', name: 'Alpha', role: 'workspace_manager' };
    listWorkspaces.mockImplementation(async (_limit, offset) => ({
      items: offset ? [older] : recent,
    }));
    listMembers.mockResolvedValue({ items: [member('Alpha member')] });
    show();
    await screen.findAllByText('Alpha member');
    expect(listWorkspaces).toHaveBeenCalledWith(50, 50);
    expect(screen.getByRole('combobox', { name: 'Workspace' }).value).toBe(
      'ws-a'
    );
    expect(listMembers.mock.calls).toEqual([['ws-a', 100, 0]]);
  });

  it('keeps member actions closed when a later page fails to load', async () => {
    listWorkspaces
      .mockResolvedValueOnce({
        items: Array.from({ length: 50 }, (_, id) => ({
          id,
          name: 'Team ' + id,
          role: 'admin',
        })),
      })
      .mockRejectedValue(new Error('Unavailable'));
    show();
    await screen.findByText(/The workspace list could not be loaded/);
    expect(listMembers).not.toHaveBeenCalled();
    expect(screen.queryByLabelText('Workspace')).toBeNull();
  });

  it('asks for a selection when the linked workspace is unavailable', async () => {
    listWorkspaces.mockResolvedValue({
      items: [{ id: 'ws-b', name: 'Beta', role: 'admin' }],
    });
    listMembers.mockResolvedValue({ items: [] });
    show();
    await screen.findByText(/This workspace is unavailable/);
    const picker = screen.getByRole('combobox', { name: 'Workspace' });
    expect(picker.value).toBe('');
    expect(listMembers).not.toHaveBeenCalled();
    fireEvent.change(picker, { target: { value: 'ws-b' } });
    await waitFor(() =>
      expect(listMembers).toHaveBeenCalledWith('ws-b', 100, 0)
    );
    expect(screen.queryByText(/This workspace is unavailable/)).toBeNull();
  });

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
    setSystemAdmin
      .mockReset()
      .mockResolvedValue({ manager_access_to_review: [] });
  });
  afterEach(() => {
    cleanup();
    sessionStorage.clear();
  });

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
        'Pat will no longer administer this installation, and will lose the Manager access this role gave them since version 0.24.0. Older access may stay: this page will show where.'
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
      expect(screen.queryByText(/ha(s|ve) Manager access/)).toBeNull();
      expect(screen.queryByText('Pat')).toBeNull();
    });

    it.each([
      [['Alpha'], '1 workspace', 'Alpha.'],
      [
        ['Alpha', 'Beta', 'Gamma', 'Delta', 'Epsilon', 'Zeta', 'Eta'],
        '7 workspaces',
        'Alpha, Beta, Gamma, Delta, Epsilon and 2 more.',
      ],
    ])(
      'names the workspaces that stay until the message is closed: %j',
      async (names, count, list) => {
        const { dialog } = await turnOff();
        setSystemAdmin.mockResolvedValue({
          manager_access_to_review: names.map(name => ({
            workspace_id: name,
            workspace_name: name,
          })),
        });
        listMembers.mockResolvedValue({ items: [member('Quinn')] });
        fireEvent.click(
          within(dialog).getByRole('button', { name: 'Remove role' })
        );
        // The list is loaded again before the message can be read.
        await screen.findAllByText('Quinn');
        const message = screen
          .getByText(`Pat still has Manager access in ${count}`)
          .closest('[role="alert"]');
        expect(message.textContent).toContain(
          'For SSO access, check the group mappings first.'
        );
        expect(message.textContent).toContain(`${count}${list}`);
        expect(message.textContent).toContain(
          'change their role to Viewer in each workspace. If you remove them from every workspace, their next sign-in can make them Manager of the Default workspace.'
        );
        expect(within(message).getByRole('link').getAttribute('href')).toBe(
          'https://tokentimer.ch/docs/self-hosted/authentication#review-former-system-administrators'
        );
        await waitFor(() =>
          expect(screen.queryByRole('alertdialog')).toBeNull()
        );
        await waitFor(() => expect(document.activeElement).toBe(message));
        fireEvent.click(
          within(message).getByRole('button', {
            name: 'Close the message about Pat',
          })
        );
        expect(screen.queryByText(/Manager access in/)).toBeNull();
      }
    );

    it('remembers the warning in this tab only for the current admin until dismissed', async () => {
      const { dialog } = await turnOff();
      setSystemAdmin.mockResolvedValue({
        manager_access_to_review: [
          { workspace_id: 'ws-a', workspace_name: 'Alpha' },
        ],
      });
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Remove role' })
      );
      const notice = /Pat still has Manager access/;
      await screen.findByText(notice);
      cleanup();
      show(42);
      await switches();
      expect(screen.queryByText(notice)).toBeNull();
      cleanup();
      show();
      const restored = await screen.findByText(notice);
      expect(restored.closest('[role="alert"]').textContent).toContain('Alpha');
      fireEvent.click(
        screen.getByRole('button', { name: 'Close the message about Pat' })
      );
      cleanup();
      show();
      await switches();
      expect(screen.queryByText(notice)).toBeNull();
    });

    it('keeps the message about each person', async () => {
      const others = ['Quinn', 'Robin'].map(name => ({
        ...member(name),
        is_admin: true,
      }));
      listMembers.mockResolvedValue({ items: [systemAdmin, ...others] });
      setSystemAdmin.mockImplementation(async id => ({
        manager_access_to_review:
          id === 'Robin'
            ? []
            : [{ workspace_id: 'ws-a', workspace_name: 'Alpha' }],
      }));
      show();
      for (const name of ['Pat', 'Quinn', 'Robin']) {
        const label = { name: `System admin for ${name}`, hidden: true };
        fireEvent.click((await screen.findAllByRole('checkbox', label))[index]);
        fireEvent.click(
          within(await screen.findByRole('alertdialog')).getByRole('button', {
            name: 'Remove role',
          })
        );
        await waitFor(() =>
          expect(screen.queryByRole('alertdialog')).toBeNull()
        );
      }
      const titles = () =>
        screen
          .queryAllByText(/still has Manager access/)
          .map(title => title.textContent.split(' ')[0]);
      expect(titles()).toEqual(['Quinn', 'Pat']);
      fireEvent.click(
        screen.getByRole('button', { name: 'Close the message about Quinn' })
      );
      expect(titles()).toEqual(['Pat']);
    });

    it('does not say that nothing stays when the API does not list it', async () => {
      const { dialog } = await turnOff();
      setSystemAdmin.mockResolvedValue({ user_id: 1, is_admin: false });
      fireEvent.click(
        within(dialog).getByRole('button', { name: 'Remove role' })
      );
      const title = await screen.findByText(
        'Pat may still have Manager access'
      );
      expect(title.closest('[role="alert"]').textContent).toContain(
        'The API did not say where'
      );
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

describe('transfer of automation token reminders', () => {
  afterEach(cleanup);

  it('disables reminder rows and transfers only the other assets', async () => {
    listWorkspaces.mockResolvedValue({
      items: [
        { id: 'ws-a', name: 'Alpha', role: 'admin' },
        { id: 'ws-b', name: 'Beta', role: 'admin' },
      ],
    });
    listMembers.mockResolvedValue({ items: [] });
    workspaceAPI.transferTokens.mockReset().mockResolvedValue({});
    const original = apiClient.get.getMockImplementation();
    apiClient.get.mockImplementation(url =>
      url === '/tokens'
        ? {
            data: {
              items: [
                {
                  id: 11,
                  name: 'Vault scan',
                  automation_token_expires_on: '2027-04-01',
                },
                { id: 12, name: 'Backup rotation' },
              ],
            },
          }
        : Promise.resolve({
            data: { plan: 'oss', manualInvitesDisabled: true },
          })
    );
    try {
      show();
      fireEvent.click(
        await screen.findByRole('button', { name: 'Transfer tokens' })
      );
      const dialog = within(await screen.findByRole('alertdialog'));
      await dialog.findByText('Vault scan');
      expect(
        dialog.getByRole('checkbox', { name: 'Select Vault scan' })
      ).toBeDisabled();
      fireEvent.click(
        dialog.getByRole('checkbox', { name: 'Select all filtered assets' })
      );
      expect(
        dialog.getByRole('checkbox', { name: 'Select Vault scan' })
      ).not.toBeChecked();
      fireEvent.click(
        dialog.getByRole('button', { name: 'Transfer selected' })
      );
      await waitFor(() =>
        expect(workspaceAPI.transferTokens).toHaveBeenLastCalledWith(
          'ws-b',
          'ws-a',
          [12]
        )
      );
    } finally {
      apiClient.get.mockImplementation(original);
    }
  });

  it('warns about auto-sync only while an auto-synced asset is selected', async () => {
    listWorkspaces.mockResolvedValue({
      items: [
        { id: 'ws-a', name: 'Alpha', role: 'admin' },
        { id: 'ws-b', name: 'Beta', role: 'admin' },
      ],
    });
    listMembers.mockResolvedValue({ items: [] });
    const original = apiClient.get.getMockImplementation();
    apiClient.get.mockImplementation(url =>
      url === '/tokens'
        ? Promise.resolve({
            data: {
              items: [
                { id: 11, name: 'Vault scan', auto_sync_observed: true },
                { id: 12, name: 'Backup rotation', auto_sync_observed: false },
              ],
            },
          })
        : Promise.resolve({
            data: { plan: 'oss', manualInvitesDisabled: true },
          })
    );
    const warning = /An auto-synced asset stops following the source workspace/;
    try {
      show();
      fireEvent.click(
        await screen.findByRole('button', { name: 'Transfer tokens' })
      );
      const dialog = within(await screen.findByRole('alertdialog'));
      await dialog.findByText('Backup rotation');
      fireEvent.click(
        dialog.getByRole('checkbox', { name: 'Select Backup rotation' })
      );
      expect(dialog.queryByText(warning)).toBeNull();
      fireEvent.click(
        dialog.getByRole('checkbox', { name: 'Select Vault scan' })
      );
      expect(dialog.getByText(warning)).toBeVisible();
      fireEvent.click(
        dialog.getByRole('checkbox', { name: 'Select Vault scan' })
      );
      expect(dialog.queryByText(warning)).toBeNull();
    } finally {
      apiClient.get.mockImplementation(original);
    }
  });
});
