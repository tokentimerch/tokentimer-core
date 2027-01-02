import { ChakraProvider } from '@chakra-ui/react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import AutomationTokens from '../../src/pages/AutomationTokens.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import apiClient, { workspaceAPI } from '../../src/utils/apiClient';
import { useWorkspace } from '../../src/utils/WorkspaceContext.jsx';

vi.mock('../../src/components/DashboardPageLayout', () => ({
  default: ({ children }) => <main>{children}</main>,
}));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: vi.fn(),
}));
vi.mock('../../src/utils/apiClient', () => ({
  default: { get: vi.fn(), post: vi.fn(), delete: vi.fn() },
  workspaceAPI: { get: vi.fn() },
  formatDateTime: value => value,
}));

const page = () => (
  <ChakraProvider>
    <DashboardThemeProvider>
      <AutomationTokens />
    </DashboardThemeProvider>
  </ChakraProvider>
);
const tokenPath = id => `/api/v1/workspaces/${id}/automation-tokens`;

describe('workspace automation token creation', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    useWorkspace.mockReturnValue({ workspaceId: 'operations' });
    workspaceAPI.get.mockImplementation(async id => ({
      name: id === 'operations' ? 'Operations' : 'Engineering',
    }));
    apiClient.get.mockResolvedValue({ data: { tokens: [] } });
  });

  it('keeps loading and retry in one named panel until the list is ready', async () => {
    apiClient.get.mockRejectedValueOnce(new Error('Unavailable'));
    render(page());
    const panel = screen.getByRole('region', {
      name: 'Automation token status',
    });
    expect(panel).toContainElement(screen.getByRole('status'));
    expect(panel).toContainElement(await screen.findByRole('alert'));
    const retry = screen.getByRole('button', { name: 'Retry' });
    expect(panel).toContainElement(retry);
    fireEvent.click(retry);
    expect(await screen.findByText('No automation tokens yet.')).toBeVisible();
    expect(panel).not.toBeInTheDocument();
  });

  it('asks to confirm the workspace after a link to a refused one', async () => {
    const selectWorkspace = vi.fn();
    useWorkspace.mockReturnValue({
      workspaceId: 'operations',
      selectWorkspace,
      linkRefused: true,
    });
    const token = { scopes: ['scan'], token_prefix: 'tt_', expires_at: 'soon' };
    apiClient.get.mockResolvedValue({
      data: {
        tokens: [{ ...token, id: 'one', name: 'Scan', status: 'active' }],
      },
    });
    const view = render(page());
    expect(
      await screen.findByRole('button', { name: 'Revoke' })
    ).toBeDisabled();
    fireEvent.click(
      screen.getByRole('button', { name: 'Continue in Operations' })
    );
    expect(
      screen.getByText(/The link you opened names a workspace you cannot open/)
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create token' })).toBeNull();
    expect(selectWorkspace).toHaveBeenCalledWith('operations', {
      replace: true,
      confirm: true,
    });
    useWorkspace.mockReturnValue({ workspaceId: 'operations' });
    view.rerender(page());
    expect(
      screen.getByRole('button', { name: 'Create token' })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Revoke' }));
    expect(
      screen.getByRole('button', { name: 'Confirm revoke' })
    ).toBeEnabled();
    // Another refused link can fall back to the same workspace.
    useWorkspace.mockReturnValue({
      workspaceId: 'operations',
      linkRefused: true,
    });
    view.rerender(page());
    expect(screen.queryByRole('button', { name: 'Confirm revoke' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Revoke' })).toBeDisabled();
    expect(apiClient.delete).not.toHaveBeenCalled();
  });

  it('ties cleanup to import in the creation form', async () => {
    render(page());
    const cleanup = await screen.findByRole('checkbox', {
      name: 'Delete obsolete items when requested',
    });
    expect(
      screen.getByText('Requires "Import scan results".')
    ).toBeInTheDocument();
    const importScans = screen.getByRole('checkbox', {
      name: 'Import scan results',
    });
    expect(cleanup).toBeEnabled();
    fireEvent.click(cleanup);
    expect(cleanup).toBeChecked();
    fireEvent.click(importScans);
    expect(cleanup).not.toBeChecked();
    expect(cleanup).toBeDisabled();
    expect(importScans).not.toBeChecked();
    fireEvent.click(importScans);
    expect(cleanup).toBeEnabled();
  });

  it('counts token names in Unicode characters', async () => {
    render(page());
    const input = await screen.findByRole('textbox', { name: /token name/i });
    const create = screen.getByRole('button', { name: 'Create token' });
    fireEvent.change(input, { target: { value: '🔑🔑' } });
    expect(create).toBeDisabled();
    fireEvent.change(input, { target: { value: '🔑'.repeat(100) } });
    expect(create).toBeEnabled();
    expect(input).toHaveAccessibleDescription('3 to 100 characters');
    fireEvent.change(input, { target: { value: '🔑'.repeat(101) } });
    expect(create).toBeDisabled();
    expect(input).toBeInvalid();
    expect(input).toHaveAccessibleDescription(/Current length: 101/);
  });

  it('explains a rejected name and lets the operator retry without refreshing', async () => {
    apiClient.post.mockRejectedValueOnce({
      response: { status: 400, data: { error: 'Provide a valid name' } },
    });
    render(page());
    const input = await screen.findByRole('textbox', { name: /token name/i });
    fireEvent.change(input, { target: { value: 'Rejected name' } });
    const create = screen.getByRole('button', { name: 'Create token' });
    fireEvent.click(create);
    expect(await screen.findByText('Provide a valid name')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Refresh token list' })
    ).not.toBeInTheDocument();
    expect(create).toBeEnabled();
  });

  it('shows the destination, submits safe defaults, and clears the secret when changing workspace', async () => {
    apiClient.post.mockResolvedValue({
      data: {
        token: {
          id: 'token-1',
          name: 'Vault sync',
          status: 'active',
          scopes: ['scan', 'import'],
        },
        plaintextToken: 'one-time-secret',
      },
    });
    const { rerender } = render(page());
    await screen.findByRole('heading', { name: 'Tokens in Operations' });
    expect(screen.getByRole('spinbutton', { name: /expires in/i })).toHaveValue(
      90
    );
    expect(screen.getByLabelText('Run provider scans')).toBeChecked();
    expect(screen.getByLabelText('Import scan results')).toBeChecked();
    expect(
      screen.getByLabelText('Track expiry in Tokens inventory')
    ).toBeChecked();
    expect(
      screen.getByLabelText('Delete obsolete items when requested')
    ).not.toBeChecked();
    fireEvent.change(screen.getByRole('textbox', { name: /token name/i }), {
      target: { value: 'Vault sync' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create token' }));
    expect(apiClient.post).toHaveBeenCalledWith(tokenPath('operations'), {
      name: 'Vault sync',
      expires_in_days: 90,
      scopes: ['scan', 'import'],
      track_inventory: true,
    });
    expect(await screen.findByLabelText('Automation token secret')).toHaveValue(
      'one-time-secret'
    );
    expect(screen.getByRole('button', { name: 'Copy token' })).toHaveFocus();

    useWorkspace.mockReturnValue({ workspaceId: 'engineering' });
    rerender(page());
    expect(
      screen.queryByDisplayValue('one-time-secret')
    ).not.toBeInTheDocument();
    await screen.findByRole('heading', { name: 'Tokens in Engineering' });
    expect(screen.getByRole('textbox', { name: /token name/i })).toHaveValue(
      ''
    );
    expect(apiClient.get).toHaveBeenLastCalledWith(
      tokenPath('engineering'),
      expect.any(Object)
    );
  });

  it.each(['connection lost', 'missing secret'])(
    'requires a successful list refresh before retrying an unconfirmed create: %s',
    async outcome => {
      if (outcome === 'connection lost') {
        apiClient.post.mockRejectedValue(new Error(outcome));
      } else {
        apiClient.post.mockResolvedValue({
          data: { token: { id: 'token-1' } },
        });
      }
      render(page());
      fireEvent.change(
        await screen.findByRole('textbox', { name: /token name/i }),
        {
          target: { value: 'Vault sync' },
        }
      );
      const create = screen.getByRole('button', { name: 'Create token' });
      fireEvent.click(create);
      const refresh = await screen.findByRole('button', {
        name: 'Refresh token list',
      });
      expect(screen.getByRole('alert')).toHaveTextContent(
        'revoke it before creating a replacement'
      );
      expect(create).toBeDisabled();
      fireEvent.click(refresh);
      await waitFor(() => expect(create).toBeEnabled());
      expect(apiClient.post).toHaveBeenCalledTimes(1);
    }
  );

  it('explains the effect of revocation before confirming it', async () => {
    const token = {
      id: 'token-1',
      name: 'Renewal pipeline',
      status: 'active',
      scopes: ['renew'],
    };
    apiClient.get.mockResolvedValue({ data: { tokens: [token] } });
    apiClient.delete.mockResolvedValue({
      data: { token: { ...token, status: 'revoked' } },
    });
    render(page());
    fireEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
    expect(
      screen.getByText(/does not cancel jobs already submitted/)
    ).toBeVisible();
    expect(apiClient.delete).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Confirm revoke' }));
    expect(await screen.findByText('revoked')).toBeVisible();
    expect(apiClient.delete).toHaveBeenCalledWith(
      `${tokenPath('operations')}/token-1`
    );
  });
});
