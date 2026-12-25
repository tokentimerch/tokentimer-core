import { ChakraProvider } from '@chakra-ui/react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router';
import { removalImpactText } from '../../src/components/ContactGroupRemovalImpact.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import apiClient, { workspaceAPI } from '../../src/utils/apiClient';

vi.mock('../../src/components/SEO.jsx', () => ({ default: () => null }));
vi.mock('../../src/components/DashboardShell', () => ({
  default: ({ children }) => children,
}));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'workspace-1' }),
}));
vi.mock('../../src/utils/apiClient', () => ({
  workspaceAPI: {
    get: vi.fn(),
    list: vi.fn(),
    getAlertSettings: vi.fn(),
    updateAlertSettings: vi.fn(),
  },
  alertAPI: { testWebhook: vi.fn() },
  showSuccessMessage: vi.fn(),
  default: { get: vi.fn(), post: vi.fn(), delete: vi.fn() },
}));
vi.mock('../../src/utils/toast.js', () => ({
  showSuccess: vi.fn(),
  showError: vi.fn(),
  showWarning: vi.fn(),
}));

const IMPACT_URL =
  '/api/v1/workspaces/workspace-1/contact-groups/removal-impact';
const lost = {
  groups: [
    {
      id: 'web',
      name: 'Web team',
      is_default: false,
      assets: 3,
      agents: 1,
      distributions: 0,
    },
  ],
  default_group: { id: 'ops', name: 'Operations' },
};

let AlertPreferences;
let impact;
beforeAll(async () => {
  ({ default: AlertPreferences } =
    await import('../../src/pages/AlertPreferences.jsx'));
}, 30000);

beforeEach(() => {
  window.matchMedia = vi.fn(query => ({
    matches: false,
    media: query,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }));
  impact = vi.fn().mockResolvedValue({ data: lost });
  apiClient.delete.mockReset().mockResolvedValue({ data: {} });
  apiClient.get.mockReset().mockImplementation(async (url, config) => {
    if (url === IMPACT_URL) return impact(config.params);
    return {
      data: {
        items: [
          {
            id: 'person',
            first_name: 'Demo',
            details: { email: 'demo@example.invalid' },
          },
        ],
      },
    };
  });
  workspaceAPI.get.mockResolvedValue({ role: 'workspace_manager' });
  workspaceAPI.list.mockResolvedValue({
    items: [{ id: 'workspace-1', role: 'workspace_manager' }],
  });
  workspaceAPI.getAlertSettings.mockResolvedValue({
    contact_groups: [
      { id: 'web', name: 'Web team', email_contact_ids: ['person'] },
    ],
    default_contact_group_id: 'ops',
    webhook_urls: [],
    email_alerts_enabled: true,
  });
});

async function openRemoval() {
  const { container } = render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <AlertPreferences />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
  await waitFor(() => expect(container.querySelector('table')).not.toBeNull());
  const table = within(container.querySelector('table'));
  await waitFor(() =>
    expect(
      table.getByRole('button', { name: 'Remove', hidden: true })
    ).toBeEnabled()
  );
  fireEvent.click(table.getByRole('button', { name: 'Remove', hidden: true }));
  return screen.findByRole('alertdialog', { name: /Remove Contact/ });
}

describe('Contact groups that a removal leaves without recipients', () => {
  it('says how many items depend on the group and where their alerts go', async () => {
    let answer;
    impact.mockReturnValue(
      new Promise(resolve => {
        answer = resolve;
      })
    );
    const dialog = within(await openRemoval());
    const confirm = dialog.getByRole('button', { name: 'Remove Contact' });
    await waitFor(() => expect(confirm).toBeDisabled());
    answer({ data: lost });
    const warning = await dialog.findByTestId('contact-group-removal-impact');
    expect(warning).toHaveTextContent(
      'Contact group Web team will no longer reach anybody. 3 assets and 1 agent depend on it. Their alerts will go to the default contact group, Operations.'
    );
    expect(impact).toHaveBeenCalledWith({ contact_id: 'person' });
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(apiClient.delete).toHaveBeenCalledTimes(1));
  });

  it('shows nothing when every group keeps a recipient', async () => {
    impact.mockResolvedValue({ data: { groups: [], default_group: null } });
    const dialog = within(await openRemoval());
    await waitFor(() =>
      expect(
        dialog.getByRole('button', { name: 'Remove Contact' })
      ).toBeEnabled()
    );
    expect(
      dialog.queryByTestId('contact-group-removal-impact')
    ).not.toBeInTheDocument();
  });

  it('says when the check failed and still allows the removal', async () => {
    impact.mockRejectedValue(new Error('offline'));
    const dialog = within(await openRemoval());
    expect(
      await dialog.findByTestId('contact-group-removal-impact')
    ).toHaveTextContent('Could not check the contact groups.');
    expect(
      dialog.getByRole('button', { name: 'Remove Contact' })
    ).toBeEnabled();
  });

  it('describes a default group and a single dependent item', () => {
    const group = {
      name: 'Operations',
      is_default: true,
      assets: 1,
      agents: 0,
      distributions: 0,
    };
    expect(removalImpactText(group, null)).toBe(
      'Default contact group Operations will no longer reach anybody. 1 asset depends on it. Nobody will receive their alerts.'
    );
    expect(
      removalImpactText({ ...group, agents: 2, distributions: 1 }, null)
    ).toContain(
      '1 asset, 2 agents and 1 certificate distribution depend on it.'
    );
    expect(removalImpactText({ ...group, assets: 0 }, null)).toBe(
      'Default contact group Operations will no longer reach anybody. Nothing depends on it now.'
    );
  });
});
