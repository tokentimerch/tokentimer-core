import { ChakraProvider } from '@chakra-ui/react';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';
import { MemoryRouter } from 'react-router';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { showError } from '../../src/utils/toast.js';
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
  default: { get: vi.fn(), post: vi.fn(), put: vi.fn(), delete: vi.fn() },
}));
vi.mock('../../src/utils/toast.js', () => ({
  showSuccess: vi.fn(),
  showError: vi.fn(),
  showWarning: vi.fn(),
}));

const WEBHOOK = {
  name: 'noc',
  url: 'https://hooks.example.invalid/noc',
  kind: 'generic',
};

let AlertPreferences;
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
  apiClient.get.mockReset().mockResolvedValue({ data: { items: [] } });
  workspaceAPI.get.mockResolvedValue({ role: 'workspace_manager' });
  workspaceAPI.list.mockResolvedValue({
    items: [{ id: 'workspace-1', role: 'workspace_manager' }],
  });
  workspaceAPI.getAlertSettings.mockResolvedValue({
    contact_groups: [{ id: 'ops', name: 'Operations', email_contact_ids: [] }],
    default_contact_group_id: 'ops',
    webhook_urls: [WEBHOOK],
    email_alerts_enabled: true,
  });
  workspaceAPI.updateAlertSettings.mockReset();
  showError.mockClear();
});

afterEach(() => {
  window.location.hash = '';
});

function renderPage() {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <AlertPreferences />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

describe('webhook removal waits for the server', () => {
  it('keeps the webhook row and shows one error when the save is refused', async () => {
    workspaceAPI.updateAlertSettings.mockRejectedValue(
      new Error('Service unavailable')
    );
    renderPage();
    const row = await screen.findByText('noc');

    fireEvent.click(screen.getByRole('button', { name: 'Delete webhook' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(
      within(dialog).getByRole('button', { name: 'Delete Webhook' })
    );

    await waitFor(() =>
      expect(workspaceAPI.updateAlertSettings).toHaveBeenCalledTimes(1)
    );
    await waitFor(() =>
      expect(showError).toHaveBeenCalledWith(
        expect.stringMatching(/^The webhook was not deleted\. \S/)
      )
    );
    expect(showError).toHaveBeenCalledTimes(1);
    expect(row).toBeInTheDocument();
  });

  it('keeps the webhook row when the save is refused with 403', async () => {
    workspaceAPI.updateAlertSettings.mockRejectedValue(
      Object.assign(new Error('Access denied'), { response: { status: 403 } })
    );
    renderPage();
    await screen.findByText('noc');

    fireEvent.click(screen.getByRole('button', { name: 'Delete webhook' }));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(
      within(dialog).getByRole('button', { name: 'Delete Webhook' })
    );

    await waitFor(() =>
      expect(showError).toHaveBeenCalledWith(
        expect.stringMatching(/^The webhook was not deleted\. \S/)
      )
    );
    expect(screen.getByText('noc')).toBeInTheDocument();
  });
});

describe('#contact-groups fragment after the page loads', () => {
  it('moves focus to the contact groups section once loading ends', async () => {
    window.location.hash = '#contact-groups';
    const { container } = renderPage();

    await waitFor(() =>
      expect(container.querySelector('#contact-groups')).not.toBeNull()
    );
    await waitFor(() =>
      expect(document.activeElement).toBe(
        container.querySelector('#contact-groups')
      )
    );
  });
});
