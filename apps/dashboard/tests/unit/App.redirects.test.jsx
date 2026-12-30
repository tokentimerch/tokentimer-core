import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRoot } from 'react-dom/client';
import { screen, waitFor } from '@testing-library/react';
import { BrowserRouter } from 'react-router';

import App from '../../src/App.jsx';
import {
  readLastWorkspaceId,
  writeLastWorkspaceId,
} from '../../src/utils/lastWorkspacePreference.js';

const { workspaceListMock } = vi.hoisted(() => ({
  workspaceListMock: vi.fn(),
}));

vi.mock('../../src/utils/apiClient', async importOriginal => {
  const actual = await importOriginal();
  return {
    ...actual,
    default: {
      ...actual.default,
      get: vi.fn().mockResolvedValue({ data: {} }),
      post: vi.fn().mockResolvedValue({ data: {} }),
    },
    authAPI: {
      ...actual.authAPI,
      getSession: vi.fn().mockResolvedValue({
        loggedIn: true,
        user: { id: 'user-a', email: 'admin@example.com', isAdmin: true },
      }),
    },
    tokenAPI: {
      ...actual.tokenAPI,
      getTokens: vi.fn().mockResolvedValue({ items: [], total: 0, facets: {} }),
    },
    workspaceAPI: {
      ...actual.workspaceAPI,
      list: workspaceListMock,
      get: vi.fn().mockResolvedValue({ id: 'ws-a', role: 'admin' }),
      getAlertSettings: vi.fn().mockResolvedValue({}),
    },
  };
});

vi.mock('../../src/pages/AlertPreferences', () => ({
  default: () => <h1>Workspace preferences</h1>,
}));

vi.mock('../../src/pages/ControlCenter', () => ({
  default: () => <h1>Control Center</h1>,
}));

const WORKSPACES = {
  items: [
    { id: 'ws-a', name: 'Alpha', role: 'admin' },
    { id: 'ws-b', name: 'Beta', role: 'admin' },
  ],
};

const currentAddress = () =>
  `${window.location.pathname}${window.location.search}${window.location.hash}`;

// Rendered outside act(): act() would finish the redirect before the workspace
// list answers, which never happens in a browser and hides the blank page.
describe.each([
  ['/alert-preferences', '/workspace-preferences', 'Workspace preferences'],
  ['/usage', '/control-center', 'Control Center'],
])('old address %s', (oldPath, newPath, heading) => {
  let container;
  let root;

  const open = address => {
    window.history.replaceState(null, '', address);
    root.render(
      <BrowserRouter>
        <App />
      </BrowserRouter>
    );
  };

  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', false);
    vi.stubGlobal('matchMedia', query => ({
      matches: false,
      media: query,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    }));
    localStorage.clear();
    writeLastWorkspaceId('user-a', 'ws-a');
    workspaceListMock.mockReset();
    workspaceListMock.mockResolvedValue(WORKSPACES);
    container = document.body.appendChild(document.createElement('div'));
    root = createRoot(container);
  });

  afterEach(() => {
    root.unmount();
    container.remove();
    window.history.replaceState(null, '', '/');
    vi.unstubAllGlobals();
  });

  it('opens the page when the workspace is added during the redirect', async () => {
    open(oldPath);

    await waitFor(() =>
      expect(currentAddress()).toBe(`${newPath}?workspace=ws-a`)
    );
    expect(
      await screen.findByRole('heading', { name: heading })
    ).toBeInTheDocument();
  });

  it('keeps the workspace and the anchor of the link', async () => {
    const answers = [];
    workspaceListMock.mockImplementation(
      () => new Promise(resolve => answers.push(resolve))
    );
    open(`${oldPath}?workspace=ws-b#details`);

    expect(
      await screen.findByRole('heading', { name: heading })
    ).toBeInTheDocument();
    answers.forEach(answer => answer(WORKSPACES));
    await waitFor(() => expect(readLastWorkspaceId('user-a')).toBe('ws-b'));
    expect(currentAddress()).toBe(`${newPath}?workspace=ws-b#details`);
  });
});
