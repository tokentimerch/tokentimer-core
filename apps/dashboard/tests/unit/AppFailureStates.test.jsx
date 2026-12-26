import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  cleanup,
  configure,
  fireEvent,
  render,
  screen,
} from '@testing-library/react';
import { BrowserRouter } from 'react-router';
import App from '../../src/App.jsx';
import apiClient from '../../src/utils/apiClient';

vi.mock('../../src/utils/logger.js', async importActual => {
  const actual = await importActual();
  const quiet = Object.fromEntries(
    Object.keys(actual.logger).map(level => [level, () => {}])
  );
  return { ...actual, logger: quiet };
});

// The whole application mounts here, lazy pages included.
configure({ asyncUtilTimeout: 15000 });
vi.setConfig({ testTimeout: 60000 });

const WORKSPACE_ID = '7d4f2a16-0f0e-4f0d-9a53-3c1b8e6f2a10';
const REFERENCE = '3f2b1c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
const CERTIFICATE = {
  id: 41,
  name: 'payments-certificate',
  category: 'cert',
  type: 'ssl_cert',
  expiresAt: '2099-01-01',
  workspace_id: WORKSPACE_ID,
};

let listTokens;

const workspace = {
  id: WORKSPACE_ID,
  name: 'Operations',
  role: 'admin',
  plan: 'oss',
};

function answer(config) {
  const url = String(config.url);
  if (url === '/api/session') {
    return {
      loggedIn: true,
      user: {
        id: 1,
        email: 'admin@example.com',
        displayName: 'Admin',
        role: 'admin',
        emailVerified: true,
      },
    };
  }
  if (url === '/api/tokens') return listTokens(config.params);
  if (url === '/api/v1/workspaces') return { items: [workspace], total: 1 };
  if (url === `/api/v1/workspaces/${WORKSPACE_ID}`) return workspace;
  return {};
}

const inventory = items => params => ({
  items:
    params.limit === 1
      ? []
      : items.filter(item => params.category?.includes(item.category)),
  total: items.length,
  facets: { category: [], section: [] },
});

const unavailable = () => {
  throw Object.assign(new Error('Request failed with status code 500'), {
    response: {
      status: 500,
      data: { error: 'Failed to fetch tokens' },
      headers: { 'x-request-id': REFERENCE },
    },
  });
};

function openDashboard() {
  window.history.replaceState(null, '', `/dashboard?workspace=${WORKSPACE_ID}`);
  return render(
    <BrowserRouter>
      <App />
    </BrowserRouter>
  );
}

describe('dashboard failure states', () => {
  const { adapter } = apiClient.defaults;

  beforeEach(() => {
    window.matchMedia = query => ({
      matches: false,
      media: query,
      addEventListener() {},
      removeEventListener() {},
      addListener() {},
      removeListener() {},
    });
    apiClient.defaults.adapter = async config => ({
      data: answer(config),
      status: 200,
      headers: {},
      config,
    });
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    apiClient.defaults.adapter = adapter;
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it('keeps a failed inventory load visible until a retry succeeds', async () => {
    listTokens = unavailable;
    openDashboard();

    expect(
      await screen.findByText('Assets could not be loaded')
    ).toBeInTheDocument();
    expect(
      screen.getByText(`Failed to fetch tokens Reference: ${REFERENCE}`)
    ).toBeInTheDocument();
    expect(screen.queryByText('No assets yet')).not.toBeInTheDocument();

    listTokens = inventory([CERTIFICATE]);
    fireEvent.click(await screen.findByRole('button', { name: 'Try again' }));

    expect(
      (await screen.findAllByText('payments-certificate')).length
    ).toBeGreaterThan(0);
    expect(
      screen.queryByText(/assets could not be loaded/i)
    ).not.toBeInTheDocument();
  });

  it('reports a category that failed next to the assets that loaded', async () => {
    listTokens = params =>
      params.category?.includes('license')
        ? unavailable()
        : inventory([CERTIFICATE])(params);
    openDashboard();

    expect(
      await screen.findByText('Some assets could not be loaded')
    ).toBeInTheDocument();
    expect(
      (await screen.findAllByText('payments-certificate')).length
    ).toBeGreaterThan(0);
  });

  it('keeps the first-asset message for an inventory that is really empty', async () => {
    listTokens = inventory([]);
    openDashboard();

    expect(await screen.findByText('No assets yet')).toBeInTheDocument();
    expect(
      screen.queryByText(/assets could not be loaded/i)
    ).not.toBeInTheDocument();
  });

  it('keeps the application on screen when browser storage is refused', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('The operation is insecure.', 'SecurityError');
    });
    listTokens = inventory([]);
    openDashboard();

    expect(await screen.findByText('No assets yet')).toBeInTheDocument();
    fireEvent.click(await screen.findByLabelText('Audit'));
    expect(
      await screen.findByText('No audit events found.')
    ).toBeInTheDocument();
  });
});
