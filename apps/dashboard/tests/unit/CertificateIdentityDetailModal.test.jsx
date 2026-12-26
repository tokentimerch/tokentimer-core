import { ChakraProvider } from '@chakra-ui/react';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import CertificateIdentityDetailModal from '../../src/components/certops/CertificateIdentityDetailModal.jsx';

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: () => false,
}));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'workspace-1' }),
}));

const {
  getCertificateMock,
  getIdentityMock,
  getManagedMock,
  listProfilesMock,
  getTokenMock,
  getAlertSettingsMock,
  getContactsMock,
  detailsModalMock,
  stopMock,
  readdMock,
  windowsMock,
  toggleWindowsMock,
  replaceMock,
} = vi.hoisted(() => ({
  getCertificateMock: vi.fn(),
  getIdentityMock: vi.fn(),
  getManagedMock: vi.fn(),
  listProfilesMock: vi.fn(),
  getTokenMock: vi.fn(),
  getAlertSettingsMock: vi.fn(),
  getContactsMock: vi.fn(),
  detailsModalMock: vi.fn(),
  stopMock: vi.fn(),
  readdMock: vi.fn(),
  windowsMock: vi.fn(),
  toggleWindowsMock: vi.fn(),
  replaceMock: vi.fn(),
}));

vi.mock('../../src/components/certops/certopsApi.js', () => ({
  getCertificate: getCertificateMock,
  getCertificateIdentity: getIdentityMock,
  getManagedCertificatesForToken: getManagedMock,
  listCertOpsRenewalProfiles: listProfilesMock,
  readdManagingSource: readdMock,
  stopManagingSource: stopMock,
  getWindowsRenewal: windowsMock,
  setWindowsIisConsumer: toggleWindowsMock,
  replaceManagingSource: replaceMock,
}));

vi.mock('../../src/utils/apiClient', () => ({
  default: { get: getContactsMock },
  tokenAPI: { getToken: getTokenMock },
  workspaceAPI: { getAlertSettings: getAlertSettingsMock },
}));

vi.mock('../../src/components/certops/CertificateDetailsModal.jsx', () => ({
  default: props => {
    detailsModalMock(props);
    return (
      <div data-testid='unified-certificate-detail'>
        <span>{props.token.name}</span>
        {props.identityPanel}
      </div>
    );
  },
}));

vi.mock('../../src/components/certops/IisReassociation.jsx', () => ({
  default: ({ sourceId }) => <div>Reassociate {sourceId}</div>,
}));

beforeEach(() => {
  getCertificateMock.mockReset().mockResolvedValue({ certificate: null });
  windowsMock.mockReset();
  windowsMock.mockResolvedValue({ groups: [] });
  toggleWindowsMock.mockReset().mockResolvedValue({});
  replaceMock.mockReset().mockResolvedValue({});
  getIdentityMock.mockReset();
  getManagedMock.mockReset();
  getManagedMock.mockResolvedValue([]);
  listProfilesMock.mockReset();
  getTokenMock.mockReset();
  getAlertSettingsMock.mockReset();
  getContactsMock.mockReset();
  detailsModalMock.mockReset();
  stopMock.mockReset();
  readdMock.mockReset();
  listProfilesMock.mockResolvedValue([]);
  getAlertSettingsMock.mockResolvedValue({ contact_groups: [] });
  getContactsMock.mockResolvedValue({ data: { items: [] } });
});

it('allows an operator to opt a qualified binding into Store renewal', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    sources: [],
    locations: [],
  };
  const group = {
    periodId: 'period',
    managedCertificateId: 'store',
    host: 'server',
    store: 'LocalMachine\\My',
    bindings: [
      {
        targetId: 'target',
        site: 'Site',
        port: 443,
        canEnable: true,
        automaticUpdate: false,
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  windowsMock.mockResolvedValueOnce({ groups: [group] }).mockResolvedValue({
    groups: [
      {
        ...group,
        bindings: [{ ...group.bindings[0], automaticUpdate: true }],
      },
    ],
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  await waitFor(() => expect(windowsMock).toHaveBeenCalled());
  const checkbox = await screen.findByRole('checkbox', {
    name: /Automatically update Site:443/,
  });
  fireEvent.click(checkbox);
  await waitFor(() =>
    expect(toggleWindowsMock).toHaveBeenCalledWith(
      'ws',
      'period',
      'target',
      true
    )
  );
  await waitFor(() => expect(checkbox).toBeChecked());
});

it('passes the agent revocation context to the detail view without repeating it in registrations', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    source: 'agent_windows',
    sources: [],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage={false}
      />
    </ChakraProvider>
  );
  await waitFor(() =>
    expect(
      detailsModalMock.mock.lastCall[0].certOps.certificate.revocationObservable
    ).toBe(true)
  );
  expect(screen.queryByText('Revocation not checked')).not.toBeInTheDocument();
});

it('loads the new revocation status on request without closing the window', async () => {
  const identity = verdict => ({
    identityId: 'identity-1',
    commonName: 'example.test',
    sources: [],
    locations: [],
    observedRevocation: { verdict },
  });
  const onClose = vi.fn();
  const onChanged = vi.fn();
  const shown = () => detailsModalMock.mock.lastCall[0].certOps;
  const verdict = () => shown().certificate.observedRevocation.verdict;
  getIdentityMock.mockResolvedValue(identity('disabled'));
  const view = certificate => (
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={certificate}
        isOpen
        canManage={false}
        onClose={onClose}
        onChanged={onChanged}
      />
    </ChakraProvider>
  );
  const { rerender } = render(view(identity('disabled')));
  await waitFor(() => expect(getIdentityMock).toHaveBeenCalledTimes(1));
  getIdentityMock.mockResolvedValue(identity('unknown'));
  await act(() => shown().refresh());
  expect(verdict()).toBe('unknown');
  expect(onChanged).toHaveBeenCalledTimes(1);

  getIdentityMock.mockRejectedValue(new Error('offline'));
  await act(() => shown().refresh());
  expect(verdict()).toBe('unknown');

  rerender(view({ ...identity('disabled'), id: 'c1', identityId: null }));
  await waitFor(() => expect(verdict()).toBe('disabled'));
  expect(shown().refresh).toBeUndefined();
  expect(onClose).not.toHaveBeenCalled();
});

it('does not request Windows renewal details for a reader', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    sources: [],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage={false}
      />
    </ChakraProvider>
  );
  await waitFor(() => expect(getIdentityMock).toHaveBeenCalled());
  expect(windowsMock).not.toHaveBeenCalled();
});

it('prevents assigning a renewal profile to IIS when ownership cannot be loaded', async () => {
  const identity = {
    identityId: 'id',
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'iis',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443',
        currentIdentityId: 'id',
        startedAt: '2026-01-01',
        periodEndedAt: '2026-02-01',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  windowsMock.mockRejectedValue(new Error('unavailable'));
  listProfilesMock.mockResolvedValue([{ id: 'profile', name: 'IIS profile' }]);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  expect(
    await screen.findByText(/Windows renewal settings could not be loaded/)
  ).toBeInTheDocument();
  expect(
    await screen.findByText(/IIS renewal ownership cannot be confirmed/)
  ).toBeInTheDocument();
  expect(screen.getByRole('option', { name: 'IIS profile' })).toBeDisabled();
});

it('keeps IIS renewal unresolved if the Store owner profile cannot be read', async () => {
  const identity = {
    identityId: 'id',
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'iis',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443',
        currentIdentityId: 'id',
        startedAt: '2026-01-01',
        periodEndedAt: '2026-02-01',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  listProfilesMock.mockRejectedValue(new Error('unavailable'));
  windowsMock.mockResolvedValue({
    groups: [
      {
        periodId: 'store-period',
        profileId: 'unreadable',
        host: 'host',
        store: 'LocalMachine\\My',
        bindings: [
          {
            targetId: 'target',
            managedCertificateId: 'iis',
            site: 'Site',
            port: 443,
            relationship: 'observed',
          },
        ],
      },
    ],
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('IIS bindings')).toBeInTheDocument();
  expect(
    screen.getByText(/IIS renewal ownership cannot be confirmed/)
  ).toBeInTheDocument();
});

it('selects the Store owner and hides a confirmed dependent binding from renewal choices', async () => {
  listProfilesMock.mockResolvedValue([
    {
      id: 'profile',
      renewalProfile: { target: { type: 'windows-cert-store' } },
    },
  ]);
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'store',
        periodId: 'store-period',
        source: 'agent_windows',
        sourceRef: 'agent/host/windows_store/LocalMachine/My/example.test',
        currentIdentityId: 'identity-1',
      },
      {
        managedCertificateId: 'iis',
        periodId: 'iis-period',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443',
        currentIdentityId: 'identity-1',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockResolvedValue({ id: 'store' });
  windowsMock.mockResolvedValue({
    groups: [
      {
        periodId: 'store-period',
        managedCertificateId: 'store',
        profileId: 'profile',
        host: 'host',
        store: 'LocalMachine\\My',
        bindings: [
          {
            targetId: 'target',
            managedCertificateId: 'iis',
            site: 'Site',
            port: 443,
            relationship: 'observed',
            automaticUpdate: false,
          },
        ],
      },
    ],
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('IIS bindings')).toBeInTheDocument();
  const select = screen.getByRole('combobox', {
    name: 'Management registration to inspect',
  });
  expect(select).toHaveValue('store');
  expect(
    within(select).queryByRole('option', { name: /IIS binding/ })
  ).not.toBeInTheDocument();
  expect(
    screen.getByText('Advanced registrations and history')
  ).toBeInTheDocument();
});

it('labels the current Windows store and hides a stopped registration until requested', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    locations: [
      {
        id: 'location',
        source: 'agent_windows',
        targetHostname: 'gpo-pilot',
        locationKind: 'windows_store',
        deploymentReference: 'winstore://LocalMachine/My',
        presenceState: 'confirmed_present',
      },
    ],
    sources: [
      {
        managedCertificateId: 'store-v2',
        periodId: 'current',
        source: 'agent_windows',
        sourceRef: `agent/host-sha256-${'a'.repeat(64)}/windows_store_v2/LocalMachine/My/sha256-${'b'.repeat(64)}`,
        targetHostname: 'gpo-pilot',
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
      {
        managedCertificateId: 'old',
        periodId: 'stopped',
        source: 'agent_windows',
        sourceRef: 'agent/host/windows_store/LocalMachine/My/example.test',
        currentIdentityId: 'identity-1',
        startedAt: '2026-10-01',
        periodEndedAt: '2026-10-02',
        endedReason: 'stopped_by_operator',
      },
      {
        managedCertificateId: 'iis',
        periodId: 'binding',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:444',
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  const table = await screen.findByRole('table', {
    name: 'Certificate management',
  });
  expect(
    within(screen.getByRole('table', { name: 'Observed locations' })).getByText(
      'gpo-pilot'
    )
  ).toBeInTheDocument();
  const storeRow = within(table)
    .getByText('Windows store copy · LocalMachine/My')
    .closest('tr');
  expect(within(storeRow).getByText('gpo-pilot')).toBeInTheDocument();
  const iisRow = within(table)
    .getByText('IIS binding · Site:444')
    .closest('tr');
  expect(within(iisRow).getByText('host')).toBeInTheDocument();
  expect(within(table).queryByText('Stopped')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('checkbox', { name: 'Show ended periods' }));
  expect(within(table).queryByText('Stopped')).not.toBeInTheDocument();
  fireEvent.click(
    screen.getByRole('checkbox', { name: 'Show stopped registrations' })
  );
  expect(within(table).getByText('Stopped')).toBeInTheDocument();
  expect(
    within(table).getByRole('button', { name: 'Start managing again' })
  ).toBeInTheDocument();
});

it('keeps reassociation visible when an IIS binding hides the legacy store selector', async () => {
  const identity = {
    identityId: 'identity-1',
    fingerprintSha256: 'a'.repeat(64),
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'legacy',
        periodId: 'old',
        source: 'agent_windows',
        sourceRef: 'agent/host/windows_store/LocalMachine/My/example.test',
        currentIdentityId: 'identity-1',
        renewalProfileId: 'profile',
      },
      {
        managedCertificateId: 'binding-444',
        periodId: 'new',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:444',
        currentIdentityId: 'identity-1',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockImplementation(async (_, id) => ({
    id,
    fingerprintSha256: 'a'.repeat(64),
  }));
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('Reassociate legacy')).toBeInTheDocument();
});

it('does not offer reassociation for a legacy IIS site and port registration', async () => {
  const identity = {
    identityId: 'identity-1',
    fingerprintSha256: 'a'.repeat(64),
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'legacy-iis',
        periodId: 'old',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443',
        currentIdentityId: 'identity-1',
        renewalProfileId: 'profile',
      },
      {
        managedCertificateId: 'explicit',
        periodId: 'new',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443@192.0.2.10',
        currentIdentityId: 'identity-1',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockImplementation(async (_, id) => ({
    id,
    fingerprintSha256: 'a'.repeat(64),
  }));
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  await waitFor(() => expect(getIdentityMock).toHaveBeenCalled());
  await screen.findAllByText(/Site:443/);
  expect(screen.queryByText(/^Reassociate /)).not.toBeInTheDocument();
});

it('shows registration details and flags an existing dependent IIS profile', async () => {
  const identity = {
    identityId: 'identity-1',
    fingerprintSha256: 'a'.repeat(64),
    commonName: 'example.test',
    sources: [
      {
        managedCertificateId: 'store',
        periodId: 'store-period',
        source: 'agent_windows',
        sourceRef: 'agent/host/windows_store/LocalMachine/My/example.test',
        currentIdentityId: 'identity-1',
      },
      {
        managedCertificateId: 'iis',
        periodId: 'iis-period',
        source: 'agent_windows',
        sourceRef: 'agent/host/iis_binding/Site:443',
        currentIdentityId: 'identity-1',
        renewalProfileId: 'profile',
      },
    ],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  windowsMock.mockResolvedValue({
    groups: [
      {
        periodId: 'store-period',
        managedCertificateId: 'store',
        host: 'host',
        store: 'LocalMachine\\My',
        bindings: [
          {
            targetId: 'target',
            managedCertificateId: 'iis',
            site: 'Site',
            port: 443,
            deployment: 'conflict',
            relationship: 'observed',
          },
        ],
      },
    ],
  });
  getCertificateMock.mockImplementation(async (_, id) => ({
    id,
    fingerprintSha256: 'a'.repeat(64),
  }));
  listProfilesMock.mockResolvedValue([{ id: 'profile', name: 'IIS profile' }]);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  expect(
    await screen.findByText(/Detach the IIS renewal profile or stop managing/)
  ).toBeInTheDocument();
  expect(
    screen.getByRole('checkbox', { name: /Automatically update Site:443/ })
  ).toBeDisabled();
  expect(
    screen.queryByText('Keep renewal on IIS only')
  ).not.toBeInTheDocument();
});

it('ignores a management refresh that completes after changing the open certificate', async () => {
  const first = {
    id: 'identity-a',
    identityId: 'identity-a',
    commonName: 'first.example.test',
    lifecycleStatus: 'active',
    sources: [
      {
        periodId: 'period-a',
        managedCertificateId: 'cert-a',
        source: 'api',
        startedAt: '2026-11-01T00:00:00Z',
        currentIdentityId: 'identity-a',
      },
    ],
  };
  const next = {
    id: 'identity-b',
    identityId: 'identity-b',
    commonName: 'second.example.test',
    lifecycleStatus: 'active',
    sources: [],
  };
  let finishRefresh;
  getIdentityMock
    .mockResolvedValueOnce(first)
    .mockReturnValueOnce(
      new Promise(resolve => {
        finishRefresh = resolve;
      })
    )
    .mockResolvedValue(next);
  stopMock.mockResolvedValue({ runningJobs: 0 });
  const onChanged = vi.fn();
  const renderModal = (workspaceId, certificate) => (
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId={workspaceId}
        certificate={certificate}
        isOpen
        canManage
        onClose={vi.fn()}
        onChanged={onChanged}
      />
    </ChakraProvider>
  );
  const { rerender } = render(renderModal('workspace-a', first));
  fireEvent.click(await screen.findByRole('button', { name: 'Stop managing' }));
  await waitFor(() =>
    expect(getIdentityMock).toHaveBeenNthCalledWith(
      2,
      'workspace-a',
      'identity-a'
    )
  );

  rerender(renderModal('workspace-b', next));
  await screen.findByText('second.example.test');
  await act(async () => finishRefresh(first));

  expect(onChanged).not.toHaveBeenCalled();
  expect(screen.getByText('second.example.test')).toBeInTheDocument();
  expect(screen.queryByText('first.example.test')).not.toBeInTheDocument();
});

it('shows one linked token together with all certificate sources and locations', async () => {
  const identity = {
    identityId: 'identity-1',
    tokenId: 7,
    tokenSnapshot: {
      name: 'Shared token asset',
      category: 'cert',
      type: 'ssl_cert',
    },
    certificateSnapshot: {
      fingerprintSha256: 'a'.repeat(64),
      notBefore: '2026-10-02T00:00:00Z',
    },
    commonName: 'shared.example.test',
    fingerprintSha256: 'a'.repeat(64),
    lifecycleStatus: 'active',
    status: 'discovered',
    locationCount: 3,
    sourceCount: 2,
    activeSourceCount: 2,
    locations: [
      {
        id: 'loc-1',
        sourceRef: 'file:///a.pem',
        presenceState: 'confirmed_present',
      },
      {
        id: 'loc-2',
        sourceRef: 'file:///b.pem',
        presenceState: 'confirmed_present',
      },
      {
        id: 'loc-tls',
        source: 'endpoint_monitor',
        locationKind: 'tls_endpoint',
        sourceRef: 'https://shared.example.test:443',
        evidenceKind: 'service_binding',
        capturedAt: '2026-10-02T12:00:00Z',
        presenceState: 'unknown',
      },
    ],
    sources: [
      {
        periodId: 'period-1',
        managedCertificateId: 'cert-1',
        source: 'api',
        startedAt: '2026-01-01T00:00:00Z',
        currentIdentityId: 'identity-1',
      },
      {
        periodId: 'period-2',
        managedCertificateId: 'cert-2',
        source: 'agent_filesystem',
        startedAt: '2026-02-01T00:00:00Z',
        currentIdentityId: 'identity-1',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  getManagedMock.mockResolvedValue([
    {
      id: 'cert-1',
      fingerprintSha256: 'a'.repeat(64),
      notBefore: '2026-10-02T00:00:00Z',
      keyMode: 'external-unknown',
      renewal: { state: 'not-eligible' },
    },
    {
      id: 'rotated',
      fingerprintSha256: 'b'.repeat(64),
      notBefore: '2026-11-01T00:00:00Z',
      renewal: { state: 'auto' },
    },
  ]);
  getTokenMock.mockResolvedValue({
    id: 7,
    name: 'Shared token asset',
    category: 'cert',
    type: 'ssl_cert',
  });

  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );

  expect(await screen.findByText('Shared token asset')).toBeInTheDocument();
  expect(screen.getByText('file:///a.pem')).toBeInTheDocument();
  expect(screen.getByText('file:///b.pem')).toBeInTheDocument();
  const locations = screen.getByRole('table', { name: 'Observed locations' });
  expect(
    within(locations).getByRole('columnheader', { name: 'Last observed' })
  ).toBeInTheDocument();
  expect(within(locations).getAllByRole('row')).toHaveLength(4);
  expect(within(locations).getByText('TLS endpoint')).toBeInTheDocument();
  expect(within(locations).getByText('Service use')).toBeInTheDocument();
  expect(
    within(
      within(locations)
        .getByText('https://shared.example.test:443')
        .closest('tr')
    ).getByText('Needs verification')
  ).toBeInTheDocument();
  const sources = screen.getByRole('table', { name: 'Certificate management' });
  expect(
    within(sources).getByRole('columnheader', { name: 'Management period' })
  ).toBeInTheDocument();
  expect(within(sources).getAllByRole('row')).toHaveLength(3);
  expect(
    screen.getByRole('heading', { name: 'Certificate management' })
  ).toBeInTheDocument();
  expect(
    screen.queryByRole('button', { name: 'View token details' })
  ).not.toBeInTheDocument();
  expect(detailsModalMock.mock.lastCall[0].managedCertificateId).toBeNull();
  const managementSection = screen
    .getByRole('heading', { name: 'Certificate management' })
    .closest('section');
  const registrationSelect = screen.getByRole('combobox', {
    name: 'Management registration to inspect',
  });
  expect(managementSection).toContainElement(registrationSelect);
  expect(
    within(managementSection).getByText('Management registration')
  ).toBeInTheDocument();
  expect(
    within(managementSection).getByText(/Picks which registration/)
  ).toBeInTheDocument();
  expect(
    within(managementSection).getByText(
      'Select a registration to see its jobs, deployment and renewal profile.'
    )
  ).toBeInTheDocument();
  fireEvent.change(
    screen.getByRole('combobox', {
      name: 'Management registration to inspect',
    }),
    { target: { value: 'cert-1' } }
  );
  expect(
    screen.queryByText(/Select a registration to see its jobs/)
  ).not.toBeInTheDocument();
  await waitFor(() =>
    expect(detailsModalMock.mock.lastCall[0].certOps.certificate.keyMode).toBe(
      'external-unknown'
    )
  );
  expect(detailsModalMock).toHaveBeenLastCalledWith(
    expect.objectContaining({
      managedCertificateId: 'cert-1',
      identityId: 'identity-1',
      token: expect.objectContaining({ id: 7 }),
      titleOverride: 'shared.example.test',
      certOps: expect.objectContaining({
        certificate: expect.objectContaining({
          id: 'cert-1',
          fingerprintSha256: 'a'.repeat(64),
          notBefore: '2026-10-02T00:00:00Z',
          keyMode: 'external-unknown',
          renewal: { state: 'not-eligible' },
        }),
      }),
    })
  );
  expect(getTokenMock).not.toHaveBeenCalled();
});

it('keeps stopped certificate notes and validity as read-only details without a live token', async () => {
  const identity = {
    identityId: 'identity-a',
    tokenId: null,
    managed: false,
    keyMode: null,
    profileId: null,
    renewal: { state: 'not-eligible' },
    fingerprintSha256: 'a'.repeat(64),
    commonName: 'old.example.test',
    tokenSnapshot: {
      name: 'Certificate A',
      notes: 'Retained A notes',
      expiresAt: '2027-01-01',
    },
    certificateSnapshot: {
      fingerprintSha256: 'a'.repeat(64),
      notBefore: '2026-01-01',
      serialNumber: 'AA',
    },
    sources: [],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        canManage
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('Certificate A')).toBeInTheDocument();
  expect(detailsModalMock).toHaveBeenLastCalledWith(
    expect.objectContaining({
      isViewer: true,
      // Token fields are read-only, but the role still allows revocation setup.
      canManageRevocation: true,
      token: expect.objectContaining({ notes: 'Retained A notes' }),
      certOps: expect.objectContaining({
        certificate: expect.objectContaining({
          serialNumber: 'AA',
          notBefore: '2026-01-01',
          keyMode: null,
          profileId: null,
          renewal: { state: 'not-eligible' },
        }),
      }),
    })
  );
  expect(getTokenMock).not.toHaveBeenCalled();
  expect(getManagedMock).not.toHaveBeenCalled();
});

it('keeps current renewal and key locality for a rotated read-only identity without hydrating its old token', async () => {
  const identity = {
    identityId: 'identity-b',
    tokenId: null,
    tokenSnapshot: null,
    managed: true,
    keyMode: 'agent-local',
    profileId: null,
    source: 'agent_filesystem',
    renewal: { state: 'not-configured' },
    renewalPathState: 'unavailable',
    commonName: 'replacement.example.test',
    fingerprintSha256: 'b'.repeat(64),
    status: 'discovered',
    lifecycleStatus: 'active',
    certificateSnapshot: {
      fingerprintSha256: 'b'.repeat(64),
      notBefore: '2026-10-02',
      notAfter: '2027-01-01',
      serialNumber: 'BB',
    },
    sources: [
      {
        periodId: 'period-b',
        managedCertificateId: 'rotated-source',
        currentIdentityId: 'identity-b',
        source: 'agent_filesystem',
        startedAt: '2026-10-02',
      },
    ],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  getTokenMock.mockResolvedValue({
    name: 'Old certificate A',
    notes: 'A notes',
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        canManage
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  expect(
    await screen.findByText('replacement.example.test')
  ).toBeInTheDocument();
  await waitFor(() =>
    expect(detailsModalMock).toHaveBeenLastCalledWith(
      expect.objectContaining({
        isViewer: true,
        certOps: expect.objectContaining({
          certificate: expect.objectContaining({
            fingerprintSha256: 'b'.repeat(64),
            serialNumber: 'BB',
            notBefore: '2026-10-02',
            keyMode: 'agent-local',
            profileId: null,
            renewal: { state: 'not-configured' },
            renewalPathState: 'unavailable',
          }),
        }),
      })
    )
  );
  expect(getTokenMock).not.toHaveBeenCalled();
  expect(getManagedMock).not.toHaveBeenCalled();
  expect(screen.queryByText('Old certificate A')).not.toBeInTheDocument();
});

it('never overwrites A public details with a mutable token or enrichment that rotated to B', async () => {
  const identity = {
    identityId: 'identity-a',
    tokenId: 7,
    fingerprintSha256: 'a'.repeat(64),
    tokenSnapshot: { name: 'Certificate A', notes: 'Retained A notes' },
    certificateSnapshot: {
      fingerprintSha256: 'a'.repeat(64),
      serialNumber: 'AA',
      notBefore: '2026-01-01',
    },
    sources: [],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  getTokenMock.mockResolvedValue({
    id: 7,
    name: 'Certificate B',
    notes: 'B notes',
  });
  getManagedMock.mockResolvedValue([
    {
      fingerprintSha256: 'b'.repeat(64),
      serialNumber: 'BB',
      notBefore: '2027-01-01',
    },
  ]);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        canManage
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('Certificate A')).toBeInTheDocument();
  await waitFor(() => expect(getManagedMock).toHaveBeenCalled());
  expect(detailsModalMock).toHaveBeenLastCalledWith(
    expect.objectContaining({
      token: expect.objectContaining({
        name: 'Certificate A',
        notes: 'Retained A notes',
      }),
      certOps: expect.objectContaining({
        certificate: expect.objectContaining({
          fingerprintSha256: 'a'.repeat(64),
          serialNumber: 'AA',
        }),
      }),
    })
  );
  expect(getTokenMock).not.toHaveBeenCalled();
  expect(screen.queryByText('Certificate B')).not.toBeInTheDocument();
});

it('keeps one registration visible after stop/restart and reveals ended periods on request', async () => {
  const source = {
    periodId: 'current',
    managedCertificateId: 'cert-1',
    source: 'manual',
    sourceRef: 'manual://shared',
    startedAt: '2026-10-01T00:00:00Z',
    currentIdentityId: 'identity-1',
  };
  let identity = {
    identityId: 'identity-1',
    commonName: 'shared.example.test',
    fingerprintSha256: 'a'.repeat(64),
    locations: [],
    sources: [source],
  };
  getIdentityMock.mockImplementation(async () => identity);
  stopMock.mockImplementation(async () => {
    identity = {
      ...identity,
      sources: [
        {
          ...source,
          periodEndedAt: '2026-10-02T00:00:00Z',
          endedReason: 'stopped_by_operator',
        },
      ],
    };
    return { runningJobs: 0 };
  });
  readdMock.mockImplementation(async () => {
    identity = {
      ...identity,
      sources: [
        { ...source, periodId: 'restarted', startedAt: '2026-10-02T01:00:00Z' },
        ...identity.sources,
      ],
    };
    return {};
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  fireEvent.click(await screen.findByRole('button', { name: 'Stop managing' }));
  const restart = await screen.findByRole('button', {
    name: 'Start managing again',
  });
  expect(stopMock).toHaveBeenCalledWith('workspace-1', 'current');
  expect(screen.getByText('Stopped')).toBeInTheDocument();
  fireEvent.click(restart);
  await waitFor(() =>
    expect(readdMock).toHaveBeenCalledWith('workspace-1', 'cert-1', {
      renewalProfileId: null,
      automationEnabled: false,
    })
  );
  await screen.findByRole('button', { name: 'Stop managing' });
  const table = screen.getByRole('table', { name: 'Certificate management' });
  expect(within(table).getAllByRole('row')).toHaveLength(2);
  expect(screen.queryByText('Ended')).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole('checkbox', { name: 'Show ended periods' }));
  expect(within(table).getAllByRole('row')).toHaveLength(3);
  expect(screen.getByText('Ended')).toBeInTheDocument();
  expect(
    screen.queryByRole('button', { name: 'Start managing again' })
  ).not.toBeInTheDocument();
});

it('does not offer to restart deleted endpoints or a registration now associated with a different certificate', async () => {
  const identity = {
    identityId: 'identity-1',
    sources: [
      {
        periodId: 'deleted',
        managedCertificateId: 'cert-1',
        periodEndedAt: '2026-10-01',
        startedAt: '2026-09-01',
        currentIdentityId: 'identity-1',
        endedReason: 'endpoint_monitor_deleted',
      },
      {
        periodId: 'rotated',
        managedCertificateId: 'cert-2',
        periodEndedAt: '2026-10-01',
        startedAt: '2026-09-01',
        currentIdentityId: 'identity-2',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  fireEvent.click(
    await screen.findByRole('checkbox', { name: 'Show ended periods' })
  );
  expect(
    screen.queryByRole('button', { name: 'Start managing again' })
  ).not.toBeInTheDocument();
  expect(screen.getAllByText('Ended')).toHaveLength(2);
});

it('keeps restart renewal choices independent for each registration', async () => {
  const identity = {
    identityId: 'identity-1',
    sources: ['one', 'two'].map(id => ({
      periodId: `period-${id}`,
      managedCertificateId: `cert-${id}`,
      source: 'manual',
      sourceRef: `manual://${id}`,
      startedAt: '2026-09-01',
      periodEndedAt: '2026-10-01',
      currentIdentityId: 'identity-1',
    })),
  };
  getIdentityMock.mockResolvedValue(identity);
  listProfilesMock.mockResolvedValue([
    { id: 'profile-1', name: 'Automatic renewal' },
  ]);
  readdMock.mockResolvedValue({});
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
        canManage
      />
    </ChakraProvider>
  );
  await screen.findAllByRole('option', { name: 'Automatic renewal' });
  fireEvent.change(
    screen.getByRole('combobox', { name: 'Renewal settings for manual://one' }),
    { target: { value: 'profile-1' } }
  );
  const rowTwo = screen.getByText('manual://two').closest('tr');
  fireEvent.click(
    within(rowTwo).getByRole('button', { name: 'Start managing again' })
  );
  await waitFor(() =>
    expect(readdMock).toHaveBeenCalledWith('workspace-1', 'cert-two', {
      renewalProfileId: null,
      automationEnabled: false,
    })
  );
});

it('shows the previous HTTP.sys classification only in location history', async () => {
  const identity = {
    identityId: 'identity-ipv6',
    locationCount: 2,
    sources: [],
    locations: [
      {
        id: 'iis',
        locationKind: 'iis_binding',
        deploymentReference: 'iis://Site:18450@[::1]',
        presenceState: 'confirmed_present',
        previousObservationCount: 1,
        previousObservations: [
          {
            id: 'http',
            locationKind: 'http_sys',
            deploymentReference: 'http-sys://[::1]:18450',
            presenceState: 'confirmed_present',
          },
        ],
      },
      {
        id: 'wildcard',
        locationKind: 'iis_binding',
        deploymentReference: 'iis://Site:18450',
        presenceState: 'confirmed_present',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  const table = await screen.findByRole('table', {
    name: 'Observed locations',
  });
  expect(within(table).getAllByRole('row')).toHaveLength(3);
  expect(
    within(table).queryByText('http-sys://[::1]:18450')
  ).not.toBeInTheDocument();
  expect(within(table).getByText('iis://Site:18450')).toBeInTheDocument();
  fireEvent.click(
    screen.getByRole('checkbox', { name: 'Show previous observations' })
  );
  expect(within(table).getAllByRole('row')).toHaveLength(4);
  expect(within(table).getByText('http-sys://[::1]:18450')).toBeInTheDocument();
  expect(within(table).getByText('Previous observation')).toBeInTheDocument();
});

it('keeps previous monitors out of current locations and explains visibility gaps', async () => {
  const identity = {
    identityId: 'identity-1',
    locationCount: 3,
    sources: [],
    locations: [
      {
        id: 'current',
        source: 'endpoint_monitor',
        deploymentReference: 'https://shared:443',
        presenceState: 'confirmed_present',
        previousObservationCount: 2,
        previousObservations: [
          {
            id: 'old-1',
            monitoringEnded: true,
            observationReason: 'monitoring_ended',
            presenceState: 'unknown',
          },
          {
            id: 'old-2',
            monitoringEnded: true,
            observationReason: 'monitoring_ended',
            presenceState: 'unknown',
          },
        ],
      },
      {
        id: 'ended',
        deploymentReference: 'https://removed:443',
        presenceState: 'unknown',
        observationReason: 'monitoring_ended',
      },
      {
        id: 'stale',
        deploymentReference: 'file:///stale.pem',
        presenceState: 'unknown',
        observationReason: 'stale',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  const table = await screen.findByRole('table', {
    name: 'Observed locations',
  });
  expect(within(table).getAllByRole('row')).toHaveLength(4);
  expect(within(table).getAllByText('https://shared:443')).toHaveLength(1);
  expect(within(table).getByText('Monitoring ended')).toBeInTheDocument();
  expect(within(table).getByText('Not checked recently')).toBeInTheDocument();
  expect(
    [...table.querySelectorAll('tbody tr')].map(
      row => row.lastElementChild.textContent
    )
  ).not.toContain('Unknown');
  fireEvent.click(
    screen.getByRole('checkbox', { name: 'Show previous observations' })
  );
  expect(within(table).getAllByRole('row')).toHaveLength(6);
  expect(within(table).getAllByText('Previous observation')).toHaveLength(2);
  expect(within(table).getAllByText('Observed')).toHaveLength(1);
});

it('passes managed certificate id for job history when opened from a job deep link', async () => {
  // Jobs link with ?certificateId=… builds this shape (no identityId, no token).
  const fromJobDeepLink = {
    id: '11111111-1111-4111-8111-111111111111',
    managedCertificateId: '11111111-1111-4111-8111-111111111111',
    fingerprintSha256: 'b'.repeat(64),
    commonName: 'api.example.test',
    status: 'active',
    sources: [
      {
        id: '11111111-1111-4111-8111-111111111111',
        managedCertificateId: '11111111-1111-4111-8111-111111111111',
      },
    ],
  };
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={fromJobDeepLink}
        isOpen
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  expect(await screen.findByText('api.example.test')).toBeInTheDocument();
  await waitFor(() => {
    expect(detailsModalMock).toHaveBeenLastCalledWith(
      expect.objectContaining({
        certOps: expect.objectContaining({
          certificate: expect.objectContaining({
            id: '11111111-1111-4111-8111-111111111111',
          }),
        }),
      })
    );
  });
});

it('loads the explicitly selected registration without requiring a linked token', async () => {
  const identity = {
    identityId: 'no-token-identity',
    tokenId: null,
    fingerprintSha256: 'c'.repeat(64),
    commonName: 'shared-no-token.example',
    certificateSnapshot: { fingerprintSha256: 'c'.repeat(64) },
    sources: [
      {
        managedCertificateId: 'source-a',
        source: 'api',
        currentIdentityId: 'no-token-identity',
      },
      {
        managedCertificateId: 'source-b',
        source: 'agent_filesystem',
        currentIdentityId: 'no-token-identity',
      },
    ],
    locations: [],
  };
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockResolvedValue({
    certificate: {
      id: 'source-b',
      fingerprintSha256: 'c'.repeat(64),
      renewal: { state: 'auto' },
      keyMode: 'vault-managed',
    },
  });
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  fireEvent.change(
    await screen.findByRole('combobox', {
      name: 'Management registration to inspect',
    }),
    { target: { value: 'source-b' } }
  );
  await waitFor(() =>
    expect(getCertificateMock).toHaveBeenCalledWith('workspace-1', 'source-b')
  );
  await waitFor(() =>
    expect(detailsModalMock.mock.lastCall[0].certOps.certificate.keyMode).toBe(
      'vault-managed'
    )
  );
  expect(detailsModalMock.mock.lastCall[0]).toMatchObject({
    managedCertificateId: 'source-b',
    identityId: 'no-token-identity',
    isViewer: true,
  });
  expect(getTokenMock).not.toHaveBeenCalled();
});

const twoRegistrations = sources => ({
  identityId: 'multi-identity',
  tokenId: null,
  fingerprintSha256: 'd'.repeat(64),
  commonName: 'multi.example.test',
  certificateSnapshot: { fingerprintSha256: 'd'.repeat(64) },
  sources: sources.map(([id, ended]) => ({
    managedCertificateId: id,
    source: 'api',
    startedAt: '2026-01-01T00:00:00Z',
    currentIdentityId: 'multi-identity',
    ...(ended ? { periodEndedAt: '2026-03-01T00:00:00Z' } : {}),
  })),
  locations: [],
});

it('preselects the only current registration and distinguishes stopped and ended registrations', async () => {
  const identity = twoRegistrations([
    ['reg-ended', true],
    ['reg-stopped', true],
    ['reg-current', false],
  ]);
  identity.sources[0].endedReason = 'endpoint_monitor_deleted';
  identity.sources[1].source = 'agent_windows';
  identity.sources[1].sourceRef =
    'agent-7/server.example.test/windows_store/LocalMachine/My';
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockImplementation((_workspace, id) =>
    Promise.resolve({
      certificate: { id, fingerprintSha256: 'd'.repeat(64) },
    })
  );
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='workspace-1'
        certificate={identity}
        isOpen
        onClose={vi.fn()}
      />
    </ChakraProvider>
  );
  const select = await screen.findByRole('combobox', {
    name: 'Management registration to inspect',
  });
  expect(select).toHaveValue('reg-current');
  expect(
    within(select).queryByRole('option', {
      name: 'Select a management registration',
    })
  ).not.toBeInTheDocument();
  expect(within(select).getByRole('option', { name: /Current/ })).toHaveValue(
    'reg-current'
  );
  expect(within(select).getByRole('option', { name: /Ended/ })).toHaveValue(
    'reg-ended'
  );
  expect(within(select).getByRole('option', { name: /Stopped/ })).toHaveValue(
    'reg-stopped'
  );
  expect(
    screen.queryByText(/Select a registration to see its jobs/)
  ).not.toBeInTheDocument();
  await waitFor(() =>
    expect(detailsModalMock.mock.lastCall[0].managedCertificateId).toBe(
      'reg-current'
    )
  );
  expect(getCertificateMock).toHaveBeenCalledWith('workspace-1', 'reg-current');
  const management = screen.getByRole('table', {
    name: 'Certificate management',
  });
  const registration = 'Windows certificate store · LocalMachine/My';
  expect(within(management).queryByText(registration)).not.toBeInTheDocument();
  fireEvent.click(
    screen.getByRole('checkbox', { name: 'Show stopped registrations' })
  );
  expect(within(management).getByText(registration)).toBeVisible();
  expect(within(management).getByText('Source reference')).toBeInTheDocument();

  fireEvent.change(select, { target: { value: 'reg-stopped' } });
  await waitFor(() =>
    expect(detailsModalMock.mock.lastCall[0].managedCertificateId).toBe(
      'reg-stopped'
    )
  );
});

it('does not preselect when several registrations are current or none is', async () => {
  for (const sources of [
    [
      ['a', false],
      ['b', false],
    ],
    [
      ['a', true],
      ['b', true],
    ],
  ]) {
    const identity = twoRegistrations(sources);
    getIdentityMock.mockResolvedValue(identity);
    const { unmount } = render(
      <ChakraProvider>
        <CertificateIdentityDetailModal
          workspaceId='workspace-1'
          certificate={identity}
          isOpen
          onClose={vi.fn()}
        />
      </ChakraProvider>
    );
    const select = await screen.findByRole('combobox', {
      name: 'Management registration to inspect',
    });
    expect(select).toHaveValue('');
    expect(
      screen.getByText(/Select a registration to see its jobs/)
    ).toBeInTheDocument();
    expect(detailsModalMock.mock.lastCall[0].managedCertificateId).toBeNull();
    unmount();
  }
});

it.each(['active', 'revoked', 'decommissioned'])(
  'offers explicit re-add only for an active replacement (%s)',
  async lifecycleStatus => {
    getIdentityMock.mockResolvedValue({
      identityId: 'replacement-identity',
      lifecycleStatus,
      fingerprintSha256: 'b'.repeat(64),
      sources: [],
      locations: [],
      restartableSources: [
        {
          managedCertificateId: 'stopped-registration',
          source: 'agent_filesystem',
          sourceRef: 'host/replacement',
        },
      ],
    });
    readdMock.mockResolvedValue({});
    render(
      <ChakraProvider>
        <CertificateIdentityDetailModal
          workspaceId='workspace-1'
          certificate={{ identityId: 'replacement-identity' }}
          isOpen
          onClose={vi.fn()}
          canManage
        />
      </ChakraProvider>
    );
    await screen.findByText('No active period');
    if (lifecycleStatus === 'active') {
      fireEvent.click(
        screen.getByRole('button', { name: 'Start managing again' })
      );
      await waitFor(() =>
        expect(readdMock).toHaveBeenCalledWith(
          'workspace-1',
          'stopped-registration',
          {
            renewalProfileId: null,
            automationEnabled: false,
          }
        )
      );
    } else {
      expect(
        screen.queryByRole('button', { name: 'Start managing again' })
      ).not.toBeInTheDocument();
    }
  }
);

it('does not infer Store ownership from a matching host alone', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'store-v2',
        periodId: 'store-period',
        source: 'agent_windows',
        sourceRef: `agent/host-sha256-${'a'.repeat(64)}/windows_store_v2/LocalMachine/My/sha256-${'b'.repeat(64)}`,
        targetHostname: 'server.example',
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
      {
        managedCertificateId: 'iis',
        periodId: 'iis-period',
        source: 'agent_windows',
        sourceRef: 'agent/server.example/iis_binding/Site:443',
        targetHostname: 'server.example',
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  getCertificateMock.mockResolvedValue(null);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  await screen.findByRole('table', { name: 'Certificate management' });
  expect(
    screen.getByRole('option', { name: /Windows store copy/ })
  ).toBeInTheDocument();
});

it('keeps a v2 store renewal choice when its hostname is unavailable', async () => {
  const identity = {
    identityId: 'identity-1',
    commonName: 'example.test',
    locations: [],
    sources: [
      {
        managedCertificateId: 'store-v2',
        periodId: 'store-period',
        source: 'agent_windows',
        sourceRef: `agent/host-sha256-${'a'.repeat(64)}/windows_store_v2/LocalMachine/My/sha256-${'b'.repeat(64)}`,
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
      {
        managedCertificateId: 'iis',
        periodId: 'iis-period',
        source: 'agent_windows',
        sourceRef: 'agent/server.example/iis_binding/Site:443',
        targetHostname: 'server.example',
        currentIdentityId: 'identity-1',
        startedAt: '2026-11-01',
      },
    ],
  };
  getIdentityMock.mockResolvedValue(identity);
  render(
    <ChakraProvider>
      <CertificateIdentityDetailModal
        workspaceId='ws'
        certificate={identity}
        isOpen
        canManage
      />
    </ChakraProvider>
  );
  await screen.findByRole('table', { name: 'Certificate management' });
  expect(
    screen.getByRole('option', { name: /Windows store copy/ })
  ).toBeInTheDocument();
});

it.each(['focus', 'visibilitychange', 'pageshow', 'timer'])(
  'detects rotation on %s without replacing the inspected identity',
  async event => {
    const identity = {
      identityId: 'snap',
      renewal: { state: 'auto', lastRenewJobStatus: 'pending_approval' },
      commonName: 'example.test',
      fingerprintSha256: 'aaa',
      locations: [],
      sources: [{ managedCertificateId: 'managed', currentIdentityId: 'snap' }],
    };
    getIdentityMock.mockResolvedValue(identity);
    windowsMock.mockResolvedValue({ groups: [] });
    getCertificateMock.mockResolvedValue({
      certificate: {
        id: 'managed',
        fingerprintSha256: 'aaa',
        renewal: { lastRenewJobStatus: 'running' },
      },
    });
    const poll = vi.spyOn(window, 'setInterval');
    const { unmount } = render(
      <ChakraProvider>
        <CertificateIdentityDetailModal
          workspaceId='ws'
          certificate={identity}
          canManage
          isOpen
        />
      </ChakraProvider>
    );
    const latest = () => detailsModalMock.mock.calls.at(-1)[0];
    await waitFor(() =>
      expect(latest().currentRegistration.registration?.fingerprintSha256).toBe(
        'aaa'
      )
    );
    expect(latest().certOps.certificate.renewal.lastRenewJobStatus).toBe(
      'running'
    );
    getCertificateMock.mockResolvedValue({
      certificate: {
        id: 'managed',
        fingerprintSha256: 'bbb',
        renewal: { lastRenewJobStatus: 'succeeded' },
      },
    });
    if (event === 'timer') {
      const tick = poll.mock.calls.find(([, ms]) => ms === 15000)[0];
      act(() => tick());
    } else {
      fireEvent(
        event === 'visibilitychange' ? document : window,
        new Event(event)
      );
    }
    await waitFor(() =>
      expect(latest().currentRegistration.changed).toBe(true)
    );
    expect(latest().currentRegistration.registration.fingerprintSha256).toBe(
      'bbb'
    );
    expect(latest().certOps.certificate.fingerprintSha256).toBe('aaa');
    expect(latest().certOps.certificate.renewal).toMatchObject({
      state: 'auto',
      lastRenewJobStatus: 'succeeded',
    });
    unmount();
    poll.mockRestore();
    const count = getCertificateMock.mock.calls.length;
    fireEvent(document, new Event('visibilitychange'));
    expect(getCertificateMock).toHaveBeenCalledTimes(count);
  }
);
