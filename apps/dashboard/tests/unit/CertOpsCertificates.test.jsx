import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  render,
  screen,
  fireEvent,
  waitFor,
  within,
} from '@testing-library/react';
import { Link, MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import CertOpsCertificates from '../../src/pages/certops/CertOpsCertificates.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  useCertOpsCertificatesMock,
  useCertOpsCanManageMock,
  useCertOpsIsWorkspaceAdminMock,
  retireCertificateMock,
  setUpCertificateRenewalMock,
  detachCertificateRenewalProfileMock,
  retryRenewalSetupIntentMock,
  listCertificatesMock,
  listRenewalProfilesMock,
  getCertificateIdentityMock,
  getCertificateMock,
  listCertOpsRenewalProfilesMock,
  showErrorMock,
  listAgentJobLogMock,
  distributionGetMock,
} = vi.hoisted(() => ({
  useCertOpsCertificatesMock: vi.fn(),
  useCertOpsCanManageMock: vi.fn(),
  useCertOpsIsWorkspaceAdminMock: vi.fn(() => false),
  retireCertificateMock: vi.fn(),
  setUpCertificateRenewalMock: vi.fn(),
  detachCertificateRenewalProfileMock: vi.fn(),
  retryRenewalSetupIntentMock: vi.fn(),
  listCertificatesMock: vi.fn(),
  listRenewalProfilesMock: vi.fn(),
  getCertificateIdentityMock: vi.fn(),
  getCertificateMock: vi.fn(),
  listCertOpsRenewalProfilesMock: vi.fn(),
  showErrorMock: vi.fn(),
  listAgentJobLogMock: vi.fn(),
  distributionGetMock: vi.fn(),
}));

vi.mock('../../src/utils/apiClient', async () => {
  const actual = await vi.importActual('../../src/utils/apiClient');
  return {
    ...actual,
    default: { ...actual.default, get: distributionGetMock },
  };
});

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1', selectWorkspace: vi.fn() }),
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsEnabled: () => true,
  useCertOpsCanManage: useCertOpsCanManageMock,
  useCertOpsIsWorkspaceAdmin: useCertOpsIsWorkspaceAdminMock,
}));

vi.mock('../../src/components/certops/useCertOpsCertificates.js', () => ({
  useCertOpsCertificates: useCertOpsCertificatesMock,
}));

vi.mock('../../src/components/certops/CsrWorkflowPanel.jsx', () => ({
  default: ({ existingCertificateId }) => (
    <div
      data-testid='csr-workflow-panel'
      data-existing-certificate-id={existingCertificateId}
    />
  ),
}));

vi.mock('../../src/components/certops/certopsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsApi.js'
  );
  return {
    ...actual,
    retireCertificate: retireCertificateMock,
    setUpCertificateRenewal: setUpCertificateRenewalMock,
    detachCertificateRenewalProfile: detachCertificateRenewalProfileMock,
    retryRenewalSetupIntent: retryRenewalSetupIntentMock,
    listCertificates: listCertificatesMock,
    getCertificate: getCertificateMock,
    getCertificateIdentity: getCertificateIdentityMock,
    listCertOpsRenewalProfiles: listCertOpsRenewalProfilesMock,
  };
});

vi.mock('../../src/utils/toast.js', () => ({
  showError: showErrorMock,
  showSuccess: vi.fn(),
}));

vi.mock('../../src/components/certops/certopsJobsApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsJobsApi.js'
  );
  return {
    ...actual,
    listAgentJobLog: listAgentJobLogMock,
  };
});

vi.mock('../../src/components/certops/certopsRenewalApi.js', async () => {
  const actual = await vi.importActual(
    '../../src/components/certops/certopsRenewalApi.js'
  );
  return {
    ...actual,
    listRenewalProfiles: listRenewalProfilesMock,
  };
});

function renderPage(initialEntries = ['/']) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter initialEntries={initialEntries}>
          <CertOpsCertificates />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

function certState(overrides = {}) {
  return {
    enabled: true,
    certificates: [],
    pagination: null,
    loading: false,
    error: '',
    refresh: vi.fn(),
    ...overrides,
  };
}

function certificate(overrides = {}) {
  return {
    id: 'cert-11111111-1111-1111-1111-111111111111',
    identityId: '11111111-1111-4111-8111-111111111111',
    fingerprintSha256: 'a'.repeat(64),
    commonName: 'example.test',
    subjectAltNames: [],
    status: 'active',
    lifecycleStatus: ['revoked', 'decommissioned'].includes(overrides.status)
      ? overrides.status
      : 'active',
    source: 'manual',
    notAfter: '2099-01-01T00:00:00.000Z',
    keyMode: null,
    renewal: { state: 'not-configured' },
    ...overrides,
  };
}

beforeEach(() => {
  distributionGetMock.mockReset();
  distributionGetMock.mockResolvedValue({
    data: { groups: [], items: [], configurations: [] },
  });
  useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);
  useCertOpsCertificatesMock.mockReset();
  useCertOpsCanManageMock.mockReset();
  retireCertificateMock.mockReset();
  setUpCertificateRenewalMock.mockReset();
  detachCertificateRenewalProfileMock.mockReset();
  retryRenewalSetupIntentMock.mockReset();
  listCertificatesMock.mockReset();
  listRenewalProfilesMock.mockReset();
  getCertificateIdentityMock.mockReset();
  getCertificateMock.mockReset();
  listCertOpsRenewalProfilesMock.mockReset();
  showErrorMock.mockReset();
  listAgentJobLogMock.mockReset();
  listAgentJobLogMock.mockResolvedValue({
    items: [],
    nextCursor: null,
    hasMore: false,
    logsComplete: true,
    streams: [],
    storageEnabled: true,
    linesVisible: true,
  });
  useCertOpsCanManageMock.mockReturnValue(true);
  useCertOpsCertificatesMock.mockReturnValue(certState());
  // Default: the retired-count probe (two limit:1 list calls) sees no
  // retired certificates, so most tests can ignore it entirely.
  listCertificatesMock.mockResolvedValue({
    items: [],
    pagination: { limit: 1, offset: 0, total: 0 },
  });
  // Default: no existing renewal profiles, so the setup modal falls back to
  // manual entry without an extra click in tests that don't care about the
  // preset picker.
  listRenewalProfilesMock.mockResolvedValue({ items: [], total: 0 });
  getCertificateIdentityMock.mockResolvedValue(null);
  getCertificateMock.mockResolvedValue({ certificate: null });
  listCertOpsRenewalProfilesMock.mockResolvedValue([]);
});

it('distinguishes same-name certificates by fingerprint and current observed use', () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          id: 'first',
          fingerprintSha256: '1'.repeat(64),
          locations: [
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:443',
              presenceState: 'confirmed_present',
            },
            {
              locationKind: 'windows_store',
              deploymentReference: 'winstore://LocalMachine/My/ABC',
              presenceState: 'confirmed_present',
            },
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:444',
              presenceState: 'confirmed_absent',
            },
          ],
        }),
        certificate({
          id: 'second',
          identityId: '22222222-2222-4222-8222-222222222222',
          fingerprintSha256: '2'.repeat(64),
          locations: [
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:444',
              presenceState: 'confirmed_present',
            },
          ],
        }),
      ],
    })
  );
  renderPage();
  const rows = screen
    .getAllByText('example.test')
    .map(name => name.closest('tr'));
  expect(within(rows[0]).getByText('111111111111…')).toBeInTheDocument();
  expect(
    within(rows[0]).getByText('Observed: IIS · Default Web Site:443')
  ).toBeInTheDocument();
  expect(
    within(rows[0]).getByText('Observed: Windows certificate store')
  ).toBeInTheDocument();
  expect(within(rows[0]).getByText('IIS')).toBeInTheDocument();
  expect(within(rows[0]).getByText('OS store')).toBeInTheDocument();
  expect(within(rows[1]).queryByText('OS store')).not.toBeInTheDocument();
  expect(
    within(rows[0]).queryByText('Observed: IIS · Default Web Site:444')
  ).not.toBeInTheDocument();
  expect(within(rows[1]).getByText('222222222222…')).toBeInTheDocument();
  expect(
    within(rows[1]).getByText('Observed: IIS · Default Web Site:444')
  ).toBeInTheDocument();
});

it('shows observed revocation separately from the certificate lifecycle', () => {
  const now = Date.now();
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          source: null,
          revocationObservable: true,
          observedRevocation: {
            verdict: 'revoked',
            chainStatus: 'valid',
            checkedAt: new Date(now - 1000).toISOString(),
            validUntil: new Date(now + 60000).toISOString(),
          },
        }),
      ],
    })
  );
  renderPage();
  const row = screen.getByText('example.test').closest('tr');
  expect(within(row).getByText('Revoked')).toBeInTheDocument();
  expect(within(row).queryByText('Active')).not.toBeInTheDocument();
});

it('does not describe the inventory as active when revocation was last known', () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          observedRevocation: {
            verdict: 'unknown',
            lastVerified: {
              verdict: 'revoked',
              chainStatus: 'valid',
              checkedAt: new Date(Date.now() - 60000).toISOString(),
              validUntil: new Date(Date.now() + 60000).toISOString(),
            },
          },
        }),
      ],
    })
  );
  renderPage();
  const row = screen.getByText('example.test').closest('tr');
  expect(within(row).getByText('Last known revoked')).toBeInTheDocument();
  expect(within(row).queryByText('Active')).not.toBeInTheDocument();
});

it.each([
  ['vault:customer/group', true],
  [null, false],
])(
  'offers a non-owner manager Vault profile repair only with local publication authority (%s)',
  (keyReference, expected) => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [certificate({ keyMode: 'vault-managed', keyReference })],
      })
    );
    renderPage();
    const repair = screen.queryByRole('button', {
      name: 'Repair renewal profile',
    });
    if (expected) expect(repair).toBeInTheDocument();
    else expect(repair).not.toBeInTheDocument();
  }
);

it('hides Vault profile repair from viewers', () => {
  useCertOpsCanManageMock.mockReturnValue(false);
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          keyMode: 'vault-managed',
          keyReference: 'vault:customer/group',
        }),
      ],
    })
  );
  renderPage();
  expect(
    screen.queryByRole('button', { name: 'Repair renewal profile' })
  ).not.toBeInTheDocument();
});

it('shows one stable identity lifecycle alongside independent inventory expiry', () => {
  const now = Date.now();
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          id: 'expired-source',
          commonName: 'expired.example.test',
          status: 'expired',
          notAfter: new Date(now - 86400000).toISOString(),
        }),
        certificate({
          id: 'expiring-source',
          commonName: 'expiring.example.test',
          status: 'expiring',
          notAfter: new Date(now + 7 * 86400000).toISOString(),
        }),
      ],
    })
  );
  renderPage();
  for (const name of ['expired.example.test', 'expiring.example.test']) {
    const row = screen.getByText(name).closest('tr');
    expect(within(row).getByText('Active')).toBeInTheDocument();
    expect(within(row).queryByText('Expiring')).not.toBeInTheDocument();
    expect(within(row).queryByText('Expired')).not.toBeInTheDocument();
  }
  expect(screen.getByText('Expired 1d ago')).toBeInTheDocument();
  expect(screen.getByText('7d left')).toBeInTheDocument();
});

it('opens one certificate detail with token fields, sources, and all locations', async () => {
  const item = certificate({
    tokenId: null,
    locationCount: 2,
    sourceCount: 2,
    activeSourceCount: 2,
  });
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [item] })
  );
  getCertificateIdentityMock.mockResolvedValue({
    ...item,
    sources: [
      {
        periodId: 'period-1',
        managedCertificateId: item.id,
        source: 'manual',
        sourceRef: 'first source',
        tokenId: 'token-1',
        startedAt: '2026-01-01T00:00:00Z',
        currentIdentityId: item.identityId,
      },
      {
        periodId: 'period-2',
        managedCertificateId: 'cert-2',
        source: 'manual',
        sourceRef: 'second source',
        tokenId: 'token-2',
        startedAt: '2026-02-01T00:00:00Z',
        currentIdentityId: item.identityId,
      },
      {
        periodId: 'period-old',
        managedCertificateId: 'cert-rotated',
        source: 'manual',
        sourceRef: 'rotated source',
        tokenId: 'token-3',
        startedAt: '2025-01-01T00:00:00Z',
        endedAt: '2025-06-01T00:00:00Z',
        periodEndedAt: '2025-06-01T00:00:00Z',
        currentIdentityId: item.identityId,
      },
    ],
    locations: [
      {
        id: 'location-1',
        presenceState: 'confirmed_present',
        sourceRef: 'api-a.pem',
      },
      {
        id: 'location-2',
        presenceState: 'confirmed_present',
        sourceRef: 'api-b.pem',
      },
    ],
  });
  renderPage();
  fireEvent.click(screen.getByRole('button', { name: 'Details' }));
  expect(await screen.findByText(/api-a\.pem/)).toBeInTheDocument();
  expect(screen.getByText(/api-b\.pem/)).toBeInTheDocument();
  expect(
    screen.getByRole('heading', { name: 'Certificate management' })
  ).toBeInTheDocument();
  expect(
    screen.getByRole('heading', { name: 'Basic information' })
  ).toBeInTheDocument();
  expect(
    screen.queryByRole('button', { name: 'View token details' })
  ).not.toBeInTheDocument();
});

it('opens certificate details when the inventory row is clicked', async () => {
  const item = certificate();
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [item] })
  );
  getCertificateIdentityMock.mockResolvedValue({
    ...item,
    locations: [
      {
        id: 'location-1',
        presenceState: 'confirmed_present',
        sourceRef: 'api-a.pem',
      },
    ],
  });
  renderPage();
  fireEvent.click(screen.getByText('example.test'));
  expect(
    await screen.findByRole('heading', { name: 'Certificate management' })
  ).toBeInTheDocument();
});

it('keeps action buttons from opening certificate details', async () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [certificate()] })
  );
  renderPage();
  fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
  expect(
    screen.queryByRole('heading', { name: 'Certificate management' })
  ).not.toBeInTheDocument();
  expect(screen.getByText('Set up automatic renewal')).toBeInTheDocument();
});

it('shows active source count while retaining historical management periods', () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          sourceCount: 3,
          activeSourceCount: 2,
          locationCount: 2,
        }),
      ],
    })
  );
  renderPage();
  expect(screen.getByText('2 sources · 2 locations')).toBeInTheDocument();
});

it('opens an existing-certificate CSR when a same-page link changes the URL', async () => {
  const certificateId = 'cert-11111111-1111-1111-1111-111111111111';
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter initialEntries={['/certops/certificates?workspace=ws-1']}>
          <Link
            to={`/certops/certificates?workspace=ws-1&csrCertificateId=${certificateId}`}
          >
            Start CSR workflow
          </Link>
          <CertOpsCertificates />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );

  fireEvent.click(screen.getByRole('link', { name: 'Start CSR workflow' }));
  expect(await screen.findByText('Public CSR workflows')).toBeInTheDocument();
  expect(screen.getByTestId('csr-workflow-panel')).toHaveAttribute(
    'data-existing-certificate-id',
    certificateId
  );

  fireEvent.click(screen.getByRole('button', { name: 'Close' }));
  await waitFor(() =>
    expect(screen.queryByText('Public CSR workflows')).not.toBeInTheDocument()
  );
  fireEvent.click(screen.getByRole('link', { name: 'Start CSR workflow' }));
  expect(await screen.findByText('Public CSR workflows')).toBeInTheDocument();
});

describe('CertOpsCertificates list states', () => {
  it('shows a loading state distinct from the empty state', () => {
    useCertOpsCertificatesMock.mockReturnValue(certState({ loading: true }));

    renderPage();

    expect(
      screen.getByText('Loading managed certificates...')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('No managed certificates yet')
    ).not.toBeInTheDocument();
  });

  it('shows an empty state when there are no certificates', () => {
    renderPage();

    expect(screen.getByText('No managed certificates yet')).toBeInTheDocument();
  });

  it('shows capacity deferral and the last renewal attempt on the certificate row', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            id: 'cert-capacity',
            commonName: 'capacity.example.test',
            renewal: { state: 'auto', deferredReason: 'ca_capacity' },
          }),
          certificate({
            id: 'cert-never',
            commonName: 'never.example.test',
            renewal: { state: 'auto', lastRenewJobStatus: null },
          }),
          certificate({
            id: 'cert-job',
            commonName: 'job.example.test',
            renewal: { state: 'auto', lastRenewJobStatus: 'succeeded' },
          }),
          certificate({
            id: 'cert-older',
            commonName: 'older.example.test',
            renewal: { state: 'auto' },
          }),
          certificate({
            id: 'cert-ineligible',
            commonName: 'ineligible.example.test',
            renewal: { state: 'not-eligible', lastRenewJobStatus: null },
          }),
        ],
      })
    );

    renderPage();

    expect(screen.getByText('At CA capacity')).toBeInTheDocument();
    const neverRow = screen.getByText('never.example.test').closest('tr');
    expect(within(neverRow).getByText('Never renewed')).toBeInTheDocument();
    expect(screen.getByText('Last renewal: Succeeded')).toBeInTheDocument();
    const olderRow = screen.getByText('older.example.test').closest('tr');
    expect(
      within(olderRow).queryByText('Never renewed')
    ).not.toBeInTheDocument();
    const ineligibleRow = screen
      .getByText('ineligible.example.test')
      .closest('tr');
    expect(
      within(ineligibleRow).queryByText('Never renewed')
    ).not.toBeInTheDocument();
  });

  it('opens on one coverage gap, says why, and lets the operator change it', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            failureAlertGap: {
              code: 'no_channel',
              summary: 'No email or webhook in its contact groups',
            },
          }),
        ],
      })
    );
    renderPage(['/?coverage=noFailureAlerts']);
    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ coverage: 'noFailureAlerts' })
    );
    expect(
      screen.getByText(/No failure alerts:.*No email or webhook/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Coverage: No renewal failure alerts/)
    ).toBeInTheDocument();
    fireEvent.change(
      screen.getByRole('combobox', {
        name: 'Filter by alert and renewal coverage',
      }),
      { target: { value: 'renewalDisabled' } }
    );
    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ coverage: 'renewalDisabled' })
    );
  });

  it('never turns an unknown coverage value into a request parameter', () => {
    renderPage(['/?coverage=workspaceId']);
    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ coverage: undefined })
    );
  });

  it.each(['revoked', 'decommissioned'])(
    'keeps a %s still-observed certificate visible under its specific status filter',
    status => {
      useCertOpsCertificatesMock.mockReturnValue(
        certState({
          certificates: [
            certificate({
              commonName: 'retired.example.test',
              status: 'discovered',
              lifecycleStatus: status,
              managed: false,
              stillObserved: true,
            }),
          ],
        })
      );
      renderPage([`/?status=${status}`]);
      expect(screen.getByText('retired.example.test')).toBeInTheDocument();
      expect(
        screen.getByText(
          `${status === 'revoked' ? 'Revoked' : 'Decommissioned'} · Still observed`
        )
      ).toBeInTheDocument();
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          status,
          excludeRetired: undefined,
          includeObservedRetired: true,
        })
      );
    }
  );

  it.each(['/', '/?showRetired=true'])(
    'excludes all retired fingerprints from All (except retired), including still-observed rows and legacy links (%s)',
    entry => {
      useCertOpsCertificatesMock.mockReturnValue(
        certState({
          certificates: [
            certificate({ commonName: 'live.example.test' }),
            ...['revoked', 'decommissioned'].map((status, index) =>
              certificate({
                id: `retired-${index}`,
                commonName: `${status}.example.test`,
                status: 'discovered',
                lifecycleStatus: status,
                stillObserved: true,
              })
            ),
          ],
        })
      );
      renderPage([entry]);
      expect(screen.getByText('live.example.test')).toBeInTheDocument();
      expect(
        screen.queryByText('revoked.example.test')
      ).not.toBeInTheDocument();
      expect(
        screen.queryByText('decommissioned.example.test')
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole('checkbox', { name: /Show retired/ })
      ).not.toBeInTheDocument();
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          excludeRetired: true,
          includeObservedRetired: false,
        })
      );
    }
  );

  it('excludes a stale retired row when the operator explicitly filters for Active', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            commonName: 'retired.example.test',
            status: 'discovered',
            lifecycleStatus: 'revoked',
            stillObserved: true,
          }),
        ],
      })
    );
    renderPage(['/?status=active']);
    expect(screen.queryByText('retired.example.test')).not.toBeInTheDocument();
  });

  it('renders a certificate row with its status, expiry and renewal badges', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate()] })
    );

    renderPage();

    const row = screen.getByText('example.test').closest('tr');
    expect(row).not.toBeNull();
    expect(row).toHaveAttribute('data-certificate-mobile-card');
    expect(screen.getByText('example.test')).toBeInTheDocument();
    expect(
      screen.getByRole('cell', { name: 'Status Active' })
    ).toBeInTheDocument();
    expect(screen.getByText('No auto-renewal')).toBeInTheDocument();
  });

  it('preserves the server page order and offers renewal and key locality sorts', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            id: 'cert-zulu',
            commonName: 'zulu.example.test',
            notAfter: '2099-12-31T00:00:00.000Z',
          }),
          certificate({
            id: 'cert-alpha',
            commonName: 'alpha.example.test',
            notAfter: '2027-01-01T00:00:00.000Z',
          }),
        ],
        pagination: { limit: 20, offset: 20, total: 100 },
      })
    );

    renderPage();

    const first = screen.getByText('zulu.example.test');
    const second = screen.getByText('alpha.example.test');
    expect(
      first.compareDocumentPosition(second) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
    expect(screen.getByLabelText('Sort by Expiry')).toBeInTheDocument();
    expect(screen.getByLabelText('Sort by Renewal')).toBeInTheDocument();
    expect(screen.getByLabelText('Sort by Key locality')).toBeInTheDocument();
    expect(
      screen.queryByLabelText('Sort by Distribution')
    ).not.toBeInTheDocument();
  });

  it('requests ascending and descending server sorts and resets the offset', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [certificate()],
        pagination: { limit: 20, offset: 20, total: 100 },
      })
    );

    renderPage(['/?offset=20']);

    fireEvent.click(screen.getByLabelText('Sort by Certificate'));
    await waitFor(() => {
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          offset: 0,
          sort: 'certificate',
          direction: 'asc',
        })
      );
    });

    fireEvent.click(screen.getByLabelText('Sort by Certificate'));
    await waitFor(() => {
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          offset: 0,
          sort: 'certificate',
          direction: 'desc',
        })
      );
    });

    fireEvent.click(screen.getByLabelText('Sort by Renewal'));
    await waitFor(() => {
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          offset: 0,
          sort: 'renewal',
          direction: 'asc',
        })
      );
    });

    fireEvent.click(screen.getByLabelText('Sort by Key locality'));
    await waitFor(() => {
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          offset: 0,
          sort: 'keyLocality',
          direction: 'asc',
        })
      );
    });
  });

  it('places dashboard-style pagination above the table and uses icon actions', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [certificate({ tokenId: 'token-1' })],
        pagination: { limit: 20, offset: 0, total: 1 },
      })
    );

    renderPage();

    const pagination = screen.getByRole('navigation', {
      name: 'certificates pagination',
    });
    const table = screen.getByRole('table');
    expect(
      pagination.compareDocumentPosition(table) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();

    ['Details', 'Set up renewal', 'Change lifecycle'].forEach(name => {
      expect(
        screen.getByRole('button', { name }).querySelector('svg')
      ).not.toBeNull();
    });
  });

  it('shows the renewal-path badge when the server reports an ineligible pinned agent', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewalPathState: 'unavailable',
            renewalPathReason: 'assigned_agent_ineligible',
            renewalPathSummary:
              'The agent assigned to renew this certificate has declared support for issue, deploy, but not for renew.',
          }),
        ],
      })
    );

    renderPage();

    expect(screen.getByText('Renewal path unavailable')).toBeInTheDocument();
    expect(
      screen.getByLabelText(
        /declared support for issue, deploy, but not for renew/
      )
    ).toBeInTheDocument();
  });

  it('shows an error message distinct from the loading and empty states', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ error: 'Could not load the managed certificate inventory.' })
    );

    renderPage();

    expect(
      screen.getByText('Could not load the managed certificate inventory.')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('No managed certificates yet')
    ).not.toBeInTheDocument();
  });
});

describe('CertOpsCertificates filters', () => {
  it('excludes retired and unmanaged certificates by default', () => {
    renderPage();

    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ excludeRetired: true, unmanaged: false })
    );
  });

  it('removes the redundant Show retired checkbox', () => {
    renderPage();
    expect(
      screen.queryByRole('checkbox', { name: /Show retired/ })
    ).not.toBeInTheDocument();
  });

  it('includes unmanaged certificates when Show unmanaged is checked', async () => {
    listCertificatesMock.mockImplementation((_workspaceId, params) =>
      Promise.resolve({
        items: [],
        pagination: {
          limit: 1,
          offset: 0,
          total: params?.unmanaged === true ? 4 : 0,
        },
      })
    );
    renderPage();

    fireEvent.click(
      await screen.findByRole('checkbox', { name: /Show unmanaged \(4\)/ })
    );

    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ unmanaged: undefined })
    );
  });

  it('keeps CSR workflows in the header as a secondary action', () => {
    renderPage();

    expect(
      screen.getByRole('button', { name: 'CSR workflows' })
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'CSR workflows' }));
    expect(screen.getByText('Public CSR workflows')).toBeInTheDocument();
  });

  it('does not force excludeRetired once an explicit status filter is chosen', () => {
    renderPage();

    fireEvent.change(screen.getByDisplayValue('All (except retired)'), {
      target: { value: 'revoked' },
    });

    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'revoked', excludeRetired: undefined })
    );
  });

  it('filters by source', () => {
    renderPage();

    fireEvent.change(screen.getByDisplayValue('All sources'), {
      target: { value: 'agent_filesystem' },
    });

    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ source: 'agent_filesystem' })
    );
  });

  it('reads fingerprint search from the URL into the certificates query', () => {
    renderPage(['/?q=534CE368D766B353']);

    expect(
      screen.getByPlaceholderText(
        'Search certificate IDs, names, SANs, serials, issuers...'
      )
    ).toHaveValue('534CE368D766B353');
    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ q: '534CE368D766B353' })
    );
  });
});

describe('CertOpsCertificates retire action', () => {
  it('keeps fingerprintless provisional sources outside the identity lifecycle action', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            identityId: null,
            fingerprintSha256: null,
            lifecycleStatus: null,
            status: 'provisioning',
          }),
        ],
      })
    );
    renderPage();
    expect(
      screen.queryByRole('button', { name: 'Change lifecycle' })
    ).not.toBeInTheDocument();
  });

  it('requires a reason and uncertainty acknowledgment before decommissioning', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate()] })
    );
    renderPage();
    fireEvent.click(screen.getByRole('button', { name: 'Change lifecycle' }));
    await screen.findByRole('dialog', { name: /Retire certificate/ });
    fireEvent.click(screen.getByRole('button', { name: 'Decommission' }));
    expect(
      screen.getByText('Enter a reason for this lifecycle change.')
    ).toBeInTheDocument();
    expect(retireCertificateMock).not.toHaveBeenCalled();
    fireEvent.change(screen.getByPlaceholderText(/Reason \(required/), {
      target: { value: 'Service removed' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Decommission' }));
    expect(
      screen.getByText(
        'Confirm that you understand visibility may be incomplete.'
      )
    ).toBeInTheDocument();
    expect(retireCertificateMock).not.toHaveBeenCalled();
  });

  it('does not show the retire action for a non-manager viewer', () => {
    useCertOpsCanManageMock.mockReturnValue(false);
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate()] })
    );

    renderPage();

    expect(
      screen.queryByRole('button', { name: 'Change lifecycle' })
    ).not.toBeInTheDocument();
  });

  it('hides the retire action for an already-retired certificate', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate({ status: 'revoked' })] })
    );

    renderPage();

    expect(
      screen.queryByRole('button', { name: 'Change lifecycle' })
    ).not.toBeInTheDocument();
  });

  it('opens the existing restore dialog from the single lifecycle action for a decommissioned identity', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate({ status: 'decommissioned' })] })
    );
    renderPage(['/?status=decommissioned']);
    expect(
      screen.getAllByRole('button', { name: 'Change lifecycle' })
    ).toHaveLength(1);
    expect(
      screen.queryByRole('button', { name: 'Restore certificate' })
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Change lifecycle' }));
    expect(
      await screen.findByRole('dialog', { name: 'Restore certificate' })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Decommission' })
    ).not.toBeInTheDocument();
  });

  it.each([{ identityId: null }, { fingerprintSha256: null }])(
    'hides restoration when identity or fingerprint is missing',
    overrides => {
      useCertOpsCertificatesMock.mockReturnValue(
        certState({
          certificates: [
            certificate({ status: 'decommissioned', ...overrides }),
          ],
        })
      );
      renderPage(['/?status=decommissioned']);
      expect(
        screen.queryByRole('button', { name: 'Change lifecycle' })
      ).not.toBeInTheDocument();
    }
  );

  it('hides restoration for a read-only viewer', () => {
    useCertOpsCanManageMock.mockReturnValue(false);
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate({ status: 'decommissioned' })] })
    );
    renderPage(['/?status=decommissioned']);
    expect(
      screen.queryByRole('button', { name: 'Change lifecycle' })
    ).not.toBeInTheDocument();
  });

  it('opens the retire modal, submits it, and refreshes the list', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate()], refresh })
    );
    retireCertificateMock.mockResolvedValue({ certificate: {} });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Change lifecycle' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Retire certificate/,
    });
    expect(dialog).toBeInTheDocument();
    expect(
      screen.getByText(/Renewal-failure alerts stop/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(
        /Expiry alerts stop only when no other live certificate remains/i
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Endpoint monitoring continues/i)
    ).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/Reason \(required/), {
      target: { value: 'Service removed' },
    });
    fireEvent.click(
      screen.getByRole('checkbox', { name: /I understand TokenTimer/ })
    );
    fireEvent.click(screen.getByRole('button', { name: 'Decommission' }));

    await vi.waitFor(() => {
      expect(retireCertificateMock).toHaveBeenCalledWith(
        'ws-1',
        certificate().id,
        expect.objectContaining({
          status: 'decommissioned',
          reason: 'Service removed',
          identityId: certificate().identityId,
          fingerprintSha256: certificate().fingerprintSha256,
          acknowledgeUncertainty: true,
        })
      );
      expect(refresh).toHaveBeenCalledTimes(1);
    });
  });
});

describe('CertOpsCertificates renewal setup and detach', () => {
  it('offers "Set up renewal" only for a manager-viewable, unprofiled, not-configured certificate', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
      })
    );

    renderPage();

    expect(
      screen.getByRole('button', { name: 'Set up renewal' })
    ).toBeInTheDocument();
  });

  it('does not offer "Set up renewal" for a non-manager viewer', () => {
    useCertOpsCanManageMock.mockReturnValue(false);
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
      })
    );

    renderPage();

    expect(
      screen.queryByRole('button', { name: 'Set up renewal' })
    ).not.toBeInTheDocument();
  });

  it('does not offer "Set up renewal" while a setup intent is already waiting', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
            renewalSetup: { state: 'waiting' },
          }),
        ],
      })
    );

    renderPage();

    expect(
      screen.queryByRole('button', { name: 'Set up renewal' })
    ).not.toBeInTheDocument();
    expect(
      screen.getByText('Setting up automatic renewal')
    ).toBeInTheDocument();
  });

  it('shows "Detach" instead of "Set up renewal" for a profiled certificate', () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({ renewal: { state: 'auto', profileId: 'profile-1' } }),
        ],
      })
    );

    renderPage();

    expect(screen.getByRole('button', { name: 'Detach' })).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Set up renewal' })
    ).not.toBeInTheDocument();
  });

  it('submits the setup modal and refreshes the list', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
        refresh,
      })
    );
    setUpCertificateRenewalMock.mockResolvedValue({ job: { id: 'job-1' } });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Set up automatic renewal/,
    });
    expect(dialog).toBeInTheDocument();

    // No existing renewal profiles (see beforeEach), so the modal falls back
    // to manual entry directly; wait for that async check to settle before
    // looking for the manual inputs.
    fireEvent.change(await screen.findByPlaceholderText('e.g. certbot-csr'), {
      target: { value: 'certbot-csr' },
    });
    fireEvent.change(screen.getByPlaceholderText('e.g. cloudflare'), {
      target: { value: 'cloudflare' },
    });
    fireEvent.change(
      screen.getByPlaceholderText(
        'e.g. https://acme-v02.api.letsencrypt.org/directory'
      ),
      { target: { value: 'https://acme-v02.api.letsencrypt.org/directory' } }
    );
    fireEvent.change(screen.getByPlaceholderText('e.g. example.com'), {
      target: { value: 'example.com' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Renew and set up' }));

    await vi.waitFor(() => {
      expect(setUpCertificateRenewalMock).toHaveBeenCalledWith(
        'ws-1',
        certificate().id,
        expect.objectContaining({
          payload: expect.objectContaining({
            commandRef: 'certbot-csr',
            dnsProvider: 'cloudflare',
            caEndpoint: 'https://acme-v02.api.letsencrypt.org/directory',
            dnsZone: 'example.com',
          }),
        })
      );
      expect(refresh).toHaveBeenCalledTimes(1);
    });
    expect(
      screen.getByRole('dialog', { name: /Renewal job dispatched/ })
    ).toBeInTheDocument();
    expect(screen.getByTestId('agent-shell-console')).toBeInTheDocument();
    expect(listAgentJobLogMock).toHaveBeenCalledWith(
      'ws-1',
      'job-1',
      expect.objectContaining({ limit: 200 })
    );
    expect(
      screen.queryByRole('button', { name: 'Renew and set up' })
    ).not.toBeInTheDocument();
  });

  it('defaults to an existing profile as a preset and submits its values', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
        refresh,
      })
    );
    setUpCertificateRenewalMock.mockResolvedValue({ job: { id: 'job-1' } });
    listRenewalProfilesMock.mockResolvedValue({
      items: [
        {
          id: 'profile-existing',
          name: 'Derived: example.test (cert-1)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
          },
        },
      ],
      total: 1,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    await screen.findByRole('dialog', { name: /Set up automatic renewal/ });

    // The preset card renders once the profile list resolves (its name
    // appears both in the picker card and in the summary sentence above it);
    // no manual inputs are needed or shown by default.
    await screen.findAllByText('Derived: example.test (cert-1)');
    expect(screen.queryByPlaceholderText('e.g. certbot-csr')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Renew and set up' }));

    await vi.waitFor(() => {
      expect(setUpCertificateRenewalMock).toHaveBeenCalledWith(
        'ws-1',
        certificate().id,
        expect.objectContaining({
          payload: {
            commandRef: 'certbot-csr',
            dnsProvider: 'cloudflare',
            caEndpoint: 'https://acme-v02.api.letsencrypt.org/directory',
            dnsZone: 'example.com',
          },
        })
      );
      expect(refresh).toHaveBeenCalledTimes(1);
    });
    expect(screen.getByTestId('agent-shell-console')).toBeInTheDocument();
  });

  it('switches an existing-profile default to manual entry', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
      })
    );
    listRenewalProfilesMock.mockResolvedValue({
      items: [
        {
          id: 'profile-existing',
          name: 'Derived: example.test (cert-1)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
          },
        },
      ],
      total: 1,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    await screen.findByRole('dialog', { name: /Set up automatic renewal/ });
    await screen.findAllByText('Derived: example.test (cert-1)');

    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Enter renewal details manually' })
    );

    expect(
      await screen.findByPlaceholderText('e.g. certbot-csr')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('Derived: example.test (cert-1)')
    ).not.toBeInTheDocument();
  });

  it("prefills manual entry with the selected preset's values when switching", async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
          }),
        ],
      })
    );
    listRenewalProfilesMock.mockResolvedValue({
      items: [
        {
          id: 'profile-existing',
          name: 'Derived: example.test (cert-1)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
          },
        },
      ],
      total: 1,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    await screen.findByRole('dialog', { name: /Set up automatic renewal/ });
    await screen.findAllByText('Derived: example.test (cert-1)');

    fireEvent.click(
      screen.getByRole('checkbox', { name: 'Enter renewal details manually' })
    );

    // The manual fields are not blank: they carry the values copied from
    // the profile that was selected before switching, so tweaking one field
    // does not require retyping the rest.
    expect(await screen.findByDisplayValue('certbot-csr')).toBeInTheDocument();
    expect(
      screen.getByDisplayValue('https://acme-v02.api.letsencrypt.org/directory')
    ).toBeInTheDocument();
    expect(screen.getByDisplayValue('cloudflare')).toBeInTheDocument();
    expect(screen.getByDisplayValue('example.com')).toBeInTheDocument();
  });

  it("shows the certificate's own deployment path and warns when a preset's path does not match it", async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
            deployedCertPath: '/etc/ssl/certs/example.test.pem',
          }),
        ],
      })
    );
    listRenewalProfilesMock.mockResolvedValue({
      items: [
        {
          id: 'profile-other',
          name: 'Derived: other.test (cert-other)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
            deploymentTargets: [{ certPath: '/etc/ssl/certs/other.test.pem' }],
          },
        },
      ],
      total: 1,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Set up automatic renewal/,
    });

    // The certificate's own discovered path is shown in the header.
    expect(
      within(dialog).getAllByText('/etc/ssl/certs/example.test.pem').length
    ).toBeGreaterThan(0);

    // The switch defaults to off (matching-only), and the only profile
    // available does not match this certificate's path, so it starts
    // hidden behind the empty-state prompt rather than being offered.
    expect(
      screen.getByText(/No profile matches this certificate's own path/)
    ).toBeInTheDocument();
    expect(
      screen.queryByText('Derived: other.test (cert-other)')
    ).not.toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('checkbox', {
        name: 'Show all profiles, including ones that do not match this certificate',
      })
    );

    // The mismatched preset's own path renders in its card, and confirming
    // is still possible (the warning is advisory, not a hard block), but the
    // mismatch warning must be visible so the operator can catch it.
    await screen.findAllByText('/etc/ssl/certs/other.test.pem');
    expect(
      screen.getByText(/It looks like it belongs to a different/)
    ).toBeInTheDocument();
  });

  it('filters the preset picker to path-matching profiles by default, with a switch to reveal the rest', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
            deployedCertPath: '/etc/ssl/certs/example.test.pem',
          }),
        ],
      })
    );
    listRenewalProfilesMock.mockResolvedValue({
      items: [
        {
          id: 'profile-match',
          name: 'Derived: example.test (cert-1)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
            deploymentTargets: [
              { certPath: '/etc/ssl/certs/example.test.pem' },
            ],
          },
        },
        {
          id: 'profile-other',
          name: 'Derived: other.test (cert-other)',
          renewalProfile: {
            acme: { commandRef: 'certbot-csr' },
            ca: { endpoint: 'https://acme-v02.api.letsencrypt.org/directory' },
            dns: { provider: 'cloudflare', zone: 'example.com' },
            deploymentTargets: [{ certPath: '/etc/ssl/certs/other.test.pem' }],
          },
        },
      ],
      total: 2,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Set up renewal' }));
    await screen.findByRole('dialog', { name: /Set up automatic renewal/ });
    await screen.findAllByText('Derived: example.test (cert-1)');

    // Only the path-matching profile is offered by default; the mismatched
    // one is hidden rather than risking a wrong pick.
    expect(
      screen.queryByText('Derived: other.test (cert-other)')
    ).not.toBeInTheDocument();
    expect(screen.getByText(/Showing 1 matching profile/)).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole('checkbox', {
        name: 'Show all profiles, including ones that do not match this certificate',
      })
    );

    expect(
      await screen.findByText('Derived: other.test (cert-other)')
    ).toBeInTheDocument();
  });

  it('detaches a profiled certificate and refreshes the list', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({ renewal: { state: 'auto', profileId: 'profile-1' } }),
        ],
        refresh,
      })
    );
    detachCertificateRenewalProfileMock.mockResolvedValue({
      certificateId: certificate().id,
      detachedProfileId: 'profile-1',
      invalidatedIntents: 0,
    });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Detach' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Detach renewal profile/,
    });
    expect(dialog).toBeInTheDocument();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Detach' }));

    await vi.waitFor(() => {
      expect(detachCertificateRenewalProfileMock).toHaveBeenCalledWith(
        'ws-1',
        certificate().id
      );
      expect(refresh).toHaveBeenCalledTimes(1);
    });
  });

  it('retries a failed setup intent', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            renewal: { state: 'not-configured', profileId: null },
            renewalSetup: {
              state: 'failed',
              intentId: 'outbox-1',
              message: 'Something failed.',
            },
          }),
        ],
        refresh,
      })
    );
    retryRenewalSetupIntentMock.mockResolvedValue({ status: 'pending' });

    renderPage();

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

    await vi.waitFor(() => {
      expect(retryRenewalSetupIntentMock).toHaveBeenCalledWith(
        'ws-1',
        'outbox-1'
      );
      expect(refresh).toHaveBeenCalledTimes(1);
    });
  });
});

describe('CertOpsCertificates retired inventory guidance', () => {
  it('explains how to view retired certificates when the inventory is empty', async () => {
    listCertificatesMock.mockImplementation((_workspaceId, params) =>
      Promise.resolve({
        items: [],
        pagination: {
          limit: 1,
          offset: 0,
          total: params?.status === 'revoked' ? 2 : 1,
        },
      })
    );

    renderPage();

    expect(
      await screen.findByText(
        /Select Revoked or Decommissioned in the status filter/
      )
    ).toBeInTheDocument();
  });

  it('keeps the retired checkbox absent while its count is loading', () => {
    listCertificatesMock.mockImplementation(() => new Promise(() => {}));

    renderPage();

    expect(
      screen.queryByRole('checkbox', { name: /Show retired/ })
    ).not.toBeInTheDocument();
  });

  it('re-probes the retired count after a certificate is retired', async () => {
    const refresh = vi.fn();
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate()], refresh })
    );
    listCertificatesMock.mockImplementation((_workspaceId, params) =>
      Promise.resolve({
        items: [],
        pagination: {
          limit: 1,
          offset: 0,
          total: params?.status === 'revoked' ? 2 : 1,
        },
      })
    );
    retireCertificateMock.mockResolvedValue({ certificate: {} });

    renderPage();

    await waitFor(() => expect(listCertificatesMock).toHaveBeenCalled());
    const callsBeforeRetire = listCertificatesMock.mock.calls.length;

    fireEvent.click(screen.getByRole('button', { name: 'Change lifecycle' }));
    const dialog = await screen.findByRole('dialog', {
      name: /Retire certificate/,
    });
    expect(dialog).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText(/Reason \(required/), {
      target: { value: 'Service removed' },
    });
    fireEvent.click(
      screen.getByRole('checkbox', { name: /I understand TokenTimer/ })
    );
    fireEvent.click(screen.getByRole('button', { name: 'Decommission' }));

    await vi.waitFor(() => {
      expect(retireCertificateMock).toHaveBeenCalledWith(
        'ws-1',
        certificate().id,
        expect.objectContaining({
          identityId: certificate().identityId,
          fingerprintSha256: certificate().fingerprintSha256,
          status: 'decommissioned',
          reason: 'Service removed',
          acknowledgeUncertainty: true,
        })
      );
      expect(listCertificatesMock.mock.calls.length).toBeGreaterThan(
        callsBeforeRetire
      );
    });
  });
});

describe('CertOpsCertificates certificateId deep links', () => {
  const managedId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';

  it('opens the details modal for a fingerprinted certificate', async () => {
    const fingerprint = 'b'.repeat(64);
    const identity = certificate({
      id: managedId,
      fingerprintSha256: fingerprint,
      commonName: 'fingerprinted.example',
    });
    getCertificateMock.mockResolvedValue({
      certificate: {
        id: managedId,
        fingerprintSha256: fingerprint,
        commonName: 'fingerprinted.example',
      },
    });
    getCertificateIdentityMock.mockResolvedValue(identity);
    listCertificatesMock.mockImplementation((_ws, params) => {
      if (params?.q === fingerprint) {
        return Promise.resolve({ items: [identity], pagination: { total: 1 } });
      }
      return Promise.resolve({
        items: [],
        pagination: { limit: 1, offset: 0, total: 0 },
      });
    });

    renderPage([`/certops/certificates?certificateId=${managedId}`]);

    await screen.findByRole('dialog');
    expect(showErrorMock).not.toHaveBeenCalledWith(
      'Certificate not found',
      expect.anything()
    );
    expect(getCertificateMock).toHaveBeenCalledWith(
      'ws-1',
      managedId,
      expect.any(Object)
    );
  });

  it('opens the details modal for a fingerprintless provisional certificate', async () => {
    getCertificateMock.mockResolvedValue({
      certificate: {
        id: managedId,
        fingerprintSha256: null,
        commonName: 'provisional.example',
        status: 'provisioning',
        source: 'manual',
      },
    });
    listCertificatesMock.mockResolvedValue({
      items: [],
      pagination: { limit: 1, offset: 0, total: 0 },
    });

    renderPage([`/certops/certificates?certificateId=${managedId}`]);

    await screen.findByRole('dialog');
    expect(showErrorMock).not.toHaveBeenCalledWith(
      'Certificate not found',
      expect.anything()
    );
  });

  it('opens a fingerprintless provisional when the grouped list request fails', async () => {
    getCertificateMock.mockResolvedValue({
      certificate: {
        id: managedId,
        fingerprintSha256: null,
        commonName: 'provisional.example',
        status: 'provisioning',
        source: 'manual',
      },
    });
    listCertificatesMock.mockRejectedValue({
      response: { status: 500, data: { error: 'list failed' } },
      message: 'list failed',
    });

    renderPage([`/certops/certificates?certificateId=${managedId}`]);

    await screen.findByRole('dialog');
    expect(showErrorMock).not.toHaveBeenCalledWith(
      'Certificate not found',
      expect.anything()
    );
  });

  it('reports not found for a deleted certificate', async () => {
    getCertificateMock.mockRejectedValue({
      response: { status: 404, data: { error: 'Not found' } },
      message: 'Not found',
    });

    renderPage([`/certops/certificates?certificateId=${managedId}`]);

    await waitFor(() => {
      expect(showErrorMock).toHaveBeenCalledWith(
        'Certificate not found',
        expect.any(String)
      );
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});

describe('CertOpsCertificates combined lifecycle filters', () => {
  it('includes revoked rows through the specific status filter', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({ certificates: [certificate({ status: 'revoked' })] })
    );

    renderPage();

    fireEvent.change(screen.getByDisplayValue('All (except retired)'), {
      target: { value: 'revoked' },
    });

    await waitFor(() => {
      expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
        expect.objectContaining({
          status: 'revoked',
          excludeRetired: undefined,
        })
      );
    });
  });

  it('includes observed revoked certificates without an active management period', async () => {
    useCertOpsCertificatesMock.mockReturnValue(
      certState({
        certificates: [
          certificate({
            managed: false,
            observedRevocation: {
              verdict: 'revoked',
              chainStatus: 'valid',
              checkedAt: new Date().toISOString(),
              validUntil: new Date(Date.now() + 60000).toISOString(),
            },
          }),
        ],
      })
    );
    renderPage(['/certops/certificates?status=revoked']);
    expect(screen.getByText('example.test')).toBeInTheDocument();
    expect(useCertOpsCertificatesMock).toHaveBeenLastCalledWith(
      expect.objectContaining({ status: 'revoked', unmanaged: undefined })
    );
  });
});

it('hides the deployment column until the workspace has a published version', async () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [certificate()] })
  );
  renderPage();
  await waitFor(() => expect(distributionGetMock).toHaveBeenCalled());
  expect(screen.queryByText('Distribution')).not.toBeInTheDocument();
});

it('opens the same certificate identity from its deployment summary and fetches consumers only on opening', async () => {
  const selected = certificate();
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [selected] })
  );
  getCertificateIdentityMock.mockResolvedValue({
    ...selected,
    tokenId: null,
    sources: [],
    locations: [],
  });
  distributionGetMock.mockImplementation(async (url, options) => ({
    data: url.endsWith('/distribution-groups')
      ? {
          groups: options?.params?.summaries
            ? [
                {
                  id: 'group-test',
                  current_identity_id: selected.identityId,
                  managed_certificate_id: 'source-test',
                  summary: { total: 5, verified: 3, pending: 2 },
                },
              ]
            : [
                {
                  id: 'group-test',
                  publication_state: 'published',
                  published_at: '2026-01-01T00:00:00.000Z',
                },
              ],
        }
      : { items: [] },
  }));
  renderPage();
  expect((await screen.findAllByText('Distribution')).length).toBeGreaterThan(
    0
  );
  const summary = await screen.findByRole('button', {
    name: /Open distribution: 3 of 5 consumers are serving the published version/,
  });
  expect(
    distributionGetMock.mock.calls.some(([url]) => url.endsWith('/consumers'))
  ).toBe(false);
  fireEvent.click(summary);
  expect(
    await screen.findByRole('heading', { name: 'Distribution' })
  ).toBeInTheDocument();
  await waitFor(() =>
    expect(getCertificateIdentityMock).toHaveBeenCalledWith(
      'ws-1',
      selected.identityId
    )
  );
});

it('exposes the full fingerprint tooltip on keyboard focus', async () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({ certificates: [certificate()] })
  );
  renderPage();
  const fingerprint = screen.getByText('aaaaaaaaaaaa…');
  expect(fingerprint).toHaveAttribute('tabindex', '0');
  fireEvent.focus(fingerprint);
  expect(await screen.findByRole('tooltip')).toHaveTextContent(
    certificate().fingerprintSha256
  );
  expect(fingerprint).toHaveAccessibleDescription(
    certificate().fingerprintSha256
  );
});

it('distinguishes same-name certificates by fingerprint and current observed use', () => {
  useCertOpsCertificatesMock.mockReturnValue(
    certState({
      certificates: [
        certificate({
          id: 'first',
          fingerprintSha256: '1'.repeat(64),
          locations: [
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:443',
              presenceState: 'confirmed_present',
            },
            {
              locationKind: 'windows_store',
              deploymentReference: 'winstore://LocalMachine/My/ABC',
              presenceState: 'confirmed_present',
            },
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:444',
              presenceState: 'confirmed_absent',
            },
          ],
        }),
        certificate({
          id: 'second',
          identityId: '22222222-2222-4222-8222-222222222222',
          fingerprintSha256: '2'.repeat(64),
          locations: [
            {
              locationKind: 'iis_binding',
              deploymentReference: 'iis://Default Web Site:444',
              presenceState: 'confirmed_present',
            },
          ],
        }),
      ],
    })
  );
  renderPage();
  const rows = screen
    .getAllByText('example.test')
    .map(name => name.closest('tr'));
  expect(within(rows[0]).getByText('111111111111…')).toBeInTheDocument();
  expect(
    within(rows[0]).getByText('Observed: IIS · Default Web Site:443')
  ).toBeInTheDocument();
  expect(
    within(rows[0]).getByText('Observed: Windows certificate store')
  ).toBeInTheDocument();
  expect(within(rows[0]).getByText('IIS')).toBeInTheDocument();
  expect(within(rows[0]).getByText('OS store')).toBeInTheDocument();
  expect(within(rows[1]).queryByText('OS store')).not.toBeInTheDocument();
  expect(
    within(rows[0]).queryByText('Observed: IIS · Default Web Site:444')
  ).not.toBeInTheDocument();
  expect(within(rows[1]).getByText('222222222222…')).toBeInTheDocument();
  expect(
    within(rows[1]).getByText('Observed: IIS · Default Web Site:444')
  ).toBeInTheDocument();
});
