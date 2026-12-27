import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';

import CertificateDetailsModal from '../../src/components/certops/CertificateDetailsModal.jsx';
import apiClient from '../../src/utils/apiClient';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

vi.mock('../../src/components/PagerDutyIncidentActions.jsx', () => ({
  default: () => null,
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsCanManage: () => canManageMock(),
}));
vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'workspace-1' }),
}));

const { updateTokenMock, canManageMock } = vi.hoisted(() => ({
  canManageMock: vi.fn(),
  updateTokenMock: vi.fn(),
}));

vi.mock('../../src/utils/apiClient', () => ({
  default: {
    get: vi.fn().mockResolvedValue({
      data: { managed: false, configurations: [], items: [] },
    }),
  },
  tokenAPI: { updateToken: updateTokenMock },
}));

vi.mock('../../src/components/certops/CertificateInstances.jsx', () => ({
  default: props => (
    <div
      data-testid='certificate-instances'
      data-compact={String(Boolean(props.compact))}
    />
  ),
}));

vi.mock('../../src/components/certops/CertificateTimeline.jsx', () => ({
  default: props => {
    const content = (
      <div
        data-testid='certificate-timeline'
        data-compact={String(Boolean(props.compact))}
        data-default-latest-expanded={String(
          Boolean(props.defaultLatestExpanded)
        )}
      />
    );

    return props.renderContainer ? props.renderContainer(content) : content;
  },
}));

const token = {
  id: 'token-1',
  name: 'SSL cert - acme-corp.com',
  category: 'cert',
  type: 'ssl_cert',
  section: ['Production'],
  contact_group_id: 'group-1',
  expiresAt: '2027-09-02',
  domains: ['acme-corp.com', 'www.acme-corp.com'],
  issuer: "Let's Encrypt",
  serial_number: 'token-serial',
  subject: 'CN=acme-corp.com, O=Acme Corp',
  contacts: 'Platform On-Call',
  renewal_url: 'https://acme.example/renew',
  notes: 'Rotation is managed by the platform team.',
  created_at: '2025-09-01T00:00:00.000Z',
  imported_at: '2025-09-02T00:00:00.000Z',
  updated_at: '2025-09-20T00:00:00.000Z',
  last_used: '2025-12-21T00:00:00.000Z',
};

const certificate = {
  id: 'managed-cert-1',
  status: 'active',
  source: 'agent_filesystem',
  sourceRef: 'agent-1:/etc/ssl/acme.pem',
  serialNumber: 'managed-serial',
  fingerprintSha256: 'a'.repeat(64),
  publicKeyAlgorithm: 'RSA',
  publicKeySize: 2048,
  signatureAlgorithm: 'sha256WithRSAEncryption',
  subjectAltNames: ['acme-corp.com', 'www.acme-corp.com'],
  notBefore: '2026-02-17T00:00:00.000Z',
  notAfter: '2027-09-02T00:00:00.000Z',
  keyMode: 'agent-local',
  keyReference: 'file:///etc/ssl/private/acme.key',
  renewal: {
    state: 'auto',
    renewBeforeDays: 21,
    renewsFrom: '2027-08-12T00:00:00.000Z',
  },
};

function renderModal(overrides = {}, canManage = !overrides.isViewer) {
  canManageMock.mockReturnValue(canManage);
  const props = {
    token,
    certificate,
    isOpen: true,
    onClose: vi.fn(),
    isViewer: false,
    contactGroups: [{ id: 'group-1', name: 'Platform On-Call' }],
    workspaceContacts: [],
    onTokenUpdated: vi.fn(),
    certOps: {
      certificate,
      certificateCount: 1,
      instances: [{ id: 'instance-1' }],
      instancesAvailable: true,
      instancesError: '',
      loading: false,
      error: '',
    },
    compactTableSections: true,
    ...overrides,
  };

  return {
    props,
    ...render(
      <ChakraProvider>
        <DashboardThemeProvider>
          <MemoryRouter>
            <CertificateDetailsModal {...props} />
          </MemoryRouter>
        </DashboardThemeProvider>
      </ChakraProvider>
    ),
  };
}

describe('CertificateDetailsModal', () => {
  beforeEach(() => {
    updateTokenMock.mockReset();
    apiClient.get.mockClear();
  });

  it('compares complete SHA-256 values locally and discards input when closed', () => {
    renderModal();
    const diagnostics = screen.getByTestId('certificate-diagnostics');
    const button = screen.getByText('Compare SHA-256');
    expect(diagnostics).toContainElement(button);
    expect(button).not.toBeVisible();
    fireEvent.click(screen.getByText('Advanced certificate diagnostics'));
    expect(button).toBeVisible();
    fireEvent.click(button);
    const input = screen.getByLabelText('Observed SHA-256 fingerprint');
    fireEvent.change(input, { target: { value: 'a'.repeat(40) } });
    expect(screen.getByText(/Enter all 64/)).toBeInTheDocument();
    fireEvent.change(input, { target: { value: 'a'.repeat(63) + 'b' } });
    expect(screen.getByText('Fingerprints do not match')).toBeInTheDocument();
    fireEvent.change(input, {
      target: { value: Array(32).fill('AA').join(':') },
    });
    expect(screen.getByText('Exact match')).toBeInTheDocument();
    fireEvent.click(button);
    fireEvent.click(button);
    expect(screen.getByLabelText('Observed SHA-256 fingerprint')).toHaveValue(
      ''
    );
  });

  it('omits the comparison when there is no complete certificate fingerprint', () => {
    const partial = { fingerprintSha256: 'a'.repeat(40) };
    renderModal({ certificate: partial, certOps: { certificate: partial } });
    fireEvent.click(screen.getByText('Advanced certificate diagnostics'));
    expect(
      screen.queryByRole('button', { name: 'Compare SHA-256' })
    ).toBeNull();
  });

  it('shows observation history without current locations when history exists', async () => {
    apiClient.get.mockImplementation(url =>
      Promise.resolve({
        data: {
          items: url.endsWith('/observations')
            ? [{ id: 'observation-1', metadata: {} }]
            : [],
        },
      })
    );
    renderModal({
      workspaceId: 'workspace-1',
      certOps: { certificate, instances: [] },
    });
    expect(
      await screen.findByRole('button', { name: 'Observation history' })
    ).toBeTruthy();
    expect(
      screen.getByRole('heading', { name: 'Observed locations' })
    ).toBeTruthy();
    apiClient.get.mockReset();
    apiClient.get.mockResolvedValue({
      data: { managed: false, configurations: [], items: [] },
    });
  });

  it('associates each editable certificate field with its visible label', () => {
    renderModal();
    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));

    for (const label of [
      'Name',
      'Section',
      'Asset expiration',
      'Domains',
      'Issuer',
      'Serial number',
      'Subject',
      'Contacts / key custodian',
      'Renewal URL',
    ]) {
      const field = screen.getByLabelText(label, { exact: true });
      expect(field.labels[0]).toHaveTextContent(label);
    }
    expect(
      screen.getByRole('button', { name: 'Contact groups' })
    ).toBeInTheDocument();
    expect(screen.getByLabelText('Notes')).toBeInTheDocument();
  });

  it('hides location observations in the dashboard token view even when populated', () => {
    renderModal({ showObservedLocations: false });
    expect(
      screen.queryByRole('heading', { name: 'Observed locations' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId('certificate-instances')
    ).not.toBeInTheDocument();
    expect(screen.getByText('Valid from')).toBeInTheDocument();
  });

  it('shows the schedule and last attempt once in the header and explains the timing below', () => {
    const renewal = {
      ...certificate.renewal,
      lastRenewJobStatus: 'succeeded',
      deferredReason: 'ca_capacity',
    };
    renderModal({ certOps: { certificate: { ...certificate, renewal } } });
    const header = screen
      .getByRole('heading', { name: token.name })
      .closest('.chakra-modal__header');
    expect(header).toContainElement(screen.getByText(/^Auto-renews from /));
    expect(header).toContainElement(
      screen.getByText('Last renewal: Succeeded')
    );
    expect(header).toContainElement(screen.getByText('At CA capacity'));
    const operations = screen
      .getByRole('heading', { name: 'Certificate operations' })
      .closest('section');
    expect(operations).toHaveTextContent(
      'Renewal is attempted automatically from 21 days before expiry.'
    );
  });

  it('keeps a workspace pause visible in the summary', () => {
    const renewal = { ...certificate.renewal, workspacePaused: true };
    renderModal({ certOps: { certificate: { ...certificate, renewal } } });
    expect(
      screen.getByRole('region', { name: 'Important summary' })
    ).toHaveTextContent('Auto-renew on (workspace paused)');
  });

  it.each([undefined, { verdict: 'not_configured' }])(
    'keeps an unchecked observation in collapsed diagnostics only (%j)',
    observedRevocation => {
      renderModal({
        certOps: { certificate: { ...certificate, observedRevocation } },
      });
      const diagnostics = screen.getByTestId('certificate-diagnostics');
      expect(diagnostics).not.toHaveAttribute('open');
      expect(diagnostics).toContainElement(
        screen.getByText('Revocation not checked')
      );
      expect(screen.getByText('Active')).toBeVisible();
    }
  );

  it('keeps an unchecked result accessible without a fingerprint or managed ID', () => {
    renderModal({ certOps: { certificate: { revocationObservable: true } } });
    expect(screen.getByTestId('certificate-diagnostics')).toHaveTextContent(
      'Revocation not checked'
    );
  });

  const revoked = {
    verdict: 'revoked',
    chainStatus: 'valid',
    checkedAt: new Date(Date.now() - 60000).toISOString(),
    validUntil: new Date(Date.now() + 600000).toISOString(),
  };

  it.each([
    [revoked, 'Revoked'],
    [{ ...revoked, verdict: 'issuer_revoked' }, 'CA revoked'],
    [
      { verdict: 'not_configured', lastVerified: revoked },
      'Last known revoked',
    ],
    [{ verdict: 'unknown' }, 'Revocation unknown'],
    [{ chainStatus: 'invalid' }, 'Chain untrusted'],
    [{ ...revoked, verdict: 'good' }, 'Revocation checked'],
    [{ verdict: 'disabled' }, 'Revocation disabled'],
  ])(
    'keeps the observation %j in the header as %s',
    (observedRevocation, label) => {
      renderModal({ certOps: { certificate: { observedRevocation } } });
      const header = screen
        .getByRole('heading', { name: token.name })
        .closest('.chakra-modal__header');
      expect(header).toContainElement(screen.getByText(label));
      expect(
        screen.queryByText('Revocation not checked')
      ).not.toBeInTheDocument();
    }
  );

  it('asks for a new status when the operator refreshes the addresses', async () => {
    const refresh = vi.fn();
    renderModal({
      canManageRevocation: true,
      workspaceId: 'workspace-1',
      certOps: {
        certificate: {
          ...certificate,
          fingerprintSha256: 'a'.repeat(64),
          observedRevocation: { verdict: 'disabled' },
        },
        refresh,
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Review addresses' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh' }));
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it('keeps renewal badges in the header and private key in the body', () => {
    renderModal({
      certOps: {
        certificate: {
          ...certificate,
          renewal: { state: 'not-configured' },
          renewalPathState: 'unavailable',
        },
      },
    });
    const header = screen
      .getByRole('heading', { name: token.name })
      .closest('.chakra-modal__header');
    const text = header.textContent;
    expect(text).not.toContain('Agent-local');
    expect(text.indexOf('No auto-renewal')).toBeGreaterThan(
      text.indexOf('Active')
    );
    expect(text.indexOf('No auto-renewal')).toBeLessThan(
      text.indexOf('Renewal path')
    );
    expect(screen.getAllByText('Key locality').length).toBeGreaterThan(0);
  });

  it('shows the full CSR reference beside its source without a workflow action', () => {
    const sourceRef = 'csr:00544aa5-5e4c-4c77-8cc2-4bbdbd11537e';
    renderModal({
      certOps: {
        certificate: { ...certificate, source: 'api', sourceRef },
        certificateCount: 1,
      },
    });

    const sourceRow = screen
      .getByText('Registration source')
      .closest('[data-detail-row]');
    expect(within(sourceRow).getByText('API')).toBeInTheDocument();
    expect(within(sourceRow).getByText(sourceRef)).toBeInTheDocument();
    expect(within(sourceRow).getByTitle(sourceRef)).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Registration source' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('link', { name: 'Start CSR workflow' })
    ).not.toBeInTheDocument();
  });

  it('identifies the selected source when a token references several certificates', () => {
    renderModal({
      managedCertificateId: 'cert-2',
      certOps: { certificate, certificateCount: 2 },
    });
    expect(screen.getByText('Managed certificate ID')).toBeInTheDocument();
    expect(screen.queryByText(/most recently updated/)).not.toBeInTheDocument();
  });

  it('shows asset facts and an explicit CertOps link without blending another identity', () => {
    renderModal({
      token: { ...token, workspace_id: 'ws-shared' },
      certOps: {
        certificate: {
          ...certificate,
          serialNumber: 'unrelated-B-serial',
          fingerprintSha256: 'b'.repeat(64),
        },
        certificateCount: 2,
        ambiguousLink: true,
      },
    });
    expect(
      screen.getByText(/This asset is linked to multiple managed certificates/)
    ).toBeInTheDocument();
    expect(
      screen.getByRole('link', {
        name: 'Choose a certificate in Certificate Management',
      })
    ).toHaveAttribute('href', '/certops/certificates?workspace=ws-shared');
    expect(screen.getByText('token-serial')).toBeInTheDocument();
    expect(screen.queryByText('unrelated-B-serial')).not.toBeInTheDocument();
    expect(screen.queryByText('b'.repeat(64))).not.toBeInTheDocument();
    expect(
      screen.queryByText(/most recently updated active certificate/)
    ).not.toBeInTheDocument();
  });

  it('offers explicit certificate selection and keeps selected certificate facts separate from asset metadata', () => {
    const selectCertificate = vi.fn();
    renderModal({
      certOps: {
        certificate,
        certificates: [
          certificate,
          { ...certificate, id: 'other', serialNumber: 'other-serial' },
        ],
        selectCertificate,
      },
    });
    const selector = screen.getByRole('combobox', {
      name: 'Certificate to inspect',
    });
    expect(selector).toHaveValue(certificate.id);
    expect(screen.queryByText('token-serial')).not.toBeInTheDocument();
    expect(screen.getAllByText('managed-serial').length).toBeGreaterThan(0);
    fireEvent.change(selector, { target: { value: 'other' } });
    expect(selectCertificate).toHaveBeenCalledWith('other');
  });

  it('presents certificate identity, lifecycle summary, and compact vertical content', () => {
    renderModal();

    expect(
      screen.getByRole('heading', { name: 'SSL cert - acme-corp.com' })
    ).toBeInTheDocument();
    expect(
      screen.getByText('Certificate · SSL Certificate')
    ).toBeInTheDocument();
    expect(screen.getByText('CERTIFICATE')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Certificate actions' })
    ).not.toBeInTheDocument();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
    expect(screen.getAllByText('Local agent').length).toBeGreaterThan(0);
    expect(
      screen.getByRole('heading', { name: 'Basic information' })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Certificate details' })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Certificate operations' })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Observed locations' })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Job history' })
    ).toBeInTheDocument();
    expect(screen.getByTestId('certificate-instances')).toHaveAttribute(
      'data-compact',
      'false'
    );
    expect(screen.getByTestId('certificate-timeline')).toHaveAttribute(
      'data-default-latest-expanded',
      'false'
    );
  });

  it('shows alert threshold suggestions for a short certificate lifetime', () => {
    renderModal({
      certOps: {
        certificateCount: 1,
        certificate: {
          ...certificate,
          notBefore: '2026-08-16T00:00:00.000Z',
          notAfter: '2026-09-30T00:00:00.000Z',
        },
      },
    });

    expect(screen.getByText('Suggested alert thresholds')).toBeInTheDocument();
    expect(screen.getByText('14, 9, 4, 1, 0')).toBeInTheDocument();
  });

  it('groups certificate alert state, history and upcoming delivery in one disclosure', async () => {
    renderModal({
      token: {
        ...token,
        alert_state: {
          eligibility: { status: 'suppressed', reason: 'retired_certificate' },
          delivery: {
            status: 'failed',
            next_attempt_at: '2026-09-13T09:00:00.000Z',
          },
        },
      },
    });

    const disclosure = screen.getByRole('button', {
      name: 'Current status',
    });
    const alertHeading = screen.getByRole('heading', {
      name: 'Alerting and alert history',
    });
    expect(alertHeading.closest('section')).not.toBe(
      screen.getByRole('heading', { name: 'Job history' }).closest('section')
    );
    expect(
      screen
        .getByRole('heading', { name: 'Job history' })
        .compareDocumentPosition(disclosure) & Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
    expect(disclosure).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(disclosure);
    expect(disclosure).toHaveAttribute('aria-expanded', 'true');
    expect(await screen.findByTestId('alert-eligibility')).toHaveTextContent(
      'Suppressed'
    );
    expect(screen.getByTestId('alert-delivery')).toHaveTextContent('Failed');
    expect(screen.getAllByText(/Next delivery attempt:/)).toHaveLength(1);
    expect(
      screen.getByRole('heading', { name: 'Job history' })
    ).toBeInTheDocument();
  });

  it('uses at most two columns inside the three certificate information sections', () => {
    renderModal();

    [
      'Basic information',
      'Certificate details',
      'Certificate operations',
    ].forEach(name => {
      const section = screen.getByRole('heading', { name }).closest('section');
      const detailsGrid = section.querySelector('[data-detail-columns="2"]');
      expect(section).toHaveAttribute('data-compact-section', 'true');
      expect(
        section.querySelector('[data-compact-section-heading]')
      ).toBeInTheDocument();
      expect(detailsGrid).toBeInTheDocument();
      expect(detailsGrid).toHaveAttribute('data-section-enclosed', 'true');
      expect(detailsGrid.querySelector('[data-detail-row]')).toHaveAttribute(
        'data-table-style',
        'true'
      );
    });

    const notesSection = screen
      .getByRole('heading', { name: 'Notes' })
      .closest('section');
    expect(within(notesSection).getAllByText('Notes')).toHaveLength(1);
    expect(notesSection).toHaveAttribute('data-compact-section', 'true');
    expect(
      notesSection.querySelector('[data-detail-columns="1"]')
    ).toBeInTheDocument();

    const jobHistorySection = screen
      .getByRole('heading', { name: 'Job history' })
      .closest('section');
    expect(jobHistorySection).toHaveAttribute('data-compact-section', 'true');
    expect(
      jobHistorySection.querySelector('[data-detail-columns="1"]')
    ).toBeInTheDocument();
  });

  it('keeps long values single-line with full-value access in the compact table', () => {
    renderModal();

    const subjectRow = screen.getByText('Subject').closest('[data-detail-row]');
    expect(subjectRow).toHaveAttribute('data-compact-value', 'true');
    expect(screen.getByTitle(token.subject)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));

    expect(
      screen.getByDisplayValue(token.subject).closest('[data-detail-row]')
    ).toHaveAttribute('data-compact-value', 'false');
  });

  it('supports borderless property-value rows for the CertOps modal', () => {
    renderModal({ propertyValueRows: true });

    const subjectRow = screen
      .getByText('Subject :')
      .closest('[data-detail-row]');
    expect(subjectRow).toHaveAttribute('data-property-value-style', 'true');
    expect(screen.queryByTitle(token.subject)).not.toBeInTheDocument();
  });

  it('places certificate locations and sources after notes without filling notes automatically', () => {
    renderModal({
      token: { ...token, notes: '' },
      propertyValueRows: true,
      identityPanel: (
        <section data-testid='identity-panel'>
          <h3>Observed locations</h3>
          <h3>Certificate management</h3>
        </section>
      ),
    });

    const notesSection = screen
      .getByRole('heading', { name: 'Notes' })
      .closest('section');
    const identityPanel = screen.getByTestId('identity-panel');
    expect(notesSection).toHaveTextContent('No notes added.');
    expect(
      notesSection.compareDocumentPosition(identityPanel) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it('keeps certificate and operational fields visible without a technical-details section', () => {
    renderModal();

    expect(screen.getByText('Serial number')).toBeInTheDocument();
    expect(screen.queryByText('Certificate state')).not.toBeInTheDocument();
    expect(screen.getAllByText('Key locality').length).toBeGreaterThan(0);
    expect(screen.getByText('Managed certificate ID')).toBeInTheDocument();
    expect(screen.getByText('SHA-256 fingerprint')).toBeInTheDocument();
    expect(screen.queryByText('Technical details')).not.toBeInTheDocument();
  });

  it('shows the identity UUID separately from the managed certificate ID', () => {
    const identityId = '88888888-3333-4444-8111-000099991111';
    renderModal({ identityId });
    const diagnostics = screen.getByTestId('certificate-diagnostics');
    const row = within(diagnostics)
      .getByText('Certificate identity UUID')
      .closest('[data-detail-row]');
    expect(within(row).getByTitle(identityId)).toBeInTheDocument();
    expect(
      within(row).getByRole('button', {
        name: 'Copy to clipboard',
        hidden: true,
      })
    ).toBeInTheDocument();
    expect(within(row).queryByText(certificate.id)).not.toBeInTheDocument();
  });

  it('places the advanced certificate diagnostics inside Certificate operations', () => {
    renderModal();

    const operations = screen
      .getByRole('heading', { name: 'Certificate operations' })
      .closest('section');
    const diagnostics = screen.getByTestId('certificate-diagnostics');
    expect(operations).toContainElement(diagnostics);
    expect(
      screen.getAllByText('Advanced certificate diagnostics')
    ).toHaveLength(1);
    // Collapsed by default, rendered after the operations rows.
    expect(diagnostics).not.toHaveAttribute('open');
    const lastRow = [...operations.querySelectorAll('[data-detail-row]')]
      .filter(row => !diagnostics.contains(row))
      .pop();
    expect(
      lastRow.compareDocumentPosition(diagnostics) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
    expect(
      within(diagnostics).getByText('SHA-256 fingerprint')
    ).toBeInTheDocument();
    expect(
      within(diagnostics).getByText('Managed certificate ID')
    ).toBeInTheDocument();
  });

  it('links a managed certificate ID to its workspace-scoped CertOps details', () => {
    const linked = {
      ...certificate,
      id: '123e4567-e89b-42d3-a456-426614174000',
    };
    renderModal({
      certOps: { certificate: linked },
      workspaceId: 'workspace/a',
    });
    expect(
      screen.getByRole('link', {
        name: 'Open managed certificate',
        hidden: true,
      })
    ).toHaveAttribute(
      'href',
      '/certops/certificates?certificateId=123e4567-e89b-42d3-a456-426614174000&workspace=workspace%2Fa'
    );
  });

  it('does not offer a details link for an invalid managed certificate ID', () => {
    renderModal();
    expect(
      screen.queryByRole('link', {
        name: 'Open managed certificate',
        hidden: true,
      })
    ).not.toBeInTheDocument();
  });

  it('does not render diagnostics outside the Certificate operations section', () => {
    renderModal();

    const operations = screen
      .getByRole('heading', { name: 'Certificate operations' })
      .closest('section');
    screen.getAllByText('Managed certificate ID').forEach(node => {
      expect(operations).toContainElement(node);
    });
    screen.getAllByText('SHA-256 fingerprint').forEach(node => {
      expect(operations).toContainElement(node);
    });
  });

  it('keeps diagnostics reachable with only the managed certificate ID', () => {
    const idOnly = { id: 'managed-cert-2' };
    renderModal({
      certificate: idOnly,
      certOps: {
        certificate: idOnly,
        certificateCount: 1,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    const operations = screen
      .getByRole('heading', { name: 'Certificate operations' })
      .closest('section');
    const diagnostics = screen.getByTestId('certificate-diagnostics');
    expect(operations).toContainElement(diagnostics);
    expect(screen.getByText('Managed certificate ID')).toBeInTheDocument();
    expect(screen.queryByText('SHA-256 fingerprint')).not.toBeInTheDocument();
  });

  it('keeps diagnostics reachable with only the fingerprint', () => {
    const fingerprintOnly = { fingerprintSha256: 'b'.repeat(64) };
    renderModal({
      certificate: fingerprintOnly,
      certOps: {
        certificate: fingerprintOnly,
        certificateCount: 1,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(
      screen.getByRole('heading', { name: 'Certificate operations' })
    ).toBeInTheDocument();
    expect(screen.getByText('SHA-256 fingerprint')).toBeInTheDocument();
    expect(
      screen.queryByText('Managed certificate ID')
    ).not.toBeInTheDocument();
  });

  it('hides diagnostics for tokens without a managed certificate', () => {
    renderModal({
      certificate: null,
      certOps: {
        certificate: null,
        certificateCount: 0,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(
      screen.queryByText('Advanced certificate diagnostics')
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId('certificate-diagnostics')
    ).not.toBeInTheDocument();
  });

  it('shows diagnostics in the operations section when only diagnostics exist', () => {
    const idOnly = { id: 'managed-cert-3' };
    renderModal({
      compactTableSections: false,
      certificate: idOnly,
      certOps: {
        certificate: idOnly,
        certificateCount: 1,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(
      screen
        .getByRole('heading', { name: 'Certificate operations' })
        .closest('section')
    ).toContainElement(screen.getByTestId('certificate-diagnostics'));
  });
  it('shows managed X.509 expiry once in the Expires tile instead of the asset date', () => {
    const now = Date.now();
    const expiringCertificate = {
      ...certificate,
      status: 'expiring',
      lifecycleStatus: 'active',
      notAfter: new Date(now + 2 * 24 * 60 * 60 * 1000).toISOString(),
    };

    renderModal({
      token: {
        ...token,
        expiresAt: new Date(now - 31 * 24 * 60 * 60 * 1000).toISOString(),
      },
      certOps: {
        certificate: expiringCertificate,
        certificateCount: 1,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(screen.getByText('Active')).toBeInTheDocument();
    expect(screen.queryByText('Expiring')).not.toBeInTheDocument();
    expect(screen.getAllByText('2d left')).toHaveLength(1);
    expect(screen.queryByText('Expired 31d ago')).not.toBeInTheDocument();

    const expiryBadges = Array.from(
      document.querySelectorAll('.chakra-badge')
    ).filter(node => node.textContent === '2d left');
    const statusBadges = Array.from(
      document.querySelectorAll('.chakra-badge')
    ).filter(node => node.textContent === 'Active');

    expect(expiryBadges).toHaveLength(0);
    expect(statusBadges).toHaveLength(1);
    const expiresSummary = screen.getByText('Expires').closest('section');
    expect(within(expiresSummary).getByText('2d left')).toBeInTheDocument();
    expect(screen.queryByText('Valid to')).not.toBeInTheDocument();
    expect(screen.getAllByText('Valid from')).toHaveLength(1);
  });

  it('saves notes without rewriting the groups inherited from discovery', async () => {
    const inherited = {
      ...token,
      contact_group_ids: ['group-1', 'group-2'],
    };
    const notes = 'Rotation is managed by security.';
    updateTokenMock.mockResolvedValue({ ...inherited, notes });
    renderModal({
      token: inherited,
      contactGroups: [
        { id: 'group-1', name: 'Platform On-Call' },
        { id: 'group-2', name: 'Security On-Call' },
      ],
    });

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByLabelText('Notes'), {
      target: { value: notes },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(updateTokenMock).toHaveBeenCalledTimes(1));
    const [id, payload] = updateTokenMock.mock.calls[0];
    expect(id).toBe(inherited.id);
    expect(payload.notes).toBe(notes);
    expect(payload).not.toHaveProperty('contact_group_ids');
    expect(payload).not.toHaveProperty('contact_group_id');
  });

  it('edits and saves every certificate field supported by the previous details modal', async () => {
    const updated = { ...token, name: 'Renamed certificate' };
    const onTokenUpdated = vi.fn();
    updateTokenMock.mockResolvedValue(updated);
    renderModal({
      onTokenUpdated,
      contactGroups: [
        { id: 'group-1', name: 'Platform On-Call' },
        { id: 'group-2', name: 'Security On-Call' },
      ],
    });

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByDisplayValue(token.name), {
      target: { value: 'Renamed certificate' },
    });
    fireEvent.change(screen.getByDisplayValue('Production'), {
      target: { value: 'Production, Edge' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Contact groups' }));
    const platformOptions = screen.getAllByText('Platform On-Call');
    fireEvent.pointerDown(platformOptions[platformOptions.length - 1]);
    fireEvent.pointerDown(screen.getByText('Security On-Call'));
    fireEvent.change(screen.getByDisplayValue('2027-09-02'), {
      target: { value: '2028-10-03' },
    });
    fireEvent.change(
      screen.getByDisplayValue('acme-corp.com, www.acme-corp.com'),
      { target: { value: 'new.example.com, www.new.example.com' } }
    );
    fireEvent.change(screen.getByDisplayValue("Let's Encrypt"), {
      target: { value: 'DigiCert' },
    });
    fireEvent.change(screen.getByDisplayValue('token-serial'), {
      target: { value: 'new-serial' },
    });
    fireEvent.change(
      screen.getByDisplayValue('CN=acme-corp.com, O=Acme Corp'),
      { target: { value: 'CN=new.example.com, O=Acme Corp' } }
    );
    fireEvent.change(
      screen.getByPlaceholderText('Who manages this certificate?'),
      { target: { value: 'Security On-Call' } }
    );
    fireEvent.change(screen.getByDisplayValue('https://acme.example/renew'), {
      target: { value: 'https://new.example.com/renew' },
    });
    fireEvent.change(
      screen.getByDisplayValue('Rotation is managed by the platform team.'),
      { target: { value: 'Rotation is managed by security.' } }
    );
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(updateTokenMock).toHaveBeenCalledWith(
        token.id,
        expect.objectContaining({
          name: 'Renamed certificate',
          section: ['Production', 'Edge'],
          contact_group_id: 'group-2',
          contact_group_ids: ['group-2'],
          expiresAt: '2028-10-03',
          domains: ['new.example.com', 'www.new.example.com'],
          issuer: 'DigiCert',
          serial_number: 'new-serial',
          subject: 'CN=new.example.com, O=Acme Corp',
          contacts: 'Security On-Call',
          renewal_url: 'https://new.example.com/renew',
          notes: 'Rotation is managed by security.',
        })
      );
      expect(onTokenUpdated).toHaveBeenCalledWith(updated);
    });
  });

  it('explains hidden details and skips distribution reads for a viewer', () => {
    renderModal({
      isViewer: true,
      workspaceId: 'workspace-1',
      certOps: {
        certificate: {
          ...certificate,
          sourceRef: null,
          keyReference: null,
          topologyRedacted: true,
        },
      },
    });
    expect(
      screen.getByText(
        /Server names, paths and agent messages are visible to workspace managers/
      )
    ).toBeVisible();
    expect(
      apiClient.get.mock.calls.some(([url]) =>
        url.includes('/distribution-groups')
      )
    ).toBe(false);
  });

  it('keeps distribution visible to managers with read-only asset metadata', async () => {
    renderModal({ isViewer: true, workspaceId: 'workspace-1' }, true);
    await waitFor(() =>
      expect(
        apiClient.get.mock.calls.some(([url]) =>
          url.includes('/distribution-groups')
        )
      ).toBe(true)
    );
    expect(
      screen.queryByText(/Server names, paths and agent messages/)
    ).not.toBeInTheDocument();
  });

  it('keeps an ambiguous link explanation without manager navigation for a viewer', () => {
    renderModal({ isViewer: true, certOps: { ambiguousLink: true } });
    expect(
      screen.getByText(/This asset is linked to multiple managed certificates/)
    ).toBeVisible();
    expect(
      screen.queryByRole('link', {
        name: 'Choose a certificate in Certificate Management',
      })
    ).not.toBeInTheDocument();
  });

  it('preserves the read-only viewer state', () => {
    renderModal({ isViewer: true });

    expect(
      screen.queryByRole('button', { name: 'Edit' })
    ).not.toBeInTheDocument();
    expect(
      screen.getByText('You have read-only access to this asset.')
    ).toBeInTheDocument();
  });

  it('scopes the read-only footer to metadata when showing certificate management', () => {
    renderModal({
      isViewer: true,
      identityPanel: <button>Renewal settings</button>,
    });
    expect(
      screen.getByText('Certificate metadata is read-only.')
    ).toBeVisible();
    expect(
      screen.getByRole('button', { name: 'Renewal settings' })
    ).toBeEnabled();
  });

  it('omits empty summary items, rows, and data-only sections in read mode', () => {
    renderModal({
      token: {
        id: 'sparse-certificate',
        name: 'Sparse certificate',
        category: 'cert',
        type: 'ssl_cert',
        expiresAt: '2027-09-02',
      },
      certificate: null,
      certOps: {
        certificate: null,
        certificateCount: 0,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(
      screen.getByRole('region', { name: 'Important summary' })
    ).toBeInTheDocument();
    expect(screen.getByText('Expires')).toBeInTheDocument();
    expect(screen.queryByText('Valid from')).not.toBeInTheDocument();
    expect(screen.queryByText('Valid to')).not.toBeInTheDocument();
    expect(screen.queryByText('Auto-renewal')).not.toBeInTheDocument();
    expect(screen.queryByText('Key locality')).not.toBeInTheDocument();
    expect(screen.queryByText('Section')).not.toBeInTheDocument();
    expect(screen.getByText('Contact groups')).toBeInTheDocument();
    expect(screen.getByText('Use workspace default')).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Certificate details' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Certificate operations' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Observed locations' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Job history' })
    ).not.toBeInTheDocument();
  });

  it('keeps empty editable asset fields available after entering edit mode', () => {
    renderModal({
      token: {
        id: 'empty-certificate',
        name: 'Empty certificate',
        category: 'cert',
        type: 'ssl_cert',
      },
      certificate: null,
      certOps: {
        certificate: null,
        certificateCount: 0,
        instances: [],
        instancesAvailable: true,
        instancesError: '',
        loading: false,
        error: '',
      },
    });

    expect(
      screen.queryByRole('region', { name: 'Important summary' })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Certificate details' })
    ).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));

    expect(screen.getByText('Section')).toBeInTheDocument();
    expect(screen.getByText('Contact groups')).toBeInTheDocument();
    expect(
      screen.getByRole('heading', { name: 'Certificate details' })
    ).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Notes' })).toBeInTheDocument();
    expect(
      screen.queryByRole('heading', { name: 'Certificate operations' })
    ).not.toBeInTheDocument();
  });
  it('distinguishes unrecorded historical routing from workspace-default routing', () => {
    renderModal({
      token: {
        name: 'Historical certificate',
        category: 'cert',
        type: 'ssl_cert',
      },
      isViewer: true,
    });
    expect(screen.getByText('Contact groups')).toBeInTheDocument();
    expect(
      screen.getByText('Not recorded for this certificate')
    ).toBeInTheDocument();
    expect(screen.queryByText('Use workspace default')).not.toBeInTheDocument();
  });
});
