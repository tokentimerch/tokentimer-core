import { describe, it, expect, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { ChakraProvider } from '@chakra-ui/react';

import {
  JobDetailsButton,
  JobExecutionSummary,
} from '../../src/components/certops/JobDetailsButton.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const {
  useCertOpsIsWorkspaceAdminMock,
  useCertOpsCanManageMock,
  getCertificateMock,
  listTrustAnchorsMock,
} = vi.hoisted(() => ({
  useCertOpsIsWorkspaceAdminMock: vi.fn(),
  useCertOpsCanManageMock: vi.fn(),
  getCertificateMock: vi.fn(),
  listTrustAnchorsMock: vi.fn(),
}));

vi.mock('../../src/utils/WorkspaceContext.jsx', () => ({
  useWorkspace: () => ({ workspaceId: 'ws-1' }),
}));

vi.mock('../../src/components/certops/useCertOps.js', () => ({
  useCertOpsIsWorkspaceAdmin: useCertOpsIsWorkspaceAdminMock,
  useCertOpsCanManage: useCertOpsCanManageMock,
}));

vi.mock('../../src/components/certops/certopsApi.js', () => ({
  getCertificate: getCertificateMock,
}));

vi.mock('../../src/components/certops/certopsTrustAnchorsApi.js', () => ({
  listTrustAnchors: listTrustAnchorsMock,
}));

const ANCHOR_ID = '11111111-1111-4111-8111-111111111111';

function renderSummary(job) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <JobExecutionSummary job={job} agentsById={new Map()} />
          <JobDetailsButton job={job} agentsById={new Map()} />
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

beforeEach(() => {
  useCertOpsIsWorkspaceAdminMock.mockReset();
  useCertOpsCanManageMock.mockReset();
  getCertificateMock.mockReset();
  listTrustAnchorsMock.mockReset();
  useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);
  useCertOpsCanManageMock.mockReturnValue(true);
  listTrustAnchorsMock.mockResolvedValue({ items: [] });
});

describe('JobExecutionSummary appliance distribution', () => {
  const fingerprint = 'a'.repeat(64);
  const confirmed = {
    operation: 'execute-deployment-destination',
    status: 'succeeded',
    resultMetadata: {
      deploymentDestinationExecution: {
        version: 1,
        claimId: 'lease-credential',
        receipt: {
          version: 1,
          outcome: {
            state: 'confirmed',
            verifiedFingerprintSha256: fingerprint,
            verifiedServiceRefs: ['device-portal', 'service-vip'],
            verificationSha256: 'b'.repeat(64),
          },
        },
      },
    },
  };

  it('shows the served fingerprint and exact service references on a completed job', () => {
    renderSummary(confirmed);
    expect(screen.getByText('Served certificate verified')).toBeVisible();
    expect(
      screen.getByText('Verified services device-portal, service-vip')
    ).toBeVisible();
    expect(screen.getByText('Certificate SHA-256 fingerprint')).toBeVisible();
    expect(screen.getByTitle(fingerprint)).toBeVisible();
    expect(screen.queryByText('lease-credential')).toBeNull();
  });

  it('requires reconciliation on uncertain outcomes even without a receipt', () => {
    renderSummary({
      ...confirmed,
      status: 'orphaned_unknown_effect',
      resultMetadata: {},
    });
    expect(screen.getByText(/The appliance may have changed/)).toBeVisible();
    expect(screen.queryByText('Served certificate verified')).toBeNull();
  });

  it('does not show served proof based on a succeeded status alone', () => {
    renderSummary({ ...confirmed, resultMetadata: {} });
    expect(screen.queryByText('Served certificate verified')).toBeNull();
  });
});

describe('Job detail navigation', () => {
  for (const canManage of [true, false]) {
    it(`respects the workspace role for certificate and audit links (manager: ${canManage})`, async () => {
      useCertOpsCanManageMock.mockReturnValue(canManage);
      getCertificateMock.mockResolvedValue({
        certificate: { commonName: 'app.example.com' },
      });
      renderSummary({
        id: 'job-1',
        subjectType: 'managed_certificate',
        subjectId: ANCHOR_ID,
      });
      if (!canManage)
        expect(screen.queryByRole('link')).not.toBeInTheDocument();
      const subject = await screen.findByText('app.example.com');
      expect(Boolean(subject.closest('a'))).toBe(canManage);
      fireEvent.click(screen.getByRole('button', { name: 'Job details' }));
      expect(screen.getByText('Job ID')).toBeInTheDocument();
      expect(Boolean(screen.queryByText('View audit log'))).toBe(canManage);
    });
  }
});

describe('JobExecutionSummary trust-anchor links', () => {
  const trustJob = {
    subjectType: 'trust_anchor',
    subjectId: ANCHOR_ID,
    source: 'api',
    createdAt: '2026-10-10T00:00:00.000Z',
  };

  it('links the trust anchor for workspace admins', async () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(true);
    listTrustAnchorsMock.mockResolvedValue({
      items: [{ id: ANCHOR_ID, name: 'Corp Root CA' }],
    });

    renderSummary(trustJob);

    const link = await screen.findByRole('link', { name: 'Corp Root CA' });
    expect(link).toHaveAttribute(
      'href',
      `/certops/agents?trustAnchorId=${ANCHOR_ID}&workspace=ws-1`
    );
    expect(
      screen.queryByTestId('trust-anchor-access-denied')
    ).not.toBeInTheDocument();
  });

  it('shows an access explanation for managers instead of a link', () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);

    renderSummary(trustJob);

    // Synchronous denial: no first-paint link, no trust-anchor fetch.
    expect(screen.getByTestId('trust-anchor-access-denied')).toHaveTextContent(
      /Only workspace admins can open trust anchors/
    );
    expect(listTrustAnchorsMock).not.toHaveBeenCalled();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('shows an access explanation for viewers instead of a link', () => {
    useCertOpsIsWorkspaceAdminMock.mockReturnValue(false);

    renderSummary(trustJob);

    expect(screen.getByTestId('trust-anchor-access-denied')).toHaveTextContent(
      /Only workspace admins can open trust anchors/
    );
    expect(screen.queryByRole('link', { name: /trust anchor/i })).toBeNull();
  });
});
