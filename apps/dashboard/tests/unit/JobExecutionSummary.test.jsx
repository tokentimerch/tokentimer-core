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

  const withPlan = {
    ...confirmed,
    payload: {
      deploymentDestination: { version: 1, fingerprintSha256: fingerprint },
      deploymentDestinationExecution: {
        version: 1,
        receipt: {
          version: 1,
          validation: { affectedServiceRefs: ['service-vip', 'device-portal'] },
        },
      },
    },
  };

  it('links the validation once without duplicating timeline events', () => {
    const validationJobId = '12345678-0000-4000-8000-000000000012';
    const job = structuredClone(withPlan);
    job.payload.deploymentDestinationExecution.validationJobId =
      validationJobId;
    job.startedAt = '2026-12-14T08:30:00.000Z';
    job.completedAt = 'invalid';
    const { container } = renderSummary(job);
    expect(
      screen.getByRole('link', { name: 'Review validation job' })
    ).toHaveAttribute(
      'href',
      '/certops/jobs?workspace=ws-1&job=' + validationJobId
    );
    expect(container.querySelector('time')).toBeNull();
    expect(screen.queryByText('Deployment history')).toBeNull();
    expect(screen.queryByText(/Import and binding times/)).toBeNull();
  });
  it.each([{ mode: 'dry-run' }, { workspaceId: 'other' }])(
    'does not confirm a receipt outside this real workspace %#',
    extra => {
      renderSummary({
        ...withPlan,
        ...extra,
        startedAt: '2026-12-14T08:30:00Z',
      });
      expect(screen.queryByText('Deployment history')).toBeNull();
      expect(
        screen.queryByText('Served certificate matches the plan')
      ).toBeNull();
    }
  );

  it('compares the full fingerprint and each service independently of order', () => {
    renderSummary(withPlan);
    expect(
      screen.getByText('Served certificate matches the plan')
    ).toBeVisible();
    expect(screen.getByText('device-portal')).toBeVisible();
    expect(screen.getByText('service-vip')).toBeVisible();
    expect(screen.queryByText('lease-credential')).toBeNull();
  });

  it.each([
    'fingerprint',
    'missing service',
    'duplicate service',
    'missing scope',
    'reconciliation',
  ])('withholds a match for %s', reason => {
    const job = structuredClone(withPlan);
    if (reason === 'fingerprint')
      job.payload.deploymentDestination.fingerprintSha256 = 'b'.repeat(64);
    if (reason === 'missing service')
      job.payload.deploymentDestinationExecution.receipt.validation.affectedServiceRefs.push(
        'extra'
      );
    if (reason === 'duplicate service')
      job.resultMetadata.deploymentDestinationExecution.receipt.outcome.verifiedServiceRefs =
        ['device-portal', 'device-portal'];
    if (reason === 'missing scope') delete job.payload.deploymentDestination;
    if (reason === 'reconciliation') job.needsOperatorReconciliation = true;
    renderSummary(job);
    expect(
      screen.queryByText('Served certificate matches the plan')
    ).toBeNull();
    expect(screen.queryByText('Served certificate verified')).toBeNull();
    if (reason === 'fingerprint' || reason === 'missing service')
      expect(screen.getByRole('alert')).toBeVisible();
    if (reason === 'reconciliation')
      expect(screen.getByText(/read-only observation/)).toBeVisible();
  });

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
