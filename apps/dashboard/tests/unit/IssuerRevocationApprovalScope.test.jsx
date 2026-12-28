import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';

import JobApprovalScope from '../../src/components/certops/JobApprovalScope.jsx';
import apiClient from '../../src/utils/apiClient';

vi.mock('../../src/utils/apiClient', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}));

const CERT_SHA = 'aa11bb22cc33';
const ISSUER_SHA = 'dd44ee55ff66';

const job = {
  id: 'job-9',
  workspaceId: 'ws-1',
  operation: 'revoke-from-issuer',
  subjectType: 'managed_certificate',
  subjectId: 'cert-1',
  payload: {
    issuerRevocation: {
      certificateSha256: CERT_SHA,
      issuerSha256: ISSUER_SHA,
      directoryUrl: 'https://ca.example/acme/directory/private-path',
      accountUri: 'https://ca.example/acme/acct/secret-account',
      reason: 4,
    },
  },
};

function detail(overrides = {}) {
  return {
    certificate: {
      fingerprintSha256: CERT_SHA,
      commonName: 'shop.example',
      serialNumber: '0F:01',
      issuer: 'Test Issuer CA',
      notAfter: '2027-09-02T00:00:00Z',
      directoryOrigin: 'https://ca.example',
      agentName: 'edge-agent-1',
    },
    deployments: {
      items: [{ id: 'dep-1', label: 'web-1', status: 'active' }],
      total: 1,
    },
    requests: [],
    eligibility: { eligible: false, approvalRequired: true, reasons: [] },
    ...overrides,
  };
}

function renderScope(value = job) {
  return render(
    <ChakraProvider>
      <JobApprovalScope job={value} />
    </ChakraProvider>
  );
}

beforeEach(() => {
  apiClient.get.mockReset();
});

describe('revoke-from-issuer approval scope', () => {
  it('shows the exact certificate, issuer, origin, reason and loaded details', async () => {
    apiClient.get.mockResolvedValue({ data: detail() });
    renderScope();

    expect(await screen.findByText('shop.example')).toBeInTheDocument();
    expect(screen.getByText(CERT_SHA)).toBeInTheDocument();
    expect(screen.getByText(ISSUER_SHA)).toBeInTheDocument();
    expect(screen.getByText('https://ca.example')).toBeInTheDocument();
    expect(screen.getByText('Superseded')).toBeInTheDocument();
    expect(screen.getByText('Known deployments: 1')).toBeInTheDocument();
    expect(screen.getByText('web-1 · active')).toBeInTheDocument();
    expect(
      screen.getByText(/Deployments outside the inventory can exist/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Revocation can interrupt service and cannot be undone/)
    ).toBeInTheDocument();
    expect(apiClient.get).toHaveBeenCalledWith(
      '/api/v1/workspaces/ws-1/certops/certificates/cert-1/issuer-revocation',
      { signal: undefined }
    );
  });

  it('never renders the directory path or the account reference', async () => {
    apiClient.get.mockResolvedValue({ data: detail() });
    const { container } = renderScope();
    await screen.findByText('shop.example');
    expect(container.textContent).not.toContain('private-path');
    expect(container.textContent).not.toContain('secret-account');
  });

  it('still shows the payload facts when the details cannot be loaded', async () => {
    apiClient.get.mockRejectedValue(new Error('network'));
    renderScope();
    expect(
      await screen.findByText(
        'Known deployments could not be loaded. Deployments outside the inventory can exist.'
      )
    ).toBeInTheDocument();
    expect(screen.getByText(CERT_SHA)).toBeInTheDocument();
    expect(screen.getByText(ISSUER_SHA)).toBeInTheDocument();
    expect(screen.getByText('Superseded')).toBeInTheDocument();
    expect(screen.queryByText('shop.example')).not.toBeInTheDocument();
    expect(
      screen.getByText(/Revocation can interrupt service and cannot be undone/)
    ).toBeInTheDocument();
  });

  it('warns when the current certificate differs from the requested one', async () => {
    apiClient.get.mockResolvedValue({
      data: detail({
        certificate: { ...detail().certificate, fingerprintSha256: 'other' },
      }),
    });
    renderScope();
    expect(
      await screen.findByText(
        'The current certificate differs from the one in this request.'
      )
    ).toBeInTheDocument();
    // The name of another certificate must not describe this request.
    expect(screen.queryByText('shop.example')).not.toBeInTheDocument();
  });

  it('refuses to show a scope when the payload is missing', async () => {
    apiClient.get.mockResolvedValue({ data: detail() });
    renderScope({ ...job, payload: {} });
    expect(
      screen.getByText(/The exact certificate for this request is unavailable/)
    ).toBeInTheDocument();
  });
});
