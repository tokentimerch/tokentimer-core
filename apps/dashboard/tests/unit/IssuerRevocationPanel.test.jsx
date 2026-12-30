import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';

import IssuerRevocationPanel from '../../src/components/certops/IssuerRevocationPanel.jsx';
import IssuerRevocationRequestDialog from '../../src/components/certops/IssuerRevocationRequestDialog.jsx';
import { pendingReasonLabel } from '../../src/components/certops/certopsJobsFormat.js';
import { revocationPollMs } from '../../src/components/certops/issuerRevocationFormat.js';
import apiClient from '../../src/utils/apiClient';

vi.mock('../../src/utils/apiClient', () => ({
  default: { get: vi.fn(), post: vi.fn() },
}));

const WS = 'ws-1';
const CERT_ID = 'cert-1';
const BASE = `/api/v1/workspaces/${WS}/certops/certificates/${CERT_ID}/issuer-revocation`;
const FP = 'AA:BB:CC:DD';
const OLD_FP = '11:22:33:44';

const CERT = {
  fingerprintSha256: FP,
  commonName: 'shop.example',
  serialNumber: '0F:01',
  issuer: 'Test Issuer CA',
  notAfter: '2027-09-02T00:00:00Z',
  directoryOrigin: 'https://ca.example',
  agentName: 'edge-agent-1',
};

const NO_OBSERVATION = null;
const POLL_MS = 15000;

function overview(patch = {}) {
  return {
    eligibility: { eligible: true, approvalRequired: false, reasons: [] },
    certificate: CERT,
    deployments: {
      items: [
        {
          id: 'dep-1',
          label: 'web-1',
          status: 'active',
          lastSeenAt: '2026-12-01T10:00:00Z',
        },
      ],
      total: 1,
    },
    requests: [],
    ...patch,
  };
}

function request(sections = {}) {
  return {
    jobId: 'job-1',
    jobStatus: 'succeeded',
    reason: 1,
    replaced: false,
    certificate: CERT,
    request: {
      state: 'done',
      by: 'Ana Admin',
      at: '2026-12-01T10:00:00Z',
      clearedAt: null,
      clearedMessage: null,
    },
    approval: { state: 'not_required', by: null, at: null },
    caResponse: { state: 'none', at: null },
    confirmation: {
      state: 'not_started',
      startedAt: null,
      deadlineAt: null,
      nextCheckAt: null,
      checkInProgress: false,
      confirmedAt: null,
      lastObservation: NO_OBSERVATION,
    },
    actions: { reconfirm: false, cancel: false, checkNow: false },
    ...sections,
  };
}

function httpError(status, data = {}) {
  return Object.assign(new Error(`HTTP ${status}`), {
    response: { status, data },
  });
}

function renderPanel() {
  return render(
    <ChakraProvider>
      <IssuerRevocationPanel workspaceId={WS} certificateId={CERT_ID} />
    </ChakraProvider>
  );
}

async function flush() {
  await act(async () => {
    await Promise.resolve();
  });
}

function mockOverview(value) {
  apiClient.get.mockResolvedValue({ data: value });
}

function openRequestDialog() {
  fireEvent.click(
    screen.getByRole('button', { name: 'Request CA revocation' })
  );
  return screen.getByRole('dialog');
}

beforeEach(() => {
  apiClient.get.mockReset();
  apiClient.post.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('IssuerRevocationPanel: loading and absence', () => {
  it('renders nothing when the endpoint answers 404', async () => {
    apiClient.get.mockRejectedValue(
      httpError(404, { code: 'CERTOPS_ISSUER_REVOCATION_UNAVAILABLE' })
    );
    renderPanel();
    await flush();
    expect(apiClient.get).toHaveBeenCalledWith(BASE, { signal: undefined });
    expect(screen.queryByText('CA revocation')).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('stays hidden if the first read fails without evidence of a request', async () => {
    apiClient.get.mockRejectedValueOnce(httpError(500));
    renderPanel();
    await flush();
    expect(screen.queryByText(/CA revocation/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('keeps known requests and offers retry if a refresh fails', async () => {
    mockOverview(
      overview({ requests: [request({ actions: { checkNow: true } })] })
    );
    renderPanel();
    const check = await screen.findByRole('button', {
      name: 'Check status now',
    });
    apiClient.post.mockResolvedValueOnce({ data: {} });
    apiClient.get.mockRejectedValueOnce(httpError(500));
    fireEvent.click(check);
    expect(
      await screen.findByText('CA revocation status could not be loaded.')
    ).toBeInTheDocument();

    mockOverview(overview());
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(
      await screen.findByRole('button', { name: 'Request CA revocation' })
    ).toBeInTheDocument();
  });
});

describe('IssuerRevocationPanel: eligibility', () => {
  const withoutReceipt = {
    certificate: null,
    eligibility: {
      eligible: false,
      approvalRequired: false,
      reasons: [{ code: 'receipt_missing', message: 'No issuance record.' }],
    },
  };

  it('stays hidden for a certificate without an issuance record or a request', async () => {
    mockOverview(overview(withoutReceipt));
    renderPanel();
    await flush();
    expect(apiClient.get).toHaveBeenCalledTimes(1);
    expect(screen.queryByText('CA revocation')).not.toBeInTheDocument();
    expect(screen.queryByText('Not available now')).not.toBeInTheDocument();
  });

  it('keeps showing a request after a renewal without an issuance record', async () => {
    mockOverview(
      overview({ ...withoutReceipt, requests: [request({ replaced: true })] })
    );
    renderPanel();
    expect(await screen.findByText('CA revocation')).toBeInTheDocument();
    expect(screen.getByText('No issuance record.')).toBeInTheDocument();
    expect(screen.getByText(/Confirmed revocation/)).toBeInTheDocument();
  });

  it('names the CA address and the agent to managers only', async () => {
    mockOverview(overview());
    const { unmount } = renderPanel();
    expect(
      await screen.findByText(
        'CA directory: https://ca.example. Agent: edge-agent-1.'
      )
    ).toBeInTheDocument();
    unmount();

    // What a viewer receives.
    mockOverview(
      overview({
        certificate: { ...CERT, directoryOrigin: null, agentName: null },
        deployments: { items: [], total: 1 },
        requests: [request()],
        topologyRedacted: true,
      })
    );
    renderPanel();
    expect(
      await screen.findByText(
        'The CA address, agent and server names are visible to workspace managers.'
      )
    ).toBeInTheDocument();
    expect(screen.queryByText(/CA directory:|Agent:/)).not.toBeInTheDocument();
  });

  it('shows the request button when eligible', async () => {
    mockOverview(overview());
    renderPanel();
    expect(
      await screen.findByRole('button', { name: 'Request CA revocation' })
    ).toBeInTheDocument();
  });

  it('hides the button and lists every reason message when not eligible', async () => {
    mockOverview(
      overview({
        eligibility: {
          eligible: false,
          approvalRequired: true,
          reasons: [
            { code: 'agent_unavailable', message: 'The agent is gone.' },
            { code: 'role_required', message: 'A manager must request this.' },
            { code: 'request_exists', message: 'A request is already open.' },
          ],
        },
      })
    );
    renderPanel();
    expect(await screen.findByText('The agent is gone.')).toBeInTheDocument();
    expect(
      screen.getByText('A manager must request this.')
    ).toBeInTheDocument();
    expect(screen.getByText('A request is already open.')).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Request CA revocation' })
    ).not.toBeInTheDocument();
  });
});

describe('IssuerRevocationPanel: request dialog', () => {
  it('lists every reason option with unspecified as default', async () => {
    mockOverview(overview());
    renderPanel();
    await screen.findByRole('button', { name: 'Request CA revocation' });
    const dialog = openRequestDialog();
    const select = within(dialog).getByRole('combobox');
    expect(select).toHaveValue('0');
    const labels = within(select)
      .getAllByRole('option')
      .map(option => option.textContent);
    expect(labels).toEqual([
      'Unspecified',
      'Key compromise',
      'Affiliation changed',
      'Superseded',
      'Cessation of operation',
    ]);
  });

  it('shows the exact certificate, deployments, warning and approval note', async () => {
    mockOverview(overview());
    renderPanel();
    await screen.findByRole('button', { name: 'Request CA revocation' });
    const dialog = openRequestDialog();
    await waitFor(() =>
      expect(
        within(dialog).getByRole('heading', { name: 'Certificate identity' })
      ).toBeVisible()
    );
    expect(within(dialog).getByText(FP)).toBeInTheDocument();
    expect(within(dialog).getByText('shop.example')).toBeInTheDocument();
    expect(within(dialog).getByText('0F:01')).toBeInTheDocument();
    expect(
      within(dialog).getByText('Known deployments: 1')
    ).toBeInTheDocument();
    expect(within(dialog).getByText('web-1')).toBeInTheDocument();
    expect(
      within(dialog).queryByText('2027-09-02T00:00:00Z')
    ).not.toBeInTheDocument();
    expect(
      within(dialog).getByText(/Deployments outside the inventory can exist/)
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(/cannot be undone\. Certificate files,/)
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(
        'No second approval is required before the request is sent.'
      )
    ).toBeInTheDocument();
  });

  it('keeps submit disabled until the confirmation box is checked', async () => {
    mockOverview(overview());
    renderPanel();
    await screen.findByRole('button', { name: 'Request CA revocation' });
    const dialog = openRequestDialog();
    const submit = within(dialog).getByRole('button', {
      name: 'Request revocation',
    });
    expect(submit).toBeDisabled();
    fireEvent.click(within(dialog).getByRole('checkbox'));
    expect(submit).toBeEnabled();
  });

  it('sends the exact fingerprint and one idempotency key, and keeps the key on retry', async () => {
    mockOverview(overview());
    apiClient.post
      .mockRejectedValueOnce(
        httpError(500, { error: 'The CA service is busy. Try again.' })
      )
      .mockResolvedValueOnce({ data: { job: { id: 'job-1' } } });
    renderPanel();
    await screen.findByRole('button', { name: 'Request CA revocation' });
    const dialog = openRequestDialog();
    fireEvent.change(within(dialog).getByRole('combobox'), {
      target: { value: '1' },
    });
    fireEvent.click(within(dialog).getByRole('checkbox'));
    const submit = within(dialog).getByRole('button', {
      name: 'Request revocation',
    });

    fireEvent.click(submit);
    expect(
      await within(dialog).findByText('The CA service is busy. Try again.')
    ).toBeInTheDocument();
    fireEvent.click(submit);
    await waitFor(() => expect(apiClient.post).toHaveBeenCalledTimes(2));

    const [firstUrl, firstBody] = apiClient.post.mock.calls[0];
    const [, secondBody] = apiClient.post.mock.calls[1];
    expect(firstUrl).toBe(BASE);
    expect(firstBody).toEqual({
      confirmed: true,
      expectedFingerprintSha256: FP,
      reason: 1,
      idempotencyKey: expect.stringMatching(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
      ),
    });
    expect(secondBody.idempotencyKey).toBe(firstBody.idempotencyKey);
  });

  it('sends one request on a double click', async () => {
    mockOverview(overview());
    let release;
    apiClient.post.mockImplementation(
      () =>
        new Promise(resolve => {
          release = resolve;
        })
    );
    renderPanel();
    await screen.findByRole('button', { name: 'Request CA revocation' });
    const dialog = openRequestDialog();
    fireEvent.click(within(dialog).getByRole('checkbox'));
    const submit = within(dialog).getByRole('button', {
      name: 'Request revocation',
    });
    fireEvent.click(submit);
    fireEvent.click(submit);
    expect(apiClient.post).toHaveBeenCalledTimes(1);
    await act(() => {
      release({ data: { job: { id: 'job-1' } } });
    });
  });
});

describe('IssuerRevocationPanel: the four stages', () => {
  it('never presents an accepted request as revoked', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            jobStatus: 'succeeded',
            caResponse: { state: 'accepted', at: '2026-12-01T10:05:00Z' },
            confirmation: {
              state: 'checking',
              startedAt: '2026-12-01T10:05:00Z',
              deadlineAt: '2026-12-08T10:05:00Z',
              nextCheckAt: '2026-12-01T10:10:00Z',
              checkInProgress: false,
              confirmedAt: null,
              lastObservation: {
                verdict: 'good',
                chainStatus: 'valid',
                checkedAt: '2026-12-01T10:06:00Z',
                validUntil: null,
                detail: null,
              },
            },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText('The CA accepted the request.')
    ).toBeInTheDocument();
    expect(
      screen.getByText('Not confirmed yet. Checking the published CA status.')
    ).toBeInTheDocument();
    expect(
      screen.queryByText('Revocation confirmed by the published CA status.')
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/Published status: not revoked at the last check\./)
    ).toBeInTheDocument();
    expect(screen.queryByText(/^Revoked/)).not.toBeInTheDocument();
  });

  it('says no_reply may have reached the CA and never promises an automatic resend', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            jobStatus: 'orphaned_unknown_effect',
            caResponse: { state: 'no_reply', at: null },
            confirmation: {
              state: 'checking',
              startedAt: null,
              deadlineAt: '2026-12-08T10:05:00Z',
              nextCheckAt: null,
              checkInProgress: false,
              confirmedAt: null,
              lastObservation: null,
            },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(
        /The CA outcome is unknown\. The request may have reached the CA/
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText(/TokenTimer never resends it automatically/)
    ).toBeInTheDocument();
    expect(
      screen.getByText('No check result yet.', { exact: false })
    ).toBeInTheDocument();
  });

  it.each([
    ['not_sent', 'The request was not sent. A new request can be made.'],
    ['rejected', 'The CA rejected the request. A new request can be made.'],
  ])(
    'tells the operator a new request can be made for %s',
    async (state, text) => {
      mockOverview(
        overview({
          requests: [
            request({
              caResponse: { state, at: null },
              request: {
                state: 'done',
                by: 'Ana',
                at: null,
                clearedAt: null,
                clearedMessage: null,
              },
            }),
          ],
        })
      );
      renderPanel();
      expect(await screen.findByText(text)).toBeInTheDocument();
    }
  );

  it('tells the operator to confirm with the CA when the deadline passed', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            caResponse: { state: 'accepted', at: null },
            confirmation: {
              state: 'deadline_passed',
              startedAt: null,
              deadlineAt: '2026-12-08T10:05:00Z',
              nextCheckAt: null,
              checkInProgress: false,
              confirmedAt: null,
              lastObservation: null,
            },
            actions: { reconfirm: false, cancel: false, checkNow: true },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(
        /If the certificate is not revoked, revoke it directly with the CA/
      )
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Check status now' })
    ).toBeInTheDocument();
  });

  it('shows confirmed revocation only with the confirmed state', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            caResponse: { state: 'accepted', at: null },
            confirmation: {
              state: 'confirmed',
              startedAt: null,
              deadlineAt: null,
              nextCheckAt: null,
              checkInProgress: false,
              confirmedAt: '2026-12-01T11:00:00Z',
              lastObservation: {
                verdict: 'revoked',
                chainStatus: 'valid',
                checkedAt: '2026-12-01T11:00:00Z',
                validUntil: '2026-12-02T00:00:00Z',
                detail: null,
              },
            },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(
        'Revocation confirmed by the published CA status.'
      )
    ).toBeInTheDocument();
  });

  it('explains a replaced certificate by its fingerprint', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            replaced: true,
            certificate: { ...CERT, fingerprintSha256: OLD_FP },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(/concerns the previous certificate/)
    ).toBeInTheDocument();
    expect(screen.getByText(OLD_FP)).toBeInTheDocument();
  });
});

describe('IssuerRevocationPanel: cleared and reconfirmation', () => {
  it('says why a request ended without being sent', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            jobStatus: 'rejected',
            request: {
              state: 'cancelled',
              by: 'Ana Admin',
              at: '2026-12-01T10:00:00Z',
              clearedAt: null,
              clearedMessage: 'The certificate changed. Nothing was sent.',
            },
            approval: { state: 'not_given', by: null, at: null },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText('The certificate changed. Nothing was sent.')
    ).toBeInTheDocument();
    expect(
      screen.getByText('Not given before the request ended')
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: 'Confirm again' })
    ).not.toBeInTheDocument();
  });

  it('resets consent when the fingerprint changes during review', () => {
    const scene = fingerprintSha256 => (
      <ChakraProvider>
        <IssuerRevocationRequestDialog
          mode='new'
          workspaceId={WS}
          certificateId={CERT_ID}
          overview={overview({ certificate: { ...CERT, fingerprintSha256 } })}
          onClose={vi.fn()}
          onDone={vi.fn()}
        />
      </ChakraProvider>
    );
    const { rerender } = render(scene(FP));
    fireEvent.click(screen.getByRole('checkbox'));
    expect(
      screen.getByRole('button', { name: 'Request revocation' })
    ).toBeEnabled();
    rerender(scene(OLD_FP));
    expect(screen.getByRole('checkbox')).not.toBeChecked();
    expect(
      screen.getByRole('button', { name: 'Request revocation' })
    ).toBeDisabled();
    expect(apiClient.post).not.toHaveBeenCalled();
  });

  it('does not promise checks after retirement', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            confirmation: {
              state: 'checking',
              agentRetired: true,
              nextCheckAt: '2026-12-01T10:00:00Z',
            },
            actions: { checkNow: true },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(/Check the status directly with the CA/)
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Next check|Checking continues|Check status now/)
    ).not.toBeInTheDocument();
  });

  it('explains a queued check while it is in progress', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            confirmation: { state: 'checking', checkInProgress: true },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(/A status check is queued or running/)
    ).toBeInTheDocument();
  });

  it('shows only recognized guidance and never claims an unsent job was processed', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            caResponse: {
              state: 'not_sent',
              reasonCode: 'issuer_origin_denied',
            },
          }),
          request({
            jobId: 'job-2',
            caResponse: { state: 'not_sent', reasonCode: 'private-detail' },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(/Check the approved CA directory origin/)
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/Processed by the agent|private-detail/)
    ).not.toBeInTheDocument();
  });

  it('explains the cleared request and reopens the dialog in review mode', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            request: {
              state: 'cleared',
              by: 'Ana Admin',
              at: '2026-12-01T10:00:00Z',
              clearedAt: '2026-12-02T09:00:00Z',
              clearedMessage:
                'The approval setting changed. The requester must review and confirm this revocation again.',
            },
            certificate: { fingerprintSha256: FP, commonName: CERT.commonName },
            approval: { state: 'cleared', by: null, at: null },
            actions: { reconfirm: true, cancel: true, checkNow: false },
          }),
        ],
      })
    );
    renderPanel();
    expect(
      await screen.findByText(
        'The approval setting changed. The requester must review and confirm this revocation again.'
      )
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Confirm again' }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).queryByRole('combobox')).not.toBeInTheDocument();
    expect(within(dialog).getByText('Key compromise')).toBeInTheDocument();
    expect(within(dialog).getByText('https://ca.example')).toBeInTheDocument();
    expect(within(dialog).getByText('edge-agent-1')).toBeInTheDocument();
    expect(within(dialog).getByText('web-1')).toBeInTheDocument();
    expect(
      pendingReasonLabel({ code: 'issuer_revocation_confirmation_required' })
    ).toBe('Confirmation cleared');

    fireEvent.click(within(dialog).getByRole('checkbox'));
    fireEvent.click(
      within(dialog).getByRole('button', { name: 'Confirm revocation request' })
    );
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(`${BASE}/job-1/confirm`, {
        confirmed: true,
        expectedFingerprintSha256: FP,
      })
    );
  });
});

describe('IssuerRevocationPanel: actions', () => {
  it('runs a check now and reloads', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            actions: { reconfirm: false, cancel: false, checkNow: true },
          }),
        ],
      })
    );
    apiClient.post.mockResolvedValue({ status: 202, data: { job: {} } });
    renderPanel();
    fireEvent.click(
      await screen.findByRole('button', { name: 'Check status now' })
    );
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(`${BASE}/job-1/check`, {})
    );
    await waitFor(() => expect(apiClient.get).toHaveBeenCalledTimes(2));
  });

  it('asks for confirmation before cancelling and then cancels the job', async () => {
    mockOverview(
      overview({
        requests: [
          request({
            actions: { reconfirm: false, cancel: true, checkNow: false },
          }),
        ],
      })
    );
    apiClient.post.mockResolvedValue({ data: { job: {} } });
    renderPanel();
    fireEvent.click(
      await screen.findByRole('button', { name: 'Cancel request' })
    );
    const dialog = await screen.findByRole('alertdialog');
    expect(apiClient.post).not.toHaveBeenCalled();
    fireEvent.click(
      within(dialog).getByRole('button', { name: 'Keep request' })
    );
    await waitFor(() =>
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument()
    );
    expect(apiClient.post).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Cancel request' }));
    fireEvent.click(
      within(await screen.findByRole('alertdialog')).getByRole('button', {
        name: 'Cancel request',
      })
    );
    await waitFor(() =>
      expect(apiClient.post).toHaveBeenCalledWith(
        `/api/v1/workspaces/${WS}/certops/jobs/job-1/cancel`
      )
    );
  });
});

describe('IssuerRevocationPanel: polling', () => {
  it('refreshes only while a request is live and stops when hidden or unmounted', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    mockOverview(
      overview({
        requests: [
          request({
            request: {
              state: 'waiting',
              by: 'Ana',
              at: null,
              clearedAt: null,
              clearedMessage: null,
            },
          }),
        ],
      })
    );
    const { unmount } = renderPanel();
    await flush();
    expect(apiClient.get).toHaveBeenCalledTimes(1);

    act(() => {
      vi.advanceTimersByTime(POLL_MS);
    });
    expect(apiClient.get).toHaveBeenCalledTimes(2);

    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'hidden',
    });
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
      vi.advanceTimersByTime(POLL_MS * 3);
    });
    expect(apiClient.get).toHaveBeenCalledTimes(2);
    delete document.visibilityState;

    unmount();
    act(() => {
      vi.advanceTimersByTime(POLL_MS * 3);
    });
    expect(apiClient.get).toHaveBeenCalledTimes(2);
  });

  it('refreshes slowly between scheduled checks and after a lost reply', () => {
    const state = (confirmation, caResponse = 'accepted') => [
      request({
        confirmation: { state: confirmation, checkInProgress: false },
        caResponse: { state: caResponse, at: null },
      }),
    ];
    expect(revocationPollMs(state('checking'))).toBe(60000);
    expect(revocationPollMs(state('not_started', 'no_reply'))).toBe(60000);
    expect(revocationPollMs(state('confirmed'))).toBe(0);
    expect(revocationPollMs(state('deadline_passed'))).toBe(0);
    expect(revocationPollMs(undefined)).toBe(0);
  });

  it('does not poll when no request is live', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    mockOverview(
      overview({
        requests: [
          request({
            request: {
              state: 'done',
              by: 'Ana',
              at: null,
              clearedAt: null,
              clearedMessage: null,
            },
          }),
        ],
      })
    );
    renderPanel();
    await flush();
    act(() => {
      vi.advanceTimersByTime(POLL_MS * 4);
    });
    expect(apiClient.get).toHaveBeenCalledTimes(1);
  });
});
