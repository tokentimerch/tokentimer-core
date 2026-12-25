import { ChakraProvider } from '@chakra-ui/react';
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { get } = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../../src/utils/apiClient', () => ({ default: { get } }));

import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme';
import {
  CertificateRevocationSection,
  KnownRevocationOrigins,
  RevocationOriginsPanel,
} from '../../src/components/certops/RevocationOrigins.jsx';
import { planRevocationChange } from '../../src/components/certops/revocationOriginsPlan.js';
import {
  REVOCATION_REASONS,
  explainRevocation,
} from '../../src/components/certops/revocationReasons.js';
import { observedRevocationDescriptor } from '../../src/components/certops/certopsFormat.js';

const contract = JSON.parse(
  readFileSync(
    resolve(
      __dirname,
      '../../../../packages/contracts/certops/observed-revocation-reasons.json'
    ),
    'utf8'
  )
);
const FINGERPRINT = 'a'.repeat(64);
const ORIGIN = 'http://crl.internal.example';
const OTHER = 'http://ocsp.internal.example';
const origin = (over = {}) => ({
  origin: ORIGIN,
  approval: 'not_approved',
  kinds: ['crl'],
  certificateAuthorities: ['Example Issuing CA'],
  outcomes: ['origin_not_allowed'],
  certificateCount: 3,
  lastSeenAt: '2026-01-01T00:00:00Z',
  ...over,
});
const agent = (over = {}) => ({
  agentId: 'web-1',
  name: 'web-1',
  hostname: 'web-1.example',
  platform: 'linux',
  status: 'active',
  monitoring: 'not_configured',
  reportsAddresses: true,
  approvedOriginCount: 0,
  reportedAt: '2026-01-01T00:00:00Z',
  origins: [origin()],
  certificateEndpoints: [
    {
      url: `${ORIGIN}/ca.crl`,
      origin: ORIGIN,
      kind: 'crl',
      source: 'leaf',
      ca: 'Example Issuing CA',
      approval: 'not_approved',
      outcome: 'origin_not_allowed',
    },
  ],
  certificateEndpointCount: 1,
  ...over,
});
const answer = (...items) =>
  get.mockResolvedValue({ data: { items, truncated: false } });
const wrap = ui => (
  <ChakraProvider>
    <DashboardThemeProvider>{ui}</DashboardThemeProvider>
  </ChakraProvider>
);
const show = ui => render(wrap(ui));
const block = () =>
  JSON.parse(
    within(screen.getByTestId('revocation-change')).getByRole('group', {
      name: /Setting to (apply|complete)/,
    }).textContent
  );

beforeEach(() => {
  get.mockReset();
});
afterEach(cleanup);

describe('revocation reasons', () => {
  it('explains every published code with a cause and a next action', () => {
    expect(Object.keys(REVOCATION_REASONS).sort()).toEqual(
      contract.reasons.map(({ code }) => code).sort()
    );
    for (const reason of Object.values(REVOCATION_REASONS))
      for (const field of ['title', 'cause', 'action'])
        expect(reason[field]).toMatch(/\S/);
    expect(
      new Set(Object.values(REVOCATION_REASONS).map(({ title }) => title)).size
    ).toBe(contract.reasons.length);
  });

  it('has every message in the operator guide', () => {
    const guide = readFileSync(
      resolve(
        __dirname,
        '../../../../docs/certops/agent/configuration/trust.md'
      ),
      'utf8'
    );
    const expired = {
      verdict: 'good',
      chainStatus: 'valid',
      checkedAt: '2026-01-01T00:00:00Z',
      validUntil: '2026-01-01T01:00:00Z',
    };
    for (const { title } of [
      ...Object.values(REVOCATION_REASONS),
      explainRevocation(expired),
      explainRevocation(null),
    ])
      expect(guide).toContain(`| **${title}** |`);
  });

  it('never shows an unresolved state as healthy', () => {
    const now = Date.parse('2026-01-01T00:30:00Z');
    const verdict = {
      disabled: 'disabled',
      not_configured: 'not_configured',
      observation_invalid: 'invalid_observation',
    };
    for (const { code } of [...contract.reasons, { code: 'from_the_future' }]) {
      const result = {
        verdict: verdict[code] || 'unknown',
        chainStatus: 'unknown',
        checkedAt: '2026-01-01T00:00:00Z',
        reasonCode: code,
      };
      expect(observedRevocationDescriptor(result, now).scheme).not.toBe(
        'green'
      );
      expect(explainRevocation(result, now).action).toMatch(/\S/);
    }
    const good = {
      verdict: 'good',
      chainStatus: 'valid',
      checkedAt: '2026-01-01T00:00:00Z',
      validUntil: '2026-01-01T01:00:00Z',
    };
    expect(explainRevocation(good, now)).toBeNull();
    expect(explainRevocation(good, now + 86400000).code).toBe('check_outdated');
    expect(explainRevocation(good, now - 86400000).code).toBe(
      'observation_invalid'
    );
    expect(explainRevocation(null).code).toBeNull();
    // An older server sends no reason.
    expect(explainRevocation({ verdict: 'disabled' }).code).toBe(
      'monitoring_disabled'
    );
    expect(explainRevocation({ verdict: 'unknown' }).code).toBe(
      'reason_not_reported'
    );
  });
});

describe('planRevocationChange', () => {
  it('prepares approval, removal, and deactivation', () => {
    const current = agent({
      monitoring: 'enabled',
      approvedOriginCount: 2,
      origins: [origin({ approval: 'approved' }), origin({ origin: OTHER })],
    });
    const swap = planRevocationChange(current, {
      enabled: true,
      selected: [OTHER],
    });
    expect(swap).toMatchObject({
      added: [OTHER],
      removed: [ORIGIN],
      changed: true,
      leavesUnchecked: false,
    });
    expect(JSON.parse(swap.json)).toEqual({
      observedRevocation: { enabled: true, allowedOrigins: [OTHER] },
    });
    const off = planRevocationChange(current, {
      enabled: false,
      selected: [ORIGIN],
    });
    expect(off).toMatchObject({ turnsOff: true, removed: [], changed: true });
    // Approved origins stay in the file so monitoring can be turned on again.
    expect(JSON.parse(off.json).observedRevocation).toEqual({
      enabled: false,
      allowedOrigins: [ORIGIN],
    });
    expect(
      planRevocationChange(current, { enabled: true, selected: [ORIGIN] })
        .changed
    ).toBe(false);
  });
});

describe('RevocationOriginsPanel', () => {
  it('selects nothing by default and prepares the block after a choice', async () => {
    answer(agent());
    show(
      <RevocationOriginsPanel
        workspaceId='w1'
        fingerprintSha256={FINGERPRINT}
      />
    );
    const choice = await screen.findByRole('checkbox', {
      name: /crl\.internal/,
    });
    expect(get).toHaveBeenCalledWith(
      '/api/v1/workspaces/w1/certops/revocation-origins',
      expect.objectContaining({ params: { fingerprintSha256: FINGERPRINT } })
    );
    expect(choice.checked).toBe(false);
    expect(screen.queryByTestId('revocation-change')).toBeNull();
    expect(screen.getByText(`${ORIGIN}/ca.crl`).closest('a')).toBeNull();
    fireEvent.click(choice);
    expect(block()).toEqual({
      observedRevocation: { enabled: true, allowedOrigins: [ORIGIN] },
    });
    const change = screen.getByTestId('revocation-change');
    expect(change.textContent).toContain('Not applied yet');
    expect(change.textContent).toContain(
      'sudo systemctl restart tokentimer-agent'
    );
    expect(change.textContent).toContain('trustAnchorFiles');
    expect(change.textContent).not.toContain('then add the addresses');
  });

  it('prepares removal and deactivation, and warns about unlisted origins', async () => {
    answer(
      agent({
        platform: 'win32',
        monitoring: 'enabled',
        approvedOriginCount: 3,
        origins: [origin({ approval: 'approved', outcomes: ['answered'] })],
      })
    );
    show(<RevocationOriginsPanel workspaceId='w1' />);
    fireEvent.click(
      await screen.findByRole('checkbox', { name: /crl\.internal/ })
    );
    let change = screen.getByTestId('revocation-change');
    expect(change.textContent).toContain(`Stops approving ${ORIGIN}`);
    expect(change.textContent).toContain('Keep 2 other approved addresses');
    // The shown list lacks these addresses: it must not read as complete.
    expect(change.textContent).toContain('then add the addresses you keep');
    expect(
      within(change).getByRole('group', { name: /Setting to complete/ })
    ).toBeTruthy();
    expect(change.textContent).toContain('Restart-Service TokenTimerAgent');
    fireEvent.click(screen.getByRole('checkbox', { name: /Check revocation/ }));
    change = screen.getByTestId('revocation-change');
    expect(change.textContent).toContain('Turns revocation monitoring off');
    expect(block().observedRevocation.enabled).toBe(false);
  });

  it('explains an older agent instead of offering an incomplete change', async () => {
    answer(
      agent({ reportsAddresses: false, approvedOriginCount: null, origins: [] })
    );
    show(<RevocationOriginsPanel workspaceId='w1' />);
    await screen.findByTestId('revocation-agent-older');
    expect(screen.queryByRole('checkbox')).toBeNull();
  });

  it('says that addresses are unknown and still prepares deactivation', async () => {
    answer(
      agent({
        monitoring: 'enabled',
        reportsAddresses: false,
        approvedOriginCount: 2,
        origins: [],
        certificateEndpoints: [],
        certificateEndpointCount: null,
      })
    );
    show(
      <RevocationOriginsPanel
        workspaceId='w1'
        fingerprintSha256={FINGERPRINT}
      />
    );
    await screen.findByTestId('revocation-addresses-unknown');
    expect(screen.getByText(/did not list the addresses/)).toBeTruthy();
    expect(screen.queryByText(/found no CRL or OCSP address/)).toBeNull();
    expect(screen.queryByText(/No certificate on this agent/)).toBeNull();
    fireEvent.click(screen.getByRole('checkbox', { name: /Check revocation/ }));
    expect(screen.getByTestId('revocation-change').textContent).toContain(
      'Keep 2 other approved addresses'
    );
  });

  it('says when a certificate has no address', async () => {
    answer(
      agent({
        origins: [],
        certificateEndpoints: [],
        certificateEndpointCount: 0,
      })
    );
    show(
      <RevocationOriginsPanel
        workspaceId='w1'
        fingerprintSha256={FINGERPRINT}
      />
    );
    await screen.findByText(/found no CRL or OCSP address/);
  });

  it('keeps agents apart and drops a selection after a refresh', async () => {
    answer(
      agent(),
      agent({
        agentId: 'web-2',
        name: 'web-2',
        origins: [origin({ origin: OTHER })],
      })
    );
    show(<RevocationOriginsPanel workspaceId='w1' />);
    fireEvent.click(
      await screen.findByRole('checkbox', { name: /crl\.internal/ })
    );
    fireEvent.change(screen.getByRole('combobox'), {
      target: { value: 'web-2' },
    });
    expect(
      screen.queryByRole('checkbox', { name: /crl\.internal/ })
    ).toBeNull();
    expect(
      screen.getByRole('checkbox', { name: /ocsp\.internal/ }).checked
    ).toBe(false);
    answer(
      agent({
        monitoring: 'enabled',
        approvedOriginCount: 1,
        origins: [origin({ approval: 'approved' })],
      })
    );
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() =>
      expect(
        screen.getByRole('checkbox', { name: /crl\.internal/ }).checked
      ).toBe(true)
    );
    expect(screen.queryByTestId('revocation-change')).toBeNull();
  });

  it('reports a load failure', async () => {
    get.mockRejectedValue(new Error('offline'));
    show(<RevocationOriginsPanel workspaceId='w1' />);
    await screen.findByText('Could not load the revocation addresses.');
  });
});

describe('CertificateRevocationSection', () => {
  const certificate = {
    fingerprintSha256: FINGERPRINT.match(/../g).join(':'),
    observedRevocation: {
      verdict: 'unknown',
      chainStatus: 'valid',
      checkedAt: '2026-01-01T00:00:00Z',
      reasonCode: 'responder_unreachable',
    },
  };

  it('loads addresses only when a manager asks for them', async () => {
    answer(agent());
    show(
      <CertificateRevocationSection
        certificate={certificate}
        workspaceId='w1'
        canManage
      />
    );
    expect(screen.getByText('Server unreachable')).toBeTruthy();
    expect(get).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Review addresses' }));
    await screen.findByTestId('revocation-origins');
  });

  it('tells a viewer the reason without requesting addresses', () => {
    show(
      <CertificateRevocationSection
        certificate={certificate}
        workspaceId='w1'
        canManage={false}
      />
    );
    expect(screen.getByText(/Ask a workspace manager/)).toBeTruthy();
    expect(screen.queryByRole('button')).toBeNull();
    expect(get).not.toHaveBeenCalled();
  });
});

describe('KnownRevocationOrigins', () => {
  it('adds and removes a found origin without losing typed ones', async () => {
    answer(agent());
    const onChange = vi.fn();
    const { rerender } = show(
      <KnownRevocationOrigins
        workspaceId='w1'
        value='http://typed.example'
        onChange={onChange}
      />
    );
    fireEvent.click(await screen.findByRole('checkbox', { name: ORIGIN }));
    expect(onChange).toHaveBeenLastCalledWith(
      `http://typed.example\n${ORIGIN}`
    );
    rerender(
      wrap(
        <KnownRevocationOrigins
          workspaceId='w1'
          value={`http://typed.example\n${ORIGIN}`}
          onChange={onChange}
        />
      )
    );
    fireEvent.click(screen.getByRole('checkbox', { name: ORIGIN }));
    expect(onChange).toHaveBeenLastCalledWith('http://typed.example');
  });
});
