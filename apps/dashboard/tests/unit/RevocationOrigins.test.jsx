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
  agentCheckCommandFor,
  parseRevocationOrigins,
  agentConfigCopyCommandFor,
  agentConfigPathFor,
  agentConfigRestoreCommandFor,
  agentRestartCommandFor,
} from '../../src/components/onboarding/certopsConfig.js';
import {
  REVOCATION_REASONS,
  explainRevocation,
} from '../../src/components/certops/revocationReasons.js';
import {
  formatDateTime,
  observedRevocationDescriptor,
} from '../../src/components/certops/certopsFormat.js';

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
// What the agent reads once the setting is pasted after the first brace of the
// file that the installer writes.
const pasted = setting =>
  JSON.parse(`{\n${setting}\n  "serverUrl": "https://console.example"\n}`);
const setting = () =>
  within(screen.getByTestId('revocation-change')).getByRole('group', {
    name: /Setting to (apply|complete)/,
  }).textContent;
const block = () => {
  const { observedRevocation } = pasted(setting());
  return { observedRevocation };
};
const refresh = () =>
  fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
const guide = readFileSync(
  resolve(__dirname, '../../../../docs/certops/agent/configuration/trust.md'),
  'utf8'
);

// Copying a broken file over the copy would lose the only version that works.
const COPY_STEP =
  'keep a copy of the configuration file. Skip this step if the agent does not run: the copy must be a version that works.';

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
    expect(pasted(swap.setting).observedRevocation).toEqual({
      enabled: true,
      allowedOrigins: [OTHER],
    });
    const off = planRevocationChange(current, {
      enabled: false,
      selected: [ORIGIN],
    });
    expect(off).toMatchObject({ turnsOff: true, removed: [], changed: true });
    // Approved origins stay in the file so monitoring can be turned on again.
    expect(pasted(off.setting).observedRevocation).toEqual({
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
    expect(change.textContent).toContain('Turns off revocation checks');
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

  it.each([false, true])(
    'keeps the draft when a changed address disappears, previously approved %s',
    async previous => {
      const start = agent({
        monitoring: 'enabled',
        approvedOriginCount: previous ? 1 : 0,
        origins: [origin({ approval: previous ? 'approved' : 'not_approved' })],
      });
      answer(start);
      show(<RevocationOriginsPanel workspaceId='w1' />);
      fireEvent.click(
        await screen.findByRole('checkbox', { name: /crl\.internal/ })
      );
      const wanted = block();
      answer({ ...start, origins: [], reportedAt: '2026-01-01T00:10:00Z' });
      refresh();
      await screen.findByText('The agent could not confirm this change');
      expect(block()).toEqual(wanted);
      expect(screen.queryByText('The agent applied this change')).toBeNull();
      answer({
        ...start,
        approvedOriginCount: previous ? 0 : 1,
        origins: [origin({ approval: previous ? 'not_approved' : 'approved' })],
        reportedAt: '2026-01-01T00:20:00Z',
      });
      refresh();
      await screen.findByText('The agent applied this change');
      expect(screen.queryByTestId('revocation-change')).toBeNull();
    }
  );

  it('does not paste an older approval when agent reports disagree', async () => {
    answer(
      agent({
        monitoring: 'enabled',
        approvedOriginCount: 1,
        origins: [
          origin({ approval: 'approved' }),
          origin({ origin: OTHER, approval: 'approved' }),
        ],
      })
    );
    show(<RevocationOriginsPanel workspaceId='w1' />);
    await screen.findByText(/more approved addresses/);
    expect(screen.queryByTestId('revocation-change')).toBeNull();
  });

  it('does not accept confirmation from a partial report', async () => {
    answer(agent());
    show(<RevocationOriginsPanel workspaceId='w1' />);
    fireEvent.click(
      await screen.findByRole('checkbox', { name: /crl\.internal/ })
    );
    get.mockResolvedValueOnce({
      data: {
        items: [
          agent({
            monitoring: 'enabled',
            approvedOriginCount: 1,
            origins: [origin({ approval: 'approved' })],
            reportedAt: '2026-01-01T00:10:00Z',
          }),
        ],
        truncated: true,
      },
    });
    refresh();
    await screen.findByText(/partial list/);
    expect(screen.queryByText('The agent applied this change')).toBeNull();
    expect(
      screen.getByRole('checkbox', { name: /crl\.internal/ }).disabled
    ).toBe(true);
    answer(agent({ reportedAt: '2026-01-01T00:11:00Z' }));
    refresh();
    await screen.findByText(/without all of this change/);
    expect(block().observedRevocation.allowedOrigins).toEqual([ORIGIN]);
  });

  it('does not present a truncated report as a complete scan', async () => {
    get.mockResolvedValueOnce({
      data: { items: [agent({ origins: [] })], truncated: true },
    });
    show(<RevocationOriginsPanel workspaceId='w1' />);
    await screen.findByText(/partial list/);
    expect(screen.queryByText(/No certificate on this agent/)).toBeNull();
  });

  it('explains that a CA can be reported through a certificate it issued', async () => {
    answer();
    show(
      <RevocationOriginsPanel
        workspaceId='w1'
        fingerprintSha256={FINGERPRINT}
      />
    );
    await screen.findByText(/certificate it issued/);
  });

  it('normalizes equivalent addresses before preparing an onboarding config', () => {
    expect(
      parseRevocationOrigins(
        'https://PKI.example.test:443/ https://pki.example.test'
      )
    ).toEqual({ ok: true, origins: ['https://pki.example.test'] });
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

  it('turns monitoring on when an address is approved', async () => {
    answer(agent({ monitoring: 'disabled' }));
    show(<RevocationOriginsPanel workspaceId='w1' />);
    const address = await screen.findByRole('checkbox', {
      name: /crl\.internal/,
    });
    const monitoring = screen.getByRole('checkbox', {
      name: /Check revocation/,
    });
    expect(monitoring.checked).toBe(false);
    fireEvent.click(address);
    expect(monitoring.checked).toBe(true);
    const change = screen.getByTestId('revocation-change');
    expect(change).toHaveTextContent('Turns on revocation checks');
    expect(change).toHaveTextContent(`Approves ${ORIGIN}`);
    expect(block().observedRevocation).toEqual({
      enabled: true,
      allowedOrigins: [ORIGIN],
    });
    expect(change).not.toHaveTextContent('will not be contacted');

    // Turned off on purpose afterwards: the approval stays, without effect.
    fireEvent.click(monitoring);
    expect(address.checked).toBe(true);
    expect(block().observedRevocation).toEqual({
      enabled: false,
      allowedOrigins: [ORIGIN],
    });
    expect(screen.getByTestId('revocation-change')).toHaveTextContent(
      'The approved addresses will not be contacted'
    );

    // Clearing the address leaves nothing to apply.
    fireEvent.click(address);
    expect(screen.queryByTestId('revocation-change')).toBeNull();
    expect(monitoring.checked).toBe(false);
  });

  it('keeps the change and its steps until the agent reports again', async () => {
    const before = agent({ monitoring: 'disabled' });
    answer(before);
    show(<RevocationOriginsPanel workspaceId='w1' />);
    fireEvent.click(
      await screen.findByRole('checkbox', { name: /crl\.internal/ })
    );
    const address = () =>
      screen.getByRole('checkbox', { name: /crl\.internal/ });

    answer({ ...before });
    refresh();
    await screen.findByText(/^No new report since /);
    expect(
      screen.getByText(/may keep the agent stopped: repeat step 4/)
    ).toBeTruthy();
    expect(address().checked).toBe(true);
    expect(block().observedRevocation.allowedOrigins).toEqual([ORIGIN]);

    // A failed refresh loses nothing either.
    get.mockRejectedValueOnce(new Error('offline'));
    refresh();
    await screen.findByText('Could not load the revocation addresses.');
    expect(address().checked).toBe(true);

    // The agent restarted, but the file was not saved.
    answer({ ...before, reportedAt: '2026-01-01T00:05:00Z' });
    refresh();
    await screen.findByText(/reported again, without all of this change/);
    expect(address().checked).toBe(true);
    expect(block().observedRevocation.enabled).toBe(true);

    answer(
      agent({
        monitoring: 'enabled',
        approvedOriginCount: 1,
        origins: [origin({ approval: 'approved' })],
        reportedAt: '2026-01-01T00:10:00Z',
      })
    );
    refresh();
    await screen.findByText('The agent applied this change');
    expect(screen.queryByTestId('revocation-change')).toBeNull();

    // The next report is shown as it is: the old choice does not come back.
    answer({ ...before, reportedAt: '2026-01-01T00:15:00Z' });
    refresh();
    await waitFor(() => expect(address().checked).toBe(false));
    expect(screen.queryByTestId('revocation-change')).toBeNull();
    expect(screen.queryByText('The agent applied this change')).toBeNull();
  });

  it.each([
    ['linux', 'linux', 'active', 'activating'],
    ['win32', 'windows', 'Running', 'Stopped'],
  ])('leads through the edit on %s', async (platform, os, running, stopped) => {
    answer(agent({ platform }));
    show(<RevocationOriginsPanel workspaceId='w1' />);
    fireEvent.click(
      await screen.findByRole('checkbox', { name: /crl\.internal/ })
    );
    const change = screen.getByTestId('revocation-change');
    const steps = [
      COPY_STEP,
      agentConfigCopyCommandFor(os),
      agentConfigPathFor(os),
      'Already in the file:',
      'Not in the file:',
      agentRestartCommandFor(os),
      agentCheckCommandFor(os),
      `${running}: the agent runs. Its log may still show older errors.`,
      `Any other state, such as ${stopped}:`,
      agentConfigRestoreCommandFor(os),
      'scans its certificates when it starts',
    ].map(text => {
      expect(change).toHaveTextContent(text);
      return change.textContent.indexOf(text);
    });
    expect(steps).toEqual([...steps].sort((a, b) => a - b));
    expect(change).toHaveTextContent('Do not add a second observedRevocation');
    expect(change).not.toHaveTextContent('next scan');
    // The check waits: just after the restart, a broken agent still looks fine.
    expect(agentCheckCommandFor(os)).toMatch(/^(sleep|Start-Sleep) 3; /);
  });

  it('shows the same setting and commands as the operator guide', () => {
    // The example is inside a numbered step, which indents it.
    const example = guide
      .match(/```json\n( +"observedRevocation": \{\n[^`]*?)\n *```/)[1]
      .replace(/^ {3}/gm, '');
    const { allowedOrigins } = pasted(example).observedRevocation;
    expect(
      planRevocationChange(agent({ monitoring: 'disabled' }), {
        enabled: true,
        selected: allowedOrigins,
      }).setting
    ).toBe(example);
    expect(guide.replace(/\s+/g, ' ')).toContain(COPY_STEP);
    for (const os of ['linux', 'windows'])
      for (const command of [
        agentConfigCopyCommandFor(os),
        agentConfigPathFor(os),
        agentConfigRestoreCommandFor(os),
        agentRestartCommandFor(os),
        agentCheckCommandFor(os),
      ])
        expect(guide).toContain(command);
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

  it('says how to turn the checks on again for approved addresses', async () => {
    answer(
      agent({
        monitoring: 'disabled',
        approvedOriginCount: 1,
        origins: [origin({ approval: 'approved' })],
      })
    );
    show(
      <CertificateRevocationSection
        certificate={{
          ...certificate,
          observedRevocation: { verdict: 'disabled' },
        }}
        workspaceId='w1'
        canManage
      />
    );
    fireEvent.click(screen.getByRole('button', { name: 'Review addresses' }));
    const address = await screen.findByRole('checkbox', {
      name: /crl\.internal/,
    });
    // Nothing is left to approve, so the advice must name the switch.
    expect(address.checked).toBe(true);
    expect(screen.queryByTestId('revocation-change')).toBeNull();
    const name = 'Check revocation on this agent';
    expect(screen.getByTestId('revocation-check')).toHaveTextContent(
      `Select Review addresses, then turn on ${name}.`
    );
    expect(guide).toContain(
      `Select **Review addresses** and turn on **${name}**.`
    );
    fireEvent.click(screen.getByRole('checkbox', { name }));
    expect(screen.getByTestId('revocation-change')).toHaveTextContent(
      'Turns on revocation checks'
    );
    expect(block().observedRevocation).toEqual({
      enabled: true,
      allowedOrigins: [ORIGIN],
    });
  });

  it.each([
    ['revoked', 'Revoked'],
    ['issuer_revoked', 'CA revoked'],
    ['good', 'Revocation checked'],
  ])('gives the result and its time for a %s verdict', (verdict, label) => {
    const checkedAt = new Date(Date.now() - 3600000).toISOString();
    show(
      <CertificateRevocationSection
        certificate={{
          ...certificate,
          observedRevocation: {
            verdict,
            chainStatus: 'valid',
            checkedAt,
            validUntil: new Date(Date.now() + 3600000).toISOString(),
          },
        }}
        workspaceId='w1'
        canManage
      />
    );
    const section = screen.getByTestId('revocation-check');
    expect(within(section).getByText(label)).toBeTruthy();
    expect(section).toHaveTextContent(`Checked: ${formatDateTime(checkedAt)}.`);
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

  it('asks the window around it for the new status on a refresh', async () => {
    answer(agent());
    const onRefresh = vi.fn();
    show(
      <CertificateRevocationSection
        certificate={certificate}
        workspaceId='w1'
        canManage
        onRefresh={onRefresh}
      />
    );
    fireEvent.click(screen.getByRole('button', { name: 'Review addresses' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh' }));
    expect(onRefresh).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
  });

  it('says when a revocation was confirmed before the checks stopped', () => {
    const checkedAt = new Date(Date.now() - 3600000).toISOString();
    const lastVerified = {
      verdict: 'revoked',
      chainStatus: 'valid',
      checkedAt,
      validUntil: new Date(Date.now() + 3600000).toISOString(),
    };
    const section = observedRevocation => (
      <CertificateRevocationSection
        certificate={{ ...certificate, observedRevocation }}
        workspaceId='w1'
        canManage
      />
    );
    const { unmount } = show(section({ verdict: 'disabled', lastVerified }));
    expect(screen.getByTestId('revocation-check')).toHaveTextContent(
      `The last completed check, on ${formatDateTime(checkedAt)}, found a revocation.`
    );
    unmount();
    show(section({ verdict: 'disabled' }));
    expect(screen.getByTestId('revocation-check')).not.toHaveTextContent(
      'found a revocation'
    );
  });
});

describe('revocation status help', () => {
  const adverse = {
    lastVerified: {
      verdict: 'revoked',
      chainStatus: 'valid',
      checkedAt: '2026-01-01T00:00:00Z',
      validUntil: '2026-01-02T00:00:00Z',
    },
  };

  it.each([
    ['turned off', { verdict: 'disabled' }],
    ['not configured', { verdict: 'not_configured' }],
    ['turned off after a revocation', { verdict: 'disabled', ...adverse }],
    [
      'not configured after a revocation',
      { verdict: 'not_configured', ...adverse },
    ],
  ])('names the place to act when checks are %s', (_name, result) => {
    answer(agent());
    const { help } = observedRevocationDescriptor(
      result,
      Date.parse('2026-01-01T12:00:00Z')
    );
    show(
      <CertificateRevocationSection
        certificate={{
          fingerprintSha256: FINGERPRINT,
          observedRevocation: result,
        }}
        workspaceId='w1'
        canManage
      />
    );
    const [, section, button] = help.match(/in (.+) → (.+)\.$/);
    expect(screen.getByText(section)).toBeTruthy();
    expect(screen.getByRole('button', { name: button })).toBeTruthy();
    expect(screen.getByTestId('revocation-check')).toHaveTextContent(
      `Select ${button}`
    );
    expect(help).not.toMatch(/origin|responder/i);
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
