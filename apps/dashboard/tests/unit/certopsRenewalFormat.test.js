import { describe, it, expect } from 'vitest';

import {
  RENEWAL_STATES,
  formatDate,
  formatDateTime,
  renewalDescriptor,
} from '../../src/components/certops/certopsFormat';

describe('renewalDescriptor', () => {
  it('announces the renewal window date for an auto certificate', () => {
    const renewsFrom = '2026-08-12T00:00:00.000Z';
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.auto,
      renewsFrom,
      renewBeforeDays: 30,
    });

    expect(descriptor.state).toBe('auto');
    expect(descriptor.label).toBe(`Auto-renews from ${formatDate(renewsFrom)}`);
    expect(descriptor.label).toMatch(/^Auto-renews from \S/);
    expect(descriptor.scheme).toBe('green');
    expect(descriptor.isWarning).toBe(false);
  });

  it('shows the time of day for a fractional-day renewal window', () => {
    const renewsFrom = '2026-08-12T12:00:00.000Z';
    const descriptor = renewalDescriptor({
      state: 'auto',
      renewsFrom,
      renewBeforeDays: 0.5,
    });
    expect(descriptor.label).toBe(
      `Auto-renews from ${formatDateTime(renewsFrom)}`
    );
  });

  it('falls back to a dateless auto label when no window was computed', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.auto,
      renewBeforeDays: 30,
    });

    expect(descriptor.label).toBe('Auto-renews');
    expect(descriptor.help).toMatch(/30 days before expiry/);
  });

  it('warns on an auto certificate whose workspace is paused, without changing the state', () => {
    // The profile itself is genuinely enabled - state stays 'auto' - but the
    // badge must say the workspace kill switch will stop it from actually
    // renewing, rather than silently promising a renewal that will not run.
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.auto,
      renewsFrom: '2026-08-12T00:00:00.000Z',
      renewBeforeDays: 30,
      workspacePaused: true,
    });

    expect(descriptor.state).toBe('auto');
    expect(descriptor.label).toBe('Auto-renew on (workspace paused)');
    expect(descriptor.scheme).toBe('yellow');
    expect(descriptor.isWarning).toBe(true);
    expect(descriptor.help).toMatch(/paused/i);
  });

  it('flags an expired certificate instead of promising a past renewal', () => {
    const renewal = {
      state: RENEWAL_STATES.auto,
      renewsFrom: new Date(Date.now() - 38 * 86400000).toISOString(),
      renewBeforeDays: 30,
      detail: 'Renewal is attempted automatically from 30 days before expiry.',
    };
    const expiredAt = new Date(Date.now() - 8 * 86400000).toISOString();
    const overdue = renewalDescriptor(renewal, expiredAt);

    expect(overdue.state).toBe('auto');
    expect(overdue.label).toBe('Renewal overdue');
    expect(overdue.scheme).toBe('red');
    expect(overdue.isWarning).toBe(true);
    expect(overdue.help).toContain(`expired on ${formatDate(expiredAt)}`);
    // Viewers read this text too, and only managers can open Jobs.
    expect(overdue.help).not.toMatch(/open jobs/i);
    expect(overdue.help).toContain('workspace managers');

    // Inside the renewal window, before expiry, nothing is late yet.
    const valid = renewalDescriptor(
      renewal,
      new Date(Date.now() + 5 * 86400000).toISOString()
    );
    expect(valid.label).toMatch(/^Auto-renews from /);
    expect(valid.scheme).toBe('green');
  });

  it('does not warn about a pause when the workspace is not paused', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.auto,
      renewsFrom: '2026-08-12T00:00:00.000Z',
      renewBeforeDays: 30,
      workspacePaused: false,
    });

    expect(descriptor.label).toMatch(/^Auto-renews from /);
    expect(descriptor.isWarning).toBe(false);
  });

  it('flags not-configured as the only warning-level renewal state', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.notConfigured,
    });

    expect(descriptor.label).toBe('No auto-renewal');
    expect(descriptor.scheme).toBe('orange');
    expect(descriptor.isWarning).toBe(true);
    expect(descriptor.help).toMatch(/will not renew automatically/i);
  });

  it('prefers the server explanation over the generic copy', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.notConfigured,
      detail: 'This certificate will not renew automatically: no ACME command.',
    });

    expect(descriptor.help).toBe(
      'This certificate will not renew automatically: no ACME command.'
    );
  });

  it('presents not-eligible as a neutral monitored-only state', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.notEligible,
    });

    expect(descriptor.label).toBe('Monitored only');
    expect(descriptor.scheme).toBe('gray');
    expect(descriptor.isWarning).toBe(false);
    expect(descriptor.help).toMatch(/does not hold this certificate key/i);
  });

  it('presents not-applicable as neutral', () => {
    const descriptor = renewalDescriptor({
      state: RENEWAL_STATES.notApplicable,
    });

    expect(descriptor.label).toBe('Renewal not applicable');
    expect(descriptor.scheme).toBe('gray');
    expect(descriptor.isWarning).toBe(false);
  });

  it('treats a missing or unrecognized renewal object as a caution, never as healthy', () => {
    for (const renewal of [undefined, null, {}, { state: 'something-new' }]) {
      const descriptor = renewalDescriptor(renewal);
      expect(descriptor.label).toBe('Renewal unknown');
      expect(descriptor.isWarning).toBe(true);
      expect(descriptor.scheme).not.toBe('green');
    }
  });
});
