import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';

import RenewalBadge from '../../src/components/certops/RenewalBadge.jsx';
import { RENEWAL_STATES } from '../../src/components/certops/certopsFormat.js';

function renderBadge(renewal) {
  return render(
    <ChakraProvider>
      <RenewalBadge renewal={renewal} />
    </ChakraProvider>
  );
}

describe('RenewalBadge', () => {
  it('opens the warning explanation when the shared badge is hovered', async () => {
    renderBadge({ state: RENEWAL_STATES.notConfigured });
    fireEvent.pointerOver(screen.getByText('No auto-renewal'));
    expect(await screen.findByRole('tooltip')).toHaveTextContent(
      /will not renew automatically/i
    );
  });
  it('renders the auto-renewal window date', () => {
    renderBadge({
      state: RENEWAL_STATES.auto,
      renewsFrom: '2026-08-12T00:00:00.000Z',
      renewBeforeDays: 30,
    });

    expect(screen.getByText(/^Auto-renews from /)).toBeInTheDocument();
  });

  it('shows an overdue renewal once the certificate has expired', () => {
    render(
      <ChakraProvider>
        <RenewalBadge
          renewal={{
            state: RENEWAL_STATES.auto,
            renewsFrom: '2026-08-12T00:00:00.000Z',
            renewBeforeDays: 30,
          }}
          notAfter='2026-09-11T00:00:00.000Z'
        />
      </ChakraProvider>
    );

    expect(screen.getByText('Renewal overdue')).toBeInTheDocument();
    expect(screen.queryByText(/^Auto-renews from /)).toBeNull();
  });

  it('exposes the not-configured warning to assistive tech without a hover', () => {
    renderBadge({ state: RENEWAL_STATES.notConfigured });

    expect(screen.getByText('No auto-renewal')).toBeInTheDocument();
    expect(
      screen.getByLabelText(/will not renew automatically and will expire/i)
    ).toBeInTheDocument();
  });

  it('renders observed-only certificates as a neutral monitored-only badge', () => {
    renderBadge({ state: RENEWAL_STATES.notEligible });

    expect(screen.getByText('Monitored only')).toBeInTheDocument();
    expect(
      screen.getByLabelText(/does not hold this certificate key/i)
    ).toBeInTheDocument();
  });

  it('distinguishes a deliberately switched-off certificate from a misconfigured one', () => {
    renderBadge({ state: RENEWAL_STATES.disabled });

    expect(screen.getByText('Auto-renewal off')).toBeInTheDocument();
    // Must not reuse the not-configured copy: that tells the operator to go fix
    // a profile, which is wrong when they switched it off on purpose.
    expect(screen.queryByText('No auto-renewal')).not.toBeInTheDocument();
    expect(screen.getByLabelText(/switched off/i)).toBeInTheDocument();
  });

  it('never renders a reassuring badge when the API omits the renewal field', () => {
    renderBadge(undefined);

    expect(screen.getByText('Renewal unknown')).toBeInTheDocument();
  });

  it('warns when an auto-renewing certificate belongs to a paused workspace', () => {
    renderBadge({
      state: RENEWAL_STATES.auto,
      renewsFrom: '2026-08-12T00:00:00.000Z',
      renewBeforeDays: 30,
      workspacePaused: true,
    });

    expect(
      screen.getByText('Auto-renew on (workspace paused)')
    ).toBeInTheDocument();
    expect(screen.getByLabelText(/paused/i)).toBeInTheDocument();
  });
});
