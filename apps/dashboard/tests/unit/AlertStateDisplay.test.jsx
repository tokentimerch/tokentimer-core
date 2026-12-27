import { fireEvent, render, screen, within } from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import AlertStateDisplay, {
  AlertEligibilityOverview,
  AlertUpcomingSection,
  contactGroupWarning,
  getUpcomingThresholds,
  sortEligibilityRecords,
} from '../../src/components/AlertStateDisplay.jsx';
import AssetInventoryTable from '../../src/components/AssetInventoryTable.jsx';

function renderDisplay(alertState, props = {}) {
  return render(
    <ChakraProvider>
      <MemoryRouter>
        <AlertStateDisplay
          alertState={alertState}
          {...props}
        />
      </MemoryRouter>
    </ChakraProvider>
  );
}

describe('AlertStateDisplay', () => {
  it('does not promise fallback when one of several assigned groups is blocked', () => {
    const message = contactGroupWarning({
      status: 'blocked',
      eligible_channels: [],
      contact_group_id: 'email',
      unreachable_contact_group: {
        id: 'phone',
        name: 'Operations',
        reason: 'whatsapp_unavailable',
      },
    });
    expect(message).toContain('Check the sender and message template');
    expect(message).not.toContain('Alerts go to the default group');
  });

  it('says why nobody is alerted instead of calling the asset quiet', () => {
    const eligibility = {
      status: 'blocked',
      reason: 'no_eligible_channels',
      effective_threshold: 7,
      days_until_expiry: 5,
      contact_group_id: 'web',
      contact_group_name: 'Web team',
      unreachable_contact_group: {
        id: 'web',
        name: 'Web team',
        reason: 'no_recipient',
      },
    };
    renderDisplay({ eligibility });
    const panel = within(screen.getByTestId('alert-eligibility'));
    expect(panel.getByText('Blocked')).toBeInTheDocument();
    expect(
      panel.getByText(
        'Contact group Web team has no contact or webhook that can receive alerts. Nobody can be alerted.'
      )
    ).toBeInTheDocument();
    expect(contactGroupWarning({ status: 'blocked' })).toBe(
      'No contact group is set.'
    );
    expect(contactGroupWarning({ status: 'due' })).toBeNull();
  });

  it('keeps the warning visible while the default group takes over', () => {
    renderDisplay({
      eligibility: {
        status: 'due',
        reason: 'threshold_reached',
        effective_threshold: 7,
        days_until_expiry: 5,
        contact_group_id: 'ops',
        contact_group_name: 'Operations',
        unreachable_contact_group: {
          id: 'web',
          name: 'Web team',
          reason: 'recipients_not_confirmed',
        },
      },
    });
    expect(
      screen.getByText(
        'Contact group Web team has only contacts who have not confirmed their address or who declined alerts. Alerts go to the default group, Operations.'
      )
    ).toBeInTheDocument();
  });

  it('labels a blocked WhatsApp attempt accurately after email delivered', () => {
    renderDisplay({ eligibility: { status: 'due', effective_threshold: 1, days_until_expiry: 1 },
      delivery: { status: 'partial', latest_attempt: { id: 103, channel: 'whatsapp', status: 'failed',
        error_message: 'NO_VERIFIED_RECIPIENTS', attempted_at: '2026-11-02T12:00:00Z' } } });
    const delivery = within(screen.getByTestId('alert-delivery'));
    expect(delivery.getByText('Partially delivered')).toBeInTheDocument();
    expect(delivery.getByText(/Last attempt: WhatsApp/)).toBeInTheDocument();
    expect(delivery.queryByText(/Last delivery/)).not.toBeInTheDocument();
  });
  it('renders a compact current-status view without repeating badge prose', () => {
    renderDisplay(
      {
        eligibility: {
          status: 'due',
          reason: 'threshold_reached',
          effective_threshold: 7,
          days_until_expiry: 5,
          eligible_channels: ['email', 'webhooks'],
        },
        delivery: {
          status: 'failed',
          reason: 'retry_scheduled',
          created_at: '2026-09-13T07:45:00.000Z',
          latest_attempt: {
            id: 101,
            channel: 'email',
            attempted_at: '2026-09-13T08:00:00.000Z',
          },
          next_attempt_at: '2026-09-13T09:00:00.000Z',
        },
      },
      {}
    );

    const eligibility = within(screen.getByTestId('alert-eligibility'));
    const delivery = within(screen.getByTestId('alert-delivery'));
    expect(eligibility.getByText('Due')).toBeInTheDocument();
    expect(eligibility.getByText('Expires in: 5 days')).toBeInTheDocument();
    expect(
      eligibility.getByText('Current threshold: 7 days before expiry')
    ).toBeInTheDocument();
    expect(
      eligibility.getByText('Channels: Email, Webhooks')
    ).toBeInTheDocument();
    expect(delivery.getByText('Failed')).toBeInTheDocument();
    expect(delivery.getByText(/Last attempt: Email ·/)).toBeInTheDocument();
    expect(
      delivery.queryByText(/Previous alert:/)
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(/7 days before expiry has been reached/)
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/Latest alert:/)).not.toBeInTheDocument();
    expect(screen.queryByText(/attempt is scheduled/)).not.toBeInTheDocument();
  });

  it('labels delivery as a previous alert when thresholds differ', () => {
    renderDisplay({
      eligibility: {
        status: 'due',
        reason: 'threshold_reached',
        effective_threshold: 7,
        days_until_expiry: 5,
      },
      delivery: {
        status: 'sent',
        threshold_days: 14,
        latest_attempt: {
          id: 55,
          channel: 'email',
          attempted_at: '2026-09-01T08:00:00.000Z',
        },
      },
    });
    const delivery = within(screen.getByTestId('alert-delivery'));
    expect(
      delivery.getByText('Previous alert: 14 days before expiry')
    ).toBeInTheDocument();
    expect(delivery.getByText(/Last attempt: Email ·/)).toBeInTheDocument();
    expect(
      within(screen.getByTestId('alert-eligibility')).getByText(
        'Current threshold: 7 days before expiry'
      )
    ).toBeInTheDocument();
  });

  it('omits Previous alert when delivery and eligibility thresholds match', () => {
    renderDisplay({
      eligibility: {
        status: 'due',
        effective_threshold: 0,
        days_until_expiry: 0,
      },
      delivery: {
        status: 'sent',
        threshold_days: 0,
        latest_attempt: {
          id: 56,
          channel: 'email',
          attempted_at: '2026-09-15T08:00:00.000Z',
        },
      },
    });
    expect(screen.queryByText(/Previous alert:/)).not.toBeInTheDocument();
    expect(screen.getByText('Current threshold: Expiry day')).toBeInTheDocument();
  });

  it('calls queue timestamps Last queue attempt without a delivery-log id', () => {
    renderDisplay({
      eligibility: { status: 'due', effective_threshold: 7, days_until_expiry: 5 },
      delivery: {
        status: 'failed',
        last_attempt_at: '2026-09-13T08:00:00.000Z',
        latest_attempt: { id: null, attempted_at: '2026-09-13T08:00:00.000Z' },
      },
    });
    const delivery = within(screen.getByTestId('alert-delivery'));
    expect(delivery.getByText(/Last queue attempt ·/)).toBeInTheDocument();
    expect(delivery.queryByText(/Last delivery/)).not.toBeInTheDocument();
    expect(
      delivery.queryByText(/View in audit logs/)
    ).not.toBeInTheDocument();
  });

  it('labels discarded queue dispositions without implying a send', () => {
    renderDisplay({
      eligibility: { status: 'due', effective_threshold: 7, days_until_expiry: 5 },
      delivery: {
        status: 'discarded',
        reason: 'endpoint_recovered',
        last_attempt_at: '2026-09-13T08:00:00.000Z',
        latest_attempt: { id: null, attempted_at: '2026-09-13T08:00:00.000Z' },
      },
    });
    const delivery = within(screen.getByTestId('alert-delivery'));
    expect(delivery.getByText(/Discarded ·/)).toBeInTheDocument();
    expect(delivery.queryByText(/Last delivery/)).not.toBeInTheDocument();
    expect(delivery.queryByText(/Last queue attempt/)).not.toBeInTheDocument();
  });

  it('does not render an audit-log link for a real delivery-log id', () => {
    renderDisplay({
      eligibility: { status: 'due', effective_threshold: 7, days_until_expiry: 5 },
      delivery: {
        status: 'failed',
        latest_attempt: {
          id: 101,
          channel: 'email',
          attempted_at: '2026-09-13T08:00:00.000Z',
        },
      },
    });
    expect(
      screen.queryByText(/View in audit logs/)
    ).not.toBeInTheDocument();
  });

  it('lists upcoming thresholds and delivery retries in Upcoming', () => {
    render(
      <ChakraProvider>
        <AlertUpcomingSection
          alertState={{
            eligibility: {
              status: 'outside_threshold',
              days_until_expiry: 20,
              effective_thresholds: [30, 14, 7, 1, 0],
              metadata: { expiration_date: '2026-10-05' },
            },
            delivery: { next_attempt_at: '2026-09-13T09:00:00.000Z' },
          }}
        />
      </ChakraProvider>
    );

    expect(screen.getByText(/Next threshold:/)).toBeInTheDocument();
    expect(screen.getByText(/14 days before expiry/)).toBeInTheDocument();
    expect(screen.getByText(/Then:/)).toBeInTheDocument();
    expect(screen.getByText(/Next delivery attempt:/)).toBeInTheDocument();
  });

  it('says when no further thresholds are configured', () => {
    render(
      <ChakraProvider>
        <AlertUpcomingSection
          alertState={{
            eligibility: {
              status: 'due',
              days_until_expiry: 0,
              effective_threshold: 0,
              effective_thresholds: [7, 0],
            },
            delivery: null,
          }}
        />
      </ChakraProvider>
    );
    expect(
      screen.getByText('No further thresholds configured')
    ).toBeInTheDocument();
  });

  it('computes upcoming thresholds after the active window', () => {
    expect(
      getUpcomingThresholds({
        days_until_expiry: 5,
        effective_thresholds: [30, 14, 7, 1, 0],
        metadata: { expiration_date: '2026-09-20' },
      }).map(item => item.threshold)
    ).toEqual([1, 0]);
  });

  it('renders suppressed eligibility without delivery prose', () => {
    renderDisplay({
      eligibility: {
        status: 'suppressed',
        reason: 'no_eligible_channels',
        effective_threshold: 0,
        days_until_expiry: 0,
        eligible_channels: [],
      },
      delivery: {
        status: 'sent',
        latest_attempt: {
          id: 9,
          channel: 'email',
          attempted_at: '2026-09-12T08:00:00.000Z',
        },
      },
    });

    expect(screen.getByText('Suppressed')).toBeInTheDocument();
    expect(screen.getByText('Expires today')).toBeInTheDocument();
    expect(screen.getByText('Sent')).toBeInTheDocument();
    expect(
      screen.queryByText(/no eligible recipients or channels/)
    ).not.toBeInTheDocument();
    expect(screen.queryByText('The alert was delivered.')).not.toBeInTheDocument();
  });

  it('shows outside-threshold current status without next-evaluation prose', () => {
    renderDisplay({
      eligibility: {
        status: 'outside_threshold',
        reason: 'threshold_not_reached',
        effective_threshold: null,
        next_threshold: 30,
        next_evaluation_at: '2026-10-01',
        days_until_expiry: 45,
        eligible_channels: ['email'],
      },
      delivery: null,
    });

    expect(screen.getByText('Outside threshold')).toBeInTheDocument();
    expect(screen.getByText('No alert')).toBeInTheDocument();
    expect(screen.getByText('No delivery yet')).toBeInTheDocument();
    expect(
      screen.queryByText(/Next eligibility evaluation/)
    ).not.toBeInTheDocument();
  });
});

describe('AlertEligibilityOverview', () => {
  it('keeps eligibility and latest delivery visible as separate columns', () => {
    render(
      <ChakraProvider>
        <MemoryRouter>
          <AlertEligibilityOverview
            tokens={[
              {
                id: 17,
                name: 'Production key',
                alert_state: {
                  eligibility: {
                    status: 'suppressed',
                    reason: 'retired_certificate',
                    effective_threshold: null,
                    days_until_expiry: -3,
                  },
                  delivery: {
                    status: 'sent',
                    latest_attempt: {
                      id: 102,
                      attempted_at: '2026-09-12T08:00:00.000Z',
                    },
                  },
                },
              },
            ]}
          />
        </MemoryRouter>
      </ChakraProvider>
    );

    expect(screen.getAllByText('Suppressed').length).toBeGreaterThan(0);
    expect(screen.getAllByText('Sent').length).toBeGreaterThan(0);
  });

  it('lists due assets first by default', () => {
    render(
      <ChakraProvider>
        <MemoryRouter>
          <AlertEligibilityOverview
            tokens={[
              {
                id: 1,
                name: 'Zeta outside',
                alert_state: {
                  eligibility: {
                    status: 'outside_threshold',
                    days_until_expiry: 40,
                  },
                  delivery: { status: 'pending' },
                },
              },
              {
                id: 2,
                name: 'Alpha due',
                alert_state: {
                  eligibility: {
                    status: 'due',
                    days_until_expiry: 5,
                  },
                  delivery: { status: 'failed' },
                },
              },
            ]}
          />
        </MemoryRouter>
      </ChakraProvider>
    );

    const assetLinks = screen.getAllByRole('link').map(node => node.textContent);
    expect(assetLinks.indexOf('Alpha due')).toBeLessThan(
      assetLinks.indexOf('Zeta outside')
    );
  });

  it('sorts by asset name when the Asset column is clicked', () => {
    render(
      <ChakraProvider>
        <MemoryRouter>
          <AlertEligibilityOverview
            tokens={[
              {
                id: 1,
                name: 'Zeta due',
                alert_state: {
                  eligibility: { status: 'due', days_until_expiry: 2 },
                  delivery: { status: 'pending' },
                },
              },
              {
                id: 2,
                name: 'Alpha due',
                alert_state: {
                  eligibility: { status: 'due', days_until_expiry: 8 },
                  delivery: { status: 'pending' },
                },
              },
            ]}
          />
        </MemoryRouter>
      </ChakraProvider>
    );

    fireEvent.click(screen.getByLabelText('Sort by Asset'));
    const assetLinks = screen.getAllByRole('link').map(node => node.textContent);
    expect(assetLinks.indexOf('Alpha due')).toBeLessThan(
      assetLinks.indexOf('Zeta due')
    );
  });
});

describe('sortEligibilityRecords', () => {
  it('ranks due before suppressed and outside threshold', () => {
    const sorted = sortEligibilityRecords(
      [
        {
          id: 1,
          name: 'c',
          alert_state: { eligibility: { status: 'outside_threshold' } },
        },
        {
          id: 2,
          name: 'a',
          alert_state: { eligibility: { status: 'due' } },
        },
        {
          id: 3,
          name: 'b',
          alert_state: { eligibility: { status: 'suppressed' } },
        },
      ],
      { key: 'eligibility', direction: 'asc' }
    );
    expect(sorted.map(token => token.name)).toEqual(['a', 'b', 'c']);
  });
});

describe('AssetInventoryTable alert eligibility', () => {
  it('keeps asset status independent of alert eligibility and delivery', () => {
    render(
      <ChakraProvider>
        <MemoryRouter>
          <AssetInventoryTable
            tokens={[
              {
                id: 17,
                name: 'Production key',
                category: 'general',
                expiresAt: '2026-09-18',
                alert_state: {
                  eligibility: {
                    status: 'due',
                    reason: 'threshold_reached',
                    effective_threshold: 7,
                    days_until_expiry: 5,
                  },
                  delivery: { status: 'failed' },
                },
              },
            ]}
            selectedCategories={[]}
            visibleCount={1}
            allTokensCount={1}
            sortedVisibleCount={1}
            isViewer
            onOpenTokenModal={() => {}}
            onOpenRenew={() => {}}
            onDeleteToken={() => {}}
            getAssetTypeLabel={() => 'General'}
            getCategoryLabel={() => 'General'}
            getStatusMeta={() => ({ label: 'Healthy', color: 'green.400' })}
            getTokenLocation={() => '-'}
            getTokenOwner={() => '-'}
          />
        </MemoryRouter>
      </ChakraProvider>
    );

    expect(screen.getAllByText('Healthy').length).toBeGreaterThan(0);
    expect(screen.queryByText('Due')).not.toBeInTheDocument();
    expect(screen.queryByText('Outside threshold')).not.toBeInTheDocument();
    expect(screen.queryByText('Failed')).not.toBeInTheDocument();
  });
});
