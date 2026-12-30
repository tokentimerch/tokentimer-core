import { describe, expect, it } from 'vitest';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { MemoryRouter } from 'react-router';

import DashboardShell from '../../src/components/DashboardShell.jsx';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

function renderNotifications(
  notifications,
  unreadCount,
  onMarkAllNotificationsRead = () => {}
) {
  return render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <MemoryRouter>
          <DashboardShell
            currentPath='/dashboard'
            dashboardNotifications={notifications}
            dashboardUnreadCount={unreadCount}
            onMarkAllNotificationsRead={onMarkAllNotificationsRead}
          >
            Dashboard content
          </DashboardShell>
        </MemoryRouter>
      </DashboardThemeProvider>
    </ChakraProvider>
  );
}

describe('DashboardShell notification indicator', () => {
  it.each(['alerts-disabled', 'no-contacts-defined'])(
    'names the workspace page for %s',
    async id => {
      renderNotifications(
        [{ id, href: '/workspace-preferences', text: 'Check alerts' }],
        0
      );
      fireEvent.click(screen.getByLabelText('Mobile notifications'));
      expect(
        await screen.findByRole('menuitem', {
          name: /Open Workspace preferences/,
        })
      ).toBeVisible();
    }
  );

  it('lets a long notification title wrap in the mobile menu', async () => {
    const title =
      'Delivery blocked: ' +
      'a'.repeat(63) +
      '.' +
      'b'.repeat(37) +
      '.example.test';
    renderNotifications([{ id: 'long-title', text: title }], 0);

    fireEvent.click(screen.getByLabelText('Mobile notifications'));

    expect(await screen.findByText(title)).toHaveStyle({
      overflowWrap: 'anywhere',
    });
  });

  it('bounds a long mobile notification list and allows internal scrolling', async () => {
    const notifications = Array.from({ length: 21 }, (_, index) => ({
      id: 'notification-' + (index + 1),
      text: 'Notification ' + (index + 1),
    }));
    renderNotifications(notifications, 0);

    fireEvent.click(screen.getByLabelText('Mobile notifications'));

    const menu = await screen.findByRole('menu');
    expect(within(menu).getAllByRole('menuitem')).toHaveLength(21);
    expect(menu).toHaveStyle({ overflowY: 'auto' });
    expect(window.getComputedStyle(menu).maxHeight).toContain('dvh');
  });

  it('shows keyboard focus on linked and informational notifications', async () => {
    renderNotifications(
      [
        { id: 'action', text: 'Check alerts', href: '/workspace-preferences' },
        { id: 'information', text: 'Waiting for approval' },
      ],
      0
    );
    fireEvent.click(screen.getByLabelText('Mobile notifications'));
    const menu = await screen.findByRole('menu');
    const [action, information] = within(menu).getAllByRole('menuitem');
    await waitFor(() => expect(menu).toHaveFocus());
    const focusStyle = { outline: '2px solid', outlineOffset: '-2px' };
    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    await waitFor(() => expect(action).toHaveFocus());
    expect(action).toHaveStyle(focusStyle);
    fireEvent.keyDown(action, { key: 'ArrowDown' });
    await waitFor(() => expect(information).toHaveFocus());
    expect(information).toHaveStyle(focusStyle);
  });

  it('offers marking all as read as a menu action and closes the menu', async () => {
    let markedRead = 0;
    renderNotifications(
      [
        {
          id: 'unread',
          persisted: true,
          isRead: false,
          text: 'Delivery blocked',
        },
      ],
      1,
      () => {
        markedRead += 1;
      }
    );
    const bell = screen.getByLabelText('Mobile notifications');

    fireEvent.click(bell);
    const markAll = await screen.findByRole('menuitem', {
      name: 'Mark all as read',
    });
    fireEvent.click(markAll);

    expect(markedRead).toBe(1);
    await waitFor(() => expect(bell).toHaveAttribute('aria-expanded', 'false'));
  });

  it('says where the alerts of an unreachable contact group go', () => {
    renderNotifications(
      [
        {
          id: '22222222-2222-4222-8222-222222222222',
          category: 'delivery',
          type: 'contact_group_unreachable',
          persisted: true,
          isRead: false,
          text: 'Contact group cannot receive alerts: Web team',
          message: 'Alerts go to the default contact group, Operations.',
          href: '/control-center',
        },
      ],
      1
    );
    fireEvent.click(screen.getByLabelText('Notifications'));
    expect(
      screen.getByText('Alerts go to the default contact group, Operations.')
    ).toBeInTheDocument();
  });

  it('shows the persisted auto-sync error and Manage auto-sync action', () => {
    renderNotifications(
      [
        {
          id: '11111111-1111-4111-8111-111111111111',
          category: 'auto_sync',
          type: 'auto_sync_failed',
          persisted: true,
          isRead: false,
          text: 'Auto-sync failing repeatedly: gitlab',
          message: '<Bad credentials>',
          href: '/dashboard?import=gitlab&autoSyncManage=1',
        },
      ],
      1
    );
    fireEvent.click(screen.getByLabelText('Notifications'));
    expect(screen.getByText('<Bad credentials>')).toBeInTheDocument();
    expect(
      screen.getByText('Opens Import tokens on the Manage auto-sync tab.')
    ).toBeInTheDocument();
  });
  it.each([
    [
      {
        id: 'smtp-not-configured',
        kind: 'warning',
        text: 'SMTP is not configured.',
      },
    ],
    [{ id: 'alerts-out-of-window', persisted: false, text: 'Deferred alerts' }],
  ])(
    'shows attention for computed warnings with zero persisted unread items',
    notification => {
      renderNotifications([notification], 0);

      expect(
        screen.getByTestId('notification-attention-indicator')
      ).toBeInTheDocument();
      expect(screen.queryByText('Mark all as read')).not.toBeInTheDocument();
    }
  );

  it('still shows attention for unread persisted incidents', () => {
    renderNotifications(
      [
        {
          id: 'incident-1',
          persisted: true,
          isRead: false,
          text: 'Delivery blocked',
        },
      ],
      1
    );

    expect(
      screen.getByTestId('notification-attention-indicator')
    ).toBeInTheDocument();
  });

  it('does not show attention for only read persisted incidents', () => {
    renderNotifications(
      [
        {
          id: 'incident-1',
          persisted: true,
          isRead: true,
          text: 'Delivery blocked',
        },
      ],
      0
    );

    expect(
      screen.queryByTestId('notification-attention-indicator')
    ).not.toBeInTheDocument();
  });
});
