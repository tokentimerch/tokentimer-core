import agentPackage from '../../../../packages/agent/package.json';
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AgentStep } from '../../src/components/onboarding/certopsAgentStep.jsx';
import { GOALS } from '../../src/components/onboarding/modules.js';
import { quickstartPath } from '../../src/components/onboarding/certopsQuickstartRules.js';
import { docUrl } from '../../src/components/onboarding/docLinks.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';
import { realAgent } from './helpers/realAgentPayload.js';

afterEach(cleanup);
const workspaceId = '045d89e4-3c97-4029-ab18-fa6f200ebe96';
const cases = [
  ['observe', 'certops_observe', undefined],
  ['automate', 'certops_automate', 'store'],
  ['automate', 'certops_automate', 'iis'],
  ['adcs', 'certops_adcs', 'store'],
  ['adcs', 'certops_adcs', 'iis'],
];
const agent = realAgent('win32', {
  id: 'win-row',
  agentVersion: '0.21.0',
  commandProfiles: ['acme-windows'],
  supportedOperations: ['discover', 'issue'],
  declaredCapabilities: [
    'windows-cert-store-v1',
    'iis-binding-v1',
    'adcs-enroll-v1',
    'windows-store-only-acme-v1',
    'windows-store-only-adcs-v1',
    'evidence-claim-binding-v1',
  ],
});
function mount(goal, certops, items = []) {
  const update = vi.fn().mockResolvedValue(undefined);
  const ctx = {
    session: { intent: { goal }, progress: { certops } },
    workspaceId,
    apiUrl: 'https://tt.example.com',
    docs: (key, label) => [{ label, url: `https://docs.example/${key}` }],
    summary: {
      certops: { agents: { live: items.length, total: items.length, items } },
    },
    refresh: vi.fn().mockResolvedValue(undefined),
    controller: { update },
  };
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <AgentStep ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );
  return { ctx, update };
}
function assertWindowsSteps() {
  const { version } = agentPackage;
  const taggedGuide = ['0.21.0', '0.21.1', '0.22.0', '0.23.0'].includes(
    version
  );
  const links = within(
    screen.getByTestId('windows-release-links')
  ).getAllByRole('link');
  expect(links).toHaveLength(taggedGuide ? 3 : 6);
  for (const link of links) {
    expect(link.getAttribute('href')).toContain(
      `/releases/download/v${version}/`
    );
  }
  const guide = screen.queryByRole('link', {
    name: 'Windows verification guide for this release',
  });
  if (taggedGuide) {
    expect(guide).toBeVisible();
    expect(guide.getAttribute('href')).toContain(
      `/blob/v${version}/docs/certops/agent/`
    );
    expect(
      screen.queryByRole('button', { name: 'Copy Check the package' })
    ).not.toBeInTheDocument();
  } else {
    expect(guide).not.toBeInTheDocument();
  }
  const labels = taggedGuide
    ? ['Check the checksum']
    : ['Check the script signature', 'Check the package'];
  for (const label of labels) {
    expect(
      screen.getByRole('group', { name: `${label} (command)` })
    ).toBeVisible();
    expect(screen.getByRole('button', { name: `Copy ${label}` })).toBeVisible();
  }
  expect(screen.getByRole('group', { name: /Dry-run command/ })).toBeVisible();
  expect(
    screen.getByRole('group', {
      name: /Install command \(run as administrator\)/,
    })
  ).toBeVisible();
}

describe('Windows installation guide matrix', () => {
  it.each(cases)(
    '%s / %s / %s uses the common install card',
    (objective, goal, windowsDestination) => {
      expect(GOALS[goal].steps).toContain('certops_agent');
      mount(
        goal,
        { objective, infrastructure: 'windows', windowsDestination },
        []
      );
      assertWindowsSteps();
    }
  );
  it.each(cases)(
    '%s / %s / %s reuses an agent and folds the same steps',
    (objective, goal, windowsDestination) => {
      mount(
        goal,
        {
          objective,
          infrastructure: 'windows',
          windowsDestination,
          chosenAgentId: agent.id,
        },
        [agent]
      );
      const fold = screen.getByTestId('install-folded');
      expect(fold).not.toHaveAttribute('open');
      fireEvent.click(screen.getByText('Show install instructions anyway'));
      expect(fold).toHaveAttribute('open');
      assertWindowsSteps();
    }
  );
  it('a missing selected Windows agent exposes the new install and clears the choice', () => {
    const { ctx, update } = mount(
      'certops_observe',
      {
        objective: 'observe',
        infrastructure: 'windows',
        chosenAgentId: agent.id,
      },
      []
    );
    assertWindowsSteps();
    fireEvent.click(
      screen.getByRole('button', { name: 'Install a new agent instead' })
    );
    const changed = update.mock.calls[0][0](ctx.session);
    expect(changed.progress.certops.chosenAgentId).toBeUndefined();
  });
  it('quickstart links back to the shared onboarding route', () => {
    expect(quickstartPath(workspaceId)).toBe(
      `/onboarding?area=certops&workspace=${workspaceId}`
    );
  });
  it('Windows consumer preparation links to the Windows installer runbook', () => {
    expect(
      docUrl('certops.installWindows', 'https://tokentimer.ch/docs/self-hosted')
    ).toBe(
      'https://tokentimer.ch/docs/self-hosted/runbooks/certops-agent-install-windows#windows-install'
    );
  });
});
