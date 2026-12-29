import agentPackage from '../../../../packages/agent/package.json';
import {
  AGENT_NODE_RANGE,
  AGENT_PACKAGE_VERSION,
} from '../../src/components/onboarding/agentRelease.js';
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
  cleanup,
} from '@testing-library/react';
import { ChakraProvider } from '@chakra-ui/react';
import { describe, expect, it, vi } from 'vitest';

const { createToken, createMachineToken } = vi.hoisted(() => ({
  createToken: vi.fn(),
  createMachineToken: vi.fn(),
}));
vi.mock('../../src/components/certops/certopsTokensApi.js', async orig => ({
  ...(await orig()),
  createApiToken: createMachineToken,
}));
vi.mock('../../src/components/certops/certopsAgentsApi.js', async orig => ({
  ...(await orig()),
  createBootstrapToken: createToken,
}));

import { AgentStep } from '../../src/components/onboarding/certopsAgentStep.jsx';
import {
  agentConfigPathFor,
  agentRestartCommandFor,
  buildPackageCommand,
  installerOptionsFor,
  installerOptionsKey,
  registrationNotesFor,
  buildWindowsPackageLinks,
  buildWindowsPackageSteps,
} from '../../src/components/onboarding/certopsConfig.js';
import { chooseInfrastructure } from '../../src/components/onboarding/certopsScope.js';
import { DashboardThemeProvider } from '../../src/hooks/useDashboardTheme.js';

const WS = '045d89e4-3c97-4029-ab18-fa6f200ebe96';

const docs = (key, label) => [{ label, url: `https://docs.example/${key}` }];

function makeCtx(goal, certops = {}, summary) {
  const session = { intent: { goal }, progress: { certops } };
  return {
    session,
    workspaceId: WS,
    apiUrl: 'https://tt.example.com',
    docs,
    refresh: vi.fn().mockResolvedValue(undefined),
    summary,
    controller: {
      update: vi.fn(mutate => {
        Object.assign(session, mutate(session));
        return Promise.resolve();
      }),
    },
  };
}

const mount = (Step, ctx) =>
  render(
    <ChakraProvider>
      <DashboardThemeProvider>
        <Step ctx={ctx} />
      </DashboardThemeProvider>
    </ChakraProvider>
  );

const noAgents = { certops: { agents: { live: 0, total: 0, items: [] } } };
const linux = { objective: 'observe', infrastructure: 'linux' };
const windows = { objective: 'observe', infrastructure: 'windows' };

describe('package download and verification', () => {
  it('downloads the release tarball with its checksum file and refuses a mismatch (Linux)', () => {
    const cmd = buildPackageCommand('linux');
    expect(cmd).toContain('tokentimer-agent-${VERSION}.tgz');
    expect(cmd).toContain('releases/download/v${VERSION}');
    expect(cmd).toMatch(/sha256sum -c "\$\{TARBALL\}\.sha256"/);
    // Nothing is extracted unless the checksum command succeeded.
    expect(cmd.indexOf('sha256sum')).toBeLessThan(cmd.indexOf('tar -xzf'));
    expect(cmd).toMatch(/&&\s*\n\s*tar -xzf/);
    expect(cmd).toMatch(/cd package$/);
    expect(cmd).toContain(`VERSION="${agentPackage.version}"`);
  });

  it('carries no secret and no em dash', () => {
    for (const os of ['linux', 'windows']) {
      expect(buildPackageCommand(os)).not.toMatch(/ttboot_|\u2014/);
    }
  });

  it('gives the config path and the restart command per system', () => {
    expect(agentConfigPathFor('linux')).toBe(
      '/opt/tokentimer-agent/state/config.json'
    );
    expect(agentConfigPathFor('windows')).toBe(
      'C:\\ProgramData\\TokenTimerAgent\\state\\config.json'
    );
    expect(agentRestartCommandFor('linux')).toBe(
      'sudo systemctl restart tokentimer-agent'
    );
    expect(agentRestartCommandFor('windows')).toBe(
      'Restart-Service TokenTimerAgent'
    );
  });

  it('numbers the same four actions on Linux and Windows', () => {
    const lin = registrationNotesFor('linux');
    const win = registrationNotesFor('windows');
    const start = [/download/i, /extract/i, /install command/i, /token/i];
    start.forEach((re, i) => {
      expect(lin[i]).toMatch(re);
      expect(win[i]).toMatch(re);
    });
    expect(lin[1]).toMatch(/scripts\/install-agent\.sh/);
    expect(win[1]).toMatch(/scripts\\install-agent\.ps1/);
  });
});

describe('agent step', () => {
  it('shows where the package comes from, how to verify it, and the order of the work (Linux)', () => {
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    const steps = screen.getByTestId('install-steps').textContent;
    expect(steps).toMatch(/1\. On the server, download the (generic )?agent/);
    expect(steps).toMatch(/checksum/);
    expect(steps).toMatch(/2\. Extract it/);
    expect(steps).toMatch(/3\. Create a one-time bootstrap token/);
    expect(steps).toMatch(/4\. Run the install command/);
    expect(steps).toMatch(/5\. The installer asks for the bootstrap token/);
    expect(
      screen.getByLabelText(/Copy Download, verify and extract/)
    ).toBeInTheDocument();
    expect(
      within(screen.getByTestId('package-doc-links'))
        .getByRole('link')
        .getAttribute('href')
    ).toBe('https://docs.example/certops.agentPackage');
  });

  it('presents the Windows checks, dry run and installation separately', () => {
    mount(AgentStep, makeCtx('certops_observe', windows, noAgents));
    const steps = screen.getByTestId('install-steps').textContent;
    expect(steps).toMatch(/1\. Install machine-wide Node\.js/);
    const packageSteps = buildWindowsPackageSteps();
    expect(steps).toMatch(
      packageSteps.guide
        ? /2\. Check the archive checksum/
        : /2\. Check who signed the verification script/
    );
    expect(
      within(screen.getByTestId('package-doc-links')).getByRole('link')
    ).toHaveAttribute(
      'href',
      'https://docs.example/certops.agentPackageWindows'
    );
    expect(steps).toMatch(/3\. Check the package/);
    expect(steps).toMatch(/4\. Run the installer dry run/);
    expect(steps).toMatch(/5\. Create a one-time bootstrap token/);
    expect(steps).toMatch(/6\. Run the installation/);
    expect(steps).toMatch(/scripts\\install-agent\.ps1/);
    expect(steps).not.toMatch(/--write-path/);
    const links = within(
      screen.getByTestId('windows-release-links')
    ).getAllByRole('link');
    expect(links.map(link => link.getAttribute('href'))).toEqual(
      buildWindowsPackageLinks().map(link => link.url)
    );
    const alternative = screen
      .getByText('Download with PowerShell instead')
      .closest('details');
    expect(alternative).not.toHaveAttribute('open');
    expect(
      within(alternative).getByRole('group', {
        name: /Download the release files/,
        hidden: true,
      })
    ).toBeInTheDocument();
    if (packageSteps.guide) {
      expect(
        screen.getByRole('link', {
          name: 'Windows verification guide for this release',
        })
      ).toHaveAttribute('href', packageSteps.guide);
    }
    for (const [label, command] of packageSteps.guide
      ? [['Check the checksum', 'Get-FileHash']]
      : [
          ['Check the script signature', 'Get-AuthenticodeSignature'],
          [
            'Check the package',
            `verify-agent.ps1 -Version ${AGENT_PACKAGE_VERSION}`,
          ],
        ]) {
      expect(
        screen.getByRole('group', { name: `${label} (command)` })
      ).toHaveTextContent(command);
      expect(
        screen.getByRole('button', { name: `Copy ${label}` })
      ).toBeVisible();
    }
    expect(
      screen.getByRole('group', { name: /Dry-run command/ })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('group', { name: /Dry-run command/ })
    ).toHaveTextContent('--dry-run');
    expect(
      screen.getByRole('group', {
        name: /Install command \(run as administrator\)/,
      })
    ).not.toHaveTextContent('--dry-run');
  });

  it('says the token lasts 24 hours and what to do when it is lost', () => {
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    const steps = screen.getByTestId('install-steps').textContent;
    expect(steps).toMatch(/expires in 24 hours/);
    expect(steps).toMatch(/lose it or it expires, create another/);
  });

  it('says the installer keeps an existing config.json', () => {
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    const note = screen.getByTestId('keep-config-note').textContent;
    expect(note).toMatch(/keeps a config\.json that already exists/);
    expect(note).toContain('/opt/tokentimer-agent/state/config.json');
  });

  it('keeps the Windows config path in that note', () => {
    mount(AgentStep, makeCtx('certops_observe', windows, noAgents));
    expect(screen.getByTestId('keep-config-note').textContent).toContain(
      'C:\\ProgramData\\TokenTimerAgent\\state\\config.json'
    );
  });

  it('names the exact machine token scope for the Kubernetes controller', () => {
    mount(
      AgentStep,
      makeCtx(
        'certops_observe',
        { objective: 'observe', infrastructure: 'kubernetes' },
        noAgents
      )
    );
    expect(
      screen.getByText(/certops:observations:write/, { selector: 'code' })
    ).toBeInTheDocument();
    expect(screen.getByText(/open Settings/)).toBeInTheDocument();
  });
});

describe('Kubernetes install step', () => {
  it('saves only the cluster id and does not mark a configuration done', async () => {
    const ctx = makeCtx(
      'certops_observe',
      { objective: 'observe', infrastructure: 'kubernetes' },
      noAgents
    );
    mount(AgentStep, ctx);
    fireEvent.change(screen.getByLabelText('Cluster id'), {
      target: { value: 'prod-eu' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'I installed it' }));
    await waitFor(() =>
      expect(ctx.session.progress.certops.clusterId).toBe('prod-eu')
    );
    expect(ctx.session.progress.certops.configReviewed).toBeUndefined();
  });
});

describe('Kubernetes machine token', () => {
  const k8s = { objective: 'observe', infrastructure: 'kubernetes' };
  const mountK8s = (certops = k8s) => {
    const ctx = makeCtx('certops_observe', certops, noAgents);
    mount(AgentStep, ctx);
    return ctx;
  };
  const type = value =>
    fireEvent.change(screen.getByLabelText('Cluster id'), {
      target: { value },
    });
  const create = () =>
    fireEvent.click(
      screen.getByRole('button', { name: 'Create machine token' })
    );

  it('shows a marked slot and keeps the button off until the cluster id is valid', () => {
    mountK8s();
    expect(screen.getByText('<machine token>')).toBeInTheDocument();
    const button = screen.getByRole('button', { name: 'Create machine token' });
    expect(button).toBeDisabled();
    expect(screen.getByTestId('machine-token-hint')).toBeInTheDocument();
    type('Prod_EU');
    expect(button).toBeDisabled();
    type('prod-eu');
    expect(button).toBeEnabled();
    expect(screen.queryByTestId('machine-token-hint')).toBeNull();
    expect(createMachineToken).not.toHaveBeenCalled();
  });

  it('creates a token with the observations scope bound to the cluster id', async () => {
    createMachineToken.mockReset().mockResolvedValue({
      token: { id: 't1' },
      plaintextToken: 'tt_machine_secret_1',
    });
    const ctx = mountK8s();
    type(' prod-eu ');
    create();
    await screen.findByText('tt_machine_secret_1');
    expect(createMachineToken).toHaveBeenCalledTimes(1);
    expect(createMachineToken).toHaveBeenCalledWith(WS, {
      name: 'Setup guide controller prod-eu',
      scopes: ['certops:observations:write'],
      controllerClusterId: 'prod-eu',
    });
    // The slot is replaced and the token is not saved with the progress.
    expect(screen.queryByText('<machine token>')).toBeNull();
    expect(screen.getByTestId('machine-token-bound').textContent).toMatch(
      /Bound to cluster prod-eu/
    );
    expect(JSON.stringify(ctx.session)).not.toContain('tt_machine_secret_1');
    expect(ctx.controller.update).not.toHaveBeenCalled();
  });

  it('creates another token bound to the current cluster id', async () => {
    createMachineToken
      .mockReset()
      .mockResolvedValueOnce({ plaintextToken: 'first_secret' })
      .mockResolvedValueOnce({ plaintextToken: 'second_secret' });
    mountK8s();
    type('prod-eu');
    create();
    await screen.findByText('first_secret');
    type('prod-us');
    fireEvent.click(
      screen.getByRole('button', { name: 'Create another token' })
    );
    await screen.findByText('second_secret');
    expect(screen.queryByText('first_secret')).toBeNull();
    expect(createMachineToken).toHaveBeenLastCalledWith(
      WS,
      expect.objectContaining({ controllerClusterId: 'prod-us' })
    );
    expect(screen.getByTestId('machine-token-bound').textContent).toMatch(
      /prod-us/
    );
  });

  it('explains a refusal and keeps the slot', async () => {
    createMachineToken.mockReset().mockRejectedValue({
      response: { status: 403, data: { code: 'INSUFFICIENT_ROLE' } },
    });
    mountK8s();
    type('prod-eu');
    create();
    expect(
      await screen.findByText(/need workspace manager permission/)
    ).toBeInTheDocument();
    expect(screen.getByText('<machine token>')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'Create machine token' })
    ).toBeEnabled();
  });

  it('does not show a token the server did not return', async () => {
    createMachineToken.mockReset().mockResolvedValue({ token: { id: 't1' } });
    mountK8s();
    type('prod-eu');
    create();
    expect(
      await screen.findByText(/did not return the token value/)
    ).toBeInTheDocument();
    expect(screen.getByText('<machine token>')).toBeInTheDocument();
  });

  it('keeps the manual route as a collapsed detail', () => {
    mountK8s();
    const details = screen.getByTestId('machine-token-manual');
    expect(details.tagName).toBe('DETAILS');
    expect(details).not.toHaveAttribute('open');
    expect(
      within(details).getByText('Create it in settings instead')
    ).toBeTruthy();
    expect(
      within(details).getByText('certops:observations:write')
    ).toBeTruthy();
  });

  it('offers no machine token on the Linux install', () => {
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    expect(
      screen.queryByRole('button', { name: 'Create machine token' })
    ).toBeNull();
  });
});

describe('installer options after the agent registered', () => {
  const automate = {
    objective: 'automate',
    infrastructure: 'linux',
    certPath: '/etc/ssl/tokentimer/a.pem',
    reloadService: 'haproxy',
  };
  const agent = {
    id: 'a1',
    platform: 'linux',
    livenessState: 'live',
    commandProfiles: ['certbot'],
  };
  const registered = {
    certops: { agents: { live: 1, total: 1, items: [agent] } },
  };
  const key = installerOptionsKey(installerOptionsFor(automate));

  it('tells the operator to run the installer again when the goal needs other options', () => {
    mount(AgentStep, makeCtx('certops_automate', automate, registered));
    const prompt = screen.getByTestId('reinstall-needed').textContent;
    expect(prompt).toMatch(
      /This goal needs different installer options\. Run the command below again on the server\./
    );
    expect(prompt).toMatch(/bootstrap token again/);
    expect(prompt).toContain('with the token button in step 3 of this card.');
    const steps = screen.getByTestId('install-steps').textContent;
    expect(steps).toContain("--write-path '/etc/ssl/tokentimer'");
    expect(steps).toContain('--reload-service haproxy');
  });

  it('does not ask on a first install, and not once the options match', () => {
    mount(AgentStep, makeCtx('certops_automate', automate, noAgents));
    expect(screen.queryByTestId('reinstall-needed')).toBeNull();
    cleanup();
    mount(
      AgentStep,
      makeCtx(
        'certops_automate',
        { ...automate, installerKey: key },
        registered
      )
    );
    expect(screen.queryByTestId('reinstall-needed')).toBeNull();
  });

  it('does not ask for a goal that needs no installer options', () => {
    mount(AgentStep, makeCtx('certops_observe', linux, registered));
    expect(screen.queryByTestId('reinstall-needed')).toBeNull();
  });

  it('records the second run only when the operator confirms it', async () => {
    const ctx = makeCtx('certops_automate', automate, registered);
    mount(AgentStep, ctx);
    expect(ctx.session.progress.certops.installerKey).toBeUndefined();
    const confirm = screen.getByRole('button', {
      name: 'I ran the command again',
    });
    // On a phone the label wraps instead of leaving its panel.
    expect(confirm).toHaveStyle({ whiteSpace: 'normal' });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(ctx.session.progress.certops.installerKey).toBe(key)
    );
  });

  it('records the options with the token of a first install, not of a second run', async () => {
    createToken.mockReset().mockResolvedValue({ plaintextToken: 'ttboot_x' });
    const first = makeCtx('certops_automate', automate, noAgents);
    mount(AgentStep, first);
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await waitFor(() =>
      expect(first.session.progress.certops.installerKey).toBe(key)
    );
    cleanup();
    const again = makeCtx('certops_automate', automate, registered);
    mount(AgentStep, again);
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await waitFor(() =>
      expect(again.session.progress.certops.tokenCreatedAt).toBeTruthy()
    );
    expect(again.session.progress.certops.installerKey).toBeUndefined();
  });
});

describe('bootstrap token slot inside step 3', () => {
  const stepThree = () =>
    screen.getByText(/Create a one-time bootstrap token\./).parentElement;

  it.each([
    ['Linux', linux],
    ['Windows', windows],
  ])(
    'puts the only token button in the token step with a marked placeholder (%s)',
    (name, certops) => {
      mount(AgentStep, makeCtx('certops_observe', certops, noAgents));
      const buttons = screen.getAllByRole('button', {
        name: /bootstrap token|one-time token/i,
      });
      expect(buttons).toHaveLength(1);
      const step = stepThree();
      expect(step.textContent).toMatch(
        new RegExp(
          `${name === 'Windows' ? 5 : 3}\\. Create a one-time bootstrap token`
        )
      );
      expect(step.contains(buttons[0])).toBe(true);
      expect(within(step).getByTestId('slot-placeholder').textContent).toBe(
        '<bootstrap token>'
      );
      // Nothing to copy before the token exists.
      expect(within(step).queryByLabelText(/^Copy /)).toBeNull();
      // The old bottom-of-card location is gone.
      expect(
        screen.queryByRole('button', { name: 'Create a one-time token' })
      ).toBeNull();
      expect(document.body.textContent).not.toMatch(/bottom of this card/);
    }
  );

  it('keeps the Windows token out of install and dry-run commands', async () => {
    createToken
      .mockReset()
      .mockResolvedValue({ plaintextToken: 'ttboot_hiddenvalue' });
    mount(AgentStep, makeCtx('certops_observe', windows, noAgents));
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await screen.findByText('ttboot_hiddenvalue');
    for (const label of [
      /Dry-run command/,
      /Install command \(run as administrator\)/,
    ]) {
      expect(
        screen.getByRole('group', { name: label }).textContent
      ).not.toContain('ttboot_hiddenvalue');
    }
  });

  it('replaces the placeholder with the token once and keeps the earlier steps', async () => {
    createToken
      .mockReset()
      .mockResolvedValue({ plaintextToken: 'ttboot_secretvalue' });
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await waitFor(() =>
      expect(within(stepThree()).getByText('ttboot_secretvalue')).toBeVisible()
    );
    const step = stepThree();
    expect(within(step).queryByTestId('slot-placeholder')).toBeNull();
    expect(
      within(step).getByLabelText(/Copy One-time bootstrap token/)
    ).toBeVisible();
    expect(step.textContent).toMatch(/shown once and expires in 24 hours/);
    // Steps 1, 2 and 4 stay on the page, and the command has no token in it.
    const steps = screen.getByTestId('install-steps').textContent;
    expect(steps).toMatch(/1\. On the server, download/);
    expect(steps).toMatch(/2\. Extract it/);
    expect(steps).toMatch(/4\. Run the install command/);
    expect(steps.match(/ttboot_secretvalue/g)).toHaveLength(1);
    // Still one place to make another token.
    expect(
      within(step).getByRole('button', { name: 'Create another token' })
    ).toBeVisible();
    expect(
      screen.queryByRole('button', { name: 'Create bootstrap token' })
    ).toBeNull();
  });

  it('makes another token from the same step', async () => {
    createToken
      .mockReset()
      .mockResolvedValueOnce({ plaintextToken: 'ttboot_one' })
      .mockResolvedValueOnce({ plaintextToken: 'ttboot_two' });
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await screen.findByText('ttboot_one');
    fireEvent.click(
      screen.getByRole('button', { name: 'Create another token' })
    );
    await screen.findByText('ttboot_two');
    expect(screen.queryByText('ttboot_one')).toBeNull();
    expect(createToken).toHaveBeenCalledTimes(2);
  });

  it('shows a failed creation inside step 3 and keeps the placeholder', async () => {
    createToken.mockReset().mockRejectedValue(new Error('nope'));
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await waitFor(() =>
      expect(within(stepThree()).getByText('nope')).toBeVisible()
    );
    expect(within(stepThree()).getByTestId('slot-placeholder')).toBeVisible();
  });

  it('points the reinstall prompt at the token button in step 3', () => {
    const automate = {
      objective: 'automate',
      infrastructure: 'linux',
      certPath: '/etc/ssl/tokentimer/a.pem',
      reloadService: 'haproxy',
    };
    const agent = {
      id: 'a1',
      platform: 'linux',
      livenessState: 'live',
      commandProfiles: ['certbot'],
    };
    mount(
      AgentStep,
      makeCtx('certops_automate', automate, {
        certops: { agents: { live: 1, total: 1, items: [agent] } },
      })
    );
    const prompt = screen.getByTestId('reinstall-needed').textContent;
    expect(prompt).toMatch(/token button in step 3/);
    expect(prompt).not.toMatch(/bottom of/);
  });

  it('has no token button on the Kubernetes controller step, which uses a Settings token', () => {
    mount(
      AgentStep,
      makeCtx(
        'certops_observe',
        { objective: 'observe', infrastructure: 'kubernetes' },
        noAgents
      )
    );
    expect(
      screen.queryByRole('button', { name: /bootstrap token|one-time token/i })
    ).toBeNull();
  });
});

describe('bootstrap token name', () => {
  it('calls the token a setup guide token, not a wizard token', async () => {
    createToken.mockReset().mockResolvedValue({ plaintextToken: 'ttboot_x' });
    mount(AgentStep, makeCtx('certops_observe', linux, noAgents));
    fireEvent.click(
      screen.getByRole('button', { name: 'Create bootstrap token' })
    );
    await waitFor(() => expect(createToken).toHaveBeenCalled());
    expect(createToken.mock.calls[0][1].name).toMatch(/^Setup guide \d{4}-/);
    expect(createToken.mock.calls[0][1].name).not.toMatch(/wizard/i);
  });
});

describe('the guide follows the agent package', () => {
  it('installs the same version as the agent package and its Node.js range', () => {
    expect(AGENT_PACKAGE_VERSION).toBe(agentPackage.version);
    expect(AGENT_NODE_RANGE).toBe(agentPackage.engines.node);
    expect(AGENT_NODE_RANGE).toBe('>=22.0.0 <25.0.0');
  });

  it('gives the Windows and Linux commands that version, never a bundled archive', () => {
    const win = buildPackageCommand('windows');
    const lin = buildPackageCommand('linux');
    expect(win).toContain(`/v${AGENT_PACKAGE_VERSION}`);
    expect(win).toContain(
      buildWindowsPackageSteps().guide ?? `-Version ${AGENT_PACKAGE_VERSION}`
    );
    expect(lin).toContain(`VERSION="${AGENT_PACKAGE_VERSION}"`);
    for (const cmd of [win, lin]) {
      expect(cmd).not.toMatch(/-windows-(amd64|arm64)|bundled|launcher/i);
    }
  });
});

describe('the install step for a second Windows server', () => {
  const first = {
    id: 'win-1',
    hostname: 'win-1',
    platform: 'win32',
    livenessState: 'live',
    existedBeforeSession: true,
  };
  const summaryOf = agent => ({
    certops: { agents: { live: 1, total: 1, items: [agent] } },
  });

  it('shows the whole preparation again and nothing of the first server', () => {
    const { container } = mount(
      AgentStep,
      makeCtx('certops_observe', windows, summaryOf(first))
    );
    expect(screen.queryByTestId('install-folded')).toBeNull();
    const steps = within(screen.getByTestId('install-steps'));
    for (const n of [1, 2, 3, 4, 5, 6]) {
      expect(steps.getByText(String(n))).toBeInTheDocument();
    }
    expect(steps.getByText('<bootstrap token>')).toBeInTheDocument();
    expect(container.textContent).toMatch(/Waiting for an agent/);
    expect(container.textContent).not.toMatch(/win-1|Connected/);
  });

  it('drops the token made for the first server', async () => {
    createToken.mockResolvedValue({ plaintextToken: 'ttboot_first' });
    const certops = { ...windows, chosenAgentId: 'win-1' };
    const summary = summaryOf({ ...first, livenessState: 'offline' });
    const step = saved => (
      <ChakraProvider>
        <DashboardThemeProvider>
          <AgentStep ctx={makeCtx('certops_observe', saved, summary)} />
        </DashboardThemeProvider>
      </ChakraProvider>
    );
    const { container, rerender } = render(step(certops));
    fireEvent.click(screen.getByText('Create bootstrap token'));
    await waitFor(() => expect(container.textContent).toMatch(/ttboot_first/));
    // "Install a new agent instead" keeps this page open for the new server.
    rerender(step(chooseInfrastructure(certops, 'observe', 'windows', null)));
    await waitFor(() =>
      expect(container.textContent).not.toMatch(/ttboot_first/)
    );
  });
});
