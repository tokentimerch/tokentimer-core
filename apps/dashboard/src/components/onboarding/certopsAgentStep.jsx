import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { FiRefreshCw } from 'react-icons/fi';
import {
  Flex,
  FormControl,
  FormLabel,
  HStack,
  Input,
  Text,
  VisuallyHidden,
  VStack,
} from '@chakra-ui/react';
import {
  DashboardActionButton,
  DashboardErrorAlert,
} from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import StepFrame, { DocsLink } from './StepFrame.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { CopyBlock, ErrorText, SlotBlock, WarnText } from './blocks.jsx';
import {
  INFRASTRUCTURES,
  agentMismatch,
  capabilityGap,
  commandProfileFor,
  effectiveInfrastructure,
  pickSetupAgent,
  platformLabel,
  setupAgentReady,
  windowsDestinationFor,
} from './certopsMatrix.js';
import {
  registrationNotesFor,
  buildControllerSecretCommand,
  buildControllerOnlyValues,
  buildControllerUpgradeCommand,
  buildControllerValues,
  buildInstallCommand,
  buildPackageCommand,
  buildWindowsPackageLinks,
  buildWindowsPackageSteps,
  agentConfigPathFor,
  agentRestartCommandFor,
  installerOptionsFor,
  installerOptionsKey,
  isLoopbackHttp,
} from './certopsConfig.js';
import {
  certopsObjectiveFor,
  certopsProgress,
  saveCertops,
} from './certopsSetupSteps.jsx';
import { chooseInfrastructure } from './certopsScope.js';
import { createBootstrapToken } from '../certops/certopsAgentsApi.js';
import { createApiToken } from '../certops/certopsTokensApi.js';
import { isValidControllerClusterId } from '../certops/certopsTokenScopeMeta.js';
import AgentCheckIn from './AgentCheckIn.jsx';
import { JobTimelineList } from './JobActivity.jsx';
import { Callout, DetailsSection, StatusPanel, StatusTag } from './panels.jsx';
import { AGENT_PACKAGE_VERSION } from './agentRelease.js';

// Folds the install commands away when the operator reuses an agent.
function FoldedInstall({ children }) {
  return (
    <DetailsSection
      summary='Show install instructions anyway'
      testId='install-folded'
    >
      {children}
    </DetailsSection>
  );
}

const POLL_MS = 5000;

// The controller reports with a token bound to one cluster; this is the only
// scope it needs.
export const CONTROLLER_TOKEN_SCOPE = 'certops:observations:write';

function machineTokenError(err) {
  const code = err?.response?.data?.code;
  if (err?.response?.status === 403 || code === 'INSUFFICIENT_ROLE') {
    return 'You need workspace manager permission to create machine tokens.';
  }
  if (code === 'CERTOPS_API_TOKEN_CONTROLLER_CLUSTER_INVALID') {
    return 'The cluster id is not valid. Use lowercase letters, digits and hyphens.';
  }
  return (
    err?.response?.data?.error || err?.message || 'Could not create the token.'
  );
}

function agentsSummaryControllers(ctx) {
  const certops = ctx.summary?.certops;
  return certops && certops !== 'unknown' ? certops.controllers?.clusters : [];
}

/** First agent build that declares the capabilities of the earlier guides. */
const CAPABILITY_AGENT_VERSION = '0.18.0';
// The Windows Store capabilities ship with the agent this guide installs.
const STORE_CAPABILITIES = [
  'windows-store-only-adcs-v1',
  'adcs-store-proof-only-v1',
  'windows-store-only-acme-v1',
  'windows-store-iis-consumers-v1',
];

/**
 * Who declares the missing capabilities, in words: the Windows Store ones come
 * from native Windows AMD64 agents of 0.21.0, the others from 0.18.0.
 */
function declarersFor(gap) {
  const store = gap.filter(c => STORE_CAPABILITIES.includes(c));
  const other = gap.filter(c => !STORE_CAPABILITIES.includes(c));
  const parts = [];
  if (other.length)
    parts.push(
      `Agent ${CAPABILITY_AGENT_VERSION} or later declares ${other.join(', ')}`
    );
  if (store.length)
    parts.push(
      `native Windows AMD64 agent ${AGENT_PACKAGE_VERSION} or later declares ${store.join(', ')}`
    );
  return parts.join('. ');
}

/**
 * Plain-language reading of one agent row, with the reason when unhealthy.
 */
export function describeAgent(agent, gap = []) {
  const problems = [];
  if (agent.livenessState !== 'live')
    problems.push('It has not checked in recently.');
  if (agent.compatibilityState && agent.compatibilityState !== 'compatible') {
    problems.push(`Its version is ${agent.compatibilityState}. Upgrade it.`);
  }
  if (
    agent.clockDriftState &&
    !['ok', 'in_sync', 'none'].includes(agent.clockDriftState)
  ) {
    problems.push('Its clock is drifting. Fix time synchronisation (NTP).');
  }
  if (gap.length) {
    problems.push(
      `Missing capabilities: ${gap.join(', ')}. ${declarersFor(gap)}. Upgrade this agent: run the install steps above again with that package (the installer keeps your config.json). It reports its capabilities at its next check-in.`
    );
  }
  return { healthy: problems.length === 0, problems };
}

/** One numbered instruction with the block it refers to right under it. */
function InstallStep({ n, text, children }) {
  const { border, muted } = useDashboardTheme();
  return (
    <Flex gap={3} align='flex-start'>
      <Flex
        aria-hidden
        flexShrink={0}
        w='24px'
        h='24px'
        mt='1px'
        borderRadius='full'
        borderWidth='2px'
        borderColor={border}
        align='center'
        justify='center'
        fontSize='xs'
        fontWeight='bold'
        color={muted}
        _light={{ color: muted }}
      >
        {n}
      </Flex>
      <VStack align='stretch' spacing={2} flex='1' minW={0}>
        <Text fontSize='sm'>
          <VisuallyHidden>{n}. </VisuallyHidden>
          {text}
        </Text>
        {children}
      </VStack>
    </Flex>
  );
}

export function AgentStep({ ctx }) {
  const { muted } = useDashboardTheme();
  const saved = certopsProgress(ctx);
  const infra = effectiveInfrastructure(saved.objective, saved.infrastructure);
  const os = INFRASTRUCTURES[infra]?.platform === 'win32' ? 'windows' : 'linux';
  const notes = registrationNotesFor(os);
  const configPath = agentConfigPathFor(os);
  const [token, setToken] = useState(null); // shown once, never persisted
  // Same rule for the Kubernetes machine token: component state only.
  const [machineToken, setMachineToken] = useState(null);
  const [machineBusy, setMachineBusy] = useState(false);
  const [machineError, setMachineError] = useState('');
  const [clusterId, setClusterId] = useState(saved.clusterId || '');
  const [error, setError] = useState('');
  const [tokenError, setTokenError] = useState('');
  const [busy, setBusy] = useState(false);
  const [deferred, setDeferred] = useState(false);
  const timer = useRef(null);

  // A token belongs to the setup it was made for. Switching goals in the same
  // page must not keep showing a used token or a disabled button.
  useEffect(() => {
    setToken(null);
    setMachineToken(null);
    setMachineError('');
    setTokenError('');
    setDeferred(false);
  }, [saved.objective, infra]);

  const agents = ctx.summary?.certops?.agents;
  const items = agents?.items || [];
  // Without a chosen agent the guide provisions a new one, so only agents
  // enrolled during this session count. With one, only that agent does.
  const chosenId = saved.chosenAgentId;
  const destination = windowsDestinationFor(saved);
  const target = pickSetupAgent(
    items,
    saved.objective,
    infra,
    chosenId,
    destination
  );
  const chosen = chosenId ? items.find(a => a.id === chosenId) : null;
  const chosenMismatch = chosenId
    ? agentMismatch(chosen, saved.objective, infra, destination)
    : null;

  // Only Linux issuing needs installer options (the Vault issuer publishes to
  // Vault and writes no certificate file).
  const installerOptions = installerOptionsFor({
    objective: saved.objective,
    infrastructure: infra,
    certPath: saved.certPath,
    reloadService: saved.reloadService,
  });
  const neededKey = installerOptionsKey(installerOptions);
  // The agent was installed with other options than this setup needs: the
  // installer has to run again, and only the operator can say it did.
  const needsRerun =
    Boolean(target) && Boolean(neededKey) && saved.installerKey !== neededKey;

  const issueToken = async () => {
    setBusy(true);
    setTokenError('');
    try {
      const expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
      const res = await createBootstrapToken(ctx.workspaceId, {
        name: `Setup guide ${new Date().toISOString().slice(0, 16)}`,
        expiresAt,
      });
      setToken({ plaintext: res.plaintextToken, expiresAt });
      await saveCertops(ctx, {
        tokenCreatedAt: new Date().toISOString(),
        // A first install runs the command shown here. With an agent already
        // registered, the operator confirms the second run explicitly.
        ...(target ? {} : { installerKey: neededKey }),
      });
    } catch (e) {
      setTokenError(
        e?.response?.data?.error || e.message || 'Could not create a token.'
      );
    } finally {
      setBusy(false);
    }
  };

  // Progress is saved with every step; this records the choice so the step
  // can say so on return. It never counts the step as done.
  const installLater = async () => {
    setError('');
    try {
      await saveCertops(ctx, { agentLaterAt: new Date().toISOString() });
      setDeferred(true);
    } catch (e) {
      setError(e.message || 'Could not save your progress.');
    }
  };

  const confirmRerun = async () => {
    setError('');
    try {
      await saveCertops(ctx, { installerKey: neededKey });
    } catch (e) {
      setError(e.message || 'Could not save your progress.');
    }
  };

  const issueMachineToken = async () => {
    const bound = clusterId.trim();
    if (!isValidControllerClusterId(bound)) return;
    setMachineBusy(true);
    setMachineError('');
    try {
      const res = await createApiToken(ctx.workspaceId, {
        name: `Setup guide controller ${bound}`,
        scopes: [CONTROLLER_TOKEN_SCOPE],
        controllerClusterId: bound,
      });
      const plaintext =
        typeof res?.plaintextToken === 'string'
          ? res.plaintextToken.trim()
          : '';
      if (!plaintext) {
        setMachineError(
          'The server did not return the token value. The token may have been created: check the list in Certificate Management, Settings, and revoke it if needed.'
        );
        return;
      }
      setMachineToken({ plaintext, clusterId: bound });
    } catch (e) {
      setMachineError(machineTokenError(e));
    } finally {
      setMachineBusy(false);
    }
  };

  const poll = useCallback(() => ctx.refresh().catch(() => {}), [ctx]);
  // Same rule as the planner: keep watching until a usable agent exists.
  const usableAgent = setupAgentReady(
    agents,
    saved.objective,
    infra,
    chosenId,
    destination
  );
  const clusterReported = (agentsSummaryControllers(ctx) || []).some(
    c => !clusterId || c.clusterId === clusterId
  );
  useEffect(() => {
    // The controller is not an agent: keep watching until it has reported.
    const settled = infra === 'kubernetes' ? clusterReported : usableAgent;
    if (settled) return undefined;
    timer.current = setInterval(poll, POLL_MS);
    return () => clearInterval(timer.current);
  }, [poll, infra, usableAgent, clusterReported]);

  if (ctx.summary?.certops === 'unknown' || ctx.summary?.certops == null) {
    return (
      <StepFrame
        kind='handoff'
        title='Certificate management is not available'
        description='It is turned off on this deployment, or you do not have permission to see agents.'
        docs={ctx.docs('certops.enable', 'Turning it on')}
      >
        <VStack align='stretch' spacing={2}>
          <Text fontSize='sm'>
            An operator must set CERTOPS_ENABLED and the two encryption keys on
            the API, and run the certificate worker. Workspace managers can then
            install agents.
          </Text>
          <DashboardActionButton
            leftIcon={<FiRefreshCw />}
            variant='outline'
            onClick={poll}
          >
            Check again
          </DashboardActionButton>
        </VStack>
      </StepFrame>
    );
  }

  if (infra === 'kubernetes') {
    let values = '';
    let valuesError = '';
    try {
      values = buildControllerValues({
        apiUrl: ctx.apiUrl,
        workspaceId: ctx.workspaceId,
        clusterId,
      });
    } catch (e) {
      valuesError = clusterId ? e.message : '';
    }
    return (
      <StepFrame
        kind='runbook'
        title='Install the Kubernetes controller'
        description='Observe mode only reads cert-manager resources. It never changes the cluster.'
        docs={ctx.docs('certops.controller', 'Controller install')}
        actions={
          <PrimaryButton
            isDisabled={!values}
            onClick={() => saveCertops(ctx, { clusterId })}
          >
            I installed it
          </PrimaryButton>
        }
      >
        <VStack align='stretch' spacing={3}>
          <FormControl>
            <FormLabel fontSize='sm'>1. Choose a cluster id</FormLabel>
            <Input
              size='sm'
              aria-label='Cluster id'
              placeholder='prod-eu'
              value={clusterId}
              onChange={e => setClusterId(e.target.value)}
            />
          </FormControl>
          {valuesError ? <ErrorText>{valuesError}</ErrorText> : null}
          <InstallStep
            n={2}
            text='Create a machine token for this cluster. It is bound to the cluster id above, can only report certificates, and is shown once. Then store it in the cluster with the command below.'
          >
            {machineError ? (
              <DashboardErrorAlert>{machineError}</DashboardErrorAlert>
            ) : null}
            {machineToken ? (
              <>
                <CopyBlock
                  label='One-time machine token'
                  text={machineToken.plaintext}
                  allowSecret
                />
                <Text
                  fontSize='xs'
                  color={muted}
                  data-testid='machine-token-bound'
                >
                  Bound to cluster {machineToken.clusterId}. If you change the
                  cluster id above, create another token.
                </Text>
                <HStack>
                  <DashboardActionButton
                    size='sm'
                    variant='outline'
                    onClick={issueMachineToken}
                    isLoading={machineBusy}
                    isDisabled={!isValidControllerClusterId(clusterId)}
                  >
                    Create another token
                  </DashboardActionButton>
                </HStack>
              </>
            ) : (
              <>
                <SlotBlock
                  label='One-time machine token'
                  placeholder='<machine token>'
                />
                <HStack>
                  <PrimaryButton
                    size='sm'
                    onClick={issueMachineToken}
                    isLoading={machineBusy}
                    isDisabled={!isValidControllerClusterId(clusterId)}
                  >
                    Create machine token
                  </PrimaryButton>
                </HStack>
                {!isValidControllerClusterId(clusterId) ? (
                  <Text
                    fontSize='xs'
                    color={muted}
                    data-testid='machine-token-hint'
                  >
                    Choose a valid cluster id first: lowercase letters, digits
                    and hyphens.
                  </Text>
                ) : null}
              </>
            )}
            <DetailsSection
              summary='Create it in settings instead'
              testId='machine-token-manual'
            >
              <Text fontSize='sm'>
                In Certificate Management, open Settings and add a token with
                the scope <code>{CONTROLLER_TOKEN_SCOPE}</code> and that same
                cluster id (the token is bound to it).
              </Text>
            </DetailsSection>
            <CopyBlock
              label='Create the secret (token read from stdin)'
              text={buildControllerSecretCommand({})}
            />
          </InstallStep>
          {values ? (
            <>
              <Text fontSize='sm'>
                3. Save these values as controller-values.yaml, then upgrade
                your TokenTimer Helm release with them, in the same namespace.
                cert-manager must already be installed in the cluster.
              </Text>
              <CopyBlock label='Helm values' text={values} />
              <Text fontSize='sm'>
                If this cluster does not run TokenTimer, add these lines to the
                same file too. The chart otherwise installs the whole
                application and asks for an admin email and a database, and only
                the controller is wanted here.
              </Text>
              <CopyBlock
                label='Only if the cluster has no TokenTimer release'
                text={buildControllerOnlyValues()}
              />
              <CopyBlock
                label='Apply the values'
                text={buildControllerUpgradeCommand({})}
              />
              {isLoopbackHttp(ctx.apiUrl) ? (
                <Text fontSize='xs' color={muted}>
                  This API address is localhost, which a pod cannot reach. Use
                  an address the cluster can resolve for api.url.
                </Text>
              ) : null}
            </>
          ) : null}
          <VStack align='stretch' spacing={2} data-testid='controller-status'>
            <HStack>
              <Text as='h3' fontSize='sm' fontWeight='semibold'>
                Controller status
              </Text>
              {clusterReported ? (
                <StatusTag tone='green'>Reporting</StatusTag>
              ) : (
                <StatusTag>Waiting for the controller</StatusTag>
              )}
            </HStack>
            <JobTimelineList
              label='Controller timeline'
              events={(agentsSummaryControllers(ctx) || [])
                .filter(c => !clusterId || c.clusterId === clusterId)
                .filter(c => c.lastReportedAt)
                .map(c => ({
                  id: `cluster-${c.clusterId}`,
                  at: c.lastReportedAt,
                  label: `Last report from cluster ${c.clusterId}`,
                  status: 'done',
                }))}
            />
          </VStack>
          <Text fontSize='xs' color={muted}>
            {clusterReported
              ? 'The controller has reported certificates from this cluster.'
              : 'This page checks every few seconds and turns to Reporting once the controller sends its first cert-manager Certificate, so the cluster needs at least one. If it stays empty, read the controller pod logs and confirm the token is bound to this cluster id.'}
          </Text>
        </VStack>
      </StepFrame>
    );
  }

  let command = '';
  let commandError = '';
  // The hardened service can only write where --write-path says and reload
  // only what --reload-service allows, so the choices made in the
  // configuration step have to reach the installer.
  try {
    command = buildInstallCommand({
      os,
      apiUrl: ctx.apiUrl,
      workspaceId: ctx.workspaceId,
      writePaths: installerOptions.writePaths,
      reloadServices: installerOptions.reloadServices,
    });
  } catch (e) {
    commandError = e.message;
  }
  const windowsPackages = os === 'windows' ? buildWindowsPackageSteps() : null;
  const windowsGuard =
    "if (-not $TtSignatureVerified -or $TtVerifiedPackage -cne (Get-Location).Path) { throw 'Complete the signature check in this folder first' }";
  const windowsDryRun = `& {\n$ErrorActionPreference = 'Stop'\n${windowsGuard}\n$global:TtDryRunPassed = $false\n${command} --dry-run\nif ($LASTEXITCODE -ne 0) { throw 'Dry run failed; stop and review its output' }\n$global:TtDryRunPassed = $true\n}`;
  const windowsInstall = `& {\n$ErrorActionPreference = 'Stop'\n${windowsGuard}\nif (-not $TtDryRunPassed) { throw 'Complete the dry run first' }\n${command}\n}`;
  const gap = target
    ? capabilityGap(
        saved.objective,
        infra,
        target.declaredCapabilities,
        destination
      )
    : [];
  const verdict = target ? describeAgent(target, gap) : null;
  // Automation needs the certbot profile, which is only reported at
  // registration. A discovery-only agent is connected but cannot be used.
  const wantedProfileName = commandProfileFor(saved.objective, infra);
  const lacksProfile =
    Boolean(wantedProfileName) &&
    Boolean(target) &&
    !(target.commandProfiles || []).includes(wantedProfileName);
  const healthy = Boolean(verdict?.healthy) && !lacksProfile;
  // An agent the operator chose in "Where will the certificates live?" is
  // the only one this step looks at, and its install commands stay folded.
  const chosenName = chosen
    ? chosen.hostname || chosen.name
    : 'The agent you chose';
  const choiceOffline =
    Boolean(chosen) && !chosenMismatch && chosen.livenessState !== 'live';
  const foldInstall = Boolean(chosen) && !chosenMismatch && !needsRerun;
  const Fold = foldInstall ? FoldedInstall : Fragment;
  // The Continue is the operator's confirmation of the chosen agent.
  const confirmed =
    Boolean(chosenId) && saved.chosenAgentConfirmed === chosenId;
  const confirmChosen = async () => {
    setError('');
    try {
      await saveCertops(ctx, { chosenAgentConfirmed: chosenId });
    } catch (e) {
      setError(e.message || 'Could not save your progress.');
    }
  };
  // Back to the normal path: provision a new agent.
  const installNewInstead = async () => {
    setError('');
    try {
      await ctx.controller.update(session => ({
        progress: {
          ...session.progress,
          certops: chooseInfrastructure(
            session.progress?.certops,
            saved.objective,
            saved.infrastructure || infra,
            null
          ),
        },
      }));
      await ctx.refresh();
    } catch (e) {
      setError(e.message || 'Could not save your progress.');
    }
  };
  return (
    <StepFrame
      kind='runbook'
      title='Install the agent'
      description='Run the command on the server that holds the certificates. This page watches for the agent to appear.'
      docs={[
        ...ctx.docs(
          os === 'windows' ? 'certops.installWindows' : 'certops.installLinux',
          'Full install guide'
        ),
      ]}
      actions={
        chosenId && healthy && !confirmed ? (
          <PrimaryButton onClick={confirmChosen}>Continue</PrimaryButton>
        ) : chosenId && !healthy ? (
          <DashboardActionButton variant='outline' onClick={installNewInstead}>
            Install a new agent instead
          </DashboardActionButton>
        ) : healthy ? undefined : (
          <DashboardActionButton variant='outline' onClick={installLater}>
            I will install it later
          </DashboardActionButton>
        )
      }
    >
      <VStack align='stretch' spacing={3}>
        {error ? <DashboardErrorAlert>{error}</DashboardErrorAlert> : null}
        {deferred ? (
          <StatusPanel status='info' title='Saved' testId='install-later'>
            <VStack align='start' spacing={2}>
              <Text fontSize='sm'>
                Saved. This step stays open until a suitable agent connects. To
                come back, use the setup banner on Certificate Management (shown
                while nothing is set up there) or Preferences, Setup guide, Open
                setup guide.
              </Text>
              {ctx.leaveGuide ? (
                <DashboardActionButton size='sm' onClick={ctx.leaveGuide}>
                  Go to Certificate Management
                </DashboardActionButton>
              ) : null}
            </VStack>
          </StatusPanel>
        ) : saved.agentLaterAt ? (
          <Text fontSize='xs' color={muted}>
            You paused here earlier. This page keeps watching for the agent.
          </Text>
        ) : null}
        {chosenId ? (
          <StatusPanel
            status={
              chosen && !chosenMismatch && !choiceOffline ? 'info' : 'warning'
            }
            title={
              !chosen
                ? 'Your agent is not in this workspace'
                : chosenMismatch
                  ? 'Your agent does not fit this setup'
                  : choiceOffline
                    ? 'Waiting for your agent'
                    : 'Using your agent'
            }
            testId='chosen-agent'
          >
            <Text fontSize='sm'>
              {!chosen
                ? 'The agent you chose is no longer listed here. Choose another one in Where will the certificates live?, or install a new agent.'
                : chosenMismatch
                  ? `${chosenName}: ${chosenMismatch}. Upgrade it, choose another one in Where will the certificates live?, or install a new agent.`
                  : choiceOffline
                    ? `${chosenName} has not checked in recently. This step waits for it to come online. Start it on its server, or install a new agent instead.`
                    : `${chosenName} (${platformLabel(chosen.platform)}, version ${chosen.agentVersion}).`}
            </Text>
          </StatusPanel>
        ) : null}
        {needsRerun ? (
          <StatusPanel
            status='warning'
            title='Run the installer again'
            testId='reinstall-needed'
          >
            <VStack align='start' spacing={2}>
              <Text fontSize='sm'>
                This goal needs different installer options. Run the command
                below again on the server. The installer asks for a bootstrap
                token again: create another one with the token button in step{' '}
                {os === 'windows' ? 5 : 3}
                of this card.
              </Text>
              <DashboardActionButton size='sm' onClick={confirmRerun}>
                I ran the command again
              </DashboardActionButton>
            </VStack>
          </StatusPanel>
        ) : null}
        <Fold>
          {certopsObjectiveFor(ctx) === 'adcs' ? (
            <StatusPanel
              status='info'
              title='Where to install it'
              testId='adcs-host-note'
            >
              Install the agent on a domain-joined Windows Server member that
              can reach your CA. A domain controller is not supported. Grant its
              computer account Enroll on the certificate template (in the
              template's Security tab).
            </StatusPanel>
          ) : null}
          {os === 'linux' && ['automate', 'vault'].includes(saved.objective) ? (
            <Callout kind='before' title='Install certbot first'>
              <Text fontSize='sm' data-testid='certbot-note'>
                The agent places orders with /usr/bin/certbot on the issuing
                server, so install it first (for example sudo apt install
                certbot).
              </Text>
            </Callout>
          ) : null}
          {isLoopbackHttp(ctx.apiUrl) ? (
            <StatusPanel
              status='warning'
              title='This address is localhost'
              testId='loopback-note'
            >
              This API address is localhost, so it only works when the agent
              runs on this same machine. For a server elsewhere, open the
              dashboard through the address that server can reach.
            </StatusPanel>
          ) : null}
          <VStack align='stretch' spacing={3} data-testid='install-steps'>
            <InstallStep
              n={1}
              text={
                os === 'windows'
                  ? `Use an empty folder owned by Administrators or SYSTEM, writable only by them, with no linked paths. Install machine-wide Node.js 22 or 24 from a protected location. Download all three TokenTimer ${AGENT_PACKAGE_VERSION} files into that folder, then open elevated Windows PowerShell there.`
                  : notes[0]
              }
            >
              {os === 'windows' ? (
                <>
                  <HStack
                    flexWrap='wrap'
                    spacing={3}
                    data-testid='windows-release-links'
                  >
                    {buildWindowsPackageLinks().map(link => (
                      <DocsLink key={link.url} href={link.url}>
                        {link.label}
                      </DocsLink>
                    ))}
                  </HStack>
                  <DetailsSection summary='Download with PowerShell instead'>
                    <CopyBlock
                      label='Download the three release files'
                      text={windowsPackages.download}
                    />
                  </DetailsSection>
                </>
              ) : (
                <CopyBlock
                  label='Download, verify and extract the agent package (replace <version>)'
                  text={buildPackageCommand(os)}
                />
              )}
              <HStack data-testid='package-doc-links'>
                {ctx
                  .docs('certops.agentPackage', 'Where to get the package')
                  .map(link => (
                    <DocsLink key={link.url} href={link.url}>
                      {link.label}
                    </DocsLink>
                  ))}
              </HStack>
            </InstallStep>
            {os === 'windows' ? (
              <>
                <InstallStep
                  n={2}
                  text='Verify the archive and receipt before extraction. Stop if a check or extraction fails; use the same PowerShell session throughout.'
                >
                  <DetailsSection summary='Show archive verification command'>
                    <CopyBlock
                      label='Verify the archive and extract'
                      text={windowsPackages.verifyAndExtract}
                    />
                  </DetailsSection>
                </InstallStep>
                <InstallStep
                  n={3}
                  text='Check every Windows program and script against the receipt, including its file digest, signer and Authenticode timestamp. Stop if any check fails.'
                >
                  <DetailsSection summary='Show signature verification command'>
                    <CopyBlock
                      label='Verify Windows signatures'
                      text={windowsPackages.authenticode}
                    />
                  </DetailsSection>
                </InstallStep>
                <InstallStep
                  n={4}
                  text='Run the installer dry run and review its result. It does not use a bootstrap token.'
                >
                  {commandError ? (
                    <DashboardErrorAlert>{commandError}</DashboardErrorAlert>
                  ) : (
                    <CopyBlock
                      label='Dry-run command (run as administrator)'
                      text={windowsDryRun}
                    />
                  )}
                </InstallStep>
              </>
            ) : (
              <InstallStep n={2} text={notes[1]} />
            )}
            <InstallStep
              n={os === 'windows' ? 5 : 3}
              text='Create a one-time bootstrap token. It is shown once and expires in 24 hours. If you lose it or it expires, create another.'
            >
              {tokenError ? (
                <DashboardErrorAlert>{tokenError}</DashboardErrorAlert>
              ) : null}
              {token ? (
                <>
                  <CopyBlock
                    label='One-time bootstrap token'
                    text={token.plaintext}
                    allowSecret
                  />
                  <HStack>
                    <DashboardActionButton
                      size='sm'
                      variant='outline'
                      onClick={issueToken}
                      isLoading={busy}
                    >
                      Create another token
                    </DashboardActionButton>
                  </HStack>
                </>
              ) : (
                <>
                  <SlotBlock
                    label='One-time bootstrap token'
                    placeholder='<bootstrap token>'
                  />
                  <HStack>
                    <PrimaryButton
                      size='sm'
                      onClick={issueToken}
                      isLoading={busy}
                    >
                      Create bootstrap token
                    </PrimaryButton>
                  </HStack>
                </>
              )}
            </InstallStep>
            <InstallStep
              n={os === 'windows' ? 6 : 4}
              text={
                os === 'windows'
                  ? 'Run the installation only after the checks and dry run pass. Paste the token into the hidden prompt; do not put it on the command line.'
                  : notes[2]
              }
            >
              {commandError ? (
                <DashboardErrorAlert>{commandError}</DashboardErrorAlert>
              ) : (
                <CopyBlock
                  label='Install command (run as administrator)'
                  text={os === 'windows' ? windowsInstall : command}
                />
              )}
            </InstallStep>
            {os === 'windows' ? null : <InstallStep n={5} text={notes[3]} />}
            <Text fontSize='xs' color={muted} data-testid='keep-config-note'>
              The installer keeps a config.json that already exists (
              {configPath}
              ), so the file you saved in the previous step stays as it is.
            </Text>
            {notes.slice(4).map(n => (
              <Text key={n} fontSize='xs' color={muted}>
                {n}
              </Text>
            ))}
          </VStack>
        </Fold>
        <HStack>
          <Text as='h3' fontSize='sm' fontWeight='semibold'>
            Agent status
          </Text>
          {!target ? (
            <StatusTag>Waiting for an agent</StatusTag>
          ) : healthy ? (
            <StatusTag tone='green'>Connected</StatusTag>
          ) : (
            <StatusTag tone='orange'>Needs attention</StatusTag>
          )}
        </HStack>
        {target ? (
          <VStack align='stretch' spacing={2}>
            <Text fontSize='sm'>
              {target.hostname || target.name} ({target.platform}, version{' '}
              {target.agentVersion})
            </Text>
            <AgentCheckIn workspaceId={ctx.workspaceId} agent={target} />
            {lacksProfile ? (
              <StatusPanel
                status='warning'
                title='Agent configuration needed'
                testId='lacks-profile-note'
              >
                The agent has not reported the {wantedProfileName} command
                profile. Save the configuration above, keep the existing agentId
                in config.json, then restart with {agentRestartCommandFor(os)}.
                <DetailsSection summary='If the profile still does not appear'>
                  <Text fontSize='sm'>
                    Current agents publish profiles at check-in and do not need
                    to register again. Older builds publish only on
                    registration: upgrade the agent, or register it again with a
                    one-time token and retire its old entry in Certificate
                    Management.
                  </Text>
                </DetailsSection>
              </StatusPanel>
            ) : null}
            {verdict.problems.map(p => (
              <WarnText key={p}>{p}</WarnText>
            ))}
          </VStack>
        ) : (
          <StatusPanel status='info' title='Waiting for an agent'>
            No agent has registered yet. TokenTimer checks every few seconds. If
            registration takes too long, check outbound HTTPS, the token expiry,
            and the service log.
          </StatusPanel>
        )}
      </VStack>
    </StepFrame>
  );
}
