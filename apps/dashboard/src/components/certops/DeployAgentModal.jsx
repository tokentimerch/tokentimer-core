import { Fragment, useEffect, useRef, useState } from 'react';
import {
  Alert,
  AlertDescription,
  AlertIcon,
  Box,
  Button,
  ButtonGroup,
  Checkbox,
  Code,
  FormControl,
  FormHelperText,
  FormLabel,
  HStack,
  Input,
  Modal,
  ModalBody,
  ModalCloseButton,
  ModalFooter,
  ModalHeader,
  ModalOverlay,
  Spinner,
  Text,
  VStack,
} from '@chakra-ui/react';
import {
  DashboardModalDescription,
  DashboardModalFrame,
  DashboardModalTitle,
  useDashboardModalProps,
} from '../DashboardModalFrame.jsx';
import CopyableCodeBlock from '../CopyableCodeBlock.jsx';
import LearnMorePanel from '../LearnMorePanel.jsx';
import ContactGroupCheckboxGroup from '../ContactGroupCheckboxGroup.jsx';
import { canonicalAgentContactGroupFields } from '../../utils/contactGroupAssignment.js';
import { resolveApiBaseUrl } from '../../utils/resolveApiBaseUrl.js';
import { useWorkspace } from '../../utils/WorkspaceContext.jsx';
import { workspaceAPI } from '../../utils/apiClient';
import { displayDayTime } from '../../utils/displayDates.js';
import { showError, showSuccess } from '../../utils/toast.js';
import { useDashboardThemeColors } from '../../hooks/useDashboardTheme.js';
import { SELF_HOSTED_DOCS_BASE } from '../../utils/docsUrls.js';
import {
  AGENT_BOOTSTRAP_TOKEN_NAME_MAX_LENGTH,
  createBootstrapToken,
  listAgents,
  listBootstrapTokens,
} from './certopsAgentsApi.js';
import { useCertOpsCanManage } from './useCertOps.js';
import { CopyBlock } from '../onboarding/blocks.jsx';
import {
  buildPackageCommand,
  buildWindowsPackageSteps,
  isLoopbackHttp,
  WINDOWS_INSTALLER,
} from '../onboarding/certopsConfig.js';
import {
  WINDOWS_DOWNLOAD_NOTE,
  WindowsPackageDownloads,
  WindowsPackageCheck,
  windowsPackageChecks,
} from '../onboarding/WindowsPackagePreparation.jsx';

/** Poll cadence while waiting for the freshly installed agent to register. */
const WAIT_POLL_INTERVAL_MS = 10000;
/** Cycles without a fresh agent before showing the "still waiting" hint (~30s). */
const MISSED_CYCLES_WARNING_THRESHOLD = 3;

function toIsoExpiry(localValue) {
  if (!localValue) return null;
  const date = new Date(localValue);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function localDatetimeValue(date) {
  const pad = n => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function nowLocalDatetimeValue() {
  return localDatetimeValue(new Date());
}

/** Default token expiry: 24 hours out (server requires expiry <= 30 days). */
function defaultExpiryLocalValue() {
  return localDatetimeValue(new Date(Date.now() + 24 * 60 * 60 * 1000));
}

/**
 * Copy-paste install command without the bootstrap token: the installer reads
 * the token from a hidden interactive prompt (or from the
 * TOKENTIMER_AGENT_BOOTSTRAP_TOKEN environment variable) when no
 * --bootstrap-token flag is given, so the secret never lands in shell history.
 * Same contract on both platforms; only the installer script and shell
 * differ (see certops-agent-install-windows.mdx for the native Windows
 * Service installer this Windows command drives).
 */
function buildTokenlessInstallCommand({ apiUrl, workspaceId, os }) {
  if (os === 'windows') {
    return [
      `${WINDOWS_INSTALLER} \``,
      `  --api-url '${apiUrl}' \``,
      `  --workspace-id '${workspaceId}' \``,
      `  --trust-store`,
    ].join('\n');
  }
  return [
    // `bash` keeps older release tarballs working, where the installer
    // shipped without the executable bit. The script sits under scripts/ in the package.
    `sudo bash ./scripts/install-agent.sh \\`,
    `  --api-url '${apiUrl}' \\`,
    `  --workspace-id '${workspaceId}' \\`,
    `  --trust-store`,
  ].join('\n');
}

/**
 * Full install runbook, anchored to the platform-specific step this modal
 * reproduces interactively. Self-hosted docs (`/docs/self-hosted/...`), not
 * cloud: this file lives in the self-hosted dashboard bundle.
 */
function buildInstallDocsUrl(os) {
  const base = `${SELF_HOSTED_DOCS_BASE}/runbooks`;
  return os === 'windows'
    ? `${base}/certops-agent-install-windows#windows-install`
    : `${base}/certops-agent-install#install`;
}

function createErrorMessage(err) {
  const code = err?.response?.data?.code;
  const status = err?.response?.status;
  if (status === 403 || code === 'INSUFFICIENT_ROLE') {
    return 'You need workspace manager permission to create bootstrap tokens.';
  }
  if (code === 'CERTOPS_AGENT_BOOTSTRAP_TOKEN_NAME_INVALID') {
    return 'Token name is invalid. Use a non-empty name up to 128 characters.';
  }
  if (
    code === 'CERTOPS_AGENT_BOOTSTRAP_TOKEN_EXPIRY_INVALID' ||
    code === 'CERTOPS_AGENT_BOOTSTRAP_TOKEN_INVALID'
  ) {
    return 'Expiry is invalid. Choose a future date within the next 30 days.';
  }
  return (
    err?.response?.data?.error ||
    err?.message ||
    'Could not create bootstrap token.'
  );
}

/** What to say about the agent that used the token, from its current state. */
function describeRegistration(agent) {
  const name = agent?.name || agent?.hostname || agent?.agentId;
  if (agent?.livenessState === 'live') {
    return {
      status: 'success',
      title: 'Agent registered',
      text: `${name} is now connected. Manage it in the agent fleet table.`,
    };
  }
  if (agent?.livenessState === 'retired' || agent?.status === 'retired') {
    return {
      status: 'warning',
      title: 'Agent registered, then retired',
      text: `${name} used this token, but it is retired and takes no jobs. To use this server, deploy another agent.`,
    };
  }
  return {
    status: 'warning',
    title: 'Agent registered, not connected',
    text: `${name} used this token, but it has stopped reporting. Check that its service is running on the server, then check its state in the agent fleet table.`,
  };
}

/**
 * Guided "Deploy an agent" flow, as a modal launched from a button on the
 * Agents tab (U4). The bootstrap-token list and its revoke dialog stay
 * inline on the tab, since they are ongoing state rather than a one-time
 * task; this modal only carries the install/create/wait steps.
 *
 *  1. create a bootstrap token (show-once secret), which stays on screen,
 *  2. download and check the package, then run a pre-filled install command on
 *     the target host; the installer pauses at a hidden prompt asking for the
 *     bootstrap token, which is never embedded in the command,
 *  3. wait for the agent to register. The poll reads the token the modal
 *     created and reports only the agent whose row id the token records as
 *     `usedByAgentId`, so another agent that registers at the same time is
 *     never confirmed. A failed read keeps the wait going.
 *
 * **The show-once secret is the hazard a modal introduces that a page did
 * not have.** An accidental backdrop click or Escape must not destroy an
 * unacknowledged credential, so once the secret is on screen this modal
 * disables the close button, the overlay click, and Escape, and requires the
 * explicit "Continue" acknowledgement below. The registration poll survives
 * being backgrounded (it is driven by the wait state, not by modal
 * visibility) and is always cancelled on unmount.
 */
export default function DeployAgentModal({
  isOpen,
  onClose,
  onAgentRegistered,
  certOpsPaused = false,
}) {
  const { workspaceId } = useWorkspace();
  const canManage = useCertOpsCanManage();
  const { muted } = useDashboardThemeColors();
  const {
    overlayProps,
    headerProps,
    bodyProps,
    footerProps,
    closeButtonProps,
    outlineButtonProps,
    primaryButtonProps,
  } = useDashboardModalProps();

  const [name, setName] = useState('');
  const [expiresLocal, setExpiresLocal] = useState(defaultExpiryLocalValue());
  const [downtimeAlertsEnabled, setDowntimeAlertsEnabled] = useState(true);
  const [contactGroupIds, setContactGroupIds] = useState([]);
  const [contactGroups, setContactGroups] = useState([]);
  const [defaultContactGroupId, setDefaultContactGroupId] = useState('');
  const [creating, setCreating] = useState(false);
  const [plaintextToken, setPlaintextToken] = useState('');
  const [secretAcknowledged, setSecretAcknowledged] = useState(false);
  // 'linux' | 'windows'; only changes which install command/instructions
  // step 1 shows, never anything server-side (both platforms register
  // through the same bootstrap-token flow below).
  const [targetOs, setTargetOs] = useState('linux');
  // 'idle' | 'waiting' | 'registered'
  const [waitState, setWaitState] = useState('idle');
  const [registeredAgent, setRegisteredAgent] = useState(null);
  // Poll ticks since entering 'waiting' that did not find a fresh agent;
  // drives the "still waiting" hint below, never the poll itself.
  const [missedCycles, setMissedCycles] = useState(0);
  // Set when the watched token was revoked or expired before any agent used
  // it: the wait stops and the modal says why.
  const [tokenProblem, setTokenProblem] = useState(null);
  // Id of the bootstrap token this modal created. The agent that registers
  // with it is the only one the poll may report.
  const bootstrapTokenIdRef = useRef(null);

  // Contact groups load lazily when the modal opens, same pattern as
  // CertificateTokenDetailModal / AgentFleetPanel's Edit alerting modal.
  useEffect(() => {
    if (!isOpen || !workspaceId) return undefined;
    let cancelled = false;
    workspaceAPI
      .getAlertSettings(workspaceId)
      .then(settings => {
        if (cancelled) return;
        setContactGroups(
          Array.isArray(settings?.contact_groups) ? settings.contact_groups : []
        );
        setDefaultContactGroupId(settings?.default_contact_group_id || '');
      })
      .catch(() => {
        if (!cancelled) setContactGroups([]);
      });
    return () => {
      cancelled = true;
    };
  }, [isOpen, workspaceId]);

  const resetWizard = () => {
    setName('');
    setExpiresLocal(defaultExpiryLocalValue());
    setDowntimeAlertsEnabled(true);
    setContactGroupIds([]);
    setCreating(false);
    setPlaintextToken('');
    setSecretAcknowledged(false);
    setWaitState('idle');
    setRegisteredAgent(null);
    setMissedCycles(0);
    setTokenProblem(null);
    setTargetOs('linux');
    bootstrapTokenIdRef.current = null;
  };

  // Poll while waiting. The agent is confirmed only when the watched token
  // records it as `usedByAgentId` (the agent's row id) and the fleet lists
  // it. Any failed read leaves the wait open. Driven by waitState, not isOpen:
  // closing the modal while still watching would otherwise silently stop the
  // poll with no way to resume it, and onAgentRegistered must fire even if
  // the operator has moved off this modal.
  useEffect(() => {
    if (waitState !== 'waiting' || !workspaceId) return undefined;
    let cancelled = false;
    const requestWorkspaceId = workspaceId;

    const poll = async isFirstTick => {
      let fresh = null;
      try {
        const tokenId = bootstrapTokenIdRef.current;
        // Without the token id the link cannot be checked, so nothing is confirmed.
        if (tokenId) {
          const tokens = await listBootstrapTokens(requestWorkspaceId);
          if (cancelled) return;
          const token = (tokens.items || []).find(item => item.id === tokenId);
          if (
            token &&
            !token.usedByAgentId &&
            (token.status === 'revoked' || token.status === 'expired')
          ) {
            setTokenProblem(token.status);
            setWaitState('idle');
            return;
          }
          if (token?.usedByAgentId) {
            const data = await listAgents(requestWorkspaceId);
            if (cancelled) return;
            fresh =
              (data.items || []).find(
                agent => agent.id === token.usedByAgentId
              ) || null;
          }
        }
        if (fresh) {
          setRegisteredAgent(fresh);
          setWaitState('registered');
          showSuccess('Agent registered');
          if (typeof onAgentRegistered === 'function') onAgentRegistered();
        }
      } catch (_) {
        // A failed poll is itself "still not resolved this cycle" for the
        // missed-cycle count below - a persistently broken API path must
        // still escalate, not spin silently forever.
      }
      // The immediate tick fires at t=0, before any real interval has
      // elapsed, so it must not count toward the elapsed-time hint below or
      // the displayed "Xs" text would overstate actual wait time by one
      // full WAIT_POLL_INTERVAL_MS.
      if (!isFirstTick && !fresh && !cancelled) {
        setMissedCycles(count => count + 1);
      }
    };

    poll(true);
    const timer = setInterval(() => poll(false), WAIT_POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [waitState, workspaceId, onAgentRegistered]);

  const expiresAtIso = toIsoExpiry(expiresLocal);
  const expiryInPast =
    Boolean(expiresAtIso) && new Date(expiresAtIso).getTime() <= Date.now();
  const canSubmit =
    Boolean(name.trim()) &&
    Boolean(expiresAtIso) &&
    !expiryInPast &&
    !creating &&
    !certOpsPaused &&
    Boolean(workspaceId);

  const apiUrl =
    typeof window !== 'undefined' && window.location
      ? resolveApiBaseUrl() || window.location.origin
      : '';
  const installCommand = buildTokenlessInstallCommand({
    apiUrl,
    workspaceId: workspaceId || '<workspace-id>',
    os: targetOs,
  });
  // The installers accept only https, except loopback with an explicit flag.
  const plainHttpApiUrl = Boolean(apiUrl) && !/^https:\/\//i.test(apiUrl);
  const loopbackApiUrl = isLoopbackHttp(apiUrl);
  const windowsPackages =
    targetOs === 'windows' ? buildWindowsPackageSteps() : null;

  const hasUnacknowledgedSecret =
    Boolean(plaintextToken) && !secretAcknowledged;
  // Nothing saves these fields after the token exists, so they stay locked.
  // Starting again with other settings is the way to change them.
  const formFrozen = Boolean(plaintextToken);
  const expiryLabel = displayDayTime(expiresAtIso);

  const beginWaiting = () => {
    setRegisteredAgent(null);
    setMissedCycles(0);
    setTokenProblem(null);
    setWaitState('waiting');
  };

  const handleCreate = async () => {
    if (!canSubmit) return;
    const requestWorkspaceId = workspaceId;
    setCreating(true);
    try {
      const result = await createBootstrapToken(requestWorkspaceId, {
        name: name.trim(),
        expiresAt: expiresAtIso,
        downtimeAlertsEnabled,
        ...canonicalAgentContactGroupFields(contactGroupIds),
      });
      const plaintext =
        typeof result?.plaintextToken === 'string'
          ? result.plaintextToken.trim()
          : '';
      if (!plaintext) {
        showError(
          'Create failed',
          'The server response did not include the token value. The token may have been created; check the bootstrap token list and revoke it if needed.'
        );
        return;
      }
      bootstrapTokenIdRef.current =
        typeof result?.token?.id === 'string' ? result.token.id : null;
      setPlaintextToken(plaintext);
      setSecretAcknowledged(false);
      showSuccess('Bootstrap token created');
    } catch (err) {
      showError('Create failed', createErrorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const handleClose = () => {
    if (hasUnacknowledgedSecret) return;
    onClose();
  };

  if (!canManage) return null;

  // Before the token exists, and again before the commands that would fail.
  const plainHttpWarning = plainHttpApiUrl ? (
    <Alert status='warning' variant='subtle' borderRadius='md'>
      <AlertIcon />
      <Text fontSize='sm'>
        Agents need an HTTPS address they can reach from their host. This
        address is plain http, so the dry run and the install command fail.{' '}
        {loopbackApiUrl
          ? 'For an agent on this same machine only, add --allow-insecure-local-http to both to test.'
          : `Give TokenTimer an HTTPS address before you ${plaintextToken ? 'run them' : 'create the token'}.`}
      </Text>
    </Alert>
  ) : null;
  const registration = describeRegistration(registeredAgent);

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      closeOnOverlayClick={!hasUnacknowledgedSecret}
      closeOnEsc={!hasUnacknowledgedSecret}
      isCentered
      scrollBehavior='inside'
    >
      <ModalOverlay {...overlayProps} />
      <DashboardModalFrame maxW={{ base: 'calc(100vw - 24px)', md: '640px' }}>
        <ModalHeader {...headerProps}>
          <DashboardModalTitle>Deploy an agent</DashboardModalTitle>
          <DashboardModalDescription>
            Agents run on your infrastructure and connect outbound-only. Keys
            never leave the agent host.
          </DashboardModalDescription>
        </ModalHeader>
        {!hasUnacknowledgedSecret ? (
          <ModalCloseButton {...closeButtonProps} />
        ) : null}
        <ModalBody {...bodyProps}>
          <VStack align='stretch' spacing={4}>
            <Box>
              <Text fontSize='sm' fontWeight='semibold' mb={2}>
                Step 1: Create a bootstrap token
              </Text>
              <VStack align='stretch' spacing={3}>
                <FormControl isRequired isDisabled={formFrozen}>
                  <FormLabel fontSize='sm'>Name</FormLabel>
                  <Input
                    value={name}
                    onChange={event => setName(event.target.value)}
                    maxLength={AGENT_BOOTSTRAP_TOKEN_NAME_MAX_LENGTH}
                    placeholder='e.g. dc1-edge-agent'
                    size='sm'
                  />
                  <FormHelperText>
                    Up to {AGENT_BOOTSTRAP_TOKEN_NAME_MAX_LENGTH} characters.
                    Single-use: one token registers exactly one agent.
                  </FormHelperText>
                </FormControl>

                <FormControl
                  isRequired
                  isInvalid={expiryInPast}
                  isDisabled={formFrozen}
                >
                  <FormLabel fontSize='sm'>Expires</FormLabel>
                  <Input
                    type='datetime-local'
                    value={expiresLocal}
                    onChange={event => setExpiresLocal(event.target.value)}
                    min={nowLocalDatetimeValue()}
                    size='sm'
                    maxW='280px'
                  />
                  <FormHelperText>
                    {expiryInPast
                      ? 'Expiry must be in the future.'
                      : 'Required; at most 30 days out. Defaults to 24 hours.'}
                  </FormHelperText>
                </FormControl>

                <FormControl isDisabled={formFrozen}>
                  <Checkbox
                    isChecked={downtimeAlertsEnabled}
                    onChange={event =>
                      setDowntimeAlertsEnabled(event.target.checked)
                    }
                    size='sm'
                  >
                    <Text as='span' fontSize='sm'>
                      Agent downtime alerts
                    </Text>
                  </Checkbox>
                  <FormHelperText>
                    Alert when this agent stops reporting (after 10 minutes by
                    default).
                  </FormHelperText>
                </FormControl>

                <FormControl
                  as='fieldset'
                  isDisabled={formFrozen}
                  minW={0}
                  overflow='hidden'
                >
                  <FormLabel as='legend' fontSize='sm'>
                    Contact groups
                  </FormLabel>
                  <ContactGroupCheckboxGroup
                    contactGroups={contactGroups}
                    value={contactGroupIds}
                    onChange={setContactGroupIds}
                    isDisabled={formFrozen}
                    defaultContactGroupId={defaultContactGroupId}
                    helperText=''
                  />
                  <FormHelperText>
                    New certificates this agent discovers start with these
                    groups. Its downtime alerts use them too. Leave empty to use
                    the workspace default.
                  </FormHelperText>
                </FormControl>

                {!plaintextToken ? plainHttpWarning : null}
                {!plaintextToken ? (
                  <Button
                    {...primaryButtonProps}
                    size='sm'
                    alignSelf='flex-start'
                    onClick={handleCreate}
                    isDisabled={!canSubmit}
                    isLoading={creating}
                    loadingText='Creating'
                  >
                    Create bootstrap token
                  </Button>
                ) : null}
                {certOpsPaused && !plaintextToken ? (
                  <Text fontSize='xs' color={muted}>
                    Certificate operations are paused for this workspace, so new
                    bootstrap tokens are refused.
                  </Text>
                ) : null}

                {plaintextToken ? (
                  <Alert
                    status='warning'
                    borderRadius='md'
                    variant='left-accent'
                  >
                    <AlertIcon />
                    <VStack align='stretch' spacing={3} flex='1'>
                      <AlertDescription fontSize='sm'>
                        This token is shown only once and registers exactly one
                        agent. Copy it now, or store it in your secret manager:
                        the installer asks for it in step 2.
                      </AlertDescription>
                      <CopyableCodeBlock
                        code={plaintextToken}
                        label='Bootstrap token'
                        copyable
                        monospace
                      />
                      {!secretAcknowledged ? (
                        <Button
                          size='sm'
                          colorScheme='orange'
                          alignSelf='flex-start'
                          onClick={() => setSecretAcknowledged(true)}
                        >
                          I have saved this token
                        </Button>
                      ) : null}
                    </VStack>
                  </Alert>
                ) : null}
                {plaintextToken &&
                secretAcknowledged &&
                waitState !== 'registered' ? (
                  <VStack align='stretch' spacing={2}>
                    {tokenProblem ? (
                      <Alert
                        status='warning'
                        borderRadius='md'
                        variant='subtle'
                      >
                        <AlertIcon boxSize={4} />
                        <AlertDescription fontSize='sm'>
                          {tokenProblem === 'revoked'
                            ? 'This token was revoked before any agent used it.'
                            : 'This token expired before any agent used it.'}{' '}
                          Create another token.
                        </AlertDescription>
                      </Alert>
                    ) : (
                      <Text fontSize='xs' color={muted}>
                        These settings are saved with the token. To change them,
                        create another token. This one stays valid until it
                        expires or you revoke it.
                      </Text>
                    )}
                    <Button
                      size='xs'
                      variant='outline'
                      alignSelf='flex-start'
                      onClick={resetWizard}
                    >
                      Create another token
                    </Button>
                  </VStack>
                ) : null}
              </VStack>
            </Box>

            <Box>
              <Text fontSize='sm' fontWeight='semibold' mb={2}>
                Step 2: Install the agent on the server
              </Text>
              <VStack align='stretch' spacing={2}>
                <ButtonGroup size='xs' isAttached variant='outline'>
                  <Button
                    colorScheme={targetOs === 'linux' ? 'blue' : undefined}
                    variant={targetOs === 'linux' ? 'solid' : 'outline'}
                    onClick={() => setTargetOs('linux')}
                  >
                    Linux
                  </Button>
                  <Button
                    colorScheme={targetOs === 'windows' ? 'blue' : undefined}
                    variant={targetOs === 'windows' ? 'solid' : 'outline'}
                    onClick={() => setTargetOs('windows')}
                  >
                    Windows
                  </Button>
                </ButtonGroup>
                {targetOs === 'windows' ? (
                  <>
                    <Text fontSize='sm' color={muted}>
                      {WINDOWS_DOWNLOAD_NOTE}
                    </Text>
                    <Text fontSize='sm' color={muted}>
                      The package check needs Windows Server 2019 or later,
                      64-bit PowerShell and the built-in tar.exe.
                    </Text>
                    <WindowsPackageDownloads steps={windowsPackages} />
                    {windowsPackageChecks(windowsPackages).map(check => (
                      <Fragment key={check.label}>
                        <Text fontSize='sm'>{check.text}</Text>
                        <WindowsPackageCheck check={check} />
                      </Fragment>
                    ))}
                    {plaintextToken ? plainHttpWarning : null}
                    <Text fontSize='sm'>
                      Run the dry run and review its result. It does not use a
                      bootstrap token.
                    </Text>
                    <CopyBlock
                      label='Dry-run command'
                      text={`${installCommand} --dry-run`}
                    />
                    <Text fontSize='sm'>
                      After the checks and dry run pass, run the installation
                      command.
                    </Text>
                    <CopyBlock label='Install command' text={installCommand} />
                  </>
                ) : (
                  <>
                    <Text fontSize='sm' color={muted}>
                      Use a systemd server with Node.js 22 or 24 and root
                      access. Download the agent package, check it and extract
                      it:
                    </Text>
                    <CopyBlock
                      label='Download, verify and extract the agent package'
                      text={buildPackageCommand('linux')}
                    />
                    {plaintextToken ? plainHttpWarning : null}
                    <Text fontSize='sm'>
                      In the same terminal, which is now in the extracted
                      folder, run the installer. Add{' '}
                      <Code fontSize='xs'>--dry-run</Code> first to see what it
                      will change.
                    </Text>
                    <CopyableCodeBlock
                      code={installCommand}
                      label='Install command'
                      copyable
                      monospace
                    />
                  </>
                )}
                <Text fontSize='sm'>
                  The installer asks for the token at a hidden prompt: paste the
                  token from step 1 there.
                </Text>
                <Text fontSize='xs' color={muted}>
                  Alternatively, set TOKENTIMER_AGENT_BOOTSTRAP_TOKEN before
                  running. The command itself does not include the token.
                </Text>
                <LearnMorePanel
                  variant='compact'
                  links={[
                    {
                      label: `Install guide (${targetOs === 'windows' ? 'Windows' : 'Linux'})`,
                      url: buildInstallDocsUrl(targetOs),
                    },
                  ]}
                />
                {plaintextToken && secretAcknowledged ? (
                  <Button
                    size='sm'
                    alignSelf='flex-start'
                    variant='outline'
                    onClick={beginWaiting}
                    isDisabled={waitState === 'waiting'}
                  >
                    I pasted the token, start watching
                  </Button>
                ) : null}
              </VStack>
            </Box>

            {waitState === 'waiting' ? (
              <Box>
                <Text fontSize='sm' fontWeight='semibold' mb={2}>
                  Step 3: Waiting for the agent to register
                </Text>
                <HStack spacing={2}>
                  <Spinner size='sm' />
                  <Text fontSize='sm'>
                    Checking every {WAIT_POLL_INTERVAL_MS / 1000}s for the agent
                    that uses this token. It should appear within about a minute
                    of the service starting.
                    {expiryLabel ? ` The token expires ${expiryLabel}.` : ''}
                  </Text>
                </HStack>
                {missedCycles >= MISSED_CYCLES_WARNING_THRESHOLD ? (
                  <Alert
                    status='warning'
                    variant='subtle'
                    borderRadius='md'
                    mt={2}
                  >
                    <AlertIcon boxSize={4} />
                    <AlertDescription fontSize='sm'>
                      Still waiting after{' '}
                      {Math.round(
                        (missedCycles * WAIT_POLL_INTERVAL_MS) / 1000
                      )}
                      s. This can mean the agent hasn't started registering yet,
                      or one of: the <Code fontSize='xs'>--api-url</Code> the
                      installer was given can't be reached from this host, a
                      firewall/proxy is blocking the outbound connection, the
                      bootstrap token has expired or was already used, or (if a
                      private CA is in play) the{' '}
                      <Code fontSize='xs'>--ca-bundle</Code> doesn't match what
                      the control plane presents. Check the agent's own logs on
                      the target host:
                      <Code fontSize='xs' display='block' mt={1}>
                        {targetOs === 'windows'
                          ? 'Get-Service TokenTimerAgent; Get-Content "C:\\ProgramData\\TokenTimerAgent\\state\\host.log" -Wait -Tail 20'
                          : 'systemctl status tokentimer-agent && journalctl -u tokentimer-agent -f'}
                      </Code>
                    </AlertDescription>
                  </Alert>
                ) : null}
                <Button
                  size='xs'
                  variant='ghost'
                  mt={2}
                  onClick={() => setWaitState('idle')}
                >
                  Stop waiting
                </Button>
              </Box>
            ) : null}

            {waitState === 'registered' && registeredAgent ? (
              <Alert
                status={registration.status}
                borderRadius='md'
                variant='left-accent'
              >
                <AlertIcon />
                <VStack align='stretch' spacing={2} flex='1'>
                  <Text fontSize='sm' fontWeight='semibold'>
                    {registration.title}
                  </Text>
                  <Text fontSize='sm'>{registration.text}</Text>
                  <Button
                    size='xs'
                    variant='outline'
                    alignSelf='flex-start'
                    onClick={resetWizard}
                  >
                    Deploy another agent
                  </Button>
                </VStack>
              </Alert>
            ) : null}
          </VStack>
        </ModalBody>
        <ModalFooter {...footerProps}>
          <Button
            {...outlineButtonProps}
            onClick={handleClose}
            isDisabled={hasUnacknowledgedSecret}
          >
            {waitState === 'registered' ? 'Done' : 'Cancel'}
          </Button>
        </ModalFooter>
      </DashboardModalFrame>
    </Modal>
  );
}
