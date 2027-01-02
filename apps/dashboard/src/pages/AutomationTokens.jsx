import { Fragment, useEffect, useRef, useState } from 'react';
import {
  Badge,
  Box,
  Checkbox,
  FormControl,
  FormHelperText,
  FormLabel,
  HStack,
  Input,
  SimpleGrid,
  Text,
  VStack,
} from '@chakra-ui/react';
import DashboardPageLayout from '../components/DashboardPageLayout';
import {
  DashboardActionButton,
  DashboardErrorAlert,
  DashboardPanel,
  DashboardPanelHeader,
  DashboardState,
} from '../components/DashboardPrimitives';
import { useDashboardTheme } from '../hooks/useDashboardTheme';
import { SETTINGS_SECTION_GAP } from '../styles/dashboardLayout';
import apiClient, { formatDateTime, workspaceAPI } from '../utils/apiClient';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';

const SCOPES = [
  ['scan', 'Run provider scans'],
  ['import', 'Import scan results'],
  ['cleanup', 'Delete obsolete items when requested'],
  ['renew', 'Preview, request and check certificate renewals'],
];
const DEFAULT_SCOPES = ['scan', 'import'];

function WorkspaceTokens({ workspaceId, linkRefused, onContinue }) {
  const { border, muted } = useDashboardTheme();
  const path = `/api/v1/workspaces/${workspaceId}/automation-tokens`;
  const [workspace, setWorkspace] = useState(null);
  const [tokens, setTokens] = useState(null);
  const [name, setName] = useState('');
  const nameLength = Array.from(name.trim()).length;
  const invalidName = nameLength < 3 || nameLength > 100;
  const [days, setDays] = useState('90');
  const [scopes, setScopes] = useState(DEFAULT_SCOPES);
  const [track, setTrack] = useState(true);
  const [secret, setSecret] = useState('');
  const [copyStatus, setCopyStatus] = useState('');
  const [revokeId, setRevokeId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [needsReload, setNeedsReload] = useState(false);
  const [restoreFocus, setRestoreFocus] = useState(false);
  const copyButton = useRef(null);
  const nameInput = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      workspaceAPI.get(workspaceId),
      apiClient.get(path, { signal: controller.signal }),
    ]).then(
      ([details, { data }]) => {
        if (controller.signal.aborted) return;
        setWorkspace(details);
        setTokens(data.tokens);
        setNeedsReload(false);
      },
      () => {
        if (!controller.signal.aborted)
          setError('Could not load the workspace and its automation tokens.');
      }
    );
    return () => controller.abort();
  }, [path, workspaceId, attempt]);

  useEffect(() => {
    if (secret) copyButton.current?.focus();
    else if (restoreFocus) nameInput.current?.focus();
  }, [secret, restoreFocus]);

  async function create(event) {
    event.preventDefault();
    if (busy || secret || !tokens || needsReload || invalidName) return;
    setBusy(true);
    setError('');
    try {
      const { data } = await apiClient.post(path, {
        name: name.trim(),
        expires_in_days: Number(days),
        scopes,
        track_inventory: track,
      });
      if (
        !data?.token?.id ||
        typeof data.plaintextToken !== 'string' ||
        !data.plaintextToken.trim()
      ) {
        throw new Error('Incomplete automation token creation response');
      }
      setTokens(current => [data.token, ...current]);
      setSecret(data.plaintextToken);
      setCopyStatus('');
      setName('');
      setDays('90');
      setScopes(DEFAULT_SCOPES);
      setTrack(true);
    } catch (failure) {
      const { status, data } = failure?.response || {};
      if (status >= 400 && status < 500 && status !== 408) {
        setError(
          typeof data?.error === 'string' && data.error.trim()
            ? data.error
            : 'Token creation was refused. Check the name, scopes and expiry.'
        );
        return;
      }
      setNeedsReload(true);
      setError(
        'Could not confirm token creation. Refresh the list. If the new token is there but you did not receive its secret, revoke it before creating a replacement.'
      );
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id) {
    setBusy(true);
    setError('');
    try {
      const { data } = await apiClient.delete(`${path}/${id}`);
      setTokens(current =>
        current.map(token => (token.id === id ? data.token : token))
      );
      setRevokeId(null);
    } catch {
      setError('Could not revoke the automation token.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <VStack align='stretch' spacing={SETTINGS_SECTION_GAP}>
      {(error || !tokens || needsReload) && (
        <DashboardPanel as='section' aria-label='Automation token status'>
          {error ? (
            <VStack align='stretch' spacing={3}>
              <DashboardErrorAlert>{error}</DashboardErrorAlert>
              {(!tokens || needsReload) && (
                <DashboardActionButton
                  alignSelf='start'
                  variant='outline'
                  onClick={() => {
                    setError('');
                    setAttempt(value => value + 1);
                  }}
                >
                  {needsReload ? 'Refresh token list' : 'Retry'}
                </DashboardActionButton>
              )}
            </VStack>
          ) : (
            <DashboardState type='loading' title='Loading automation tokens…' />
          )}
        </DashboardPanel>
      )}
      {tokens && (
        <>
          <DashboardPanel>
            {secret ? (
              <VStack align='stretch' spacing={3}>
                <DashboardPanelHeader
                  title='Save your token'
                  description={
                    <>
                      Copy this secret now and save it securely. It is shown
                      only once and only works in{' '}
                      <strong>{workspace.name}</strong>.
                    </>
                  }
                  mb={0}
                />
                <Input
                  size='sm'
                  aria-label='Automation token secret'
                  fontFamily='mono'
                  value={secret}
                  readOnly
                  onFocus={event => event.target.select()}
                />
                <HStack wrap='wrap'>
                  <DashboardActionButton
                    ref={copyButton}
                    colorScheme='blue'
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(secret);
                        setCopyStatus('Copied.');
                      } catch {
                        setCopyStatus('Select and copy the token manually.');
                      }
                    }}
                  >
                    Copy token
                  </DashboardActionButton>
                  <DashboardActionButton
                    variant='outline'
                    onClick={() => {
                      setRestoreFocus(true);
                      setSecret('');
                    }}
                  >
                    Done
                  </DashboardActionButton>
                  <Text role='status'>{copyStatus}</Text>
                </HStack>
              </VStack>
            ) : linkRefused ? (
              <VStack align='stretch' spacing={3}>
                <DashboardPanelHeader
                  title='Check the workspace'
                  description={
                    <>
                      The link you opened names a workspace you cannot open. You
                      are now in <strong>{workspace.name}</strong>. Continue
                      here to manage its tokens, or choose another workspace at
                      the top of the page.
                    </>
                  }
                  mb={0}
                />
                <DashboardActionButton
                  alignSelf='start'
                  variant='outline'
                  onClick={onContinue}
                >
                  Continue in {workspace.name}
                </DashboardActionButton>
              </VStack>
            ) : (
              <VStack as='form' align='stretch' spacing={4} onSubmit={create}>
                <DashboardPanelHeader
                  title='Create automation token'
                  description={
                    <>
                      Run provider scans, import findings, or request
                      certificate renewals without a user session. This token
                      only works in <strong>{workspace.name}</strong>.
                    </>
                  }
                  mb={0}
                />
                <SimpleGrid
                  templateColumns={{ base: '1fr', sm: 'minmax(0, 1fr) 10rem' }}
                  spacing={4}
                  maxW='40rem'
                >
                  <FormControl
                    isRequired
                    isInvalid={name.length > 0 && invalidName}
                  >
                    <FormLabel fontSize='sm'>Token name</FormLabel>
                    <Input
                      ref={nameInput}
                      size='sm'
                      placeholder='e.g. Scheduled Vault scan'
                      _placeholder={{ color: muted }}
                      value={name}
                      onChange={event => setName(event.target.value)}
                    />
                    <FormHelperText
                      color={
                        name.length > 0 && invalidName
                          ? 'dashboard.state.danger'
                          : muted
                      }
                      fontSize='xs'
                      aria-live='polite'
                    >
                      {name.length > 0 && invalidName
                        ? `Use 3 to 100 characters. Current length: ${nameLength}.`
                        : '3 to 100 characters'}
                    </FormHelperText>
                  </FormControl>
                  <FormControl isRequired>
                    <FormLabel fontSize='sm'>Expires in (days)</FormLabel>
                    <Input
                      size='sm'
                      type='number'
                      min={1}
                      max={365}
                      step={1}
                      value={days}
                      onChange={event => setDays(event.target.value)}
                    />
                  </FormControl>
                </SimpleGrid>
                <VStack as='fieldset' minW={0} align='start' spacing={2}>
                  <Text as='legend' fontSize='sm' fontWeight='medium' mb={2}>
                    Scopes
                  </Text>
                  {SCOPES.map(([id, label]) => (
                    <Fragment key={id}>
                      <Checkbox
                        size='sm'
                        isChecked={scopes.includes(id)}
                        isDisabled={
                          id === 'cleanup' && !scopes.includes('import')
                        }
                        onChange={event => {
                          const { checked } = event.target;
                          setScopes(current => {
                            if (checked) return [...current, id];
                            const next = current.filter(scope => scope !== id);
                            // Cleanup runs inside an import request.
                            return id === 'import'
                              ? next.filter(scope => scope !== 'cleanup')
                              : next;
                          });
                        }}
                      >
                        {label}
                      </Checkbox>
                      {id === 'cleanup' && (
                        <Text color={muted} fontSize='sm'>
                          {'Requires "Import scan results".'}
                        </Text>
                      )}
                    </Fragment>
                  ))}
                  {scopes.includes('renew') && (
                    <Text color={muted} fontSize='sm'>
                      Renewal requests require CertOps to be enabled and the
                      workspace to be eligible. Job approval still applies; this
                      token cannot approve jobs.
                    </Text>
                  )}
                </VStack>
                <Checkbox
                  size='sm'
                  isChecked={track}
                  onChange={event => setTrack(event.target.checked)}
                >
                  Track expiry in Tokens inventory
                </Checkbox>
                <Text color={muted} fontSize='sm'>
                  Inventory stores an expiry record, not the token secret.
                </Text>
                <DashboardActionButton
                  alignSelf='start'
                  type='submit'
                  colorScheme='blue'
                  isLoading={busy && !revokeId}
                  isDisabled={
                    busy || needsReload || !scopes.length || invalidName
                  }
                >
                  Create token
                </DashboardActionButton>
              </VStack>
            )}
          </DashboardPanel>
          <DashboardPanel>
            <VStack align='stretch' spacing={3}>
              <DashboardPanelHeader
                title={`Tokens in ${workspace.name}`}
                mb={0}
              />
              {tokens.length === 0 && (
                <DashboardState title='No automation tokens yet.' py={6} />
              )}
              {tokens.map(token => (
                <Box
                  key={token.id}
                  borderTopWidth='1px'
                  borderColor={border}
                  pt={3}
                >
                  <HStack wrap='wrap'>
                    <Text
                      fontSize='sm'
                      fontWeight='semibold'
                      overflowWrap='anywhere'
                    >
                      {token.name}
                    </Text>
                    <Badge
                      colorScheme={
                        token.status === 'active'
                          ? 'green'
                          : token.status === 'expired'
                            ? 'orange'
                            : 'gray'
                      }
                    >
                      {token.status}
                    </Badge>
                  </HStack>
                  <Text color={muted} fontSize='sm'>
                    <Text as='span' fontFamily='mono'>
                      {token.token_prefix}
                    </Text>{' '}
                    · {token.scopes.join(', ')}
                  </Text>
                  <Text color={muted} fontSize='sm'>
                    Expires {formatDateTime(token.expires_at)}
                  </Text>
                  {token.status !== 'revoked' &&
                    (revokeId === token.id && !linkRefused ? (
                      <VStack align='start' mt={2}>
                        <Text color={muted} fontSize='sm'>
                          Revoking blocks future calls with this token. It does
                          not cancel jobs already submitted.
                        </Text>
                        <HStack wrap='wrap'>
                          <DashboardActionButton
                            colorScheme='red'
                            isLoading={busy}
                            onClick={() => revoke(token.id)}
                          >
                            Confirm revoke
                          </DashboardActionButton>
                          <DashboardActionButton
                            variant='outline'
                            isDisabled={busy}
                            onClick={() => setRevokeId(null)}
                          >
                            Cancel
                          </DashboardActionButton>
                        </HStack>
                      </VStack>
                    ) : (
                      <DashboardActionButton
                        variant='outline'
                        mt={2}
                        isDisabled={busy || linkRefused || Boolean(revokeId)}
                        onClick={() => setRevokeId(token.id)}
                      >
                        Revoke
                      </DashboardActionButton>
                    ))}
                </Box>
              ))}
            </VStack>
          </DashboardPanel>
        </>
      )}
    </VStack>
  );
}

export default function AutomationTokens({
  session,
  onLogout,
  onAccountClick,
}) {
  const { workspaceId, selectWorkspace, linkRefused } = useWorkspace();
  return (
    <DashboardPageLayout
      session={session}
      onLogout={onLogout}
      onAccountClick={onAccountClick}
      pageTitle='Automation tokens'
      variant='wide'
    >
      {workspaceId && (
        <WorkspaceTokens
          key={workspaceId}
          workspaceId={workspaceId}
          linkRefused={linkRefused}
          onContinue={() =>
            selectWorkspace(workspaceId, { replace: true, confirm: true })
          }
        />
      )}
      {!workspaceId && (
        <DashboardPanel>
          <DashboardState title='Select a workspace to manage its tokens.' />
        </DashboardPanel>
      )}
    </DashboardPageLayout>
  );
}
