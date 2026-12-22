import { useEffect, useRef, useState } from 'react';
import {
  Badge,
  Box,
  Checkbox,
  FormControl,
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
];
const DEFAULT_SCOPES = ['scan', 'import'];

function WorkspaceTokens({ workspaceId }) {
  const { border, muted } = useDashboardTheme();
  const path = `/api/v1/workspaces/${workspaceId}/automation-tokens`;
  const [workspace, setWorkspace] = useState(null);
  const [tokens, setTokens] = useState(null);
  const [name, setName] = useState('');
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
    if (busy || secret || !tokens || needsReload) return;
    setBusy(true);
    setError('');
    try {
      const { data } = await apiClient.post(path, {
        name: name.trim(),
        expires_in_days: Number(days),
        scopes,
        track_inventory: track,
      });
      setTokens(current => [data.token, ...current]);
      setSecret(data.plaintextToken);
      setCopyStatus('');
      setName('');
      setDays('90');
      setScopes(DEFAULT_SCOPES);
      setTrack(true);
    } catch {
      setNeedsReload(true);
      setError(
        'Could not confirm token creation. Refresh the list before trying again.'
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
      {error && <DashboardErrorAlert>{error}</DashboardErrorAlert>}
      {(!tokens || needsReload) &&
        (error ? (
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
        ) : (
          <DashboardState type='loading' title='Loading automation tokens…' />
        ))}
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
            ) : (
              <VStack as='form' align='stretch' spacing={4} onSubmit={create}>
                <DashboardPanelHeader
                  title='Create automation token'
                  description={
                    <>
                      Run scheduled inventory scans and imports without a user
                      session. This token will only work in{' '}
                      <strong>{workspace.name}</strong>.
                    </>
                  }
                  mb={0}
                />
                <SimpleGrid
                  templateColumns={{ base: '1fr', sm: 'minmax(0, 1fr) 10rem' }}
                  spacing={4}
                  maxW='40rem'
                >
                  <FormControl isRequired>
                    <FormLabel fontSize='sm'>Token name</FormLabel>
                    <Input
                      ref={nameInput}
                      size='sm'
                      placeholder='e.g. Nightly Vault sync'
                      value={name}
                      onChange={event => setName(event.target.value)}
                      minLength={3}
                      maxLength={100}
                    />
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
                <VStack as='fieldset' align='start' spacing={2}>
                  <Text as='legend' fontSize='sm' fontWeight='medium' mb={2}>
                    Scopes
                  </Text>
                  {SCOPES.map(([id, label]) => (
                    <Checkbox
                      key={id}
                      isChecked={scopes.includes(id)}
                      onChange={event => {
                        const { checked } = event.target;
                        setScopes(current =>
                          checked
                            ? [...current, id]
                            : current.filter(scope => scope !== id)
                        );
                      }}
                    >
                      {label}
                    </Checkbox>
                  ))}
                </VStack>
                <Checkbox
                  isChecked={track}
                  onChange={event => setTrack(event.target.checked)}
                >
                  Track expiry in Tokens inventory
                </Checkbox>
                <DashboardActionButton
                  alignSelf='start'
                  type='submit'
                  colorScheme='blue'
                  isLoading={busy && !revokeId}
                  isDisabled={
                    busy ||
                    needsReload ||
                    !scopes.length ||
                    name.trim().length < 3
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
                    <Text fontWeight='medium' overflowWrap='anywhere'>
                      {token.name}
                    </Text>
                    <Badge>{token.status}</Badge>
                  </HStack>
                  <Text color={muted} fontSize='sm'>
                    {token.token_prefix} · {token.scopes.join(', ')}
                  </Text>
                  <Text color={muted} fontSize='sm'>
                    Expires {formatDateTime(token.expires_at)}
                  </Text>
                  {token.status !== 'revoked' &&
                    (revokeId === token.id ? (
                      <HStack mt={2} wrap='wrap'>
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
                    ) : (
                      <DashboardActionButton
                        variant='outline'
                        mt={2}
                        isDisabled={busy || Boolean(revokeId)}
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
  const { workspaceId } = useWorkspace();
  return (
    <DashboardPageLayout
      session={session}
      onLogout={onLogout}
      onAccountClick={onAccountClick}
      pageTitle='Automation tokens'
      variant='wide'
    >
      {workspaceId && (
        <WorkspaceTokens key={workspaceId} workspaceId={workspaceId} />
      )}
      {!workspaceId && (
        <DashboardPanel>
          <DashboardState title='Select a workspace to manage its tokens.' />
        </DashboardPanel>
      )}
    </DashboardPageLayout>
  );
}
