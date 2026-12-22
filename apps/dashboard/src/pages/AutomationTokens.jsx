import { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Badge,
  Box,
  Button,
  Checkbox,
  FormControl,
  FormLabel,
  Heading,
  HStack,
  Input,
  Text,
  VStack,
} from '@chakra-ui/react';
import DashboardPageLayout from '../components/DashboardPageLayout';
import { DashboardPanel } from '../components/DashboardPrimitives';
import apiClient, { formatDateTime, workspaceAPI } from '../utils/apiClient';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';

const SCOPES = [
  ['scan', 'Run provider scans'],
  ['import', 'Import scan results'],
  ['cleanup', 'Delete obsolete items when requested'],
];
const DEFAULT_SCOPES = ['scan', 'import'];

function WorkspaceTokens({ workspaceId }) {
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
    <VStack align='stretch' spacing={4}>
      {error && <Alert status='error'>{error}</Alert>}
      {(!tokens || needsReload) &&
        (error ? (
          <Button
            onClick={() => {
              setError('');
              setAttempt(value => value + 1);
            }}
          >
            {needsReload ? 'Refresh token list' : 'Retry'}
          </Button>
        ) : (
          <Text role='status'>Loading automation tokens…</Text>
        ))}
      {tokens && (
        <>
          <DashboardPanel>
            {secret ? (
              <VStack align='stretch' spacing={3}>
                <Heading size='sm'>Save your token</Heading>
                <Text>
                  Copy this secret now and save it securely. It is shown only
                  once and only works in <strong>{workspace.name}</strong>.
                </Text>
                <Input
                  aria-label='Automation token secret'
                  value={secret}
                  readOnly
                  onFocus={event => event.target.select()}
                />
                <HStack wrap='wrap'>
                  <Button
                    ref={copyButton}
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
                  </Button>
                  <Button
                    variant='outline'
                    onClick={() => {
                      setRestoreFocus(true);
                      setSecret('');
                    }}
                  >
                    Done
                  </Button>
                  <Text role='status'>{copyStatus}</Text>
                </HStack>
              </VStack>
            ) : (
              <VStack as='form' align='stretch' spacing={4} onSubmit={create}>
                <Heading size='sm'>Create automation token</Heading>
                <Text>
                  This token will only work in <strong>{workspace.name}</strong>
                  .
                </Text>
                <FormControl isRequired>
                  <FormLabel>Token name</FormLabel>
                  <Input
                    ref={nameInput}
                    placeholder='e.g. Nightly Vault sync'
                    value={name}
                    onChange={event => setName(event.target.value)}
                    minLength={3}
                    maxLength={100}
                  />
                </FormControl>
                <FormControl isRequired>
                  <FormLabel>Expires in (days)</FormLabel>
                  <Input
                    type='number'
                    min={1}
                    max={365}
                    step={1}
                    value={days}
                    onChange={event => setDays(event.target.value)}
                  />
                </FormControl>
                <VStack as='fieldset' align='start' spacing={2}>
                  <Text as='legend' fontWeight='medium'>
                    Scopes
                  </Text>
                  {SCOPES.map(([id, label]) => (
                    <Checkbox
                      key={id}
                      isChecked={scopes.includes(id)}
                      onChange={event => {
                        const checked = event.target.checked;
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
                <Button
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
                </Button>
              </VStack>
            )}
          </DashboardPanel>
          <DashboardPanel>
            <VStack align='stretch' spacing={3}>
              <Heading size='sm'>Tokens in {workspace.name}</Heading>
              {tokens.length === 0 && <Text>No automation tokens yet.</Text>}
              {tokens.map(token => (
                <Box key={token.id} borderTopWidth='1px' pt={3}>
                  <HStack wrap='wrap'>
                    <Text fontWeight='medium'>{token.name}</Text>
                    <Badge>{token.status}</Badge>
                  </HStack>
                  <Text fontSize='sm'>
                    {token.token_prefix} · {token.scopes.join(', ')}
                  </Text>
                  <Text fontSize='sm'>
                    Expires {formatDateTime(token.expires_at)}
                  </Text>
                  {token.status !== 'revoked' &&
                    (revokeId === token.id ? (
                      <HStack mt={2}>
                        <Button
                          size='sm'
                          colorScheme='red'
                          isLoading={busy}
                          onClick={() => revoke(token.id)}
                        >
                          Confirm revoke
                        </Button>
                        <Button
                          size='sm'
                          variant='outline'
                          isDisabled={busy}
                          onClick={() => setRevokeId(null)}
                        >
                          Cancel
                        </Button>
                      </HStack>
                    ) : (
                      <Button
                        size='sm'
                        variant='outline'
                        mt={2}
                        isDisabled={busy || Boolean(revokeId)}
                        onClick={() => setRevokeId(token.id)}
                      >
                        Revoke
                      </Button>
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
    >
      <Text mb={4}>
        Give scheduled inventory scans and imports access to this workspace
        without a user session.
      </Text>
      {workspaceId && (
        <WorkspaceTokens key={workspaceId} workspaceId={workspaceId} />
      )}
      {!workspaceId && <Text>Select a workspace to manage its tokens.</Text>}
    </DashboardPageLayout>
  );
}
