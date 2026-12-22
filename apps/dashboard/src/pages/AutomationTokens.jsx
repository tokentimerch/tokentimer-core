import { useEffect, useState } from 'react';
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
import apiClient, { formatDateTime } from '../utils/apiClient';
import { useWorkspace } from '../utils/WorkspaceContext.jsx';

const SCOPES = [
  ['scan', 'Run provider scans'],
  ['import', 'Import scan results'],
  ['cleanup', 'Delete obsolete items when requested'],
];

function WorkspaceTokens({ workspaceId }) {
  const path = `/api/v1/workspaces/${workspaceId}/automation-tokens`;
  const [tokens, setTokens] = useState(null);
  const [name, setName] = useState('');
  const [days, setDays] = useState('90');
  const [scopes, setScopes] = useState(['scan', 'import']);
  const [track, setTrack] = useState(true);
  const [secret, setSecret] = useState('');
  const [copyStatus, setCopyStatus] = useState('');
  const [revokeId, setRevokeId] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    apiClient.get(path, { signal: controller.signal }).then(
      ({ data }) => setTokens(data.tokens),
      () => {
        if (!controller.signal.aborted)
          setError('Could not load automation tokens.');
      }
    );
    return () => controller.abort();
  }, [path, attempt]);

  async function create(event) {
    event.preventDefault();
    if (busy || secret || !tokens) return;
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
    } catch {
      setError(
        'Could not confirm token creation. Reload the list before retrying.'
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
      {!tokens &&
        (error ? (
          <Button
            onClick={() => {
              setError('');
              setAttempt(value => value + 1);
            }}
          >
            Retry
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
                  Copy this secret now. You won’t be able to see it again.
                </Text>
                <Input
                  aria-label='Automation token secret'
                  value={secret}
                  readOnly
                  onFocus={event => event.target.select()}
                />
                <HStack>
                  <Button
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
                  <Button variant='outline' onClick={() => setSecret('')}>
                    Done
                  </Button>
                  <Text role='status'>{copyStatus}</Text>
                </HStack>
              </VStack>
            ) : (
              <VStack as='form' align='stretch' spacing={4} onSubmit={create}>
                <Heading size='sm'>Create automation token</Heading>
                <FormControl isRequired>
                  <FormLabel>Name</FormLabel>
                  <Input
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
                  isDisabled={busy || !scopes.length || name.trim().length < 3}
                >
                  Create token
                </Button>
              </VStack>
            )}
          </DashboardPanel>
          <DashboardPanel>
            <VStack align='stretch' spacing={3}>
              <Heading size='sm'>Workspace tokens</Heading>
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
    </DashboardPageLayout>
  );
}
