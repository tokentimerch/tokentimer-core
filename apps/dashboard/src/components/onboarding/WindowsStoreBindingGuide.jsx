import { useEffect, useState } from 'react';
import {
  Button,
  Code,
  FormControl,
  FormLabel,
  ListItem,
  OrderedList,
  Select,
  Text,
  VStack,
} from '@chakra-ui/react';
import { CopyBlock } from './blocks.jsx';
import {
  agentConfigPathFor,
  agentRestartCommandFor,
  buildVaultConsumerAssignment,
  windowsCredentialAclCommand,
} from './certopsConfig.js';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import {
  WINDOWS_STORE_CONNECTOR as connector,
  WINDOWS_STORE_TOKEN_FILE,
  agentRequirements,
  canRunMaterialOperation,
  windowsStoreConfig,
} from './materialSetupModel.js';
import { LocalStoreFields, materialActionError } from './materialStoreStep.jsx';
import { StatusPanel } from './panels.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { DistributionReviewLink } from './VaultGuidedOperations.jsx';
import { assignConsumer, readDistribution } from './vaultGuideApi.js';

export default function WindowsStoreBindingGuide({
  ctx,
  setup,
  agents,
  enabled,
  group,
  names,
  keyAlgorithm,
  store,
}) {
  const saved = certopsProgress(ctx).materialWindowsStoreBinding;
  const prior = saved?.groupId === setup.groupId ? saved : null;
  const [agentId, setAgentId] = useState(prior?.agentId || '');
  // One binding per agent: authorizing another server must never take over the
  // binding of the first one.
  const [newBindingIds, setNewBindingIds] = useState({});
  const [consumers, setConsumers] = useState(null);
  const [readAttempt, setReadAttempt] = useState(0);
  const [readFailed, setReadFailed] = useState(false);
  const binding =
    consumers?.find(
      item =>
        item.assigned_agent_id === agentId &&
        item.binding_state === 'active' &&
        item.connector === connector
    ) || null;
  const bindingId =
    binding?.binding_id ||
    (prior?.agentId === agentId && prior.bindingId) ||
    newBindingIds[agentId];
  const profile =
    binding?.deployment_profile_ref || `windows-store-${bindingId}`;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const agent = agents.find(item => item.id === agentId);
  const requirements = agentRequirements(agent, setup.provider, 'consumer', {
    windowsStoreOnly: true,
    // The agent gets its execution settings from the configuration below, so
    // it can be authorized before it is able to run the installation.
    forAuthorization: true,
  });
  const canAssign =
    enabled &&
    Boolean(consumers && bindingId && agent?.wireAgentId) &&
    requirements.length === 0;
  const canInstall = canAssign && canRunMaterialOperation(agent);

  // Read the existing authorizations before allowing a new one.
  useEffect(() => {
    const abort = new AbortController();
    setReadFailed(false);
    readDistribution(ctx.workspaceId, setup.groupId, { signal: abort.signal })
      .then(result => {
        if (!abort.signal.aborted) setConsumers(result.consumers);
      })
      .catch(() => {
        if (!abort.signal.aborted) setReadFailed(true);
      });
    return () => abort.abort();
  }, [ctx.workspaceId, setup.groupId, readAttempt]);

  async function assign() {
    if (!canAssign || busy) return;
    setBusy(true);
    setError('');
    try {
      await saveCertops(ctx, {
        materialWindowsStoreBinding: {
          groupId: setup.groupId,
          agentId,
          bindingId,
          deploymentProfileRef: profile,
        },
      });
      const result = await assignConsumer(
        ctx.workspaceId,
        setup.groupId,
        bindingId,
        {
          ...buildVaultConsumerAssignment({
            agentRowId: agentId,
            deploymentProfileRef: profile,
            consumerDeliveryMode: 'files',
          }),
          connector,
        }
      );
      const row = result.binding || result;
      if (
        row.id !== bindingId ||
        row.group_id !== setup.groupId ||
        row.assigned_agent_id !== agentId ||
        row.connector !== connector ||
        row.verification_policy !== 'installed' ||
        row.deployment_profile_ref !== profile ||
        !Number.isInteger(row.authorization_revision)
      )
        throw new Error('Binding readback mismatch');
      setConsumers(current => [
        ...current.filter(item => item.binding_id !== bindingId),
        { ...row, binding_id: row.id, binding_state: 'active' },
      ]);
      await ctx.refresh();
    } catch (e) {
      setError(materialActionError(e));
    } finally {
      setBusy(false);
    }
  }

  const local =
    binding && agent?.wireAgentId
      ? windowsStoreConfig({
          setup,
          workspaceId: ctx.workspaceId,
          names,
          keyAlgorithm,
          address: store.address,
          mount: store.mount,
          caFile: store.caFile,
          wireAgentId: agent.wireAgentId,
          binding: { ...binding, id: bindingId },
        })
      : null;
  const usesTokenFile = setup.provider !== 'azure-key-vault';

  return (
    <VStack align='stretch' spacing={3}>
      {!enabled && (
        <StatusPanel status='warning'>
          The Windows machine store destination requires qualification.
        </StatusPanel>
      )}
      <FormControl>
        <FormLabel>Windows store consumer agent</FormLabel>
        <Select
          value={agentId}
          placeholder='Choose a Windows agent'
          isDisabled={!enabled || busy}
          onChange={event => {
            const id = event.target.value;
            setAgentId(id);
            setError('');
            setNewBindingIds(ids =>
              !id || ids[id] ? ids : { ...ids, [id]: crypto.randomUUID() }
            );
          }}
        >
          {agents.map(item => (
            <option key={item.id} value={item.id}>
              {item.name || item.hostname || item.wireAgentId || item.id}
            </option>
          ))}
        </Select>
      </FormControl>
      {agent &&
        requirements.map(reason => (
          <Text key={reason} fontSize='sm'>
            {reason}
          </Text>
        ))}
      {readFailed && (
        <StatusPanel status='error'>
          Could not read the servers already authorized. Nothing was changed.{' '}
          <Button
            size='sm'
            variant='link'
            color='inherit'
            textDecoration='underline'
            onClick={() => setReadAttempt(n => n + 1)}
          >
            Try again
          </Button>
        </StatusPanel>
      )}
      {binding ? (
        <Text fontSize='sm'>This agent is already authorized.</Text>
      ) : (
        <PrimaryButton
          wrapLabel
          isDisabled={!canAssign}
          isLoading={busy}
          onClick={assign}
        >
          Authorize Windows store installation
        </PrimaryButton>
      )}
      {error && <StatusPanel status='error'>{error}</StatusPanel>}
      {local && (
        <>
          <LocalStoreFields
            provider={setup.provider}
            {...store}
            caPlaceholder='C:\ProgramData\TokenTimerAgent\state\store-ca.pem'
          />
          {!local.ok ? (
            <Text fontSize='sm'>{local.problems.join(' ')}</Text>
          ) : (
            <>
              <OrderedList fontSize='sm' spacing={1} ml={5}>
                {usesTokenFile ? (
                  <ListItem>
                    Save a read-only store token for this server in{' '}
                    <Code display='inline'>{WINDOWS_STORE_TOKEN_FILE}</Code>,
                    then restrict the file with the command below. Replace the
                    token before it expires.
                  </ListItem>
                ) : (
                  <ListItem>
                    Give this server&apos;s managed identity read access to the
                    published secrets.
                  </ListItem>
                )}
                <ListItem>
                  Merge the settings below into{' '}
                  <Code display='inline'>{agentConfigPathFor('windows')}</Code>.
                  Keep the existing agentId, serverUrl and workspaceId, keep
                  your own execution.keysDir if you set one, and add to existing
                  lists instead of replacing them. Save as UTF-8 without a byte
                  order mark.
                </ListItem>
                <ListItem>
                  If an application reads the private key under its own account,
                  add that account&apos;s SID to serviceAccountSids.
                </ListItem>
                <ListItem>
                  Check the other operations this agent allows: these settings
                  turn on execution and turn off dry run for the whole agent.
                  Then restart it. This certificate is installed only when you
                  request the rollout.
                </ListItem>
              </OrderedList>
              {usesTokenFile && (
                <CopyBlock
                  label='Restrict the token file (elevated PowerShell)'
                  text={windowsCredentialAclCommand(WINDOWS_STORE_TOKEN_FILE)}
                />
              )}
              <CopyBlock
                label='Windows store binding to merge locally'
                text={JSON.stringify(local.config, null, 2)}
              />
              <CopyBlock
                label='Restart the agent'
                text={agentRestartCommandFor('windows')}
              />
            </>
          )}
          {!canInstall && (
            <StatusPanel status='info'>
              Waiting for the agent to report that it can install certificates.
              This appears after it restarts with these settings.
            </StatusPanel>
          )}
          <DistributionReviewLink
            workspaceId={ctx.workspaceId}
            groupId={setup.groupId}
            materialVersionId={group?.publication?.materialVersionId}
            maxParallel={1}
            disabled={!canInstall}
          />
        </>
      )}
    </VStack>
  );
}
