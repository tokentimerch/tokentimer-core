import { useState } from 'react';
import { FormControl, FormLabel, Select, Text, VStack } from '@chakra-ui/react';
import { CopyBlock } from './blocks.jsx';
import { buildVaultConsumerAssignment } from './certopsConfig.js';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import { agentRequirements } from './materialSetupModel.js';
import { materialActionError } from './materialStoreStep.jsx';
import { StatusPanel } from './panels.jsx';
import PrimaryButton from './PrimaryButton.jsx';
import { DistributionReviewLink } from './VaultGuidedOperations.jsx';
import { assignConsumer } from './vaultGuideApi.js';

const connector = 'windows-material-store-only-v1';

export default function WindowsStoreBindingGuide({
  ctx,
  setup,
  agents,
  enabled,
  group,
}) {
  const saved = certopsProgress(ctx).materialWindowsStoreBinding;
  const prior = saved?.groupId === setup.groupId ? saved : null;
  const [agentId, setAgentId] = useState(prior?.agentId || '');
  const [bindingId] = useState(() => prior?.bindingId || crypto.randomUUID());
  const profile = prior?.deploymentProfileRef || `windows-store-${bindingId}`;
  const [binding, setBinding] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const agent = agents.find(item => item.id === agentId);
  const requirements = agentRequirements(agent, setup.provider, 'consumer', {
    windowsStoreOnly: true,
  });
  const canAssign =
    enabled && Boolean(agent?.wireAgentId) && requirements.length === 0;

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
      setBinding(row);
      await ctx.refresh();
    } catch (e) {
      setError(materialActionError(e));
    } finally {
      setBusy(false);
    }
  }

  const config =
    binding?.assigned_agent_id === agentId && agent?.wireAgentId
      ? {
          declaredTargetSelectors: [bindingId],
          materialBindings: {
            [bindingId]: {
              workspaceId: ctx.workspaceId,
              groupId: setup.groupId,
              agentId: agent.wireAgentId,
              materialStoreRef: setup.materialStoreRef,
              deploymentProfileRef: profile,
              profileRevision: binding.profile_revision,
              authorizationRevision: binding.authorization_revision,
              verificationPolicy: 'installed',
              connector,
              serviceAccountSids: ['S-1-5-18'],
              target: {
                type: 'windows-cert-store',
                reference: bindingId,
                store: 'My',
              },
            },
          },
        }
      : null;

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
            setAgentId(event.target.value);
            setBinding(null);
          }}
        >
          {agents.map(item => (
            <option key={item.id} value={item.id}>
              {item.name || item.id}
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
      <PrimaryButton isDisabled={!canAssign} isLoading={busy} onClick={assign}>
        Authorize Windows store installation
      </PrimaryButton>
      {error && <StatusPanel status='error'>{error}</StatusPanel>}
      {config && (
        <>
          <Text fontSize='sm'>
            Add the selector to the agent allowlist and set the permitted
            application account SIDs. The deployment verifies installation in
            LocalMachine\My.
          </Text>
          <CopyBlock
            label='Windows store binding to merge locally'
            text={JSON.stringify(config, null, 2)}
          />
          <DistributionReviewLink
            workspaceId={ctx.workspaceId}
            groupId={setup.groupId}
            materialVersionId={group?.publication?.materialVersionId}
            maxParallel={1}
            disabled={!enabled}
          />
        </>
      )}
    </VStack>
  );
}
