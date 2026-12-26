import { useEffect, useState } from 'react';
import {
  Alert,
  AlertDescription,
  AlertIcon,
  HStack,
  Spinner,
  Text,
  VStack,
} from '@chakra-ui/react';
import apiClient from '../utils/apiClient';

/**
 * Checks which contact groups could no longer alert anybody without a contact
 * or a webhook. Pass null while no deletion is being confirmed.
 */
export function useContactGroupRemovalImpact(workspaceId, removal) {
  const [state, setState] = useState({ status: 'idle', impact: null });
  const contactId = removal?.contactId || '';
  const webhookName = removal?.webhookName || '';

  useEffect(() => {
    if (!workspaceId || (!contactId && !webhookName)) {
      setState({ status: 'idle', impact: null });
      return undefined;
    }
    let current = true;
    setState({ status: 'loading', impact: null });
    apiClient
      .get(`/api/v1/workspaces/${workspaceId}/contact-groups/removal-impact`, {
        params: contactId
          ? { contact_id: contactId }
          : { webhook_name: webhookName },
      })
      .then(res => {
        if (current) setState({ status: 'ready', impact: res.data });
      })
      .catch(() => {
        if (current) setState({ status: 'error', impact: null });
      });
    return () => {
      current = false;
    };
  }, [workspaceId, contactId, webhookName]);

  return state;
}

function countLabel(count, noun) {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

export function removalImpactText(group, defaultGroup) {
  const used = [
    group.assets > 0 ? countLabel(group.assets, 'asset') : null,
    group.agents > 0 ? countLabel(group.agents, 'agent') : null,
    group.distributions > 0
      ? countLabel(group.distributions, 'certificate distribution')
      : null,
  ].filter(Boolean);
  const start = `${group.is_default ? 'Default contact group' : 'Contact group'} ${group.name} will no longer reach anybody.`;
  if (used.length === 0) return `${start} Nothing depends on it now.`;
  const total = group.assets + group.agents + group.distributions;
  const list = [used.slice(0, -1).join(', '), used.at(-1)]
    .filter(Boolean)
    .join(' and ');
  const depend = `${list} ${total === 1 ? 'depends' : 'depend'} on it.`;
  return defaultGroup
    ? `${start} ${depend} Their alerts will go to the default contact group, ${defaultGroup.name}.`
    : `${start} ${depend} Nobody will receive their alerts.`;
}

export default function ContactGroupRemovalImpact({ state, dashboard }) {
  if (state.status === 'idle') return null;
  if (state.status === 'loading') {
    return (
      <HStack spacing={2} role='status'>
        <Spinner size='sm' />
        <Text fontSize='sm'>Checking contact groups...</Text>
      </HStack>
    );
  }
  const groups = state.impact?.groups || [];
  if (state.status === 'ready' && groups.length === 0) return null;
  return (
    <Alert
      status='warning'
      alignItems='flex-start'
      bg={dashboard.callout.warningSurface}
      border='1px solid'
      borderColor={dashboard.callout.warningBorder}
      color={dashboard.callout.warningText}
      borderRadius='12px'
      data-testid='contact-group-removal-impact'
    >
      <AlertIcon />
      <AlertDescription wordBreak='break-word'>
        {state.status === 'error' ? (
          'Could not check the contact groups. Make sure that each group keeps a contact or webhook that can receive alerts.'
        ) : (
          <VStack align='stretch' spacing={2}>
            {groups.map(group => (
              <Text key={group.id}>
                {removalImpactText(group, state.impact.default_group)}
              </Text>
            ))}
          </VStack>
        )}
      </AlertDescription>
    </Alert>
  );
}
