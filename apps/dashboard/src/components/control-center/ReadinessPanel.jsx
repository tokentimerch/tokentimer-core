import { Link as RouterLink } from 'react-router';
import {
  Badge,
  Box,
  Button,
  Flex,
  HStack,
  Link,
  SimpleGrid,
  Text,
  Tooltip,
  VStack,
} from '@chakra-ui/react';
import {
  DashboardActionButton,
  DashboardErrorAlert,
  DashboardPanel,
  DashboardPanelHeader,
  DashboardState,
} from '../DashboardPrimitives';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { formatDateTime } from '../../utils/apiClient';
import {
  coverageGapPath,
  readinessActionPath,
} from '../../utils/readinessLinks.js';

export const READINESS_STATES = {
  ready: {
    label: 'Ready',
    scheme: 'green',
    help: 'Proven end to end by a recent result.',
  },
  needs_attention: {
    label: 'Needs attention',
    scheme: 'red',
    help: 'The last check failed, something blocks it, or its result is not confirmed.',
  },
  not_verified: {
    label: 'Not verified',
    scheme: 'orange',
    help: 'Set up, but no recent result proves that it works.',
  },
  not_configured: {
    label: 'Not configured',
    scheme: 'gray',
    help: 'Nothing is set up yet.',
  },
};
const STATE_ORDER = Object.keys(READINESS_STATES);

const ROLE_LABELS = {
  workspace_manager: 'a workspace manager',
  admin: 'a workspace admin',
  system_admin: 'a system administrator',
};

function StateBadge({ state }) {
  const known = READINESS_STATES[state];
  const badge = (
    <Badge
      colorScheme={known?.scheme || 'gray'}
      textTransform='none'
      whiteSpace='nowrap'
    >
      {known?.label || 'Unknown'}
    </Badge>
  );
  return known ? (
    <Tooltip label={known.help} hasArrow>
      {badge}
    </Tooltip>
  ) : (
    badge
  );
}

function NextAction({ action, workspaceId, subject, onRefresh }) {
  const { muted } = useDashboardTheme();
  if (!action) return null;
  if (!action.allowed) {
    return (
      <Text color={muted} fontSize='xs'>
        {action.label}: ask {ROLE_LABELS[action.requiredRole] || 'an admin'}.
      </Text>
    );
  }
  const label = `${action.label}, ${subject}`;
  if (action.page === 'control_center') {
    return (
      <Button
        size='xs'
        variant='outline'
        onClick={onRefresh}
        aria-label={label}
      >
        {action.label}
      </Button>
    );
  }
  const to = readinessActionPath(action, workspaceId);
  if (!to) {
    return (
      <Text color={muted} fontSize='xs'>
        {action.label}
      </Text>
    );
  }
  return (
    <Button
      as={RouterLink}
      to={to}
      size='xs'
      variant='outline'
      aria-label={label}
    >
      {action.label}
    </Button>
  );
}

function lastCheckText(item) {
  if (item.lastCheckedAt) {
    return `Last check ${formatDateTime(item.lastCheckedAt)}`;
  }
  // A problem without a date was found just now.
  return item.state === 'not_verified' && item.evidence?.executed === false
    ? 'Never checked'
    : null;
}

function lastSuccessText(item) {
  const at = item.evidence?.lastVerifiedAt;
  // A failure or an old result still deserves its last known success.
  if (item.state === 'ready' || !at) return null;
  // The card names one item, but this success can belong to another one.
  const label = item.reason?.subject
    ? 'Last success in this workspace'
    : 'Last success';
  return `${label} ${formatDateTime(at)}`;
}

function CapabilityCard({ item, workspaceId, onRefresh }) {
  const { text, muted, border } = useDashboardTheme();
  const available = item.availability?.available !== false;
  const { counts } = item;
  const lines = available
    ? [
        lastCheckText(item),
        lastSuccessText(item),
        counts?.total > 1 ? `${counts.ready} of ${counts.total} ready` : null,
        item.reference ? `Reference ${item.reference}` : null,
      ].filter(Boolean)
    : [];
  return (
    <Flex
      as='li'
      direction='column'
      gap={2}
      p={3}
      border='1px solid'
      borderColor={border}
      borderRadius='md'
      minW={0}
    >
      <HStack justify='space-between' align='start' spacing={2}>
        <Text color={text} fontSize='sm' fontWeight='semibold'>
          {item.title}
        </Text>
        {available ? (
          <StateBadge state={item.state} />
        ) : (
          <Badge textTransform='none' variant='outline'>
            Unavailable
          </Badge>
        )}
      </HStack>
      <Box flex='1' minW={0}>
        {item.reason?.subject?.name ? (
          <Text color={text} fontSize='sm' noOfLines={1}>
            {item.reason.subject.name}
          </Text>
        ) : null}
        <Text color={available ? text : muted} fontSize='sm'>
          {available ? item.reason?.summary : item.availability.reason?.summary}
        </Text>
        {lines.map(line => (
          <Text key={line} color={muted} fontSize='xs' overflowWrap='anywhere'>
            {line}
          </Text>
        ))}
      </Box>
      <Box>
        <NextAction
          action={item.action}
          workspaceId={workspaceId}
          subject={item.title}
          onRefresh={onRefresh}
        />
      </Box>
    </Flex>
  );
}

function CoverageGaps({ coverage, workspaceId }) {
  const { text, muted, border } = useDashboardTheme();
  if (!coverage?.total) return null;
  const gaps = coverage.gaps.filter(gap => gap.count > 0);
  return (
    <Box borderTop='1px solid' borderColor={border} pt={4}>
      <Text as='h3' color={text} fontSize='sm' fontWeight='semibold'>
        Managed certificates without alerts or renewal
      </Text>
      <Text color={muted} fontSize='xs' mb={gaps.length ? 2 : 0}>
        {gaps.length
          ? `Out of ${coverage.total} managed certificates. One certificate can appear in several rows.`
          : `None of the ${coverage.total} managed certificates has a gap.`}
      </Text>
      <VStack as='ul' align='stretch' spacing={1.5} listStyleType='none'>
        {gaps.map(gap => (
          <Box as='li' key={gap.code}>
            <Link
              as={RouterLink}
              to={coverageGapPath(gap.filter, workspaceId)}
              color={text}
              fontSize='sm'
              textDecoration='underline'
            >
              {gap.title}: {gap.count}
            </Link>
            {gap.reasons.length ? (
              <Text color={muted} fontSize='xs'>
                {gap.reasons
                  .map(reason => `${reason.summary}: ${reason.count}`)
                  .join(' · ')}
              </Text>
            ) : null}
          </Box>
        ))}
      </VStack>
    </Box>
  );
}

/** Most urgent first; what this edition does not offer comes last. */
function sortCapabilities(items) {
  const rank = item => {
    if (item.availability?.available === false) return 9;
    return [
      'needs_attention',
      'not_verified',
      'not_configured',
      'ready',
    ].indexOf(item.state);
  };
  return [...items].sort((a, b) => rank(a) - rank(b));
}

/**
 * What works in this workspace, what does not, and what to do next.
 * Unknown capabilities and reasons are shown from the server's own wording, so
 * a newer API needs no change here.
 */
export default function ReadinessPanel({ readiness, workspaceId }) {
  const { data, error, loading, refetch } = readiness;
  const { muted } = useDashboardTheme();
  const items = sortCapabilities(data?.capabilities || []);
  const summary = STATE_ORDER.map(state => ({
    state,
    count: items.filter(item => item.state === state).length,
  })).filter(entry => entry.count > 0);

  return (
    <DashboardPanel p={{ base: 4, md: 5 }} data-tour='control-center-readiness'>
      <DashboardPanelHeader
        title='Workspace readiness'
        description={
          summary.length
            ? summary
                .map(
                  ({ state, count }) =>
                    `${count} ${READINESS_STATES[state].label.toLowerCase()}`
                )
                .join(' · ')
            : 'What works, what does not and what to do next'
        }
        action={
          <DashboardActionButton
            variant='outline'
            onClick={refetch}
            aria-label='Refresh readiness'
            isLoading={loading && Boolean(data)}
          >
            Refresh
          </DashboardActionButton>
        }
      />
      {error ? <DashboardErrorAlert>{error}</DashboardErrorAlert> : null}
      {loading && !data ? (
        <DashboardState type='loading' title='Checking readiness' py={6} />
      ) : null}
      {data ? (
        <VStack align='stretch' spacing={4}>
          {data.isComplete === false ? (
            <Text color={muted} fontSize='sm' role='status'>
              Some checks could not be completed, so this view is partial.
            </Text>
          ) : null}
          <SimpleGrid
            as='ul'
            listStyleType='none'
            columns={{ base: 1, md: 2, xl: 3 }}
            spacing={3}
          >
            {items.map(item => (
              <CapabilityCard
                key={item.id}
                item={item}
                workspaceId={workspaceId}
                onRefresh={refetch}
              />
            ))}
          </SimpleGrid>
          <CoverageGaps coverage={data.coverage} workspaceId={workspaceId} />
        </VStack>
      ) : null}
    </DashboardPanel>
  );
}
