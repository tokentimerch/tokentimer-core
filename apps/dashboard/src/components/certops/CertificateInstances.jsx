import CertOpsBadge, {
  ObservedRevocationBadge,
  hasObservedRevocationContext,
} from './CertOpsBadge.jsx';
import { useMemo, useState, Fragment } from 'react';
import {
  Button,
  Table,
  TableContainer,
  Tbody,
  Td,
  Text,
  Th,
  Thead,
  Tooltip,
  Tr,
} from '@chakra-ui/react';
import { useDashboardTheme } from '../../hooks/useDashboardTheme';
import { DashboardState } from '../DashboardPrimitives.jsx';
import {
  formatDateTime,
  locationKindLabel,
  statusScheme,
} from './certopsFormat';
import { formatRelativeDateTime } from './certopsJobsFormat';

// The API hides server and agent names from viewers and marks the record.
const HIDDEN_NAME = 'Hidden';

function targetLabel(instance) {
  if (instance.topologyRedacted) return HIDDEN_NAME;
  return (
    instance.deploymentReference ||
    instance.observedSubject ||
    instance.targetId ||
    '--'
  );
}

function instanceTimestamp(instance) {
  return (
    instance.observedAt || instance.updatedAt || instance.createdAt || null
  );
}

/**
 * Connectivity is a SEPARATE fact from `instance.status` (certificate
 * presence, decided by a live agent's scan) - see the product note that
 * agent connectivity must never overload certificate_instances.status. A
 * location with no responsible agent (e.g. cert-manager/domain-checker
 * observations) has no connectivity concept at all, hence 'unknown' rather
 * than a misleading 'offline'.
 */
function connectivityDescriptor(instance) {
  const { agent } = instance;
  if (!agent) {
    return {
      label: 'Unknown',
      scheme: 'gray',
      help: 'No agent is responsible for observing this location.',
    };
  }
  const agentName =
    agent.name || agent.hostname || agent.agentId || 'The agent';
  if (agent.livenessState === 'live') {
    return {
      label: 'Reachable',
      scheme: 'green',
      help: `${agentName} last reported in.`,
    };
  }
  if (agent.livenessState === 'retired') {
    return {
      label: 'Agent retired',
      scheme: 'gray',
      help: `${agentName} has been retired; this location can no longer be verified.`,
    };
  }
  return {
    label: 'Agent offline',
    scheme: 'orange',
    help: `${agentName} has not reported in since ${formatDateTime(agent.lastSeenAt)}.`,
  };
}

/**
 * Groups instances by target, newest observation first within each group.
 * A single target can have several rows because certificate_instances keeps
 * one row per distinct (target, managed certificate, fingerprint) ever
 * observed there (a rotation-history log, not a live-state pointer) - see
 * apps/api/services/certops/controllerObservations.js. The current/latest
 * observation per target is what operators care about day to day; older
 * fingerprints for the same target are rotation history, not separate
 * locations, so they are collapsed rather than shown as duplicate-looking
 * rows.
 */
function groupByTarget(instances) {
  const order = [];
  const byTarget = new Map();
  for (const instance of instances) {
    const key = instance.targetId || instance.id;
    if (!byTarget.has(key)) {
      byTarget.set(key, []);
      order.push(key);
    }
    byTarget.get(key).push(instance);
  }
  return order.map(key => {
    const group = [...byTarget.get(key)].sort((a, b) => {
      const at = instanceTimestamp(a);
      const bt = instanceTimestamp(b);
      if (!at && !bt) return 0;
      if (!at) return 1;
      if (!bt) return -1;
      return new Date(bt).getTime() - new Date(at).getTime();
    });
    const [current, ...history] = group;
    // Fingerprint is not always populated (only the cert-manager path
    // guarantees it on every row; other sources can leave it null), so a
    // "renewed" signal is only shown when it can be proven true, and never
    // used to decide whether rows exist at all.
    const rotated = history.some(
      entry =>
        entry.observedFingerprintSha256 &&
        current.observedFingerprintSha256 &&
        entry.observedFingerprintSha256 !== current.observedFingerprintSha256
    );
    return { key, current, history, rotated };
  });
}

// Keep rows compact while letting the full value remain available through the
// native title tooltip. The fixed table layout prevents one long deployment
// reference from forcing horizontal scrolling on desktop.
const TRUNCATED_CELL = {
  whiteSpace: 'nowrap',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
};

function agentLabel(instance) {
  return (
    instance.agent?.name ||
    instance.agent?.hostname ||
    instance.agent?.agentId ||
    (instance.agent && instance.topologyRedacted ? HIDDEN_NAME : '--')
  );
}

function InstanceRow({ instance, border, muted, indent = false }) {
  const connectivity = connectivityDescriptor(instance);
  return (
    <Tr>
      <Td borderColor={border} pl={indent ? 8 : undefined}>
        <Text
          fontSize='sm'
          sx={TRUNCATED_CELL}
          color={indent ? muted : undefined}
          title={targetLabel(instance)}
        >
          {targetLabel(instance)}
        </Text>
      </Td>
      <Td borderColor={border}>
        <Text
          fontSize='sm'
          color={muted}
          sx={TRUNCATED_CELL}
          title={locationKindLabel(instance.locationKind, instance)}
        >
          {locationKindLabel(instance.locationKind, instance)}
        </Text>
      </Td>
      <Td borderColor={border}>
        <Text
          fontSize='sm'
          color={muted}
          sx={TRUNCATED_CELL}
          title={agentLabel(instance)}
        >
          {agentLabel(instance)}
        </Text>
      </Td>
      <Td borderColor={border}>
        <Tooltip
          label={connectivity.help}
          hasArrow
          placement='top'
          openDelay={250}
        >
          <CertOpsBadge colorScheme={connectivity.scheme}>
            {connectivity.label}
          </CertOpsBadge>
        </Tooltip>
      </Td>
      <Td borderColor={border}>
        <Text
          fontSize='sm'
          color={muted}
          title={formatDateTime(instanceTimestamp(instance))}
        >
          {formatRelativeDateTime(instanceTimestamp(instance))}
        </Text>
      </Td>
      <Td borderColor={border}>
        <CertOpsBadge colorScheme={statusScheme(instance.status)}>
          {instance.status || 'unknown'}
        </CertOpsBadge>
        {hasObservedRevocationContext(instance) ? (
          <ObservedRevocationBadge
            result={instance.observedRevocation}
            ml={2}
          />
        ) : null}
      </Td>
    </Tr>
  );
}

export default function CertificateInstances({ instances, available, error }) {
  const { muted, border } = useDashboardTheme();
  const [expanded, setExpanded] = useState(() => new Set());

  const groups = useMemo(() => groupByTarget(instances || []), [instances]);

  if (error) {
    return (
      <DashboardState
        type='error'
        title='Could not load locations'
        description={error}
        py={6}
      />
    );
  }

  if (!available) {
    return (
      <DashboardState
        type='empty'
        title='History not available yet'
        description='Location history will appear here once instance tracking is enabled for this build.'
        py={6}
      />
    );
  }

  if (!instances || instances.length === 0) {
    return (
      <DashboardState
        type='empty'
        title='No locations recorded yet'
        description='This certificate has not been observed at any monitored location yet.'
        py={6}
      />
    );
  }

  function toggle(key) {
    setExpanded(prev => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  return (
    <TableContainer overflowX='auto'>
      {instances.some(instance => instance.topologyRedacted) ? (
        <Text fontSize='xs' color={muted} mb={2}>
          Server and agent names are visible to workspace managers.
        </Text>
      ) : null}
      <Table
        size='sm'
        variant='simple'
        minW='760px'
        sx={{ tableLayout: 'fixed' }}
      >
        <Thead>
          <Tr>
            <Th whiteSpace='nowrap' w='28%'>
              Location
            </Th>
            <Th whiteSpace='nowrap' w='14%'>
              Type
            </Th>
            <Th whiteSpace='nowrap' w='15%'>
              Agent
            </Th>
            <Th whiteSpace='nowrap' w='15%'>
              Connectivity
            </Th>
            <Th whiteSpace='nowrap' w='14%'>
              Last observed
            </Th>
            <Th whiteSpace='nowrap' w='14%'>
              State
            </Th>
          </Tr>
        </Thead>
        <Tbody>
          {groups.map(({ key, current, history, rotated }) => {
            const connectivity = connectivityDescriptor(current);
            return (
              <Fragment key={key}>
                <Tr>
                  <Td borderColor={border}>
                    <Text
                      fontSize='sm'
                      sx={TRUNCATED_CELL}
                      title={targetLabel(current)}
                    >
                      {targetLabel(current)}
                    </Text>
                  </Td>
                  <Td borderColor={border}>
                    <Text
                      fontSize='sm'
                      color={muted}
                      sx={TRUNCATED_CELL}
                      title={locationKindLabel(current.locationKind, current)}
                    >
                      {locationKindLabel(current.locationKind, current)}
                    </Text>
                  </Td>
                  <Td borderColor={border}>
                    <Text
                      fontSize='sm'
                      color={muted}
                      sx={TRUNCATED_CELL}
                      title={agentLabel(current)}
                    >
                      {agentLabel(current)}
                    </Text>
                  </Td>
                  <Td borderColor={border}>
                    <Tooltip
                      label={connectivity.help}
                      hasArrow
                      placement='top'
                      openDelay={250}
                    >
                      <CertOpsBadge colorScheme={connectivity.scheme}>
                        {connectivity.label}
                      </CertOpsBadge>
                    </Tooltip>
                  </Td>
                  <Td borderColor={border}>
                    <Text
                      fontSize='sm'
                      color={muted}
                      title={formatDateTime(instanceTimestamp(current))}
                    >
                      {formatRelativeDateTime(instanceTimestamp(current))}
                    </Text>
                  </Td>
                  <Td borderColor={border}>
                    <CertOpsBadge colorScheme={statusScheme(current.status)}>
                      {current.status || 'unknown'}
                    </CertOpsBadge>
                    {hasObservedRevocationContext(current) ? (
                      <ObservedRevocationBadge
                        result={current.observedRevocation}
                        ml={2}
                      />
                    ) : null}
                    {rotated ? (
                      <CertOpsBadge ml={2} colorScheme='purple'>
                        Renewed
                      </CertOpsBadge>
                    ) : null}
                  </Td>
                </Tr>
                {history.length > 0 ? (
                  <Tr key={`${key}-toggle`}>
                    <Td colSpan={6} borderColor={border} pt={0} pb={2}>
                      <Button
                        size='xs'
                        variant='link'
                        onClick={() => toggle(key)}
                      >
                        {expanded.has(key)
                          ? 'Hide earlier observations'
                          : `Show ${history.length} earlier observation${
                              history.length === 1 ? '' : 's'
                            } at this location`}
                      </Button>
                    </Td>
                  </Tr>
                ) : null}
                {expanded.has(key)
                  ? history.map(entry => (
                      <InstanceRow
                        key={entry.id}
                        instance={entry}
                        border={border}
                        muted={muted}
                        indent
                      />
                    ))
                  : null}
              </Fragment>
            );
          })}
        </Tbody>
      </Table>
    </TableContainer>
  );
}
