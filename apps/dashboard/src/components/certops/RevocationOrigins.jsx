import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import {
  Box,
  Button,
  Checkbox,
  FormControl,
  FormLabel,
  HStack,
  Select,
  Skeleton,
  Stack,
  Switch,
  Text,
  VStack,
} from '@chakra-ui/react';
import { ShieldQuestion } from 'lucide-react';
import Section from '../DashboardDetailsSection.jsx';
import { DashboardErrorAlert } from '../DashboardPrimitives';
import { CopyBlock } from '../onboarding/blocks.jsx';
import {
  agentConfigPathFor,
  agentRestartCommandFor,
} from '../onboarding/certopsConfig.js';
import { StatusPanel } from '../onboarding/panels.jsx';
import CertOpsBadge from './CertOpsBadge.jsx';
import { formatDateTime } from './certopsFormat.js';
import { listRevocationOrigins } from './certopsRevocationApi.js';
import {
  MAX_APPROVED_ORIGINS,
  approvedOrigins,
  endpointKindLabel,
  planRevocationChange,
  unlistedApprovedCount,
} from './revocationOriginsPlan.js';
import {
  describeRevocationReason,
  explainRevocation,
} from './revocationReasons.js';

const agentLabel = agent => agent.name || agent.hostname || agent.agentId;
const plural = (count, one, many = `${one}s`) =>
  `${count} ${count === 1 ? one : many}`;

const MONITORING_TEXT = {
  enabled: 'Revocation monitoring is on.',
  not_configured: 'Monitoring is on, but no address is approved.',
  disabled: 'Revocation monitoring is off.',
  unknown: 'The monitoring state is unknown.',
};

function approvalBadge(approval) {
  if (approval === 'approved') return { label: 'Approved', scheme: 'blue' };
  if (approval === 'unsupported')
    return { label: 'Cannot be checked', scheme: 'gray' };
  return { label: 'Not approved', scheme: 'orange' };
}

/** The first problem an origin reports; an answer alone is not a problem. */
function outcomeText(outcomes) {
  const problem = outcomes.find(
    code => !['answered', 'not_contacted', 'origin_not_allowed'].includes(code)
  );
  if (problem) return describeRevocationReason(problem).title;
  return outcomes.includes('answered') ? 'Answered at the last check' : null;
}

function EndpointList({ endpoints, total }) {
  if (total === null)
    return (
      <Text fontSize='sm'>
        The last scan did not list the addresses in this certificate.
      </Text>
    );
  if (!endpoints.length && total === 0)
    return (
      <Text fontSize='sm'>
        The agent found no CRL or OCSP address in this certificate or its chain.
      </Text>
    );
  return (
    <VStack as='ul' align='stretch' spacing={2} listStyleType='none'>
      {endpoints.map(endpoint => {
        const approval = approvalBadge(endpoint.approval);
        const outcome = outcomeText([endpoint.outcome]);
        return (
          <Box
            as='li'
            key={`${endpoint.kind}-${endpoint.source}-${endpoint.url}`}
          >
            <HStack align='start' spacing={2} flexWrap='wrap'>
              <CertOpsBadge>{endpointKindLabel(endpoint.kind)}</CertOpsBadge>
              <CertOpsBadge colorScheme={approval.scheme}>
                {approval.label}
              </CertOpsBadge>
            </HStack>
            {/* Plain text on purpose: the address comes from a certificate. */}
            <Text fontFamily='mono' fontSize='xs' overflowWrap='anywhere'>
              {endpoint.url}
            </Text>
            <Text fontSize='xs' color='dashboard.modal.muted'>
              {[
                endpoint.source === 'leaf'
                  ? 'This certificate'
                  : endpoint.source === 'issuer'
                    ? 'A CA in the chain'
                    : 'The OCSP signing certificate',
                endpoint.ca ? `issued by ${endpoint.ca}` : null,
                outcome,
              ]
                .filter(Boolean)
                .join(' · ')}
            </Text>
          </Box>
        );
      })}
      {total > endpoints.length ? (
        <Text as='li' fontSize='xs' color='dashboard.modal.muted'>
          {plural(total - endpoints.length, 'more address', 'more addresses')}{' '}
          not listed.
        </Text>
      ) : null}
    </VStack>
  );
}

function ChangeInstructions({ agent, plan }) {
  const os = agent.platform === 'win32' ? 'windows' : 'linux';
  const unlisted = unlistedApprovedCount(agent);
  // The console cannot name these addresses, so the setting is incomplete.
  const incomplete = agent.approvedOriginCount === null || unlisted > 0;
  return (
    <VStack align='stretch' spacing={3} data-testid='revocation-change'>
      <StatusPanel status='warning' title='Not applied yet'>
        TokenTimer cannot change an agent. This change takes effect after you
        edit the file on {agentLabel(agent)} and restart the agent.
      </StatusPanel>
      <Box as='ul' pl={5} fontSize='sm'>
        {plan.turnsOn ? <li>Turns revocation monitoring on</li> : null}
        {plan.turnsOff ? <li>Turns revocation monitoring off</li> : null}
        {plan.added.map(origin => (
          <li key={`add-${origin}`}>
            Approves <code>{origin}</code>
          </li>
        ))}
        {plan.removed.map(origin => (
          <li key={`remove-${origin}`}>
            Stops approving <code>{origin}</code>
          </li>
        ))}
      </Box>
      {plan.leavesUnchecked ? (
        <Text fontSize='sm'>
          With no approved address, certificates on this agent show{' '}
          <strong>Revocation not checked</strong>.
        </Text>
      ) : null}
      {plan.turnsOff ? (
        <Text fontSize='sm'>
          With monitoring off, certificates on this agent show{' '}
          <strong>Revocation disabled</strong>. A revocation confirmed earlier
          stays visible.
        </Text>
      ) : null}
      {agent.approvedOriginCount === null ? (
        <StatusPanel status='warning' title='Check the existing list first'>
          This agent does not report which addresses it approves. Keep any
          address already in <code>allowedOrigins</code>.
        </StatusPanel>
      ) : unlisted > 0 ? (
        <StatusPanel
          status='warning'
          title={`Keep ${plural(unlisted, 'other approved address', 'other approved addresses')}`}
        >
          The file on the agent also approves{' '}
          {plural(unlisted, 'address', 'addresses')} that no certificate listed
          here uses. Keep {unlisted === 1 ? 'it' : 'them'} in{' '}
          <code>allowedOrigins</code> unless you want to remove{' '}
          {unlisted === 1 ? 'it' : 'them'} too.
        </StatusPanel>
      ) : null}
      <Text fontSize='sm'>
        1. On the agent host, open <code>{agentConfigPathFor(os)}</code> as an
        administrator. Set <code>enabled</code> and <code>allowedOrigins</code>{' '}
        in <code>observedRevocation</code> as shown
        {incomplete ? ', then add the addresses you keep' : ''}. Keep{' '}
        <code>trustAnchorFiles</code>, <code>intermediateFiles</code>, and every
        other setting.
      </Text>
      <CopyBlock
        label={
          incomplete
            ? 'Setting to complete in config.json'
            : 'Setting to apply in config.json'
        }
        text={plan.json}
        language='json'
      />
      <Text fontSize='sm'>
        2. Restart the agent. It reads the file only when it starts.
      </Text>
      <CopyBlock
        label={os === 'windows' ? 'Restart (elevated PowerShell)' : 'Restart'}
        text={agentRestartCommandFor(os)}
      />
      <Text fontSize='sm'>
        3. Wait for the next scan, then select <strong>Refresh</strong>. The
        addresses above show the state that the agent reports.
      </Text>
    </VStack>
  );
}

function AgentOrigins({ agent, showCertificate }) {
  const switchId = useId();
  const reported = useMemo(() => approvedOrigins(agent), [agent]);
  const [enabled, setEnabled] = useState(agent.monitoring !== 'disabled');
  const [selected, setSelected] = useState(reported);
  const plan = planRevocationChange(agent, { enabled, selected });
  const toggle = origin =>
    setSelected(current =>
      current.includes(origin)
        ? current.filter(item => item !== origin)
        : [...current, origin]
    );
  return (
    <VStack align='stretch' spacing={4}>
      <Text fontSize='sm'>
        {MONITORING_TEXT[agent.monitoring] || MONITORING_TEXT.unknown}
        {agent.reportedAt
          ? ` Last report: ${formatDateTime(agent.reportedAt)}.`
          : ''}
        {agent.status === 'offline'
          ? ' This agent is offline, so the information may be out of date.'
          : ''}
      </Text>
      {!agent.reportsAddresses && agent.approvedOriginCount === null ? (
        <StatusPanel
          status='info'
          title='This agent does not report addresses'
          testId='revocation-agent-older'
        >
          Update the agent to list the CRL and OCSP addresses of its
          certificates. Its existing checks keep working.
        </StatusPanel>
      ) : (
        <>
          {showCertificate ? (
            <Box>
              <Text fontSize='sm' fontWeight='semibold' mb={2}>
                Addresses in this certificate and its chain
              </Text>
              <EndpointList
                endpoints={agent.certificateEndpoints || []}
                total={agent.certificateEndpointCount ?? null}
              />
            </Box>
          ) : null}
          <FormControl display='flex' alignItems='center' gap={3}>
            <Switch
              id={switchId}
              isChecked={enabled}
              onChange={event => setEnabled(event.target.checked)}
            />
            <FormLabel htmlFor={switchId} fontSize='sm' m={0}>
              Check revocation on this agent
            </FormLabel>
          </FormControl>
          <Box role='group' aria-label='Addresses the agent may contact'>
            <Text fontSize='sm' fontWeight='semibold'>
              Addresses the agent may contact
            </Text>
            <Text fontSize='xs' color='dashboard.modal.muted' mb={2}>
              These addresses come from the certificates themselves. Approve
              only the ones you recognize: the agent will send requests to them.
            </Text>
            {!agent.reportsAddresses ? (
              <StatusPanel
                status='warning'
                title='The addresses are unknown'
                testId='revocation-addresses-unknown'
              >
                The agent could not read the addresses in its certificates.
                Check that its installation is complete and up to date, then
                restart it.
              </StatusPanel>
            ) : agent.origins.length === 0 ? (
              <Text fontSize='sm'>
                No certificate on this agent advertises an HTTP CRL or OCSP
                address.
              </Text>
            ) : (
              <VStack align='stretch' spacing={3}>
                {agent.origins.map(item => {
                  const approval = approvalBadge(item.approval);
                  return (
                    <Checkbox
                      key={item.origin}
                      alignItems='start'
                      isChecked={selected.includes(item.origin)}
                      onChange={() => toggle(item.origin)}
                    >
                      <Text
                        as='span'
                        display='block'
                        fontFamily='mono'
                        fontSize='sm'
                        overflowWrap='anywhere'
                      >
                        {item.origin}
                      </Text>
                      <Text
                        as='span'
                        display='block'
                        fontSize='xs'
                        color='dashboard.modal.muted'
                      >
                        {[
                          `Currently ${approval.label.toLowerCase()}`,
                          item.kinds.map(endpointKindLabel).join(', '),
                          item.certificateAuthorities.join(', '),
                          plural(item.certificateCount, 'certificate'),
                          outcomeText(item.outcomes),
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </Text>
                    </Checkbox>
                  );
                })}
              </VStack>
            )}
          </Box>
          {plan.tooMany ? (
            <StatusPanel status='warning' title='Too many addresses'>
              An agent accepts at most {MAX_APPROVED_ORIGINS} approved
              addresses. Clear some of them.
            </StatusPanel>
          ) : plan.changed ? (
            <ChangeInstructions agent={agent} plan={plan} />
          ) : (
            <Text fontSize='sm' color='dashboard.modal.muted'>
              Change a selection to prepare the agent configuration.
            </Text>
          )}
        </>
      )}
    </VStack>
  );
}

/**
 * Lists the addresses each agent found in its certificates and prepares the
 * local configuration that approves or removes them. Manager-only: the server
 * refuses other roles, so callers render it for managers.
 */
export function RevocationOriginsPanel({
  workspaceId,
  fingerprintSha256,
  agentId,
}) {
  const [state, setState] = useState({ loading: true, items: [], error: '' });
  const [picked, setPicked] = useState('');
  const [tick, setTick] = useState(0);
  const refresh = useCallback(() => setTick(value => value + 1), []);
  useEffect(() => {
    if (!workspaceId) return undefined;
    const controller = new AbortController();
    setState(current => ({ ...current, loading: true, error: '' }));
    listRevocationOrigins(workspaceId, {
      fingerprintSha256,
      signal: controller.signal,
    })
      .then(data => {
        if (controller.signal.aborted) return;
        setState({
          loading: false,
          items: Array.isArray(data?.items) ? data.items : [],
          truncated: data?.truncated === true,
          loadedAt: Date.now(),
          error: '',
        });
      })
      .catch(error => {
        if (controller.signal.aborted) return;
        setState({
          loading: false,
          items: [],
          error:
            error?.response?.data?.error ||
            'Could not load the revocation addresses.',
        });
      });
    return () => controller.abort();
  }, [workspaceId, fingerprintSha256, tick]);

  const agents = agentId
    ? state.items.filter(item => item.agentId === agentId)
    : state.items;
  const agent = agents.find(item => item.agentId === picked) || agents[0];
  if (state.loading && !state.items.length)
    return (
      <Stack
        spacing={2}
        aria-label='Loading revocation addresses'
        role='status'
      >
        <Skeleton height='16px' width='60%' />
        <Skeleton height='16px' width='85%' />
      </Stack>
    );
  return (
    <VStack align='stretch' spacing={4} data-testid='revocation-origins'>
      {state.error ? (
        <DashboardErrorAlert>{state.error}</DashboardErrorAlert>
      ) : null}
      {!state.error && !agent ? (
        <Text fontSize='sm'>
          {agentId ? 'This agent has not' : 'No agent has'} reported revocation
          information yet. The addresses appear after the next certificate scan.
        </Text>
      ) : null}
      {agents.length > 1 ? (
        <FormControl>
          <FormLabel fontSize='sm'>Agent</FormLabel>
          <Select
            size='sm'
            value={agent.agentId}
            onChange={event => setPicked(event.target.value)}
          >
            {agents.map(item => (
              <option key={item.agentId} value={item.agentId}>
                {agentLabel(item)}
              </option>
            ))}
          </Select>
        </FormControl>
      ) : null}
      {agent ? (
        <AgentOrigins
          key={`${agent.agentId}-${state.loadedAt}`}
          agent={agent}
          showCertificate={Boolean(fingerprintSha256)}
        />
      ) : null}
      {state.truncated ? (
        <Text fontSize='xs' color='dashboard.modal.muted'>
          Only the first agents and addresses are listed.
        </Text>
      ) : null}
      <Button
        size='sm'
        variant='outline'
        alignSelf='flex-start'
        onClick={refresh}
        isLoading={state.loading}
      >
        Refresh
      </Button>
    </VStack>
  );
}

/**
 * Offers origins that other agents already found, so a new agent configuration
 * does not start from a blank list. Shows nothing when there are none.
 */
export function KnownRevocationOrigins({ workspaceId, value, onChange }) {
  const [known, setKnown] = useState([]);
  useEffect(() => {
    if (!workspaceId) return undefined;
    const controller = new AbortController();
    listRevocationOrigins(workspaceId, { signal: controller.signal })
      .then(data => {
        if (controller.signal.aborted) return;
        const origins = (data?.items || []).flatMap(item => item.origins || []);
        setKnown([...new Set(origins.map(item => item.origin))].sort());
      })
      // Typing the addresses still works without this shortcut.
      .catch(() => {});
    return () => controller.abort();
  }, [workspaceId]);
  if (!known.length) return null;
  const lines = value.split(/[\s,]+/).filter(Boolean);
  return (
    <Box
      role='group'
      aria-label='Addresses found by other agents'
      mt={2}
      data-testid='known-revocation-origins'
    >
      <Text fontSize='xs'>
        Your other agents found these addresses in their certificates. Select
        only the ones you recognize.
      </Text>
      <VStack align='stretch' spacing={1} mt={1}>
        {known.map(origin => (
          <Checkbox
            key={origin}
            size='sm'
            isChecked={lines.includes(origin)}
            onChange={event =>
              onChange(
                (event.target.checked
                  ? [...lines, origin]
                  : lines.filter(line => line !== origin)
                ).join('\n')
              )
            }
          >
            <Text as='span' fontFamily='mono' overflowWrap='anywhere'>
              {origin}
            </Text>
          </Checkbox>
        ))}
      </VStack>
    </Box>
  );
}

/** Why a certificate has no current verdict, and how to get one. */
export function CertificateRevocationSection({
  certificate,
  workspaceId,
  canManage,
  enclosed = false,
}) {
  const explanation = explainRevocation(certificate?.observedRevocation);
  const fingerprint = String(certificate?.fingerprintSha256 || '')
    .replace(/:/g, '')
    .toLowerCase();
  const canPrepare =
    canManage && Boolean(workspaceId) && /^[a-f0-9]{64}$/.test(fingerprint);
  // A healthy or revoked certificate needs no explanation, and a viewer has
  // nothing to prepare.
  if (!explanation && !canPrepare) return null;
  return (
    <Section title='Revocation check' icon={ShieldQuestion} enclosed={enclosed}>
      <CertificateRevocationContent
        key={`${workspaceId}-${fingerprint}`}
        explanation={explanation}
        fingerprint={fingerprint}
        workspaceId={workspaceId}
        canManage={canManage}
        canPrepare={canPrepare}
      />
    </Section>
  );
}

function CertificateRevocationContent({
  explanation,
  fingerprint,
  workspaceId,
  canManage,
  canPrepare,
}) {
  const [open, setOpen] = useState(false);
  return (
    <VStack align='stretch' spacing={3} py={2} data-testid='revocation-check'>
      {explanation ? (
        <Text fontSize='sm' fontWeight='semibold'>
          {explanation.title}
        </Text>
      ) : null}
      {explanation ? (
        <Text fontSize='sm' maxW='65ch'>
          {explanation.cause}{' '}
          <strong>
            {canManage
              ? explanation.action
              : 'Ask a workspace manager to review this check.'}
          </strong>
        </Text>
      ) : null}
      {canPrepare ? (
        <>
          <Button
            size='sm'
            variant='outline'
            alignSelf='flex-start'
            aria-expanded={open}
            onClick={() => setOpen(value => !value)}
          >
            {open ? 'Hide addresses' : 'Review addresses'}
          </Button>
          {open ? (
            <RevocationOriginsPanel
              workspaceId={workspaceId}
              fingerprintSha256={fingerprint}
            />
          ) : null}
        </>
      ) : null}
    </VStack>
  );
}
