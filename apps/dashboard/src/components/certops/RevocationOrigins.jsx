import { useEffect, useId, useState } from 'react';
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
  agentCheckCommandFor,
  agentConfigCopyCommandFor,
  agentConfigPathFor,
  agentConfigRestoreCommandFor,
  agentRestartCommandFor,
} from '../onboarding/certopsConfig.js';
import { StatusPanel } from '../onboarding/panels.jsx';
import CertOpsBadge from './CertOpsBadge.jsx';
import {
  formatDateTime,
  observedRevocationDescriptor,
} from './certopsFormat.js';
import { listRevocationOrigins } from './certopsRevocationApi.js';
import {
  MAX_APPROVED_ORIGINS,
  NO_DRAFT,
  applyRevocationDraft,
  approvedOrigins,
  endpointKindLabel,
  planRevocationChange,
  refreshOutcome,
  unlistedApprovedCount,
} from './revocationOriginsPlan.js';
import {
  describeRevocationReason,
  explainRevocation,
  lastKnownRevocationAt,
} from './revocationReasons.js';

const agentLabel = agent => agent.name || agent.hostname || agent.agentId;
const plural = (count, one, many = `${one}s`) =>
  `${count} ${count === 1 ? one : many}`;

const MONITORING_TEXT = {
  enabled: 'Revocation checks are turned on.',
  not_configured:
    'Revocation checks are turned on, but no address is approved.',
  disabled: 'Revocation checks are turned off: the agent contacts no address.',
  unknown: 'The agent did not report whether revocation checks are turned on.',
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
        The agent found no CRL or OCSP address in the certificates it could
        read. More addresses may appear after the agent checks the full chain.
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
            _notFirst={{
              borderTop: '1px solid',
              borderColor: 'dashboard.modal.border',
              pt: 2,
            }}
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
  const shell = os === 'windows' ? ' (elevated PowerShell)' : '';
  return (
    <VStack align='stretch' spacing={3} data-testid='revocation-change'>
      <StatusPanel status='warning' title='Not applied yet'>
        TokenTimer cannot change an agent. This change takes effect after you
        edit the file on {agentLabel(agent)} and restart the agent.
      </StatusPanel>
      <Box as='ul' pl={5} fontSize='sm'>
        {plan.turnsOn ? <li>Turns on revocation checks</li> : null}
        {plan.turnsOff ? <li>Turns off revocation checks</li> : null}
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
          With the checks turned off, certificates on this agent show{' '}
          <strong>Revocation disabled</strong>. A revocation confirmed earlier
          stays visible.
        </Text>
      ) : null}
      {plan.uncontacted ? (
        <StatusPanel
          status={plan.added.length ? 'warning' : 'info'}
          title='The approved addresses will not be contacted'
        >
          <strong>Check revocation on this agent</strong> is off. The addresses
          stay in the file for when you turn it on again.
        </StatusPanel>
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
        1. On {agentLabel(agent)}, keep a copy of the configuration file. Skip
        this step if the agent does not run: the copy must be a version that
        works.
      </Text>
      <CopyBlock
        label={`Copy the file${shell}`}
        text={agentConfigCopyCommandFor(os)}
      />
      <Text fontSize='sm'>
        2. As an administrator, open <code>{agentConfigPathFor(os)}</code> and
        look for <code>observedRevocation</code>.
      </Text>
      <Box as='ul' pl={5} fontSize='sm'>
        <li>
          <strong>Already in the file:</strong> replace its <code>enabled</code>{' '}
          and <code>allowedOrigins</code> with these values
          {incomplete ? ', then add the addresses you keep' : ''}. Keep its
          other settings, such as <code>trustAnchorFiles</code> and{' '}
          <code>intermediateFiles</code>. Do not add a second{' '}
          <code>observedRevocation</code>: the agent uses only the last one.
        </li>
        <li>
          <strong>Not in the file:</strong> paste all of this, with its last
          comma, on a new line directly after the first <code>{'{'}</code>.
        </li>
      </Box>
      <CopyBlock
        label={
          incomplete
            ? 'Setting to complete in config.json'
            : 'Setting to apply in config.json'
        }
        text={plan.setting}
        language='json'
      />
      <Text fontSize='sm'>
        3. Restart the agent. It reads the file only when it starts.
      </Text>
      <CopyBlock label={`Restart${shell}`} text={agentRestartCommandFor(os)} />
      <Text fontSize='sm'>
        4. Check that the agent still runs. The restart command does not report
        an error in the file.
      </Text>
      <CopyBlock
        label={`Check the agent${shell}`}
        text={agentCheckCommandFor(os)}
      />
      <Box as='ul' pl={5} fontSize='sm'>
        <li>
          <strong>{os === 'windows' ? 'Running' : 'active'}:</strong> the agent
          runs. Its log may still show older errors. A line about OBSERVE-ONLY
          mode is normal: the agent checks revocation in that mode too.
        </li>
        <li>
          <strong>
            Any other state, such as{' '}
            {os === 'windows' ? 'Stopped' : 'activating'}:
          </strong>{' '}
          an error in the file keeps the agent stopped, and its renewals with
          it. If the log gives a line number, check that line and the one above.
          Correct the file or put the copy back, then repeat steps 3 and 4.
        </li>
      </Box>
      <CopyBlock
        label={`Only after an error: put the copy back${shell}`}
        text={agentConfigRestoreCommandFor(os)}
      />
      <Text fontSize='sm'>
        5. The agent scans its certificates when it starts. Wait a minute, then
        select <strong>Refresh</strong> to see what it reports.
      </Text>
    </VStack>
  );
}

/** What a refresh found out about the change the operator is applying. */
function RefreshOutcome({ outcome, agent, pending }) {
  const reported = formatDateTime(agent.reportedAt);
  if (outcome === 'applied')
    return (
      <StatusPanel status='success' title='The agent applied this change'>
        It reported the new setting at {reported}.
      </StatusPanel>
    );
  if (outcome === 'unconfirmed')
    return (
      <StatusPanel
        status='warning'
        title='The agent could not confirm this change'
      >
        The latest report omits an address you changed. Wait for a complete scan
        or check the file on the agent before using the draft again.
      </StatusPanel>
    );
  if (outcome === 'missing')
    return (
      <StatusPanel
        status='warning'
        title='The agent reported again, without all of this change'
      >
        Its report of {reported} differs from your selection. Check that the
        file is saved and contains <code>observedRevocation</code> only once,
        then repeat steps 3 to 5.
      </StatusPanel>
    );
  return (
    <StatusPanel status='info' title={`No new report since ${reported}`}>
      The agent reports again shortly after it restarts.
      {pending
        ? ' If this stays the same for a few minutes, an error in the file may keep the agent stopped: repeat step 4.'
        : ''}
    </StatusPanel>
  );
}

function AgentOrigins({ agent, showCertificate, truncated }) {
  const switchId = useId();
  const [report, setReport] = useState(agent);
  const [draft, setDraft] = useState(NO_DRAFT);
  const [outcome, setOutcome] = useState(null);
  const [draftReport, setDraftReport] = useState(null);
  const conflicting =
    Number.isInteger(agent.approvedOriginCount) &&
    approvedOrigins(agent).length > agent.approvedOriginCount;
  const incomplete = conflicting || truncated;
  // A refresh brings a new object, even when the agent has not reported again.
  if (report !== agent) {
    const result = incomplete
      ? null
      : refreshOutcome(draftReport || report, agent, draft);
    setReport(agent);
    setOutcome(result);
    if (!incomplete && (result === 'applied' || result === null)) {
      setDraft(NO_DRAFT);
      setDraftReport(null);
    }
  }
  const basis = outcome === 'unconfirmed' && draftReport ? draftReport : agent;
  const { enabled, selected } = applyRevocationDraft(basis, draft);
  const plan = planRevocationChange(basis, { enabled, selected });
  const change = next => {
    setOutcome(null);
    setDraftReport(agent);
    setDraft(next);
  };
  const toggle = (origin, approved) =>
    change({
      enabled: approved && draft.enabled === false ? null : draft.enabled,
      origins: { ...draft.origins, [origin]: approved },
    });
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
      {outcome && !incomplete ? (
        <RefreshOutcome
          outcome={outcome}
          agent={agent}
          pending={plan.changed}
        />
      ) : null}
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
          {incomplete ? (
            <StatusPanel
              status='warning'
              title='Check the addresses on this agent'
            >
              {truncated
                ? 'The server returned a partial list. Some addresses may be missing.'
                : 'The report lists more approved addresses than the agent counts.'}{' '}
              Check config.json on the agent before changing approvals.
            </StatusPanel>
          ) : null}
          <FormControl display='flex' alignItems='center' gap={3}>
            <Switch
              id={switchId}
              isDisabled={incomplete}
              isChecked={enabled}
              onChange={event =>
                change({ ...draft, enabled: event.target.checked })
              }
            />
            <FormLabel htmlFor={switchId} fontSize='sm' m={0}>
              Check revocation on this agent
            </FormLabel>
          </FormControl>
          <Box
            role='group'
            aria-label='Addresses the agent may contact'
            borderTop='1px solid'
            borderColor='dashboard.modal.border'
            pt={3}
          >
            <Text fontSize='sm' fontWeight='semibold'>
              Addresses the agent may contact
            </Text>
            <Text fontSize='xs' color='dashboard.modal.muted' mb={2}>
              These addresses come from the certificates themselves. Approve
              only the ones you recognize: the agent will send requests to them.
              It cannot yet confirm the status of Let’s Encrypt or Google Trust
              Services certificates.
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
            ) : agent.origins.length === 0 && !incomplete ? (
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
                      minW={0}
                      overflowWrap='anywhere'
                      alignItems='start'
                      isDisabled={incomplete}
                      isChecked={selected.includes(item.origin)}
                      onChange={event =>
                        toggle(item.origin, event.target.checked)
                      }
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
          {incomplete ? null : plan.tooMany ? (
            <StatusPanel status='warning' title='Too many addresses'>
              An agent accepts at most {MAX_APPROVED_ORIGINS} approved
              addresses. Clear some of them.
            </StatusPanel>
          ) : plan.changed ? (
            <ChangeInstructions agent={basis} plan={plan} />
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
  onRefresh,
}) {
  const [state, setState] = useState({ loading: true, items: [], error: '' });
  const [picked, setPicked] = useState('');
  const [tick, setTick] = useState(0);
  const refresh = () => {
    setTick(value => value + 1);
    // The status shown around this panel comes from the same report.
    onRefresh?.();
  };
  useEffect(() => {
    if (!workspaceId) return undefined;
    const controller = new AbortController();
    const scope = `${workspaceId}/${fingerprintSha256 || ''}`;
    // A refresh keeps the list, and with it the change being applied.
    setState(current => ({
      ...(current.scope === scope ? current : { items: [] }),
      scope,
      loading: true,
      error: '',
    }));
    listRevocationOrigins(workspaceId, {
      fingerprintSha256,
      signal: controller.signal,
    })
      .then(data => {
        if (controller.signal.aborted) return;
        setState({
          scope,
          loading: false,
          items: Array.isArray(data?.items) ? data.items : [],
          truncated: data?.truncated === true,
          error: '',
        });
      })
      .catch(error => {
        if (controller.signal.aborted) return;
        setState(current => ({
          ...current,
          loading: false,
          error:
            error?.response?.data?.error ||
            'Could not load the revocation addresses.',
        }));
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
      {!state.error && !agent ? (
        <Text fontSize='sm'>
          {state.truncated
            ? 'The server returned a partial list. This agent may be outside it.'
            : fingerprintSha256
              ? 'No agent reports addresses for this certificate directly. For a CA, check the addresses on a certificate it issued.'
              : 'No revocation report is available for this selection. An agent scans its certificates when it starts.'}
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
          key={agent.agentId}
          agent={agent}
          showCertificate={Boolean(fingerprintSha256)}
          truncated={state.truncated}
        />
      ) : null}
      {state.truncated ? (
        <Text fontSize='xs' color='dashboard.modal.muted'>
          Only the first agents and addresses are listed.
        </Text>
      ) : null}
      {/* Next to the button: after a failed refresh the list stays above. */}
      {state.error ? (
        <DashboardErrorAlert>{state.error}</DashboardErrorAlert>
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
  onRefresh,
}) {
  const explanation = explainRevocation(certificate?.observedRevocation);
  const fingerprint = String(certificate?.fingerprintSha256 || '')
    .replace(/:/g, '')
    .toLowerCase();
  const canPrepare =
    canManage && Boolean(workspaceId) && /^[a-f0-9]{64}$/.test(fingerprint);
  // A viewer already sees a healthy or revoked status in the header, and has
  // nothing to prepare.
  if (!explanation && !canPrepare) return null;
  return (
    <Section title='Revocation check' icon={ShieldQuestion} enclosed={enclosed}>
      <CertificateRevocationContent
        key={`${workspaceId}-${fingerprint}`}
        explanation={explanation}
        status={observedRevocationDescriptor(certificate?.observedRevocation)}
        confirmedAt={lastKnownRevocationAt(certificate?.observedRevocation)}
        fingerprint={fingerprint}
        workspaceId={workspaceId}
        canManage={canManage}
        canPrepare={canPrepare}
        onRefresh={onRefresh}
      />
    </Section>
  );
}

function CertificateRevocationContent({
  explanation,
  status,
  confirmedAt,
  fingerprint,
  workspaceId,
  canManage,
  canPrepare,
  onRefresh,
}) {
  const [open, setOpen] = useState(false);
  return (
    <VStack align='stretch' spacing={3} py={2} data-testid='revocation-check'>
      <Text fontSize='sm' fontWeight='semibold'>
        {explanation ? explanation.title : status.label}
      </Text>
      {explanation ? null : (
        <Text fontSize='sm' maxW='65ch' overflowWrap='anywhere'>
          {status.help}
        </Text>
      )}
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
      {explanation && confirmedAt ? (
        <Text fontSize='sm' maxW='65ch'>
          The last completed check, on {formatDateTime(confirmedAt)}, found a
          revocation. It stays shown until a new check replaces it.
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
              onRefresh={onRefresh}
            />
          ) : null}
        </>
      ) : null}
    </VStack>
  );
}
