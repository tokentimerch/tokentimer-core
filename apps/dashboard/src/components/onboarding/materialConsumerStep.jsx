import { useEffect, useRef, useState } from 'react';
import {
  Box,
  Checkbox,
  FormControl,
  FormLabel,
  Input,
  Select,
  Text,
  useBreakpointValue,
  VStack,
} from '@chakra-ui/react';
import StepFrame from './StepFrame.jsx';
import { DashboardActionButton } from '../DashboardPrimitives';
import PrimaryButton from './PrimaryButton.jsx';
import { CopyBlock } from './blocks.jsx';
import { DetailsSection, StatusPanel } from './panels.jsx';
import ConsumerBootstrapToken from './ConsumerBootstrapToken.jsx';
import { certopsProgress, saveCertops } from './certopsSetupSteps.jsx';
import {
  assignConsumer,
  requestRollout,
  readDistribution,
} from './vaultGuideApi.js';
import { verificationStages } from '../certops/distributionFormat.js';
import { buildVaultConsumerAssignment } from './certopsConfig.js';
import {
  DistributionReviewLink,
  useObservedJob,
  VaultRolloutGuide,
} from './VaultGuidedOperations.jsx';
import {
  ApprovalPolicyNote,
  ApprovalWaitPanel,
  useJobApprovalPolicy,
} from './approvalPolicy.jsx';
import JobActivity from './JobActivity.jsx';
import WindowsStoreBindingGuide from './WindowsStoreBindingGuide.jsx';
import { sharedDestinationFor } from './certopsMatrix.js';
import { useSummaryPolling } from './useSummaryPolling.js';
import { LocalStoreFields, materialActionError } from './materialStoreStep.jsx';
import {
  WINDOWS_STORE_CONNECTOR,
  agentRequirements,
  canManageMaterial,
  featureReady,
  materialAgents,
  materialConfigs,
  destinationPatch,
  materialSetup,
  onlyInstalledBefore,
  materialStoreSatisfied,
  selectedMaterialGroup,
  materialProvider,
  materialProviderReady,
  materialCertificateInput,
  publishedCertificateInput,
} from './materialSetupModel.js';

function VerificationRequest({
  ctx,
  group,
  disabled,
  real = false,
  selectedAgentId,
  soloConfirmation = false,
}) {
  const saved = certopsProgress(ctx);
  const field = real ? 'materialIisRollout' : 'materialVerification';
  const previous = saved[field];
  const current = previous?.groupId === group.id ? previous : null;
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(''),
    [confirmed, setConfirmed] = useState(false);
  const observed = useObservedJob(ctx.workspaceId, current?.jobId);
  const checkAssignments =
    !disabled && Boolean(group.publication) && !current?.jobId;
  const [assignments, setAssignments] = useState({ rows: null, error: false });
  useEffect(() => {
    if (!checkAssignments) return undefined;
    const abort = new AbortController();
    let inFlight = false;
    setAssignments({ rows: null, error: false });
    const load = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const { consumers } = await readDistribution(
          ctx.workspaceId,
          group.id,
          {
            signal: abort.signal,
          }
        );
        if (!abort.signal.aborted)
          setAssignments({ rows: consumers, error: false });
      } catch {
        if (!abort.signal.aborted) setAssignments({ rows: null, error: true });
      } finally {
        inFlight = false;
      }
    };
    load();
    const timer = setInterval(load, 5000);
    return () => {
      abort.abort();
      clearInterval(timer);
    };
  }, [checkAssignments, ctx.workspaceId, group.id]);

  const activeConsumers = assignments.rows?.filter(
    row =>
      (row.binding_state ?? row.state) === 'active' && row.assigned_agent_id
  );
  const hasAssignedConsumer = activeConsumers?.some(
    row => !selectedAgentId || row.assigned_agent_id === selectedAgentId
  );
  const requestBlocked =
    !checkAssignments || !hasAssignedConsumer || (real && !confirmed);
  const canReset = real
    ? group.completed === true ||
      group.verified === true ||
      ['rejected', 'cancelled'].includes(observed.job?.status)
    : ['failed', 'rejected', 'cancelled', 'succeeded'].includes(
        observed.job?.status
      );
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const request = async () => {
    if (requestBlocked || busy) return;
    setBusy(true);
    setError('');
    try {
      const pending = current || {
        key: `wizard-material-${crypto.randomUUID()}`,
        groupId: group.id,
        versionId: group.publication.materialVersionId,
      };
      await saveCertops(ctx, { [field]: pending });
      if (!alive.current) return;
      const result = await requestRollout(
        ctx.workspaceId,
        group.id,
        {
          materialVersionId: pending.versionId,
          maxParallel: 1,
          verificationOnly: !real,
        },
        pending.key
      );
      if (!alive.current) return;
      const job = result.job || result;
      await saveCertops(ctx, { [field]: { ...pending, jobId: job.id } });
    } catch (e) {
      if (alive.current) setError(materialActionError(e));
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  return (
    <VStack align='stretch' spacing={3}>
      {real ? (
        <StatusPanel status='warning' title='Real IIS deployment'>
          This rollout imports the private key and changes IIS bindings.
        </StatusPanel>
      ) : (
        <Text fontSize='sm'>
          Checks installed material and applicable TLS evidence for all active
          consumers in this publication without deploying or reloading. Missing
          material fails the check.
        </Text>
      )}
      <Text fontSize='sm'>
        Pinned version:{' '}
        {current?.versionId ||
          group.publication?.materialVersionId ||
          'No active publication'}
      </Text>
      {checkAssignments && assignments.error && (
        <StatusPanel status='warning'>
          Consumer assignments could not be read. Refresh before continuing.
        </StatusPanel>
      )}
      {checkAssignments && activeConsumers?.length === 0 && (
        <StatusPanel status='warning' title='No consumer assigned'>
          Assign a consumer before requesting{' '}
          {real ? 'deployment' : 'verification'}.
        </StatusPanel>
      )}
      {checkAssignments &&
        activeConsumers?.length > 0 &&
        !hasAssignedConsumer && (
          <StatusPanel
            status='warning'
            title='Selected consumer is not assigned'
          >
            Assign the selected consumer before checking installed material.
          </StatusPanel>
        )}
      {real && (
        <Checkbox
          isChecked={confirmed}
          onChange={e => setConfirmed(e.target.checked)}
        >
          I applied the exact authorized binding configuration and enabled real
          execution on the consumer
        </Checkbox>
      )}
      {real && soloConfirmation && !current ? (
        <DistributionReviewLink
          workspaceId={ctx.workspaceId}
          groupId={group.id}
          materialVersionId={group.publication?.materialVersionId}
          maxParallel={1}
          disabled={requestBlocked || busy}
        />
      ) : (
        <PrimaryButton
          wrapLabel
          onClick={request}
          isLoading={busy}
          isDisabled={requestBlocked}
        >
          {real
            ? 'Request real IIS deployment'
            : 'Check installed material (no deployment)'}
        </PrimaryButton>
      )}
      {current?.jobId && (
        <>
          <ApprovalWaitPanel job={observed.job} />
          <JobActivity
            workspaceId={ctx.workspaceId}
            jobId={current.jobId}
            title={real ? 'IIS rollout job' : 'Verification-only job'}
          />
          <DashboardActionButton
            variant='outline'
            isDisabled={busy || disabled || !canReset}
            onClick={() =>
              saveCertops(ctx, { [field]: null }).catch(() =>
                setError(
                  'Could not clear the finished request. Refresh and retry.'
                )
              )
            }
          >
            Prepare another {real ? 'IIS rollout' : 'verification'}
          </DashboardActionButton>
        </>
      )}
      {(error || observed.error) && (
        <StatusPanel status='error'>
          {error ||
            'Job status is unavailable. Refresh; do not repeat an uncertain deployment.'}
        </StatusPanel>
      )}
    </VStack>
  );
}

/** What each Windows server of this group last reported, with its job. */
function WindowsConsumerEvidence({ ctx, groupId, enabled, storeOnly = false }) {
  const [state, setState] = useState({ rows: [], error: '' });
  useEffect(() => {
    if (!enabled) return undefined;
    let active = true;
    let inFlight = false;
    const abort = new AbortController();
    const load = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const result = await readDistribution(ctx.workspaceId, groupId, {
          signal: abort.signal,
        });
        if (active)
          setState({
            rows: result.consumers.filter(
              row =>
                row.agent_platform === 'win32' &&
                (row.connector === WINDOWS_STORE_CONNECTOR) === storeOnly
            ),
            error: '',
          });
      } catch {
        if (active)
          setState({
            rows: [],
            error:
              'Consumer evidence could not be read. Refresh before requesting more work.',
          });
      } finally {
        inFlight = false;
      }
    };
    load();
    const timer = setInterval(load, 5000);
    return () => {
      active = false;
      abort.abort();
      clearInterval(timer);
    };
  }, [ctx.workspaceId, groupId, enabled, storeOnly]);
  if (!enabled) return null;
  // The store path says nothing before a server is authorized.
  if (storeOnly && !state.rows.length && !state.error) return null;
  const serverName = row => {
    const agent = (ctx.summary?.certops?.agents?.items || []).find(
      a => a.id === row.assigned_agent_id
    );
    return row.agent_name || agent?.name || agent?.hostname || row.binding_id;
  };
  return (
    <VStack align='stretch' spacing={3}>
      {state.error && <StatusPanel status='error'>{state.error}</StatusPanel>}
      {state.rows.map(row => (
        <VStack key={row.binding_id} align='stretch' spacing={3}>
          <StatusPanel
            status={
              row.stale ||
              ['failed', 'orphaned_unknown_effect'].includes(
                row.latest_deployment?.stage
              )
                ? 'warning'
                : row.converged === true
                  ? 'success'
                  : 'info'
            }
            title={`${storeOnly ? 'Windows store' : 'IIS consumer'}: ${serverName(row)}`}
          >
            <Text fontSize='sm'>
              {row.stale
                ? 'Evidence is stale'
                : row.converged === true
                  ? 'Backend reports current convergence'
                  : verificationStages[row.latest_deployment?.stage] ||
                    'Waiting for deployment evidence'}
              . Profile revision {row.profile_revision}, authorization revision{' '}
              {row.authorization_revision}.
            </Text>
            {row.latest_deployment?.failureCode && (
              <Text fontSize='sm'>
                {/^(material_[a-z_]+|CERTOPS_[A-Z_]+)$/.test(
                  row.latest_deployment.failureCode
                )
                  ? row.latest_deployment.failureCode
                  : 'Review the deployment job for its safe diagnostic code.'}
              </Text>
            )}
          </StatusPanel>
          {row.latest_deployment?.jobId && (
            <JobActivity
              workspaceId={ctx.workspaceId}
              jobId={row.latest_deployment.jobId}
              title={
                storeOnly
                  ? 'Windows store installation'
                  : 'IIS consumer deployment'
              }
            />
          )}
        </VStack>
      ))}
      <Text fontSize='sm'>
        Use the deployment job in Certificate Management to retry after local
        reconciliation. A coordinator job finishing is not proof that{' '}
        {storeOnly
          ? 'the certificate is installed.'
          : 'IIS is serving the certificate.'}
      </Text>
    </VStack>
  );
}

function IisBindingGuide({ ctx, setup, agents, enabled, soloConfirmation }) {
  const saved = certopsProgress(ctx);
  const certificate = materialCertificateInput(saved);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  const prior =
    saved.materialIisBinding?.groupId === setup.groupId
      ? saved.materialIisBinding
      : null;
  const [agentId, setAgentId] = useState(prior?.agentId || '');
  const [profile, setProfile] = useState(prior?.profile || 'iis-public');
  const [id] = useState(() => prior?.bindingId || crypto.randomUUID());
  const [site, setSite] = useState('Customer web');
  const [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  const [binding, setBinding] = useState(null);
  const agent = agents.find(a => a.id === agentId);
  const requirements = agentRequirements(agent, setup.provider, 'consumer');
  const group = selectedMaterialGroup(ctx.summary, saved);
  const assign = async () => {
    if (
      !enabled ||
      agent?.platform !== 'win32' ||
      !agent?.wireAgentId ||
      !/^[A-Za-z0-9_-]{1,64}$/.test(profile) ||
      busy
    )
      return;
    setBusy(true);
    setError('');
    try {
      await saveCertops(ctx, {
        materialIisBinding: {
          agentId,
          profile,
          bindingId: id,
          groupId: setup.groupId,
        },
      });
      if (!alive.current) return;
      const result = await assignConsumer(ctx.workspaceId, setup.groupId, id, {
        ...buildVaultConsumerAssignment({
          agentRowId: agentId,
          deploymentProfileRef: profile,
        }),
        verificationPolicy: 'trust',
      });
      if (!alive.current) return;
      const row = result.binding || result;
      if (
        row.id !== id ||
        row.group_id !== setup.groupId ||
        row.assigned_agent_id !== agentId ||
        row.verification_policy !== 'trust' ||
        !Number.isInteger(row.authorization_revision)
      )
        throw new Error('Binding readback mismatch');
      setBinding(row);
      await ctx.refresh();
    } catch (e) {
      if (alive.current) setError(materialActionError(e));
    } finally {
      if (alive.current) setBusy(false);
    }
  };
  const bindingMatches =
    Boolean(agent?.wireAgentId) &&
    binding?.assigned_agent_id === agentId &&
    binding.deployment_profile_ref === profile;
  const config = bindingMatches
    ? {
        declaredTargetSelectors: [id, profile],
        materialBindings: {
          [id]: {
            workspaceId: ctx.workspaceId,
            groupId: setup.groupId,
            agentId: agent.wireAgentId,
            materialStoreRef: setup.materialStoreRef,
            deploymentProfileRef: profile,
            profileRevision: binding.profile_revision,
            authorizationRevision: binding.authorization_revision,
            verificationPolicy: 'trust',
            connector: 'windows-material-iis-v1',
            serviceAccountSids: ['S-1-5-20'],
            target: {
              type: 'windows-iis',
              reference: profile,
              store: 'My',
              binding: {
                site,
                address: '*',
                port: 443,
                sniHost: certificate.names[0]?.replace('*.', 'www.'),
                store: 'My',
              },
            },
            probes: [
              {
                dialAddress: '127.0.0.1',
                port: 443,
                sni: certificate.names[0]?.replace('*.', 'www.'),
                trustCaFile: 'C:\\ProgramData\\TokenTimer\\issuer-ca.pem',
              },
            ],
          },
        },
      }
    : null;
  return (
    <VStack align='stretch' spacing={3}>
      <StatusPanel
        status={enabled ? 'info' : 'warning'}
        title={
          enabled
            ? 'Qualified Windows/IIS path'
            : 'Windows/IIS shared import is implemented but production-gated'
        }
      >
        A win32 agent requires windows-material-iis-v1, windows-cert-store-v1
        and iis-binding-v1 plus the provider, deployment and fresh
        claim-evidence capabilities. Linux endpoint targets and installed-only
        assurance are forbidden for IIS.
      </StatusPanel>
      <VStack align='stretch' spacing={2} fontSize='sm'>
        <Text fontWeight='semibold'>Prepare the Windows consumer</Text>
        <Text>
          <strong>Host:</strong> Use a member Windows Server 2019 or later with
          IIS Management Scripts/Tools, Windows PowerShell 5.1, .NET 4.8 and the
          fixed connector permitted by application-control policy. Run the agent
          as LocalSystem.
        </Text>
        <Text>
          <strong>Binding:</strong> Pre-create the exact HTTPS binding. Shared
          selectors and Centralized Certificate Store are unsupported.
        </Text>
        <Text>
          <strong>Keys and access:</strong> Use non-exportable machine CNG keys,
          exact protected ACLs and signing association before reuse. Resolve
          service-account SIDs locally; never grant Everyone or Users.
        </Text>
        <Text>
          <strong>Trust:</strong> Before activation, provision approved roots in
          LocalMachine\Root and intermediates in LocalMachine\CA. The probe CA
          file does not configure Windows trust stores.
        </Text>
      </VStack>
      <FormControl>
        <FormLabel>Windows consumer agent</FormLabel>
        <Select
          value={agentId}
          placeholder='Choose a Windows agent'
          onChange={e => {
            setAgentId(e.target.value);
            setBinding(null);
          }}
          isDisabled={!enabled}
        >
          {agents.map(a => (
            <option key={a.id} value={a.id}>
              {a.name || a.hostname || a.wireAgentId || a.id}
            </option>
          ))}
        </Select>
      </FormControl>
      <FormControl>
        <FormLabel>IIS deployment profile reference</FormLabel>
        <Input
          value={profile}
          onChange={e => {
            setProfile(e.target.value);
            setBinding(null);
          }}
          isDisabled={!enabled}
        />
      </FormControl>
      <FormControl>
        <FormLabel>Existing IIS site name (local configuration only)</FormLabel>
        <Input value={site} onChange={e => setSite(e.target.value)} />
      </FormControl>
      {requirements.length > 0 && (
        <StatusPanel status='warning' title='Agent requirements not met'>
          {requirements.map(reason => (
            <Text key={reason}>{reason}</Text>
          ))}
        </StatusPanel>
      )}
      <PrimaryButton
        isDisabled={
          !enabled || agent?.platform !== 'win32' || !agent?.wireAgentId
        }
        isLoading={busy}
        onClick={assign}
      >
        Authorize IIS binding
      </PrimaryButton>
      {config && (
        <Text fontSize='sm'>
          Merge both declared target selectors into the existing allowlist and
          add this binding without replacing other authorized targets. Restart
          the consumer after saving its protected configuration.
        </Text>
      )}
      {config && (
        <CopyBlock
          label='Typed IIS binding to merge locally'
          text={JSON.stringify(config, null, 2)}
        />
      )}
      <Text fontSize='sm'>
        Match the local material store, provider, group, profile and
        authorization revision exactly. Protect renewable credential sinks with
        owner/SYSTEM-only ACLs. Configure every probe for the exact IIS port/SNI
        and the issuer CA. Store import alone is not listener verification. RSA,
        P-256 and P-384 are supported; P-521 is rejected before mutation.
      </Text>
      {group && (
        <VerificationRequest
          key={`real/${group.id}`}
          ctx={ctx}
          group={group}
          soloConfirmation={soloConfirmation}
          real
          disabled={!enabled || !bindingMatches || requirements.length > 0}
        />
      )}
      {error && <StatusPanel status='error'>{error}</StatusPanel>}
      <WindowsConsumerEvidence
        ctx={ctx}
        groupId={setup.groupId}
        enabled={enabled}
      />
    </VStack>
  );
}

export function MaterialConsumerStep({ ctx }) {
  return <MaterialConsumerForm key={ctx.workspaceId} ctx={ctx} />;
}
function MaterialConsumerForm({ ctx }) {
  const compact = useBreakpointValue({ base: true, sm: false });
  const saved = certopsProgress(ctx),
    setup = materialSetup(saved);
  const [destination, setDestination] = useState(() =>
    sharedDestinationFor(saved)
  );
  const storeOnly = destination === 'windows-store';
  const platform = storeOnly ? 'win32' : destination;
  const [address, setAddress] = useState(''),
    [mount, setMount] = useState('secret');
  const [caFile, setCaFile] = useState('');
  const [firstPick, setFirstPick] = useState(saved.vaultConsumerAgentId || '');
  const [assurance, setAssurance] = useState(
    saved.materialConsumerPolicy ||
      (saved.vaultConsumerDeliveryMode === 'service' ? 'trust' : 'installed')
  );
  const [service, setService] = useState(
      saved.vaultConsumerReloadService || 'nginx'
    ),
    [path, setPath] = useState(
      saved.vaultConsumerDeployPath || '/etc/tokentimer/certificates'
    );
  const [firstBindingId] = useState(
    () => saved.vaultBindingId || crypto.randomUUID()
  );
  const [probeCa, setProbeCa] = useState(saved.vaultProbeCa || '');
  const [error, setError] = useState('');
  const { required, soloConfirmation } = useJobApprovalPolicy(ctx.workspaceId);
  const manager = canManageMaterial(ctx);
  useSummaryPolling(ctx.refresh, manager);
  const providerQualified = materialProviderReady(ctx, setup.provider);
  const provider = materialProvider(setup.provider);
  const group = selectedMaterialGroup(ctx.summary, saved);
  const ready =
    manager && providerQualified && materialStoreSatisfied(ctx.summary, saved);
  const agents = materialAgents(ctx);
  const consumers = agents.filter(
    a => a.id !== setup.issuerAgentId && a.platform === platform
  );
  // Authorize metadata first so discovery-only agents can obtain the exact
  // local configuration. Execution still requires current capabilities.
  const configurable = consumers.filter(a => Boolean(a.wireAgentId));
  const firstAgentId =
    configurable.find(a => a.id === firstPick)?.id ||
    configurable.find(a => a.id === saved.vaultConsumerAgentId)?.id ||
    configurable[0]?.id ||
    '';
  const selectedAgent = configurable.find(a => a.id === firstAgentId);
  const selectedAgentProblems = selectedAgent
    ? agentRequirements(selectedAgent, setup.provider, 'consumer')
    : [];
  const config = {
    provider: setup.provider,
    materialStoreRef: setup.materialStoreRef,
    issuanceProfileRef: setup.issuanceProfileRef,
    issuerProfileRevision: setup.profileRevision,
    workspaceId: ctx.workspaceId,
    groupId: setup.groupId,
    vaultAddress: address,
    mount,
    caFile: setup.provider === 'azure-key-vault' ? '' : caFile,
    ...publishedCertificateInput(saved, group),
    consumerDeliveryMode: assurance === 'installed' ? 'files' : 'service',
    consumerReloadService: service,
    deployPath: path,
    verificationPolicy: assurance,
    probeTrustCaFile: probeCa,
  };
  const local = materialConfigs({ ...config, setup, address });
  const wEnabled =
    ready && featureReady(ctx.capabilities, 'certops.windows_material_iis');
  const storeEnabled =
    ready && featureReady(ctx.capabilities, 'certops.windows_material_store');
  return (
    <StepFrame
      title='Connect and validate consumers'
      kind='verify'
      description='Authorize each destination, check its local configuration and verify the exact published certificate through existing signed jobs.'
      docs={[
        ...ctx.docs('certops.vault', 'Distribution and recovery runbook'),
        ...(provider
          ? ctx.docs(
              provider.configurationDoc,
              `${provider.label} configuration`
            )
          : []),
        ...(storeOnly
          ? ctx.docs(
              'certops.windowsDistribution',
              'Install a shared certificate on Windows'
            )
          : []),
        ...ctx.docs(
          platform === 'win32'
            ? 'certops.installWindows'
            : 'certops.installLinux',
          'Install a consumer agent'
        ),
      ]}
    >
      <VStack align='stretch' spacing={4}>
        {!manager && (
          <StatusPanel status='warning'>
            A workspace manager or owner must authorize consumers and request
            jobs.
          </StatusPanel>
        )}
        {manager && !ready && (
          <StatusPanel status='warning'>
            {providerQualified
              ? 'Publish a certificate in Configure material store before authorizing consumers.'
              : 'Choose a provider that is ready in Configure material store before authorizing consumers.'}
          </StatusPanel>
        )}
        <FormControl>
          <FormLabel>Consumer destination</FormLabel>
          <Select
            value={destination}
            onChange={async e => {
              const value = e.target.value;
              setDestination(value);
              setCaFile('');
              // IIS is not a destination the setup can keep: it is gated.
              if (value === 'win32') return;
              try {
                await saveCertops(
                  ctx,
                  current => destinationPatch(ctx.summary, current, value),
                  {
                    startsOver: current =>
                      sharedDestinationFor(current) !== value,
                  }
                );
              } catch (err) {
                setError(materialActionError(err));
              }
            }}
          >
            <option value='linux'>Linux endpoint</option>
            <option value='win32'>
              {compact
                ? 'IIS (needs qualification)'
                : 'Windows / IIS (qualification required)'}
            </option>
            <option value='windows-store'>
              {compact
                ? 'Windows machine store'
                : 'Windows / machine certificate store'}
            </option>
          </Select>
        </FormControl>
        {ready && onlyInstalledBefore(ctx.summary, saved) && (
          <StatusPanel
            status='info'
            title='Already installed on earlier servers'
          >
            Authorize and install on a new server below. If you do not need
            another server, use the ones already installed.
            <Box mt={2}>
              <DashboardActionButton
                wrapLabel
                size='sm'
                variant='outline'
                onClick={async () => {
                  try {
                    // The final card describes the servers that were kept.
                    const kept = saved.materialInstalledBefore.destination;
                    await saveCertops(ctx, {
                      materialInstalledBefore: null,
                      ...(kept ? { materialDestination: kept } : {}),
                    });
                    if (kept) setDestination(kept);
                  } catch (err) {
                    setError(materialActionError(err));
                  }
                }}
              >
                Use the servers already installed
              </DashboardActionButton>
            </Box>
          </StatusPanel>
        )}
        {!consumers.length && (
          <StatusPanel status='warning'>
            No {platform === 'linux' ? 'Linux' : 'Windows'} consumer agents are
            registered. Register a separate consumer in this workspace and
            refresh.
          </StatusPanel>
        )}
        {ready && (
          <DetailsSection
            summary='Register a new consumer'
            defaultOpen={!consumers.length}
          >
            <Text fontSize='sm'>
              Install a separate agent on the destination server using the
              linked installation guide. Leave execution disabled for now:
              authorize the agent below first, then merge the generated
              configuration and keep its enrolled identity.
            </Text>
            <ConsumerBootstrapToken workspaceId={ctx.workspaceId} />
          </DetailsSection>
        )}
        {platform === 'linux' ? (
          <>
            {configurable.length > 0 && (
              <FormControl>
                <FormLabel>First consumer</FormLabel>
                <Select
                  value={firstAgentId}
                  isDisabled={
                    !ready ||
                    Boolean(
                      saved.vaultConsumers?.length ||
                      saved.vaultRolloutRequestKey
                    )
                  }
                  onChange={async e => {
                    const id = e.target.value;
                    try {
                      await saveCertops(ctx, { vaultConsumerAgentId: id });
                      setFirstPick(id);
                    } catch (err) {
                      setError(materialActionError(err));
                    }
                  }}
                >
                  {configurable.map(a => (
                    <option key={a.id} value={a.id}>
                      {a.name || a.hostname || a.wireAgentId}
                      {agentRequirements(a, setup.provider, 'consumer').length
                        ? ' — setup required'
                        : ' — ready'}
                    </option>
                  ))}
                </Select>
              </FormControl>
            )}
            {selectedAgentProblems.length > 0 && (
              <StatusPanel
                status='warning'
                title={`${selectedAgent.name || 'Selected agent'}: requirements not met`}
              >
                {selectedAgentProblems.map(reason => (
                  <Text key={reason}>{reason}</Text>
                ))}
              </StatusPanel>
            )}
            <Text fontSize='sm'>
              The installer/service account needs only the configured write
              paths and reload grants. Keep the existing agent identity and
              protected state directory. Configure a read-only material identity
              on every consumer.
            </Text>
            <FormControl>
              <FormLabel>Verification policy</FormLabel>
              <Select
                value={assurance}
                onChange={async e => {
                  const policy = e.target.value;
                  try {
                    await saveCertops(ctx, { materialConsumerPolicy: policy });
                    setAssurance(policy);
                  } catch (err) {
                    setError(materialActionError(err));
                  }
                }}
                isDisabled={
                  !manager ||
                  Boolean(
                    saved.vaultConsumers?.length || saved.vaultRolloutRequestKey
                  )
                }
              >
                <option value='installed'>
                  Installed files only — no reload or TLS probe
                </option>
                <option value='served'>
                  Served — exact certificate on every TLS listener
                </option>
                <option value='trust'>
                  Trust — listener, chain and hostname validation
                </option>
              </Select>
            </FormControl>
            <FormControl>
              <FormLabel>Destination directory</FormLabel>
              <Input
                value={path}
                onChange={e => setPath(e.target.value)}
                isDisabled={Boolean(saved.vaultConsumers?.length)}
              />
            </FormControl>
            {assurance !== 'installed' && (
              <FormControl>
                <FormLabel>Reload service</FormLabel>
                <Select
                  value={service}
                  onChange={e => setService(e.target.value)}
                  isDisabled={Boolean(saved.vaultConsumers?.length)}
                >
                  <option value='nginx'>nginx</option>
                  <option value='apache'>Apache</option>
                  <option value='haproxy'>HAProxy</option>
                </Select>
              </FormControl>
            )}
            <VStack align='stretch' spacing={1} fontSize='sm'>
              <Text fontWeight='semibold'>What each assurance checks</Text>
              <Text>
                <strong>Installed:</strong> Reads back the leaf certificate,
                private key, fingerprint and complete chain. It does not prove a
                service uses those files.
              </Text>
              <Text>
                <strong>Served:</strong> Checks the listener with probes. Its
                real deployment path can reload the service.
              </Text>
              <Text>
                <strong>Trust:</strong> Checks the listener and validates the
                chain and hostname. Its real deployment path can reload the
                service.
              </Text>
            </VStack>
            {assurance !== 'installed' && (
              <FormControl>
                <FormLabel>TLS issuer CA file on consumer (optional)</FormLabel>
                <Input
                  value={probeCa}
                  onChange={e => setProbeCa(e.target.value)}
                  placeholder='/etc/tokentimer-agent/issuer-ca.pem'
                />
              </FormControl>
            )}
            <LocalStoreFields
              {...{
                provider: setup.provider,
                address,
                setAddress,
                mount,
                setMount,
                caFile,
                setCaFile,
              }}
            />
            {ready && local.ok && configurable.length > 0 ? (
              <VaultRolloutGuide
                key={`${ctx.workspaceId}/${setup.groupId}/${assurance}/${firstAgentId}`}
                ctx={ctx}
                groupId={setup.groupId}
                firstAgentId={firstAgentId}
                firstBindingId={firstBindingId}
                agents={configurable}
                canDeployTo={agent =>
                  agentRequirements(agent, setup.provider, 'consumer')
                    .length === 0
                }
                config={config}
                buildLocalConfig={values =>
                  materialConfigs({ ...values, setup, address, mount })
                }
                approvalRequired={required}
                soloConfirmation={soloConfirmation}
              />
            ) : (
              <Text fontSize='sm'>
                {local.problems?.join(' ') ||
                  'Check the provider and agent requirements before assigning consumers.'}
              </Text>
            )}
          </>
        ) : storeOnly ? (
          <>
            <WindowsStoreBindingGuide
              key={setup.groupId}
              ctx={ctx}
              setup={setup}
              agents={consumers}
              enabled={storeEnabled}
              group={group}
              names={config.names}
              keyAlgorithm={config.keyAlgorithm}
              store={{
                address,
                setAddress,
                mount,
                setMount,
                caFile,
                setCaFile,
              }}
            />
            <WindowsConsumerEvidence
              key={`store/${setup.groupId}`}
              ctx={ctx}
              groupId={setup.groupId}
              enabled={storeEnabled}
              storeOnly
            />
          </>
        ) : (
          <IisBindingGuide
            key={setup.groupId}
            ctx={ctx}
            setup={setup}
            agents={consumers}
            enabled={wEnabled}
            soloConfirmation={soloConfirmation}
          />
        )}
        <DetailsSection summary='Safe verification and recovery' defaultOpen>
          <VStack align='stretch' spacing={3}>
            <ApprovalPolicyNote
              required={required}
              noun='verification request'
            />
            {group && (
              <VerificationRequest
                key={`check/${group.id}`}
                ctx={ctx}
                group={group}
                selectedAgentId={
                  platform === 'linux' ? firstAgentId : undefined
                }
                disabled={
                  !ready ||
                  (platform === 'win32' &&
                    !(storeOnly ? storeEnabled : wEnabled))
                }
              />
            )}
            <Text fontSize='sm'>
              Completion comes only from the backend consumer matrix and current
              rollout generation. A coordinator job, a dry-run result, a stale
              receipt or an inactive binding cannot finish this step. Use Deploy
              the selected version only when you intend a real installation.
            </Text>
            <VStack align='stretch' spacing={1} fontSize='sm'>
              <Text fontWeight='semibold'>Recovery</Text>
              <Text>
                <strong>Check the failure:</strong> Inspect the job timeline and
                safe error code. For missing capabilities or authorization
                revisions, repair the protected host configuration and refresh.
              </Text>
              <Text>
                <strong>Uncertain effect:</strong> For orphaned_unknown_effect,
                preserve the journal and reconcile the actual filesystem, IIS
                and listener state locally. Then retry the original deployment
                with the existing recovery action.
              </Text>
              <Text>
                <strong>Resume or roll back:</strong> Resume a paused rollout
                only after required consumers recover. Rollback is a separate
                explicitly approved operation in Certificate Management; this
                guide never silently rolls back.
              </Text>
            </VStack>
            <DashboardActionButton
              variant='outline'
              onClick={() =>
                ctx
                  .refresh()
                  .catch(() =>
                    setError(
                      'Could not read current evidence. Refresh before retrying.'
                    )
                  )
              }
            >
              Refresh consumer evidence
            </DashboardActionButton>
          </VStack>
        </DetailsSection>
        {error && <StatusPanel status='error'>{error}</StatusPanel>}
      </VStack>
    </StepFrame>
  );
}
