import { buildVaultConfigs, SENSITIVE_PATTERN } from './certopsConfig.js';
import { sharedDestinationFor } from './certopsMatrix.js';

export const MATERIAL_PROVIDERS = {
  'vault-kv2': {
    label: 'HashiCorp Vault KV v2',
    capability: 'certops.material_store_vault_kv2',
    configurationDoc: 'certops.vaultAuth',
  },
  'openbao-kv2': {
    label: 'OpenBao KV v2',
    capability: 'certops.material_store_openbao_kv2',
    configurationDoc: 'certops.openbaoDistribution',
  },
  'azure-key-vault': {
    label: 'Azure Key Vault Secrets',
    capability: 'certops.material_store_azure_key_vault',
    configurationDoc: 'certops.azureDistribution',
  },
};
export const materialAgents = ctx => ctx.summary?.certops?.agents?.items || [];
export const materialProvider = id =>
  Object.hasOwn(MATERIAL_PROVIDERS, id) ? MATERIAL_PROVIDERS[id] : null;
export const canManageMaterial = ctx =>
  ['admin', 'workspace_manager'].includes(
    ctx.capabilities?.viewer?.workspaceRole
  );
export function featureReady(capabilities, id) {
  const item = capabilities?.items?.find(c => c.id === id);
  return (
    item?.state === 'ready' &&
    item.qualified === true &&
    item.authorized === true
  );
}
export function materialProviderReady(ctx, provider) {
  return [
    'certops.core',
    'certops.vault_distribution',
    materialProvider(provider)?.capability,
  ].every(id => Boolean(id) && featureReady(ctx.capabilities, id));
}
export function materialSetup(saved = {}) {
  return (
    saved.materialSetup || {
      provider: 'vault-kv2',
      issuerAgentId: saved.vaultIssuerAgentId || saved.chosenAgentId || '',
      materialStoreRef: 'customer',
      issuanceProfileRef: 'wildcard',
      profileRevision: 1,
      groupId: saved.chosenDistributionId || saved.groupId || '',
    }
  );
}
export function materialCertificateInput(saved) {
  const input = saved.materialPublicationRequest || saved;
  return {
    names: Array.isArray(input.names)
      ? input.names.filter(name => typeof name === 'string')
      : (input.names || '').split(/[\s,]+/).filter(Boolean),
    zone: input.zone,
    dnsProvider: input.dnsProvider || 'cloudflare',
    caEndpoint: input.caEndpoint || undefined,
  };
}
/**
 * The certificate the servers must allow. A publication chosen in this guide
 * can cover other names or use another key type than the ones asked for here,
 * and an agent accepts only the published ones.
 */
export function publishedCertificateInput(saved, group) {
  const { names, keyAlgorithm } = group?.publication || {};
  return {
    ...materialCertificateInput(saved),
    ...(names?.length ? { names } : {}),
    ...(keyAlgorithm ? { keyAlgorithm } : {}),
  };
}
export function setupErrors(setup) {
  const errors = [];
  if (!materialProvider(setup.provider))
    errors.push('Choose a supported material provider.');
  if (!setup.issuerAgentId) errors.push('Choose an issuing agent.');
  for (const field of ['materialStoreRef', 'issuanceProfileRef']) {
    if (
      !/^[A-Za-z0-9_-]{1,64}$/.test(setup[field] || '') ||
      SENSITIVE_PATTERN.test(setup[field])
    )
      errors.push(
        `Use a public configuration reference for ${field}, never a credential.`
      );
  }
  if (
    !Number.isInteger(setup.profileRevision) ||
    setup.profileRevision < 1 ||
    setup.profileRevision > 2147483647
  )
    errors.push('Profile revision must be a positive integer.');
  return errors;
}
export function materialSetupPatch(saved, next) {
  const before = materialSetup(saved);
  const changed = [
    'groupId',
    'provider',
    'issuerAgentId',
    'materialStoreRef',
    'issuanceProfileRef',
    'profileRevision',
  ].some(key => before[key] !== next[key]);
  return {
    ...(changed
      ? {
          vaultConsumers: [],
          vaultConsumerAgentId: '',
          vaultBindingId: '',
          vaultMaterialVersionId: '',
          vaultRolloutJobId: '',
          vaultRolloutRequestKey: '',
          materialVerification: null,
          materialIisRollout: null,
          materialIisBinding: null,
          materialWindowsStoreBinding: null,
          materialInstalledBefore: null,
        }
      : {}),
    materialSetup: next,
    groupId: next.groupId,
    chosenDistributionId: '',
    chosenDistributionConfirmed: '',
  };
}
// What belongs to one distribution. The names and local paths stay proposed.
const DISTRIBUTION_KEYS = [
  'materialSetup',
  'materialPublicationRequest',
  'materialVerification',
  'materialIisRollout',
  'materialIisBinding',
  'materialWindowsStoreBinding',
  'materialInstalledBefore',
  'groupId',
  'chosenDistributionId',
  'chosenDistributionConfirmed',
  'vaultIssuerAgentId',
  'vaultPublishJobId',
  'vaultPublishRequestKey',
  'vaultConsumers',
  'vaultConsumerAgentId',
  'vaultBindingId',
  'vaultMaterialVersionId',
  'vaultRolloutJobId',
  'vaultRolloutRequestKey',
  'vaultDryRunJobIds',
];

/** Saved progress without the previous distribution, which stays in the workspace. */
export function withoutDistribution(saved) {
  const next = { ...saved };
  for (const key of DISTRIBUTION_KEYS) delete next[key];
  return next;
}

/**
 * Whether the agent is no longer in the workspace. An older server lists only
 * some agents of a large workspace, and a partial list proves nothing.
 */
function agentGone(agents, id) {
  const items = agents?.items;
  return (
    Array.isArray(items) &&
    items.length === agents.total &&
    !items.some(a => a.id === id)
  );
}

/**
 * Whether picking this agent (null for a new one) leaves the agent that issued
 * the saved distribution. A publication sent without an answer must be resolved
 * first: its request key is what prevents a second order. Once its agent is
 * removed, that order can no longer run and must not hold the guide.
 */
export function changesIssuer(saved, agentId, agents) {
  const issuer = saved.materialSetup?.issuerAgentId || saved.vaultIssuerAgentId;
  const unanswered = Boolean(
    saved.vaultPublishRequestKey && !saved.vaultPublishJobId
  );
  if (unanswered && issuer && agentGone(agents, issuer)) return true;
  // Saving the same pick again changes nothing, even when the store step uses
  // another issuing agent than the one picked first.
  const changed = Boolean(
    issuer &&
    agentId !== issuer &&
    (agentId || undefined) !== (saved.chosenAgentId || undefined)
  );
  if (changed && unanswered)
    throw new Error(
      'Finish the publication you started in Configure material store before choosing another issuing agent.'
    );
  return changed;
}

const completedAt = group =>
  Date.parse(group?.lastCompletedAt || group?.lastVerifiedAt || '');
const isCompleted = group =>
  group?.completed === true || group?.verified === true;

/**
 * Remembers an installation that was finished before the operator chose where
 * to install next, so that it does not finish the step for the new servers.
 */
export function installedBefore(summary, groupId, destination) {
  const group = summary?.certops?.distribution?.items?.find(
    g => g.id === groupId
  );
  if (!isCompleted(group)) return null;
  const at = completedAt(group);
  return {
    groupId,
    completedAt: Number.isNaN(at) ? null : new Date(at).toISOString(),
    ...(destination ? { destination } : {}),
  };
}

/** Only installations older than the operator's last choice are finished. */
export function onlyInstalledBefore(summary, saved) {
  const group = selectedMaterialGroup(summary, saved);
  const before = saved.materialInstalledBefore;
  return (
    isCompleted(group) &&
    before?.groupId === group.id &&
    !(completedAt(group) > Date.parse(before.completedAt || ''))
  );
}

/** The value to store when the destination of a shared certificate changes. */
export function destinationPatch(summary, saved, destination) {
  const current = sharedDestinationFor(saved);
  const patch = { materialDestination: destination };
  if (destination === current) return patch;
  if (onlyInstalledBefore(summary, saved)) {
    // Back to the destination that was finished: nothing was left undone.
    return saved.materialInstalledBefore.destination === destination
      ? { ...patch, materialInstalledBefore: null }
      : patch;
  }
  return {
    ...patch,
    materialInstalledBefore: installedBefore(
      summary,
      materialSetup(saved).groupId,
      current
    ),
  };
}
export function agentRequirements(
  agent,
  provider,
  role = 'issuer',
  {
    allowStoppedIssuer = false,
    windowsStoreOnly = false,
    forAuthorization = false,
  } = {}
) {
  if (!agent) return ['Register and select an agent in this workspace.'];
  const required = [
    `material-store-${provider}-v1`,
    'evidence-claim-binding-v1',
    role === 'issuer' ? 'certificate-publication-v1' : 'deploy-from-store-v1',
  ];
  if (role === 'consumer' && agent.platform === 'win32') {
    if (windowsStoreOnly)
      required.push('windows-material-store-only-v1', 'windows-cert-store-v1');
    else
      required.push(
        'windows-material-iis-v1',
        'windows-cert-store-v1',
        'iis-binding-v1'
      );
  }
  const errors = required
    .filter(
      cap =>
        !Array.isArray(agent.declaredCapabilities) ||
        !agent.declaredCapabilities.includes(cap)
    )
    .map(cap => `Missing capability: ${cap}`);
  const preparingStoppedIssuer = role === 'issuer' && allowStoppedIssuer;
  if (!preparingStoppedIssuer && agent.livenessState !== 'live')
    errors.push('Wait for a live agent check-in.');
  if (!preparingStoppedIssuer && agent.claimEvidenceFresh !== true)
    errors.push(
      'Refresh the agent capability declaration; signed claim evidence is missing or stale.'
    );
  if (
    role === 'issuer' &&
    (agent.platform !== 'linux' || !agent.commandProfiles?.includes('certbot'))
  )
    errors.push(
      'Use a Linux issuer with the registered certbot command profile.'
    );
  if (role === 'consumer' && windowsStoreOnly && agent.platform !== 'win32')
    errors.push('Select a Windows agent for the machine certificate store.');
  else if (role === 'consumer' && !['linux', 'win32'].includes(agent.platform))
    errors.push('Only Linux and Windows consumers are supported.');
  if (!forAuthorization && !canRunMaterialOperation(agent, role))
    errors.push(
      'Enable the required execution operation locally, then restart/check in.'
    );
  return errors;
}
/** An agent reports its operations only once execution is enabled on it. */
export function canRunMaterialOperation(agent, role = 'consumer') {
  return Boolean(
    Array.isArray(agent?.supportedOperations) &&
    agent.supportedOperations.includes(
      role === 'issuer' ? 'renew' : 'deploy-from-store'
    )
  );
}
export function selectedMaterialGroup(summary, saved) {
  const setup = materialSetup(saved);
  return (
    summary?.certops?.distribution?.items?.find(g => g.id === setup.groupId) ||
    null
  );
}
export function materialStoreSatisfied(summary, saved, now = Date.now()) {
  const setup = materialSetup(saved),
    group = selectedMaterialGroup(summary, saved);
  return Boolean(
    !setupErrors(setup).length &&
    group?.active === true &&
    group.provider === setup.provider &&
    group.materialStoreRef === setup.materialStoreRef &&
    group.issuerAgentId === setup.issuerAgentId &&
    group.issuanceProfileRef === setup.issuanceProfileRef &&
    group.profileRevision === setup.profileRevision &&
    group.publication?.materialVersionId &&
    Date.parse(group.publication.validTo) > now
  );
}
export function materialConsumersSatisfied(summary, saved) {
  return (
    materialStoreSatisfied(summary, saved) &&
    isCompleted(selectedMaterialGroup(summary, saved)) &&
    !onlyInstalledBefore(summary, saved)
  );
}

// Host-local configuration only. Endpoint/CA values never enter session writes
// or job payloads. Credentials are deliberately absent; only sink paths appear.
function materialStoreEndpoint({ setup, address, mount }) {
  if (!materialProvider(setup.provider) || setupErrors(setup).length)
    return { ok: false, problems: setupErrors(setup) };
  const azure = setup.provider === 'azure-key-vault';
  let endpoint;
  try {
    endpoint = new URL(address);
  } catch {
    return {
      ok: false,
      problems: ['Enter the customer-local HTTPS material store address.'],
    };
  }
  if (
    endpoint.protocol !== 'https:' ||
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash ||
    endpoint.pathname !== '/'
  )
    return {
      ok: false,
      problems: [
        'Use an HTTPS origin without credentials, paths, query parameters or fragments.',
      ],
    };
  if (
    azure &&
    (Boolean(endpoint.port) ||
      !/^[a-z0-9-]+\.vault\.azure\.net$/.test(endpoint.hostname))
  )
    return {
      ok: false,
      problems: [
        'Use a public-cloud <name>.vault.azure.net Key Vault Secrets endpoint.',
      ],
    };
  if (!azure && !/^[A-Za-z0-9_-]+$/.test(mount))
    return {
      ok: false,
      problems: ['Use the KV v2 mount name, without a path.'],
    };
  return { ok: true, azure, origin: endpoint.origin };
}
export function materialConfigs({
  setup,
  address,
  mount = 'secret',
  ...input
}) {
  const store = materialStoreEndpoint({ setup, address, mount });
  if (!store.ok) return store;
  const { azure } = store;
  const configs = buildVaultConfigs({
    ...input,
    vaultAddress: store.origin,
    mount,
    provider: setup.provider,
    materialStoreRef: setup.materialStoreRef,
    issuanceProfileRef: setup.issuanceProfileRef,
    issuerProfileRevision: setup.profileRevision,
  });
  if (configs.ok && azure) {
    for (const role of ['issuer', 'consumer']) {
      const store = configs[role].materialStores[setup.materialStoreRef];
      delete store.mount;
      delete store.tokenFile;
      store.auth = { type: 'managed-identity' };
    }
  }
  return configs;
}

const WINDOWS_STATE_DIR = 'C:\\ProgramData\\TokenTimerAgent\\state';
export const WINDOWS_STORE_TOKEN_FILE = `${WINDOWS_STATE_DIR}\\material-store-token`;
export const WINDOWS_STORE_CONNECTOR = 'windows-material-store-only-v1';

/**
 * Settings to merge into a Windows consumer's config.json. The agent can only
 * act on this binding, and does nothing until a rollout is requested.
 */
export function windowsStoreConfig({
  setup,
  workspaceId,
  names,
  keyAlgorithm = 'ec',
  address,
  mount = 'secret',
  caFile = '',
  wireAgentId,
  binding,
}) {
  const store = materialStoreEndpoint({ setup, address, mount });
  if (!store.ok) return store;
  if (caFile && !/^[A-Za-z]:\\[^"<>|?*]+$/.test(caFile))
    return {
      ok: false,
      problems: ['The store CA file must be an absolute Windows path.'],
    };
  if (!names.length)
    return { ok: false, problems: ['The certificate names are missing.'] };
  const bindingId = binding.id;
  const config = {
    declaredTargetSelectors: [bindingId],
    execution: {
      enabled: true,
      dryRun: false,
      keysDir: `${WINDOWS_STATE_DIR}\\keys`,
    },
    policy: {
      allowedTargetSelectors: [bindingId],
      allowedPaths: [WINDOWS_STATE_DIR],
    },
    materialStores: {
      [setup.materialStoreRef]: {
        provider: setup.provider,
        address: store.origin,
        ...(store.azure
          ? { auth: { type: 'managed-identity' } }
          : {
              mount,
              ...(caFile ? { caFile } : {}),
              tokenFile: WINDOWS_STORE_TOKEN_FILE,
            }),
        groups: {
          [setup.groupId]: {
            workspaceId,
            prefix: `tokentimer/${workspaceId}/${setup.groupId}`,
            sans: names,
            keyAlgorithm,
          },
        },
      },
    },
    materialBindings: {
      [bindingId]: {
        workspaceId,
        groupId: setup.groupId,
        agentId: wireAgentId,
        materialStoreRef: setup.materialStoreRef,
        deploymentProfileRef: binding.deployment_profile_ref,
        profileRevision: binding.profile_revision,
        authorizationRevision: binding.authorization_revision,
        verificationPolicy: 'installed',
        connector: WINDOWS_STORE_CONNECTOR,
        serviceAccountSids: ['S-1-5-18'],
        target: {
          type: 'windows-cert-store',
          reference: bindingId,
          store: 'My',
        },
      },
    },
  };
  return { ok: true, config };
}
