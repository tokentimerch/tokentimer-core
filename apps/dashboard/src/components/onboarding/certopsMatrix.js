// What CertOps combinations the wizard may offer. Only qualified paths are
// offered as normal choices; everything else is not listed, so the wizard
// never presents an unsupported combination.

export const OBJECTIVES = {
  observe: {
    label: 'Discover and observe existing certificates',
    description:
      'An agent finds certificates on a server and reports them. It never changes anything.',
  },
  automate: {
    label: 'Issue and renew certificates automatically',
    description:
      'The agent requests a certificate through ACME (DNS-01), installs it and renews it.',
  },
  adcs: {
    label: 'Issue certificates from my Microsoft CA (AD CS)',
    description:
      'A domain-joined Windows agent enrolls certificates from your private CA for the machine store or an IIS listener.',
  },
  vault: {
    label: 'Share one certificate across servers',
    description:
      'Publish through a customer-local material store and deploy to authorized agents.',
  },
};

// status: qualified | candidate. Anything unsupported is simply absent.
// The Not fully tested label comes from guidedSetupStatus.js only.
export const INFRASTRUCTURES = {
  linux: {
    label: 'Linux server',
    detail: 'systemd, Node.js 22 or 24, nginx / Apache / HAProxy',
    platform: 'linux',
    objectives: {
      observe: 'qualified',
      automate: 'qualified',
      vault: 'qualified',
    },
  },
  windows: {
    label: 'Windows Server',
    detail:
      'Server 2016 or later (build 14393+), PowerShell 5.1. The package check needs Server 2019 or later, 64-bit PowerShell and tar.exe.',
    // AD CS was qualified on Server 2019, 2022 and 2025; 2016 and earlier are
    // outside its qualified scope.
    goalBase: {
      adcs: 'Server 2019 or later (build 17763+), PowerShell 5.1',
    },
    // Appended per goal: IIS only matters once a certificate is deployed.
    goalDetail: {
      observe:
        'Discover certificates in the machine certificate store and HTTPS bindings. No IIS needed.',
      automate:
        'Install the certificate in the machine store and bind it to an HTTPS listener, typically an IIS site.',
      adcs: 'Use a domain-joined member server, not a domain controller. Install in the machine store, or bind to an existing IIS listener.',
    },
    platform: 'win32',
    objectives: {
      observe: 'qualified',
      automate: 'candidate',
      adcs: 'candidate',
    },
  },
  kubernetes: {
    label: 'Kubernetes with cert-manager',
    detail: 'Installed with Helm; reports the cert-manager certificates',
    platform: null,
    objectives: { observe: 'qualified' },
  },
};

export function infrastructuresFor(objective) {
  return Object.entries(INFRASTRUCTURES)
    .filter(([, infra]) => infra.objectives[objective])
    .map(([id, { goalDetail, goalBase, ...infra }]) => ({
      id,
      ...infra,
      detail: [goalBase?.[objective] || infra.detail, goalDetail?.[objective]]
        .filter(Boolean)
        .join('. '),
      status: infra.objectives[objective],
    }));
}

export function isSupported(objective, infrastructure) {
  return Boolean(INFRASTRUCTURES[infrastructure]?.objectives[objective]);
}

// Operations that only exist once execution is switched on in the agent.
const EXECUTION_OPERATIONS = ['issue', 'renew', 'deploy', 'reload', 'revoke'];

/** Name of the Windows ACME client profile the job and the policy share. */
export const WINDOWS_ACME_PROFILE = 'acme-windows';

/**
 * Where a Windows certificate goes. `store` puts it in the machine store only,
 * through the native Windows Store path, with no IIS site, binding or consumer.
 * `iis` is the IIS-oriented path: the certificate is also bound to an existing
 * HTTPS listener, which needs the IIS binding capability. The default is `iis`
 * because it is the path existing Windows setups already follow; choosing the
 * store-only path is an explicit operator decision.
 */
export const WINDOWS_DESTINATIONS = {
  store: {
    label: 'Windows Certificate Store only',
    description:
      'The certificate and its key are installed in the machine certificate store (LocalMachine\\My). No IIS site or HTTPS binding is needed, and automatic renewal stays off until you turn it on.',
  },
  iis: {
    label: 'Windows Store with an IIS HTTPS binding',
    description:
      'The certificate is installed in the machine store and bound to the IIS HTTPS listener you select here. Any other IIS binding updates only after you opt it in from the certificate details. Choose this only if an IIS site should receive the certificate.',
  },
};

/**
 * Where a shared certificate is installed. The issuing agent always runs on
 * Linux, so this is the consumer's platform, not the setup's infrastructure.
 */
export const SHARED_DESTINATIONS = {
  linux: {
    label: 'Linux server',
    detail:
      'Certificate files on the server. systemd, Node.js 22 or 24; web server only for service activation',
  },
  'windows-store': {
    label: 'Windows Server',
    detail:
      'Machine certificate store (LocalMachine\\My). No IIS site is needed, and IIS bindings are not changed.',
    capability: 'certops.windows_material_store',
  },
};

/** The saved destination of a shared certificate. Older sessions mean Linux. */
export function sharedDestinationFor(saved) {
  return Object.hasOwn(SHARED_DESTINATIONS, saved?.materialDestination || '')
    ? saved.materialDestination
    : 'linux';
}

/** The destination a Windows setup uses. Missing or unknown values mean IIS. */
export function windowsDestinationFor(saved) {
  return saved?.windowsDestination === 'store' ? 'store' : 'iis';
}

/**
 * The command profile an agent must have declared at registration to claim
 * this goal's issuance orders, or null when none is needed. Profiles are only
 * reported at registration, so a missing one means a different agent setup.
 */
export function commandProfileFor(objective, infrastructure) {
  if (objective !== 'automate' && objective !== 'vault') return null;
  if (infrastructure === 'windows') {
    return objective === 'automate' ? WINDOWS_ACME_PROFILE : null;
  }
  return 'certbot';
}

/**
 * The agent a guide step sends its jobs to, among the agents on the platform
 * this setup runs on (an agent of another platform is never "the agent" for
 * it), among the agents the guide may use (see candidateAgents). One that
 * serves the setup comes first; with several agents (for example an issuer
 * and a Vault consumer) the newest is not necessarily the one that can place
 * orders, so a live agent with the goal's command profile follows.
 */
export function pickGoalAgent(
  items,
  objective,
  infrastructure,
  chosenId,
  destination = 'iis'
) {
  const list = candidateAgents(items, chosenId).filter(a =>
    agentOnPlatform(a, infrastructure)
  );
  const served = list.find(a =>
    agentServesSetup(a, objective, infrastructure, destination)
  );
  if (served) return served;
  const profile = commandProfileFor(objective, infrastructure);
  if (profile) {
    const has = a => (a.commandProfiles || []).includes(profile);
    const match =
      list.find(a => a.livenessState === 'live' && has(a)) || list.find(has);
    if (match) return match;
  }
  return list.find(a => a.livenessState === 'live') || list[0];
}

/**
 * Certificates an agent or the Kubernetes controller of this setup can have
 * reported. The summary counts every observed certificate in the workspace,
 * website monitors included, so a certificate only counts as reported once
 * there is a live agent (or a reporting controller) to have sent it.
 */
export function reportedCertificates(
  certops,
  { infrastructure, clusterId, agentId } = {}
) {
  const observed =
    certops?.certificates?.observed ?? certops?.certificates?.total ?? 0;
  if (!(observed > 0)) return 0;
  if (infrastructure === 'kubernetes') {
    const clusters = certops?.controllers?.clusters || [];
    return clusters.some(c => !clusterId || c.clusterId === clusterId)
      ? observed
      : 0;
  }
  // Only a live agent of this setup counts: not one that runs somewhere else,
  // nor one this guide did not install and the operator did not choose.
  return (scopeAgents(certops?.agents, infrastructure, agentId)?.live || 0) > 0
    ? observed
    : 0;
}

/** The system a pick runs on when the operator has not chosen one yet. */
export function effectiveInfrastructure(objective, infrastructure) {
  return infrastructure || (objective === 'adcs' ? 'windows' : 'linux');
}

/**
 * The workspace agent summary as one pick sees it: only agents on the pick's
 * system that the guide may use (see candidateAgents), with the live count and
 * execution flag recomputed from them. The Kubernetes controller is not an
 * agent, so that pick sees none. A summary without the agent list cannot be
 * narrowed and is returned as it is.
 */
export function scopeAgents(agents, infrastructure, chosenId) {
  if (!agents || !Array.isArray(agents.items)) return agents;
  const items = candidateAgents(agents.items, chosenId).filter(a =>
    agentOnPlatform(a, infrastructure)
  );
  const live = items.filter(a => a.livenessState === 'live');
  return {
    ...agents,
    items,
    total: items.length,
    live: live.length,
    executionEnabled: live.some(a =>
      (a.supportedOperations || []).some(op =>
        EXECUTION_OPERATIONS.includes(op)
      )
    ),
  };
}

/**
 * An agent that was already in the workspace when this guide session started.
 * Summaries from an API that does not say so are read as new, as before.
 */
export function agentExistedBefore(agent) {
  return agent?.existedBeforeSession === true;
}

/**
 * The agents a guide may use. Reusing an existing agent is the operator's
 * explicit choice (`chosenId`, from "My agent is already set up"): with one,
 * that agent is the only candidate. Without it the guide provisions a new
 * agent, so only agents enrolled during this session count and an agent that
 * was already in the workspace is never picked up on its own.
 */
export function candidateAgents(items, chosenId) {
  const list = items || [];
  if (chosenId) return list.filter(a => a.id === chosenId);
  return list.filter(a => !agentExistedBefore(a));
}

/**
 * Capabilities an agent must declare for this combination. The store-only
 * destination needs the native store capability of its issuer, not the IIS
 * binding; the IIS destination keeps the capabilities it always needed.
 */
export function requiredCapabilities(
  objective,
  infrastructure,
  destination = 'iis'
) {
  if (objective === 'observe') return [];
  const store = destination === 'store' && infrastructure === 'windows';
  if (objective === 'automate') {
    if (infrastructure !== 'windows') return [];
    return store
      ? ['windows-store-only-acme-v1', 'evidence-claim-binding-v1']
      : ['windows-cert-store-v1', 'iis-binding-v1'];
  }
  if (objective === 'adcs') {
    return store
      ? [
          'windows-store-only-adcs-v1',
          'adcs-enroll-v1',
          'evidence-claim-binding-v1',
        ]
      : ['windows-cert-store-v1', 'iis-binding-v1', 'adcs-enroll-v1'];
  }
  if (objective === 'vault') {
    // This is the issuer step, before the operator selects a material provider.
    // The store and consumer steps check the selected provider and each role.
    return ['certificate-publication-v1'];
  }
  return [];
}

/**
 * Compares what the agent declared with what the goal needs. Returns the
 * missing capabilities so the wizard can say exactly what is wrong.
 */
export function capabilityGap(
  objective,
  infrastructure,
  declared = [],
  destination = 'iis'
) {
  const have = new Set(declared);
  return requiredCapabilities(objective, infrastructure, destination).filter(
    c => !have.has(c)
  );
}

/**
 * The workspace agent counts as seen by one chosen agent: execution is
 * "enabled" when that agent can run jobs, not when any other agent can (a
 * Linux agent set up earlier must not switch on a Windows setup's stage).
 * Summaries whose agent rows carry no operation list keep the workspace flag.
 */
export function agentsFor(agents, agent) {
  if (!agents) return agents;
  if (!agent) return { ...agents, live: 0, executionEnabled: false };
  const ops = agent.supportedOperations;
  return {
    ...agents,
    // The chosen agent is the only one this step is about.
    live: agent.livenessState === 'live' ? 1 : 0,
    executionEnabled: Array.isArray(ops)
      ? ops.some(op => EXECUTION_OPERATIONS.includes(op))
      : agents.executionEnabled === true,
  };
}

/**
 * Whether a goal needs anything from an agent beyond checking in. Observe
 * goals do not, so a live agent in the count is enough for them.
 */
export function needsAgentFacts(objective, infrastructure, destination) {
  return (
    Boolean(commandProfileFor(objective, infrastructure)) ||
    requiredCapabilities(objective, infrastructure, destination).length > 0
  );
}

/**
 * Whether an agent runs on the system this setup targets: its reported
 * platform must be exactly the pick's. The Kubernetes controller is not an
 * agent, and an agent that never reported a platform cannot be vouched for.
 */
export function agentOnPlatform(agent, infrastructure) {
  const platform = INFRASTRUCTURES[infrastructure]?.platform;
  return Boolean(platform) && agent?.platform === platform;
}

const PLATFORM_LABELS = { win32: 'Windows', linux: 'Linux', darwin: 'macOS' };

/** Display name of an agent platform ("Windows", "Linux"). */
export function platformLabel(platform) {
  return PLATFORM_LABELS[platform] || platform || 'Unknown platform';
}

/**
 * Why an agent cannot serve this setup, or null when it fits: the exact
 * system, the command profile and every capability the goal needs. Liveness
 * is not part of fitting (an offline agent still fits).
 */
export function agentMismatch(
  agent,
  objective,
  infrastructure,
  destination = 'iis'
) {
  if (!agent) return 'No agent';
  const platform = INFRASTRUCTURES[infrastructure]?.platform;
  if (!platform) return 'This setup does not use an agent';
  if (!agent.platform) return 'Platform not reported yet';
  if (agent.platform !== platform) {
    return `${platformLabel(agent.platform)} agent, this setup needs ${platformLabel(platform)}`;
  }
  const profile = commandProfileFor(objective, infrastructure);
  if (profile && !(agent.commandProfiles || []).includes(profile)) {
    return `Missing command profile: ${profile}`;
  }
  const gap = capabilityGap(
    objective,
    infrastructure,
    agent.declaredCapabilities,
    destination
  );
  if (gap.length) {
    return `Missing ${gap.length === 1 ? 'capability' : 'capabilities'}: ${gap.join(', ')}`;
  }
  return null;
}

/** Whether an agent row fits this setup, whether or not it is checking in. */
export function agentFitsSetup(
  agent,
  objective,
  infrastructure,
  destination = 'iis'
) {
  return agentMismatch(agent, objective, infrastructure, destination) === null;
}

/** Whether a pick runs on an agent at all (Kubernetes uses a controller). */
export function usesAgent(infrastructure) {
  return Boolean(INFRASTRUCTURES[infrastructure]?.platform);
}

/**
 * Whether one agent row can serve this setup: checking in, and fitting it.
 * The planner, the poll loop and the status card all use this one rule so
 * they cannot disagree. Other agents of the workspace never block it.
 */
export function agentServesSetup(
  agent,
  objective,
  infrastructure,
  destination = 'iis'
) {
  return (
    Boolean(agent) &&
    agent.livenessState === 'live' &&
    agentFitsSetup(agent, objective, infrastructure, destination)
  );
}

/**
 * Whether the workspace has an agent for this setup: one live agent that
 * serves it among the agents the guide may use (see candidateAgents). A
 * summary without the agent list can only say how many are live, which
 * settles goals that ask nothing of the agent.
 */
export function setupAgentReady(
  agents,
  objective,
  infrastructure,
  chosenId,
  destination = 'iis'
) {
  if ((agents?.live || 0) === 0) return false;
  if (!Array.isArray(agents.items)) {
    return !needsAgentFacts(objective, infrastructure, destination);
  }
  return candidateAgents(agents.items, chosenId).some(a =>
    agentServesSetup(a, objective, infrastructure, destination)
  );
}

/**
 * The agent the status card describes: one that serves the setup, else a live
 * one on the right system (so its gap is what gets explained), else any,
 * always among the agents the guide may use. Agents of another system are
 * never returned.
 */
export function pickSetupAgent(
  items,
  objective,
  infrastructure,
  chosenId,
  destination = 'iis'
) {
  const onPlatform = candidateAgents(items, chosenId).filter(a =>
    agentOnPlatform(a, infrastructure)
  );
  return (
    onPlatform.find(a =>
      agentServesSetup(a, objective, infrastructure, destination)
    ) ||
    onPlatform.find(a => a.livenessState === 'live') ||
    onPlatform[0]
  );
}
