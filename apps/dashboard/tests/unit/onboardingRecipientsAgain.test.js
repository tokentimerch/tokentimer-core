import { describe, expect, it } from 'vitest';
import {
  isStepSatisfied,
  planJourney,
} from '../../src/components/onboarding/journeyPlanner.js';
import { confirmRecipients } from '../../src/components/onboarding/groupAttachment.js';
import {
  clearGoal,
  progressForGoalChange,
} from '../../src/components/onboarding/sessionTransitions.js';
import {
  chooseDistribution,
  chooseInfrastructure,
  chooseIssuer,
  mergeCertops,
} from '../../src/components/onboarding/certopsScope.js';

// "Choose who gets alerted" is confirmed for one setup. Going through the
// guide again for another agent, platform, issuer or distribution must ask
// again, even when every certificate already carries a group.

const OPS = 'ops';
const SHOP = 'shop';

const agent = (id, over = {}) => ({
  id,
  platform: 'linux',
  livenessState: 'live',
  existedBeforeSession: true,
  declaredCapabilities: [],
  supportedOperations: [],
  commandProfiles: [],
  ...over,
});
const found = (certificateId, tokenId, agentId) => ({
  certificateId,
  tokenId,
  agentId,
  source: 'agent_filesystem',
});

// web-01 alerts "ops" and web-02 alerts "shop": the certificates each agent
// finds carry its own group. The workspace default group reaches someone.
function reality({ certificates = [], groups = {}, ...certops } = {}) {
  return {
    assets: { total: 0 },
    monitors: { items: [] },
    alerts: {
      smtpConfigured: true,
      contactGroups: { defaultHasRecipient: true },
    },
    references: { tokenGroups: groups },
    certops: {
      agents: { live: 2, items: [agent('web-01'), agent('web-02')] },
      certificates: { total: 2, observed: 2 },
      observedCertificates: { total: certificates.length, items: certificates },
      ...certops,
    },
  };
}
const FIRST = found('c1', 1, 'web-01');
const SECOND = found('c2', 2, 'web-02');
const firstReality = reality({ certificates: [FIRST], groups: { 1: [OPS] } });

const observe = 'certops_observe';
const recipients = (goal, progress, current) =>
  isStepSatisfied('recipients', { reality: current, progress, goal });

/** Every step before the recipients is done for the agent of this progress. */
const walked = (certops, agentId) => ({
  ...certops,
  configReviewed: true,
  chosenAgentConfirmed: agentId,
  executionAcknowledged: true,
});
const status = (progress, current) =>
  planJourney({
    intent: { goal: observe },
    progress,
    reality: current,
  }).steps.find(s => s.id === 'recipients').status;

const firstRun = confirmRecipients(observe, {
  certops: walked(
    chooseInfrastructure({}, 'observe', 'linux', 'web-01'),
    'web-01'
  ),
});
const secondRun = {
  ...firstRun,
  certops: walked(
    chooseInfrastructure(firstRun.certops, 'observe', 'linux', 'web-02'),
    'web-02'
  ),
};

describe('recipients step for a second agent', () => {
  it('is done for the agent it was confirmed on', () => {
    expect(status(firstRun, firstReality)).toBe('done');
  });

  it('asks again when the second agent uses other groups', () => {
    const current = reality({
      certificates: [SECOND],
      groups: { 2: [SHOP] },
    });
    expect(status(secondRun, current)).toBe('current');
    expect(status(confirmRecipients(observe, secondRun), current)).toBe('done');
  });

  it('asks again when that group was emptied in between', () => {
    // Its alerts go to the default group, which is not a confirmation. The
    // summary lists only groups that reach someone.
    const current = reality({ certificates: [SECOND], groups: { 2: [] } });
    expect(status(secondRun, current)).toBe('current');
    expect(status(confirmRecipients(observe, secondRun), current)).toBe(
      'current'
    );
  });

  it('asks again before the second agent found anything', () => {
    const current = reality();
    expect(recipients(observe, secondRun, current)).toBe(false);
    expect(
      recipients(observe, confirmRecipients(observe, secondRun), current)
    ).toBe(true);
  });

  it('asks for the final check again as well', () => {
    const current = reality({
      certificates: [SECOND],
      groups: { 2: [SHOP] },
    });
    const finished = { ...secondRun, verified: true };
    const again = confirmRecipients(observe, finished);
    const plan = planJourney({
      intent: { goal: observe },
      progress: again,
      reality: current,
    });
    expect(plan.steps.find(s => s.id === 'verify').status).toBe('current');
    expect(plan.complete).toBe(false);
  });

  it('reopens the first agent step when its group was emptied', () => {
    const current = reality({ certificates: [FIRST], groups: { 1: [] } });
    expect(status(firstRun, current)).toBe('current');
  });
});

describe('recipients step after another choice in the same goal', () => {
  const switched = (goal, before, certops) => {
    const progress = confirmRecipients(goal, { certops: before });
    const current = reality({ agents: { live: 0, items: [] } });
    expect(recipients(goal, progress, current)).toBe(true);
    return recipients(goal, { ...progress, certops }, current);
  };

  it.each(['windows', 'kubernetes'])('asks again on %s', platform => {
    const before = chooseInfrastructure({}, 'observe', 'linux');
    const after = chooseInfrastructure(before, 'observe', platform);
    expect(switched(observe, before, after)).toBe(false);
  });

  it('asks again for another Kubernetes cluster', () => {
    const before = {
      ...chooseInfrastructure({}, 'observe', 'kubernetes'),
      clusterId: 'prod-eu',
    };
    const after = mergeCertops(before, 'observe', { clusterId: 'prod-us' });
    expect(switched(observe, before, after)).toBe(false);
  });

  it('asks again for another Microsoft CA issuer', () => {
    const before = chooseIssuer(
      chooseInfrastructure({}, 'adcs', 'windows'),
      'adcs',
      'issuer-1'
    );
    const after = chooseIssuer(before, 'adcs', 'issuer-2');
    expect(switched('certops_adcs', before, after)).toBe(false);
  });

  it('asks again for another shared distribution', () => {
    const before = chooseDistribution(
      chooseInfrastructure({}, 'vault', 'linux'),
      'vault',
      'group-1'
    );
    const after = chooseDistribution(before, 'vault', 'group-2');
    expect(switched('certops_vault', before, after)).toBe(false);
  });

  it.each([
    ['names', 'shop.example.com', 'www.example.com'],
    ['dnsProvider', 'cloudflare', 'route53'],
    ['caEndpoint', 'https://ca-1.example.com', 'https://ca-2.example.com'],
  ])('asks again when the certificate order changes its %s', (key, a, b) => {
    const before = {
      ...chooseInfrastructure({}, 'automate', 'linux'),
      [key]: a,
    };
    const after = mergeCertops(before, 'automate', { [key]: b });
    expect(switched('certops_automate', before, after)).toBe(false);
  });
});

describe('recipients step when the goal is chosen again', () => {
  it('asks again after the goal was cleared', () => {
    const cleared = clearGoal({
      intent: { goal: observe },
      progress: firstRun,
    }).progress;
    const again = progressForGoalChange(cleared, observe);
    expect(recipients(observe, again, firstReality)).toBe(false);
  });

  it('asks again after another goal', () => {
    const other = progressForGoalChange(firstRun, 'certops_automate');
    const back = progressForGoalChange(other, observe);
    expect(recipients(observe, back, firstReality)).toBe(false);
  });
});

describe('recipients step of an unfinished journey', () => {
  it('stays done when the same agent finds more certificates', () => {
    const current = reality({
      certificates: [FIRST, found('c3', 3, 'web-01')],
      groups: { 1: [OPS], 3: [OPS] },
    });
    expect(status(firstRun, current)).toBe('done');
  });

  it('stays done when the same agent is chosen again', () => {
    const certops = chooseInfrastructure(
      firstRun.certops,
      'observe',
      'linux',
      'web-01'
    );
    expect(recipients(observe, { ...firstRun, certops }, firstReality)).toBe(
      true
    );
  });

  it('keeps a confirmation saved before the setup was stored', () => {
    const { recipientsConfirmedSetup: _none, ...older } = firstRun;
    expect(status(older, firstReality)).toBe('done');
  });
});
