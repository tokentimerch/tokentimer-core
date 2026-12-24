// Which guided setups have been verified end to end with every option tried.
// "Not fully tested" in the setup guide is a statement about this register,
// not about whether the underlying feature is qualified.
//
// A pick is labelled while any option it offers has not been run through the
// real guide, server and database. To label a pick, give its entry
// `entry(untested, hint)`. Keep what was not covered in `untested`.
// Keys are goal ids, plus "goal:infrastructure" for the CertOps cards.
// A goal row stays marked while any of its infrastructure cards is.

export const entry = (untested, hint = '') => ({
  verified: false,
  untested,
  hint,
});
const verified = untested => ({ verified: true, untested, hint: '' });

const OBSERVE_LINUX_UNTESTED = [
  'A non-WSL host',
  'Distributions other than Ubuntu 24.04',
];

const OBSERVE_KUBERNETES_UNTESTED = [
  'The published 0.18.0 chart and controller image (verified with a locally built image and the 0.17.3 chart)',
  'A real cluster',
  'ACME-issued and failing Certificates',
];

const OBSERVE_WINDOWS_UNTESTED = [
  'Windows Server 2019 and 2025',
  'Non-English display languages',
  'The 30-minute discovery interval',
];

const AUTOMATE_LINUX_UNTESTED = [
  'Cloudflare, Route 53 and Google Cloud DNS against real accounts (Azure DNS and RFC 2136 ran for real)',
  "Let's Encrypt or any production ACME CA",
  'Distributions other than Ubuntu 24.04',
  'The exact 3-minute moment of the notice that no agent took the request',
];

const AUTOMATE_WINDOWS_UNTESTED = [
  'The other four DNS providers',
  "Let's Encrypt",
  'A scheduler-driven renewal on Windows',
  'Windows Server 2019 and 2025',
];

const ADCS_UNTESTED = [
  'CA key change',
  'Response loss',
  'The 14-day approval expiry',
  'Windows Server 2019 and 2025',
  'Non-English display languages',
];

// Windows Store setups keep three kinds of evidence apart. Do not
// merge them: a native qualification is not a guided run, and a unit test is
// not a native run. Release record: .github/maintainers/certops/e2e-qualification.md.
export const WINDOWS_STORE_EVIDENCE = Object.freeze({
  // 1. The IIS-oriented guided path was run end to end in earlier releases.
  guidedPath:
    'The IIS-oriented Windows guides were run end to end before 0.21.0.',
  guidedStore:
    'The ACME and AD CS Windows Store guides were exercised with generic signed agents on Windows Server 2022, 2019 and 2025 AMD64. The 2019 and 2025 ACME continuations required manual certificate installation after repairing the lab chain.',
  // 2. Native product qualification of the four Windows Store capabilities.
  native: Object.freeze([
    'Passed on Windows Server 2022 AMD64 on 2026-12-09 for AD CS Store issuance and recovery, proof-only verification, ACME Store installation and IIS consumer renewal.',
    'ACME Store installation was executed on the qualification-profile package; the guided private lab also used the generic signed package.',
    'AD CS Store issuance and recovery, proof-only verification and ACME Store installation passed on Windows Server 2019 and 2025 AMD64 en-US. AD CS recovery combines native recovery after installation with a simulated interruption before the installed state. The exact interval after native acceptance was not observed.',
    'IIS consumer renewal on Windows Server 2019 and 2025 remains unexecuted. ARM64 and Linux Store runs remain unexecuted.',
  ]),
});

const WINDOWS_STORE_REMAINING = ['ARM64 and Linux Store runs are unexecuted'];

const ACME_STORE_REMAINING = [
  'ACME guided recovery without manual intervention on Windows Server 2019 and 2025',
  ...WINDOWS_STORE_REMAINING,
];

const ADCS_STORE_REMAINING = [
  'The exact AD CS recovery interval between native acceptance and the durable installed state on Windows Server 2019 and 2025',
  ...WINDOWS_STORE_REMAINING,
];

const WINDOWS_IIS_JOURNEY_UNTESTED = [
  'The IIS listener address in consent: unit and wizard tests only, not run end to end',
];

const VAULT_UNTESTED = [
  'Kubernetes auth through Vault Agent',
  'Vault namespaces',
  'Several consumers',
  'Renewal and rollback rollouts',
  'Apache or HAProxy as consumers',
  'Recovery after a failed install needs an agent build that includes the binding recovery fix',
  'The positive path of the reconcile script',
];

const VAULT_WINDOWS_STORE_UNTESTED = [
  'OpenBao through the guide (the installation itself passed with OpenBao on Windows Server 2022 and 2025)',
  'A new publication created from the guide for Windows (the guided run selected an existing one)',
  'Windows Server 2019 and non-English display languages',
  'A private key read by an account other than LocalSystem',
  'Azure Key Vault sign-in other than a system-assigned managed identity',
];

// Verified means the guided path was run end to end for what the picker row
// promises. Keep untested to what is still not covered.
export const GUIDED_SETUP_STATUS = {
  monitor_https: verified([]),
  track_asset: verified([]),
  import_file: verified(['JSON, xlsx and yaml imports run to completion']),
  import_integration: verified([
    'Real scans for AWS, Azure Key Vault, GCP, Vault and GitHub from the setup guide (call parity with the standalone import was proven)',
  ]),
  alerting: verified([
    'Delivery to a production SMTP server',
    'A webhook on a real receiver (loopback and private URLs are blocked unless WEBHOOK_ALLOW_PRIVATE_IPS is set)',
    'WhatsApp recipients',
  ]),
  certops_observe: verified([
    ...OBSERVE_LINUX_UNTESTED,
    ...OBSERVE_KUBERNETES_UNTESTED,
    ...OBSERVE_WINDOWS_UNTESTED,
  ]),
  'certops_observe:linux': verified(OBSERVE_LINUX_UNTESTED),
  'certops_observe:windows': verified(OBSERVE_WINDOWS_UNTESTED),
  'certops_observe:kubernetes': verified(OBSERVE_KUBERNETES_UNTESTED),
  certops_automate: verified([
    ...AUTOMATE_LINUX_UNTESTED,
    ...AUTOMATE_WINDOWS_UNTESTED,
    ...ACME_STORE_REMAINING,
    ...WINDOWS_IIS_JOURNEY_UNTESTED,
  ]),
  'certops_automate:linux': verified(AUTOMATE_LINUX_UNTESTED),
  // The IIS destination on Windows: its existing guided evidence.
  'certops_automate:windows': verified(AUTOMATE_WINDOWS_UNTESTED),
  'certops_automate:windows:store': verified(ACME_STORE_REMAINING),
  certops_adcs: verified([
    ...ADCS_UNTESTED,
    ...ADCS_STORE_REMAINING,
    ...WINDOWS_IIS_JOURNEY_UNTESTED,
  ]),
  // The IIS destination on Windows: its existing guided evidence.
  'certops_adcs:windows': verified(ADCS_UNTESTED),
  'certops_adcs:windows:store': verified(ADCS_STORE_REMAINING),
  certops_vault: verified(VAULT_UNTESTED),
  'certops_vault:linux': verified(VAULT_UNTESTED),
  // A destination of the sharing goal, chosen beside the Linux issuer.
  // Guided run on 2026-12-22: HashiCorp Vault and Azure Key Vault, one Linux
  // issuer, two Windows servers, published 0.23.0 agents.
  'certops_vault:windows-store': verified(VAULT_WINDOWS_STORE_UNTESTED),
};
// Windows picks have two destinations: the IIS path (the plain card key) and the
// Windows Certificate Store only path (the same key with ":store").
export const pickKey = (goalId, infrastructureId, destination) =>
  infrastructureId
    ? `${goalId}:${infrastructureId}${destination === 'store' ? ':store' : ''}`
    : goalId;

/**
 * Whether a platform card is marked. A Windows card is marked by its IIS entry
 * or by its Store-only entry, when the goal has one.
 */
export function pickMarked(goalId, infrastructureId) {
  if (isCandidatePick(pickKey(goalId, infrastructureId))) return true;
  const store = pickKey(goalId, infrastructureId, 'store');
  return Boolean(GUIDED_SETUP_STATUS[store]) && isCandidatePick(store);
}

/**
 * A pick is marked Not fully tested when its guided setup is not verified in
 * the register (or has no entry). Module and matrix flags only affect planning,
 * never the label.
 */
export function isCandidatePick(key) {
  return GUIDED_SETUP_STATUS[key]?.verified !== true;
}

/** Short extra context for a pick, or an empty string. */
export function pickHint(key) {
  return GUIDED_SETUP_STATUS[key]?.hint || '';
}

export const CANDIDATE_BADGE = 'Not fully tested';

export const CANDIDATE_NOTE =
  'Marked Not fully tested: the feature itself may be fully supported, but this guided setup has not been run end to end on every option yet.';

export const CANDIDATE_REPORT_LABEL = 'Report a problem';
export const CANDIDATE_REPORT_URL =
  'https://github.com/tokentimerch/tokentimer-core/issues';

// What the badge means, for the accessible description of each marked pick.
export const CANDIDATE_EXPLANATION =
  'Not fully tested: this guided setup has not been run end to end on every option yet. The feature itself may be fully supported.';

/**
 * For a goal row built from its platform cards: which platforms are the
 * untested ones, or an empty string when every card (or none) is marked.
 * `cards` are { id, label, status } as infrastructuresFor returns them.
 */
export function untestedPlatformsNote(goalId, cards) {
  const marked = (cards || []).filter(c => pickMarked(goalId, c.id));
  if (marked.length === 0 || marked.length === cards.length) return '';
  const names = marked.map(c => String(c.label).split(' ')[0]);
  return `${names.join(' and ')} not fully tested`;
}
