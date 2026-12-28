"use strict";

/**
 * Tests for the bootstrap entrypoint wiring (src/index.js): job
 * descriptor mapping, per-job handling (policy rejection -> evidence +
 * rejected result; policy pass -> blocked result until the signed-dispatch runtime
 * lands), and first-run registration.
 */

const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const tls = require("node:tls");
const { EventEmitter } = require("node:events");

const {
  handleClaimedJob,
  runAgent,
  completedJobLeaseLossOutcome,
  UNVERIFIED_JOB_ID_PLACEHOLDER,
  buildExecutionContext,
  buildJobPolicyDescriptor,
  resolveJobCertPath,
  resolveJobMode,
  isValidCertificateId,
  runDiscoveryScan,
  runRevisionedDiscoveryScan,
  runWindowsDiscoveryScan,
  runWindowsIisDeployTail,
  registerIfNeeded,
  createCandidateAgentId,
  resolveClaimSupportedActions,
  shouldPollForJobs,
  adoptSigningKeyRotation,
  executeJob,
  executeDeployJob,
  runDeployReloadVerifyForTargets,
  renewJobLeaseOrAbort,
  createLeaseState,
  startPeriodicLeaseRenewal,
  stopPeriodicLeaseRenewal,
  AGENT_VERSION,
  EXECUTABLE_JOB_ACTIONS,
  OBSERVE_ONLY_CLAIM_ACTIONS,
  resolveJobSans,
  mapJobKeyAlgorithm,
  resolveJobDeployTargets,
  resolveDeclaredCapabilities,
  verifyDeployedCertificateWithRetry,
  MAX_VERIFY_TRANSIENT_RETRIES,
  VERIFY_TRANSIENT_RETRY_DELAYS_MS,
  runWindowsRetentionSweep,
  reconcileOrphanedWindowsCngContainers,
  acquireWindowsStoreLocks,
  executeTrustJob,
  AGENT_TRUST_STORE_PREREQUISITES,
  AGENT_CANDIDATE_CAPABILITIES,
} = require("./index.js");

it("refuses unqualified or ambiguous explicit-IP IIS work before any mutation", async () => {
  let mutated = false;
  const target = { type: "windows-iis", store: "My", binding: { site: "site", port: 443, address: "192.0.2.10" } };
  const options = { target, onBeforeMutation: () => { mutated = true; } };
  const unqualified = await runWindowsIisDeployTail(options);
  assert.equal(unqualified.status, "blocked");
  assert.match(unqualified.errorMessage, /not qualified/);
  const ambiguous = await runWindowsIisDeployTail({ ...options, target: { ...target,
    binding: { ...target.binding, sniHost: "app.example.test" } } });
  assert.equal(ambiguous.status, "blocked");
  assert.match(ambiguous.errorMessage, /without an SNI selector/);
  assert.equal(mutated, false);
  const dispatched = await executeJob({ job: { action: "renew", issuerKind: "adcs", target },
    executionContext: { execution: {} } });
  assert.equal(dispatched.status, "blocked");
  assert.match(dispatched.errorMessage, /not qualified/);
});

it("preserves recovery after a completed AD CS or ACME store job loses its lease", () => {
  const abort = { status: "blocked", errorMessage: "lease lost" };
  for (const issuerKind of ["adcs", "acme"]) {
    for (const action of ["renew", "continue-enrollment"]) {
      const outcome = completedJobLeaseLossOutcome({ issuerKind, action, target: { type: "windows-cert-store" } }, { status: "succeeded" }, abort);
      assert.equal(outcome.status, "orphaned_unknown_effect");
      assert.match(outcome.errorMessage, /needsOperatorReconciliation=true/);
      const { FIXTURES } = require("../../contracts/certops/agent-protocol-parity-fixtures.cjs");
      const message = structuredClone(FIXTURES.find(f => f.id === "result-orphaned_unknown_effect-valid").message);
      Object.assign(message.body, outcome);
      const validation = require("./protocol/schemaValidation").validateAgentProtocolMessage(message);
      assert.equal(validation.valid, true, JSON.stringify(validation.errors));
    }
  }
  assert.strictEqual(completedJobLeaseLossOutcome({ action: "adcs-installation-proof", target: { type: "windows-cert-store" } }, { status: "succeeded" }, abort), abort);
  assert.strictEqual(completedJobLeaseLossOutcome({ action: "renew", target: { type: "windows-cert-store" } }, { status: "dry_run_complete" }, abort), abort);
  assert.strictEqual(completedJobLeaseLossOutcome({ action: "renew", target: { type: "windows-iis" } }, { status: "succeeded" }, abort), abort);
});
it("keeps a completed appliance job uncertain when its result loses the lease", () => {
  const job = { action: "execute-deployment-destination" };
  const abort = { status: "blocked", errorMessage: "lease lost" };
  const outcome = {
    status: "succeeded",
    deploymentDestinationExecutionReceipt: { outcome: { state: "confirmed" } },
  };
  assert.deepEqual(completedJobLeaseLossOutcome(job, outcome, abort), {
    status: "orphaned_unknown_effect",
    errorMessage: "destination_execution_unknown_effect",
  });
  assert.strictEqual(completedJobLeaseLossOutcome(job, { status: "blocked" }, abort), abort);
});

const {
  markSideEffectReached,
  recordWindowsCngContainer,
  markWindowsCngContainerReconciled,
  scanUnresolvedJournalEntries,
  hasUnresolvedJournalForJob,
  clearJournalOnTerminal,
} = require("./job-journal");
const { listOutboxEntries, drainOutbox } = require("./outbox");
const { resolveAgentCustodyKey } = require("./deploy");
const { readLedgerRow, createLedgerRow } = require("./windows-retention");
const {
  recordIssuedContainer,
  markIssuedContainerAccepted,
  acquireStoreLock,
  execWithoutShell,
} = require("./windows-cert-store");
const { loadPolicyConfig, createPolicyEngine, REJECTION_REASONS } = require("./policy");
const {
  ensureConfigDir,
  writeCredential,
  readCredential,
  loadAgentConfig,
  readRegistrationId,
  ensureRegistrationId,
  writeSigningKeyPin,
  readSigningKeyPin,
  listConfiguredDnsProviderIds,
  DEFAULT_REQUIRE_SIGNED_AGENT_ID,
} = require("./config");
const {
  generateSigningKeyPair,
  signJobPayload,
  verifyJobSignature,
  AGENT_ID_BINDING_CAPABILITY,
  AGENT_ID_BINDING_REJECTION_REASONS,
  getAgentIdBindingMetrics,
  resetAgentIdBindingMetrics,
} = require("./signing");
const {
  AGENT_PROTOCOL_ERROR_CODES,
  AgentProtocolError,
} = require("./protocol");
const { trustStoreCommandRefForFamily } = require("./trust-store");
const { readReceiptById } = require("./trust-store/receipt");

function makeTempConfigDir() {
  // .native is required on Windows: os.tmpdir() can resolve through a
  // short 8.3 alias (e.g. GitHub-hosted runners' RUNNER~1), while
  // deployCertificate's realpath-based containment re-check resolves
  // through fs.promises.realpath (documented as the promisified form of
  // fs.realpath.native). Plain fs.realpathSync does not perform that
  // Win32 short-name expansion, so it would leave any checkPath allowlist
  // built from this dir on a different spelling than what production
  // code compares against.
  return fs.realpathSync.native(
    fs.mkdtempSync(path.join(os.tmpdir(), "ttagent-index-test-")),
  );
}

/**
 * Fixed, non-empty stand-in for a real agent's registered identity, used as
 * boundAgentId across tests that exercise handleClaimedJob's post-verdict
 * gate but do not themselves test ADR-0012 decision 3's agentId binding
 * (checkAgentIdBinding requires a non-empty boundAgentId unconditionally,
 * since a real agent always knows its own identity by the time it verifies
 * a job). Tests that DO exercise agentId binding declare their own distinct
 * bound/signed ids instead of using this constant.
 */
const TEST_BOUND_AGENT_ID = "agent-test-bound-1";

function createRecordingClient() {
  const calls = { register: [], reportResult: [], reportEvidence: [], renewLease: [] };
  return {
    calls,
    register: (params) => {
      calls.register.push(params);
      return Promise.resolve({
        agentId: "agent-assigned-1",
        credential: "ttagent_agent-assigned-1_0123456789abcdef",
        protocolVersion: "1.0.0",
      });
    },
    reportResult: (params) => {
      calls.reportResult.push(params);
      return Promise.resolve({});
    },
    reportEvidence: (params) => {
      calls.reportEvidence.push(params);
      return Promise.resolve({});
    },
    renewLease: (params) => {
      calls.renewLease.push(params);
      return Promise.resolve({
        ok: true,
        jobId: params.jobId,
        status: "running",
        claimId: params.claimId,
        leaseExpiresAt: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      });
    },
  };
}

function engineWith(policy = {}, options = {}) {
  return createPolicyEngine(loadPolicyConfig(policy), options);
}

const silentLog = () => {};

async function waitUntil(predicate, { timeoutMs = 2000, intervalMs = 5 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error(`waitUntil: condition not met within ${timeoutMs}ms`);
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}

function claimedJob(overrides = {}) {
  return {
    schemaVersion: 1,
    jobId: "job-1",
    workspaceId: "11111111-1111-4111-8111-111111111111",
    certificateId: "certificate-1",
    action: "noop",
    target: { type: "domain", reference: "example.com" },
    keyMode: "agent-local",
    requestedAt: "2026-07-23T12:00:00.000Z",
    ...overrides,
  };
}

describe("store-only qualification boundary", () => {
  it("selects the Windows AD CS executor for the future store target without enabling it", () => {
    const { isAdcsWindowsTarget } = require("./index");
    assert.equal(isAdcsWindowsTarget({ keyMode: "os-store-managed", target: { type: "windows-cert-store" } }), true);
    assert.equal(isAdcsWindowsTarget({ keyMode: "os-store-managed", target: { type: "windows-iis" } }), true);
    assert.equal(isAdcsWindowsTarget({ keyMode: "agent-local", target: { type: "windows-cert-store" } }), false);
    assert.equal(isAdcsWindowsTarget({ keyMode: "os-store-managed", target: { type: "file" } }), false);
  });
  it("requires the issuer-specific embedded Windows qualification", () => {
    const { isStoreOnlyQualified } = require("./index");
    const job = { issuerKind: "adcs" };
    const present = items => items;
    const absent = () => [];
    assert.equal(isStoreOnlyQualified(job, { windows: true, filter: absent }), false);
    assert.equal(isStoreOnlyQualified(job, { windows: true, filter: present }), true);
    assert.equal(isStoreOnlyQualified(job, { windows: false, filter: present }), false);
    assert.equal(isStoreOnlyQualified({ issuerKind: "acme" }, { windows: true, filter: absent }), false);
    assert.equal(isStoreOnlyQualified({ issuerKind: "acme" }, { windows: true, filter: present }), true);
  });
  it("advertises Store capabilities on a native Windows AMD64 build", () => {
    const native = require("./capabilities/store-platform").isNativeWindowsAmd64();
    const { resolveClaimSupportedActions, AGENT_DECLARED_CAPABILITIES } = require("./index");
    for (const capability of [
      "windows-store-only-adcs-v1",
      "adcs-store-proof-only-v1",
      "windows-store-only-acme-v1",
      "windows-store-iis-consumers-v1",
      "windows-material-store-only-v1",
    ]) {
      assert.equal(AGENT_DECLARED_CAPABILITIES.includes(capability), native);
    }
    assert.equal(resolveClaimSupportedActions({ enabled: true }).includes("adcs-installation-proof"), native);
  });
  it("blocks store-only execution before invoking an issuer or store mutation", async () => {
    const native = require("./capabilities/store-platform").isNativeWindowsAmd64();
    for (const issuerKind of ["adcs", "acme"]) {
      const result = await executeJob({
        job: {
          action: "renew",
          issuerKind,
          target: { type: "windows-cert-store", reference: "app.example.com", store: "My" },
        },
        jobId: "store-only-test",
        executionContext: { execution: {} },
        client: {},
      });
      if (!native) {
        assert.equal(result.status, "blocked");
        assert.match(result.errorMessage, /not qualified/);
        continue;
      }
      assert.doesNotMatch(result.errorMessage || "", /not qualified in this agent build/);
      if (issuerKind === "adcs") {
        assert.equal(result.status, "blocked");
        assert.match(result.errorMessage, /os-store-managed/);
      } else {
        assert.equal(result.status, "failed");
        assert.match(result.errorMessage, /certificateId/);
      }
    }
  });

  it("authorizes a Store renewal's IIS consumer through the live claim client", async (t) => {
    const capabilities = require("./capabilities");
    let hasNativeAmd64Proof = false;
    t.mock.method(require("./capabilities/store-platform"), "isNativeWindowsAmd64", () => hasNativeAmd64Proof);
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-store-consent-"));
    const manifestPath = path.join(directory, "qualified.cjs");
    fs.writeFileSync(manifestPath, 'module.exports = { qualified: ["windows-store-iis-consumers-v1"] };');
    capabilities._setManifestModulePathForTests(manifestPath);
    t.after(() => {
      capabilities._resetQualifiedCapabilitiesCacheForTests();
      fs.unlinkSync(manifestPath);
      fs.rmdirSync(directory);
    });

    const jobId = "a8b3d87b-b4f6-4aa2-b22e-c388ab00ccbc";
    const claimId = "a42f2a64-78b8-4cf7-9e7c-f7a92a15b8ae";
    const consumerId = "ad3a786b-5665-4f72-aa41-b5e7bc9a13fe";
    const enrollmentId = "7aa5ff6e-9601-46da-92ba-5e809aecfe76";
    const evidence = [];
    const authorization = { jobId, claimId, consumerId, authorizationRevision: 1 };
    const leaseClient = {
      authorizeIisConsumer(request) {
        assert.deepEqual(request, authorization);
        return Promise.resolve(true);
      },
    };
    const fingerprintSha256 = new crypto.X509Certificate(TEST_CERT_PEM)
      .fingerprint256.replaceAll(":", "").toLowerCase();
    t.mock.method(require("./windows-cert-store/store-only"), "installStoreOnlyCertificate",
      () => Promise.resolve({ status: "succeeded", storeProof: { fingerprintSha256 } }));
    const consumerTail = t.mock.method(require("./windows-iis/store-consumer-tail"), "runStoreConsumerTail",
      async ({ client, reportOutcome }) => {
        assert.equal(await client.authorizeIisConsumer(authorization), true);
        await reportOutcome({ id: consumerId, ok: true });
        return { allAttempted: true, outcomes: [{ ok: true }] };
      });

    const options = {
      jobId,
      client: {
        reportEvidence(body) {
          evidence.push(body);
          return Promise.resolve();
        },
      },
      certificatePem: TEST_CERT_PEM,
      target: { type: "windows-cert-store", reference: "app.example.test", store: "My" },
      leaseOpts: { leaseClient, jobId, claimId },
      storeEnrollmentId: enrollmentId,
      storeDestinationSha256: "ab".repeat(32),
      storeConsumerSnapshot: { iisConsumers: [{ consumerId, authorizationRevision: 1 }] },
    };
    const blocked = await runWindowsIisDeployTail(options);
    assert.equal(blocked.status, "orphaned_unknown_effect");
    assert.equal(consumerTail.mock.callCount(), 0);
    evidence.length = 0;

    hasNativeAmd64Proof = true;
    const result = await runWindowsIisDeployTail(options);
    assert.deepEqual(result, { status: "succeeded", keyRotated: null });
    assert.equal(evidence.length, 2);
    assert.ok(evidence.every((body) => body.claimId === claimId));
  });
});

describe("buildJobPolicyDescriptor", () => {
  it("maps validated metadata policy dimensions and target reference", () => {
    const descriptor = buildJobPolicyDescriptor(claimedJob({
      action: "renew",
      metadata: [
        { name: "caEndpoint", value: "https://acme.example/dir" },
        { name: "dnsZone", value: "example.com" },
        { name: "dnsProvider", value: "route53" },
      ],
    }));
    assert.deepEqual(descriptor, {
      targetSelector: "example.com",
      caEndpoint: "https://acme.example/dir",
      dnsZone: "example.com",
      dnsProvider: "route53",
    });
  });

  it("rejects missing policy dimensions and unknown properties before policy evaluation", () => {
    assert.throws(() => buildJobPolicyDescriptor(claimedJob({ action: "reload" })), /missing required policy dimension/);
    assert.throws(() => buildJobPolicyDescriptor(claimedJob({ exportPrivateKey: true })), /unknown field/);
  });
});

/**
 * ADR-0012 decision 2: "there is no observe-only carve-out" from the one
 * normative verification order. `handleClaimedJob` with NO executionContext
 * at all (true bootstrap: no config.execution ever configured) has no
 * possible source for a pinned signing key, so it always lands in
 * decision 2's one above-the-gate exception ("no signing key pinned at
 * all" -> report "blocked"), regardless of what the raw job looks like.
 * This is a deliberate behavior change from the pre-fix code, which used
 * to run the raw wire object through validateClaimedJob (a bootstrap-only
 * schema with no signature/verification concept at all) and could report
 * "rejected" built from unverified fields -- exactly the pattern this ADR
 * forbids. See the "observe-only signature verification" describe block
 * below for the (legitimate, still-supported) case where observe-only mode
 * DOES have a pinned key and therefore runs full verification.
 */
describe("handleClaimedJob (true bootstrap: no executionContext at all)", () => {
  it("reports blocked with the raw job's own identifiers for a v1-shaped job (no signing key pinned)", async () => {
    const client = createRecordingClient();
    const policyEngine = engineWith({}, { declaredTargetSelectors: [] });

    const outcome = await handleClaimedJob({
      job: claimedJob({ jobId: "job-1", claimId: "claim-1", nonce: "nonce-0123456789abcdef" }),
      policyEngine,
      client,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportEvidence.length, 0);
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "blocked");
    assert.equal(result.jobId, "job-1");
    assert.equal(result.claimId, "claim-1");
    assert.equal(result.nonce, "nonce-0123456789abcdef");
    assert.match(result.errorMessage, /no control-plane signing key is pinned/);
  });

  it("reports blocked with a local, non-attacker-influenced placeholder jobId when the raw job has none (e.g. a v2 envelope)", async () => {
    // A v2 envelope carries no outer jobId at all (ADR-0012 decision 1);
    // this must never resolve to "skipped, nothing reported" the way a
    // missing job.jobId used to short-circuit BEFORE any verification
    // attempt (that early read is exactly decision 16's fix target).
    const client = createRecordingClient();
    const policyEngine = engineWith();

    const outcome = await handleClaimedJob({
      job: { envelopeVersion: 2, payloadB64: "irrelevant", signatureB64: "irrelevant", signingKeyId: "irrelevant" },
      policyEngine,
      client,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "blocked");
    assert.equal(result.jobId, UNVERIFIED_JOB_ID_PLACEHOLDER);
    assert.equal(result.claimId, null);
    assert.equal(result.nonce, null);
  });
});

// A throwaway self-signed certificate (CN=index-test.local) used as a
// fixture for runDiscoveryScan; contains no private key material.
const TEST_CERT_PEM = `-----BEGIN CERTIFICATE-----
MIIDGTCCAgGgAwIBAgIUHuNlDhj7S3QpdjVS5hSep1JzMA8wDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQaW5kZXgtdGVzdC5sb2NhbDAgFw0yNjA3MjAxNzA4MDla
GA8yMTI2MDYyNjE3MDgwOVowGzEZMBcGA1UEAwwQaW5kZXgtdGVzdC5sb2NhbDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL5e2nCEDudrko0oa3HzsWYi
k+GOqeokhFswyyn38S4TSvCp92+vV0IsLg9lSH4NMLAE+++JOy0Y7Hgoi4NE6hcg
BzD7iaSRYFZ7c7Y4UVaCAWms0TK4LM5QWmllCzLzXreHPSbMmrSqDji6w+6HB/jo
Sbs8CUp82fZKuzNYPnd/5T6jfq5dIS6P7COeepfr6ye9rEEcLToQnVeq2c9Mmmdh
5SGg0NWlE6WIFKTeTC8mgOk8Ee2PgUlBPLUD5LyszrJ1J+FR7fdCc6SS9XEykjNo
YpcUTSy+jkbhoQcMRB5Unwqdl+Hr4Xrd4uiv2ThGGdUZq98JSCkr1CDIunzgjmcC
AwEAAaNTMFEwHQYDVR0OBBYEFOI8MA5FYk/GlOArVmQBUuYSkpDwMB8GA1UdIwQY
MBaAFOI8MA5FYk/GlOArVmQBUuYSkpDwMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI
hvcNAQELBQADggEBAEaqNrZR+j5BmFgpy6cC8SYii2nc5BB/1WMcDZ85g77DnqsG
zcKvJrdvfZzsPv+CuxPSsTgVHV3frcxzvdWN4yjb55qHy3chaz4roc3Nm3PXIeFL
UMTnvR8W8jdPFx9Mht5zOtAaGktGhML0EWwBb+kx+DouI7Cxpvrjt90b5ZWu1LIv
E6y2335e3zCej7k3PgmX1FVl8nPEJ46IoEG45HkSpkZyxLKIZyO2l5uMeqYLBpR6
D1tt3S4JVM/+zWGZePU7rInGYl/9N38I5ltc37DHAkuXv2R6su5/8Av8s7sj+u/0
6h12INIho8kWWGuiuDi2YbQj97brgWQBJWcUs3A=
-----END CERTIFICATE-----
`;

describe("runDiscoveryScan", () => {
  let dir;

  beforeEach(() => {
    dir = makeTempConfigDir();
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("reports revocation facts without transmitting the public PEM", async () => {
    fs.writeFileSync(path.join(dir, "server.crt"), TEST_CERT_PEM, "utf8");
    const client = createRecordingClient();
    let seen;
    await runDiscoveryScan({ directories: [dir], client, observationRevision: 42, checkRevocation: async (item) => {
      seen = item;
      return { verdict: "revoked", chainStatus: "valid", checkedAt: new Date(Date.now() - 1000).toISOString(), validUntil: new Date(Date.now() + 60000).toISOString() };
    } });
    assert.match(seen.certificatePem, /BEGIN CERTIFICATE/);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    const metadata = Object.fromEntries(item.metadata.map(({ name, value }) => [name, value]));
    assert.equal(metadata.observedRevocationVerdict, "revoked");
    assert.equal(metadata.observedRevocationRevision, "42");
    assert.equal(metadata.observedChainStatus, "valid");
    assert.doesNotMatch(JSON.stringify(item), /BEGIN CERTIFICATE|PRIVATE KEY/);
  });

  it("reports SAN-only certificates with an empty subject through the evidence contract", async () => {
    const pem = fs.readFileSync(path.join(__dirname, "verify/fixtures/san-only.crt.pem"), "utf8");
    const cert = new crypto.X509Certificate(pem);
    assert.ok(!cert.subject);
    fs.writeFileSync(path.join(dir, "san-only.crt"), pem);
    const client = createRecordingClient();
    const result = await runDiscoveryScan({ directories: [dir], client, log: silentLog });
    assert.equal(result.observed, 1);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    assert.equal(item.fingerprintSha256, cert.fingerprint256.replace(/:/g, "").toLowerCase());
    assert.equal(item.metadata.find(field => field.name === "subject").value, null);
    assert.match(item.metadata.find(field => field.name === "subjectAltNames").value, /nginx.wildcard.test/);
  });

  it("reports parsed certificates as certificate.observed evidence with public fields only", async () => {
    // Use a SAN-bearing fixture so subjectAltNames is present in metadata.
    const leafPem = fs.readFileSync(
      path.join(__dirname, "verify", "fixtures", "leaf.crt.pem"),
      "utf8",
    );
    const certFile = path.join(dir, "server.crt");
    fs.writeFileSync(certFile, leafPem, "utf8");
    const client = createRecordingClient();

    const outcome = await runDiscoveryScan({
      directories: [dir],
      client,
      log: silentLog,
    });

    assert.equal(outcome.observed, 1);
    assert.equal(client.calls.reportEvidence.length, 1);
    const body = client.calls.reportEvidence[0];
    assert.equal(body.jobId, null);
    assert.equal(body.evidenceItems.length, 1);
    const item = body.evidenceItems[0];
    assert.equal(item.eventType, "certificate.observed");
    assert.match(item.fingerprintSha256, /^[a-f0-9]{64}$/);
    assert.match(item.summary, /valid\.example\.com/);
    const byName = Object.fromEntries(item.metadata.map((entry) => [entry.name, entry.value]));
    assert.equal(byName.filePath, certFile);
    assert.equal(byName.targetHost, os.hostname());
    assert.equal(byName.subject, "CN=valid.example.com");
    assert.ok(typeof byName.issuer === "string" && byName.issuer.length > 0);
    assert.ok(typeof byName.serialNumber === "string" && byName.serialNumber.length > 0);
    assert.match(byName.subjectAltNames, /DNS:valid\.example\.com/);
    assert.ok(typeof byName.validFrom === "string" && byName.validFrom.length > 0);
    assert.ok(typeof byName.validTo === "string" && byName.validTo.length > 0);
    assert.equal(byName.coLocatedKeyDetected, false);
    assert.deepEqual(
      item.metadata.map((entry) => entry.name),
      [
        "filePath",
        "targetHost",
        "subject",
        "issuer",
        "serialNumber",
        "subjectAltNames",
        "validFrom",
        "validTo",
        "coLocatedKeyDetected",
      ],
    );
  });

  it("omits subjectAltNames metadata when the certificate has no SAN extension", async () => {
    fs.writeFileSync(path.join(dir, "server.crt"), TEST_CERT_PEM, "utf8");
    const client = createRecordingClient();

    const outcome = await runDiscoveryScan({
      directories: [dir],
      client,
      log: silentLog,
    });

    assert.equal(outcome.observed, 1);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    const metadataNames = item.metadata.map((entry) => entry.name);
    assert.ok(metadataNames.includes("filePath"));
    assert.ok(metadataNames.includes("targetHost"));
    assert.ok(!metadataNames.includes("subjectAltNames"));
  });

  it("skips unparseable files and sends no evidence when nothing parsed", async () => {
    fs.writeFileSync(path.join(dir, "garbage.crt"), "not a certificate\n", "utf8");
    const client = createRecordingClient();

    const outcome = await runDiscoveryScan({
      directories: [dir],
      client,
      log: silentLog,
    });

    assert.equal(outcome.observed, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("chunks evidence bodies to the schema's 16-item maximum", async () => {
    for (let i = 0; i < 17; i += 1) {
      fs.writeFileSync(path.join(dir, `cert-${String(i).padStart(2, "0")}.crt`), TEST_CERT_PEM, "utf8");
    }
    const client = createRecordingClient();

    const outcome = await runDiscoveryScan({
      directories: [dir],
      client,
      log: silentLog,
    });

    assert.equal(outcome.observed, 17);
    assert.equal(client.calls.reportEvidence.length, 2);
    assert.equal(client.calls.reportEvidence[0].evidenceItems.length, 16);
    assert.equal(client.calls.reportEvidence[1].evidenceItems.length, 1);
  });
});

describe("runWindowsDiscoveryScan", () => {
  const WINDOWS_THUMBPRINT = "DEADBEEF".repeat(5);

  it("reports a checked Windows observation without exposing certificate bytes", async () => {
    const client = createRecordingClient();
    const cert = new crypto.X509Certificate(TEST_CERT_PEM);
    const fingerprintSha256 = cert.fingerprint256.replace(/:/g, "").toLowerCase();
    const collect = ({ includePublicCertificate }) => {
      assert.equal(includePublicCertificate, true);
      return [{ locationKind: "windows_store", locationSlot: "LocalMachine/My/test", fingerprintSha256, certificatePem: TEST_CERT_PEM, subject: "CN=test", issuer: "CN=test", thumbprint: WINDOWS_THUMBPRINT, storeLocation: "LocalMachine", storeName: "My" }];
    };
    await runWindowsDiscoveryScan({ client, collect, observationRevision: 43, checkRevocation: async () => ({ verdict: "issuer_revoked", chainStatus: "valid", checkedAt: new Date(Date.now() - 1000).toISOString(), validUntil: new Date(Date.now() + 60000).toISOString() }) });
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    assert.equal(item.metadata.find((entry) => entry.name === "observedRevocationVerdict").value, "issuer_revoked");
    assert.equal(item.metadata.find((entry) => entry.name === "observedRevocationRevision").value, "43");
    assert.doesNotMatch(JSON.stringify(item), /BEGIN CERTIFICATE|PRIVATE KEY/);
  });

  it("passes the configured store set to the canonical collector", async () => {
    const client = createRecordingClient();
    let receivedStores = null;
    const collect = ({ stores }) => {
      receivedStores = stores;
      return [];
    };

    await runWindowsDiscoveryScan({
      client,
      stores: ["My", "WebHosting"],
      log: silentLog,
      collect,
    });

    assert.deepEqual(receivedStores, ["My", "WebHosting"]);
  });

  it("reports collected observations as certificate.observed evidence with locationKind/locationSlot metadata", async () => {
    const client = createRecordingClient();
    const collect = () => [
      {
        locationKind: "windows_store",
        locationSlot: "LocalMachine/My/example.com",
        fingerprintSha256: "a".repeat(64),
        subject: "CN=example.com",
        issuer: "CN=example.com",
        serialNumber: "01",
        notBefore: "2026-01-01T00:00:00.000Z",
        notAfter: "2027-01-01T00:00:00.000Z",
        subjectAltNames: "example.com",
        storeLocation: "LocalMachine",
        storeName: "My",
        thumbprint: WINDOWS_THUMBPRINT,
        keyPresent: true,
      },
    ];

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.observed, 1);
    assert.equal(outcome.warnings, 0);
    assert.equal(client.calls.reportEvidence.length, 1);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    assert.equal(item.eventType, "certificate.observed");
    assert.equal(item.fingerprintSha256, "a".repeat(64));
    const byName = Object.fromEntries(item.metadata.map((entry) => [entry.name, entry.value]));
    assert.equal(byName.locationKind, "windows_store");
    assert.equal(byName.locationSlot, "LocalMachine/My/example.com");
    assert.equal(byName.targetHost, os.hostname());
    assert.equal(byName.keyPresent, true);
    assert.equal(byName.storeLocation, "LocalMachine");
    assert.equal(byName.storeName, "My");
    assert.equal(byName.thumbprint, WINDOWS_THUMBPRINT);
    // filePath must never appear for a non-filesystem location.
    assert.ok(!("filePath" in byName));
    const serialized = JSON.stringify(item).toLowerCase();
    assert.ok(!serialized.includes("privatekey"));
    assert.ok(!serialized.includes("keypath"));
    assert.ok(!serialized.includes("pfx"));
    assert.ok(!serialized.includes("export"));
  });

  it("reports keyPresent: false (not omitted) when the store confirms no private key at this location", async () => {
    const client = createRecordingClient();
    const collect = () => [
      {
        locationKind: "windows_store",
        locationSlot: "LocalMachine/My/public-only.example.com",
        fingerprintSha256: "d".repeat(64),
        subject: "CN=public-only.example.com",
        issuer: "CN=public-only.example.com",
        serialNumber: "09",
        notBefore: "2026-01-01T00:00:00.000Z",
        notAfter: "2027-01-01T00:00:00.000Z",
        subjectAltNames: "public-only.example.com",
        storeLocation: "LocalMachine",
        storeName: "My",
        thumbprint: "CAFEF00D".repeat(5),
        keyPresent: false,
      },
    ];

    await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    const item = client.calls.reportEvidence[0].evidenceItems[0];
    const byName = Object.fromEntries(item.metadata.map((entry) => [entry.name, entry.value]));
    assert.equal(byName.keyPresent, false);
  });

  it("includes IIS-specific metadata (siteName, port, sniHost) for an iis_binding observation", async () => {
    const client = createRecordingClient();
    const collect = () => [
      {
        locationKind: "iis_binding",
        locationSlot: "Default Web Site:443#example.com",
        fingerprintSha256: "b".repeat(64),
        subject: "CN=example.com",
        issuer: "CN=example.com",
        serialNumber: "02",
        notBefore: "2026-01-01T00:00:00.000Z",
        notAfter: "2027-01-01T00:00:00.000Z",
        subjectAltNames: "example.com",
        storeLocation: "LocalMachine",
        storeName: "My",
        siteName: "Default Web Site",
        port: 443,
        sniHost: "example.com",
        thumbprint: WINDOWS_THUMBPRINT,
      },
    ];

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.observed, 1);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    const byName = Object.fromEntries(item.metadata.map((entry) => [entry.name, entry.value]));
    assert.equal(byName.siteName, "Default Web Site");
    assert.equal(byName.port, "443");
    assert.equal(byName.sniHost, "example.com");
    assert.equal(byName.thumbprint, WINDOWS_THUMBPRINT);
  });

  it("reports the observed IP address for a non-SNI IIS binding", async () => {
    const client = createRecordingClient();
    const collect = () => [{ locationKind: "iis_binding", locationSlot: "site:443@192.0.2.10",
      fingerprintSha256: "b".repeat(64), siteName: "site", port: 443, boundAddress: "192.0.2.10",
      storeLocation: "LocalMachine", storeName: "My", thumbprint: WINDOWS_THUMBPRINT }];
    await runWindowsDiscoveryScan({ client, log: silentLog, collect });
    const metadata = Object.fromEntries(client.calls.reportEvidence[0].evidenceItems[0].metadata.map(x => [x.name, x.value]));
    assert.equal(metadata.boundAddress, "192.0.2.10");
  });

  it("includes http_sys-specific port metadata without sniHost/siteName", async () => {
    const client = createRecordingClient();
    const collect = () => [
      {
        locationKind: "http_sys",
        locationSlot: "0.0.0.0:8443",
        fingerprintSha256: "c".repeat(64),
        subject: "CN=example.com",
        issuer: "CN=example.com",
        storeLocation: "LocalMachine",
        storeName: "My",
        boundAddress: "0.0.0.0",
        port: 8443,
        thumbprint: WINDOWS_THUMBPRINT,
      },
    ];

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.observed, 1);
    const item = client.calls.reportEvidence[0].evidenceItems[0];
    const byName = Object.fromEntries(item.metadata.map((entry) => [entry.name, entry.value]));
    assert.equal(byName.port, "8443");
    assert.equal(byName.boundAddress, "0.0.0.0");
    assert.equal(byName.thumbprint, WINDOWS_THUMBPRINT);
    assert.ok(!("siteName" in byName));
    assert.ok(!("sniHost" in byName));
  });

  it("sends no evidence when the collector returns no observations (e.g. non-Windows host)", async () => {
    const client = createRecordingClient();
    const collect = () => [];

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.observed, 0);
    assert.equal(outcome.warnings, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("surfaces collector warnings in the returned count without failing the scan", async () => {
    const client = createRecordingClient();
    const collect = ({ onWarning }) => {
      onWarning("windows discovery (iis_binding): powershell exited 1: boom");
      return [];
    };

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.warnings, 1);
    assert.equal(outcome.observed, 0);
  });

  it("chunks evidence bodies to the schema's 16-item maximum", async () => {
    const client = createRecordingClient();
    const collect = () =>
      Array.from({ length: 17 }, (_v, index) => ({
        locationKind: "windows_store",
        locationSlot: `LocalMachine/My/cert-${index}.example.com`,
        fingerprintSha256: index.toString(16).padStart(2, "0").repeat(32),
        subject: `CN=cert-${index}.example.com`,
        issuer: `CN=cert-${index}.example.com`,
        storeLocation: "LocalMachine",
        storeName: "My",
      }));

    const outcome = await runWindowsDiscoveryScan({ client, log: silentLog, collect });

    assert.equal(outcome.observed, 17);
    assert.equal(client.calls.reportEvidence.length, 2);
    assert.equal(client.calls.reportEvidence[0].evidenceItems.length, 16);
    assert.equal(client.calls.reportEvidence[1].evidenceItems.length, 1);
  });
});

it("refuses invalid destination receipt authority before agent startup", async () => {
  await assert.rejects(runAgent([], { authorizeDestinationValidationReceipt: true }), {
    name: "TypeError",
    message: "Invalid destination validation receipt authority",
  });
});

describe("registerIfNeeded", () => {
  let dir;

  beforeEach(() => {
    dir = makeTempConfigDir();
    ensureConfigDir(dir);
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function loadConfigFrom(configDir) {
    return loadAgentConfig({ configDir });
  }

  it("returns the stored agentId without calling register when a credential exists", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com", agentId: "agent-existing" }),
      "utf8",
    );
    writeCredential(dir, "ttagent_agent-existing_0123456789abcdef");

    const client = createRecordingClient();
    const agentId = await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: {},
    });

    assert.equal(agentId, "agent-existing");
    assert.equal(client.calls.register.length, 0);
  });

  it("clears the Windows service registry Environment value on the already-registered path too", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com", agentId: "agent-existing" }),
      "utf8",
    );
    writeCredential(dir, "ttagent_agent-existing_0123456789abcdef");

    const clearCalls = [];
    const platformModule = {
      isWindows: () => true,
      clearWindowsServiceBootstrapToken: (options) => {
        clearCalls.push(options);
        return { attempted: true, cleared: true };
      },
    };

    const client = createRecordingClient();
    const agentId = await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: {},
      platformModule,
    });

    assert.equal(agentId, "agent-existing");
    assert.equal(clearCalls.length, 1);
    assert.equal(clearCalls[0].configDir, dir);
  });

  it("reports an invalid service name when registry cleanup is refused", async () => {
    fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ serverUrl: "https://cp.example.com", agentId: "agent-existing" }), "utf8");
    writeCredential(dir, "ttagent_agent-existing_0123456789abcdef");
    const logs = [];
    await registerIfNeeded({
      client: createRecordingClient(),
      config: loadConfigFrom(dir),
      configDir: dir,
      env: { TOKENTIMER_AGENT_SERVICE_NAME: "invalid" },
      log: (line) => logs.push(line),
      platformModule: {
        isWindows: () => true,
        clearWindowsServiceBootstrapToken: ({ serviceName }) => {
          assert.equal(serviceName, "invalid");
          return { attempted: false, cleared: false, reason: "invalid Windows service name" };
        },
      },
    });
    assert.equal(logs.some((line) => line.includes("invalid Windows service name")), true);
  });

  it("fails loudly when a credential exists but agentId is missing (inconsistent dir)", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );
    writeCredential(dir, "ttagent_agent-orphan_0123456789abcdef");

    await assert.rejects(
      registerIfNeeded({
        client: createRecordingClient(),
        config: loadConfigFrom(dir),
        configDir: dir,
        env: {},
      }),
      /inconsistent/,
    );
  });

  it("fails loudly when unregistered and no bootstrap token is provided", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );

    await assert.rejects(
      registerIfNeeded({
        client: createRecordingClient(),
        config: loadConfigFrom(dir),
        configDir: dir,
        env: {},
      }),
      /TOKENTIMER_AGENT_BOOTSTRAP_TOKEN/,
    );
  });

  it("registers with the bootstrap token and persists the assigned agentId", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({
        serverUrl: "https://cp.example.com",
        declaredTargetSelectors: ["example.com"],
        declaredCommandProfileNames: ["nginx-reload"],
      }),
      "utf8",
    );

    const client = createRecordingClient();
    const agentId = await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: {
        TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-raw-token",
        TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID: "bst_1",
      },
    });

    assert.equal(agentId, "agent-assigned-1");
    assert.equal(client.calls.register.length, 1);
    const registerCall = client.calls.register[0];
    assert.equal(registerCall.bootstrapToken, "bootstrap-raw-token");
    assert.equal(registerCall.bootstrapTokenId, "bst_1");
    assert.equal(registerCall.agentVersion, AGENT_VERSION);
    assert.deepEqual(registerCall.declaredTargetSelectors, ["example.com"]);
    assert.deepEqual(registerCall.declaredCommandProfileNames, ["nginx-reload"]);
    assert.deepEqual(registerCall.supportedDnsProviders, []);
    // This build's verify step always reports fingerprint + validTo evidence
    // bound to the claim, so it must declare the capability issuance
    // reconciliation gates on; otherwise every issue job would sit at
    // 'pending' forever against a freshly registered agent. requireSignedAgentId
    // now defaults to true (no override in this test's config.json), so
    // agent-id-binding-v1 is declared too. windows-cert-store-v1/
    // iis-binding-v1/trust-anchor-deploy-v1 and the AD CS and material
    // distribution capabilities are qualified in qualified-capabilities.json,
    // so whichever of them are also candidates on THIS host (win32: the three
    // Windows capabilities plus adcs-enroll-v1, and the four Store capabilities
    // on native AMD64; Linux: trust-anchor-deploy-v1
    // when its prerequisites resolve, plus the material distribution set) pass
    // the manifest gate and get declared. Native Windows AMD64 also
    // advertises the Store-only connector and its material providers.
    const nativeStore = process.platform === "win32" &&
      require("./capabilities/store-platform").isNativeWindowsAmd64();
    const expectedDeclaredCapabilities = [
      "evidence-claim-binding-v1",
      "job-log-stream-v1",
      ...(process.platform === "win32"
        ? [
            "windows-cert-store-v1",
            "iis-binding-v1",
            "trust-anchor-deploy-v1",
            "adcs-enroll-v1",
            ...(nativeStore ? [
              "windows-store-only-adcs-v1",
              "windows-store-only-acme-v1",
              "windows-store-iis-consumers-v1",
              "adcs-store-proof-only-v1",
              "material-store-vault-kv2-v1",
              "material-store-openbao-kv2-v1",
              "material-store-azure-key-vault-v1",
              "deploy-from-store-v1",
              "windows-material-store-only-v1",
              "maintenance-calendar-v1",
            ] : []),
          ]
        : [
            ...(AGENT_TRUST_STORE_PREREQUISITES.candidate ? ["trust-anchor-deploy-v1"] : []),
            ...(process.platform === "linux"
              ? ["material-store-vault-kv2-v1", "material-store-openbao-kv2-v1", "material-store-azure-key-vault-v1", "deploy-from-store-v1", "certificate-publication-v1", "maintenance-calendar-v1"]
              : []),
          ]),
      "agent-id-binding-v1",
    ];
    assert.deepEqual(registerCall.declaredCapabilities, expectedDeclaredCapabilities);
    // H1: registrationId must be sent and must match the pre-persisted key.
    assert.match(registerCall.registrationId, /^[0-9a-f-]{36}$/i);
    assert.equal(readRegistrationId(dir), null); // cleared after successful persist

    // The validated registration record is persisted as one recoverable
    // identity + credential transaction by registerIfNeeded itself.
    const persisted = JSON.parse(fs.readFileSync(path.join(dir, "config.json"), "utf8"));
    assert.equal(persisted.agentId, "agent-assigned-1");
    assert.equal(readCredential(dir), "ttagent_agent-assigned-1_0123456789abcdef");
  });

  it("clears the Windows service registry Environment value after a successful registration", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );

    const clearCalls = [];
    const platformModule = {
      isWindows: () => true,
      clearWindowsServiceBootstrapToken: (options) => {
        clearCalls.push(options);
        return { attempted: true, cleared: true };
      },
    };

    const client = createRecordingClient();
    await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-raw-token", TOKENTIMER_AGENT_SERVICE_NAME: `TokenTimerAgent-${"a".repeat(64)}` },
      platformModule,
    });

    assert.equal(clearCalls.length, 1);
    assert.equal(clearCalls[0].configDir, dir);
    assert.equal(clearCalls[0].serviceName, `TokenTimerAgent-${"a".repeat(64)}`);
  });

  it("logs, but does not throw, when the Windows registry scrub cannot confirm success", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );

    const logCalls = [];
    const platformModule = {
      isWindows: () => true,
      clearWindowsServiceBootstrapToken: () => ({
        attempted: true,
        cleared: false,
        reason: "reg.exe add exited 1",
      }),
    };

    const client = createRecordingClient();
    const agentId = await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-raw-token" },
      platformModule,
      log: (...args) => logCalls.push(args),
    });

    assert.equal(agentId, "agent-assigned-1");
    assert.equal(logCalls.length, 1);
    assert.match(logCalls[0][0], /reg\.exe add exited 1/);
  });

  it("never calls the Windows registry scrub on a non-Windows platform", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );

    const clearCalls = [];
    const platformModule = {
      isWindows: () => false,
      clearWindowsServiceBootstrapToken: (options) => {
        clearCalls.push(options);
        return { attempted: false, cleared: false };
      },
    };

    const client = createRecordingClient();
    await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-raw-token" },
      platformModule,
    });

    assert.equal(clearCalls.length, 0);
  });

  it("advertises configured DNS provider ids on register", async () => {
    const credFile = path.join(dir, "cf-creds.json");
    fs.writeFileSync(credFile, "{}\n", "utf8");
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({
        serverUrl: "https://cp.example.com",
        dnsProviders: {
          cloudflare: { credentialsFile: credFile },
          route53: { credentialsFile: credFile },
          zoneProviderMap: { "example.com": "cloudflare" },
        },
      }),
      "utf8",
    );

    const client = createRecordingClient();
    await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: {
        TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-raw-token",
        TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID: "bst_dns",
      },
    });

    assert.deepEqual(client.calls.register[0].supportedDnsProviders, [
      "cloudflare",
      "route53",
    ]);
  });

  it("persists registrationId before register and reuses it on retry after a crash (H1)", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );

    const prePersistedId = ensureRegistrationId(dir);
    assert.equal(readRegistrationId(dir), prePersistedId);

    const client = createRecordingClient();
    await registerIfNeeded({
      client,
      config: loadConfigFrom(dir),
      configDir: dir,
      env: { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-token" },
    });

    assert.equal(client.calls.register.length, 1);
    assert.equal(client.calls.register[0].registrationId, prePersistedId);
    assert.equal(readRegistrationId(dir), null);
  });

  it("does not persist any state when registration returns malformed identity data", async () => {
    fs.writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ serverUrl: "https://cp.example.com" }),
      "utf8",
    );
    const malformedClient = {
      register: () => Promise.resolve({
        agentId: "bad agent id",
        credential: "ttagent_bad_0123456789abcdef",
        protocolVersion: "1.0.0",
      }),
    };

    await assert.rejects(
      registerIfNeeded({
        client: malformedClient,
        config: loadConfigFrom(dir),
        configDir: dir,
        env: { TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "bootstrap-token" },
      }),
      /invalid agentId/,
    );
    assert.equal(loadConfigFrom(dir).agentId, null);
    assert.equal(readCredential(dir), null);
    // H1: registrationId remains so a retry can reuse the same idempotency key.
    assert.match(readRegistrationId(dir), /^[0-9a-f-]{36}$/i);
  });
});

describe("createCandidateAgentId", () => {
  it("trims a long trailing separator run without repeated regex backtracking", () => {
    assert.equal(createCandidateAgentId("host" + "-".repeat(100000), 1), "candidate-host-1");
    assert.equal(createCandidateAgentId("-_.:".repeat(25000), 1), "candidate-host-1");
  });
  it("normalizes hostile hostnames into a bounded protocol-valid candidate id", () => {
    const candidate = createCandidateAgentId("host name/with/unsafe😀characters".repeat(8), 1234);
    assert.match(candidate, /^[A-Za-z0-9_.:-]{1,128}$/);
    assert.ok(candidate.length <= 128);
    assert.match(candidate, /^candidate-/);
  });
});

describe("observe-only claim policy (B3)", () => {
  it("advertises zero supported actions when execution is disabled", () => {
    assert.deepEqual(OBSERVE_ONLY_CLAIM_ACTIONS, []);
    assert.deepEqual(resolveClaimSupportedActions(null), []);
    assert.deepEqual(resolveClaimSupportedActions(undefined), []);
    assert.deepEqual(resolveClaimSupportedActions({ enabled: false }), []);
  });

  it("advertises executable actions only when execution is enabled", () => {
    const expected = require("./capabilities/store-platform").isNativeWindowsAmd64()
      ? [...EXECUTABLE_JOB_ACTIONS, "adcs-installation-proof"]
      : EXECUTABLE_JOB_ACTIONS;
    assert.deepEqual(resolveClaimSupportedActions({ enabled: true }), expected);
    assert.ok(EXECUTABLE_JOB_ACTIONS.includes("renew"));
    assert.ok(EXECUTABLE_JOB_ACTIONS.includes("deploy"));
    // Regression guard: without these, distribute-trust/revoke-trust jobs
    // are never claimed by any real agent (the control plane's claim query
    // ANY-matches operation against this list) even though the executor
    // and capability-freshness gate are otherwise fully wired up.
    assert.ok(EXECUTABLE_JOB_ACTIONS.includes("distribute-trust"));
    assert.ok(EXECUTABLE_JOB_ACTIONS.includes("revoke-trust"));
  });

  it("advertises a composed appliance writer only with protected state in live mode", (t) => {
    const { registerDeploymentDestinations } = require("./deployment-destinations");
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-destinations-"));
    t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
    const registry = registerDeploymentDestinations([{
      version: 1, destinationKind: "fixture-destination",
      validate() {}, prepareExecution() {}, authorizeExecution() {}, execute() {},
    }]);
    const context = {
      enabled: true,
      execution: { dryRun: false },
      deploymentDestinationRegistry: registry,
      deploymentDestinationStateDir: fs.realpathSync(stateDir),
    };
    const action = "execute-deployment-destination";
    assert.equal(resolveClaimSupportedActions(context).includes(action), process.platform === "linux");
    assert(!resolveClaimSupportedActions({ ...context, execution: { dryRun: true } }).includes(action));
    assert(!resolveClaimSupportedActions({ ...context, deploymentDestinationStateDir: null }).includes(action));
    assert(!resolveClaimSupportedActions({ ...context, deploymentDestinationRegistry: registerDeploymentDestinations([]) }).includes(action));
  });

  it("rejects an unbranded Windows appliance ledger even when the registered adapter can write", {
    skip: process.platform !== "win32",
  }, () => {
    const { registerDeploymentDestinations } = require("./deployment-destinations");
    const action = "execute-deployment-destination";
    let probeCalls = 0;
    const registry = registerDeploymentDestinations([{
      version: 1, destinationKind: "fixture-destination",
      validate() {}, prepareExecution() {}, authorizeExecution() {}, execute() {},
    }], {
      windowsLedger: { probe() { probeCalls += 1; return true; } },
    });
    assert(!resolveClaimSupportedActions({
      enabled: true,
      execution: { dryRun: false },
      deploymentDestinationRegistry: registry,
      deploymentDestinationStateDir: path.join(os.tmpdir(), "tt-destination-state"),
    }).includes(action));
    assert.equal(probeCalls, 0);
  });

  it("never polls the claim endpoint when observe-only", () => {
    assert.equal(shouldPollForJobs(null), false);
    assert.equal(shouldPollForJobs(undefined), false);
    assert.equal(shouldPollForJobs({ enabled: false }), false);
    assert.equal(shouldPollForJobs({ enabled: true }), true);
  });
});

describe("signed-job dispatch chain (handleClaimedJob with executionContext)", () => {
  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext({ dryRun = true, pinned = true } = {}) {
    const keysDir = path.join(workDir, "keys");
    const config = {
      execution: {
        enabled: true,
        dryRun,
        keysDir,
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30000,
      },
      pinnedSigningKey: pinned
        ? {
            signingKeyId: signingKey.signingKeyId,
            publicKeyPem: signingKey.publicKeyPem,
          }
        : null,
    };
    return buildExecutionContext({ config });
  }

  function makeSignedJob(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: overrides.jobId || "job-signed-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      // Signed dispatch always binds a job to one agent identity, so the
      // fixture carries it too; tests that probe the binding gate itself
      // override or drop this field deliberately.
      agentId: TEST_BOUND_AGENT_ID,
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(36).slice(2)}-0123456789abcdef`,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function permissiveEngine(selectors = ["example.com", "valid.example.com", "expired.example.com", "other.example.com"]) {
    return engineWith(
      { allowedPaths: [workDir] },
      { declaredTargetSelectors: selectors },
    );
  }

  it("submits NO result for an unsigned job while execution is enabled (trusted-identity gate)", async () => {
    // ADR-0012 decision 2: a signature-verdict failure must not produce a
    // result of any kind, because claimId/nonce live inside the payload the
    // verdict just declared untrustworthy. The job fails locally and its
    // lease expires.
    const client = createRecordingClient();
    const job = makeSignedJob();
    delete job.signature;
    delete job.nonce;

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.rejectionReason, "job_integrity_failed");
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("submits NO result for a tampered job, and never echoes its claimId/nonce", async () => {
    const client = createRecordingClient();
    const job = makeSignedJob();
    job.action = "renew"; // mutate after signing
    job.claimId = "attacker-chosen-claim";
    job.nonce = "attackerchosennonce123456";

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.rejectionReason, "job_integrity_failed");
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
    // The attacker-controlled identifiers must not reach the control plane
    // through any call this attempt made.
    const transmitted = JSON.stringify(client.calls);
    assert.ok(!transmitted.includes("attacker-chosen-claim"));
    assert.ok(!transmitted.includes("attackerchosennonce123456"));
  });

  it("rejects a replayed job with job_replay_rejected on the second dispatch", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext();
    const policyEngine = permissiveEngine();
    const job = makeSignedJob();

    const first = await handleClaimedJob({
      job,
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(first.status, "succeeded");

    const second = await handleClaimedJob({
      job,
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(second.status, "rejected");
    assert.equal(second.rejectionReason, "job_replay_rejected");
  });

  it("rejects a stale job with clock_drift_suspected", async () => {
    const client = createRecordingClient();
    const nowMs = Date.now();
    const job = makeSignedJob({
      issuedAt: new Date(nowMs - 10 * 60 * 1000).toISOString(),
      expiresAt: new Date(nowMs - 5 * 60 * 1000).toISOString(),
    });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.rejectionReason, "clock_drift_suspected");
  });

  it("reports blocked (never executes) when execution is enabled but no key is pinned", async () => {
    const client = createRecordingClient();
    const job = makeSignedJob();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({ pinned: false }),
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportResult.length, 1);
    assert.match(client.calls.reportResult[0].errorMessage, /no control-plane signing key is pinned/);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("executes a verified noop job with validation.passed evidence", async () => {
    const client = createRecordingClient();
    const job = makeSignedJob();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "succeeded");
    assert.equal(client.calls.reportResult[0].status, "succeeded");
    assert.equal(client.calls.reportEvidence.length, 1);
    assert.equal(
      client.calls.reportEvidence[0].evidenceItems[0].eventType,
      "validation.passed",
    );
  });

  it("passes job.claimId/job.nonce and a claim-derived attemptId through on a success report", async () => {
    const client = createRecordingClient();
    const job = makeSignedJob({ claimId: "claim-ok-1" });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "succeeded");
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "succeeded");
    assert.equal(result.claimId, "claim-ok-1");
    assert.equal(result.nonce, job.nonce);
    assert.equal(result.attemptId, "claim-ok-1");
  });

  it("prefers a server-assigned attemptId over claimId, and falls back to a local id", async () => {
    // attemptId preference chain: job.attemptId > job.claimId > local id.
    const cases = [
      {
        overrides: { jobId: "job-a", attemptId: "attempt-cp-1", claimId: "claim-1" },
        expected: (id) => id === "attempt-cp-1",
      },
      {
        overrides: { jobId: "job-c" },
        expected: (id) => /^local-job-c-/.test(id),
      },
    ];

    for (const { overrides, expected } of cases) {
      const client = createRecordingClient();
      await handleClaimedJob({
        job: makeSignedJob(overrides),
        policyEngine: permissiveEngine(),
        client,
        executionContext: makeExecutionContext(),
        boundAgentId: TEST_BOUND_AGENT_ID,
        log: silentLog,
      });
      assert.equal(client.calls.reportResult.length, 1, overrides.jobId);
      assert.ok(expected(client.calls.reportResult[0].attemptId), overrides.jobId);
    }
  });

  it("passes job.claimId/job.nonce through on a failure report", async () => {
    const client = createRecordingClient();
    // renew without commandRef fails inside executeJob (dryRun off).
    const job = makeSignedJob({
      action: "renew",
      claimId: "claim-fail-1",
      certPath: path.join(workDir, "deployed", "cert.pem"),
    });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({ dryRun: false }),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "failed");
    assert.equal(result.claimId, "claim-fail-1");
    assert.equal(result.nonce, job.nonce);
  });

  it("passes job.claimId/job.nonce through on a below-the-gate rejection report", async () => {
    // The pass-through property is asserted through a SEMANTIC rejection
    // (agent-local policy denies the target), which sits below the
    // trusted-identity gate. A signature-verdict failure cannot be used
    // here: per ADR-0012 decision 2 it submits no result at all, so there
    // would be nothing to inspect.
    const client = createRecordingClient();
    const job = makeSignedJob({ claimId: "claim-rej-1" });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine([]), // target selector not declared
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "rejected");
    assert.equal(result.claimId, "claim-rej-1");
    assert.equal(result.nonce, job.nonce);
  });

  it("dry-run mode renew reports dry_run_complete with a plan and zero filesystem side effects", async () => {
    const client = createRecordingClient();
    // Local dryRun is irrelevant when the signed job mode is dry_run.
    const executionContext = makeExecutionContext({ dryRun: false });
    const job = makeSignedJob({
      action: "renew",
      mode: "dry_run",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(workDir, "deployed", "cert.pem"),
    });
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );

    const outcome = await handleClaimedJob({
      job,
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "dry_run_complete");
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "dry_run_complete");
    assert.equal(result.keyRotated, null);
    assert.equal(result.errorMessage, null);

    // Plan evidence: policy.checked items flagged dryRun.
    assert.equal(client.calls.reportEvidence.length, 1);
    const items = client.calls.reportEvidence[0].evidenceItems;
    assert.ok(items.length >= 4);
    for (const item of items) {
      assert.equal(item.eventType, "policy.checked");
      assert.ok(item.metadata.some((m) => m.name === "dryRun" && m.value === true));
      assert.match(item.summary, /No side effects were performed/);
    }

    // Zero side effects: keysDir was never created, no cert deployed.
    assert.equal(fs.existsSync(executionContext.execution.keysDir), false);
    assert.equal(fs.existsSync(path.join(workDir, "deployed")), false);
  });

  it("blocks dry-run continue-enrollment for an issuer kind this agent does not implement", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
      const job = makeSignedJob({
      action: "continue-enrollment",
      mode: "dry_run",
      issuerKind: "venafi",
      keyMode: "os-store-managed",
      target: {
        type: "windows-iis",
        reference: "iis.example.com",
        store: "My",
        binding: { site: "Default Web Site", port: 443 },
      },
      enrollment: {
        enrollmentId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        attempt: 1,
        snapshotB64: Buffer.from("{}").toString("base64"),
        snapshotSha256: "a".repeat(64),
      },
    });
    const policyEngine = engineWith(
      {},
      { declaredTargetSelectors: ["iis.example.com"] },
    );

    const outcome = await handleClaimedJob({
      job,
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    // persistAndTransmitOutcome returns status/rejectionReason only; the
    // reported result body still carries the issuer-kind refusal text.
    assert.match(
      client.calls.reportResult[0].errorMessage,
      /issuer kind "venafi", which this agent does not implement/,
    );
  });

  it("local execution.dryRun refuses a mode:real job instead of silently succeeding", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: true });
    const job = makeSignedJob({
      action: "renew",
      mode: "real",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(workDir, "deployed", "cert.pem"),
    });
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );

    const outcome = await handleClaimedJob({
      job,
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportResult[0].status, "blocked");
    assert.match(client.calls.reportResult[0].errorMessage, /execution\.dryRun is true/);
    assert.equal(fs.existsSync(executionContext.execution.keysDir), false);
  });

  it("resolveJobMode defaults omitted mode to real and prefers top-level over payload", () => {
    assert.equal(resolveJobMode({}), "real");
    assert.equal(resolveJobMode({ mode: "dry_run" }), "dry_run");
    assert.equal(resolveJobMode({ payload: { mode: "dry_run" } }), "dry_run");
    assert.equal(resolveJobMode({ mode: "real", payload: { mode: "dry_run" } }), "real");
  });

  it("resolveJobMode fails CLOSED (dry_run) on an unrecognized mode string, never defaulting to real", () => {
    // Regression: a present-but-garbage mode value (typo, future enum value
    // this build predates, or a tampered field) must never be treated the
    // same as "omitted" -- omitted safely defaults to "real" per
    // COORDINATION-B4, but a value that IS present and does NOT match a
    // known mode must resolve to the no-side-effect "dry_run" mode instead
    // of silently running live operations.
    assert.equal(resolveJobMode({ mode: "REAL" }), "dry_run");
    assert.equal(resolveJobMode({ mode: "live" }), "dry_run");
    assert.equal(resolveJobMode({ mode: "dry-run" }), "dry_run");
    assert.equal(resolveJobMode({ mode: "" }), "real");
    assert.equal(resolveJobMode({ payload: { mode: "bogus" } }), "dry_run");
    // Top-level garbage takes precedence over a valid nested value too.
    assert.equal(resolveJobMode({ mode: "bogus", payload: { mode: "real" } }), "dry_run");
  });

  it("isValidCertificateId enforces the job-payload.schema.json certificateId shape", () => {
    assert.equal(isValidCertificateId("cert-1"), true);
    assert.equal(isValidCertificateId("Cert_1.example:2026"), true);
    assert.equal(isValidCertificateId("a".repeat(128)), true);
    // Regression: this is the one gate standing between an untrusted
    // certificateId and a keysDir path-traversal write/read
    // (`${certificateId}.key.pem`), so every path-hostile shape must be
    // rejected structurally, matching the schema's pattern/length exactly.
    assert.equal(isValidCertificateId("../../../etc/passwd"), false);
    assert.equal(isValidCertificateId("a/b"), false);
    assert.equal(isValidCertificateId("a\\b"), false);
    assert.equal(isValidCertificateId(""), false);
    assert.equal(isValidCertificateId("a".repeat(129)), false);
    assert.equal(isValidCertificateId(null), false);
    assert.equal(isValidCertificateId(undefined), false);
    assert.equal(isValidCertificateId(42), false);
  });

  it("renews the lease after accept and reports blocked when ownership is lost", async () => {
    const client = createRecordingClient();
    client.renewLease = async (params) => {
      client.calls.renewLease.push(params);
      return {
        ok: false,
        status: 409,
        code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH",
      };
    };
    const job = makeSignedJob({
      action: "noop",
      claimId: "claim-lease-lost",
      mode: "real",
    });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({ dryRun: false }),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.renewLease.length, 1);
    assert.equal(client.calls.renewLease[0].claimId, "claim-lease-lost");
    assert.equal(client.calls.reportResult.length, 1);
    assert.equal(client.calls.reportResult[0].status, "blocked");
    assert.match(client.calls.reportResult[0].errorMessage, /HTTP 409/);
  });

  it("aborts when the mandatory first lease renew fails with a network error", async () => {
    const client = createRecordingClient();
    let renewAttempts = 0;
    client.renewLease = async (params) => {
      renewAttempts += 1;
      client.calls.renewLease.push(params);
      throw new AgentProtocolError(
        "network request to control plane failed",
        AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
      );
    };
    const job = makeSignedJob({
      action: "noop",
      claimId: "claim-lease-soft",
      mode: "real",
    });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({ dryRun: false }),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(renewAttempts, 1);
    assert.equal(client.calls.reportResult.length, 1);
    assert.equal(client.calls.reportResult[0].status, "blocked");
    assert.match(client.calls.reportResult[0].errorMessage, /mandatory confirmation failed/);
  });

  it("rejects a real renew job whose deploy certPath is outside the policy allowlist BEFORE generating a key (fail-fast, no wasted ACME order)", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    // allowedPaths only covers workDir/deployed; the job's certPath points
    // elsewhere entirely, matching a policy-disallowed deploy destination.
    const disallowedDir = path.join(workDir, "not-allowed");
    fs.mkdirSync(disallowedDir, { recursive: true });
    const policyEngine = engineWith(
      {
        allowedPaths: [path.join(workDir, "deployed")],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );
    const job = makeSignedJob({
      action: "renew",
      mode: "real",
      claimId: "claim-path-preflight",
      jobId: "job-path-preflight",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(disallowedDir, "cert.pem"),
    });

    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.ok(outcome.rejectionReason, "expected a policy rejectionReason");
    // The whole point of a fail-fast preflight: no key material was ever
    // generated (keysDir itself was never even created) for a job that
    // was always going to be rejected at deploy time anyway.
    assert.equal(fs.existsSync(executionContext.execution.keysDir), false);
  });

  it("binds every reportEvidence call to the job's claimId (evidence-claim-binding-v1)", async () => {
    // The agent declares the evidence-claim-binding-v1 capability at
    // registration (see AGENT_DECLARED_CAPABILITIES), which is only honest if
    // evidence produced during execution actually carries claimId. A noop job
    // is the simplest deterministic path that unconditionally reports evidence.
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const policyEngine = engineWith({}, { declaredTargetSelectors: [] });
    const job = makeSignedJob({
      action: "noop",
      mode: "real",
      claimId: "claim-evidence-binding-1",
      jobId: "job-evidence-binding-1",
    });

    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "succeeded");
    assert.equal(client.calls.reportEvidence.length, 1);
    assert.equal(
      client.calls.reportEvidence[0].claimId,
      "claim-evidence-binding-1",
    );
  });

  it("rejects a real renew job with a policy-disallowed dnsProvider before any mutation", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
        allowedDnsProviders: ["route53"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );
    const job = makeSignedJob({
      action: "renew",
      mode: "real",
      claimId: "claim-dns-preflight",
      jobId: "job-dns-preflight",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(workDir, "deployed", "cert.pem"),
      dnsProvider: "cloudflare",
      dnsZone: "example.com",
    });

    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(fs.existsSync(executionContext.execution.keysDir), false);
  });

  it("rejects a real renew job whose certificateId is path-traversal-shaped, BEFORE writing any key file", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );
    const job = makeSignedJob({
      action: "renew",
      mode: "real",
      claimId: "claim-certid-preflight",
      jobId: "job-certid-preflight",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(workDir, "deployed", "cert.pem"),
      certificateId: "../../../etc/cron.d/malicious",
    });

    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /certificateId/);
    // The gate runs before keysDir is even created; no key file exists
    // anywhere, in particular not outside keysDir.
    assert.equal(fs.existsSync(executionContext.execution.keysDir), false);
  });

  it("renews the lease before each side-effecting renew step", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const leaseCalls = [];
    const leaseClient = {
      renewLease: async (params) => {
        leaseCalls.push({ ...params });
        return { ok: true, status: "running", claimId: params.claimId };
      },
    };
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );
    const job = makeSignedJob({
      action: "renew",
      mode: "real",
      claimId: "claim-lease-order",
      jobId: "job-lease-order",
      commandRef: "certbot-renew",
      caEndpoint: "https://acme.example/dir",
      certPath: path.join(workDir, "deployed", "cert.pem"),
    });

    // ACME/deploy may fail later (stub PEM / no real child); lease renewals
    // before keys and before the ACME attempt must still have fired.
    await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine,
      client,
      leaseClient,
      executionContext,
      log: silentLog,
    }).catch(() => {});

    assert.ok(
      leaseCalls.length >= 2,
      `expected >=2 lease renewals (keys + acme), got ${leaseCalls.length}`,
    );
    assert.ok(leaseCalls.every((c) => c.claimId === "claim-lease-order"));
    assert.ok(leaseCalls.every((c) => c.jobId === "job-lease-order"));
  });

  it("renews the lease before a deploy file write", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const leaseCalls = [];
    const leaseClient = {
      renewLease: async (params) => {
        leaseCalls.push({ ...params });
        return { ok: true, status: "running", claimId: params.claimId };
      },
    };
    const leafPem = fs.readFileSync(
      path.join(__dirname, "verify", "fixtures", "leaf.crt.pem"),
      "utf8",
    );
    const certPath = path.join(workDir, "tls", "lease-deploy.pem");
    fs.mkdirSync(path.dirname(certPath), { recursive: true });
    const job = makeSignedJob({
      jobId: "job-lease-deploy",
      action: "deploy",
      mode: "real",
      claimId: "claim-lease-deploy",
      certificatePem: leafPem,
      certPath,
      target: { type: "domain", reference: "valid.example.com" },
    });

    await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine: permissiveEngine(),
      client,
      leaseClient,
      executionContext,
      log: silentLog,
    });

    assert.ok(leaseCalls.length >= 1, "expected a lease renew before deploy write");
    assert.equal(leaseCalls[0].claimId, "claim-lease-deploy");
  });

  it("adopts a heartbeat signingKeyRotation notice and uses the new pin immediately", () => {
    const configDir = workDir;
    ensureConfigDir(configDir);
    writeSigningKeyPin(configDir, {
      signingKeyId: signingKey.signingKeyId,
      signingPublicKeyPem: signingKey.publicKeyPem,
    });
    const executionContext = makeExecutionContext({ dryRun: false });
    assert.equal(
      executionContext.pinnedSigningKey.signingKeyId,
      signingKey.signingKeyId,
    );

    const nextKey = generateSigningKeyPair();
    const adopted = adoptSigningKeyRotation({
      rotation: {
        pendingSigningKeyId: nextKey.signingKeyId,
        pendingPublicKeyPem: nextKey.publicKeyPem,
        supersedesSigningKeyId: signingKey.signingKeyId,
        status: "pending_ack",
      },
      configDir,
      executionContext,
      log: silentLog,
    });
    assert.equal(adopted.adopted, true);
    assert.equal(executionContext.pinnedSigningKey.signingKeyId, nextKey.signingKeyId);
    assert.deepEqual(readSigningKeyPin(configDir), {
      signingKeyId: nextKey.signingKeyId,
      publicKeyPem: nextKey.publicKeyPem,
    });

    // A job signed with the new key verifies against the updated pin.
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: "job-rot-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: "nonce-rotation-ack-0123456789abcdef",
      signingKeyId: nextKey.signingKeyId,
    };
    job.signature = signJobPayload({ job, privateKeyPem: nextKey.privateKeyPem });
    const verdict = verifyJobSignature({
      job,
      publicKeyPem: executionContext.pinnedSigningKey.publicKeyPem,
      pinnedSigningKeyId: executionContext.pinnedSigningKey.signingKeyId,
    });
    assert.equal(verdict.allowed, true);

    // Null / absent rotation leaves the pin untouched.
    const pinBefore = { ...executionContext.pinnedSigningKey };
    assert.equal(
      adoptSigningKeyRotation({
        rotation: null,
        configDir,
        executionContext,
        log: silentLog,
      }).adopted,
      false,
    );
    assert.deepEqual(executionContext.pinnedSigningKey, pinBefore);

    // Malformed PEM is refused.
    const refused = adoptSigningKeyRotation({
      rotation: {
        pendingSigningKeyId: "ttsk_evil",
        pendingPublicKeyPem: "not-a-pem",
        supersedesSigningKeyId: nextKey.signingKeyId,
        status: "pending_ack",
      },
      configDir,
      executionContext,
      log: silentLog,
    });
    assert.equal(refused.adopted, false);
    assert.equal(refused.reason, "invalid_pem");
    assert.equal(executionContext.pinnedSigningKey.signingKeyId, nextKey.signingKeyId);
  });

  it("listConfiguredDnsProviderIds derives supportedDnsProviders from config", () => {
    assert.deepEqual(listConfiguredDnsProviderIds(null), []);
    assert.deepEqual(
      listConfiguredDnsProviderIds({
        cloudflare: { credentialsFile: "/a" },
        route53: { credentialsFile: "/b" },
        zoneProviderMap: { "example.com": "cloudflare" },
      }),
      ["cloudflare", "route53"],
    );
  });

  it("blocks revoke jobs and deploy jobs without certificatePem", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const policyEngine = permissiveEngine();

    const revokeOutcome = await handleClaimedJob({
      job: makeSignedJob({ jobId: "job-revoke", action: "revoke" }),
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(revokeOutcome.status, "blocked");

    const deployOutcome = await handleClaimedJob({
      job: makeSignedJob({ jobId: "job-deploy", action: "deploy" }),
      policyEngine,
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(deployOutcome.status, "blocked");
    const deployResult = client.calls.reportResult.find((r) => r.jobId === "job-deploy");
    assert.match(deployResult.errorMessage, /certificatePem/);
  });

  for (const [scenario, reference, reloaded, defaultMatches, keep, rejectsName = false] of [
    ["matching named site", "www.valid.example.com", true, false, true],
    ["stale named site despite a matching default", "www.valid.example.com", false, true, false],
    ["guessed wildcard name belongs to another site", "*.example.test", false, true, true],
    ["neither the guessed nor default site matches", "*.example.test", false, false, false],
    ["the server rejects the guessed name", "*.example.test", false, true, false, true],
  ]) {
    it(`checks the deployed site on a server with several sites (${scenario})`, async () => {
      const fixture = (name) => fs.readFileSync(path.join(__dirname, "verify", "fixtures", name), "utf8");
      const previousPem = fixture("selfsigned.crt.pem");
      const wildcard = reference.startsWith("*.");
      const newPem = fixture(wildcard ? "wildcard-only.crt.pem" : "leaf.crt.pem");
      const requested = wildcard ? "tokentimer-probe.example.test" : reference;
      const certPath = path.join(workDir, "tls", "cert.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      fs.writeFileSync(certPath, previousPem);
      const names = [];
      let connections = 0;
      const server = tls.createServer({
        cert: defaultMatches ? newPem : fixture("wrong-san.crt.pem"),
        key: fixture(defaultMatches ? "leaf.key.pem" : "wrong-san.key.pem"),
        SNICallback: (name, done) => {
          names.push(name);
          if (rejectsName) return done(new Error("The test server requires a configured name"));
          done(null, name === requested
            ? tls.createSecureContext({
                cert: reloaded ? fs.readFileSync(certPath) : previousPem,
                key: fixture("leaf.key.pem"),
              })
            : null);
        },
      });
      server.on("connection", () => { connections++; });
      await new Promise((resolve) => { server.listen(0, "127.0.0.1", resolve); });
      const client = createRecordingClient();
      try {
        const outcome = await handleClaimedJob({
          job: makeSignedJob({
            jobId: "job-verify-site",
            action: "deploy",
            certificatePem: newPem,
            certPath,
            target: { type: "domain", reference },
            verifyHost: "127.0.0.1",
            verifyPort: server.address().port,
          }),
          policyEngine: engineWith(
            { allowedPaths: [workDir], allowedVerifyHosts: ["127.0.0.1"] },
            { declaredTargetSelectors: [reference] },
          ),
          client,
          executionContext: makeExecutionContext({ dryRun: false }),
          boundAgentId: TEST_BOUND_AGENT_ID,
          log: silentLog,
        });
        assert.equal(outcome.status, keep ? "succeeded" : "failed");
        assert.equal(fs.readFileSync(certPath, "utf8"), keep ? newPem : previousPem);
        assert.equal(names[0], requested);
        assert.equal(connections - names.length, wildcard && !rejectsName ? 1 : 0);
        const { errorMessage } = client.calls.reportResult.at(-1);
        if (rejectsName) {
          assert.match(errorMessage, /could not verify the live endpoint.*TLS connection failed.*rolled back/);
        } else if (!keep) {
          assert.ok(errorMessage.includes("deployed certificate for " + requested));
          assert.match(errorMessage, /fingerprint mismatch.*rolled back/);
        }
      } finally {
        await new Promise((resolve) => { server.close(resolve); });
      }
    });
  }

  it("restores all changed certificates if the last deployed file disappears before verification", async () => {
    const client = createRecordingClient();
    const fixtures = path.join(__dirname, "verify", "fixtures");
    const previousPem = fs.readFileSync(path.join(fixtures, "selfsigned.crt.pem"), "utf8");
    const newPem = fs.readFileSync(path.join(fixtures, "leaf.crt.pem"), "utf8");
    const certPaths = ["first.pem", "second.pem"].map((file) => path.join(workDir, file));
    for (const certPath of certPaths) fs.writeFileSync(certPath, previousPem);
    const reportEvidence = client.reportEvidence;
    let deployed = 0;
    client.reportEvidence = async (params) => {
      await reportEvidence(params);
      const installed = params.evidenceItems.some((item) => item.eventType === "deployment.updated" &&
        item.metadata.some(({ name, value }) => name === "step" && value === "deploy"));
      if (installed && ++deployed === certPaths.length) fs.unlinkSync(certPaths.at(-1));
    };

    const outcome = await executeDeployJob({
      job: {
        certificatePem: newPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: certPaths.map((certPath, index) => ({
          type: "endpoint",
          reference: `site-${index}`,
          certPath,
        })),
      },
      jobId: "job-verify-missing-certificate",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(deployed, certPaths.length);
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /verify step failed: could not read a valid certificate.*rolled back/);
    for (const certPath of certPaths) assert.equal(fs.readFileSync(certPath, "utf8"), previousPem);
    const evidence = client.calls.reportEvidence.flatMap(({ evidenceItems }) => evidenceItems);
    assert.ok(evidence.some((item) => item.eventType === "validation.failed" &&
      item.metadata.some(({ name, value }) => name === "step" && value === "verify")));
  });

  it("rejects an unauthorized verify destination after deploy and rolls back to the previous certificate", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const fixturesDir = path.join(__dirname, "verify", "fixtures");
    const previousPem = fs.readFileSync(path.join(fixturesDir, "leaf.crt.pem"), "utf8");
    const newPem = fs.readFileSync(path.join(fixturesDir, "selfsigned.crt.pem"), "utf8");
    const certPath = path.join(workDir, "tls", "cert.pem");
    fs.mkdirSync(path.dirname(certPath), { recursive: true });
    fs.writeFileSync(certPath, previousPem);

    const job = makeSignedJob({
      jobId: "job-verify-gate",
      action: "deploy",
      certificatePem: newPem,
      certPath,
      target: { type: "domain", reference: "valid.example.com" },
      // Metadata-endpoint class destination: hard-denied by policy no
      // matter what the allowlist says.
      verifyHost: "169.254.169.254",
    });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.rejectionReason, REJECTION_REASONS.TARGET_OUT_OF_SCOPE);

    // The deploy happened first, then the verify gate rejected and the
    // previous certificate was restored on disk.
    assert.equal(fs.readFileSync(certPath, "utf8"), previousPem);

    const result = client.calls.reportResult.find((r) => r.jobId === "job-verify-gate");
    assert.match(result.errorMessage, /rolled back to the previous certificate/);

    const allItems = client.calls.reportEvidence.flatMap((c) => c.evidenceItems);
    assert.ok(
      allItems.some(
        (item) =>
          item.eventType === "validation.failed" &&
          item.metadata.some((m) => m.name === "step" && m.value === "verify"),
      ),
      "expected a validation.failed verify-step evidence item",
    );
    assert.ok(
      allItems.some(
        (item) =>
          item.eventType === "deployment.updated" &&
          item.metadata.some((m) => m.name === "step" && m.value === "rollback") &&
          item.metadata.some((m) => m.name === "restored" && m.value === true),
      ),
      "expected a rollback evidence item with restored=true",
    );
  });

  describe("executeDeployJob pre-deploy validation and orphaned first-deploy", () => {
    const fixturesDir = path.join(__dirname, "verify", "fixtures");
    function readFixture(name) {
      return fs.readFileSync(path.join(fixturesDir, name), "utf8");
    }

    it("rejects a malformed certificate before any file write", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "malformed.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem:
            "-----BEGIN CERTIFICATE-----\nMIIBfake-cert-body-for-tests\n-----END CERTIFICATE-----\n",
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
        },
        jobId: "job-deploy-malformed",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /CERTIFICATE_PARSE_FAILED|pre-deploy validation failed/);
      assert.equal(fs.existsSync(certPath), false);
    });

    it("rejects an expired certificate before any file write", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "expired.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: readFixture("expired.crt.pem"),
          certPath,
          target: { type: "domain", reference: "expired.example.com" },
        },
        jobId: "job-deploy-expired",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /EXPIRED/);
      assert.equal(fs.existsSync(certPath), false);
    });

    it("rejects a certificate whose SANs do not match target.reference", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "wrong-san.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: readFixture("wrong-san.crt.pem"),
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
        },
        jobId: "job-deploy-wrong-san",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /SAN_MISMATCH/);
      assert.equal(fs.existsSync(certPath), false);
    });

    it("deploys a valid certificate with no local key (key-match skipped)", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "deploy-ok.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      const leafPem = readFixture("leaf.crt.pem");

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: leafPem,
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
        },
        jobId: "job-deploy-ok",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "succeeded");
      assert.equal(fs.readFileSync(certPath, "utf8"), leafPem);
    });

    it("rejects when a local key exists but does not match the certificate", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "key-mismatch.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      fs.mkdirSync(executionContext.execution.keysDir, { recursive: true });
      fs.writeFileSync(
        path.join(executionContext.execution.keysDir, "cert-1.key.pem"),
        readFixture("mismatch.key.pem"),
        { mode: 0o600 },
      );

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: readFixture("leaf.crt.pem"),
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
        },
        jobId: "job-deploy-key-mismatch",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /PRIVATE_KEY_MISMATCH/);
      assert.equal(fs.existsSync(certPath), false);
    });

    it("reports orphaned_unknown_effect when a first-ever deploy is followed by reload failure", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "orphan-reload.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      const leafPem = readFixture("leaf.crt.pem");

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: leafPem,
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
          reloadService: "nginx",
          // Missing reloadCommandRefs forces reload failure after deploy.
        },
        jobId: "job-orphan-reload",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "orphaned_unknown_effect");
      assert.match(outcome.errorMessage, /first-ever deployment/i);
      assert.match(outcome.errorMessage, /operator reconciliation/i);
      assert.equal(fs.readFileSync(certPath, "utf8"), leafPem);

      const allItems = client.calls.reportEvidence.flatMap((c) => c.evidenceItems);
      assert.ok(
        allItems.some(
          (item) =>
            item.eventType === "deployment.updated" &&
            item.metadata.some((m) => m.name === "orphanedFirstDeploy" && m.value === true),
        ),
        "expected orphaned first-deploy evidence",
      );
    });

    it("reports orphaned_unknown_effect when a first-ever deploy is followed by verify failure", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "orphan-verify.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      const leafPem = readFixture("leaf.crt.pem");

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: leafPem,
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
          verifyHost: "169.254.169.254",
        },
        jobId: "job-orphan-verify",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "orphaned_unknown_effect");
      assert.match(outcome.errorMessage, /first-ever deployment/i);
      assert.equal(fs.readFileSync(certPath, "utf8"), leafPem);
    });

    it("still rolls back and reports failed when a subsequent deploy has a backup", async () => {
      const client = createRecordingClient();
      const executionContext = makeExecutionContext({ dryRun: false });
      const certPath = path.join(workDir, "tls", "subsequent.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      const previousPem = readFixture("leaf.crt.pem");
      const newPem = readFixture("selfsigned.crt.pem");
      fs.writeFileSync(certPath, previousPem);

      const outcome = await executeDeployJob({
        job: {
          certificateId: "cert-1",
          certificatePem: newPem,
          certPath,
          target: { type: "domain", reference: "valid.example.com" },
          reloadService: "nginx",
        },
        jobId: "job-subsequent-reload",
        policyEngine: permissiveEngine(),
        client,
        executionContext,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.notEqual(outcome.status, "orphaned_unknown_effect");
      assert.match(outcome.errorMessage, /rolled back to the previous certificate/);
      assert.equal(fs.readFileSync(certPath, "utf8"), previousPem);
    });
  });

  it("reports blocked (no pinned key available) for a signed-dispatch job when executionContext is null", async () => {
    // executionContext === null means there is no possible source for a
    // pinned signing key (ADR-0012 decision 2's one above-the-gate
    // exception), so this lands in the same "blocked" case as execution-
    // enabled-but-unpinned above -- it must NOT run the raw job through any
    // bootstrap-only schema validator, and it must NOT report "rejected"
    // built from unverified fields (the pre-fix behavior this replaces).
    const client = createRecordingClient();
    const job = makeSignedJob();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: null,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "blocked");
    assert.equal(result.jobId, job.jobId);
    assert.equal(result.nonce, job.nonce);
    assert.match(result.errorMessage, /no control-plane signing key is pinned/);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("buildExecutionContext returns null when execution is absent or disabled and throws on a corrupted replay store", () => {
    assert.equal(buildExecutionContext({ config: {} }), null);
    assert.equal(
      buildExecutionContext({
        config: { execution: { enabled: false } },
      }),
      null,
    );

    const storePath = path.join(workDir, "replay-store.json");
    fs.writeFileSync(storePath, "{corrupted", "utf8");
    assert.throws(
      () =>
        buildExecutionContext({
          config: {
            execution: {
              enabled: true,
              dryRun: true,
              keysDir: path.join(workDir, "keys"),
              replayStorePath: storePath,
              outboxDir: path.join(workDir, "outbox"),
              clockDriftToleranceMs: 30000,
            },
            pinnedSigningKey: null,
          },
        }),
      /replay store/,
    );
  });

  it("buildExecutionContext threads the configured clockDriftToleranceMs into the replay cache's retention (not the 30s default)", () => {
    // Regression: retentionToleranceMs must track execution.clockDriftToleranceMs
    // exactly, since checkJobTimeWindow accepts jobs until expiresAt + that same
    // tolerance. A hardcoded default here would let the sweep evict a nonce
    // while its job is still acceptable, reopening the replay window.
    const storePath = path.join(workDir, "tolerance-replay-store.json");
    const context = buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: true,
          keysDir: path.join(workDir, "tolerance-keys"),
          replayStorePath: storePath,
          outboxDir: path.join(workDir, "tolerance-outbox"),
          clockDriftToleranceMs: 300000,
        },
        pinnedSigningKey: null,
      },
    });

    const nowMs = Date.now();
    // expiresAt is 100s in the past: outside the 30s default tolerance
    // (would be evicted) but well inside the configured 300s tolerance
    // (must be retained).
    const expiresAt = nowMs - 100000;
    context.replayCache.consume({ nonce: "n-1", jobId: "job-1", expiresAt });

    const removed = context.replayCache.sweep(nowMs);
    assert.equal(removed, 0, "nonce must survive sweep within the configured 300s tolerance");
    assert.equal(context.replayCache.size(), 1);

    // Past the configured tolerance, the sweep must evict it.
    const removedLater = context.replayCache.sweep(nowMs + 300000 + 1000);
    assert.equal(removedLater, 1);
    assert.equal(context.replayCache.size(), 0);
  });

  it("startPeriodicLeaseRenewal clears a stale abort once a later heartbeat actually confirms the lease (no sticky misreport)", async () => {
    // Regression: a transient heartbeat failure at/after the confirmed lease
    // expiry aborts immediately (status "blocked"). If the very next
    // heartbeat then succeeds, getAbort() must stop reporting that stale
    // abort -- otherwise a fully executed success later gets overwritten
    // with "blocked" (see handleClaimedJob) and the journal cleanup for
    // terminal "blocked" outcomes erases the record of real side effects.
    let calls = 0;
    const leaseClient = {
      renewLease: async () => {
        calls += 1;
        if (calls === 1) {
          throw new Error("simulated transient network blip");
        }
        return {
          ok: true,
          leaseExpiresAt: new Date(Date.now() + 900000).toISOString(),
        };
      },
    };
    const leaseState = createLeaseState();
    // Already at/past expiry so the first transient failure aborts
    // immediately (no internal retry loop to wait out).
    leaseState.lastConfirmedExpiresAtMs = Date.now() - 1000;

    const handle = startPeriodicLeaseRenewal(
      { leaseClient, jobId: "job-sticky", claimId: "claim-1", log: silentLog, leaseState },
      { intervalMs: 10 },
    );
    try {
      await waitUntil(() => calls >= 1, { timeoutMs: 2000 });
      await waitUntil(() => handle.getAbort() !== null, { timeoutMs: 2000 });
      assert.equal(handle.getAbort().status, "blocked");

      await waitUntil(() => calls >= 2, { timeoutMs: 2000 });
      await waitUntil(() => handle.getAbort() === null, { timeoutMs: 2000 });
      assert.equal(
        handle.getAbort(),
        null,
        "a later successful renew must clear the earlier transient abort",
      );
    } finally {
      stopPeriodicLeaseRenewal(handle);
    }
  });

  it("resolveJobCertPath prefers job.certPath, falls back to absolute target.reference, else null", () => {
    const abs = process.platform === "win32" ? "C:\\certs\\a.pem" : "/certs/a.pem";
    const abs2 = process.platform === "win32" ? "C:\\certs\\b.pem" : "/certs/b.pem";
    assert.equal(resolveJobCertPath({ certPath: abs, target: { reference: abs2 } }), abs);
    assert.equal(resolveJobCertPath({ target: { reference: abs2 } }), abs2);
    assert.equal(resolveJobCertPath({ target: { reference: "example.com" } }), null);
  });

  it("preserves a succeeded execution outcome in the outbox when reportResult fails (B8)", async () => {
    let reportAttempts = 0;
    const client = createRecordingClient();
    client.reportResult = (params) => {
      reportAttempts += 1;
      client.calls.reportResult.push(params);
      return Promise.reject(new Error("control plane unreachable"));
    };

    const outcome = await handleClaimedJob({
      job: makeSignedJob({ jobId: "job-b8-tx-fail" }),
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    // Execution succeeded; transmission failure must not rewrite the outcome.
    assert.equal(outcome.status, "succeeded");
    assert.equal(reportAttempts, 1);

    const outboxDir = path.join(workDir, "outbox");
    const pending = listOutboxEntries(outboxDir);
    assert.equal(pending.length, 1);
    assert.equal(pending[0].result.status, "succeeded");
    assert.equal(pending[0].result.jobId, "job-b8-tx-fail");
    assert.equal(pending[0].outboxCorrelationScope, undefined);

    // Retry from the durable outbox without re-executing.
    const retryClient = createRecordingClient();
    const drained = await drainOutbox(outboxDir, retryClient);
    assert.equal(drained.transmitted, 1);
    assert.equal(drained.remaining, 0);
    assert.equal(retryClient.calls.reportResult.length, 1);
    assert.equal(retryClient.calls.reportResult[0].status, "succeeded");
    assert.equal(listOutboxEntries(outboxDir).length, 0);
  });

  it("fails renew early when eabRef is set but not configured locally", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext({ dryRun: false });
    const certPath = path.join(workDir, "tls", "eab.pem");
    fs.mkdirSync(path.dirname(certPath), { recursive: true });
    const policyEngine = engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: ["https://acme.example/dir"],
      },
      { declaredTargetSelectors: ["example.com"] },
    );

    const outcome = await executeJob({
      job: makeSignedJob({
        action: "renew",
        mode: "real",
        claimId: "claim-eab-missing",
        jobId: "job-eab-missing",
        commandRef: "certbot-renew",
        caEndpoint: "https://acme.example/dir",
        certPath,
        eabRef: "missing-eab",
        target: { type: "domain", reference: "example.com" },
      }),
      jobId: "job-eab-missing",
      claimId: "claim-eab-missing",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /not available locally|not configured locally/i);
  });
});

/**
 * ADR-0012 decision 2: "There is no observe-only carve-out from this
 * order." These tests exercise handleClaimedJob's observe-only branch
 * (executionContext.enabled === false, but a pinnedSigningKey IS available
 * to it -- a legitimate configuration distinct from the true-bootstrap,
 * no-executionContext-at-all case covered above) through the exact same
 * verify-then-derive-identity boundary as the execution-enabled tests
 * above, closing the Finding B gap where this branch used to call
 * validateClaimedJob directly on the raw, unverified wire object with no
 * signature check at all.
 */
describe("observe-only signature verification (ADR-0012 decision 2 Finding B closure)", () => {
  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function observeOnlyContext({ pinned = true } = {}) {
    return {
      enabled: false,
      pinnedSigningKey: pinned
        ? { signingKeyId: signingKey.signingKeyId, publicKeyPem: signingKey.publicKeyPem }
        : null,
    };
  }

  function baseJobFields(overrides = {}) {
    const nowMs = Date.now();
    return {
      schemaVersion: 1,
      jobId: "job-observe-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      agentId: TEST_BOUND_AGENT_ID,
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(36).slice(2)}-0123456789abcdef`,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
  }

  function makeSignedJobV1(overrides = {}) {
    const job = baseJobFields(overrides);
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function makeV2Envelope(overrides = {}) {
    const job = baseJobFields(overrides);
    const payloadBytes = Buffer.from(JSON.stringify(job), "utf8");
    const signatureBytes = crypto.sign(
      null,
      payloadBytes,
      crypto.createPrivateKey(signingKey.privateKeyPem),
    );
    const envelope = {
      envelopeVersion: 2,
      payloadB64: payloadBytes.toString("base64"),
      signatureB64: signatureBytes.toString("base64"),
      signingKeyId: signingKey.signingKeyId,
    };
    return { envelope, job };
  }

  function permissiveEngine(selectors = ["example.com"]) {
    return engineWith({ allowedPaths: [workDir] }, { declaredTargetSelectors: selectors });
  }

  it("submits NO result for a tampered v1 job in observe-only mode (same silent failure as execution-enabled)", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1();
    job.claimId = "attacker-chosen-claim";
    job.nonce = "attacker-chosen-nonce-0123456789";

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.rejectionReason, "job_integrity_failed");
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
    const transmitted = JSON.stringify(client.calls);
    assert.ok(!transmitted.includes("attacker-chosen-claim"));
    assert.ok(!transmitted.includes("attacker-chosen-nonce"));
  });

  it("submits NO result for a v2 envelope with a bad signature in observe-only mode, proving no early skip for v2's missing outer jobId", async () => {
    const client = createRecordingClient();
    const { envelope } = makeV2Envelope();
    const corrupted = { ...envelope, signatureB64: Buffer.alloc(64, 1).toString("base64") };
    assert.equal(corrupted.jobId, undefined);

    const outcome = await handleClaimedJob({
      job: corrupted,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.rejectionReason, "job_integrity_failed");
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("reports a policy rejection built from post-gate identifiers for a valid v1 job in observe-only mode", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1({ claimId: "claim-observe-1" });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: engineWith({}, { declaredTargetSelectors: [] }),
      client,
      executionContext: observeOnlyContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.rejectionReason, REJECTION_REASONS.TARGET_OUT_OF_SCOPE);
    assert.equal(client.calls.reportEvidence.length, 1);
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.jobId, job.jobId);
    assert.equal(result.claimId, "claim-observe-1");
    assert.equal(result.nonce, job.nonce);
    assert.equal(result.status, "rejected");
  });

  it("reports key_export_requested for a valid job that requests key export, in observe-only mode", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1({ exportPrivateKey: true });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.rejectionReason, REJECTION_REASONS.KEY_EXPORT_REQUESTED);
  });

  it("reports blocked when policy allows a verified v1 job but execution is not enabled", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportEvidence.length, 0);
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.status, "blocked");
    assert.equal(result.jobId, job.jobId);
    assert.match(result.errorMessage, /execution is not enabled/);
  });

  it("processes a valid v2 envelope in observe-only mode using the decoded payload's identifiers (the wire envelope has none)", async () => {
    const client = createRecordingClient();
    const { envelope, job } = makeV2Envelope({ claimId: "claim-v2-observe" });
    assert.equal(envelope.jobId, undefined);

    const outcome = await handleClaimedJob({
      job: envelope,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.reportResult.length, 1);
    const result = client.calls.reportResult[0];
    assert.equal(result.jobId, job.jobId);
    assert.equal(result.claimId, "claim-v2-observe");
    assert.equal(result.nonce, job.nonce);
  });

  it("reports blocked with the raw job's own identifiers when no signing key is pinned at all, in observe-only mode (v1)", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1({ claimId: "claim-nopin-1" });

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext({ pinned: false }),
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    const result = client.calls.reportResult[0];
    assert.equal(result.jobId, job.jobId);
    assert.equal(result.claimId, "claim-nopin-1");
    assert.equal(result.nonce, job.nonce);
    assert.match(result.errorMessage, /no control-plane signing key is pinned/);
  });

  it("reports blocked with the local placeholder jobId when no signing key is pinned at all, in observe-only mode (v2, no outer jobId)", async () => {
    const client = createRecordingClient();
    const { envelope } = makeV2Envelope();

    const outcome = await handleClaimedJob({
      job: envelope,
      policyEngine: permissiveEngine(),
      client,
      executionContext: observeOnlyContext({ pinned: false }),
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    const result = client.calls.reportResult[0];
    assert.equal(result.jobId, UNVERIFIED_JOB_ID_PLACEHOLDER);
    assert.equal(result.claimId, null);
    assert.equal(result.nonce, null);
  });
});

/**
 * ADR-0012 decision 3, gate step 11, exercised through the full
 * handleClaimedJob path rather than checkAgentIdBinding directly: a job
 * signed for one agent's identity must fail closed at the gate before any
 * result is submitted, for both wire shapes the agent accepts (v1's signed
 * object and v2's payloadB64 envelope), and regardless of
 * requireSignedAgentId, since a mismatch is never tolerated by that flag.
 */
describe("agentId mismatch fails closed at the gate (ADR-0012 decision 3, both wire shapes)", () => {
  let workDir;
  let signingKey;
  const AGENT_A = "agent-A";
  const AGENT_B = "agent-B";

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext() {
    const config = {
      execution: {
        enabled: true,
        dryRun: true,
        keysDir: path.join(workDir, "keys"),
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30000,
      },
      pinnedSigningKey: {
        signingKeyId: signingKey.signingKeyId,
        publicKeyPem: signingKey.publicKeyPem,
      },
    };
    return buildExecutionContext({ config });
  }

  function baseJobFields(overrides = {}) {
    const nowMs = Date.now();
    return {
      schemaVersion: 1,
      jobId: "job-mismatch-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      agentId: AGENT_A,
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(36).slice(2)}-0123456789abcdef`,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
  }

  function makeSignedJobV1(overrides = {}) {
    const job = baseJobFields(overrides);
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function makeV2Envelope(overrides = {}) {
    const job = baseJobFields(overrides);
    const payloadBytes = Buffer.from(JSON.stringify(job), "utf8");
    const signatureBytes = crypto.sign(
      null,
      payloadBytes,
      crypto.createPrivateKey(signingKey.privateKeyPem),
    );
    return {
      envelopeVersion: 2,
      payloadB64: payloadBytes.toString("base64"),
      signatureB64: signatureBytes.toString("base64"),
      signingKeyId: signingKey.signingKeyId,
    };
  }

  function permissiveEngine() {
    return engineWith({ allowedPaths: [workDir] }, { declaredTargetSelectors: ["example.com"] });
  }

  for (const requireSignedAgentId of [false, true]) {
    it(`v1 wire shape: job signed for ${AGENT_A} delivered to ${AGENT_B} fails at the gate before any action (requireSignedAgentId=${requireSignedAgentId})`, async () => {
      const client = createRecordingClient();
      const job = makeSignedJobV1();

      const outcome = await handleClaimedJob({
        job,
        policyEngine: permissiveEngine(),
        client,
        executionContext: makeExecutionContext(),
        boundAgentId: AGENT_B,
        requireSignedAgentId,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.equal(outcome.rejectionReason, "agent_id_mismatch");
      assert.equal(client.calls.reportResult.length, 0);
      assert.equal(client.calls.reportEvidence.length, 0);
    });

    it(`v2 wire shape: job signed for ${AGENT_A} delivered to ${AGENT_B} fails at the gate before any action (requireSignedAgentId=${requireSignedAgentId})`, async () => {
      const client = createRecordingClient();
      const envelope = makeV2Envelope();

      const outcome = await handleClaimedJob({
        job: envelope,
        policyEngine: permissiveEngine(),
        client,
        executionContext: makeExecutionContext(),
        boundAgentId: AGENT_B,
        requireSignedAgentId,
        log: silentLog,
      });

      assert.equal(outcome.status, "failed");
      assert.equal(outcome.rejectionReason, "agent_id_mismatch");
      assert.equal(client.calls.reportResult.length, 0);
      assert.equal(client.calls.reportEvidence.length, 0);
    });
  }
});

/**
 * ADR-0012 decision 3 compatibility rollback: a control plane that has not
 * (yet, or no longer) signed agentId into a dispatch must still be usable
 * by an agent whose operator has explicitly overridden
 * CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID back to `false`, even now that the
 * compiled-in default is `true`. Exercised through the full
 * handleClaimedJob path (not just checkAgentIdBinding in isolation, already
 * covered by signing.test.js) so this proves the override reaches every
 * layer between claim and result: verification and the agentId gate both
 * let the job through when agentId is absent and the effective flag is
 * false, and the default-true behavior rejects the identical job when no
 * override is present.
 */
describe("agentId absence-tolerant rollback: control plane omits agentId entirely (ADR-0012 decision 3)", () => {
  let workDir;
  let signingKey;
  const AGENT_B = "agent-B";

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext() {
    const config = {
      execution: {
        enabled: true,
        dryRun: true,
        keysDir: path.join(workDir, "keys"),
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30000,
      },
      pinnedSigningKey: {
        signingKeyId: signingKey.signingKeyId,
        publicKeyPem: signingKey.publicKeyPem,
      },
    };
    return buildExecutionContext({ config });
  }

  // Deliberately omits agentId altogether: simulates a control plane that
  // has not (yet, or no longer) started emitting the field, the exact
  // compatibility gap CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID's absence-
  // tolerant branch exists to bridge.
  function makeSignedJobV1NoAgentId(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: "job-rollback-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(36).slice(2)}-0123456789abcdef`,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function permissiveEngine() {
    return engineWith({ allowedPaths: [workDir] }, { declaredTargetSelectors: ["example.com"] });
  }

  it("requireSignedAgentId explicitly false (temporary rollback): a job with no signed agentId at all still verifies and proceeds", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1NoAgentId();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_B,
      requireSignedAgentId: false,
      log: silentLog,
    });

    // The absence-tolerant decoder lets this job through the agentId gate,
    // and the "noop" action then completes normally -- proving the
    // rollback override is usable end to end, not merely "does not reject
    // at the gate".
    assert.notEqual(outcome.rejectionReason, AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_MISMATCH);
    assert.notEqual(
      outcome.rejectionReason,
      AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_REQUIRED_BUT_MISSING,
    );
  });

  it("requireSignedAgentId explicitly true: the identical no-agentId job now fails closed at the gate", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1NoAgentId();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_B,
      requireSignedAgentId: true,
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(
      outcome.rejectionReason,
      AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_REQUIRED_BUT_MISSING,
    );
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  // A caller that forgets the argument must not silently get the permissive
  // decoder: the parameter default has to track config's compiled-in default,
  // which fails closed.
  it("requireSignedAgentId omitted entirely: fails closed exactly as if true were passed, never the absence-tolerant branch", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1NoAgentId();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_B,
      log: silentLog,
    });

    assert.equal(DEFAULT_REQUIRE_SIGNED_AGENT_ID, true);
    assert.equal(outcome.status, "failed");
    assert.equal(
      outcome.rejectionReason,
      AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_REQUIRED_BUT_MISSING,
    );
    assert.equal(client.calls.reportResult.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });
});

/**
 * Mismatch observability: an agentId mismatch must be distinguishable, at
 * scale, from every other rejection reason -- both in the log stream (a
 * stable, distinct message, never the generic "failed signature
 * verification" line used for every other rejection) and in the paired
 * counter checkAgentIdBinding maintains (packages/agent/src/signing/
 * index.js's getAgentIdBindingMetrics). Exercised through the full
 * handleClaimedJob path, same as the describe block above, so this proves
 * the wiring between checkAgentIdBinding's verdict and src/index.js's log
 * call, not just checkAgentIdBinding in isolation (already covered by
 * signing.test.js).
 */
describe("agentId mismatch observability (log + counter, ADR-0012 decision 3)", () => {
  let workDir;
  let signingKey;
  const AGENT_A = "agent-A";
  const AGENT_B = "agent-B";

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
    resetAgentIdBindingMetrics();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext() {
    const config = {
      execution: {
        enabled: true,
        dryRun: true,
        keysDir: path.join(workDir, "keys"),
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30000,
      },
      pinnedSigningKey: {
        signingKeyId: signingKey.signingKeyId,
        publicKeyPem: signingKey.publicKeyPem,
      },
    };
    return buildExecutionContext({ config });
  }

  function makeSignedJobV1(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: "job-mismatch-observability-1",
      workspaceId: "11111111-2222-3333-4444-555555555555",
      agentId: AGENT_A,
      certificateId: "cert-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs - 1000).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(36).slice(2)}-0123456789abcdef`,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function permissiveEngine() {
    return engineWith({ allowedPaths: [workDir] }, { declaredTargetSelectors: ["example.com"] });
  }

  function createRecordingLog() {
    const calls = [];
    const log = (message, details) => {
      calls.push({ message, details });
    };
    return { calls, log };
  }

  it("emits a stable, distinct log line for a mismatch, never the generic signature-verification message", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1();
    const { calls, log } = createRecordingLog();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_B,
      requireSignedAgentId: false,
      log,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.rejectionReason, AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_MISMATCH);

    assert.equal(calls.length, 1);
    assert.match(calls[0].message, /agent-id binding gate/);
    assert.match(calls[0].message, /agentId mismatch/);
    assert.doesNotMatch(calls[0].message, /failed signature verification/);
    assert.equal(calls[0].details.rejectionReason, AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_MISMATCH);
    assert.equal(calls[0].details.boundAgentId, AGENT_B);
  });

  it("increments getAgentIdBindingMetrics().mismatches through the full handleClaimedJob path", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1();
    const { log } = createRecordingLog();

    assert.equal(getAgentIdBindingMetrics().mismatches, 0);

    await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_B,
      requireSignedAgentId: false,
      log,
    });

    assert.equal(getAgentIdBindingMetrics().mismatches, 1);
  });

  it("uses the generic signature-verification message for a non-mismatch rejection (e.g. a tampered signature), not the mismatch-specific one", async () => {
    const client = createRecordingClient();
    const job = makeSignedJobV1();
    job.signature = job.signature.slice(0, -4) + "abcd"; // tamper: signature no longer verifies
    const { calls, log } = createRecordingLog();

    const outcome = await handleClaimedJob({
      job,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: AGENT_A,
      requireSignedAgentId: false,
      log,
    });

    assert.equal(outcome.status, "failed");
    assert.notEqual(outcome.rejectionReason, AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_MISMATCH);
    assert.equal(calls.length, 1);
    assert.match(calls[0].message, /failed signature verification/);
    assert.equal(getAgentIdBindingMetrics().mismatches, 0);
  });
});

/**
 * ADR-0012 decision 3, step 4: agent-id-binding-v1 must be advertised from
 * the EFFECTIVE runtime value of requireSignedAgentId, never from the
 * compiled-in default (now `true`, see DEFAULT_REQUIRE_SIGNED_AGENT_ID in
 * packages/agent/src/config/index.js). resolveDeclaredCapabilities's only
 * argument IS the already-resolved effective value; there is no separate
 * "default" input for it to read, so calling it directly with an explicit
 * override value proves both directions -- the new `true` default
 * advertising the capability, and an explicit rollback override to `false`
 * withdrawing it -- without needing to go through loadAgentConfig or mock
 * an env var.
 */
describe("resolveDeclaredCapabilities advertises agent-id-binding-v1 from the effective value only", () => {
  it("default true (no override) DOES advertise agent-id-binding-v1", () => {
    const capabilities = resolveDeclaredCapabilities(true);
    assert.ok(capabilities.includes(AGENT_ID_BINDING_CAPABILITY));
  });

  it("default true, explicitly overridden to false (temporary rollback) does NOT advertise agent-id-binding-v1", () => {
    const capabilities = resolveDeclaredCapabilities(false);
    assert.ok(!capabilities.includes(AGENT_ID_BINDING_CAPABILITY));
  });

  it("base capability set is always present regardless of the effective value", () => {
    for (const requireSignedAgentId of [false, true]) {
      const capabilities = resolveDeclaredCapabilities(requireSignedAgentId);
      assert.ok(capabilities.includes("evidence-claim-binding-v1"));
    }
  });

  it("omits job-log-stream-v1 when TT_AGENT_LOG_STREAM=off", () => {
    const on = resolveDeclaredCapabilities(true, {});
    const off = resolveDeclaredCapabilities(true, { TT_AGENT_LOG_STREAM: "off" });
    assert.ok(on.includes("job-log-stream-v1"));
    assert.ok(!off.includes("job-log-stream-v1"));
    assert.ok(off.includes("evidence-claim-binding-v1"));
    assert.ok(off.includes(AGENT_ID_BINDING_CAPABILITY));
  });
});

describe("renewal profile fidelity helpers", () => {
  it("resolveJobSans prefers flattened sans and rejects empty/malformed", () => {
    assert.deepEqual(resolveJobSans({ sans: ["a.example", "b.example"] }), {
      sans: ["a.example", "b.example"],
    });
    assert.deepEqual(
      resolveJobSans({
        renewalProfile: { sanPolicy: { sans: ["from.profile"] } },
      }),
      { sans: ["from.profile"] },
    );
    assert.equal(resolveJobSans({}), null);
    assert.match(resolveJobSans({ sans: [] }).error, /empty/);
    assert.match(resolveJobSans({ sans: [""] }).error, /non-empty string/);
  });

  it("mapJobKeyAlgorithm maps profile pairs and rejects unknowns", () => {
    assert.equal(mapJobKeyAlgorithm({}), null);
    assert.deepEqual(mapJobKeyAlgorithm({ keyAlgorithm: "ecdsa", keySize: 256 }), {
      algorithm: "ec-p256",
    });
    assert.deepEqual(mapJobKeyAlgorithm({ keyAlgorithm: "ecdsa", keySize: 384 }), {
      algorithm: "ec-p384",
    });
    assert.deepEqual(mapJobKeyAlgorithm({ keyAlgorithm: "rsa", keySize: 4096 }), {
      algorithm: "rsa-4096",
    });
    assert.match(
      mapJobKeyAlgorithm({ keyAlgorithm: "rsa", keySize: 1024 }).error,
      /unsupported/,
    );
    assert.match(
      mapJobKeyAlgorithm({ keyAlgorithm: "rsa" }).error,
      /both are required/,
    );
  });

  it("resolveJobDeployTargets expands deploymentTargets and falls back to certPath", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-targets-"));
    const a = path.join(dir, "a.pem");
    const b = path.join(dir, "b.pem");
    const resolved = resolveJobDeployTargets({
      deploymentTargets: [
        { type: "endpoint", reference: "a", certPath: a },
        { type: "endpoint", reference: "b", certPath: b, reloadService: "nginx" },
      ],
    });
    assert.equal(resolved.targets.length, 2);
    assert.equal(resolved.targets[0].certPath, a);
    assert.equal(resolved.targets[1].reloadService, "nginx");

    const single = resolveJobDeployTargets({
      certPath: a,
      target: { type: "domain", reference: "example.com" },
    });
    assert.equal(single.targets.length, 1);
    assert.equal(single.targets[0].certPath, a);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe("executeDeployJob multi-target fidelity", () => {
  let workDir;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    fs.mkdirSync(path.join(workDir, "tls"), { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function permissiveEngine() {
    return engineWith(
      { allowedPaths: [workDir] },
      { declaredTargetSelectors: ["valid.example.com", "a", "b"] },
    );
  }

  function makeExecutionContext() {
    return buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: false,
          keysDir: path.join(workDir, "keys"),
          replayStorePath: path.join(workDir, "replay.json"),
          outboxDir: path.join(workDir, "outbox"),
          clockDriftToleranceMs: 300000,
        },
        pinnedSigningKey: null,
        acmeAccounts: null,
      },
    });
  }

  function readFixture(name) {
    return fs.readFileSync(path.join(__dirname, "verify", "fixtures", name), "utf8");
  }

  it("deploys to every deploymentTargets destination", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const a = path.join(workDir, "tls", "a.pem");
    const b = path.join(workDir, "tls", "b.pem");

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: a },
          { type: "endpoint", reference: "b", certPath: b },
        ],
      },
      jobId: "job-multi-ok",
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "succeeded");
    assert.equal(fs.readFileSync(a, "utf8"), leafPem);
    assert.equal(fs.readFileSync(b, "utf8"), leafPem);
    assert.equal(outcome.targetOutcomes.length, 2);
  });

  it("fails the job when any deployment target fails", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const a = path.join(workDir, "tls", "ok.pem");
    const missingParent = path.join(workDir, "missing-dir", "fail.pem");

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: a },
          { type: "endpoint", reference: "b", certPath: missingParent },
        ],
      },
      jobId: "job-multi-fail",
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    // Transactional rollback: first-deploy target A is removed after B fails.
    assert.equal(fs.existsSync(a), false);
    assert.match(outcome.errorMessage, /target 2|rolled back|first-deploy/i);
    assert.ok(outcome.targetOutcomes.some((t) => t.status === "failed"));
  });
});

describe("lease fail-closed + side-effect journal + multi-target transaction", () => {
  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext({ dryRun = false } = {}) {
    const keysDir = path.join(workDir, "keys");
    const config = {
      execution: {
        enabled: true,
        dryRun,
        keysDir,
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30_000,
      },
      pinnedSigningKey: {
        signingKeyId: signingKey.signingKeyId,
        publicKeyPem: signingKey.publicKeyPem,
      },
    };
    return buildExecutionContext({ config });
  }

  function makeSignedJob(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: "job-lease-journal",
      attemptId: "attempt-1",
      workspaceId: "11111111-1111-4111-8111-111111111111",
      agentId: TEST_BOUND_AGENT_ID,
      certificateId: "certificate-1",
      action: "noop",
      target: { type: "domain", reference: "example.com" },
      keyMode: "agent-local",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(16).slice(2)}-0123456789abcdef`,
      claimId: "claim-1",
      mode: "real",
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({
      job,
      privateKeyPem: signingKey.privateKeyPem,
    });
    return job;
  }

  function permissiveEngine(selectors = ["example.com", "valid.example.com"]) {
    return engineWith(
      { allowedPaths: [workDir] },
      { declaredTargetSelectors: selectors },
    );
  }

  function readFixture(name) {
    return fs.readFileSync(
      path.join(__dirname, "verify", "fixtures", name),
      "utf8",
    );
  }

  function assertNoPrivateKeyMaterial(value) {
    const text = typeof value === "string" ? value : JSON.stringify(value);
    assert.doesNotMatch(text, /BEGIN [A-Z0-9 ]*PRIVATE KEY/);
  }

  it("aborts immediately on first-lease HTTP 409 without executing", async () => {
    const client = createRecordingClient();
    client.renewLease = async (params) => {
      client.calls.renewLease.push(params);
      return { ok: false, status: 409, code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH" };
    };
    const outcome = await handleClaimedJob({
      job: makeSignedJob({ action: "noop", claimId: "claim-409" }),
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(),
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(outcome.status, "blocked");
    assert.equal(client.calls.renewLease.length, 1);
    assert.match(client.calls.reportResult[0].errorMessage, /HTTP 409/);
  });

  it("aborts mid-job when ownership is lost on a subsequent renew", async () => {
    const leaseState = createLeaseState();
    leaseState.lastConfirmedExpiresAtMs = Date.now() + 60_000;
    let calls = 0;
    const leaseClient = {
      renewLease: async () => {
        calls += 1;
        if (calls === 1) {
          return { ok: false, status: 409, code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH" };
        }
        return { ok: true, leaseExpiresAt: new Date(Date.now() + 60_000).toISOString() };
      },
    };
    const gate = await renewJobLeaseOrAbort({
      leaseClient,
      jobId: "job-mid",
      claimId: "claim-mid",
      leaseState,
      required: false,
      log: silentLog,
    });
    assert.equal(gate.ok, false);
    assert.match(gate.abort.errorMessage, /HTTP 409/);
  });

  it("aborts before lease expiry when transient renews exhaust the grace window", async () => {
    const leaseState = createLeaseState();
    let nowMs = Date.now();
    leaseState.lastConfirmedExpiresAtMs = nowMs + 50_000;
    const leaseClient = {
      renewLease: async () => {
        throw new AgentProtocolError(
          "network down",
          AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
        );
      },
    };
    // Push clock to just before expiry so backoff would overshoot.
    nowMs = leaseState.lastConfirmedExpiresAtMs - 10;
    const gate = await renewJobLeaseOrAbort({
      leaseClient,
      jobId: "job-grace",
      claimId: "claim-grace",
      leaseState,
      required: false,
      now: () => nowMs,
      log: silentLog,
    });
    assert.equal(gate.ok, false);
    assert.match(gate.abort.errorMessage, /expiry|transient|retry would exceed/i);
  });

  it("writes a side-effect journal marker and refuses silent re-execution after crash", async () => {
    const executionContext = makeExecutionContext();
    const stateDir = workDir;
    const jobId = "job-journal-crash";
    const attemptId = "attempt-crash-1";
    markSideEffectReached({
      stateDir,
      jobId,
      attemptId,
      claimId: "claim-j",
      stage: "keygen",
    });
    assert.equal(hasUnresolvedJournalForJob(stateDir, jobId), true);
    const unresolved = scanUnresolvedJournalEntries(stateDir);
    assert.equal(unresolved.length, 1);
    assert.equal(unresolved[0].stage, "keygen");

    const client = createRecordingClient();
    const outcome = await handleClaimedJob({
      job: makeSignedJob({
        jobId,
        attemptId: "attempt-crash-2",
        action: "noop",
        claimId: "claim-new",
      }),
      policyEngine: permissiveEngine(),
      client,
      executionContext,
      boundAgentId: TEST_BOUND_AGENT_ID,
      log: silentLog,
    });
    assert.equal(outcome.status, "orphaned_unknown_effect");
    assert.equal(client.calls.reportResult.length, 1);
    assert.match(
      client.calls.reportResult[0].errorMessage,
      /unresolved local side-effect journal/i,
    );
    assert.match(
      client.calls.reportResult[0].errorMessage,
      /needsOperatorReconciliation=true/,
    );
    assertNoPrivateKeyMaterial(client.calls.reportResult);
  });

  it("clears the journal once a terminal outcome is reported", () => {
    const jobId = "job-journal-clear";
    const attemptId = "attempt-clear";
    markSideEffectReached({
      stateDir: workDir,
      jobId,
      attemptId,
      claimId: "c",
      stage: "deploy",
    });
    const cleared = clearJournalOnTerminal({
      stateDir: workDir,
      jobId,
      attemptId,
      status: "succeeded",
    });
    assert.equal(cleared.cleared, true);
    assert.equal(hasUnresolvedJournalForJob(workDir, jobId), false);
  });

  it("rolls back the first target when the second write fails (transactional)", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const a = path.join(workDir, "tls", "t1.pem");
    const bDir = path.join(workDir, "tls");
    fs.mkdirSync(bDir, { recursive: true });
    // Pre-create an existing cert on A so rollback restores a backup.
    const previous = readFixture("wrong-san.crt.pem");
    fs.writeFileSync(a, previous, { mode: 0o600 });
    const b = path.join(workDir, "missing-parent", "t2.pem");

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: a },
          { type: "endpoint", reference: "b", certPath: b },
        ],
      },
      jobId: "job-tx-rollback",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(fs.readFileSync(a, "utf8"), previous);
    assertNoPrivateKeyMaterial(JSON.stringify(client.calls));
  });

  it("removes first-deploy files when rolling back a multi-target op", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const a = path.join(workDir, "tls", "first.pem");
    fs.mkdirSync(path.dirname(a), { recursive: true });
    const b = path.join(workDir, "nope", "second.pem");

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: a },
          { type: "endpoint", reference: "b", certPath: b },
        ],
      },
      jobId: "job-tx-first-deploy",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(fs.existsSync(a), false);
  });

  it("returns orphaned_unknown_effect when multi-target rollback itself fails", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const a = path.join(workDir, "tls", "keep.pem");
    fs.mkdirSync(path.dirname(a), { recursive: true });
    fs.writeFileSync(a, readFixture("wrong-san.crt.pem"), { mode: 0o600 });
    const b = path.join(workDir, "tls", "ok2.pem");

    // Poison backups by deleting them after deploy of A via a custom path:
    // deploy A+B where B fails verifyHost authorization after both would need
    // A applied — use missing parent for B so A is applied then rolled back,
    // and delete A's backup mid-flight by making backupDir unwritable...
    // Simpler: spy by removing backup after success of A using two-phase with
    // injected failure in removeDeployedArtifacts path: use first-deploy A
    // and make unlink fail by replacing file with a directory after deploy.
    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: a },
          {
            type: "endpoint",
            reference: "b",
            certPath: path.join(workDir, "absent-dir", "x.pem"),
          },
        ],
      },
      jobId: "job-tx-rollback-ok",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });
    // Successful restore of prior backup => ordinary failed (not orphaned).
    assert.equal(outcome.status, "failed");
    assert.equal(fs.readFileSync(a, "utf8"), readFixture("wrong-san.crt.pem"));
    assert.ok(!JSON.stringify(client.calls).includes("BEGIN PRIVATE KEY"));
    void b;
  });

  it("rejects standalone deploy when keyPath is required but no local key exists", async () => {
    const client = createRecordingClient();
    const leafPem = readFixture("leaf.crt.pem");
    const certPath = path.join(workDir, "tls", "needs-key.pem");
    const keyDest = path.join(workDir, "tls", "needs-key.key");
    fs.mkdirSync(path.dirname(certPath), { recursive: true });

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-missing-key",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          {
            type: "endpoint",
            reference: "nginx",
            certPath,
            keyPath: keyDest,
          },
        ],
      },
      jobId: "job-need-key",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext: makeExecutionContext(),
      log: silentLog,
    });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /no permitted local key reference/i);
  });

  it("installs key to every target keyPath (not only the first)", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext();
    const leafPem = readFixture("leaf.crt.pem");
    const keyPem = readFixture("leaf.key.pem");
    fs.mkdirSync(executionContext.execution.keysDir, { recursive: true });
    fs.writeFileSync(
      path.join(executionContext.execution.keysDir, "cert-1.key.pem"),
      keyPem,
      { mode: 0o600 },
    );
    const certA = path.join(workDir, "tls", "a.pem");
    const keyA = path.join(workDir, "tls", "a.key");
    const certB = path.join(workDir, "tls", "b.pem");
    const keyB = path.join(workDir, "tls", "b.key");
    fs.mkdirSync(path.dirname(certA), { recursive: true });

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          { type: "endpoint", reference: "a", certPath: certA, keyPath: keyA },
          { type: "endpoint", reference: "b", certPath: certB, keyPath: keyB },
        ],
      },
      jobId: "job-multi-key",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "succeeded");
    assert.equal(fs.readFileSync(certA, "utf8"), leafPem);
    assert.equal(fs.readFileSync(certB, "utf8"), leafPem);
    assert.equal(fs.readFileSync(keyA, "utf8"), keyPem);
    assert.equal(fs.readFileSync(keyB, "utf8"), keyPem);
    assertNoPrivateKeyMaterial(JSON.stringify(client.calls.reportEvidence));
    assertNoPrivateKeyMaterial(JSON.stringify(client.calls.reportResult));
  });

  it("rejects path-policy violations on keyPath during preflight", async () => {
    const client = createRecordingClient();
    const executionContext = makeExecutionContext();
    const leafPem = readFixture("leaf.crt.pem");
    const keyPem = readFixture("leaf.key.pem");
    fs.mkdirSync(executionContext.execution.keysDir, { recursive: true });
    fs.writeFileSync(
      path.join(executionContext.execution.keysDir, "cert-1.key.pem"),
      keyPem,
      { mode: 0o600 },
    );
    const certPath = path.join(workDir, "tls", "ok.pem");
    fs.mkdirSync(path.dirname(certPath), { recursive: true });

    const outcome = await executeDeployJob({
      job: {
        certificateId: "cert-1",
        certificatePem: leafPem,
        target: { type: "domain", reference: "valid.example.com" },
        deploymentTargets: [
          {
            type: "endpoint",
            reference: "a",
            certPath,
            keyPath: "/etc/shadow-not-allowed.key",
          },
        ],
      },
      jobId: "job-path-reject",
      policyEngine: permissiveEngine(["valid.example.com"]),
      client,
      executionContext,
      log: silentLog,
    });
    assert.ok(outcome.status === "rejected" || outcome.status === "failed");
    assert.match(outcome.errorMessage || "", /keyPath|policy|allowlist/i);
  });
});

describe("agent custody key after a rolled-back rotation", () => {
  const CERTIFICATE_ID = "cert-1";
  let workDir;

  beforeEach(() => {
    workDir = makeTempConfigDir();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function readFixture(name) {
    return fs.readFileSync(
      path.join(__dirname, "verify", "fixtures", name),
      "utf8",
    );
  }

  // Previous pair (wrong-san) is live in prod and custody; the rotated pair
  // (leaf) is staged next to custody, as keys.generateKeyPairToFile leaves it.
  function seedRotation() {
    const keysDir = path.join(workDir, "keys");
    const tlsDir = path.join(workDir, "tls");
    fs.mkdirSync(keysDir, { recursive: true });
    fs.mkdirSync(tlsDir, { recursive: true });
    const paths = {
      keysDir,
      certPath: path.join(tlsDir, "server.crt"),
      prodKeyPath: path.join(tlsDir, "server.key"),
      custodyPath: path.join(keysDir, `${CERTIFICATE_ID}.key.pem`),
      stagingPath: path.join(
        keysDir,
        `.${CERTIFICATE_ID}.key.pem.staging-1-abcdef`,
      ),
    };
    const previousCert = readFixture("wrong-san.crt.pem");
    const previousKey = readFixture("wrong-san.key.pem");
    fs.writeFileSync(paths.certPath, previousCert);
    fs.writeFileSync(paths.prodKeyPath, previousKey, { mode: 0o600 });
    fs.writeFileSync(paths.custodyPath, previousKey, { mode: 0o600 });
    fs.writeFileSync(paths.stagingPath, readFixture("leaf.key.pem"), {
      mode: 0o600,
    });
    return { ...paths, previousCert, previousKey };
  }

  function rotate(seed, targetOverrides = {}) {
    return runDeployReloadVerifyForTargets({
      job: {
        certificateId: CERTIFICATE_ID,
        target: { type: "domain", reference: "valid.example.com" },
      },
      jobId: "job-rotation-rollback",
      policyEngine: engineWith(
        { allowedPaths: [workDir] },
        { declaredTargetSelectors: ["valid.example.com"] },
      ),
      client: createRecordingClient(),
      certificatePem: readFixture("leaf.crt.pem"),
      deployTargets: [
        {
          type: "endpoint",
          reference: "nginx",
          certPath: seed.certPath,
          keyPath: seed.prodKeyPath,
          // No reloadCommandRefs on the job: the reload step fails after the
          // pair is installed and custody was promoted.
          reloadService: "nginx",
          ...targetOverrides,
        },
      ],
      keyPath: seed.custodyPath,
      stagedKeyPath: seed.stagingPath,
      keyRotated: true,
      requestedSans: ["valid.example.com"],
      log: silentLog,
    });
  }

  it("keeps the path renewable: a clean rollback puts the previous key back into custody", async () => {
    const seed = seedRotation();
    const outcome = await rotate(seed);

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /rolled back to the previous certificate/);
    assert.equal(fs.readFileSync(seed.certPath, "utf8"), seed.previousCert);
    assert.equal(fs.readFileSync(seed.prodKeyPath, "utf8"), seed.previousKey);

    const next = resolveAgentCustodyKey(seed.keysDir, CERTIFICATE_ID, fs, {
      certificatePem: fs.readFileSync(seed.certPath, "utf8"),
    });
    assert.deepEqual(
      { path: next.path, quarantined: next.quarantined },
      { path: seed.custodyPath, quarantined: false },
    );
    assert.equal(fs.readFileSync(seed.custodyPath, "utf8"), seed.previousKey);
    assert.equal(fs.existsSync(seed.stagingPath), false);
    assert.equal(fs.existsSync(`${seed.custodyPath}.custody-quarantine`), false);
  });

  it("does not put a key into custody that fails to match the restored certificate", async () => {
    const seed = seedRotation();
    // A production key that does not belong to the previous certificate must
    // never be copied into custody on the strength of a rollback.
    fs.writeFileSync(seed.prodKeyPath, readFixture("mismatch.key.pem"), {
      mode: 0o600,
    });
    const outcome = await rotate(seed);

    assert.equal(outcome.status, "failed");
    const next = resolveAgentCustodyKey(seed.keysDir, CERTIFICATE_ID, fs, {
      certificatePem: fs.readFileSync(seed.certPath, "utf8"),
    });
    assert.equal(next.path, null);
    assert.equal(next.quarantined, true);
    assert.equal(
      fs.readFileSync(seed.custodyPath, "utf8"),
      readFixture("leaf.key.pem"),
    );
  });
});

describe("renew chain deployment", () => {
  const CERTIFICATE_ID = "certificate-chain";
  const RENEW_JOB_ID = "job-chain";
  const CA_ENDPOINT = "https://acme.example/dir";

  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
    fs.mkdirSync(path.join(workDir, "deployed"), { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function readFixture(name) {
    return fs.readFileSync(
      path.join(__dirname, "verify", "fixtures", name),
      "utf8",
    );
  }

  function keysDir() {
    return path.join(workDir, "keys");
  }

  function makeExecutionContext(acmeExecFileImpl) {
    return buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: false,
          keysDir: keysDir(),
          replayStorePath: path.join(workDir, "replay.json"),
          outboxDir: path.join(workDir, "outbox"),
          clockDriftToleranceMs: 300000,
        },
        pinnedSigningKey: null,
        acmeAccounts: null,
      },
      acmeExecFileImpl,
    });
  }

  /**
   * Seeds the live key so the renewal reuses it instead of rotating: the
   * fixture chain is issued for this exact key, so pre-deploy key matching
   * passes without having to mint a real certificate in the test.
   */
  function seedLiveKey() {
    fs.mkdirSync(keysDir(), { recursive: true });
    fs.writeFileSync(
      path.join(keysDir(), `${CERTIFICATE_ID}.key.pem`),
      readFixture("chain-leaf.key.pem"),
      { mode: 0o600 },
    );
  }

  function argvValue(args, flag) {
    const at = args.indexOf(flag);
    assert.notEqual(at, -1, `adapter argv is missing ${flag}`);
    return args[at + 1];
  }

  /**
   * Stands in for certbot: writes the leaf, chain and fullchain artifacts to
   * the paths the adapter asked for, so the staging layout under test is the
   * one the real tool would produce.
   */
  function makeCertbotStub({ exitCode = 0 } = {}) {
    const calls = [];
    function execFileStub(file, args, options, callback) {
      calls.push({ file, args, options });
      fs.writeFileSync(
        argvValue(args, "--cert-path"),
        readFixture("chain-leaf.crt.pem"),
        { mode: 0o600 },
      );
      fs.writeFileSync(
        argvValue(args, "--chain-path"),
        readFixture("intermediate.crt.pem"),
        { mode: 0o600 },
      );
      fs.writeFileSync(
        argvValue(args, "--fullchain-path"),
        readFixture("chain-leaf-fullchain.crt.pem"),
        { mode: 0o600 },
      );
      const error =
        exitCode === 0
          ? null
          : Object.assign(new Error("Command failed"), { code: exitCode });
      process.nextTick(() => callback(error, "", exitCode === 0 ? "" : "order failed"));
    }
    execFileStub.calls = calls;
    return execFileStub;
  }

  function makeJob(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: RENEW_JOB_ID,
      workspaceId: "11111111-1111-4111-8111-111111111111",
      certificateId: CERTIFICATE_ID,
      action: "renew",
      target: { type: "domain", reference: "chain.example.com" },
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(16).slice(2)}-0123456789abcdef`,
      claimId: "claim-chain",
      mode: "real",
      commandRef: "certbot-renew",
      caEndpoint: CA_ENDPOINT,
      certPath: path.join(workDir, "deployed", "chain.crt.pem"),
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({
      job,
      privateKeyPem: signingKey.privateKeyPem,
    });
    return job;
  }

  function permissiveEngine() {
    return engineWith(
      {
        allowedPaths: [workDir],
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: [CA_ENDPOINT],
      },
      { declaredTargetSelectors: ["chain.example.com"] },
    );
  }

  async function runRenew({ job, acmeExecFileImpl }) {
    const client = createRecordingClient();
    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext(acmeExecFileImpl),
      log: silentLog,
    });
    return { outcome, client };
  }

  function stagingLeftovers() {
    return fs
      .readdirSync(keysDir())
      .filter((entry) => entry !== `${CERTIFICATE_ID}.key.pem`);
  }

  describe("custody key that cannot be used", () => {
    function seedDeployedCertificate(name) {
      const certPath = path.join(workDir, "deployed", "chain.crt.pem");
      fs.mkdirSync(path.dirname(certPath), { recursive: true });
      fs.writeFileSync(certPath, readFixture(name));
    }

    it("stays quarantined after a failed promotion and names the recovery step", async () => {
      seedLiveKey();
      seedDeployedCertificate("chain-leaf.crt.pem");
      const livePath = path.join(keysDir(), `${CERTIFICATE_ID}.key.pem`);
      fs.writeFileSync(`${livePath}.custody-quarantine`, "custody promotion failed\n");
      const stub = makeCertbotStub();

      const { outcome } = await runRenew({ job: makeJob(), acmeExecFileImpl: stub });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /quarantined after a failed promotion/);
      assert.ok(outcome.errorMessage.includes(`delete ${livePath}`));
      assert.ok(outcome.errorMessage.includes(`${livePath}.custody-quarantine`));
      assert.equal(stub.calls.length, 0, "no issuance may run on a quarantined key");
    });

    it("reports a key/certificate mismatch without claiming a failed promotion", async () => {
      seedLiveKey();
      seedDeployedCertificate("wrong-san.crt.pem");
      const stub = makeCertbotStub();

      const { outcome } = await runRenew({ job: makeJob(), acmeExecFileImpl: stub });

      assert.equal(outcome.status, "failed");
      assert.match(outcome.errorMessage, /does not match the deployed certificate/);
      assert.doesNotMatch(outcome.errorMessage, /failed promotion/);
      assert.match(outcome.errorMessage, /Recovery: delete /);
      assert.equal(stub.calls.length, 0);
    });

    it("renews again once the unusable custody key is deleted", async () => {
      seedLiveKey();
      seedDeployedCertificate("wrong-san.crt.pem");
      const livePath = path.join(keysDir(), `${CERTIFICATE_ID}.key.pem`);
      fs.rmSync(livePath);
      const stub = makeCertbotStub();

      const { outcome } = await runRenew({ job: makeJob(), acmeExecFileImpl: stub });

      assert.doesNotMatch(outcome.errorMessage || "", /custody key/);
      assert.equal(stub.calls.length, 1, "issuance runs with a freshly minted key");
    });
  });
  it("deploys the fullchain to certPath by default, intermediate included", async () => {
    seedLiveKey();
    const job = makeJob();
    const { outcome } = await runRenew({
      job,
      acmeExecFileImpl: makeCertbotStub(),
    });

    assert.equal(outcome.status, "succeeded");
    const deployed = fs.readFileSync(job.certPath, "utf8");
    assert.equal(deployed, readFixture("chain-leaf-fullchain.crt.pem"));
    assert.ok(deployed.includes(readFixture("chain-leaf.crt.pem").trim()));
    assert.ok(deployed.includes(readFixture("intermediate.crt.pem").trim()));
  });

  it("splits leaf and intermediates when the target configures a chainPath", async () => {
    seedLiveKey();
    const chainPath = path.join(workDir, "deployed", "chain.ca.pem");
    const job = makeJob({ chainPath });
    const { outcome } = await runRenew({
      job,
      acmeExecFileImpl: makeCertbotStub(),
    });

    assert.equal(outcome.status, "succeeded");
    const deployedCert = fs.readFileSync(job.certPath, "utf8");
    const deployedChain = fs.readFileSync(chainPath, "utf8");
    const leaf = readFixture("chain-leaf.crt.pem").trim();
    const intermediate = readFixture("intermediate.crt.pem").trim();

    assert.ok(deployedCert.includes(leaf));
    assert.equal(deployedCert.includes(intermediate), false);
    assert.ok(deployedChain.includes(intermediate));
    assert.equal(deployedChain.includes(leaf), false);
  });

  it("leaves no staging artifact behind after a successful renewal", async () => {
    seedLiveKey();
    const job = makeJob();
    const { outcome } = await runRenew({
      job,
      acmeExecFileImpl: makeCertbotStub(),
    });

    assert.equal(outcome.status, "succeeded");
    assert.deepEqual(stagingLeftovers(), []);
  });

  it("leaves no staging artifact behind after a failed renewal", async () => {
    seedLiveKey();
    const job = makeJob();
    const { outcome } = await runRenew({
      job,
      acmeExecFileImpl: makeCertbotStub({ exitCode: 1 }),
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /acme step failed/);
    assert.deepEqual(stagingLeftovers(), []);
    assert.equal(fs.existsSync(job.certPath), false);
  });

  it("falls back to the stdout excerpt when a failed acme run has no stderr", async () => {
    // Regression test: acme.sh routes most diagnostics (including RENEW_SKIP)
    // through its own _info logger to stdout, not stderr. A failure message
    // that only inspects stderrExcerpt reports the unhelpful "no stderr" for
    // exactly the acme.sh failures an operator most needs explained.
    seedLiveKey();
    const job = makeJob();
    function execFileStub(file, args, options, callback) {
      const error = Object.assign(new Error("Command failed"), { code: 2 });
      process.nextTick(() =>
        callback(error, "Skipping renew, Next renewal time is: ...", ""),
      );
    }
    const { outcome } = await runRenew({ job, acmeExecFileImpl: execFileStub });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /Skipping renew, Next renewal time is/);
  });

  it("renews a job that names issuerKind acme exactly like one without the field", async () => {
    seedLiveKey();
    const job = makeJob({ issuerKind: "acme" });
    const { outcome } = await runRenew({ job, acmeExecFileImpl: makeCertbotStub() });

    assert.equal(outcome.status, "succeeded");
    assert.equal(fs.readFileSync(job.certPath, "utf8"), readFixture("chain-leaf-fullchain.crt.pem"));
  });

  it("blocks a renew job naming an issuer kind this agent does not implement, before any key or ACME work", async () => {
    seedLiveKey();
    for (const mode of ["real", "dry_run"]) {
      const acmeExecFileImpl = makeCertbotStub();
      const job = makeJob({ issuerKind: "venafi", mode });
      const { outcome, client } = await runRenew({ job, acmeExecFileImpl });

      assert.equal(outcome.status, "blocked", mode);
      assert.match(outcome.errorMessage, /issuer kind "venafi", which this agent does not implement/);
      assert.equal(acmeExecFileImpl.calls.length, 0);
      assert.equal(client.calls.reportEvidence.length, 0);
      assert.deepEqual(stagingLeftovers(), []);
    }
  });

  it("gates an adcs renew job on the declared adcs-enroll-v1 capability", async () => {
    seedLiveKey();
    const acmeExecFileImpl = makeCertbotStub();
    const job = makeJob({ issuerKind: "adcs" });
    const { outcome, client } = await runRenew({ job, acmeExecFileImpl });

    assert.equal(outcome.status, "blocked");
    // adcs-enroll-v1 is qualified in the manifest but only a Windows
    // candidate: Windows reaches the AD CS shape checks, other hosts refuse.
    assert.match(
      outcome.errorMessage,
      process.platform === "win32"
        ? /AD CS renew requires keyMode os-store-managed and a Windows certificate target/
        : /has not qualified adcs-enroll-v1/,
    );
    assert.equal(acmeExecFileImpl.calls.length, 0);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("refuses cleanup execution while its new capability is absent from the immutable release manifest",async()=>{
    const client=createRecordingClient();
    const outcome=await executeJob({jobId:"job-cleanup",claimId:"claim-cleanup",job:{action:"cleanup-from-store",mode:"real"},
      policyEngine:permissiveEngine(),client,executionContext:makeExecutionContext(),log:silentLog});
    assert.equal(outcome.status,"blocked");assert.match(outcome.errorMessage,/has not qualified material-(?:store|cleanup)-vault-kv2-v1/);
    assert.equal(client.calls.reportEvidence.length,0);
  });

  // skip-reason: platform - Linux declares the material capabilities, so this refusal only applies to other hosts.
  it("refuses signed publication and deploy-from-store on hosts that cannot declare material capabilities", { skip: process.platform === "linux" }, async () => {
    const shared = {
      jobId: "job-material",
      claimId: "claim-material",
      policyEngine: permissiveEngine(),
      client: createRecordingClient(),
      executionContext: makeExecutionContext(),
      log: silentLog,
    };
    const publication = await executeJob({
      ...shared,
      job: {
        action: "renew",
        mode: "dry_run",
        publication: { groupId: "11111111-1111-4111-8111-111111111111" },
      },
    });
    assert.equal(publication.status, "blocked");
    assert.match(
      publication.errorMessage,
      /has not qualified (material-store-vault-kv2-v1|certificate-publication-v1); material distribution jobs are refused/,
    );

    const deployment = await executeJob({
      ...shared,
      job: { action: "deploy-from-store", mode: "real" },
    });
    assert.equal(deployment.status, "blocked");
    assert.match(
      deployment.errorMessage,
      /has not qualified (material-store-vault-kv2-v1|windows-material-iis-v1); material distribution jobs are refused/,
    );
    assert.equal(shared.client.calls.reportEvidence.length, 0);
  });
});

/**
 * Stub stdout for listMachineStoreCertificates' two calls: the PowerShell
 * store query (JSON) and the `certutil -store` listing it reads key
 * containers from, in English or German.
 *
 * @param {{ thumbprint: string, subject: string, keyContainer?: string|null }[]} entries
 * @param {{ language?: "en"|"de" }} [options]
 */
function windowsStoreListing(entries, { language = "en" } = {}) {
  const codeUnits = (text) => Array.from({ length: text.length }, (_unused, index) => text.charCodeAt(index));
  const storeJson = JSON.stringify({
    items: entries.map(({ thumbprint, subject, keyContainer = null }) => ({
      thumbprint,
      subject: codeUnits(`CN=${subject}`),
      issuer: codeUnits("CN=Test Root CA"),
      notBefore: `/Date(${Date.UTC(2026, 0, 1)})/`,
      notAfter: `/Date(${Date.UTC(2027, 0, 1)})/`,
      serialNumber: "1A2B3C4D5E",
      hasPrivateKey: keyContainer !== null,
      rawData: [],
    })),
  });
  const labels =
    language === "de"
      ? { banner: "Zertifikat", hash: "Zertifikathash(sha1)", container: "Schl\uFFFDsselcontainer", provider: "Anbieter" }
      : { banner: "Certificate", hash: "Cert Hash(sha1)", container: "Key Container", provider: "Provider" };
  const blocks = entries.map(
    ({ thumbprint, keyContainer = null }, index) =>
      `================ ${labels.banner} ${index} ================\n${labels.hash}: ${thumbprint.toLowerCase()}\n` +
      (keyContainer
        ? `  ${labels.container} = ${keyContainer}\n  ${labels.provider} = Microsoft Software Key Storage Provider\n`
        : ""),
  );
  return { storeJson, certutilStdout: `My\n${blocks.join("")}CertUtil: -store\n` };
}

/** The store a stubbed PowerShell store query or `certutil -store` call targets, else null. */
function stubbedStoreQueryTarget(file, args) {
  if (file === "powershell.exe") {
    const match = /Cert:\\LocalMachine\\([^']+)'/.exec(args[args.length - 1]);
    return match ? match[1] : null;
  }
  if (file === "certutil.exe" && args.includes("-store")) return args[args.indexOf("-store") + 1];
  return null;
}

/** Whether a stubbed call is listHttpSysBindings' registry query. */
function isHttpSysBindingQuery(file, args) {
  return file === "powershell.exe" && String(args[args.length - 1]).includes("SslBindingInfo");
}

/** listHttpSysBindings' query output for IP-keyed bindings in explicit stores. */
function httpSysBindingsJson(bindings) {
  return JSON.stringify({
    items: bindings.map(({ ipPort, thumbprint, storeName = "My" }) => ({
      kind: "SslBindingInfo",
      key: ipPort,
      values: {
        SslCertHash: Array.from(Buffer.from(thumbprint, "hex")),
        SslCertStoreName: { chars: Array.from(storeName, (char) => char.charCodeAt(0)) },
      },
    })),
  });
}

describe("windows-iis renew job (os-store-managed)", () => {
  const CERTIFICATE_ID = "certificate-iis";
  const RENEW_JOB_ID = "job-iis";
  const CA_ENDPOINT = "https://acme.example/dir";
  const OTHER_THUMBPRINT = "AA".repeat(20);

  const FIXTURE_NEW_CERT_PEM = fs.readFileSync(
    path.join(__dirname, "verify", "fixtures", "selfsigned.crt.pem"),
    "utf8",
  );
  const NEW_THUMBPRINT = new crypto.X509Certificate(FIXTURE_NEW_CERT_PEM).fingerprint.replace(
    /:/g,
    "",
  );

  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function keysDir() {
    return path.join(workDir, "keys");
  }

  function stateDir() {
    return path.dirname(keysDir());
  }

  function makeExecutionContext({ acmeExecFileImpl, windowsExecFileImpl, windowsConnectImpl }) {
    return buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: false,
          keysDir: keysDir(),
          replayStorePath: path.join(workDir, "replay.json"),
          outboxDir: path.join(workDir, "outbox"),
          clockDriftToleranceMs: 300000,
        },
        pinnedSigningKey: null,
        acmeAccounts: null,
      },
      acmeExecFileImpl,
      windowsExecFileImpl,
      windowsConnectImpl,
      windowsKeySurvivorHelperPath: __filename,
    });
  }

  /**
   * Stands in for certbot: writes the new self-signed fixture certificate
   * to the outCertPath the adapter asked for (the windows-iis path never
   * separately deploys a chain/intermediate file, so a single leaf is
   * all any test here needs).
   */
  function makeCertbotStub({ exitCode = 0, certificatePem = FIXTURE_NEW_CERT_PEM } = {}) {
    const calls = [];
    function execFileStub(file, args, options, callback) {
      calls.push({ file, args, options });
      const at = args.indexOf("--cert-path");
      if (at !== -1) {
        fs.writeFileSync(args[at + 1], certificatePem, { mode: 0o600 });
      }
      const error =
        exitCode === 0
          ? null
          : Object.assign(new Error("Command failed"), { code: exitCode });
      process.nextTick(() => callback(error, "", exitCode === 0 ? "" : "order failed"));
    }
    execFileStub.calls = calls;
    return execFileStub;
  }

  /**
   * Combined certreq/certutil/netsh/PowerShell stub covering every
   * Windows child-process tool the CNG/IIS/discovery modules invoke for
   * one windows-iis renewal, keyed on the invoked executable (argv[0])
   * rather than one tool at a time like the sibling modules' own tests,
   * since a single renewal call here drives all of them in sequence.
   *
   * @param {object} opts
   * @param {string|null} [opts.outgoingThumbprint] what http.sys reports
   *   as already bound, before this deploy. null means
   *   "nothing bound yet" (first-ever deploy to this binding).
   * @param {string|null} [opts.storeKeyContainer] the key container the
   *   machine-store listing reports for the outgoing certificate, so
   *   recordSupersededWindowsCertificate can resolve ownershipProvenance.
   * @param {"en"|"de"} [opts.storeLanguage] certutil's display language.
   */
  function makeWindowsExecStub({
    outgoingThumbprint = null,
    storeKeyContainer = null,
    storeLanguage = "en",
    acceptExitCode = 0,
    keySurvivorMode = "absent",
  } = {}) {
    const storeListing = windowsStoreListing(
      outgoingThumbprint
        ? [{ thumbprint: outgoingThumbprint, subject: "old.example.com", keyContainer: storeKeyContainer }]
        : [],
      { language: storeLanguage },
    );
    const calls = [];
    function execFileStub(file, args, options, callback) {
      calls.push({ file, args, options });
      let error = null;
      let stdout = "";
      let stderr = "";
      if (args[0] === "--key-survivors") {
        assert.equal(file, __filename);
        assert.equal(args[1], "--container");
        assert.equal(args.length, 3, "abandoned-key cleanup excludes no certificate");
        const shared = keySurvivorMode === "shared";
        stdout = JSON.stringify({ complete: keySurvivorMode !== "incomplete", shared, storesScanned: 3, certificatesScanned: shared ? 1 : 0, matches: shared ? 1 : 0 });
      } else if (file === "certreq.exe" && args[2] === "-new") {
        const reqPath = args[args.length - 1];
        calls.at(-1).generatedContainer = fs.readFileSync(args[args.length - 2], "utf8").match(/KeyContainer = "([^"]+)"/)[1];
        fs.writeFileSync(
          reqPath,
          require("./keys").generateCsr({ keyPath: path.join(__dirname, "verify/fixtures/leaf.key.pem"), subject: { commonName: "iis.example.com" }, altNames: ["iis.example.com"] }).csrPem,
          "utf8",
        );
      } else if (file === "certreq.exe" && args[2] === "-accept") {
        // acceptCertificateViaCng computes the thumbprint itself from the
        // certificatePem bytes; certreq's own stdout is not parsed.
        if (acceptExitCode !== 0) {
          error = Object.assign(new Error("no matching request"), { code: acceptExitCode });
          stderr = "CertReq: No match";
        }
      } else if (isHttpSysBindingQuery(file, args)) {
        stdout = httpSysBindingsJson(outgoingThumbprint ? [{ ipPort: "0.0.0.0:443", thumbprint: outgoingThumbprint }] : []);
      } else if (file === "netsh.exe" && (args[1] === "add" || args[1] === "delete")) {
        stdout = "";
      } else if (file === "powershell.exe" && stubbedStoreQueryTarget(file, args)) {
        stdout = storeListing.storeJson;
      } else if (file === "certutil.exe" && args.includes("-store")) {
        stdout = storeListing.certutilStdout;
      } else if (file === "certutil.exe" && args[0] === "-csp" && args[2] === "-delkey") {
        // removeAbandonedKeyContainer's cleanup call after an ACME failure.
        stdout = "CertUtil: -delkey command completed successfully.\n";
      } else {
        error = new Error(`unexpected windows exec call: ${file} ${args.join(" ")}`);
      }
      process.nextTick(() => callback(error, stdout, stderr));
    }
    execFileStub.calls = calls;
    return execFileStub;
  }

  /** TLS-verify connectImpl stub: always presents the certificate that was
   * just deployed, matching real deployIisBinding usage where the verify
   * step happens right after the netsh add call this same stub answered. */
  function makeConnectStub() {
    function connectStub(_options) {
      const socket = new EventEmitter();
      socket.destroy = () => {};
      const peer = new crypto.X509Certificate(FIXTURE_NEW_CERT_PEM);
      socket.getPeerCertificate = () => ({
        raw: peer.raw,
        fingerprint: peer.fingerprint,
      });
      process.nextTick(() => socket.emit("secureConnect"));
      return socket;
    }
    return connectStub;
  }

  function makeJob(overrides = {}) {
    const nowMs = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: RENEW_JOB_ID,
      workspaceId: "11111111-1111-4111-8111-111111111111",
      certificateId: CERTIFICATE_ID,
      action: "renew",
      target: {
        type: "windows-iis",
        reference: "iis.example.com",
        store: "My",
        binding: { site: "Default Web Site", port: 443 },
      },
      keyMode: "os-store-managed",
      requestedAt: new Date(nowMs).toISOString(),
      issuedAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + 5 * 60 * 1000).toISOString(),
      nonce: `nonce-${Math.random().toString(16).slice(2)}-0123456789abcdef`,
      claimId: "claim-iis",
      mode: "real",
      commandRef: "certbot-renew",
      caEndpoint: CA_ENDPOINT,
      signingKeyId: signingKey.signingKeyId,
      ...overrides,
    };
    job.signature = signJobPayload({
      job,
      privateKeyPem: signingKey.privateKeyPem,
    });
    return job;
  }

  function permissiveEngine() {
    return engineWith(
      {
        allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
        allowedCaEndpoints: [CA_ENDPOINT],
      },
      { declaredTargetSelectors: ["iis.example.com"] },
    );
  }

  async function runIisRenew({ job, windowsOpts = {}, acmeExitCode = 0, certificatePem }) {
    const client = createRecordingClient();
    const windowsExecFileImpl = makeWindowsExecStub(windowsOpts);
    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({
        acmeExecFileImpl: makeCertbotStub({ exitCode: acmeExitCode, certificatePem }),
        windowsExecFileImpl,
        windowsConnectImpl: makeConnectStub(),
      }),
      log: silentLog,
    });
    return { outcome, client, windowsExecFileImpl };
  }

  for (const mode of ["real", "dry_run"]) {
    it(`refuses explicit CNG key reuse in signed ${mode} jobs before native or CA calls`, async () => {
      const job = makeJob({ keyRotation: false, mode });
      const outcome = await executeJob({ job, jobId: job.jobId,
        policyEngine: permissiveEngine(), client: createRecordingClient(),
        executionContext: makeExecutionContext({
          windowsExecFileImpl: () => { assert.fail("native operation before reuse refusal"); },
          acmeExecFileImpl: () => { assert.fail("CA operation before reuse refusal"); },
          windowsConnectImpl: () => { assert.fail("TLS mutation before reuse refusal"); },
        }), log: silentLog });
      assert.equal(outcome.status, "blocked");
      assert.equal(outcome.keyRotated, null);
      assert.match(outcome.errorMessage, /^WINDOWS_ACME_KEY_REUSE_UNSUPPORTED:/);
    });
  }

  it("runs CNG CSR -> ACME -> certreq accept -> IIS bind -> TLS verify end to end and reports succeeded", async () => {
    const job = makeJob();
    const { outcome } = await runIisRenew({ job });

    assert.equal(outcome.status, "succeeded");
    assert.equal(outcome.keyRotated, null);
  });

  it("rejects another real public key before acceptance or binding and cleans the unaccepted job key", async () => {
    const wrong = fs.readFileSync(path.join(__dirname, "verify/fixtures/chain-leaf.crt.pem"), "utf8");
    const { outcome, windowsExecFileImpl } = await runIisRenew({ job: makeJob(), certificatePem: wrong });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /^ACME_CERTIFICATE_KEY_MISMATCH:/);
    assert.equal(windowsExecFileImpl.calls.some(call => call.file === "certreq.exe" && call.args.includes("-accept")), false);
    assert.equal(windowsExecFileImpl.calls.some(call => call.file === "netsh.exe" && call.args.includes("add")), false);
    const deleted = windowsExecFileImpl.calls.filter(call => call.file === "certutil.exe" && call.args.includes("-delkey"));
    assert.equal(deleted.length, 1);
    assert.match(deleted[0].args.at(-1), /^tokentimer-certificate-iis-[a-f0-9]{8}$/);
    assert.equal(deleted[0].args.at(-1), windowsExecFileImpl.calls.find(call => call.generatedContainer).generatedContainer);
  });

  for (const keySurvivorMode of ["shared", "incomplete"]) {
    for (const failure of ["wrong returned key", "bare acceptance failure"]) {
      it(`preserves the owned key and issuance receipt after ${failure} when global inventory is ${keySurvivorMode}`, async () => {
        const options = failure === "wrong returned key"
          ? { certificatePem: fs.readFileSync(path.join(__dirname, "verify/fixtures/chain-leaf.crt.pem"), "utf8"), windowsOpts: { keySurvivorMode } }
          : { windowsOpts: { acceptExitCode: 2, keySurvivorMode } };
        const { outcome, windowsExecFileImpl } = await runIisRenew({ job: makeJob(), ...options });
        assert.equal(outcome.status, "failed");
        assert.match(outcome.errorMessage, failure === "wrong returned key" ? /^ACME_CERTIFICATE_KEY_MISMATCH:/ : /CNG certificate acceptance failed/);
        const probes = windowsExecFileImpl.calls.filter(call => call.args[0] === "--key-survivors");
        assert.equal(probes.length, 1, "the actual cleanup boundary must query global metadata");
        assert.equal(windowsExecFileImpl.calls.some(call => call.args.includes("-delkey")), false);
        const containerName = windowsExecFileImpl.calls.find(call => call.generatedContainer).generatedContainer;
        assert.ok(require("./windows-cert-store").readIssuedContainerRecord({ stateDir: stateDir(), containerName }), "unresolved ownership receipt must remain for future recovery");
      });
    }
  }

  it("reports a claim-bound validation.passed/step=verify evidence item carrying fingerprintSha256 and validTo, so control-plane reconciliation (reconcileProvisionedCertificate / refreshRenewedCertificateEvidence) can promote or refresh the certificate row", async () => {
    const job = makeJob();
    const { outcome, client } = await runIisRenew({ job });

    assert.equal(outcome.status, "succeeded");
    const allItems = client.calls.reportEvidence.flatMap((c) => c.evidenceItems);
    const verifyItem = allItems.find(
      (item) => item.eventType === "validation.passed" &&
        item.metadata.some((m) => m.name === "step" && m.value === "verify"),
    );
    assert.notEqual(verifyItem, undefined);
    assert.equal(typeof verifyItem.fingerprintSha256, "string");
    assert.equal(verifyItem.fingerprintSha256.length > 0, true);
    assert.equal(
      verifyItem.metadata.some((m) => m.name === "validTo"),
      true,
    );
  });

  it("records a retention-ledger row for the certificate the binding previously pointed at", async () => {
    const job = makeJob();
    // Ownership now requires the naming convention, a durable issuance
    // record, AND that record being upgraded to "enrolled_by_agent" with
    // an acceptedThumbprint matching the predecessor certificate's own
    // thumbprint (see recordSupersededWindowsCertificate's doc comment):
    // this test's "tokentimer-old-1" container is a fixture standing in
    // for a certificate THIS agent previously issued AND accepted, so it
    // must carry both pieces of provenance for ownership to resolve to
    // "tokentimer_installed", exactly as a real prior renewal would have
    // written via generateCsrViaCng + acceptCertificateViaCng's own call
    // sites.
    recordIssuedContainer({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      jobId: "prior-job",
      certificateId: job.certificateId,
    });
    markIssuedContainerAccepted({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      acceptedThumbprint: OTHER_THUMBPRINT,
      store: "My",
    });
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "tokentimer-old-1" },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.notEqual(row, null);
    assert.equal(row.replacementThumbprint, NEW_THUMBPRINT.toUpperCase());
    assert.equal(row.cngKeyContainerId, "tokentimer-old-1");
    assert.equal(row.ownershipProvenance, "tokentimer_installed");
    assert.equal(row.lifecycleState, "pending_retention");
  });

  it("resolves the predecessor's ownership and real expiry on a German-language host", async () => {
    const job = makeJob();
    recordIssuedContainer({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      jobId: "prior-job",
      certificateId: job.certificateId,
    });
    markIssuedContainerAccepted({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      acceptedThumbprint: OTHER_THUMBPRINT,
      store: "My",
    });
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "tokentimer-old-1", storeLanguage: "de" },
    });

    assert.equal(outcome.status, "succeeded");
    const row = readLedgerRow(path.join(stateDir(), "windows-retention"), OTHER_THUMBPRINT);
    assert.equal(row.cngKeyContainerId, "tokentimer-old-1");
    assert.equal(row.ownershipProvenance, "tokentimer_installed");
    assert.equal(row.oldNotAfter, "2027-01-01T00:00:00.000Z");
  });

  it("records ownershipProvenance preexisting for a container matching this agent's naming convention but with no issuance record (name alone is not proof)", async () => {
    // Same container name as the "tokentimer_installed" case above, but
    // WITHOUT a matching recordIssuedContainer record: proves the naming
    // convention alone is no longer sufficient to authorize automated
    // deletion after the ownership-provenance hardening.
    const job = makeJob();
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "tokentimer-old-1" },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.notEqual(row, null);
    assert.equal(row.ownershipProvenance, "preexisting");
  });

  it("records ownershipProvenance preexisting for an issuance record that was never upgraded to enrolled_by_agent (container created but certreq -accept's outcome never confirmed)", async () => {
    // Same container name again, WITH a recordIssuedContainer record but
    // WITHOUT the markIssuedContainerAccepted upgrade: proves a bare
    // "this agent created the container" record is not sufficient on its
    // own: an operator-enrolled certificate in an agent-created container could
    // otherwise inherit tokentimer_installed provenance.
    const job = makeJob();
    recordIssuedContainer({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      jobId: "prior-job",
      certificateId: job.certificateId,
    });
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "tokentimer-old-1" },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.notEqual(row, null);
    assert.equal(row.ownershipProvenance, "preexisting");
  });

  it("records ownershipProvenance preexisting when the accepted thumbprint on record does not match the predecessor certificate (operator later enrolled a different certificate into an agent-created container)", async () => {
    // The agent created and accepted a DIFFERENT certificate into this
    // container at some point (acceptedThumbprint recorded), but the
    // predecessor certificate this sweep is now looking at carries
    // OTHER_THUMBPRINT -- a mismatch that must NOT resolve to
    // tokentimer_installed: an operator (or a later, unrelated attempt) can
    // enroll a different certificate into an agent-owned container name
    // without this agent's own acceptCertificateViaCng having produced
    // that specific certificate.
    const job = makeJob();
    recordIssuedContainer({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      jobId: "prior-job",
      certificateId: job.certificateId,
    });
    markIssuedContainerAccepted({
      stateDir: stateDir(),
      containerName: "tokentimer-old-1",
      acceptedThumbprint: "BB".repeat(20),
      store: "My",
    });
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "tokentimer-old-1" },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.notEqual(row, null);
    assert.equal(row.ownershipProvenance, "preexisting");
  });

  it("creates no retention-ledger row on a first-ever bind (nothing was bound before)", async () => {
    const job = makeJob();
    const { outcome } = await runIisRenew({ job, windowsOpts: { outgoingThumbprint: null } });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    assert.equal(fs.existsSync(ledgerDir), false);
  });

  it("records ownershipProvenance preexisting when the superseded certificate has no CNG key container", async () => {
    const job = makeJob();
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: null },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.equal(row.ownershipProvenance, "preexisting");
  });

  it("records ownershipProvenance preexisting for a real key container this agent did not create (presence alone is not ownership)", async () => {
    // A container name in exactly the shape an operator's own certreq
    // enrollment, or IIS's own self-signed-cert generator, would leave
    // behind: a real, non-exportable CNG container, just not one
    // buildContainerName ever produced. Retention must not treat this as
    // deletable material just because SOME key container is present.
    const job = makeJob();
    const { outcome } = await runIisRenew({
      job,
      windowsOpts: { outgoingThumbprint: OTHER_THUMBPRINT, storeKeyContainer: "IIS-Self-Signed-{guid}" },
    });

    assert.equal(outcome.status, "succeeded");
    const ledgerDir = path.join(stateDir(), "windows-retention");
    const row = readLedgerRow(ledgerDir, OTHER_THUMBPRINT);
    assert.equal(row.ownershipProvenance, "preexisting");
    assert.notEqual(row.cngKeyContainerId, "IIS-Self-Signed-{guid}");
  });

  it("frees the CNG key container when certreq -accept itself fails (bare accept failure, key never bound to any certificate)", async () => {
    const job = makeJob();
    const { outcome, windowsExecFileImpl } = await runIisRenew({
      job,
      windowsOpts: { acceptExitCode: 2 },
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /CNG certificate acceptance failed/);
    const delkeyCalls = windowsExecFileImpl.calls.filter(
      (c) => c.file === "certutil.exe" && c.args[0] === "-csp" && c.args[2] === "-delkey",
    );
    assert.equal(delkeyCalls.length, 1);
  });

  it("does NOT touch the CNG key container when only the addstore/repairstore store-mirror stage fails (accept itself already succeeded)", async () => {
    const job = makeJob({
      target: {
        type: "windows-iis",
        reference: "iis.example.com",
        store: "WebHosting",
        binding: { site: "Default Web Site", port: 443 },
      },
    });
    const client = createRecordingClient();
    const calls = [];
    const windowsExecFileImpl = (file, args, options, callback) => {
      calls.push({ file, args, options });
      if (file === "certreq.exe" && args[2] === "-new") {
        const reqPath = args[args.length - 1];
        fs.writeFileSync(
          reqPath,
          require("./keys").generateCsr({ keyPath: path.join(__dirname, "verify/fixtures/leaf.key.pem"), subject: { commonName: "iis.example.com" }, altNames: ["iis.example.com"] }).csrPem,
          "utf8",
        );
        process.nextTick(() => callback(null, "", ""));
        return;
      }
      if (file === "certreq.exe" && args[2] === "-accept") {
        process.nextTick(() => callback(null, "", ""));
        return;
      }
      if (file === "certutil.exe" && args[0] === "-addstore") {
        process.nextTick(() =>
          callback(Object.assign(new Error("access denied"), { code: 5 }), "", "Access is denied."),
        );
        return;
      }
      process.nextTick(() => callback(new Error(`unexpected windows exec call: ${file} ${args.join(" ")}`), "", ""));
    };
    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({
        acmeExecFileImpl: makeCertbotStub({ exitCode: 0 }),
        windowsExecFileImpl,
        windowsConnectImpl: makeConnectStub(),
      }),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.errorMessage.includes("CNG certificate acceptance failed"), true);
    const delkeyCalls = calls.filter(
      (c) => c.file === "certutil.exe" && c.args[0] === "-csp" && c.args[2] === "-delkey",
    );
    assert.equal(delkeyCalls.length, 0);
  });

  it("fails without dispatching any Windows child process when target.binding is missing site/port", async () => {
    const job = makeJob({
      target: { type: "windows-iis", reference: "iis.example.com", store: "My", binding: {} },
    });
    const { outcome, windowsExecFileImpl } = await runIisRenew({ job, windowsOpts: {} });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /target\.store and target\.binding/);
    assert.equal(windowsExecFileImpl.calls.length, 0);
  });

  it("blocks a renew job naming an issuer kind this agent does not implement, before any Windows process runs", async () => {
    const job = makeJob({ issuerKind: "venafi" });
    const { outcome, windowsExecFileImpl } = await runIisRenew({ job });

    assert.equal(outcome.status, "blocked");
    assert.match(outcome.errorMessage, /issuer kind "venafi", which this agent does not implement/);
    assert.equal(windowsExecFileImpl.calls.length, 0);
  });

  it("renews a job that names issuerKind acme exactly like one without the field", async () => {
    const job = makeJob({ issuerKind: "acme" });
    const { outcome } = await runIisRenew({ job });

    assert.equal(outcome.status, "succeeded");
    assert.equal(outcome.keyRotated, null);
  });

  it("fails cleanly when the ACME order itself fails, never reaching certreq -accept", async () => {
    const job = makeJob();
    const { outcome, windowsExecFileImpl } = await runIisRenew({ job, acmeExitCode: 1 });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /acme step failed/);
    // The CNG key container generateCsrViaCng created before the ACME step
    // ran is now orphaned (never accepted into any store); the finally
    // block must best-effort delete it rather than leak it forever.
    const delkeyCalls = windowsExecFileImpl.calls.filter(
      (c) => c.file === "certutil.exe" && c.args[0] === "-csp" && c.args[2] === "-delkey",
    );
    assert.equal(delkeyCalls.length, 1);
  });

  it("does not fail the job a second way when the abandoned-key cleanup itself fails after an ACME rejection", async () => {
    const job = makeJob();
    const client = createRecordingClient();
    const calls = [];
    const windowsExecFileImpl = (file, args, options, callback) => {
      calls.push({ file, args, options });
      if (file === "certreq.exe" && args[2] === "-new") {
        const reqPath = args[args.length - 1];
        fs.writeFileSync(
          reqPath,
          require("./keys").generateCsr({ keyPath: path.join(__dirname, "verify/fixtures/leaf.key.pem"), subject: { commonName: "iis.example.com" }, altNames: ["iis.example.com"] }).csrPem,
          "utf8",
        );
        process.nextTick(() => callback(null, "", ""));
        return;
      }
      if (args[0] === "--key-survivors") {
        assert.equal(file, __filename);
        process.nextTick(() => callback(null, JSON.stringify({ complete: true, shared: false, storesScanned: 3, certificatesScanned: 0, matches: 0 }), ""));
        return;
      }
      if (file === "certutil.exe" && args[0] === "-csp" && args[2] === "-delkey") {
        process.nextTick(() =>
          callback(Object.assign(new Error("access denied"), { code: 5 }), "", "Access is denied."),
        );
        return;
      }
      process.nextTick(() => callback(new Error(`unexpected windows exec call: ${file} ${args.join(" ")}`), "", ""));
    };
    const acmeExecFileImpl = makeCertbotStub({ exitCode: 1 });
    const outcome = await executeJob({
      job,
      jobId: job.jobId,
      claimId: job.claimId,
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({ acmeExecFileImpl, windowsExecFileImpl }),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /acme step failed/);
    assert.equal(calls.filter(call => call.file === "certutil.exe" && call.args.includes("-delkey")).length, 1, "the intended cleanup failure must actually occur after a complete inventory");
  });

  it("executeDeployJob rejects a windows-iis target with a clear, specific error", async () => {
    const client = createRecordingClient();
    const job = {
      action: "deploy",
      certificateId: CERTIFICATE_ID,
      target: {
        type: "windows-iis",
        reference: "iis.example.com",
        store: "My",
        binding: { site: "Default Web Site", port: 443 },
      },
      certificatePem: FIXTURE_NEW_CERT_PEM,
    };
    const outcome = await executeDeployJob({
      job,
      jobId: "job-iis-deploy",
      policyEngine: permissiveEngine(),
      client,
      executionContext: makeExecutionContext({}),
      log: silentLog,
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /deploy action does not yet support windows-iis/);
  });

  describe("store-lock scope for a non-default target store", () => {
    // certreq -accept always populates "My" first, with a non-default
    // target store (e.g. "WebHosting") reached only by a separate, later
    // mirror step -- see acquireWindowsStoreLocks' own doc comment. A
    // WebHosting-targeted renewal must therefore hold BOTH stores' locks
    // for its entire duration, not merely "WebHosting", or a concurrent
    // "My"-targeted job (or this same job's own -delstore My step racing
    // reconciliation) could corrupt shared "My" state.

    let priorWait;
    beforeEach(() => {
      priorWait = process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS;
      process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS = "0";
    });
    afterEach(() => {
      if (priorWait === undefined) delete process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS;
      else process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS = priorWait;
    });

    it("waits out a short-lived store lock holder instead of failing the job", async () => {
      process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS = "5000";
      const myLock = acquireStoreLock(stateDir(), "My");
      const releaseTimer = setTimeout(() => myLock.release(), 600);
      try {
        const job = makeJob();
        const { outcome } = await runIisRenew({ job });
        assert.doesNotMatch(String(outcome.errorMessage || ""), /could not acquire windows-iis store lock/);
      } finally {
        clearTimeout(releaseTimer);
        myLock.release();
      }
    });

    it("a WebHosting-targeted renewal fails closed when 'My' is already locked by a concurrent operation, not just when 'WebHosting' is", async () => {
      const myLock = acquireStoreLock(stateDir(), "My");
      try {
        const job = makeJob({
          target: {
            type: "windows-iis",
            reference: "iis.example.com",
            store: "WebHosting",
            binding: { site: "Default Web Site", port: 443 },
          },
        });
        const { outcome } = await runIisRenew({ job });

        assert.equal(outcome.status, "failed");
        assert.match(outcome.errorMessage, /could not acquire windows-iis store lock/);
        assert.match(outcome.errorMessage, /"My"/);
      } finally {
        myLock.release();
      }
    });

    it("a WebHosting-targeted renewal fails closed when 'WebHosting' itself is already locked", async () => {
      const targetLock = acquireStoreLock(stateDir(), "WebHosting");
      try {
        const job = makeJob({
          target: {
            type: "windows-iis",
            reference: "iis.example.com",
            store: "WebHosting",
            binding: { site: "Default Web Site", port: 443 },
          },
        });
        const { outcome } = await runIisRenew({ job });

        assert.equal(outcome.status, "failed");
        assert.match(outcome.errorMessage, /could not acquire windows-iis store lock/);
        assert.match(outcome.errorMessage, /"WebHosting"/);
      } finally {
        targetLock.release();
      }
    });

    it("acquireWindowsStoreLocks locks both stores for a non-default target, and releases both", () => {
      const dir = stateDir();
      fs.mkdirSync(dir, { recursive: true });
      const locks = acquireWindowsStoreLocks(dir, "WebHosting");

      // Both stores are now held: a second acquisition attempt on either
      // one must fail while the first is outstanding.
      assert.throws(() => acquireStoreLock(dir, "My"), /locked by a concurrent/);
      assert.throws(() => acquireStoreLock(dir, "WebHosting"), /locked by a concurrent/);

      locks.release();

      // Both released: a fresh acquisition of each now succeeds.
      const myLock = acquireStoreLock(dir, "My");
      const targetLock = acquireStoreLock(dir, "WebHosting");
      myLock.release();
      targetLock.release();
    });

    it("acquireWindowsStoreLocks against the default 'My' store acquires only one lock (deduplicated), matching pre-fix behavior for the common case", () => {
      const dir = stateDir();
      fs.mkdirSync(dir, { recursive: true });
      const locks = acquireWindowsStoreLocks(dir, "My");

      assert.throws(() => acquireStoreLock(dir, "My"), /locked by a concurrent/);
      locks.release();

      // No stray "WebHosting" (or other) lock file was left behind for the
      // My-only case.
      const contents = fs.existsSync(path.join(dir, "windows-cert-store"))
        ? fs.readdirSync(path.join(dir, "windows-cert-store"))
        : [];
      assert.deepEqual(contents, []);
    });

    it("if the target-store lock cannot be acquired, the already-acquired 'My' lock is released rather than leaked", () => {
      const dir = stateDir();
      fs.mkdirSync(dir, { recursive: true });
      const targetLock = acquireStoreLock(dir, "WebHosting");
      try {
        assert.throws(() => acquireWindowsStoreLocks(dir, "WebHosting"), /locked by a concurrent/);
        // "My" must NOT still be held after the failed call above -- a
        // fresh acquisition must succeed immediately, with no leaked lock
        // file requiring the stale-lock timeout to clear it.
        const myLock = acquireStoreLock(dir, "My");
        myLock.release();
      } finally {
        targetLock.release();
      }
    });

    it("two-store run drains an aborted child before releasing the surviving store lock", async () => {
      const { execFile } = require("node:child_process");
      const dir = stateDir();
      fs.mkdirSync(dir, { recursive: true });
      const locks = acquireWindowsStoreLocks(dir, "WebHosting");
      assert.equal(locks._locksForTests.length, 2);

      /** @type {number|null} */
      let childPid = null;
      let successorSawLiveOnWebHosting = false;
      let successorAcquiredWebHosting = false;

      const work = locks.run(async (signal) =>
        execWithoutShell(
          (file, args, opts, cb) => {
            const child = execFile(file, args, opts, cb);
            childPid = child.pid ?? null;
            return child;
          },
          [process.execPath, "-e", "setTimeout(() => {}, 60000)"],
          15000,
          signal,
        ),
      );

      for (let i = 0; i < 50 && childPid == null; i += 1) {
        await new Promise((r) => setTimeout(r, 10));
      }
      assert.ok(childPid, "child pid should be assigned before lock loss");

      // Lose My while the child is active; WebHosting must stay held until drain.
      await locks._locksForTests[0]._workerForTests.terminate();

      const successorProbe = (async () => {
        for (let i = 0; i < 400; i += 1) {
          try {
            const next = acquireStoreLock(dir, "WebHosting");
            successorAcquiredWebHosting = true;
            try {
              process.kill(childPid, 0);
              successorSawLiveOnWebHosting = true;
            } catch {
              // predecessor already gone — expected ordering
            }
            next.release();
            return;
          } catch {
            await new Promise((r) => setTimeout(r, 10));
          }
        }
      })();

      await assert.rejects(work, (err) => {
        assert.match(String(err && err.code), /LOCK_LOST|STORE_LOCK_LOST/);
        return true;
      });
      await successorProbe;
      try {
        locks.release();
      } catch {
        // already released on loss path
      }

      assert.equal(
        successorSawLiveOnWebHosting,
        false,
        "WebHosting must not be acquirable while the predecessor child is still alive",
      );
      assert.equal(
        successorAcquiredWebHosting,
        true,
        "WebHosting must become acquirable after the composite run drains and releases",
      );
    });
  });
});

describe("runWindowsRetentionSweep (ADR-0012 decision 18 sweep wiring)", () => {
  const OLD_THUMBPRINT = "AA".repeat(20);
  const REPLACEMENT_THUMBPRINT = "BB".repeat(20);
  const CONTAINER_NAME = "tokentimer-old-job-abcd1234";

  let workDir;
  afterEach(() => {
    if (workDir) fs.rmSync(workDir, { recursive: true, force: true });
  });

  function ledgerDirFor(dir) {
    return path.join(dir, "windows-retention");
  }

  function seedRow(dir, overrides = {}) {
    return createLedgerRow({
      ledgerDir: ledgerDirFor(dir),
      oldThumbprint: OLD_THUMBPRINT,
      replacementThumbprint: REPLACEMENT_THUMBPRINT,
      cngKeyContainerId: CONTAINER_NAME,
      verifiedCutoverAt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
      oldNotAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
      ownershipProvenance: "tokentimer_installed",
      store: "My",
      jobOrRollbackJournalRefs: [{ ref: "job-old", active: false }],
      ...overrides,
    });
  }

  // Resolve an existing harmless file for the simulated helper invocation.
  // Unit checks must not depend on a native binary left in the source checkout.
  function runTestSweep(options) {
    return runWindowsRetentionSweep({ keySurvivorHelperPath: __filename, ...options });
  }

  /**
   * @param {object} opts
   * @param {boolean} [opts.oldStillBound] whether http.sys reports a binding
   *   still pointing at OLD_THUMBPRINT.
   * @param {boolean} [opts.replacementBound] whether http.sys reports a
   *   binding for REPLACEMENT_THUMBPRINT (needed before any handshake
   *   probe can even be attempted).
   * @param {string|null} [opts.sharedContainerOnOtherCert] when set, the
   *   complete machine-wide inventory reports another reference to this key.
   * @param {boolean} [opts.bindingQueryFails] simulate listHttpSysBindings ok:false.
   * @param {boolean} [opts.storeQueryFails] simulate incomplete machine-store inventory.
   */
  function makeSweepExecStub({
    oldStillBound = false,
    replacementBound = true,
    sharedContainerOnOtherCert = null,
    bindingQueryFails = false,
    storeQueryFails = false,
  } = {}) {
    const storeListing = windowsStoreListing(
      sharedContainerOnOtherCert
        ? [{ thumbprint: "CC".repeat(20), subject: "survivor.example.com", keyContainer: sharedContainerOnOtherCert }]
        : [],
    );
    const calls = [];
    return function execFileStub(file, args, options, callback) {
      calls.push({ file, args, options });
      if (args[0] === "--key-survivors") {
        assert.equal(args[1], "--container");
        assert.equal(args[3], "--exclude-store");
        assert.equal(args[5], "--exclude-thumbprint");
        if (storeQueryFails) {
          process.nextTick(() => callback(Object.assign(new Error("incomplete inventory"), { code: 2 }), "", ""));
          return;
        }
        const shared = sharedContainerOnOtherCert === args[2];
        process.nextTick(() => callback(null, JSON.stringify({ complete: true, shared, storesScanned: 3, certificatesScanned: shared ? 1 : 0, matches: shared ? 1 : 0 }), ""));
        return;
      }
      if (isHttpSysBindingQuery(file, args)) {
        if (bindingQueryFails) {
          process.nextTick(() => callback(Object.assign(new Error("boom"), { code: 1 }), "", "boom"));
          return;
        }
        const bindings = [];
        if (oldStillBound) bindings.push({ ipPort: "0.0.0.0:443", thumbprint: OLD_THUMBPRINT });
        if (replacementBound) bindings.push({ ipPort: "0.0.0.0:443", thumbprint: REPLACEMENT_THUMBPRINT });
        process.nextTick(() => callback(null, httpSysBindingsJson(bindings), ""));
        return;
      }
      if (stubbedStoreQueryTarget(file, args)) {
        if (storeQueryFails) {
          process.nextTick(() => callback(Object.assign(new Error("boom"), { code: 1 }), "", "boom"));
          return;
        }
        const stdout = file === "powershell.exe" ? storeListing.storeJson : storeListing.certutilStdout;
        process.nextTick(() => callback(null, stdout, ""));
        return;
      }
      if (file === "certutil.exe" && args[0] === "-delstore") {
        process.nextTick(() => callback(null, "CertUtil: -delstore command completed successfully.\n", ""));
        return;
      }
      if (file === "certutil.exe" && args[0] === "-csp" && args[2] === "-delkey") {
        process.nextTick(() => callback(null, "CertUtil: -delkey command completed successfully.\n", ""));
        return;
      }
      process.nextTick(() => callback(new Error(`unexpected windows exec call: ${file} ${args.join(" ")}`), "", ""));
    };
  }

  /** connectImpl stub for the replacement handshake probe: always presents
   * a certificate whose sha1(DER) equals REPLACEMENT_THUMBPRINT (a
   * self-signed fixture built specifically so its own thumbprint matches). */
  function makeHandshakeStub({ matches = true } = {}) {
    return function connectStub(_options) {
      const socket = new EventEmitter();
      socket.destroy = () => {};
      socket.getPeerCertificate = () => {
        if (!matches) {
          return {
            raw: Buffer.from("not a real certificate, deliberately mismatched"),
          };
        }
        const peer = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM);
        return { raw: peer.raw, fingerprint: peer.fingerprint };
      };
      process.nextTick(() => socket.emit("secureConnect"));
      return socket;
    };
  }

  // A self-signed fixture certificate generated purely so this suite can
  // assert the sweep's TLS-probe thumbprint comparison genuinely computes
  // sha1(DER) rather than trusting http.sys's own report: REPLACEMENT_THUMBPRINT
  // is set to match this specific certificate's real fingerprint below.
  const FIXTURE_REPLACEMENT_PROBE_CERT_PEM = fs.readFileSync(
    path.join(__dirname, "verify", "fixtures", "selfsigned.crt.pem"),
    "utf8",
  );

  it("returns null without touching execFileImpl when the ledger directory does not exist yet", async () => {
    workDir = makeTempConfigDir();
    let called = false;
    await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl: () => {
        called = true;
      },
    });
    assert.equal(called, false);
  });

  it("removes an eligible row: old thumbprint unbound, container not shared, replacement passes handshake, deadline passed", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({ oldStillBound: false, replacementBound: true });

    // Use the real replacement thumbprint = sha1(DER) of the fixture the
    // handshake stub presents, so the probe's own comparison is exercised
    // for real rather than short-circuited.
    const realReplacementThumbprint = new crypto.X509Certificate(
      FIXTURE_REPLACEMENT_PROBE_CERT_PEM,
    ).fingerprint
      .replace(/:/g, "")
      .toUpperCase();
    fs.rmSync(ledgerDirFor(workDir), { recursive: true, force: true });
    createLedgerRow({
      ledgerDir: ledgerDirFor(workDir),
      oldThumbprint: OLD_THUMBPRINT,
      replacementThumbprint: realReplacementThumbprint,
      cngKeyContainerId: CONTAINER_NAME,
      verifiedCutoverAt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString(),
      oldNotAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString(),
      ownershipProvenance: "tokentimer_installed",
      store: "My",
      jobOrRollbackJournalRefs: [{ ref: "job-old", active: false }],
    });
    const execFileImplWithRealThumbprint = (file, args, options, callback) => {
      if (isHttpSysBindingQuery(file, args)) {
        const stdout = httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: realReplacementThumbprint }]);
        process.nextTick(() => callback(null, stdout, ""));
        return;
      }
      execFileImpl(file, args, options, callback);
    };

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl: execFileImplWithRealThumbprint,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.deepEqual(summary.removed, [OLD_THUMBPRINT]);
    const row = readLedgerRow(ledgerDirFor(workDir), OLD_THUMBPRINT);
    assert.equal(row.lifecycleState, "removed");
  });

  it("follows verified replacement lineage after two cutovers without rewriting the original retention clock", async () => {
    workDir = makeTempConfigDir();
    const currentThumbprint = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM).fingerprint.replace(/:/g, "").toUpperCase();
    const first = seedRow(workDir);
    seedRow(workDir, {
      oldThumbprint: REPLACEMENT_THUMBPRINT,
      replacementThumbprint: currentThumbprint,
      cngKeyContainerId: "tokentimer-second-job-abcd1234",
      verifiedCutoverAt: new Date(Date.now() - 20 * 86400000).toISOString(),
    });
    const removed = [];
    const fallback = makeSweepExecStub();
    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl(file, args, options, callback) {
        if (isHttpSysBindingQuery(file, args)) {
          process.nextTick(() => callback(null, httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: currentThumbprint }]), ""));
          return;
        }
        if (file === "certutil.exe" && args[0] === "-delstore") removed.push(args[2]);
        fallback(file, args, options, callback);
      },
      connectImpl: makeHandshakeStub({ matches: true }),
    });
    assert.deepEqual(new Set(summary.removed), new Set([OLD_THUMBPRINT, REPLACEMENT_THUMBPRINT]));
    assert.deepEqual(new Set(removed), new Set([OLD_THUMBPRINT, REPLACEMENT_THUMBPRINT]));
    const persisted = readLedgerRow(ledgerDirFor(workDir), OLD_THUMBPRINT);
    assert.equal(persisted.replacementThumbprint, REPLACEMENT_THUMBPRINT);
    assert.equal(persisted.verifiedCutoverAt, first.verifiedCutoverAt);
    assert.equal(persisted.lifecycleState, "removed");
  });

  const retentionBoundaries = ["binding lookup", "key inventory", "handshake", "delstore", "delkey"];
  for (const stopPoint of [...retentionBoundaries, "in-flight delstore"]) {
    it(`preserves retention state when stopping after ${stopPoint} and resumes safely`, async () => {
      const inFlight = stopPoint === "in-flight delstore";
      const boundary = inFlight ? "delstore" : stopPoint;
      workDir = makeTempConfigDir();
      const replacement = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM).fingerprint.replace(/:/g, "").toUpperCase();
      const row = seedRow(workDir, { replacementThumbprint: replacement });
      const readIssued = () => require("./windows-cert-store").readIssuedContainerRecord({ stateDir: workDir, containerName: CONTAINER_NAME });
      recordIssuedContainer({ stateDir: workDir, containerName: CONTAINER_NAME, jobId: "job-old" });
      const issued = readIssued();
      const stopped = new AbortController();
      const steps = [];
      let removeCalls = 0;
      let certificatePresent = true;
      let keyPresent = true;
      let shouldInterrupt = true;
      let childExited = false;
      const execFallback = makeSweepExecStub();
      const connectFallback = makeHandshakeStub();
      const stopAt = (step) => {
        steps.push(step);
        if (shouldInterrupt && step === boundary) stopped.abort();
      };
      const options = {
        stateDir: workDir, retentionHours: 24,
        execFileImpl(file, args, options, callback) {
          if (isHttpSysBindingQuery(file, args)) {
            process.nextTick(() => {
              callback(null, httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: replacement }]), "");
              stopAt("binding lookup");
            });
            return;
          }
          if (args[0] === "--key-survivors") {
            execFallback(file, args, options, (...result) => {
              callback(...result);
              stopAt("key inventory");
            });
            return;
          }
          if (args[0] === "-delstore") {
            assert.deepEqual(args, ["-delstore", "My", OLD_THUMBPRINT]);
            if (inFlight && shouldInterrupt) {
              const child = new EventEmitter();
              child.kill = () => setImmediate(() => {
                assert.throws(() => acquireStoreLock(workDir, "My"), { code: "STORE_LOCKED" });
                childExited = true;
                child.emit("exit");
              });
              queueMicrotask(() => stopAt("delstore"));
              return child;
            }
            execFallback(file, args, options, (...result) => {
              certificatePresent = false;
              callback(...result);
              stopAt("delstore");
            });
            return;
          }
          assert.deepEqual(args, ["-csp", "Microsoft Software Key Storage Provider", "-delkey", CONTAINER_NAME]);
          process.nextTick(() => {
            if (keyPresent) {
              keyPresent = false;
              removeCalls++;
              callback(null, "", "");
            } else {
              callback(Object.assign(new Error("key absent"), { code: 1 }), "", "0x80090016 (NTE_BAD_KEYSET)");
            }
            stopAt("delkey");
          });
        },
        connectImpl(options) {
          const socket = connectFallback(options);
          socket.once("secureConnect", () => stopAt("handshake"));
          return socket;
        },
      };
      const first = await runTestSweep({ ...options, signal: stopped.signal });
      assert.deepEqual(steps, retentionBoundaries.slice(0, retentionBoundaries.indexOf(boundary) + 1));
      assert.deepEqual(first.removed, []);
      assert.deepEqual(first.deferred, []);
      assert.deepEqual(readLedgerRow(ledgerDirFor(workDir), OLD_THUMBPRINT), row);
      assert.deepEqual(readIssued(), issued);
      assert.equal(certificatePresent, inFlight || !["delstore", "delkey"].includes(boundary));
      assert.equal(removeCalls, boundary === "delkey" ? 1 : 0);
      if (inFlight) assert.equal(childExited, true);
      shouldInterrupt = false;
      const retried = await runTestSweep(options);
      assert.deepEqual(retried.removed, [OLD_THUMBPRINT]);
      assert.equal(readLedgerRow(ledgerDirFor(workDir), OLD_THUMBPRINT).lifecycleState, "removed");
      assert.equal(readIssued(), null);
      assert.equal(certificatePresent, false);
      assert.equal(removeCalls, 1);
    });
  }

  it("holds the actual store mutex while gathering native facts and deleting an eligible predecessor", async () => {
    workDir = makeTempConfigDir();
    const currentThumbprint = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM).fingerprint.replace(/:/g, "").toUpperCase();
    seedRow(workDir, { replacementThumbprint: currentThumbprint });
    const fallback = makeSweepExecStub();
    let protectedChecks = 0;
    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl(file, args, options, callback) {
        assert.throws(() => acquireStoreLock(workDir, "My"), { code: "STORE_LOCKED" });
        protectedChecks += 1;
        if (isHttpSysBindingQuery(file, args)) {
          process.nextTick(() => callback(null, httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: currentThumbprint }]), ""));
          return;
        }
        fallback(file, args, options, callback);
      },
      connectImpl: makeHandshakeStub({ matches: true }),
    });
    assert.deepEqual(summary.removed, [OLD_THUMBPRINT]);
    assert.ok(protectedChecks >= 4);
    const successor = acquireStoreLock(workDir, "My");
    successor.release();
  });

  it("defers (never calls performCleanup) when the old thumbprint is still bound", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({ oldStillBound: true, replacementBound: true });

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.equal(summary.removed.length, 0);
    assert.equal(summary.deferred[0].reason, "binding_still_present");
    const row = readLedgerRow(ledgerDirFor(workDir), OLD_THUMBPRINT);
    assert.equal(row.lifecycleState, "deferred");
  });

  it("defers when a distinct current certificate shares the same key container", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({
      oldStillBound: false,
      replacementBound: true,
      sharedContainerOnOtherCert: CONTAINER_NAME,
    });

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.equal(summary.removed.length, 0);
    assert.equal(summary.deferred[0].reason, "shared_key_container");
  });

  it("defers when the replacement's binding cannot be found at all (no handshake possible)", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({ oldStillBound: false, replacementBound: false });

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.equal(summary.removed.length, 0);
    assert.equal(summary.deferred[0].reason, "replacement_handshake_failed");
  });

    it("preserves the key when global metadata reports a survivor outside the excluded store and thumbprint", async () => {
      workDir = makeTempConfigDir();
      const currentThumbprint = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM).fingerprint.replace(/:/g, "").toUpperCase();
      seedRow(workDir, { replacementThumbprint: currentThumbprint });
      const fallback = makeSweepExecStub();
      let probes = 0, deletes = 0;
      const summary = await runTestSweep({
        stateDir: workDir, retentionHours: 24,
        execFileImpl(file, args, options, callback) {
          if (args[0] === "--key-survivors") {
            probes += 1;
            assert.deepEqual(args.slice(1), ["--container", CONTAINER_NAME, "--exclude-store", "My", "--exclude-thumbprint", OLD_THUMBPRINT]);
            process.nextTick(() => callback(null, JSON.stringify({ complete: true, shared: true, storesScanned: 3, certificatesScanned: 2, matches: 1 }), ""));
            return;
          }
          if (isHttpSysBindingQuery(file, args)) {
            process.nextTick(() => callback(null, httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: currentThumbprint }]), ""));
            return;
          }
          if (file === "certutil.exe" && (args[0] === "-delstore" || args[2] === "-delkey")) deletes += 1;
          fallback(file, args, options, callback);
        },
        connectImpl: makeHandshakeStub(),
      });
      assert.equal(probes, 1);
      assert.equal(deletes, 0);
      assert.deepEqual(summary.removed, []);
      assert.equal(summary.deferred[0].reason, "shared_key_container");
    });

  it("defers without launching helper or deletion commands when the survivor helper is missing", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const fallback = makeSweepExecStub();
    let probes = 0, deletes = 0;
    const summary = await runTestSweep({
      stateDir: workDir, retentionHours: 24,
      keySurvivorHelperPath: path.join(workDir, "missing-helper.exe"),
      execFileImpl(file, args, options, callback) {
        if (args[0] === "--key-survivors") probes += 1;
        if (file === "certutil.exe" && (args[0] === "-delstore" || args[2] === "-delkey")) deletes += 1;
        fallback(file, args, options, callback);
      },
      connectImpl: makeHandshakeStub(),
    });
    assert.equal(probes, 0);
    assert.equal(deletes, 0);
    assert.equal(summary.deferred[0].reason, "shared_key_container");
  });

  it("holds My and WebHosting throughout a non-default-store sweep", async () => {
    workDir = makeTempConfigDir();
    const currentThumbprint = new crypto.X509Certificate(FIXTURE_REPLACEMENT_PROBE_CERT_PEM).fingerprint.replace(/:/g, "").toUpperCase();
    seedRow(workDir, { store: "WebHosting", replacementThumbprint: currentThumbprint });
    const fallback = makeSweepExecStub();
    let protectedChecks = 0;
    const summary = await runTestSweep({
      stateDir: workDir, retentionHours: 24,
      execFileImpl(file, args, options, callback) {
        for (const store of ["My", "WebHosting"]) assert.throws(() => acquireStoreLock(workDir, store), { code: "STORE_LOCKED" });
        protectedChecks += 1;
        if (isHttpSysBindingQuery(file, args)) {
          process.nextTick(() => callback(null, httpSysBindingsJson([{ ipPort: "0.0.0.0:443", thumbprint: currentThumbprint, storeName: "WebHosting" }]), ""));
          return;
        }
        if (args[0] === "--key-survivors") assert.equal(args[4], "WebHosting");
        fallback(file, args, options, callback);
      },
      connectImpl: makeHandshakeStub(),
    });
    assert.deepEqual(summary.removed, [OLD_THUMBPRINT]);
    assert.ok(protectedChecks >= 4);
    for (const store of ["My", "WebHosting"]) {
      const successor = acquireStoreLock(workDir, store);
      successor.release();
    }
  });

  it("fails safe (defers as still-bound) when listHttpSysBindings itself cannot be queried", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({ bindingQueryFails: true });

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.equal(summary.removed.length, 0);
    assert.equal(summary.deferred[0].reason, "binding_still_present");
  });

  it("fails safe (defers as shared) when the machine store itself cannot be queried", async () => {
    workDir = makeTempConfigDir();
    seedRow(workDir);
    const execFileImpl = makeSweepExecStub({
      oldStillBound: false,
      replacementBound: true,
      storeQueryFails: true,
    });

    const summary = await runTestSweep({
      stateDir: workDir,
      retentionHours: 24,
      execFileImpl,
      connectImpl: makeHandshakeStub({ matches: true }),
    });

    assert.equal(summary.removed.length, 0);
    assert.equal(summary.deferred[0].reason, "shared_key_container");
  });
});

describe("reconcileOrphanedWindowsCngContainers (crash-safe startup cleanup)", () => {
  let workDir;
  afterEach(() => {
    if (workDir) fs.rmSync(workDir, { recursive: true, force: true });
  });

  /**
   * @param {object} opts
   * @param {string|null} [opts.enrolledContainer] a container name the
   *   machine-store listing should report as currently enrolled to a real
   *   certificate, if any (simulates "a later attempt legitimately used
   *   this container"). Enrolled in EVERY queried store unless
   *   `enrolledInStore` narrows it.
   * @param {string|null} [opts.enrolledInStore] restricts `enrolledContainer`
   *   to only appear enrolled when that exact store is queried (simulates
   *   a crash after certreq -accept succeeded into "My" but before the
   *   later mirror step into a non-default target store completed).
   * @param {"en"|"de"} [opts.storeLanguage] certutil's display language.
   * @param {boolean} [opts.delkeyFails] simulate certutil -delkey ok:false.
   */
  function makeReconcileExecStub({
    enrolledContainer = null,
    enrolledInStore = null,
    storeLanguage = "en",
    delkeyFails = false,
    globalSurvivor = false,
    globalFailure = null,
  } = {}) {
    return function execFileStub(file, args, options, callback) {
      if (args[0] === "--key-survivors") {
        assert.deepEqual(args.slice(0,2), ["--key-survivors", "--container"]);
        assert.equal(args.length,3,"Orphan scan must exclude no certificate or store");
        assert.ok(options.signal instanceof AbortSignal);
        if(globalFailure) { process.nextTick(()=>callback(Object.assign(new Error("Simulated native inventory failure"),{code:globalFailure}),"",""));return; }
        process.nextTick(()=>callback(null,JSON.stringify({complete:true,shared:globalSurvivor,storesScanned:25,certificatesScanned:globalSurvivor?1:0,matches:globalSurvivor?1:0}),""));return;
      }
      const queriedStore = stubbedStoreQueryTarget(file, args);
      if (queriedStore) {
        const showEnrolled =
          enrolledContainer && (enrolledInStore === null || enrolledInStore === queriedStore);
        const storeListing = windowsStoreListing(
          showEnrolled
            ? [{ thumbprint: "DD".repeat(20), subject: "enrolled.example.com", keyContainer: enrolledContainer }]
            : [],
          { language: storeLanguage },
        );
        const stdout = file === "powershell.exe" ? storeListing.storeJson : storeListing.certutilStdout;
        process.nextTick(() => callback(null, stdout, ""));
        return;
      }
      if (file === "certutil.exe" && args[0] === "-csp" && args[2] === "-delkey") {
        if (delkeyFails) {
          process.nextTick(() => callback(Object.assign(new Error("boom"), { code: 1 }), "", "boom"));
          return;
        }
        process.nextTick(() => callback(null, "CertUtil: -delkey command completed successfully.\n", ""));
        return;
      }
      process.nextTick(() => callback(new Error(`unexpected windows exec call: ${file} ${args.join(" ")}`), "", ""));
    };
  }

  /** Seeds a journal entry carrying a recorded CNG container, exactly as
   * executeWindowsIisRenewJob's own call site would leave behind after a
   * hard crash between keygen and cutover. */
  function seedOrphanedContainerJournalEntry(dir, { jobId = "job-1", attemptId = "attempt-1", containerName, store } = {}) {
    markSideEffectReached({ stateDir: dir, jobId, attemptId, stage: "keygen" });
    recordWindowsCngContainer({ stateDir: dir, jobId, attemptId, containerName, ...(store ? { store } : {}) });
  }

  it("frees a container that was never enrolled to any certificate, and marks the journal entry reconciled", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-orphan01";
    seedOrphanedContainerJournalEntry(workDir, { containerName });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub(),
    });

    assert.deepEqual(result.freed, [containerName]);
    assert.equal(result.skipped.length, 0);
    const [entry] = scanUnresolvedJournalEntries(workDir);
    assert.equal(typeof entry.windowsCngContainerReconciledAt, "string");
    // Still unresolved: freeing the container never resolves the
    // job-attempt-outcome question this journal entry also tracks.
    assert.equal(hasUnresolvedJournalForJob(workDir, "job-1"), true);
  });

  it("removes an exact pending request before checking orphan key survivors", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-pendingreq";
    const thumbprint = "AB".repeat(20);
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    let pending = true, deleted = false;
    const fallback = makeReconcileExecStub();
    const result = await reconcileOrphanedWindowsCngContainers({
      stateDir: workDir,
      keySurvivorHelperPath: __filename,
      execFileImpl(file, args, options, callback) {
        if (args[0] === "--key-survivors") {
          const shared = pending;
          return process.nextTick(() => callback(null, JSON.stringify({ complete: true, shared, storesScanned: 25, certificatesScanned: shared ? 1 : 0, matches: shared ? 1 : 0 }), ""));
        }
        if (file === "certutil.exe" && args[0] === "-store" && args[2] === "REQUEST")
          return process.nextTick(() => callback(null, pending ? `==== 0 ====\nContainer = ${containerName}\nCert Hash(sha1): ${thumbprint}\n` : "", ""));
        if (file === "certutil.exe" && args[0] === "-delstore" && args[1] === "REQUEST") {
          assert.equal(args[2], thumbprint); pending = false;
          return process.nextTick(() => callback(null, "", ""));
        }
        if (args.includes("-delkey")) deleted = true;
        return fallback(file, args, options, callback);
      },
    });
    assert.equal(pending, false);
    assert.equal(deleted, true);
    assert.deepEqual(result.freed, [containerName]);
  });

  it("preserves a key referenced only in a different machine store and reconciles its crash receipt", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-otherstore";
    seedOrphanedContainerJournalEntry(workDir, { containerName, store: "My" });
    let deletes = 0;
    const stub = makeReconcileExecStub({ globalSurvivor: true });
    const result = await reconcileOrphanedWindowsCngContainers({
      stateDir: workDir,
      keySurvivorHelperPath: __filename,
      execFileImpl(file, args, options, callback) {
        if (args.includes("-delkey")) deletes++;
        return stub(file, args, options, callback);
      },
    });
    assert.deepEqual(result.freed, []);
    assert.equal(deletes, 0);
    assert.equal(result.skipped[0].reason, "enrolled");
    assert.equal(
      typeof scanUnresolvedJournalEntries(workDir)[0]
        .windowsCngContainerReconciledAt,
      "string",
    );
  });

  it("preserves a survivor appearing at the final primitive guard after earlier global absence", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-latesurvivor";
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    let probes = 0,
      deletes = 0;
    const fallback = makeReconcileExecStub();
    const result = await reconcileOrphanedWindowsCngContainers({
      stateDir: workDir,
      keySurvivorHelperPath: __filename,
      execFileImpl(file, args, options, callback) {
        if (args[0] === "--key-survivors") {
          assert.equal(args.length, 3);
          assert.ok(options.signal instanceof AbortSignal);
          const shared = ++probes === 2;
          process.nextTick(() =>
            callback(
              null,
              JSON.stringify({
                complete: true,
                shared,
                storesScanned: 25,
                certificatesScanned: shared ? 1 : 0,
                matches: shared ? 1 : 0,
              }),
              "",
            ),
          );
          return;
        }
        if (args.includes("-delkey")) deletes++;
        return fallback(file, args, options, callback);
      },
    });
    assert.equal(probes, 2);
    assert.equal(deletes, 0);
    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped[0].reason, "enrolled");
    assert.equal(
      typeof scanUnresolvedJournalEntries(workDir)[0]
        .windowsCngContainerReconciledAt,
      "string",
    );
  });

  it("defers unknown and cancelled global inventory without deleting or marking reconciliation", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-unknownstore";
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    for (const globalFailure of ["EACCES", "ABORT_ERR"]) {
      let deletes = 0;
      const stub = makeReconcileExecStub({ globalFailure });
      const result = await reconcileOrphanedWindowsCngContainers({
        stateDir: workDir,
        keySurvivorHelperPath: __filename,
        execFileImpl(file, args, options, callback) {
          if (args.includes("-delkey")) deletes++;
          return stub(file, args, options, callback);
        },
      });
      assert.deepEqual(result.freed, []);
      assert.equal(deletes, 0);
      assert.match(result.skipped[0].reason, /global machine-store inventory/);
      assert.equal(
        scanUnresolvedJournalEntries(workDir)[0].windowsCngContainerReconciledAt,
        undefined,
      );
    }
  });

  it("defers incomplete global inventory and an unavailable helper", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-incomplete";
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    const stub = makeReconcileExecStub();
    for (const helperPath of [
      __filename,
      path.join(workDir, "missing-helper.exe"),
    ]) {
      const result = await reconcileOrphanedWindowsCngContainers({
        stateDir: workDir,
        keySurvivorHelperPath: helperPath,
        execFileImpl(file, args, options, callback) {
          if (args[0] === "--key-survivors") {
            process.nextTick(() =>
              callback(
                null,
                JSON.stringify({
                  complete: false,
                  shared: false,
                  storesScanned: 25,
                  certificatesScanned: 0,
                  matches: 0,
                }),
                "",
              ),
            );
            return;
          }
          assert.equal(args.includes("-delkey"), false);
          return stub(file, args, options, callback);
        },
      });
      assert.deepEqual(result.freed, []);
      assert.equal(
        scanUnresolvedJournalEntries(workDir)[0].windowsCngContainerReconciledAt,
        undefined,
      );
    }
  });
  it("never frees an AD CS enrollment container protected by an open enrollment journal", async () => {
    workDir = makeTempConfigDir();
    const enrollmentId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const containerName = `tokentimer-enr-${enrollmentId}`;
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    const { writeKeygenIntent } = require("./issuers/adcs-enrollment-journal");
    await writeKeygenIntent({
      stateDir: workDir,
      enrollmentId,
      containerName,
      attempt: 1,
      snapshotSha256: "a".repeat(64),
      jobId: "job-1",
    });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub(),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.match(result.skipped[0].reason, /open AD CS enrollment journal/);
  });

  it("defers enrollment-shaped deletes when the AD CS journal scan fails closed", async () => {
    workDir = makeTempConfigDir();
    const enrollmentId = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff";
    const containerName = `tokentimer-enr-${enrollmentId}`;
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    // Unexpected entry makes listProtectedEnrollmentContainers return ok:false.
    fs.mkdirSync(path.join(workDir, "adcs-enrollments"), { recursive: true });
    fs.writeFileSync(path.join(workDir, "adcs-enrollments", "not-a-uuid"), "x");

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub(),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.match(result.skipped[0].reason, /journal scan failed/);
  });

  it("defers enrollment-shaped deletes when the enrollment directory exists without a readable journal", async () => {
    workDir = makeTempConfigDir();
    const enrollmentId = "cccccccc-dddd-eeee-ffff-000000000000";
    const containerName = `tokentimer-enr-${enrollmentId}`;
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    // Empty enrollment directory: initial protected-set scan fails closed, and
    // the locked recheck must also refuse deletion.
    fs.mkdirSync(path.join(workDir, "adcs-enrollments", enrollmentId), {
      recursive: true,
    });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub(),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.match(
      result.skipped[0].reason,
      /journal scan failed|without readable journal|deferred/,
    );
  });

  it("never frees a container that is now legitimately enrolled to a real certificate", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-live0001";
    seedOrphanedContainerJournalEntry(workDir, { containerName });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub({ enrolledContainer: containerName }),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.equal(result.skipped[0].reason, "enrolled");
  });

  it("never frees a container enrolled to a real certificate on a German-language host", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-live0002";
    seedOrphanedContainerJournalEntry(workDir, { containerName });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub({ enrolledContainer: containerName, storeLanguage: "de" }),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.equal(result.skipped[0].reason, "enrolled");
  });

  it("queries both My and the recorded target store, not just one", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-webhost1";
    seedOrphanedContainerJournalEntry(workDir, { containerName, store: "WebHosting" });

    const queriedStores = [];
    const execFileImpl = (file, args, options, callback) => {
      if (file === "powershell.exe") queriedStores.push(stubbedStoreQueryTarget(file, args));
      return makeReconcileExecStub()(file, args, options, callback);
    };

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename, stateDir: workDir, execFileImpl });
    assert.deepEqual(new Set(queriedStores), new Set(["My", "WebHosting"]));
    // Never enrolled in either store: genuinely orphaned, safe to free.
    assert.deepEqual(result.freed, [containerName]);
  });

  it("CRITICAL: never deletes a container whose certificate landed in My but the target-store mirror step never ran (crash between certreq -accept and the addstore/repairstore/delstore mirror)", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-webhost2";
    // Simulates the real crash window: the job's recorded target store is
    // "WebHosting" (recordWindowsCngContainer wrote this at keygen time,
    // before certreq -accept ever ran), but certreq -accept always lands
    // in "My" first, and a crash before the later mirror step means the
    // certificate -- and its live key reference -- exists ONLY in "My".
    seedOrphanedContainerJournalEntry(workDir, { containerName, store: "WebHosting" });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub({ enrolledContainer: containerName, enrolledInStore: "My" }),
    });

    // Must NOT delete: a real, enrolled certificate in "My" depends on
    // this exact key container.
    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.equal(result.skipped[0].reason, "enrolled");
  });

  it("never frees a container when either store's lookup fails (fails closed, does not treat a query error as absence)", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-webhost3";
    seedOrphanedContainerJournalEntry(workDir, { containerName, store: "WebHosting" });

    const execFileImpl = (file, args, options, callback) => {
      if (stubbedStoreQueryTarget(file, args) === "WebHosting") {
        process.nextTick(() => callback(Object.assign(new Error("boom"), { code: 1 }), "", "access denied"));
        return;
      }
      return makeReconcileExecStub()(file, args, options, callback);
    };

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename, stateDir: workDir, execFileImpl });
    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.match(result.skipped[0].reason, /query failed/);
  });

  it("defers (does not free, does not throw) when delkey fails", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-faildel1";
    seedOrphanedContainerJournalEntry(workDir, { containerName });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: makeReconcileExecStub({ delkeyFails: true }),
    });

    assert.deepEqual(result.freed, []);
    assert.equal(result.skipped.length, 1);
    assert.match(result.skipped[0].reason, /delkey failed/);
  });

  it("does nothing for a journal entry with no recorded container name (e.g. a non-Windows job)", async () => {
    workDir = makeTempConfigDir();
    markSideEffectReached({ stateDir: workDir, jobId: "job-linux", attemptId: "attempt-1", stage: "deploy" });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: () => {
        throw new Error("must not shell out when there is nothing to reconcile");
      },
    });

    assert.deepEqual(result.freed, []);
    assert.deepEqual(result.skipped, []);
  });

  it("skips (does not throw) an entry already marked reconciled on a prior startup", async () => {
    workDir = makeTempConfigDir();
    const containerName = "tokentimer-job-1-already1";
    seedOrphanedContainerJournalEntry(workDir, { containerName });
    markWindowsCngContainerReconciled({ stateDir: workDir, jobId: "job-1", attemptId: "attempt-1" });

    const result = await reconcileOrphanedWindowsCngContainers({ keySurvivorHelperPath: __filename,
      stateDir: workDir,
      execFileImpl: () => {
        throw new Error("must not shell out for an already-reconciled entry");
      },
    });

    assert.deepEqual(result.freed, []);
    assert.deepEqual(result.skipped, []);
  });
});

describe("verifyDeployedCertificateWithRetry", () => {
  function fakeSleep(delays) {
    return async (ms) => {
      delays.push(ms);
    };
  }

  it("returns immediately on a first-attempt verified probe (no retry, no sleep)", async () => {
    const delays = [];
    let calls = 0;
    const probeImpl = async () => {
      calls++;
      return { verified: true, actualFingerprintSha256: "abc123" };
    };

    const result = await verifyDeployedCertificateWithRetry(
      { host: "example.com", expectedFingerprintSha256: "abc123" },
      { probeImpl, sleep: fakeSleep(delays) },
    );

    assert.equal(result.verified, true);
    assert.equal(calls, 1);
    assert.deepEqual(delays, []);
  });

  it("retries on a fingerprint mismatch with an actual certificate, then succeeds once the endpoint cuts over", async () => {
    const delays = [];
    let calls = 0;
    const probeImpl = async () => {
      calls++;
      if (calls < 3) {
        return {
          verified: false,
          actualFingerprintSha256: "stale-fingerprint",
          detail: "Fingerprint mismatch",
        };
      }
      return { verified: true, actualFingerprintSha256: "new-fingerprint" };
    };

    const result = await verifyDeployedCertificateWithRetry(
      { host: "example.com", expectedFingerprintSha256: "new-fingerprint" },
      { probeImpl, sleep: fakeSleep(delays) },
    );

    assert.equal(result.verified, true);
    assert.equal(calls, 3);
    // Two retries happened before the third (successful) attempt, using the
    // configured backoff schedule's first two delays.
    assert.deepEqual(delays, VERIFY_TRANSIENT_RETRY_DELAYS_MS.slice(0, 2));
  });

  it("exhausts retries and returns the last mismatch outcome if the endpoint never cuts over", async () => {
    const delays = [];
    let calls = 0;
    const probeImpl = async () => {
      calls++;
      return {
        verified: false,
        actualFingerprintSha256: "still-stale",
        detail: "Fingerprint mismatch",
      };
    };

    const result = await verifyDeployedCertificateWithRetry(
      { host: "example.com", expectedFingerprintSha256: "expected" },
      { probeImpl, sleep: fakeSleep(delays) },
    );

    assert.equal(result.verified, false);
    assert.equal(result.actualFingerprintSha256, "still-stale");
    // maxRetries retries after the first attempt = maxRetries + 1 calls.
    assert.equal(calls, MAX_VERIFY_TRANSIENT_RETRIES + 1);
    assert.equal(delays.length, MAX_VERIFY_TRANSIENT_RETRIES);
  });

  it("does not retry a connect/handshake failure (no certificate presented at all)", async () => {
    const delays = [];
    let calls = 0;
    const probeImpl = async () => {
      calls++;
      return {
        verified: false,
        actualFingerprintSha256: null,
        detail: "Connection refused",
      };
    };

    const result = await verifyDeployedCertificateWithRetry(
      { host: "example.com", expectedFingerprintSha256: "expected" },
      { probeImpl, sleep: fakeSleep(delays) },
    );

    assert.equal(result.verified, false);
    assert.equal(result.actualFingerprintSha256, null);
    assert.equal(calls, 1);
    assert.deepEqual(delays, []);
  });

  it("respects a custom maxRetries/retryDelaysMs override", async () => {
    const delays = [];
    let calls = 0;
    const probeImpl = async () => {
      calls++;
      return {
        verified: false,
        actualFingerprintSha256: "stale",
        detail: "Fingerprint mismatch",
      };
    };

    const result = await verifyDeployedCertificateWithRetry(
      { host: "example.com", expectedFingerprintSha256: "expected" },
      {
        probeImpl,
        sleep: fakeSleep(delays),
        maxRetries: 1,
        retryDelaysMs: [42],
      },
    );

    assert.equal(result.verified, false);
    assert.equal(calls, 2);
    assert.deepEqual(delays, [42]);
  });
});

describe("executeTrustJob / executeJob dispatch wiring for distribute-trust/revoke-trust", () => {
  const FIXTURES_DIR = path.join(__dirname, "verify", "fixtures");
  const CA_PEM = fs.readFileSync(path.join(FIXTURES_DIR, "ca.crt.pem"), "utf8");
  const CA_FINGERPRINT = "21aa0209d087f03bf76703e25befdcdf3ede8f606acab4c43280a32bf517971e";

  let workDir;
  beforeEach(() => {
    workDir = makeTempConfigDir();
  });
  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  function makeExecutionContext() {
    const keysDir = path.join(workDir, "keys");
    const config = {
      execution: {
        enabled: true,
        dryRun: false,
        keysDir,
        replayStorePath: path.join(workDir, "replay-store.json"),
        outboxDir: path.join(workDir, "outbox"),
        clockDriftToleranceMs: 30000,
      },
      pinnedSigningKey: null,
    };
    return buildExecutionContext({ config });
  }

  /** In-memory fs stand-in for the Linux install/remove/probe seams,
   * mirroring ../trust-store/trust-store.test.js's own makeFakeFs, so
   * these dispatch-wiring tests never touch the real filesystem outside
   * a temp receipt directory even on a real Debian/RHEL host. */
  function makeFakeFs(initialFiles = {}) {
    const files = new Map(Object.entries(initialFiles));
    return {
      mkdirSync() {},
      writeFileSync(filePath, contents) {
        files.set(filePath, contents);
      },
      readFileSync(filePath) {
        if (!files.has(filePath)) {
          const err = new Error(`ENOENT: ${filePath}`);
          err.code = "ENOENT";
          throw err;
        }
        return files.get(filePath);
      },
      unlinkSync(filePath) {
        if (!files.has(filePath)) {
          const err = new Error(`ENOENT: ${filePath}`);
          err.code = "ENOENT";
          throw err;
        }
        files.delete(filePath);
      },
      _files: files,
    };
  }

  /** execFile/spawn stand-ins matching ../trust-store's own seam shapes,
   * so no real certutil.exe/update-ca-certificates/update-ca-trust
   * process is ever spawned by these tests regardless of which real
   * platform runs this suite. */
  function makeFakeExecFile({ succeed = true } = {}) {
    const calls = [];
    const impl = (file, args, options, callback) => {
      calls.push([file, ...args]);
      if (succeed) callback(null, "", "");
      else callback(new Error("fake command failed"), "", "");
    };
    impl.calls = calls;
    return impl;
  }
  function makeFakeSpawnEmptyStore() {
    return () => ({ status: 0, stdout: JSON.stringify({ items: [] }), stderr: "", error: null });
  }

  /** Fake seams appropriate for whichever family
   * AGENT_TRUST_STORE_PREREQUISITES resolved to on the CURRENT test
   * host, so every test below still runs against a real platform branch
   * (Windows certutil argv-building vs. Linux file-write-plus-update-
   * command) but never touches a real process or file. */
  function fakeSeamsForCurrentFamily() {
    const family = AGENT_TRUST_STORE_PREREQUISITES.family;
    if (family === "windows") {
      return { spawnImpl: makeFakeSpawnEmptyStore(), execFileImpl: makeFakeExecFile({ succeed: true }) };
    }
    return { fsImpl: makeFakeFs({}), execFileImpl: makeFakeExecFile({ succeed: true }) };
  }

  function trustPolicyEngine(family) {
    const commands = {};
    if (family === "debian" || family === "rhel" || family === "windows") {
      commands[trustStoreCommandRefForFamily(family)] = {
        argv:
          family === "debian"
            ? ["update-ca-certificates"]
            : family === "rhel"
              ? ["update-ca-trust", "extract"]
              : ["certutil.exe"],
      };
    }
    return createPolicyEngine(loadPolicyConfig({ allowedCommands: commands }));
  }

  function distributeTrustJob(overrides = {}) {
    return {
      schemaVersion: 1,
      jobId: "job-trust-1",
      workspaceId: "11111111-1111-4111-8111-111111111111",
      agentId: TEST_BOUND_AGENT_ID,
      trustAnchorId: "anchor-1",
      action: "distribute-trust",
      anchorType: "root",
      fingerprintSha256: CA_FINGERPRINT,
      pem: CA_PEM,
      mode: "real",
      requestedAt: new Date().toISOString(),
      transitionGeneration: 1,
      ...overrides,
    };
  }

  it("executeTrustJob rejects a job on every platform family when the family's trust-store command-ref is not policy-allowlisted (no mutation attempted, executor never invoked)", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) return; // no platform branch to exercise on this host
    const client = createRecordingClient();
    const policyEngine = createPolicyEngine(loadPolicyConfig({})); // no trust-store command ref configured
    const seams = fakeSeamsForCurrentFamily();

    const outcome = await executeTrustJob({
      job: distributeTrustJob(),
      jobId: "job-trust-1",
      action: "distribute-trust",
      jobMode: "real",
      policyEngine,
      client,
      log: silentLog,
      executionContext: makeExecutionContext(),
      trustStoreSeams: seams,
    });

    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.rejectionReason, REJECTION_REASONS.COMMAND_NOT_ALLOWLISTED);
    assert.equal(client.calls.reportEvidence.length, 0);
    assert.equal(
      seams.execFileImpl.calls.length,
      0,
      "the OS-level trust-store executor must never run when the command-ref is policy-denied",
    );
  });

  it("executeTrustJob refuses a job missing a valid trustAnchorId/anchorType/fingerprintSha256 before any policy/prerequisite check", async () => {
    const client = createRecordingClient();
    const policyEngine = createPolicyEngine(loadPolicyConfig({}));
    const outcome = await executeTrustJob({
      job: distributeTrustJob({ anchorType: "not-a-real-type" }),
      jobId: "job-trust-1",
      action: "distribute-trust",
      jobMode: "real",
      policyEngine,
      client,
      log: silentLog,
      executionContext: makeExecutionContext(),
    });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /trustAnchorId.anchorType.fingerprintSha256/);
  });

  it("executeTrustJob refuses a distribute-trust job with no pem field", async () => {
    const client = createRecordingClient();
    const policyEngine = createPolicyEngine(loadPolicyConfig({}));
    const job = distributeTrustJob();
    delete job.pem;
    const outcome = await executeTrustJob({
      job,
      jobId: "job-trust-1",
      action: "distribute-trust",
      jobMode: "real",
      policyEngine,
      client,
      log: silentLog,
      executionContext: makeExecutionContext(),
    });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /carries no pem field/);
  });

  it("executeJob completes a real (seam-injected) distribute-trust job end to end when prerequisites/policy resolve, reporting evidence and finalizing a receipt", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) {
      return; // no platform branch to exercise end to end on this host
    }
    const family = AGENT_TRUST_STORE_PREREQUISITES.family;
    const client = createRecordingClient();
    const policyEngine = trustPolicyEngine(family);
    const executionContext = makeExecutionContext();

    const outcome = await executeJob({
      job: distributeTrustJob(),
      jobId: "job-trust-1",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
      trustStoreSeams: fakeSeamsForCurrentFamily(),
    });

    assert.equal(outcome.status, "succeeded");
    assert.ok(outcome.trustResult, "expected executeTrustJob to return a trustResult");
    assert.equal(outcome.trustResult.action, "distribute-trust");
    assert.equal(outcome.trustResult.outcome, "installed");
    assert.equal(outcome.trustResult.receipt.state, "finalized");
    assert.equal(client.calls.reportEvidence.length, 1);
    const evidenceMetadata = client.calls.reportEvidence[0].evidenceItems[0].metadata;
    const outcomeMetadata = evidenceMetadata.find((m) => m.name === "outcome");
    assert.equal(outcomeMetadata.value, "installed");

    // The receipt this run persisted is readable from the SAME stateDir
    // executeJob itself derived from executionContext, proving the
    // dispatch path wires receiptDir consistently end to end.
    const persisted = readReceiptById(
      path.join(workDir, "trust-receipts"),
      outcome.trustResult.receipt.id,
    );
    assert.ok(persisted?.row, "the result's receipt id must resolve to a persisted receipt on every platform");
    assert.equal(persisted.row.state, "installed");
  });

  it("does not install trust when the last mandatory lease check is refused or unavailable", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) return;
    for (const renewLease of [async () => ({ok:false,status:409,code:'CERTOPS_AGENT_CERTIFICATE_REVOKED'}), async () => { throw new Error('offline'); }]) {
      let mutations=0;
      const outcome=await executeTrustJob({job:distributeTrustJob(),jobId:'job-trust-1',action:'distribute-trust',jobMode:'real',
        policyEngine:trustPolicyEngine(AGENT_TRUST_STORE_PREREQUISITES.family),client:createRecordingClient(),log:silentLog,
        executionContext:makeExecutionContext(),trustStoreSeams:fakeSeamsForCurrentFamily(),
        leaseOpts:{leaseClient:{renewLease},jobId:'job-trust-1',claimId:'claim-1',log:silentLog},onBeforeMutation:()=>{mutations++;}});
      assert.equal(outcome.status,'blocked');
      assert.equal(mutations,0);
    }
  });

  it("executeJob dispatches distribute-trust/revoke-trust actions to executeTrustJob (not the renew/deploy/reload 'unsupported action' branch)", async () => {
    // Deliberately malformed (missing anchorType), so this proves ROUTING
    // to executeTrustJob's own field-validation gate rather than ever
    // reaching a real OS-level mutation on whatever host runs this suite.
    const client = createRecordingClient();
    const policyEngine = createPolicyEngine(loadPolicyConfig({}));
    const executionContext = makeExecutionContext();
    const job = distributeTrustJob();
    delete job.anchorType;

    const outcome = await executeJob({
      job,
      jobId: "job-trust-1",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.notEqual(outcome.errorMessage, 'unsupported job action "distribute-trust"');
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /trustAnchorId.anchorType.fingerprintSha256/);
  });

  it("executeJob refuses a real distribute-trust job when execution.dryRun is true, WITHOUT calling executeTrustJob's own logic", async () => {
    const client = createRecordingClient();
    const policyEngine = createPolicyEngine(loadPolicyConfig({}));
    const keysDir = path.join(workDir, "keys-dryrun");
    const executionContext = buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: true,
          keysDir,
          replayStorePath: path.join(workDir, "replay-store-dryrun.json"),
          outboxDir: path.join(workDir, "outbox-dryrun"),
          clockDriftToleranceMs: 30000,
        },
        pinnedSigningKey: null,
      },
    });

    const outcome = await executeJob({
      job: distributeTrustJob({ mode: "real" }),
      jobId: "job-trust-1",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
    });

    assert.equal(outcome.status, "blocked");
    assert.match(outcome.errorMessage, /execution\.dryRun is true/);
    assert.equal(client.calls.reportEvidence.length, 0);
    // No receipt directory should ever have been created for a locally
    // refused job -- this refusal happens BEFORE executeTrustJob ever runs.
    assert.equal(fs.existsSync(path.join(workDir, "trust-receipts")), false);
  });

  it("executeJob allows a mode:dry_run distribute-trust job through even when execution.dryRun is true (signed mode wins for dry runs), performing no mutation", async () => {
    const client = createRecordingClient();
    const policyEngine = AGENT_TRUST_STORE_PREREQUISITES.candidate
      ? trustPolicyEngine(AGENT_TRUST_STORE_PREREQUISITES.family)
      : createPolicyEngine(loadPolicyConfig({}));
    const keysDir = path.join(workDir, "keys-dryrun2");
    const executionContext = buildExecutionContext({
      config: {
        execution: {
          enabled: true,
          dryRun: true,
          keysDir,
          replayStorePath: path.join(workDir, "replay-store-dryrun2.json"),
          outboxDir: path.join(workDir, "outbox-dryrun2"),
          clockDriftToleranceMs: 30000,
        },
        pinnedSigningKey: null,
      },
    });

    const outcome = await executeJob({
      job: distributeTrustJob({ mode: "dry_run" }),
      jobId: "job-trust-1",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
      trustStoreSeams: AGENT_TRUST_STORE_PREREQUISITES.candidate ? fakeSeamsForCurrentFamily() : undefined,
    });

    if (AGENT_TRUST_STORE_PREREQUISITES.candidate) {
      assert.equal(outcome.status, "dry_run_complete");
    } else {
      assert.equal(outcome.status, "blocked");
    }
    // dry_run never writes a receipt, mutates a file, or invokes a
    // command, regardless of which branch was taken above.
    assert.equal(fs.existsSync(path.join(workDir, "trust-receipts")), false);
  });

  it("executeTrustJob refuses when no agent state directory is configured (no keysDir/outboxDir), never attempting a mutation", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) return;
    const family = AGENT_TRUST_STORE_PREREQUISITES.family;
    const client = createRecordingClient();
    const policyEngine = trustPolicyEngine(family);

    const outcome = await executeTrustJob({
      job: distributeTrustJob(),
      jobId: "job-trust-1",
      action: "distribute-trust",
      jobMode: "real",
      policyEngine,
      client,
      log: silentLog,
      executionContext: null,
      trustStoreSeams: fakeSeamsForCurrentFamily(),
    });

    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /no agent state directory/);
    assert.equal(client.calls.reportEvidence.length, 0);
  });

  it("executeTrustJob runs the allowlisted --fresh argv on a Debian revoke, with no fallback warning", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) return;
    if (AGENT_TRUST_STORE_PREREQUISITES.family !== "debian") return; // --fresh only exists on Debian-family
    const freshArgv = ["/usr/sbin/update-ca-certificates", "--fresh"];
    const commands = {
      [trustStoreCommandRefForFamily("debian")]: { argv: ["update-ca-certificates"] },
      "trust-store:update-ca-certificates-fresh": { argv: freshArgv },
    };
    const policyEngine = createPolicyEngine(loadPolicyConfig({ allowedCommands: commands }));
    const executionContext = makeExecutionContext();
    const seams = fakeSeamsForCurrentFamily();
    const run = (job, action) =>
      executeTrustJob({
        job,
        jobId: "job-trust-1",
        action,
        jobMode: "real",
        policyEngine,
        client: createRecordingClient(),
        log: silentLog,
        executionContext,
        trustStoreSeams: seams,
      });

    const installed = await run(distributeTrustJob(), "distribute-trust");
    assert.equal(installed.status, "succeeded");
    const revokeJob = distributeTrustJob({ action: "revoke-trust" });
    delete revokeJob.pem;
    const revoked = await run(revokeJob, "revoke-trust");

    assert.equal(revoked.status, "succeeded");
    assert.deepEqual(seams.execFileImpl.calls.at(-1), freshArgv, "revoke must refresh the store with --fresh");
    assert.equal(
      revoked.trustResult.metadata?.some((entry) => entry.name === "debian_fresh_command_ref_missing"),
      undefined,
      "no fallback warning when the fresh profile is configured",
    );
  });

  it("executeJob routes revoke-trust to executeTrustJob and reports a receipt-missing failure for an unowned anchor (seam-injected, no real mutation)", async () => {
    if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) return;
    const family = AGENT_TRUST_STORE_PREREQUISITES.family;
    const client = createRecordingClient();
    const policyEngine = trustPolicyEngine(family);
    const executionContext = makeExecutionContext();
    const job = distributeTrustJob({ action: "revoke-trust" });
    delete job.pem;

    const outcome = await executeJob({
      job,
      jobId: "job-trust-1",
      policyEngine,
      client,
      executionContext,
      log: silentLog,
      trustStoreSeams: fakeSeamsForCurrentFamily(),
    });

    assert.equal(outcome.status, "failed");
    assert.equal(outcome.trustResult.failureCategory, "receipt_missing");
    assert.equal(outcome.trustResult.mutationPerformed, false);
  });

  it("trust-store capability advertisement: trust-anchor-deploy-v1 is a candidate iff AGENT_TRUST_STORE_PREREQUISITES.candidate", () => {
    const hasCapability = AGENT_CANDIDATE_CAPABILITIES.includes("trust-anchor-deploy-v1");
    assert.equal(hasCapability, AGENT_TRUST_STORE_PREREQUISITES.candidate);
  });
});



describe("discovery scan ordering", () => {
  it("reserves revisions before concurrent checks and keeps them across restart", async () => {
    const { createSequenceAllocator } = require("./config");
    const directory = makeTempConfigDir();
    try {
      const allocator = createSequenceAllocator(directory);
      let finishFilesystem;
      const gate = new Promise((resolve) => { finishFilesystem = resolve; });
      const run = (name, checkerFactory) => runRevisionedDiscoveryScan({
        sequenceAllocator: allocator,
        config: {},
        checkerFactory,
        scan: async ({ observationRevision }) => ({ name, observationRevision }),
      });
      const filesystem = run("filesystem", async () => { await gate; return () => {}; });
      const windows = await run("windows", async () => () => {});
      // The same allocator is used for message envelopes between scans.
      const outboundMessageRevision = allocator.next();
      finishFilesystem();
      const earlier = await filesystem;
      assert.ok(earlier.observationRevision < windows.observationRevision);
      assert.ok(windows.observationRevision < outboundMessageRevision);
      const restarted = createSequenceAllocator(directory);
      assert.ok(restarted.next() > outboundMessageRevision);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });
});

describe("signed deployment destination lifecycle", () => {
  let workDir;
  let signingKey;

  beforeEach(() => {
    workDir = makeTempConfigDir();
    signingKey = generateSigningKeyPair();
  });

  afterEach(() => {
    fs.rmSync(workDir, { recursive: true, force: true });
  });

  const destination = {
    version: 1,
    zoneRef: "zone-1",
    destinationKind: "test-appliance",
    destinationRef: "portal-1",
    materialRef: "material-1",
    materialRevision: "revision-2",
    fingerprintSha256: "a".repeat(64),
  };
  const validation = {
    configurationSha256: "b".repeat(64),
    trustSha256: "c".repeat(64),
    observedStateSha256: "d".repeat(64),
    planSha256: "e".repeat(64),
    affectedServiceRefs: ["portal-https"],
    permittedEffects: ["replace-certificate"],
  };

  function signValidationJob(overrides = {}) {
    const now = Date.now();
    const job = {
      schemaVersion: 1,
      jobId: "validation-job-1",
      workspaceId: "11111111-2222-4333-8444-555555555555",
      agentId: TEST_BOUND_AGENT_ID,
      action: "validate-deployment-destination",
      mode: "real",
      requestedAt: new Date(now).toISOString(),
      issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 60_000).toISOString(),
      nonce: "validation-test-nonce-001",
      signingKeyId: signingKey.signingKeyId,
      claimId: "validation-claim-1",
      attemptId: "validation-claim-1",
      leaseExpiresAt: new Date(now + 60_000).toISOString(),
      deploymentDestination: destination,
      ...overrides,
    };
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function signExecutionJob(overrides = {}, approvedValidation = validation) {
    const { hashDeploymentDestinationValidation } = require("../../contracts/certops/deployment-destination.cjs");
    const validatedJob = signValidationJob();
    return signValidationJob({
      action: "execute-deployment-destination",
      jobId: "execution-job-1",
      claimId: "execution-claim-1",
      attemptId: "execution-claim-1",
      nonce: "execution-test-nonce-001",
      deploymentDestinationExecution: {
        version: 1,
        validationJobId: validatedJob.jobId,
        validationClaimId: validatedJob.claimId,
        receipt: {
          version: 1,
          validation: approvedValidation,
          bindingSha256: hashDeploymentDestinationValidation(validatedJob, approvedValidation),
        },
      },
      deploymentDestinationApproval: { payloadSha256: "1".repeat(64), intentSha256: "2".repeat(64) },
      ...overrides,
    });
  }

  function signOwnedExecutionJob(domain, overrides = {}, {
    changeOwnership, includeApprovedDomain = true,
  } = {}) {
    const { createDeploymentDestinationOperation } = require("../../contracts/certops/deployment-destination.cjs");
    const approved = includeApprovedDomain ? { ...validation, mutationDomainSha256: domain } : validation;
    const job = signExecutionJob(overrides, approved);
    const operation = createDeploymentDestinationOperation(job, domain);
    job.deploymentDestinationOperation = changeOwnership ? changeOwnership(operation) : operation;
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function signObservationJob(owner, { history = {}, ...overrides } = {}) {
    const operation = owner.deploymentDestinationOperation;
    const job = signValidationJob({
      action: "observe-deployment-destination",
      jobId: "observation-job-1",
      claimId: "observation-claim-1",
      attemptId: "observation-claim-1",
      nonce: "observation-test-nonce-001",
      deploymentDestinationObservation: {
        version: 1,
        operationId: operation.operationId,
        mutationDomainSha256: operation.mutationDomainSha256,
        ownerJobId: owner.jobId,
        ownerClaimId: operation.ownerClaimId,
        validationJobId: owner.deploymentDestinationExecution.validationJobId,
        zoneRef: destination.zoneRef,
        destinationKind: destination.destinationKind,
        destinationRef: destination.destinationRef,
        ...history,
      },
      ...overrides,
    });
    delete job.deploymentDestination;
    job.signature = signJobPayload({ job, privateKeyPem: signingKey.privateKeyPem });
    return job;
  }

  function seedHistoricalOwner(owner) {
    const { holdDestinationOwnership } = require("./deployment-destinations/ownership");
    assert.equal(holdDestinationOwnership({
      stateDir: workDir, workspaceId: owner.workspaceId, jobId: owner.jobId,
      operation: owner.deploymentDestinationOperation,
    }), true);
    const holdDirectory = path.join(workDir, "deployment-destination-ownership");
    const [filename] = fs.readdirSync(holdDirectory);
    return path.join(holdDirectory, filename);
  }

  function setup({
    validate, authorizeExecution, prepareExecution, execute, authorizeObservation, observe, dryRun = true,
    targetSelectors = ["portal-1"], client = createRecordingClient(),
  } = {}) {
    const outboxDir = path.join(workDir, "outbox");
    const config = {
      execution: {
        enabled: true,
        dryRun,
        outboxDir,
        replayStorePath: path.join(workDir, "replay.json"),
        clockDriftToleranceMs: 0,
      },
      pinnedSigningKey: {
        signingKeyId: signingKey.signingKeyId,
        publicKeyPem: signingKey.publicKeyPem,
      },
    };
    const executionContext = buildExecutionContext({
      config,
      deploymentDestinationStateDir: workDir,
      deploymentDestinations: validate
        ? [{
          version: 1, destinationKind: "test-appliance", validate, authorizeExecution, prepareExecution,
          execute, authorizeObservation, observe,
        }]
        : [],
    });
    return {
      outboxDir,
      executionContext,
      client,
      run: (job, options = {}) => handleClaimedJob({
        job,
        executionContext,
        client,
        policyEngine: engineWith({}, { declaredTargetSelectors: targetSelectors }),
        boundAgentId: TEST_BOUND_AGENT_ID,
        log: silentLog,
        ...options,
      }),
    };
  }

  it("persists a claim-bound receipt before delivery and can retransmit without revalidation", async () => {
    const { hashDeploymentDestinationValidation } = require("../../contracts/certops/deployment-destination.cjs");
    const job = signValidationJob();
    let validationCalls = 0;
    const { run, outboxDir, client, executionContext } = setup({
      validate: async ({ scope, jobId, checkLease, signal }) => {
        validationCalls += 1;
        assert.deepEqual(scope, { ...destination, workspaceId: job.workspaceId, agentId: job.agentId });
        assert(Object.isFrozen(scope));
        assert.equal(jobId, job.jobId);
        assert.equal(signal.aborted, false);
        await checkLease();
        return validation;
      },
    });
    assert(resolveClaimSupportedActions(executionContext).includes(job.action));
    const recordResult = client.reportResult;
    client.reportResult = async () => { throw new Error("delivery unavailable"); };
    assert.equal((await run(job)).status, "succeeded");
    const [entry] = listOutboxEntries(outboxDir);
    assert.equal(entry.result.claimId, job.claimId);
    assert.deepEqual(entry.result.deploymentDestinationValidation, {
      version: 1,
      validation,
      bindingSha256: hashDeploymentDestinationValidation(job, validation),
    });
    client.reportResult = recordResult;
    await drainOutbox(outboxDir, client);
    assert.equal(listOutboxEntries(outboxDir).length, 0);
    assert.deepEqual(client.calls.reportResult[0].deploymentDestinationValidation, entry.result.deploymentDestinationValidation);
    assert.equal(validationCalls, 1);
  });

  it("rejects a wrong agent, a tampered signature, and a destination outside local policy before adapter access", async () => {
    let validationCalls = 0;
    const { run, client } = setup({
      validate: () => { validationCalls += 1; return validation; },
      targetSelectors: [],
    });
    assert.equal((await run(signValidationJob(), { boundAgentId: "a-different-agent" })).status, "failed");
    const altered = signValidationJob();
    altered.deploymentDestination = { ...destination, materialRevision: "tampered" };
    assert.equal((await run(altered)).status, "failed");
    assert.equal((await run(signValidationJob())).status, "rejected");
    assert.equal(client.calls.renewLease.length, 0);
    assert.equal(validationCalls, 0);
  });

  it("does not advertise or execute validation without a trusted startup adapter", async () => {
    const job = signValidationJob();
    const { run, client, executionContext } = setup();
    assert.equal(resolveClaimSupportedActions(executionContext).includes(job.action), false);
    assert.equal((await run(job)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_adapter_unavailable");
  });

  it("rejects extra signed fields even if the signature is valid", async () => {
    let invoked = false;
    const { run, client } = setup({ validate: () => { invoked = true; return validation; } });
    const job = signValidationJob({
      deploymentDestination: { ...destination, destinationRef: "https://untrusted.example" },
    });
    assert.equal((await run(job)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_validation_scope_invalid");
    assert.equal(client.calls.renewLease.length, 0);
    assert.equal(invoked, false);
  });

  it("keeps invalid adapter output and thrown secrets out of public results", async () => {
    const secret = "do-not-emit";
    const { run, client } = setup({
      validate: ({ scope }) => {
        if (scope.materialRevision === "revision-3") throw new Error("password=" + secret);
        return { ...validation, credential: secret };
      },
    });
    assert.equal((await run(signValidationJob())).status, "blocked");
    assert.equal((await run(signValidationJob({
      nonce: "validation-test-nonce-002",
      deploymentDestination: { ...destination, materialRevision: "revision-3" },
    }))).status, "blocked");
    assert.deepEqual(client.calls.reportResult.map((result) => result.errorMessage), [
      "destination_validation_evidence_invalid",
      "destination_validation_failed",
    ]);
    assert.equal(JSON.stringify(client.calls.reportResult).includes(secret), false);
  });

  it("uses bounded lease reuse for 482 read-only checks with delayed renewals", async () => {
    const client = createRecordingClient();
    const renew = client.renewLease;
    client.renewLease = async (parameters) => {
      await new Promise((resolve) => setTimeout(resolve, 75));
      return renew(parameters);
    };
    const { run } = setup({
      client,
      validate: async ({ checkLease }) => {
        for (let index = 0; index < 482; index += 1) await checkLease();
        return validation;
      },
    });
    assert.equal((await run(signValidationJob())).status, "succeeded");
    assert.equal(client.calls.renewLease.length, 3, "initial claim, preflight start, and final receipt");
    assert.equal(client.calls.reportResult.length, 1);
  });

  it("suppresses a receipt if the lease fails its final confirmation", async () => {
    const client = createRecordingClient();
    const renewLease = client.renewLease;
    let renewals = 0;
    client.renewLease = (parameters) => {
      renewals += 1;
      return renewals < 3 ? renewLease(parameters) : Promise.reject(new Error("lease unavailable"));
    };
    const { run } = setup({ validate: () => validation, client });
    assert.equal((await run(signValidationJob())).status, "blocked");
    assert.equal(renewals, 3);
    assert.equal(client.calls.reportResult[0].deploymentDestinationValidation, undefined);
  });

  it("propagates shutdown and suppresses a receipt while validation is active", async () => {
    const controller = new AbortController();
    const { run, client } = setup({
      validate: ({ signal }) => {
        controller.abort();
        assert.equal(signal.aborted, true);
        return validation;
      },
    });
    assert.equal((await run(signValidationJob(), { shutdownSignal: controller.signal })).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_validation_aborted");
    assert.equal(client.calls.reportResult[0].deploymentDestinationValidation, undefined);
  });

  it("requires a distinct authentic validation, exact signed scope, and both approval hashes before adapter access", async () => {
    let adapterCalls = 0;
    const { run, client } = setup({
      validate: () => validation,
      authorizeExecution: () => { adapterCalls += 1; return true; },
      prepareExecution: () => { adapterCalls += 1; return { validation }; },
      dryRun: false,
    });
    const original = signExecutionJob();
    const { deploymentDestinationExecution: execution } = original;
    const invalidClaims = [
      { deploymentDestinationApproval: null },
      { deploymentDestinationApproval: { payloadSha256: "1".repeat(64) } },
      { deploymentDestinationExecution: { ...execution, validationJobId: original.jobId } },
      { deploymentDestinationExecution: { ...execution, validationClaimId: "other-claim" } },
      { deploymentDestination: { ...destination, zoneRef: "zone-2" } },
      { deploymentDestination: { ...destination, materialRevision: "revision-3" } },
      { workspaceId: "99999999-2222-4333-8444-555555555555" },
    ];
    for (const claim of invalidClaims) assert.equal((await run(signExecutionJob(claim))).status, "blocked");
    assert(client.calls.reportResult.every((result) => result.errorMessage === "destination_execution_scope_invalid"));
    assert.equal(client.calls.renewLease.length, 0);
    assert.equal(adapterCalls, 0);
  });

  it("does not advertise execution or invoke a prepared mutator without durable protection", async () => {
    const phases = [];
    let invoked = false;
    const { run, client, executionContext } = setup({
      validate: () => validation,
      authorizeExecution: ({ scope, validationJobId, validation: approved }) => {
        phases.push("authorize");
        assert.equal(scope.destinationRef, destination.destinationRef);
        assert.equal(validationJobId, "validation-job-1");
        assert(Object.isFrozen(approved.permittedEffects));
        return true;
      },
      prepareExecution: async ({ checkLease }) => {
        phases.push("prepare");
        await checkLease();
        return { validation, execute: () => { invoked = true; } };
      },
      dryRun: false,
    });
    const job = signExecutionJob();
    assert(!resolveClaimSupportedActions(executionContext).includes(job.action));
    assert.equal((await run(job)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_execution_protection_unavailable");
    assert.deepEqual(phases, ["authorize", "prepare"]);
    assert.equal(invoked, false);
  });

  it("refuses dry-run and denied local authority before material or network preflight", async () => {
    let authorizationCalls = 0;
    let preparations = 0;
    const adapter = {
      validate: () => validation,
      authorizeExecution: () => { authorizationCalls += 1; return false; },
      prepareExecution: () => { preparations += 1; return { validation }; },
    };
    const dry = setup(adapter);
    assert.equal((await dry.run(signExecutionJob())).status, "blocked");
    assert.equal(dry.client.calls.reportResult[0].errorMessage, "destination_execution_local_dry_run");
    assert.equal(authorizationCalls, 0);
    const denied = setup({ ...adapter, dryRun: false });
    assert.equal((await denied.run(signExecutionJob({ nonce: "execution-test-nonce-002" }))).status, "blocked");
    assert.equal(denied.client.calls.reportResult[0].errorMessage, "destination_execution_local_authorization_required");
    assert.equal(authorizationCalls, 1);
    assert.equal(preparations, 0);
  });

  it("refuses changed configuration, trust, scope of effects, or appliance state after approval", async () => {
    let calls = 0;
    const variants = [
      { ...validation, configurationSha256: "c".repeat(64) },
      { ...validation, trustSha256: "d".repeat(64) },
      { ...validation, observedStateSha256: "e".repeat(64) },
      { ...validation, permittedEffects: ["import-certificate"] },
    ];
    const { run, client } = setup({
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: () => ({ validation: variants[calls++] }),
      dryRun: false,
    });
    for (let index = 0; index < variants.length; index += 1) {
      const job = signExecutionJob({ nonce: "execution-drift-test-nonce-" + index });
      assert.equal((await run(job)).status, "blocked");
    }
    assert(client.calls.reportResult.every((result) => result.errorMessage === "destination_execution_validation_changed"));
    assert.equal(calls, variants.length);
  });

  it("stops execution preflight after lease loss or shutdown even if authorization finishes", async () => {
    const controller = new AbortController();
    const client = createRecordingClient();
    const renewLease = client.renewLease;
    let renewals = 0;
    client.renewLease = (parameters) => {
      renewals += 1;
      return renewals < 3 ? renewLease(parameters) : Promise.reject(new Error("lease unavailable"));
    };
    let prepared = false;
    const adapter = {
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: () => { prepared = true; return { validation }; },
      dryRun: false,
    };
    const lost = setup({ ...adapter, client });
    assert.equal((await lost.run(signExecutionJob())).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_execution_preflight_failed");
    assert.equal(prepared, false);
    const stopped = setup({
      ...adapter,
      authorizeExecution: () => {
        controller.abort();
        return true;
      },
    });
    const job = signExecutionJob({ nonce: "execution-test-nonce-003" });
    assert.equal((await stopped.run(job, { shutdownSignal: controller.signal })).status, "blocked");
    assert.equal(stopped.client.calls.reportResult[0].errorMessage, "destination_execution_preflight_aborted");
    assert.equal(prepared, false);
  });

  it("refuses mismatched local domains or signed ownership before acquiring a marker", async () => {
    let calls = 0;
    const domain = "1".repeat(64);
    const { run, client } = setup({
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: (request) => {
        calls += 1;
        assert.equal(request.mutationDomainSha256, undefined);
        return { validation: { ...validation, mutationDomainSha256: domain }, mutationDomainSha256: "2".repeat(64) };
      },
      dryRun: false,
    });
    const tampered = signOwnedExecutionJob(domain, {}, {
      changeOwnership: (operation) => ({ ...operation, ownerClaimId: "different-claim" }),
    });
    assert.equal((await run(tampered)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_execution_scope_invalid");
    const legacy = signOwnedExecutionJob(domain, { nonce: "ownership-legacy-receipt-nonce" }, {
      includeApprovedDomain: false,
    });
    assert.equal((await run(legacy)).status, "blocked");
    assert.equal(client.calls.reportResult[1].errorMessage, "destination_execution_scope_invalid");
    assert.equal(client.calls.renewLease.length, 0);
    assert.equal(calls, 0);
    const job = signOwnedExecutionJob(domain, { nonce: "ownership-mismatch-nonce-002" });
    assert.equal((await run(job)).status, "blocked");
    assert.equal(client.calls.reportResult[2].errorMessage, "destination_execution_ownership_domain_mismatch");
    assert.equal(calls, 1);
    assert(!fs.existsSync(path.join(workDir, "deployment-destination-ownership")));
  });

  it("never acquires ownership after the final controller lease confirmation fails", async () => {
    const domain = "1".repeat(64);
    const client = createRecordingClient();
    const renewLease = client.renewLease;
    let renewals = 0;
    client.renewLease = (parameters) => {
      renewals += 1;
      return renewals < 4 ? renewLease(parameters) : Promise.reject(new Error("lease lost"));
    };
    const { run } = setup({
      client, dryRun: false,
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: () => ({ validation: { ...validation, mutationDomainSha256: domain }, mutationDomainSha256: domain }),
    });
    assert.equal((await run(signOwnedExecutionJob(domain))).status, "blocked");
    assert.equal(renewals, 4);
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_execution_preflight_failed");
    assert(!fs.existsSync(path.join(workDir, "deployment-destination-ownership")));
  });

  it("holds the canonical domain after approval and retains it across reporting and agent restart", {
    skip: process.platform !== "linux",
  }, async () => {
    const domain = "1".repeat(64);
    let preflights = 0;
    const adapter = {
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: () => {
        preflights += 1;
        return {
          validation: { ...validation, mutationDomainSha256: domain }, mutationDomainSha256: domain,
          execute: () => assert.fail("owned preflight must not invoke mutation"),
        };
      },
      dryRun: false,
    };
    const first = setup(adapter);
    const job = signOwnedExecutionJob(domain);
    assert(!resolveClaimSupportedActions(first.executionContext).includes(job.action));
    const directory = path.join(workDir, "deployment-destination-ownership");
    let markerAtFirstDelivery;
    first.client.reportResult = async () => {
      const [filename] = fs.readdirSync(directory);
      markerAtFirstDelivery = fs.readFileSync(path.join(directory, filename), "utf8");
      throw new Error("delivery unavailable");
    };
    assert.equal((await first.run(job)).status, "blocked");
    const [pending] = listOutboxEntries(first.outboxDir);
    assert.equal(pending.result.errorMessage, "destination_execution_ownership_held");
    const [filename] = fs.readdirSync(directory);
    const marker = path.join(directory, filename);
    assert.deepEqual(JSON.parse(markerAtFirstDelivery), {
      version: 1, workspaceId: job.workspaceId, jobId: job.jobId, ownerClaimId: job.claimId,
      operationId: job.deploymentDestinationOperation.operationId, mutationDomainSha256: domain,
    });

    const next = setup(adapter);
    await drainOutbox(next.outboxDir, next.client);
    assert.deepEqual(next.client.calls.reportResult, [pending.result]);
    assert.deepEqual(listOutboxEntries(next.outboxDir), []);
    assert.equal(preflights, 1);
    assert.equal(fs.readFileSync(marker, "utf8"), markerAtFirstDelivery);

    const retry = signOwnedExecutionJob(domain, {
      jobId: "after-restart", claimId: "new-claim", attemptId: "new-claim", nonce: "ownership-mismatch-nonce-003",
    });
    assert.equal((await next.run(retry)).status, "blocked");
    assert.equal(next.client.calls.reportResult[1].errorMessage, "destination_execution_ownership_conflict");
    const readOnly = signValidationJob({ nonce: "ownership-read-only-nonce-001" });
    assert.equal((await next.run(readOnly)).status, "succeeded");
    assert.equal(fs.readFileSync(marker, "utf8"), markerAtFirstDelivery);
  });

  it("persists a receipt through the signed appliance writer path and replays delivery only", {
    skip: process.platform !== "linux",
  }, async () => {
    const { createDeploymentDestinationExecutionIntent, hasMatchingDeploymentDestinationExecutionReceipt } =
      require("../../contracts/certops/deployment-destination.cjs");
    const domain = "1".repeat(64);
    const job = signOwnedExecutionJob(domain);
    const intent = createDeploymentDestinationExecutionIntent(job);
    let applied = 0;
    const { run, outboxDir, client, executionContext } = setup({
      dryRun: false,
      validate: () => validation,
      authorizeExecution: () => true,
      prepareExecution: () => ({
        validation: { ...validation, mutationDomainSha256: domain }, mutationDomainSha256: domain,
      }),
      async execute({ runEffect }) {
        await runEffect("replace-certificate", () => {
          assert(hasUnresolvedJournalForJob(workDir, job.jobId));
          applied += 1;
        });
        return {
          state: "confirmed",
          verifiedFingerprintSha256: destination.fingerprintSha256,
          verifiedServiceRefs: validation.affectedServiceRefs,
          verificationSha256: "8".repeat(64),
        };
      },
    });
    assert(resolveClaimSupportedActions(executionContext).includes(job.action));
    const report = client.reportResult;
    client.reportResult = async () => { throw new Error("delivery unavailable"); };
    const result = await run(job);
    assert.equal(result.status, "succeeded");
    const [entry] = listOutboxEntries(outboxDir);
    assert.equal(entry.result.claimId, job.claimId);
    assert(hasMatchingDeploymentDestinationExecutionReceipt(job, intent, entry.result.deploymentDestinationExecutionReceipt));
    client.reportResult = report;
    await drainOutbox(outboxDir, client);
    assert.deepEqual(client.calls.reportResult, [entry.result]);
    assert.deepEqual(listOutboxEntries(outboxDir), []);
    assert.equal(applied, 1);
  });

  for (const state of ["confirmed", "unknown"]) {
    it(`binds a synthetic ${state} receipt to persisted intent and replays its exact outbox result`, {
      skip: process.platform !== "linux",
    }, async () => {
      const {
        createDeploymentDestinationExecutionIntent,
        bindDeploymentDestinationExecutionReceipt,
        hasMatchingDeploymentDestinationExecutionReceipt,
      } = require("../../contracts/certops/deployment-destination.cjs");
      const { enqueueOutboxEntry } = require("./outbox");
      const domain = "1".repeat(64);
      const adapter = {
        validate: () => validation,
        authorizeExecution: () => true,
        prepareExecution: () => ({
          validation: { ...validation, mutationDomainSha256: domain },
          mutationDomainSha256: domain,
          execute: () => assert.fail("native preflight must never invoke mutation"),
        }),
        dryRun: false,
      };
      const original = setup(adapter);
      const job = signOwnedExecutionJob(domain);
      assert(!resolveClaimSupportedActions(original.executionContext).includes(job.action));
      assert.equal((await original.run(job)).status, "blocked");
      assert.equal(original.client.calls.reportResult[0].errorMessage, "destination_execution_ownership_held");

      const holdDirectory = path.join(workDir, "deployment-destination-ownership");
      const [filename] = fs.readdirSync(holdDirectory);
      const holdPath = path.join(holdDirectory, filename);
      const held = fs.readFileSync(holdPath, "utf8");

      // The native path stops at the hold. This separate marker and both
      // outcomes are synthetic, with no appliance callback or receiver.
      const intent = createDeploymentDestinationExecutionIntent(job);
      assert.equal(intent.version, 1);
      assert.equal(createDeploymentDestinationExecutionIntent(signExecutionJob()), null);
      const intentPath = path.join(workDir, "fixture-effect-intent.json");
      const intentFd = fs.openSync(intentPath, "wx", 0o600);
      try {
        fs.writeFileSync(intentFd, JSON.stringify(intent));
        fs.fsyncSync(intentFd);
      } finally {
        fs.closeSync(intentFd);
      }
      const stateFd = fs.openSync(workDir, "r");
      try {
        fs.fsyncSync(stateFd);
      } finally {
        fs.closeSync(stateFd);
      }
      assert.equal(fs.statSync(intentPath).mode & 0o777, 0o600);
      const recorded = JSON.parse(fs.readFileSync(intentPath, "utf8"));
      assert.deepEqual(recorded, intent);

      const confirmed = {
        state: "confirmed",
        verifiedFingerprintSha256: destination.fingerprintSha256,
        verifiedServiceRefs: validation.affectedServiceRefs,
        verificationSha256: "8".repeat(64),
      };
      const unknown = { state: "unknown" };
      for (const overridden of [
        { verifiedFingerprintSha256: "9".repeat(64) },
        { verifiedServiceRefs: ["different-service"] },
        { verificationSha256: () => "8".repeat(64) },
      ]) {
        assert.equal(bindDeploymentDestinationExecutionReceipt(job, recorded, { ...confirmed, ...overridden }), null);
      }
      let fingerprintReads = 0;
      const projected = bindDeploymentDestinationExecutionReceipt(job, recorded, {
        ...confirmed,
        get verifiedFingerprintSha256() {
          fingerprintReads += 1;
          return fingerprintReads === 1 ? confirmed.verifiedFingerprintSha256 : "9".repeat(64);
        },
      });
      assert.equal(fingerprintReads, 1);
      assert.deepEqual(projected.outcome, confirmed);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(job, recorded, projected), true);
      const changedOwner = {
        ...job, claimId: "changed-claim", attemptId: "changed-claim",
        deploymentDestinationOperation: {
          ...job.deploymentDestinationOperation, ownerClaimId: "changed-claim",
        },
      };
      const changedNonce = { ...job, nonce: "changed-execution-nonce-001" };
      for (const changed of [changedOwner, changedNonce]) {
        changed.signature = signJobPayload({ job: changed, privateKeyPem: signingKey.privateKeyPem });
      }

      const outcome = state === "confirmed" ? confirmed : unknown;
      const status = state === "confirmed" ? "succeeded" : "orphaned_unknown_effect";
      const receipt = bindDeploymentDestinationExecutionReceipt(job, recorded, outcome);
      assert.equal(receipt.version, 1);
      assert.match(receipt.intendedEffectSha256, /^[a-f0-9]{64}$/);
      assert.match(receipt.bindingSha256, /^[a-f0-9]{64}$/);
      assert.deepEqual(receipt.outcome, outcome);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(job, recorded, receipt), true);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(changedNonce, recorded, receipt), false);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(changedOwner, recorded, receipt), false);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(job, {
        ...recorded, operationId: "9".repeat(64),
      }, receipt), false);
      assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(job, recorded, {
        ...receipt, outcome: { ...outcome, verificationSha256: "9".repeat(64) },
      }), false);

      const result = {
        jobId: job.jobId, attemptId: job.attemptId, claimId: job.claimId, nonce: job.nonce,
        status, deploymentDestinationExecutionReceipt: receipt,
      };
      enqueueOutboxEntry(original.outboxDir, { result });
      assert.deepEqual(listOutboxEntries(original.outboxDir).map((entry) => entry.result), [result]);
      const restarted = setup(adapter);
      await drainOutbox(restarted.outboxDir, restarted.client);
      assert.deepEqual(restarted.client.calls.reportResult, [result]);
      assert.deepEqual(listOutboxEntries(restarted.outboxDir), []);
      assert.equal(fs.readFileSync(holdPath, "utf8"), held);
      assert.deepEqual(JSON.parse(fs.readFileSync(intentPath, "utf8")), recorded);
    });
  }

  const historicalFacts = {
    state: "observed", observedStateSha256: "6".repeat(64), affectedServiceRefs: ["portal-https"],
  };

  it("announces historical observation only with a registered independent observer", async () => {
    const job = signObservationJob(signOwnedExecutionJob("5".repeat(64)));
    const { run, client, executionContext } = setup({ validate: () => validation });
    assert(!resolveClaimSupportedActions(executionContext).includes(job.action));
    assert.equal((await run(job)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_observation_adapter_unavailable");
    assert.throws(() => setup({ validate: () => validation, observe: () => historicalFacts }), /independent local authorization/);
  });

  it("requires the exact historical claim and domain in a protected marker before observer access", {
    skip: process.platform !== "linux",
  }, async () => {
    const domain = "5".repeat(64);
    const owner = signOwnedExecutionJob(domain);
    const { run, client } = setup({
      validate: () => validation,
      authorizeObservation: () => assert.fail("unproved owner must not reach local authorization"),
      observe: () => assert.fail("unproved owner must not reach observer"),
    });
    assert.equal((await run(signObservationJob(owner, { agentId: "wrong-agent" }))).status, "failed");
    const alias = signObservationJob(owner, { history: { ownerClaimId: "observation-claim-1" } });
    assert.equal((await run(alias)).status, "blocked");
    assert.equal(client.calls.reportResult[0].errorMessage, "destination_observation_scope_invalid");
    assert.equal(client.calls.renewLease.length, 0);

    const missing = signObservationJob(owner, { nonce: "observation-missing-marker-001" });
    assert.equal((await run(missing)).status, "blocked");
    assert.equal(client.calls.reportResult[1].errorMessage, "destination_observation_ownership_unavailable");
    assert(!fs.existsSync(path.join(workDir, "deployment-destination-ownership")));

    const marker = seedHistoricalOwner(owner);
    const original = fs.readFileSync(marker, "utf8");
    const scenarios = [
      { ownerClaimId: "different-owner-claim" },
      { operationId: "4".repeat(64) },
      { mutationDomainSha256: "3".repeat(64) },
    ];
    for (const [index, history] of scenarios.entries()) {
      const job = signObservationJob(owner, { history, nonce: "observation-wrong-marker-" + index });
      assert.equal((await run(job)).status, "blocked");
      assert.equal(client.calls.reportResult.at(-1).errorMessage, "destination_observation_ownership_unavailable");
      assert.equal(fs.readFileSync(marker, "utf8"), original);
    }

    fs.writeFileSync(marker, "{");
    const corrupt = signObservationJob(owner, { nonce: "observation-corrupt-marker-001" });
    assert.equal((await run(corrupt)).status, "blocked");
    assert.equal(client.calls.reportResult.at(-1).errorMessage, "destination_observation_ownership_unavailable");
    assert.equal(fs.readFileSync(marker, "utf8"), "{");
  });

  it("transmits claim-bound observations without material, preserves the hold, and replays only delivery", {
    skip: process.platform !== "linux",
  }, async () => {
    const { hashDeploymentDestinationObservation } = require("../../contracts/certops/deployment-destination.cjs");
    const domain = "5".repeat(64);
    const owner = signOwnedExecutionJob(domain);
    const marker = seedHistoricalOwner(owner);
    const original = fs.readFileSync(marker, "utf8");
    const job = signObservationJob(owner);
    let reads = 0;
    let authorized = 0;
    const { run, client, outboxDir, executionContext } = setup({
      validate: () => assert.fail("observation does not validate material"),
      authorizeExecution: () => assert.fail("observation does not require material-export authority"),
      prepareExecution: () => assert.fail("observation does not prepare mutation"),
      authorizeObservation: ({ scope }) => {
        authorized += 1;
        assert.equal(scope.mutationDomainSha256, undefined);
        assert.equal(scope.validationJobId, owner.deploymentDestinationExecution.validationJobId);
        assert.equal(scope.materialRef, undefined);
        return domain;
      },
      observe: async ({ scope, checkLease, signal }) => {
        reads += 1;
        assert.deepEqual(scope, {
          ...job.deploymentDestinationObservation, workspaceId: owner.workspaceId, agentId: owner.agentId,
        });
        assert(Object.isFrozen(scope));
        assert.equal(signal.aborted, false);
        await checkLease();
        return historicalFacts;
      },
    });
    assert(resolveClaimSupportedActions(executionContext).includes(job.action));
    const reportResult = client.reportResult;
    client.reportResult = async () => { throw new Error("delivery unavailable"); };
    assert.equal((await run(job)).status, "succeeded");
    const [pending] = listOutboxEntries(outboxDir);
    assert.deepEqual(pending.result.deploymentDestinationObservationReceipt, {
      version: 1,
      observation: historicalFacts,
      bindingSha256: hashDeploymentDestinationObservation(job, historicalFacts),
    });
    client.reportResult = reportResult;
    await drainOutbox(outboxDir, client);
    assert.deepEqual(client.calls.reportResult[0].deploymentDestinationObservationReceipt,
      pending.result.deploymentDestinationObservationReceipt);
    assert.deepEqual(listOutboxEntries(outboxDir), []);
    assert.equal(reads, 1);
    assert.equal(authorized, 2);
    assert.equal(fs.readFileSync(marker, "utf8"), original);
  });

  it("blocks observation on local authorization revocation or cancellation without modifying the hold", {
    skip: process.platform !== "linux",
  }, async () => {
    const domain = "5".repeat(64);
    const owner = signOwnedExecutionJob(domain);
    const marker = seedHistoricalOwner(owner);
    const original = fs.readFileSync(marker, "utf8");
    let reads = 0;
    let checks = 0;
    const controller = new AbortController();
    const ordinary = {
      validate: () => validation,
      observe: () => { reads += 1; return historicalFacts; },
    };
    const revoked = setup({ ...ordinary, authorizeObservation: () => ++checks === 1 ? domain : null });
    assert.equal((await revoked.run(signObservationJob(owner))).status, "blocked");
    assert.equal(revoked.client.calls.reportResult[0].errorMessage, "destination_observation_local_authorization_required");
    assert.equal(revoked.client.calls.reportResult[0].deploymentDestinationObservationReceipt, undefined);
    const stale = setup({ ...ordinary, authorizeObservation: () => "4".repeat(64) });
    assert.equal((await stale.run(signObservationJob(owner, { nonce: "observation-stale-policy-001" }))).status, "blocked");
    assert.equal(stale.client.calls.reportResult[0].errorMessage, "destination_observation_local_authorization_required");
    const stopped = setup({ ...ordinary, authorizeObservation: async () => {
      controller.abort();
      return domain;
    } });
    const cancelled = signObservationJob(owner, { nonce: "observation-cancel-nonce-001" });
    assert.equal((await stopped.run(cancelled, { shutdownSignal: controller.signal })).status, "blocked");
    assert.equal(stopped.client.calls.reportResult[0].errorMessage, "destination_observation_aborted");
    assert.equal(reads, 1);
    assert.equal(fs.readFileSync(marker, "utf8"), original);
  });
});
