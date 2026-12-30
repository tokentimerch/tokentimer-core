"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, afterEach, before, beforeEach, describe, it } = require("node:test");

const { createAcmeAdapter } = require("./index");
const { HTTP01_CAPABILITY, findChallengeProblem, hasUsableWebroot, selectWebroot } = require("./http01-job");
const { validateAcmeWebroots } = require("./http01-webroot");
const { _resetQualifiedCapabilitiesCacheForTests, _setManifestModulePathForTests } = require("../capabilities");
const { createPolicyEngine, loadPolicyConfig } = require("../policy");

const LINUX_SKIP = process.platform === "linux" ? false : "requires Linux directories";
const CA_ENDPOINT = "https://ca.example/directory";
const HTTP01 = { challengeType: "http-01", webrootRef: "site" };

describe("ACME challenge named by a signed job", () => {
  const problem = (job, qualified = true) => findChallengeProblem({ action: "renew", ...job }, { qualified });

  it("leaves DNS-01 jobs alone, whatever the build qualifies", () => {
    for (const qualified of [true, false]) {
      assert.equal(problem({ dnsProvider: "cloudflare", dnsZone: "example.com" }, qualified), null);
      assert.equal(problem({ action: "deploy" }, qualified), null);
    }
  });

  it("accepts an HTTP-01 job only in a qualified build", () => {
    assert.equal(problem(HTTP01), null);
    assert.match(problem(HTTP01, false), /not qualified/);
  });

  it("refuses an unknown or incomplete challenge instead of running DNS-01", () => {
    for (const job of [{ webrootRef: "site" }, { challengeType: "tls-alpn-01" }, { challengeType: null }, { challengeType: "dns-01" }]) {
      assert.match(problem(job), /does not support ACME challenge type/);
    }
  });

  it("rejects null DNS fields in previously issued jobs without throwing", () => {
    const policy = createPolicyEngine(loadPolicyConfig({ allowedDnsZones: ["example.com"] }));
    for (const field of ["dnsZone", "dnsProvider"]) {
      assert.match(problem({ ...HTTP01, [field]: null }), /DNS provider or zone/);
      assert.equal(policy.evaluateJob({ [field]: null }).allowed, false);
    }
  });

  it("refuses HTTP-01 outside a file installation by an ACME client", () => {
    assert.match(problem({ ...HTTP01, action: "deploy" }), /only to ACME issuance and renewal/);
    assert.match(problem({ ...HTTP01, issuerKind: "adcs" }), /only to ACME issuance and renewal/);
    assert.match(problem({ ...HTTP01, keyMode: "os-store-managed" }), /installed as files/);
    assert.match(problem({ ...HTTP01, publication: {} }), /installed as files/);
    assert.match(problem({ ...HTTP01, dnsZone: "example.com" }), /DNS provider or zone/);
  });
});

describe("HTTP-01 capability declaration", () => {
  const acmeWebroots = validateAcmeWebroots({ site: { path: "/var/www/html", domains: ["example.com"] } });
  const execution = { enabled: true };

  it("needs execution and a webroot that is both configured and allowed", () => {
    assert.equal(hasUsableWebroot({ execution, acmeWebroots, policy: { allowedWebroots: ["site"] } }), true);
    assert.equal(hasUsableWebroot({ execution: { enabled: false }, acmeWebroots, policy: { allowedWebroots: ["site"] } }), false);
    assert.equal(hasUsableWebroot({ execution, acmeWebroots, policy: { allowedWebroots: ["other"] } }), false);
    assert.equal(hasUsableWebroot({ execution, acmeWebroots, policy: {} }), false);
    assert.equal(hasUsableWebroot({ execution, acmeWebroots: null, policy: { allowedWebroots: ["site"] } }), false);
  });
});

describe("Certbot challenge arguments", () => {
  const challengeArgs = ["--preferred-challenges", "http", "--webroot", "--webroot-path", "/var/www/html"];
  const options = {
    caEndpoint: CA_ENDPOINT,
    domains: ["example.com"],
    csrPath: "/state/keys/job.csr.pem",
    outCertPath: "/state/keys/job.cert.pem",
    stateDir: "/state",
    checkCaEndpoint: () => ({ allowed: true }),
  };

  function adapter(kind, output = {}) {
    const calls = [];
    return {
      calls,
      ...createAcmeAdapter({
        kind,
        commandProfile: { argv: [kind] },
        platform: "linux",
        execFileImpl: (_file, args, _options, callback) => {
          calls.push(args);
          callback(output.code ? Object.assign(new Error("failed"), { code: output.code }) : null, output.stdout ?? "", output.stderr ?? "");
        },
      }),
    };
  }

  it("replaces the DNS hooks and nothing else", async () => {
    const certbot = adapter("certbot");
    await certbot.runRenewal(options);
    await certbot.runRenewal({ ...options, challengeArgs });
    const [dns01, http01] = certbot.calls;
    const start = dns01.indexOf("--preferred-challenges");
    const end = dns01.indexOf("--csr");
    assert.deepEqual(http01, [...dns01.slice(0, start), ...challengeArgs, ...dns01.slice(end)]);
    assert.ok(!http01.some((argument) => /dns|manual/i.test(argument)));
  });

  it("refuses the arguments for acme.sh and unsafe values", async () => {
    await assert.rejects(adapter("acme.sh").runRenewal({ ...options, challengeArgs }), /certbot adapter/);
    await assert.rejects(adapter("certbot").runRenewal({ ...options, challengeArgs: [] }), /non-empty array/);
    await assert.rejects(adapter("certbot").runRenewal({ ...options, challengeArgs: ["--webroot-path", "/a;b"] }), /shell metacharacter/);
  });

  it("explains a refused challenge even when its reason is past the excerpt limit", async () => {
    const stdout = `${"x".repeat(2000)}\n  Domain: example.com\n  Type:   connection\n  Detail: 192.0.2.1: Connection refused\n`;
    const failed = { code: 1, stdout, stderr: "Some challenges have failed." };
    const result = await adapter("certbot", failed).runRenewal({ ...options, challengeArgs });
    assert.equal(result.challengeFailure.code, "HTTP01_PORT80_UNREACHABLE");
    assert.equal((await adapter("certbot", failed).runRenewal(options)).challengeFailure, undefined);
  });

  it("does not quote an output that contains a private key", async () => {
    const stdout = "  Domain: example.com\n  Type:   connection\n  Detail: PRIVATE KEY\n";
    const result = await adapter("certbot", { code: 1, stdout }).runRenewal({ ...options, challengeArgs });
    assert.equal(result.challengeFailure, undefined);
  });
});

// skip-reason: platform - webroot permissions and HTTP-01 execution are Linux-only.
describe("HTTP-01 renewal on a Linux host", { skip: LINUX_SKIP }, () => {
  const CERTIFICATE_ID = "certificate-http01";
  const DOMAIN = "chain.example.com";
  const fixture = (name) => fs.readFileSync(path.join(__dirname, "..", "verify", "fixtures", name), "utf8");
  const entrypoint = require.resolve("../index.js");
  let agent;
  let manifestDir;
  let root;
  let webroot;
  let challengeDir;

  before(() => {
    manifestDir = fs.mkdtempSync(path.join(os.tmpdir(), "http01-manifest-"));
    const manifest = path.join(manifestDir, "qualified.cjs");
    fs.writeFileSync(manifest, `module.exports = ${JSON.stringify({ qualified: [HTTP01_CAPABILITY] })};`);
    _setManifestModulePathForTests(manifest);
    delete require.cache[entrypoint];
    agent = require(entrypoint);
  });
  after(() => {
    delete require.cache[entrypoint];
    _resetQualifiedCapabilitiesCacheForTests();
    fs.rmSync(manifestDir, { recursive: true, force: true });
  });
  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "http01-job-")));
    webroot = path.join(root, "html");
    challengeDir = path.join(webroot, ".well-known", "acme-challenge");
    fs.mkdirSync(challengeDir, { recursive: true });
    for (const directory of [webroot, path.dirname(challengeDir), challengeDir]) fs.chmodSync(directory, 0o755);
    for (const directory of ["deployed", "state/keys"]) fs.mkdirSync(path.join(root, directory), { recursive: true });
    fs.writeFileSync(path.join(root, "state/keys", `${CERTIFICATE_ID}.key.pem`), fixture("chain-leaf.key.pem"), { mode: 0o600 });
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  function certbot({ code = 0, stdout = "" } = {}) {
    const calls = [];
    const execFile = (_file, args, _options, callback) => {
      calls.push(args);
      if (code === 0) {
        for (const [flag, name] of [["--cert-path", "chain-leaf.crt.pem"], ["--chain-path", "intermediate.crt.pem"], ["--fullchain-path", "chain-leaf-fullchain.crt.pem"]]) {
          fs.writeFileSync(args[args.indexOf(flag) + 1], fixture(name));
        }
      }
      process.nextTick(() => callback(code ? Object.assign(new Error("failed"), { code }) : null, stdout, code ? "Some challenges have failed." : ""));
    };
    return Object.assign(execFile, { calls });
  }

  async function run({ job = {}, policy = {}, acmeWebroots = { site: { path: webroot, domains: ["example.com"] } }, exec = certbot() } = {}) {
    const evidence = [];
    const outcome = await agent.executeJob({
      job: {
        jobId: "job-http01", workspaceId: "11111111-1111-4111-8111-111111111111", certificateId: CERTIFICATE_ID,
        action: "renew", mode: "real", target: { type: "domain", reference: DOMAIN }, commandRef: "certbot-renew",
        caEndpoint: CA_ENDPOINT, certPath: path.join(root, "deployed", "site.pem"), ...HTTP01, ...job,
      },
      jobId: "job-http01",
      claimId: "claim-http01",
      policyEngine: createPolicyEngine(
        loadPolicyConfig({
          allowedPaths: [path.join(root, "deployed")],
          allowedCommands: { "certbot-renew": { argv: ["certbot"] } },
          allowedCaEndpoints: [CA_ENDPOINT],
          allowedWebroots: ["site"],
          ...policy,
        }),
        { declaredTargetSelectors: [DOMAIN] },
      ),
      client: { reportEvidence: async (body) => { evidence.push(...body.evidenceItems); } },
      executionContext: agent.buildExecutionContext({
        config: {
          execution: {
            enabled: true, dryRun: false, clockDriftToleranceMs: 300000, keysDir: path.join(root, "state/keys"),
            replayStorePath: path.join(root, "state/replay.json"), outboxDir: path.join(root, "state/outbox"),
          },
          acmeWebroots: validateAcmeWebroots(acmeWebroots),
        },
        acmeExecFileImpl: exec,
      }),
      log: () => {},
    });
    return { outcome, evidence, calls: exec.calls };
  }

  it("declares the capability only with a usable webroot", () => {
    assert.equal(agent.resolveDeclaredCapabilities(true).includes(HTTP01_CAPABILITY), false);
    assert.equal(agent.resolveDeclaredCapabilities(true, {}, { webrootConfigured: true }).includes(HTTP01_CAPABILITY), true);
  });

  it("orders through the webroot, then installs the certificate", async () => {
    const { outcome, calls } = await run();
    assert.notEqual(outcome.status, "rejected", outcome.errorMessage);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][calls[0].indexOf("--webroot-path") + 1], webroot);
    assert.equal(fs.readFileSync(path.join(root, "deployed", "site.pem"), "utf8"), fixture("chain-leaf-fullchain.crt.pem"));
    assert.deepEqual(fs.readdirSync(challengeDir), []);
  });

  it("reports the CA reason and leaves the installed certificate in place", async () => {
    const installed = path.join(root, "deployed", "site.pem");
    fs.writeFileSync(installed, fixture("chain-leaf.crt.pem"));
    const stdout = `  Domain: ${DOMAIN}\n  Type:   unauthorized\n  Detail: 192.0.2.1: Invalid response: 404\n`;
    const { outcome, evidence } = await run({ exec: certbot({ code: 1, stdout }) });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /HTTP01_CHALLENGE_NOT_SERVED: .*404/);
    assert.ok(evidence.some(({ metadata }) => metadata.some(({ name, value }) => name === "code" && value === "HTTP01_CHALLENGE_NOT_SERVED")));
    assert.equal(fs.readFileSync(installed, "utf8"), fixture("chain-leaf.crt.pem"));
    assert.deepEqual(fs.readdirSync(path.join(root, "state/keys")), [`${CERTIFICATE_ID}.key.pem`]);
  });

  for (const mode of ["real", "dry_run"]) {
    it(`refuses a webroot this host does not allow before any effect (${mode})`, async () => {
      const cases = [
        [{ job: { webrootRef: "other" } }, "path_not_allowlisted", /HTTP01_WEBROOT_NOT_ALLOWED/],
        [{ policy: { allowedWebroots: [] } }, "path_not_allowlisted", /HTTP01_WEBROOT_NOT_ALLOWED/],
        [{ policy: { allowedPaths: [root] } }, "path_not_allowlisted", /HTTP01_WEBROOT_OVERLAP/],
        [{ acmeWebroots: { site: { path: path.join(root, "state"), domains: ["example.com"] } } }, "path_not_allowlisted", /HTTP01_WEBROOT_OVERLAP/],
        [{ acmeWebroots: { site: { path: webroot, domains: ["other.example"] } } }, "target_out_of_scope", /HTTP01_DOMAIN_NOT_ALLOWED/],
        [{ job: { sans: [DOMAIN, "*.example.com"] } }, undefined, /HTTP01_WILDCARD_UNSUPPORTED/],
        [{ job: { acmeKind: "acme.sh" } }, undefined, /HTTP01_CLIENT_UNSUPPORTED/],
      ];
      for (const [options, reason, message] of cases) {
        const { outcome, calls } = await run({ ...options, job: { mode, ...options.job } });
        assert.equal(outcome.status, reason ? "rejected" : "failed", outcome.errorMessage);
        assert.equal(outcome.rejectionReason, reason);
        assert.match(outcome.errorMessage, message);
        assert.equal(calls.length, 0);
      }
    });
  }

  it("checks the real directory before generating a key", async () => {
    fs.chmodSync(challengeDir, 0o777);
    const { outcome, evidence, calls } = await run({ job: { keyRotation: true } });
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /HTTP01_WEBROOT_WORLD_WRITABLE/);
    // The control plane retries an automatic renewal only with this proof.
    const [{ eventType, metadata }] = evidence;
    assert.equal(eventType, "validation.failed");
    assert.deepEqual(Object.fromEntries(metadata.map(({ name, value }) => [name, value])),
      { step: "acme", clientStarted: false, code: "HTTP01_WEBROOT_WORLD_WRITABLE" });
    assert.equal(calls.length, 0);
    assert.deepEqual(fs.readdirSync(path.join(root, "state/keys")), [`${CERTIFICATE_ID}.key.pem`]);
  });

  it("reports no order when the Certbot state directory cannot be created", async () => {
    fs.writeFileSync(path.join(root, "state/acme"), "blocked");
    const { outcome, evidence, calls } = await run();
    assert.equal(outcome.status, "failed");
    assert.match(outcome.errorMessage, /HTTP01_STATE_LOCK_FAILED/);
    const failed = evidence.find(item => item.eventType === "validation.failed");
    assert.deepEqual(Object.fromEntries(failed.metadata.map(({ name, value }) => [name, value])),
      { step: "acme", clientStarted: false, code: "HTTP01_STATE_LOCK_FAILED" });
    assert.equal(calls.length, 0);
  });

  it("plans a dry run without writing to the webroot", async () => {
    const { outcome, calls } = await run({ job: { mode: "dry_run" } });
    assert.equal(outcome.status, "dry_run_complete", outcome.errorMessage);
    assert.equal(calls.length, 0);
  });

  it("does not select a webroot for a DNS-01 job", () => {
    assert.equal(selectWebroot({ job: { dnsProvider: "cloudflare" } }), null);
  });
});
