"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { executeRevocation } = require("./issuer-journal");

const fixtures = path.join(__dirname, "../verify/fixtures");
const identity = {
  workspaceId: "workspace", registrationId: "registration", agentId: "agent", jobId: "job", operationId: "operation",
  accountId: "account", accountUri: "https://ca.test/account/1", accountDirectory: "/agent/acme/certbot/config/accounts/ca/directory/account", directoryUrl: "https://ca.test/directory", approvedOrigin: "https://ca.test", reason: 1,
  certificatePem: fs.readFileSync(path.join(fixtures, "chain-leaf.crt.pem"), "utf8"),
  issuerPem: fs.readFileSync(path.join(fixtures, "ca.crt.pem"), "utf8"),
};

test("denied claim refuses before writing or sending", async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "revoke-"));
  try {
    const result = await executeRevocation({ stateDir, identity, assertClaim: () => { throw new Error("denied"); }, send: () => assert.fail(), checkStatus: () => assert.fail() });
    assert.equal(result.status, "refused");
    assert.deepEqual(fs.readdirSync(stateDir), []);
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});

// skip-reason: platform
test("crash after durable intent never sends again", { skip: process.platform === "win32" }, async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "revoke-crash-"));
  try {
    const script = `const {executeRevocation}=require(process.argv[1]); executeRevocation({stateDir:process.argv[2],identity:JSON.parse(process.env.REVOCATION_IDENTITY),assertClaim:async()=>{},send:()=>process.exit(42),checkStatus:()=>process.exit(43)}).then(()=>process.exit(44));`;
    const child = spawnSync(process.execPath, ["-e", script, require.resolve("./issuer-journal"), stateDir], { env: { ...process.env, REVOCATION_IDENTITY: JSON.stringify(identity) }, encoding: "utf8" });
    assert.equal(child.status, 42, child.stderr);
    const result = await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send: () => assert.fail("resent"), checkStatus: async (saved) => saved.certificateSha256 });
    assert.equal(result.status, "status_only");
    assert.match(result.observation, /^[a-f0-9]{64}$/);
    const file = path.join(stateDir, "issuer-revocation-journal", `${result.observation}.json`);
    fs.writeFileSync(file, "{");
    const corrupt = await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send: () => assert.fail("resent"), checkStatus: async () => "unknown" });
    assert.deepEqual(corrupt, { status: "status_only", observation: "unknown" });
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});

// skip-reason: platform
test("marker fences concurrent calls and later retries", { skip: process.platform === "win32" }, async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "revoke-"));
  let sends = 0;
  let checks = 0;
  const opts = { stateDir, identity, assertClaim: async () => {}, send: async () => { sends++; return { status: "outcome_unknown" }; }, checkStatus: async (saved) => { checks++; assert.equal(saved.certificatePem, new (require("node:crypto").X509Certificate)(identity.certificatePem).toString()); return "unknown"; } };
  try {
    const results = await Promise.all([executeRevocation(opts), executeRevocation(opts)]);
    assert.deepEqual(results.map((r) => r.status).sort(), ["outcome_unknown", "status_only"]);
    assert.equal((await executeRevocation(opts)).status, "status_only");
    assert.equal((await executeRevocation({ ...opts, identity: { ...identity, jobId: "other" } })).status, "status_only");
    assert.equal(sends, 1);
    assert.equal(checks, 3);
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});

// skip-reason: platform
test("journal refuses a group-accessible state directory", { skip: process.platform === "win32" }, async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "revoke-insecure-"));
  try {
    fs.chmodSync(stateDir, 0o755);
    const result = await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send: () => assert.fail("sent"), checkStatus: () => assert.fail("checked") });
    assert.equal(result.status, "refused");
    assert.deepEqual(fs.readdirSync(stateDir), []);
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});

const withState = async (fn) => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "revoke-rows-"));
  try { await fn(stateDir); } finally {
    const dir = path.join(stateDir, "issuer-revocation-journal");
    if (fs.existsSync(dir)) fs.chmodSync(dir, 0o700);
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
};
const journalFiles = (stateDir) => fs.readdirSync(path.join(stateDir, "issuer-revocation-journal")).sort();
const sha = new (require("node:crypto").X509Certificate)(identity.certificatePem);
const leafSha = require("node:crypto").createHash("sha256").update(sha.raw).digest("hex");

// skip-reason: platform
test("pre-send failure archives the fence and a new job may send", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    const base = { stateDir, identity, assertClaim: async () => {}, checkStatus: async () => "unknown" };
    assert.equal((await executeRevocation({ ...base, send: async () => ({ status: "pre_send_failure" }) })).status, "pre_send_failure");
    assert.deepEqual(journalFiles(stateDir), [`${leafSha}.job.not-sent.json`]);
    let sends = 0;
    assert.equal((await executeRevocation({ ...base, send: () => { sends++; return { status: "refused" }; } })).status, "refused");
    assert.equal(sends, 0);
    const next = { ...identity, jobId: "job-2" };
    assert.equal((await executeRevocation({ ...base, identity: next, send: async () => { sends++; return { status: "ca_accepted" }; } })).status, "ca_accepted");
    assert.equal(sends, 1);
  });
});

// skip-reason: platform
test("CA rejection archives the fence and the same job never resends", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    const base = { stateDir, identity, assertClaim: async () => {}, checkStatus: async () => "unknown" };
    assert.equal((await executeRevocation({ ...base, send: async () => ({ status: "ca_rejected" }) })).status, "ca_rejected");
    assert.deepEqual(journalFiles(stateDir), [`${leafSha}.job.ca-rejected.json`]);
    assert.equal((await executeRevocation({ ...base, send: () => assert.fail("resent") })).status, "ca_rejected");
    assert.equal((await executeRevocation({ ...base, identity: { ...identity, jobId: "job-2" }, send: async () => ({ status: "ca_accepted" }) })).status, "ca_accepted");
  });
});

// skip-reason: platform
test("a live file is a fence even when the claim is lost or the file is unreadable", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    const dir = path.join(stateDir, "issuer-revocation-journal");
    fs.mkdirSync(dir, { mode: 0o700 });
    fs.writeFileSync(path.join(dir, `${leafSha}.json`), "not json", { mode: 0o600 });
    const send = () => assert.fail("sent over a live journal");
    assert.deepEqual(await executeRevocation({ stateDir, identity, assertClaim: async () => { throw new Error("lost"); }, send, checkStatus: async () => "unknown" }), { status: "status_only" });
    assert.deepEqual(await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send, checkStatus: async () => { throw new Error("down"); } }), { status: "outcome_unknown" });
    assert.deepEqual(await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send, checkStatus: async () => "unknown" }), { status: "status_only", observation: "unknown" });
  });
});

// skip-reason: platform
test("a failed archive rename leaves the leaf closed", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    const dir = path.join(stateDir, "issuer-revocation-journal");
    const result = await executeRevocation({ stateDir, identity, assertClaim: async () => {}, checkStatus: async () => "unknown", send: async () => { fs.chmodSync(dir, 0o500); return { status: "pre_send_failure" }; } });
    fs.chmodSync(dir, 0o700);
    assert.equal(result.status, "outcome_unknown");
    assert.deepEqual(journalFiles(stateDir), [`${leafSha}.json`]);
    assert.deepEqual(await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send: () => assert.fail("sent"), checkStatus: async () => "unknown" }), { status: "status_only", observation: "unknown" });
  });
});

// skip-reason: platform
test("a claim lost before send is archived as refused and invalid job IDs create nothing", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    let claims = 0;
    const assertClaim = async () => { if (++claims === 2) throw new Error("lost"); };
    assert.equal((await executeRevocation({ stateDir, identity, assertClaim, send: () => assert.fail("sent"), checkStatus: async () => "unknown" })).status, "refused");
    assert.deepEqual(journalFiles(stateDir), [`${leafSha}.job.not-sent.json`]);
    for (const jobId of ["../escape", "a/b", "", "x".repeat(129)]) {
      assert.equal((await executeRevocation({ stateDir, identity: { ...identity, jobId }, assertClaim: async () => {}, send: () => assert.fail("sent"), checkStatus: async () => "unknown" })).status, "refused");
    }
    assert.deepEqual(journalFiles(stateDir), [`${leafSha}.job.not-sent.json`]);
  });
});

// skip-reason: platform
test("an unsafe account directory is refused before the journal is written", { skip: process.platform === "win32" }, async () => {
  await withState(async (stateDir) => {
    const result = await executeRevocation({ stateDir, identity, assertClaim: async () => {}, verifyDirectory: () => { throw new Error("unsafe"); }, send: () => assert.fail("sent"), checkStatus: () => assert.fail("checked") });
    assert.equal(result.status, "refused");
    assert.deepEqual(fs.readdirSync(stateDir), []);
  });
});
