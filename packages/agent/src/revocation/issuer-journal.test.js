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
    assert.equal((await executeRevocation({ stateDir, identity, assertClaim: async () => {}, send: () => assert.fail("resent"), checkStatus: () => assert.fail("corrupt journal") })).status, "refused");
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
    assert.equal((await executeRevocation({ ...opts, identity: { ...identity, jobId: "other" } })).status, "refused");
    assert.equal(sends, 1);
    assert.equal(checks, 2);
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
