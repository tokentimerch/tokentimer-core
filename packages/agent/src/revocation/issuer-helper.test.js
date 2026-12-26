"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { executeWithHelper } = require("./issuer-helper");

// skip-reason: platform
test("helper gate, claim loss, and duplicate gate fail closed", { skip: process.platform !== "linux" }, async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "issuer-helper-"));
  const accountDirectory = path.join(stateDir, "acme/certbot/config/accounts/ca/directory/account");
  fs.mkdirSync(accountDirectory, { recursive: true, mode: 0o700 });
  const fixture = (name) => fs.readFileSync(path.join(__dirname, "../verify/fixtures", name), "utf8");
  const identity = { workspaceId: "ws", registrationId: "reg", agentId: "agent", jobId: "job", operationId: "op", accountId: "account", accountUri: "https://ca.test/account/1", accountDirectory, directoryUrl: "https://ca.test/directory", approvedOrigin: "https://ca.test", reason: 1, certificatePem: fixture("chain-leaf.crt.pem"), issuerPem: fixture("ca.crt.pem") };
  const run = async (script, claim, overrides = {}) => {
    const childSpawn = (file, args, options) => {
      assert.match(file, /tokentimer-observed-revocation-linux-/);
      assert.deepEqual(args, ["acme-revoke"]);
      return spawn(process.execPath, ["-e", script], options);
    };
    return executeWithHelper({ stateDir, identity, approvedAccountDirectory: accountDirectory, assertClaim: claim, checkStatus: async () => "unknown", spawnImpl: childSpawn, timeoutMs: 3000, ...overrides });
  };
  const clear = () => fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
  const normal = `let b='';process.stdin.on('data',c=>{b+=c;let i;while((i=b.indexOf('\\n'))>=0){let v=JSON.parse(b.slice(0,i));b=b.slice(i+1);if(v.accountDirectory){if(Object.keys(v).length!==10)process.exit(3);console.log(JSON.stringify({stage:'before_send'}));}else if(v.authorized===true){console.log(JSON.stringify({status:'ca_accepted'}));}}});process.stdin.on('end',()=>process.exit(0));`;
  try {
    let calls = 0;
    assert.equal((await run(normal, async () => { calls++; })).status, "ca_accepted");
    assert.equal(calls, 3);
    fs.rmdirSync(accountDirectory);
    const recovered = await run(normal, async () => {}, {
      checkStatus: async (original) => {
        assert.equal(original.certificatePem.trim(), identity.certificatePem.trim());
        return "unknown";
      },
    });
    assert.deepEqual(recovered, { status: "status_only", observation: "unknown" });
    const disabled = await run(normal, async () => {}, {
      checkStatus: undefined,
      observedRevocation: { enabled: false, explicitlyDisabled: true },
    });
    assert.deepEqual([disabled.status, disabled.observation.state], ["status_only", "disabled"]);
    fs.mkdirSync(accountDirectory, { mode: 0o700 });
    clear(); calls = 0;
    assert.equal((await run(normal, async () => { if (++calls === 3) throw new Error("lost"); })).status, "pre_send_failure");
    assert.equal((await run(normal, async () => {})).status, "refused");
    clear();
    const duplicate = `process.stdin.once('data',()=>{console.log('{"stage":"before_send"}');console.log('{"stage":"before_send"}');});setInterval(()=>{},1000);`;
    assert.equal((await run(duplicate, async () => {})).status, "outcome_unknown");
    clear();
    let closed;
    const blockedSpawn = (_file, _args, options) => {
      const child = spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], options);
      closed = new Promise((resolve) => child.once("close", resolve));
      return child;
    };
    assert.equal((await executeWithHelper({ stateDir, identity, approvedAccountDirectory: accountDirectory, assertClaim: async () => {}, checkStatus: async () => "unknown", spawnImpl: blockedSpawn, timeoutMs: 100 })).status, "pre_send_failure");
    assert.equal(await closed, null);
    clear();
    // The same interruption after an authorization may follow a send.
    const interrupted = async (script, options = {}) => (await executeWithHelper({ stateDir, identity, approvedAccountDirectory: accountDirectory, assertClaim: async () => {}, checkStatus: async () => "unknown",
      spawnImpl: (_file, _args, stdio) => spawn(process.execPath, ["-e", script], stdio), timeoutMs: 1500, ...options })).status;
    assert.equal(await interrupted("process.exit(1)"), "pre_send_failure");
    clear();
    const authorized = "let n=0;process.stdin.on('data',()=>{if(++n===1)console.log('{\"stage\":\"before_send\"}');";
    assert.equal(await interrupted(`${authorized}else process.exit(1);});`), "outcome_unknown");
    clear();
    assert.equal(await interrupted(`${authorized}});setInterval(()=>{},1000);`), "outcome_unknown");
    clear();
    assert.equal((await run(normal, async () => {}, { approvedAccountDirectory: path.join(stateDir, "outside") })).status, "refused");
    assert.equal(fs.existsSync(path.join(stateDir, "issuer-revocation-journal")), false);
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});

// skip-reason: platform
test("helper re-authorization is bounded and each POST needs a live claim", { skip: process.platform !== "linux" }, async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "issuer-helper-rounds-"));
  const accountDirectory = path.join(stateDir, "acme/certbot/config/accounts/ca/directory/account");
  fs.mkdirSync(accountDirectory, { recursive: true, mode: 0o700 });
  const fixture = (name) => fs.readFileSync(path.join(__dirname, "../verify/fixtures", name), "utf8");
  const identity = { workspaceId: "ws", registrationId: "reg", agentId: "agent", jobId: "job", operationId: "op", accountId: "account", accountUri: "https://ca.test/account/1", accountDirectory, directoryUrl: "https://ca.test/directory", approvedOrigin: "https://ca.test", reason: 1, certificatePem: fixture("chain-leaf.crt.pem"), issuerPem: fixture("ca.crt.pem") };
  // Answers the request with one before_send, then one more per authorization,
  // and ends with `final` after `rounds` authorizations.
  const scenario = (rounds, final) => `let b='',n=0;const out=(v,then)=>process.stdout.write(JSON.stringify(v)+'\\n',then);process.stdin.on('data',c=>{b+=c;let i;while((i=b.indexOf('\\n'))>=0){const v=JSON.parse(b.slice(0,i));b=b.slice(i+1);if(v.accountDirectory){out({stage:'before_send'});}else if(v.authorized===true){if(++n<${rounds}){out({stage:'before_send'});}else{out(${final},()=>process.exit(0));}}}});setInterval(()=>{},1000);`;
  const run = (script, assertClaim) => executeWithHelper({
    stateDir, identity, approvedAccountDirectory: accountDirectory, assertClaim, checkStatus: async () => "unknown", timeoutMs: 3000,
    spawnImpl: (file, args, options) => spawn(process.execPath, ["-e", script], options),
  });
  const counted = (failAt) => { let calls = 0; return { calls: () => calls, claim: async () => { if (++calls === failAt) throw new Error("lost"); } }; };
  try {
    // The journal checks the claim twice before the helper starts, so helper calls begin at 3.
    let c = counted(3);
    assert.equal((await run(scenario(1, '{status:"ca_accepted"}'), c.claim)).status, "pre_send_failure");
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    c = counted(4);
    assert.equal((await run(scenario(2, '{status:"ca_accepted"}'), c.claim)).status, "ca_rejected");
    assert.equal(c.calls(), 4);
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    c = counted(0);
    assert.equal((await run(scenario(2, '{status:"ca_rejected"}'), c.claim)).status, "ca_rejected");
    assert.equal(c.calls(), 4);
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    c = counted(0);
    assert.equal((await run(scenario(4, '{status:"ca_accepted"}'), c.claim)).status, "outcome_unknown");
    assert.equal(c.calls(), 5);
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    // The helper's deadline passed during its first authorization: nothing was sent.
    assert.equal((await run(scenario(1, '{status:"pre_send_failure"}'), async () => {})).status, "pre_send_failure");
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    assert.equal((await run(scenario(2, '{status:"pre_send_failure"}'), async () => {})).status, "outcome_unknown");
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    // An interruption after the final answer does not change it.
    const lingering = scenario(1, '{status:"ca_accepted"}').replace("()=>process.exit(0)", "()=>{}");
    assert.equal((await run(lingering, async () => {})).status, "ca_accepted");
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    assert.equal((await run('process.stdout.write(\'{"status":"ca_rejected"}\\n\',()=>process.exit(0));setInterval(()=>{},1000);', async () => {})).status, "outcome_unknown");
    fs.rmSync(path.join(stateDir, "issuer-revocation-journal"), { recursive: true, force: true });
    assert.equal((await run('process.stdout.write(\'{"unexpected":1}\\n\',()=>process.exit(0));setInterval(()=>{},1000);', async () => {})).status, "outcome_unknown");
  } finally { fs.rmSync(stateDir, { recursive: true, force: true }); }
});
