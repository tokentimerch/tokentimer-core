"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, generateKeyPairSync, randomBytes, sign, verify } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { openStoreSecurityObserverProcess, openStoreCngObserverProcess, StoreAuditRetentionError, StoreAuditStartupError } =
  require("../infra/certops-adcs/store-security-observer-process.cjs");
const { StoreAuditWriteError } = require("../infra/certops-adcs/store-calibration-retention.cjs");
const { formatSecurityProbe } = require("../infra/certops-adcs/store-calibration-audit-runtime.cjs");
const { createStoreNamedCngAuditPublisher } = require("../infra/certops-adcs/store-named-cng-audit-publisher.cjs");
const { storeEnrollmentLockId } = require("../packages/agent/src/issuers/acme-store-journal.js");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const securityGuid = "{54849625-5478-4994-a5ba-3e3b0328c30d}";
const baseline = '<BookmarkList><Bookmark Channel="Security" RecordId="90" IsCurrent="true"/></BookmarkList>';
const lifetimeId = "2".repeat(32);
const calibrationNonce = "3".repeat(32);
const computer = "fixture.example.test";
const roleSid = "S-1-5-21-111-222-333-1011";
const binding = { runId: "4".repeat(32), captureId: "5".repeat(32), candidateSha256: "6".repeat(64), calibrationSha256: "7".repeat(64) };
const protectedBinding = { lifetimeId, computer, nonce: calibrationNonce, securityFloor: "90",
  securityBookmarkSha256: sha(baseline), securityLogSha256: "8".repeat(64) };
const startupProbe = formatSecurityProbe(calibrationNonce, "C:\\Windows");
const startupProfile = { Nonce: calibrationNonce, ProbeImage: startupProbe.command,
  ProbeCommandBeforeNonce: startupProbe.beforeNonce, ProbeCommandAfterNonce: "" };

test("calibration frames the exact benign Windows marker for the original audit reader", () => {
  const expectedBeforeNonce = '"C:\\Windows\\System32\\cmd.exe" /d /q /c rem tokentimer-observation-';
  for (const nonce of [calibrationNonce, "c".repeat(64)]) {
    const probe = formatSecurityProbe(nonce, "C:\\Windows");
    assert.equal(probe.beforeNonce, expectedBeforeNonce);
    assert.equal([probe.argv0, ...probe.args].join(" "), expectedBeforeNonce + nonce);
  }
});

// The Windows 2025 runner misses the 600ms flush budget when these disk readers overlap.
let diskReaders = Promise.resolve();
const diskGates = new WeakMap();

async function setup(t, corruptReadback, { cng = false, changedFields = {}, beforeArm = false, backlog = 0, failedFlush, startupFailure,
  leaseAgeMs = 60000, afterStartup = {}, memoryRetention = false, traceEvent, captureEarlyStartupPeer, baselineAsBuffer = false } = {}) {
  let gate = diskGates.get(t);
  if (!gate) {
    let releaseDisk;
    const finished = new Promise(resolve => { releaseDisk = resolve; });
    const previous = diskReaders;
    diskReaders = finished;
    t.after(releaseDisk);
    gate = previous;
    diskGates.set(t, gate);
  }
  await gate;
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "tt-security-reader-proof-"));
  t.after(async () => {
    for (const name of await fs.readdir(dir)) {
      assert.match(name, /^[a-f0-9]{64}\.bin$/);
      await fs.unlink(path.join(dir, name));
    }
    await fs.rmdir(dir);
  });
  const keys = generateKeyPairSync("ed25519");
  const storeId = sha(keys.publicKey.export({ type: "spki", format: "der" }));
  const flushStarted = Promise.withResolvers();
  const retainedFixtureBytes = memoryRetention ? new Map() : undefined;
  let startupComplete = false;
  const store = {
    publicKey: keys.publicKey,
    async writeAndFlush({ bytes, contentSha256, signal }) {
      signal.throwIfAborted();
      if (startupComplete && afterStartup.delivery === "flush") throw new Error("fixture-private-detail");
      if (failedFlush) throw failedFlush;
      if (startupFailure === "stderr-pending") {
        flushStarted.resolve();
        await new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));
      }
      assert.equal(sha(bytes), contentSha256);
      if (retainedFixtureBytes) {
        assert.ok(!retainedFixtureBytes.has(contentSha256));
        retainedFixtureBytes.set(contentSha256, Buffer.from(bytes));
      } else {
        // Temporary: measures each part of the disk write.
        const begun = performance.now(), at = Date.now(), parts = {};
        const mark = name => { parts[name] = Math.round((performance.now() - begun) * 10) / 10; };
        const file = await fs.open(path.join(dir, contentSha256 + ".bin"), "wx"); mark("open");
        try { await file.writeFile(bytes); mark("write"); await file.sync(); mark("sync"); }
        finally { await file.close(); mark("close");
          if (process.env.TEMPORARY_FLUSH_LOG) require("node:fs").appendFileSync(process.env.TEMPORARY_FLUSH_LOG,
            JSON.stringify({ at: new Date(at).toISOString(), test: t.name.slice(0, 60), size: bytes.length, ...parts }) + "\n"); }
      }
      return { receiptId: contentSha256, contentSha256, storeId, flushCompleted: true };
    },
    async readBack({ receiptId, nonce, maxBytes, signal }) {
      if (startupComplete && afterStartup.delivery === "readback") throw new Error("fixture-private-detail");
      const bytes = retainedFixtureBytes
        ? Buffer.from(retainedFixtureBytes.get(receiptId))
        : await fs.readFile(path.join(dir, receiptId + ".bin"), { signal });
      assert.ok(bytes.length <= maxBytes);
      const proof = Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256: sha(bytes) }));
      return { bytes, signature: sign(null, proof, keys.privateKey) };
    },
  };
  // A protocol peer fixture. The production peer is the pinned Windows reader
  // binary, whose original EvtSubscribe lifetime must be verified separately.
  const fixture = `
    const {createHash}=require('node:crypto');
    const {createInterface}=require('node:readline');
    const rl=createInterface({input:process.stdin});
    const backlogLength=${backlog};
    const failure=${JSON.stringify(startupFailure)};
    const startupOffset=backlogLength+(backlogLength>0?1:0);
    let cfg, seq=0, active, waiting=false, probeWaiting, startPending, saved=[];
    const hash=(x)=>createHash('sha256').update(x).digest('hex');
    function send(kind,o){process.stdout.write(JSON.stringify({scope:cfg.scope,lifetimeId:cfg.lifetimeId,kind,...o})+'\\n');}
    function data(id,recordId,fields){const base=134087021750000000n+BigInt(recordId);return {
      Bookmark:'bookmark '+recordId,RawXML:'<Event>fixture '+recordId+'</Event>',Record:{computer:cfg.computer,
      channel:'Security',provider:${JSON.stringify(securityGuid)},id,recordId,auditTimeFileTime:base.toString(16).padStart(16,'0'),fields}};}
    function retain(value,finished){
      const bytes=Buffer.from(JSON.stringify(value));
      seq++; active={digest:hash(bytes), finished};
      send('retain',{sequence:seq,deliverySha256:active.digest,delivery:bytes.toString('base64')});
    }
    function checkpoint(e){return {recordId:e.Record.recordId,eventId:e.Record.id,bookmarkSha256:hash(e.Bookmark),eventSha256:hash(e.RawXML)}}
    function ending(){
      if(waiting && !active && saved.length===3){
        waiting=false;
        const proof=checkpoint(saved[2]);
        if(failure==='ending-ack')proof.eventId=5061;
        send('startup',proof);
      }
    }
    function probes(nonce){return {CommandLine:cfg.startupProfile.ProbeCommandBeforeNonce+nonce+cfg.startupProfile.ProbeCommandAfterNonce,
      NewProcessName:cfg.startupProfile.ProbeImage,SubjectUserSid:'S-1-5-18'};}
    function deliverBacklog(index,start){
      if(index===backlogLength){
        const otherCaller=data(4688,String(91+index),{...probes(cfg.startupProfile.Nonce),SubjectUserSid:cfg.roleSid});
        retain(otherCaller,()=>{startPending=start;process.send('backlog-retained');});
        return;
      }
      const bookmark={Bookmark:'bookmark '+(91+index),RawXML:'',Record:null};
      retain(bookmark,()=>deliverBacklog(index+1,start));
    }
    function deliverProbe(nonce) {
      const cng=cfg.startupProfile.CNGCheckpointProbes===true;
      const fields=cng ? {KeyName:'tokentimer-audit-calibration-'+cfg.startupProfile.Nonce+'-'+nonce,
        SubjectUserSid:'S-1-5-18',ProviderName:'Microsoft Software Key Storage Provider',KeyType:'%%2499',
        Operation:'%%2480',ReturnCode:'0x80090016',Keywords:'0x8010000000000000',...${JSON.stringify(changedFields)}} : probes(nonce);
      const probe=data(cng ? 5061 : 4688,String(96+startupOffset),fields);
      retain(probe,()=>{saved.push(probe);send('probe',{...checkpoint(probe),nonce});});
    }
    rl.on('line',line=>{
      const f=JSON.parse(line);
      if(f.kind==='open'){
        if(typeof f.baseline!=='string')process.exit(7);
        cfg=f;
        const common={SubjectUserSid:'S-1-5-18',ProviderName:'Microsoft Software Key Storage Provider',
          KeyName:'tokentimer-audit-calibration-'+cfg.startupProfile.Nonce,KeyType:'%%2499'};
        const opened=data(5061,String(91+startupOffset),{...common,Operation:'%%2480',ReturnCode:failure==='open'?'0x1':'0x80090016',AlgorithmName:'UNKNOWN',Keywords:'0x8010000000000000'});
        const created=data(5061,String(93+startupOffset),{...common,Operation:'%%2481',ReturnCode:failure==='create'?'0x1':'0x0',AlgorithmName:'RSA',Keywords:'0x8020000000000000'});
        const final=data(4688,String(95+startupOffset),probes(cfg.startupProfile.Nonce));
        send('armed',{pid:process.pid,roleSid:cfg.roleSid,floor:cfg.floor});
        const start=()=>retain(opened,()=>{saved.push(opened);retain(created,()=>{saved.push(created);retain(final,()=> {saved.push(final);ending();});});});
        if(failure==='stderr-before-delivery')return;
        if(backlogLength>0)deliverBacklog(0,start);
        else start();
      } else if(f.kind==='retained'){
        if(!active || seq!==f.sequence || f.deliverySha256!==active.digest || !f.receiptId) process.exit(2);
        const next=active.finished;active=null;next();
      } else if(f.kind==='await-startup'){waiting=true;ending();}
      else if(f.kind==='require-cursor'){send('cursor',{recordId:failure==='cursor'?'1':saved[2].Record.recordId,bookmarkSha256:hash(saved[2].Bookmark)})}
      else if(f.kind==='read-probe'||f.kind==='read-cng-probe'){
        if((f.kind==='read-cng-probe')!==(cfg.startupProfile.CNGCheckpointProbes===true))process.exit(5);
        probeWaiting=f;
        if(${beforeArm})deliverProbe(f.nonce);
        send('probe-armed',{nonce:f.nonce,after:f.after});
      }
      else if(f.kind==='stop'){
        send('drained',{last:saved.at(-1)?.Record.recordId ?? cfg.floor});
        rl.close();process.stdin.unref();process.disconnect();
      } else process.exit(3);
    });
    process.on('message',notice=>{
      if(notice.failStartup===true){
        if(failure==='stderr'){process.stderr.write('fixture-private-detail');return;}
        if(failure==='stderr-before-delivery'){process.stderr.write('protected Security observer terminated\\n');return;}
        if(failure==='stderr-pending'){process.stderr.write('CERTOPS_STORE_AUDIT_ROLE_FAILED\\n');return;}
        if(failure==='exit')process.exit(9);
        if(failure==='framing'){process.stdout.write('{fixture-private-detail\\n');return;}
      }
      if(notice.releaseStartup===true && startPending){
        const start=startPending;startPending=null;start();
        return;
      }
      if(notice.ordinaryDelivery===true){
        retain({Bookmark:'bookmark 96',RawXML:'',Record:null},()=>{});return;
      }
      if(notice.namedCngCreation){
        const { keyName, recordId }=notice.namedCngCreation;
        const creation=data(5061,recordId,{KeyName:keyName,SubjectUserSid:'S-1-5-18',
          ProviderName:'Microsoft Software Key Storage Provider',KeyType:'%%2499',Operation:'%%2481',
          ReturnCode:'0x0',AlgorithmName:'RSA',Keywords:'0x8020000000000000'});
        retain(creation,()=>process.send('named-create-retained'));
        return;
      }
      if(notice.finishFixture===true){
        rl.close();process.stdin.unref();process.disconnect();return;
      }
      if(!probeWaiting||probeWaiting.nonce!==notice.nonce)process.exit(4);
      const nonce=probeWaiting.nonce;
      probeWaiting=null;
      deliverProbe(nonce);
    });`;
  const child = spawn(process.execPath, ["-e", fixture], { stdio: ["pipe", "pipe", "pipe", "ipc"], windowsHide: true });
  const ended = new Promise((resolve) => child.once("close", resolve));
  t.after(async () => { if (child.exitCode === null && child.signalCode === null) child.kill(); await ended; });
  const owner = new AbortController();
  // Real disk flushes across 12+ backlog frames on Windows 2025 CI exceed 8s.
  const options = { signal: AbortSignal.timeout(30000) };
  // The child can answer an acknowledgement before the write callback runs here.
  let retainedWritten;
  const backlogRetained = backlog ? once(child, "message", options).then(([notice]) => {
    assert.equal(notice, "backlog-retained");
    return retainedWritten;
  }) : undefined;
  let startupRequests = 0;
  const writeFrame = child.stdin.write.bind(child.stdin);
  child.stdin.write = (frame, ...args) => {
    const { kind } = JSON.parse(frame);
    if (kind === "await-startup") startupRequests++;
    if (kind === "retained" && startupComplete && afterStartup.delivery === "ack") {
      queueMicrotask(() => args.at(-1)(new Error("fixture-private-detail")));
      return true;
    }
    if (kind === "retained") {
      const written = Promise.withResolvers();
      retainedWritten = written.promise;
      const onWritten = args.pop();
      args.push(error => { onWritten(error); written.resolve(); });
    }
    return writeFrame(frame, ...args);
  };
  let published;
  const readBack = async (receiptId, { signal }) => {
    const result = await store.readBack({ receiptId, signal, nonce: randomBytes(32).toString("hex"), maxBytes: 16000 });
    return result.bytes;
  };
  const open = cng ? openStoreCngObserverProcess : openStoreSecurityObserverProcess;
  const source = open({ child, protectedBinding, startupProfile: cng ? { ...startupProfile, CNGCheckpointProbes: true } : startupProfile,
    binding, roleSid, baseline: baselineAsBuffer ? Buffer.from(baseline) : baseline,
    certreqImage: "C:\\Windows\\System32\\certreq.exe", leaseExpiryUtc: new Date(Date.now() + leaseAgeMs).toISOString(),
    leaseSignal: owner.signal, approvedStoreKeySha256: storeId, trace: traceEvent, captureEarlyStartupPeer,
    store: corruptReadback ? { ...store, readBack: async args => {
      const result = await store.readBack(args);
      return corruptReadback === "signature" ? { ...result, signature: Buffer.alloc(64) } :
        { ...result, bytes: Buffer.from("different bytes") };
    } } : store,
    publishCalibration: async (body, { signal }) => {
      if (startupFailure === "publication") throw new Error("fixture-private-detail");
      published = body;
      const bytes = Buffer.from(JSON.stringify(body));
      const contentSha256 = sha(bytes);
      return store.writeAndFlush({ bytes, contentSha256, signal });
    },
    [cng ? "emitCngProbe" : "emitProbe"]: async challenge => {
      if (cng) assert.equal(challenge.keyName, "tokentimer-audit-calibration-" + calibrationNonce + "-" + challenge.nonce);
      child.send({ nonce: challenge.nonce });
    },
  });
  return { options, source, store, readBack, published: () => published, backlogRetained, flushStarted: flushStarted.promise,
    releaseStartup: () => child.send({ releaseStartup: true }), startupRequests: () => startupRequests,
    peerStderr: value => child.stderr.emit("data", Buffer.from(value)),
    peerStdout: value => child.stdout.emit("data", Buffer.from(value)),
    ordinaryDelivery: () => child.send({ ordinaryDelivery: true }),
    emitNamedCngCreation: (keyName, recordId) => child.send({ namedCngCreation: { keyName, recordId } }),
    async waitNamedCngAck() {
      const [notice] = await once(child, "message", options);
      assert.equal(notice, "named-create-retained");
    },
    finishFixture: () => child.send({ finishFixture: true }),
    markStartupComplete: () => { startupComplete = true; },
    peerExit: () => child.emit("exit", 1, null),
    failStartup: () => child.send({ failStartup: true }) };
}

const acmeContainer = jobId => buildEnrollmentContainerName(storeEnrollmentLockId(jobId));

async function establishNamedCngReader(t, afterStartup = {}) {
  const run = await setup(t, false, { cng: true, memoryRetention: true, afterStartup });
  const { source, options } = run;
  await source.arm(protectedBinding, options);
  await source.closeAndPublishWindow(protectedBinding, options);
  const cursor = { recordId: "95", bookmarkSha256: sha("bookmark 95") };
  await source.reader.requireCurrentCursor(cursor, options);
  run.markStartupComplete();
  return run;
}

test("the Canvas delivery wire hands the original ACME container audit bytes to the independent publisher", async t => {
  const run = await establishNamedCngReader(t);
  const name = acmeContainer("11223344-0000-4000-8000-000000000009");
  const other = acmeContainer("11223344-0000-4000-8000-000000000010");
  const { reader } = run.source;
  const capture = reader.armNamedCngCreation(name);
  assert.throws(() => reader.armNamedCngCreation(other), /window is unavailable/);
  assert.equal(capture.afterRecordId, "95");

  const unrelatedAck = run.waitNamedCngAck();
  run.emitNamedCngCreation(other, "96");
  await unrelatedAck;
  const observed = capture.read(run.options);
  run.emitNamedCngCreation(name, "97");
  const reference = await observed;
  const originalBytes = await run.readBack(reference.receiptId, run.options);
  assert.equal(sha(originalBytes), reference.contentSha256);
  const original = JSON.parse(originalBytes);
  assert.equal(original.Record.recordId, "97");
  assert.equal(original.Record.fields.KeyName, name);

  const owner = new AbortController();
  const auditKey = generateKeyPairSync("ed25519");
  const callsKey = generateKeyPairSync("ed25519");
  const pem = key => key.export({ type: "spki", format: "pem" });
  const nativeBinding = { archiveSha256: binding.candidateSha256, collectorSha256: "a".repeat(64),
    preparationSha256: "b".repeat(64), observationRunId: binding.runId, captureId: binding.captureId,
    expiresUnixMs: Date.now() + 60000 };
  const publisher = createStoreNamedCngAuditPublisher({ binding: nativeBinding, lifetimeId, computer, signal: owner.signal,
    readerSignal: reader.signal, store: run.store, auditPublicKey: pem(auditKey.publicKey), callsPublicKey: pem(callsKey.publicKey),
    signAudit: bytes => sign(null, bytes, auditKey.privateKey) });
  const scope = { binding: nativeBinding, lifetimeId, computer, containerName: name, afterRecordId: capture.afterRecordId,
    challenge: "c".repeat(64), previousSha256: "d".repeat(64), sequence: 1 };
  const { audit, auditSignature } = await publisher.publish(scope, reference, run.options);
  assert.equal(verify(null, audit, auditKey.publicKey, auditSignature), true);
  assert.deepEqual(JSON.parse(audit), { schema: "certops-adcs-store-named-cng-security-v1", scope,
    eventXml: Buffer.from(original.RawXML).toString("base64"), bookmark: Buffer.from(original.Bookmark).toString("base64") });

  const ended = once(reader.signal, "abort", run.options);
  run.emitNamedCngCreation(name, "98");
  await ended;
  await assert.rejects(capture.read(run.options), /delivered twice/);
  assert.equal(publisher.signal.aborted, true);
});

test("a named CNG delivery reference requires the original retained acknowledgement", async t => {
  const run = await establishNamedCngReader(t, { delivery: "ack" });
  const name = acmeContainer("11223344-0000-4000-8000-000000000011");
  const capture = run.source.reader.armNamedCngCreation(name);
  const refused = assert.rejects(capture.read(run.options), /fixture-private-detail/);
  run.emitNamedCngCreation(name, "96");
  await refused;
  assert.equal(run.source.reader.signal.aborted, true);
});

test("separates only closed peer codes after immediate pre-delivery abort and both streams close", async t => {
  for (const [line, diagnostic, exitFirst] of [
    ["protected Security observer terminated\n", "startup-peer-reader"],
    ["CERTOPS_STORE_AUDIT_ROLE_FAILED\r\n", "startup-peer-broker"],
    ["protected Security observer terminated: input-unavailable\n", "startup-peer-input-unavailable"],
    ["protected Security observer terminated: evt-next\n", "startup-peer-evt-next", true],
    ["protected Security observer terminated: evt-next-stale\n", "startup-peer-evt-next-stale"],
    ["protected Security observer terminated: evt-next-invalid-position\r\n", "startup-peer-evt-next-invalid-position"],
    ["protected Security observer terminated: evt-next-private-detail\n"],
    ["protected Security observer terminated: event-render\n", "startup-peer-event-render"],
    ["protected Security observer terminated: event-validation\n", "startup-peer-event-validation"],
    ["protected Security observer terminated: audit-transition\n", "startup-peer-audit-transition"],
    ["protected Security observer terminated: cursor\n", "startup-peer-cursor"],
    ["protected Security observer terminated: output-wire\n", "startup-peer-output-wire"],
    ["protected Security observer terminated: output-wire"],
    ["protected Security observer terminated: output-wire\nfixture-private-detail\n"],
    ["protected Security observer terminated: fixture-private-detail\n"],
    ["fixture-private-detail".repeat(20) + "\n"],
  ]) {
    const run = await setup(t, false, { cng: true, startupFailure: "stderr-before-delivery" });
    await run.source.arm(protectedBinding, run.options);
    if (exitFirst) run.peerExit();
    run.peerStderr(line.slice(0, 10));
    assert.equal(run.source.reader.signal.aborted, true);
    run.peerStderr(line.slice(10));
    const result = await run.source.startupPeerDiagnostic();
    assert.equal(result, diagnostic);
    await assert.rejects(run.source.closeAndPublishWindow(protectedBinding, run.options),
      error => error instanceof StoreAuditStartupError && !error.stack.includes("fixture-private-detail"));
    assert.equal(run.startupRequests(), 0);
    assert.equal(run.published(), undefined);
  }
});

test("captures only recognized pre-arm stderr in direct diagnostics", async t => {
  for (const [captureEarlyStartupPeer, line, expected] of [
    [true, "protected Security observer terminated: input-wire\n", "startup-peer-input-wire"],
    [false, "protected Security observer terminated: input-wire\n", undefined],
    [true, "fixture-private-detail\n", undefined],
  ]) {
    const run = await setup(t, false, { cng: true, captureEarlyStartupPeer });
    run.peerStderr(line);
    assert.equal(run.source.reader.signal.aborted, true);
    assert.equal(await run.source.startupPeerDiagnostic(), expected);
  }
});

test("rejects matching bookmark bytes that cannot encode as native wire text", async t => {
  await assert.rejects(setup(t, false, { cng: true, baselineAsBuffer: true }), /bookmark must be wire text/);
});

test("reports only a bounded first post-startup cause of the original reader ending", async t => {
  for (const [action, expected, settings] of [
    ["finish", "broker-exit"],
    ["framing", "protocol"],
    ["deadline", "deadline", { leaseAgeMs: 1500 }],
    ["peer", "peer-evt-next"],
    ["peer", "peer-evt-next-access-denied", { peerCode: "evt-next-access-denied" }],
    ["peer", "peer-evt-next-invalid-handle", { peerCode: "evt-next-invalid-handle" }],
    ["peer", "peer-evt-next-invalid-parameter", { peerCode: "evt-next-invalid-parameter" }],
    ["peer", "peer-evt-next-incomplete-result", { peerCode: "evt-next-incomplete-result" }],
    ["foreign-stderr", "stderr-ack-written"],
    ["delivery", "receipt-flush", { afterStartup: { delivery: "flush" } }],
    ["delivery", "receipt-readback", { afterStartup: { delivery: "readback" } }],
    ["delivery", "ack-write", { afterStartup: { delivery: "ack" } }],
  ]) {
    await t.test(action + " " + expected, async t => {
      const run = await setup(t, false, { cng: true, memoryRetention: true, ...settings });
      const { source, options } = run;
      await source.arm(protectedBinding, options);
      await source.closeAndPublishWindow(protectedBinding, options);
      assert.equal(await source.reader.requireCurrentCursor({ recordId: "95", bookmarkSha256: sha("bookmark 95") }, options), true);
      run.markStartupComplete();
      assert.equal(source.bindFailureDiagnostic?.(), undefined);
      const ended = once(source.reader.signal, "abort", options);
      if (action === "finish") run.finishFixture();
      if (action === "framing") run.peerStdout("{fixture-private-detail\n");
      if (action === "peer") {
        run.peerStderr("protected Security observer terminated: ");
        assert.equal(source.reader.signal.aborted, true);
        run.peerStderr((settings?.peerCode ?? "evt-next") + "\n");
      }
      if (action === "foreign-stderr") run.peerStderr("protected Security observer terminated: fixture-private-detail\n");
      if (action === "delivery") run.ordinaryDelivery();
      await ended;
      assert.equal(source.bindFailureDiagnostic(), expected);
      await assert.rejects(source.reader.readApprovedProbe({ challenge: { nonce: "9".repeat(64) },
        afterRecordId: "95", ...options }));
      assert.equal(source.bindFailureDiagnostic(), expected);
    });
  }
});

test("original Security process supplies durable named startup and a fresh idle receipt before drainage", async (t) => {
  const { source, options, readBack, published } = await setup(t, false);
  assert.equal(await source.arm(protectedBinding, options), true);
  const reference = await source.closeAndPublishWindow(protectedBinding, options);
  assert.ok((await readBack(reference.receiptId, options)).equals(Buffer.from(JSON.stringify(published()))));
  assert.equal(published().openFailure.recordId, "91");
  assert.equal(published().create.recordId, "93");
  assert.equal(published().endingProbe.recordId, "95");
  assert.equal(await source.reader.requireCurrentCursor({ recordId: "95", bookmarkSha256: sha("bookmark 95") }, options), true);
  const probe = await source.reader.readApprovedProbe({ challenge: { nonce: "9".repeat(64) }, afterRecordId: "95", ...options });
  const { receiptId, ...body } = probe;
  assert.equal(body.recordId, "96");
  assert.ok((await readBack(receiptId, options)).equals(Buffer.from(JSON.stringify(body))));
  assert.equal(await source.stopAndDrain(options), true);
  assert.equal(source.reader.signal.aborted, true);
});

test("audit startup waits for the retained exact marker behind bookmark backlog", async (t) => {
  const { source, options, backlogRetained, releaseStartup, startupRequests, published } =
    await setup(t, false, { cng: true, backlog: 12 });
  await source.arm(protectedBinding, options);
  const proof = source.closeAndPublishWindow(protectedBinding, options);
  void proof.catch(() => {});
  await backlogRetained;
  assert.equal(startupRequests(), 0);
  assert.equal(published(), undefined);
  releaseStartup();
  await proof;
  assert.equal(startupRequests(), 1);
  assert.equal(published().endingProbe.recordId, "108");
  assert.equal(await source.reader.requireCurrentCursor({ recordId: "108", bookmarkSha256: sha("bookmark 108") }, options), true);
  assert.equal(await source.stopAndDrain(options), true);
});

test("cancelled backlog catch-up refuses startup without an exact retained marker", async (t) => {
  const { source, options, backlogRetained, startupRequests, published } = await setup(t, false, { backlog: 1 });
  await source.arm(protectedBinding, options);
  const cancelled = new AbortController();
  const proof = source.closeAndPublishWindow(protectedBinding, { signal: AbortSignal.any([options.signal, cancelled.signal]) });
  void proof.catch(() => {});
  await backlogRetained;
  cancelled.abort(new Error("fixture startup expired"));
  await assert.rejects(proof, /fixture startup expired/);
  assert.equal(startupRequests(), 0);
  assert.equal(published(), undefined);
  assert.equal(source.reader.signal.aborted, true);
});

test("a stopped pre-marker prefix keeps child, framing and catch-up failures distinct", async t => {
  // Classification only. Disk flush latency can spend the 600ms receipt window
  // and report retention before the injected child, framing, or catch-up failure.
  for (const [failure, expected] of [
    ["exit", "startup-child-exit"], ["stderr", "startup-child-stderr-ack-written"],
    ["framing", "startup-framing"], ["timeout", "startup-catchup-timeout"],
  ]) {
    const { source, options, backlogRetained, startupRequests, published, failStartup } =
      await setup(t, false, { backlog: failure === "exit" ? 131 : 1, startupFailure: failure, memoryRetention: true });
    await source.arm(protectedBinding, options);
    const timeout = new AbortController();
    const pending = source.closeAndPublishWindow(protectedBinding, { signal: AbortSignal.any([options.signal, timeout.signal]) });
    const refused = assert.rejects(pending, error => error instanceof StoreAuditStartupError &&
      error.step === expected && !error.message.includes("fixture-private-detail"));
    await backlogRetained;
    if (failure === "timeout") timeout.abort(new DOMException("fixture-private-detail", "TimeoutError"));
    else failStartup();
    await refused;
    assert.equal(startupRequests(), 0);
    assert.equal(published(), undefined);
  }
});

test("keeps a closed Security peer code after the startup prefix is acknowledged", async t => {
  for (const [line, diagnostic] of [
    ["protected Security observer terminated: evt-next-access-denied\n", "startup-peer-evt-next-access-denied"],
    ["protected Security observer terminated: input-wire\r\n", "startup-peer-input-wire"],
    ["protected Security observer terminated: fixture-private-detail\n"],
    ["protected Security observer terminated: input-wire\nfixture-private-detail\n"],
  ]) {
    const { source, options, backlogRetained, startupRequests, published, peerStderr } =
      await setup(t, false, { backlog: 1 });
    await source.arm(protectedBinding, options);
    const refused = assert.rejects(source.closeAndPublishWindow(protectedBinding, options),
      error => error instanceof StoreAuditStartupError && error.step === "startup-child-stderr-ack-written" &&
        error.message === "Original Security startup failed");
    await backlogRetained;
    peerStderr(line.slice(0, 10));
    assert.equal(source.reader.signal.aborted, true);
    peerStderr(line.slice(10));
    await refused;
    assert.equal(await source.startupPeerDiagnostic(), diagnostic);
    assert.equal(startupRequests(), 0);
    assert.equal(published(), undefined);
  }
});

test("CNG stderr before any frame and during first retention closes startup with distinct bounded progress", async t => {
  for (const [failure, step] of [
    ["stderr-before-delivery", "startup-child-stderr-before-delivery"],
    ["stderr-pending", "startup-child-stderr-delivery-pending"],
  ]) {
    const run = await setup(t, false, { cng: true, startupFailure: failure });
    await run.source.arm(protectedBinding, run.options);
    const rejected = assert.rejects(run.source.closeAndPublishWindow(protectedBinding, run.options),
      error => error instanceof StoreAuditStartupError && error.step === step &&
        error.message === "Original Security startup failed");
    if (failure === "stderr-pending") await run.flushStarted;
    run.failStartup();
    await rejected;
    assert.equal(run.source.reader.signal.aborted, true);
    assert.equal(run.startupRequests(), 0);
    assert.equal(run.published(), undefined);
  }
});

test("a 132-delivery retained prefix does not itself prevent Security startup", async t => {
  const { source, options, backlogRetained, releaseStartup, startupRequests, published } =
    await setup(t, false, { backlog: 131 });
  await source.arm(protectedBinding, options);
  const pending = source.closeAndPublishWindow(protectedBinding, options);
  void pending.catch(() => {});
  await backlogRetained;
  assert.equal(startupRequests(), 0);
  releaseStartup();
  await pending;
  assert.equal(startupRequests(), 1);
  assert.equal(published().endingProbe.recordId, "227");
  assert.equal(await source.stopAndDrain(options), true);
});

test("distinguishes ending ACK, named events, publication and cursor after the retained marker", async t => {
  for (const [failure, expected] of [
    ["ending-ack", "startup-ending-ack"], ["open", "startup-open"], ["create", "startup-create"],
    ["publication", "startup-publication"], ["cursor", "startup-cursor"],
  ]) {
    const { source, options, startupRequests } = await setup(t, false, { startupFailure: failure });
    await source.arm(protectedBinding, options);
    const pending = source.closeAndPublishWindow(protectedBinding, options);
    const rejected = error => error instanceof StoreAuditStartupError && error.step === expected &&
      !error.message.includes("fixture-private-detail");
    if (failure === "cursor") {
      await pending;
      await assert.rejects(source.reader.requireCurrentCursor({ recordId: "95", bookmarkSha256: sha("bookmark 95") }, options), rejected);
    } else await assert.rejects(pending, rejected);
    assert.equal(startupRequests(), 1);
    assert.equal(source.reader.signal.aborted, true);
  }
});

test("a mismatched signed readback cancels the original reader before any startup claim", async (t) => {
  for (const corruption of ["bytes", "signature"]) {
    const { source, options, published } = await setup(t, corruption, { memoryRetention: true });
    await source.arm(protectedBinding, options);
    await assert.rejects(source.closeAndPublishWindow(protectedBinding, options), error =>
      error instanceof StoreAuditRetentionError && error.step === "receipt-readback" &&
      /Independent Security delivery readback differs/.test(error.message));
    assert.equal(published(), undefined);
    assert.equal(await source.stopAndDrain(options), false);
  }
});

test("a failed first write is distinguished from readback and never publishes a startup claim", async (t) => {
  const failedFlush = new Error("fixture custody write failed");
  const { source, options, published, startupRequests } = await setup(t, false, { cng: true, failedFlush });
  await source.arm(protectedBinding, options);
  await assert.rejects(source.closeAndPublishWindow(protectedBinding, options), error =>
    error instanceof StoreAuditRetentionError && error.step === "receipt-flush" &&
    error.startupStep === "receipt-flush" && error.cause === failedFlush);
  assert.equal(startupRequests(), 0);
  assert.equal(published(), undefined);
  assert.equal(source.reader.signal.aborted, true);
});

test("the CNG startup diagnostic preserves the original reader failure category and never acknowledges a failed flush", async t => {
  const failedFlush = new StoreAuditWriteError("http-status", new Error("fixture private response"));
  const { source, options, published, startupRequests } = await setup(t, false, { cng: true, failedFlush });
  await source.arm(protectedBinding, options);
  await assert.rejects(source.closeAndPublishWindow(protectedBinding, options), error =>
    error instanceof StoreAuditRetentionError && error.step === "receipt-flush" &&
    error.startupStep === "receipt-flush-http-status" && error.cause === failedFlush);
  assert.equal(startupRequests(), 0);
  assert.equal(published(), undefined);
  assert.equal(source.reader.signal.aborted, true);
});

test("independent CNG child advances only on its armed absent machine-key Open", async t => {
  const timeline = [];
  const { source, options, readBack } = await setup(t, false, { cng: true, memoryRetention: true, traceEvent: event => timeline.push(event) });
  await source.arm(protectedBinding, options);
  await source.closeAndPublishWindow(protectedBinding, options);
  const confirmed = timeline.find(event => event.event === "reader-startup-reply");
  assert.ok(confirmed);
  const sameDelivery = timeline.filter(event => event.deliverySha256 === confirmed.deliverySha256).map(event => event.event);
  assert.ok(sameDelivery.indexOf("ack-written") >= 0);
  assert.ok(sameDelivery.indexOf("reader-startup-reply") > sameDelivery.indexOf("ack-written"));
  assert.ok(timeline.some(event => event.event === "reader-next-delivery" && event.nextSequence === event.sequence + 1));
  assert.equal(source.reader.cngStartupNonce, calibrationNonce);
  const nonce = "e".repeat(64);
  const probe = await source.reader.readApprovedProbe({ challenge: { nonce }, afterRecordId: "95", ...options });
  const { receiptId, ...body } = probe;
  assert.equal(body.scope, "cng-positive-machine-open-v1");
  assert.equal(body.eventId, 5061);
  assert.equal(body.cng.keyType, "%%2499");
  assert.equal(body.cng.keyName, "tokentimer-audit-calibration-" + calibrationNonce + "-" + nonce);
  assert.ok((await readBack(receiptId, options)).equals(Buffer.from(JSON.stringify(body))));
  assert.equal(await source.stopAndDrain(options), true);
});

test("CNG child refuses pre-arm deliveries and altered provider operation fields", async t => {
  for (const injected of [{ beforeArm: true }, { changedFields: { KeyType: "%%2500" } }, { changedFields: { ReturnCode: "0x0" } }]) {
    const { source, options } = await setup(t, false, { cng: true, ...injected });
    await source.arm(protectedBinding, options);
    await source.closeAndPublishWindow(protectedBinding, options);
    await assert.rejects(source.reader.readApprovedProbe({ challenge: { nonce: "e".repeat(64) }, afterRecordId: "95", ...options }),
      /before its armed probe|differs from the approved absent machine-key Open/);
    assert.equal(source.reader.signal.aborted, true);
  }
});
