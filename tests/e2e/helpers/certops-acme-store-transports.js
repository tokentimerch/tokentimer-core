"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { withPebble } = require("../../../scripts/certops-real-acme");
const { startOwnedAcmeProxy } = require("./certops-acme-transparent-proxy");
const { upstream } = require("./certops-acme-result-outage");
const { PHASES, startAcmeStoreIssuedEvidenceOutage } = require("./certops-acme-store-native-qualification");
const { createPebbleCaObserver } = require("./certops-acme-store-pebble-observer");
const { createAcmeResultMemberRole, isAcmeResultMemberHandle } = require("../../../infra/certops-adcs/store-acme-result-role.cjs");
const owned = new WeakMap();

// The caller owns Pebble and keeps these handles until independent native
// quiescence is proved. Starting the transports cannot establish quiescence.
async function openAcmeStoreTransports({ phase, dnsName, proxyTls, apiUpstream, apiTls, ingress, faultMode,
  readIssuedCommit, openProtectedResults, resultRole, fixture, signal }) {
  assert.ok(PHASES.includes(phase), "Expected one exact ACME Store recovery phase");
  assert.match(dnsName, /^tt-acme-[a-f0-9]{24}(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.test$/);
  const beforeSave = phase === "after-finalization-before-save";
  if (beforeSave) assert.ok([apiUpstream, apiTls, ingress, faultMode, readIssuedCommit, openProtectedResults, resultRole].every(value => value === undefined),
    "The pre-save phase only interrupts certificate delivery");
  else if (resultRole !== undefined || openProtectedResults !== undefined) {
    if (resultRole !== undefined) assert.equal(openProtectedResults, undefined, "Use exactly one ACME result role");
    else assert.equal(typeof openProtectedResults, "function");
    assert.ok([apiUpstream, apiTls, ingress, readIssuedCommit].every(value => value === undefined),
      "The controller role owns the protected listener and backend");
  } else if (!apiTls) upstream(apiUpstream);
  assert.ok(signal instanceof AbortSignal, "The original Pebble lifetime is required");
  signal.throwIfAborted();
  const member = resultRole === undefined ? undefined : createAcmeResultMemberRole(resultRole, { phase, faultMode, dnsName });
  const ca = await startOwnedAcmeProxy({
    certificatePem: proxyTls.certificatePem, privateKeyPem: proxyTls.privateKeyPem,
    upstreamDirectory: fixture.CERTOPS_PEBBLE_DIRECTORY,
    upstreamCaPem: fs.readFileSync(fixture.CERTOPS_PEBBLE_HTTPS_CERT), fixtureSignal: signal,
    issuedCertificateOutageFor: beforeSave ? dnsName : undefined,
    port: member?.port,
  });
  let results, closing;
  function close() {
    return closing ??= (async () => {
      const drained = await Promise.allSettled([Promise.resolve().then(() => ca.close()), Promise.resolve().then(() => results?.close())]);
      const errors = drained.filter(item => item.status === "rejected").map(item => item.reason);
      if (errors.length) throw new AggregateError(errors, "Owned ACME transport drainage failed");
    })();
  }
  try {
    if (!beforeSave) {
      const claimRoute = Object.freeze({ dnsName, caDirectory: ca.directory });
      results = member ? await member.open({ claimRoute, signal }) :
        openProtectedResults ? await openProtectedResults({ phase, faultMode, claimRoute, signal }) :
        await startAcmeStoreIssuedEvidenceOutage({ upstreamUrl: apiUpstream, upstreamTls: apiTls, ingress, faultMode,
          readIssuedCommit, phase, claimRoute });
      assert.ok(results?.claimSignal instanceof AbortSignal && typeof results.close === "function",
        "Owned ACME result transport and loss signal required");
      assert.equal(results.faultMode, faultMode ?? "pre-send");
    }
    const active = results ? AbortSignal.any([signal, results.claimSignal]) : signal;
    active.throwIfAborted();
    const transports = Object.freeze({ ca, results, signal: active, fixture, close });
    owned.set(transports, { phase, dnsName, fixture, protectedController: Boolean(ingress || openProtectedResults || member) });
    return transports;
  } catch (error) {
    try { await close(); }
    catch (drainage) { throw new AggregateError([error, drainage], "ACME transport startup and drainage failed"); }
    throw error;
  }
}

function bindAcmeStorePhaseObservation({ transports, phase, fixture, isolation, preparedOrigin, requireControllerRole = false }) {
  const route = owned.get(transports);
  assert.ok(route && route.phase === phase && route.fixture === fixture,
    "The ACME observation must use the original staged phase transports");
  if (phase === "after-save-upload-lost") {
    assert.ok(route.protectedController && transports.results.agentUrl === preparedOrigin,
      "The issued-evidence outage has no route through the original prepared service origin");
    assert.ok(!requireControllerRole || isAcmeResultMemberHandle(transports.results),
      "Protected ACME restart needs the reviewed Windows-to-Linux result role");
  }
  assert.ok(isolation?.signal instanceof AbortSignal && isolation.signal !== transports.signal &&
    typeof isolation.inspect === "function", "A live independent CA isolation provider is required");
  assert.ok(!route.observationBound, "Original ACME transports already have an observation lifetime");
  route.observationBound = true;
  const active = AbortSignal.any([transports.signal, isolation.signal]);
  const { dnsName } = route;
  const readFault = async () => {
    const { ca, results } = transports;
    if (!results) return { transport: ca.issuedCertificateDelivery() };
    if (isAcmeResultMemberHandle(results)) return results.readFault();
    const committed = results.faultMode === "committed-ack-loss";
    return { originalClaim: results.readOriginalClaim(), transport: { ...results.observation(), faultMode: results.faultMode,
      ...(committed ? results.readFirstAcknowledgementLoss() : results.readFirstIssuedRefusal()) } };
  };
  const observeCa = createPebbleCaObserver({ proxy: transports.ca, inspectIsolation: () => isolation.inspect() });
  let baseline, refusal, started = false;
  const read = async signal => {
    signal.throwIfAborted();
    active.throwIfAborted();
    const order = await observeCa({ dnsName });
    signal.throwIfAborted();
    active.throwIfAborted();
    return order;
  };
  return Object.freeze({
    signal: active,
    async start(signal) {
      assert.equal(started, false, "The ACME phase CA baseline is single-use");
      started = true;
      baseline = await read(signal);
      assert.equal(baseline.ordersForDns, 0, "The phase DNS already has a CA order");
      assert.equal(baseline.finalizedOrdersForDns, 0);
    },
    async readRefusal(signal) {
      assert.ok(baseline?.ordersForDns === 0 && !refusal, "The original empty CA baseline is required");
      const order = await read(signal);
      assert.equal(order.coverageId, baseline.coverageId, "The original CA observation lifetime changed");
      const observed = await readFault();
      signal.throwIfAborted();
      active.throwIfAborted();
      refusal = structuredClone({ dnsName, order, ...observed });
      return structuredClone(refusal);
    },
    readIssuedLeaf(signal) {
      signal.throwIfAborted();
      active.throwIfAborted();
      assert.ok(refusal);
      return transports.ca.readIssuedLeaf(refusal.order);
    },
    async checkAfterCut(signal) {
      assert.ok(refusal, "The original held refusal is required");
      assert.deepEqual(await read(signal), refusal.order, "ACME CA observation changed during the original cut");
      const { transport, originalClaim } = await readFault();
      signal.throwIfAborted();
      active.throwIfAborted();
      assert.deepEqual(transport, refusal.transport, "The original ACME refusal changed during the cut");
      assert.deepEqual(originalClaim, refusal.originalClaim, "The original ACME claim changed during the cut");
    },
    async checkAfterRestart(signal) {
      assert.ok(refusal, "The original ACME cut is required before restart readback");
      const order = await read(signal);
      assert.deepEqual(order, refusal.order, "ACME CA order or observer changed across restart");
      return order;
    },
  });
}

// A scoped loopback probe owns all work inside run. Use the explicit handles
// above for a driver whose native work can outlive a failed action.
async function withLocalAcmeStoreTransportProbe(options, run) {
  assert.equal(typeof run, "function");
  return withPebble(async (fixture, signal) => {
    const transports = await openAcmeStoreTransports({ ...options, fixture, signal });
    let actionError;
    try {
      transports.signal.throwIfAborted();
      const value = await run(transports);
      transports.signal.throwIfAborted();
      return value;
    } catch (error) {
      actionError = error;
      throw error;
    } finally {
      try { await transports.close(); }
      catch (drainage) {
        if (actionError) throw new AggregateError([actionError, drainage], "ACME transport probe and drainage failed");
        throw drainage;
      }
    }
  });
}

module.exports = { openAcmeStoreTransports, bindAcmeStorePhaseObservation, withLocalAcmeStoreTransportProbe };
