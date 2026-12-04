"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { withPebble } = require("../../../scripts/certops-real-acme");
const { startOwnedAcmeProxy } = require("./certops-acme-transparent-proxy");
const { upstream } = require("./certops-acme-result-outage");
const { PHASES, startAcmeStoreIssuedEvidenceOutage } = require("./certops-acme-store-native-qualification");

// The caller owns Pebble and keeps these handles until independent native
// quiescence is proved. Starting the transports cannot establish quiescence.
async function openAcmeStoreTransports({ phase, dnsName, proxyTls, apiUpstream, apiTls, fixture, signal }) {
  assert.ok(PHASES.includes(phase), "Expected one exact ACME Store recovery phase");
  assert.match(dnsName, /^tt-acme-[a-f0-9]{24}(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.test$/);
  const beforeSave = phase === "after-finalization-before-save";
  if (beforeSave) assert.ok(apiUpstream === undefined && apiTls === undefined, "The pre-save phase only interrupts certificate delivery");
  else if (!apiTls) upstream(apiUpstream);
  assert.ok(signal instanceof AbortSignal, "The original Pebble lifetime is required");
  signal.throwIfAborted();
  const ca = await startOwnedAcmeProxy({
    certificatePem: proxyTls.certificatePem, privateKeyPem: proxyTls.privateKeyPem,
    upstreamDirectory: fixture.CERTOPS_PEBBLE_DIRECTORY,
    upstreamCaPem: fs.readFileSync(fixture.CERTOPS_PEBBLE_HTTPS_CERT), fixtureSignal: signal,
    issuedCertificateOutageFor: beforeSave ? dnsName : undefined,
  });
  let results;
  async function close() {
    const drained = await Promise.allSettled([ca.close(), results?.close()]);
    const errors = drained.filter(item => item.status === "rejected").map(item => item.reason);
    if (errors.length) throw new AggregateError(errors, "Owned ACME transport drainage failed");
  }
  try {
    if (!beforeSave) results = await startAcmeStoreIssuedEvidenceOutage({ upstreamUrl: apiUpstream, upstreamTls: apiTls, phase,
      claimRoute: Object.freeze({ dnsName, caDirectory: ca.directory }) });
    const active = results ? AbortSignal.any([signal, results.claimSignal]) : signal;
    active.throwIfAborted();
    return { ca, results, signal: active, fixture, close };
  } catch (error) {
    try { await close(); }
    catch (drainage) { throw new AggregateError([error, drainage], "ACME transport startup and drainage failed"); }
    throw error;
  }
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

module.exports = { openAcmeStoreTransports, withLocalAcmeStoreTransportProbe };
