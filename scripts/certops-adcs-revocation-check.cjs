"use strict";

// Agent-side check of PR 1137 against the certificates issued by scripts/certops-adcs-revocation-lab.ps1.
// It calls checkObservedCertificate from the agent helper for each certificate and counts the requests
// IIS logs for the CDP directory around each call. Nothing is contacted by this script itself.
// Pass 1 runs with IIS request filtering as the default; pass 2 sets allowDoubleEscaping on the CDP folder.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { checkObservedCertificate, resolveHelperPath } = require("../packages/agent/src/revocation/helper.js");
const { validateObservedRevocation, freshWindowsIntermediates } = require("../packages/agent/src/revocation/config.js");
const { createScanChecker } = require("../packages/agent/src/revocation/observation.js");

const outDir = path.resolve(__dirname, "..", "qualification-results", "adcs-revocation");
const state = JSON.parse(fs.readFileSync(path.join(outDir, "state.json"), "utf8"));
const helperPath = resolveHelperPath();
assert.ok(helperPath && fs.existsSync(helperPath), `Helper build is missing: ${helperPath}`);
const appcmd = path.join(process.env.windir || "C:\\Windows", "System32", "inetsrv", "appcmd.exe");
const logRoots = [state.logDir, state.ocspLogDir];
const caPem = new X509Certificate(Buffer.from(state.caDerBase64, "base64")).toString();
const cases = state.certs.map((entry) => {
  const cert = new X509Certificate(Buffer.from(entry.derBase64, "base64"));
  return { ...entry, pem: cert.toString(), fingerprint: cert.fingerprint256.replace(/:/g, "").toLowerCase() };
});

// Flush IIS buffered logs first, then read every W3C line of the two sites, in one list per site.
const servedPaths = ["/cdp/", "/wrong/", "/stale/", "/missing/", "/ocsp"];
function readRequests() {
  execFileSync("netsh", ["http", "flush", "logbuffer"], { stdio: "ignore" });
  return logRoots.map((logRoot) => (fs.existsSync(logRoot) ? readSite(logRoot) : []));
}

function readSite(logRoot) {
  const entries = [];
  const files = fs.readdirSync(logRoot).filter((name) => /^u_ex.*\.log$/i.test(name)).sort();
  for (const name of files) {
    let fields = null;
    for (const line of fs.readFileSync(path.join(logRoot, name), "utf8").split(/\r?\n/)) {
      if (line.startsWith("#Fields:")) { fields = line.slice("#Fields:".length).trim().split(" "); continue; }
      if (!line || line.startsWith("#") || !fields) continue;
      const values = line.split(" ");
      const row = Object.fromEntries(fields.map((field, index) => [field, values[index]]));
      const stem = row["cs-uri-stem"];
      if (stem && servedPaths.some((prefix) => stem.toLowerCase().startsWith(prefix))) {
        entries.push({ stem, status: row["sc-status"], substatus: row["sc-substatus"] });
      }
    }
  }
  return entries;
}

async function observe(entry, allowedOrigins, roots = [caPem]) {
  const before = readRequests().map((site) => site.length);
  const result = await checkObservedCertificate({
    helperPath, certificatePem: entry.pem, fingerprintSha256: entry.fingerprint,
    roots, intermediates: [], allowedOrigins, timeoutMs: 65000,
  });
  const hits = readRequests().flatMap((site, index) => site.slice(before[index]));
  return { result, hits };
}

const summarize = ({ result, hits }) => ({
  verdict: result.verdict,
  chainStatus: result.chainStatus,
  reason: result.reason ?? null,
  endpointCount: result.endpointCount ?? null,
  endpoints: (result.endpoints ?? []).map(({ url, origin, kind, source, ca, approval, outcome }) => ({ url, origin, kind, source, ca, approval, outcome })),
  requests: hits.map((hit) => `${hit.stem} ${hit.status}.${hit.substatus}`),
});

// Expected results. Only the verdict, reason and approved HTTP kinds are asserted; the reason is
// absent for good and revoked verdicts, as the contract requires.
const expectations = {
  "good": { verdict: "good", reason: null, http: ["crl", "delta_crl"] },
  "hold-released": { verdict: "good", reason: null, http: ["crl", "delta_crl"] },
  "ldap-first-http": { verdict: "good", reason: null, http: ["crl", "delta_crl"] },
  "reason-0-unspecified": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-1-keyCompromise": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-2-cACompromise": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-3-affiliationChanged": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-4-superseded": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-5-cessationOfOperation": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "reason-6-certificateHold": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "ldap-only": { verdict: "unknown", reason: "unsupported_format", http: [] },
  "stale-crl": { verdict: "unknown", reason: "response_stale", http: ["crl"], outcome: "response_stale" },
  "unreachable-crl": { verdict: "unknown", reason: "responder_unreachable", http: ["crl"], outcome: "responder_unreachable", served: false },
  "missing-crl": { verdict: "unknown", reason: "responder_http_error", http: ["crl"], outcome: "responder_http_error" },
  "ocsp-good": { verdict: "good", reason: null, http: ["ocsp"] },
  "ocsp-revoked": { verdict: "revoked", reason: null, http: ["ocsp"] },
  "ocsp-and-crl": { verdict: "good", reason: null, http: ["ocsp"] },
  "revoked-in-delta-only": { verdict: "revoked", reason: null, http: ["crl", "delta_crl"] },
  "wrong-ca": { verdict: "unknown", reason: null, http: ["crl"], outcome: "response_invalid" },
};

function pass1Record() {
  // Recorded only: default IIS request filtering, approval granted afterwards.
  const records = [];
  return (async () => {
    for (const entry of cases) {
      const before = await observe(entry, []);
      const origins = [...new Set(before.result.endpoints.filter((e) => /^https?:/.test(e.url)).map((e) => e.origin))];
      const after = await observe(entry, origins);
      records.push({ name: entry.name, before: summarize(before), approved: summarize(after) });
    }
    return records;
  })();
}

async function pass2Verify() {
  const records = [];
  const failures = [];
  // Check every certificate, then fail once with the whole list.
  const collect = async (check) => { try { await check(); } catch (error) { failures.push(String(error.message).split("\n")[0].slice(0, 500)); console.error(error); } };
  for (const entry of cases) await collect(async () => {
    const expected = expectations[entry.name];
    assert.ok(expected, `No expectation for ${entry.name}`);
    const before = await observe(entry, []);
    const b = summarize(before);
    assert.equal(before.hits.length, 0, `${entry.name}: IIS received a request before approval: ${b.requests}`);
    for (const endpoint of b.endpoints.filter((e) => /^https?:/.test(e.url))) {
      assert.equal(endpoint.approval, "not_approved", `${entry.name}: ${endpoint.url} approval before approval`);
      // The API accepts an agent reason as an outcome; an unapproved address carries origin_not_allowed, never answered.
      assert.equal(endpoint.outcome, "origin_not_allowed", `${entry.name}: ${endpoint.url} outcome before approval`);
    }
    const origins = [...new Set(before.result.endpoints.filter((e) => /^https?:/.test(e.url)).map((e) => e.origin))];
    if (origins.length) {
      // Negative control: an origin that is not the one the manager approves must receive zero requests.
      const decoy = await observe(entry, [`http://${state.ip}:8080`]);
      assert.equal(decoy.hits.length, 0, `${entry.name}: a non-approved origin received requests`);
      assert.equal(decoy.result.reason, "origin_not_allowed", `${entry.name}: decoy origin reason`);
    }
    const approved = await observe(entry, origins);
    const a = summarize(approved);
    assert.equal(a.verdict, expected.verdict, `${entry.name}: verdict ${JSON.stringify(a)}`);
    if (expected.reason === null && expected.verdict !== "unknown") assert.equal(a.reason, null, `${entry.name}: reason on a verified verdict`);
    if (expected.reason) assert.equal(a.reason, expected.reason, `${entry.name}: reason`);
    if (expected.verdict === "unknown" && !expected.reason) assert.ok(a.reason, `${entry.name}: unknown verdict without a reason`);
    if (expected.verdict === "good" || expected.verdict === "revoked") assert.equal(a.chainStatus, "valid", `${entry.name}: chain status`);
    if (entry.name === "wrong-ca") assert.ok(["chain_untrusted", "response_invalid", "verification_failed", "chain_unavailable"].includes(a.reason), `${entry.name}: reason ${a.reason}`);
    const httpEndpoints = a.endpoints.filter((e) => /^https?:/.test(e.url));
    for (const kind of expected.http) {
      const endpoint = httpEndpoints.find((e) => e.kind === kind);
      assert.ok(endpoint, `${entry.name}: no ${kind} endpoint reported`);
      assert.equal(endpoint.approval, "approved", `${entry.name}: ${kind} not approved after approval`);
      // A CRL signed by another CA is fetched (the request is logged) and then rejected as response_invalid.
      assert.equal(endpoint.outcome, expected.outcome ?? "answered", `${entry.name}: ${kind} outcome`);
      // The approved origin must be exactly the origin the agent reports for this address.
      assert.equal(new URL(endpoint.url).origin, endpoint.origin, `${entry.name}: ${kind} origin differs from its URL origin`);
    }
    if (expected.served === false) {
      assert.equal(approved.hits.length, 0, `${entry.name}: a closed port answered`);
    } else if (expected.http.length) {
      assert.ok(approved.hits.length >= expected.http.length, `${entry.name}: expected requests after approval, got ${a.requests}`);
      if (expected.http.includes("delta_crl")) assert.ok(a.requests.some((r) => /\+\.crl|%2B\.crl/i.test(r)), `${entry.name}: no delta request`);
      if (expected.http.includes("ocsp")) assert.ok(a.requests.some((r) => /^\/ocsp\S* 200\./i.test(r)), `${entry.name}: no answered OCSP request`);
      if (expected.http.includes("crl")) assert.ok(a.requests.some((r) => /\/(cdp|wrong|stale|missing)\/[^/+]+\.crl /.test(r)), `${entry.name}: no base request`);
    } else {
      assert.equal(approved.hits.length, 0, `${entry.name}: a request for a certificate without HTTP addresses`);
    }
    records.push({ name: entry.name, beforeApproval: b, approved: a, originApproved: origins, negativeControl: `http://${state.ip}:8080` });
    console.log(JSON.stringify({ scenario: entry.name, verdict: a.verdict, chainStatus: a.chainStatus, reason: a.reason, origins, requests: a.requests, beforeApprovalRequests: b.requests.length }));
  });
  // Control: the same certificate and answers must not pass when another CA is the trusted root.
  for (const name of ["good", "reason-1-keyCompromise", "ocsp-good"]) await collect(async () => {
    const entry = cases.find((item) => item.name === name);
    const origins = records.find((item) => item.name === name).originApproved;
    const { verdict, reason, chainStatus } = summarize(await observe(entry, origins, [state.otherCaPem]));
    assert.equal(verdict, "unknown", `${name}: verified under a root that did not issue it`);
    console.log(JSON.stringify({ scenario: `${name}-under-another-root`, verdict, chainStatus, reason }));
  });
  assert.deepEqual(failures, [], `${failures.length} checks failed: ${failures.join(" || ")}`);
  return records;
}

// Pass 3: no trustAnchorFiles. The agent reads its trust from the machine stores, where AD CS put its
// own root, as an enterprise host does. Each step starts a new scan, which reads the stores again.
async function pass3MachineStores() {
  const certutil = path.join(process.env.windir || "C:\\Windows", "System32", "certutil.exe");
  const run = (...args) => execFileSync(certutil, args, { stdio: "pipe", encoding: "utf8" });
  const caFile = path.join(outDir, "lab-ca.cer");
  fs.writeFileSync(caFile, Buffer.from(state.caDerBase64, "base64"));
  const thumbprint = new X509Certificate(fs.readFileSync(caFile)).fingerprint.replace(/:/g, "").toLowerCase();
  const allowedOrigins = [`http://${state.ip}`, `http://${state.ip}:8085`];
  const records = [];
  const step = async (label, expected) => {
    const stores = await freshWindowsIntermediates();
    const inStores = { root: stores.root.has(thumbprint), intermediate: stores.ca.has(thumbprint), disallowed: stores.denied.has(thumbprint), rootCount: stores.root.size };
    const check = await createScanChecker(validateObservedRevocation({ enabled: true, allowedOrigins }));
    for (const [name, verdict] of Object.entries(expected)) {
      const entry = cases.find((item) => item.name === name);
      const result = await check({ certificatePem: entry.pem, fingerprintSha256: entry.fingerprint });
      const record = { scenario: `machine-stores/${label}/${name}`, verdict: result.verdict, chainStatus: result.chainStatus, reason: result.reason ?? null, inStores };
      records.push(record);
      console.log(JSON.stringify(record));
      assert.equal(result.verdict, verdict, `${record.scenario}: ${JSON.stringify(record)}`);
      if (verdict === "unknown") assert.equal(result.reason, "chain_untrusted", record.scenario);
    }
    return inStores;
  };
  const trusted = { "good": "good", "reason-1-keyCompromise": "revoked", "ocsp-good": "good", "ocsp-revoked": "revoked" };
  const refused = { "good": "unknown", "reason-1-keyCompromise": "unknown" };
  assert.equal((await step("installed-by-adcs", trusted)).root, true, "AD CS did not put its root in the machine store");
  try {
    run("-delstore", "Root", thumbprint);
    assert.equal((await step("root-removed", refused)).root, false, "The root is still in the store");
  } finally { run("-f", "-addstore", "Root", caFile); }
  try {
    run("-f", "-addstore", "Disallowed", caFile);
    assert.equal((await step("root-disallowed", refused)).disallowed, true, "The root is not in the Disallowed store");
  } finally { run("-delstore", "Disallowed", thumbprint); }
  await step("root-restored", trusted);
  return records;
}

function setDoubleEscaping(value) {
  const location = `${state.siteName}/cdp`;
  const section = "system.webServer/security/requestFiltering";
  execFileSync(appcmd, ["set", "config", location, `-section:${section}`, `-allowDoubleEscaping:${value}`, "/commit:apphost"], { stdio: "pipe" });
  const current = execFileSync(appcmd, ["list", "config", location, `-section:${section}`], { encoding: "utf8" }).trim();
  return current;
}

(async () => {
  const report = { caName: state.caName, ip: state.ip, probes: state.probes, crlFiles: state.crlFiles, ocsp: state.ocsp };
  const missing = Object.keys(expectations).filter((name) => !cases.some((entry) => entry.name === name));
  assert.deepEqual(missing, [], "Certificates are missing from the lab");
  report.pass1DefaultFiltering = { requestFiltering: setDoubleEscaping("false"), records: await pass1Record() };
  report.pass2DoubleEscapingOnCdp = { requestFiltering: setDoubleEscaping("true"), records: await pass2Verify() };
  report.pass3MachineStores = await pass3MachineStores();
  fs.writeFileSync(path.join(outDir, "results.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ pass1DefaultFiltering: report.pass1DefaultFiltering.records.map((r) => ({ name: r.name, verdict: r.approved.verdict, reason: r.approved.reason, requests: r.approved.requests })) }));
  console.log(`RESULTS ${JSON.stringify(report)}`);
})().catch((error) => { console.error(error); console.log(`::error::${String(error.message).slice(0, 1800).replaceAll("%", "%25").replaceAll("\r", "").replaceAll("\n", "%0A")}`); process.exitCode = 1; });
