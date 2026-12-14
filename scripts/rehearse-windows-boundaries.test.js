"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const { parseArgs, selectAgentSource, verifyPackagedSource, verifyPilotInventory,
  assertOwnedState, assertArchivePaths, assertOwnedObservation, inspectTls } = require("./rehearse-windows-boundaries");

test("Windows boundary smoke requires independently supplied archive and source identities", () => {
  const args = ["--archive", "candidate.tgz", "--archive-sha256", "a".repeat(64), "--source-sha", "b".repeat(40), "--out", "receipt.json"];
  assert.equal(parseArgs(args)["archive-sha256"], "a".repeat(64));
  assert.throws(() => parseArgs(args.slice(0, 2)), /Missing/);
  assert.throws(() => parseArgs([...args, "--archive", "other.tgz"]));
  assert.equal(parseArgs([...args, "--source-root", "other-checkout"])["source-root"], "other-checkout");
  assert.throws(() => parseArgs([...args, "--source-root", "one", "--source-root", "two"]));
  assert.throws(() => parseArgs([...args, "--pilot-inventory-sha256", "untrusted"]));
  const invalid = [...args]; invalid[3] = "not-a-checksum";
  assert.throws(() => parseArgs(invalid));
});

test("the explicit package source is checked for its exact Git root, commit and agent files", () => {
  const explicit = fs.realpathSync.native(path.dirname(__dirname));
  const sourceSha = "b".repeat(40);
  const options = { "source-root": explicit, "source-sha": sourceSha };
  const commands = (toplevel, head, diff) => (file, args, { cwd }) => {
    assert.equal(file, "git");
    assert.equal(cwd, explicit);
    if (args.includes("--show-toplevel")) return toplevel;
    if (args[0] === "rev-parse") return head;
    assert.deepEqual(args, ["diff", "--name-only", "HEAD", "--", "packages/agent"]);
    return diff;
  };
  assert.equal(selectAgentSource(options, __dirname, commands(explicit, sourceSha, "")), path.join(explicit, "packages/agent"));
  assert.throws(() => selectAgentSource(options, __dirname, commands(__dirname, sourceSha, "")), /root of its own checkout/);
  assert.throws(() => selectAgentSource(options, __dirname, commands(explicit, "c".repeat(40), "")), /commit differs/);
  assert.throws(() => selectAgentSource(options, __dirname, commands(explicit, sourceSha, "packages/agent/src/windows-iis.js")), /checkout differs/);
});

test("a packaged RC is checked against the exact source manifest and code bytes", (t) => {
  const temporary = fs.realpathSync.native(os.tmpdir());
  const fixture = fs.mkdtempSync(path.join(temporary, "tt-iis-package-source-"));
  t.after(() => {
    const owned = fs.realpathSync.native(fixture);
    assert.equal(path.dirname(owned), temporary);
    assert.ok(path.basename(owned).startsWith("tt-iis-package-source-"));
    fs.rmSync(owned, { recursive: true });
  });
  const packed = path.join(fixture, "packed");
  const original = path.join(fixture, "source");
  const manifest = { name: "@tokentimer/agent", version: "0.21.0-rc.2" };
  for (const directory of [packed, original]) {
    fs.mkdirSync(directory);
    fs.writeFileSync(path.join(directory, "package.json"), JSON.stringify(manifest));
    for (let index = 0; index < 51; index++) fs.writeFileSync(path.join(directory, `source-${index}.js`), "module.exports = {};\n");
  }
  assert.deepEqual(verifyPackagedSource(packed, original), { matchedPackageSourceFiles: 52, version: manifest.version });
  fs.writeFileSync(path.join(packed, "package.json"), JSON.stringify({ ...manifest, version: "0.18.0" }));
  assert.throws(() => verifyPackagedSource(packed, original), /version differs from the pinned source/);
  fs.writeFileSync(path.join(packed, "package.json"), JSON.stringify(manifest));
  fs.writeFileSync(path.join(packed, "source-1.js"), "module.exports = null;\n");
  assert.throws(() => verifyPackagedSource(packed, original), /Packaged source mismatch/);
});

test("the signed RC requires the exact archive inventory and publisher proof", (t) => {
  const previousEku = process.env.TT_SIGNING_PROFILE_EKU;
  process.env.TT_SIGNING_PROFILE_EKU = "1.3.6.1.4.1.311.97.1.1.1";
  t.after(() => {
    if (previousEku === undefined) delete process.env.TT_SIGNING_PROFILE_EKU;
    else process.env.TT_SIGNING_PROFILE_EKU = previousEku;
  });
  const metadata = { name: "@tokentimer/agent", version: "0.21.0-rc.2" };
  const stem = "tokentimer-agent-0.21.0-rc.2-windows-amd64";
  const inputDirectory = path.resolve("reviewed candidate");
  const archive = path.resolve("private snapshot", stem + ".tgz");
  const options = { "archive-sha256": "a".repeat(64), "source-sha": "b".repeat(40), "pilot-inventory-sha256": "c".repeat(64) };
  const signedAt = "2026-12-02T00:00:00.000Z";
  const simulate = (bindingDigest, cmsDigest) => (file, args, { env } = {}) => {
    if (file === "python") {
      assert.deepEqual(args.slice(2), ["--archive", archive, "--archive-sha256", options["archive-sha256"],
        "--sbom", path.join(inputDirectory, stem + ".cdx.json"), "--inventory", path.join(inputDirectory, stem + ".inventory.json"),
        "--version", metadata.version, "--architecture", "amd64", "--source-commit", options["source-sha"]]);
      return bindingDigest;
    }
    assert.equal(file, "pwsh.exe");
    assert.equal(env.TT_IIS_INVENTORY, path.join(inputDirectory, stem + ".inventory.json"));
    assert.equal(env.TT_IIS_INVENTORY_SHA256, options["pilot-inventory-sha256"]);
    return JSON.stringify({ InventorySha256: cmsDigest, ProfileEku: env.TT_SIGNING_PROFILE_EKU, Timestamp: signedAt });
  };
  const digest = options["pilot-inventory-sha256"];
  assert.deepEqual(verifyPilotInventory(archive, inputDirectory, metadata, options, simulate(digest, digest)),
    { inventorySha256: digest, publisherTimestamp: signedAt });
  assert.throws(() => verifyPilotInventory(archive, inputDirectory, metadata, options, simulate("d".repeat(64), digest)), /inventory digest mismatch/);
  assert.throws(() => verifyPilotInventory(archive, inputDirectory, metadata, options, simulate(digest, "d".repeat(64))), /different inventory/);
  assert.throws(() => verifyPilotInventory(archive.replace("-amd64", "-arm64"), inputDirectory, metadata, options, simulate(digest, digest)),
    /Expected the AD CS\/IIS Windows amd64 pilot archive/);
});

test("native cleanup identity cannot escape its unique site, pool, store or directory", () => {
  const owner = "tt-core-delta-" + "a".repeat(24);
  const directory = path.resolve(owner + "-random");
  const state = { owner, directory, site: owner, pool: owner, store: "TokenTimerSmoke" + "a".repeat(24), port: 54321, certificates: [] };
  assertOwnedState(state, directory);
  for (const [key, value] of [["site", "Default Web Site"], ["pool", "DefaultAppPool"], ["store", "Root"], ["directory", path.dirname(directory)], ["port", 443], ["owner", "tt-core-delta-wrong"]]) {
    assert.throws(() => assertOwnedState({ ...state, [key]: value }, directory));
  }
  assert.throws(() => assertOwnedState({ ...state, certificates: [{ kind: "foreign" }] }, directory));
});

test("archive extraction refuses traversal, links and nonpackage paths", () => {
  assertArchivePaths(["package/bin/agent.js"], ["-rwxr-xr-x entry"]);
  for (const name of ["../outside", "package/../../outside", "package/..\\outside", "other/file", "package/control\nfile"]) {
    assert.throws(() => assertArchivePaths([name], ["-rw-r--r-- entry"]));
  }
  for (const mode of ["lrwxrwxrwx link", "hrw-r--r-- hardlink"]) assert.throws(() => assertArchivePaths(["package/bin/agent.js"], [mode]));
});

test("a store query only passes for the exact SAN-only public certificate observation", () => {
  const expected = { fingerprint: "a".repeat(64), store: "TokenTimerSmoke" + "a".repeat(24), san: "nginx.wildcard.test" };
  const observation = { fingerprintSha256: expected.fingerprint, storeName: expected.store, subject: null, keyPresent: false, subjectAltNames: [expected.san] };
  assertOwnedObservation(observation, expected);
  for (const replacement of [{ subject: "" }, { keyPresent: true }, { fingerprintSha256: "b".repeat(64) }, { storeName: "My" }, { subjectAltNames: [] }]) assert.throws(() => assertOwnedObservation({ ...observation, ...replacement }, expected));
  assert.throws(() => assertOwnedObservation(undefined, expected));
});

// Real loopback TLS with ephemeral, self-signed server-auth leaf certificates.
// No OpenSSL executable, trust-store modification or fixed expiry date is needed.
function der(tag, ...parts) {
  const bytes = Buffer.concat(parts);
  let length = Buffer.from([bytes.length]);
  if (bytes.length >= 128) {
    let hex = bytes.length.toString(16);
    if (hex.length % 2) hex = "0" + hex;
    const encoded = Buffer.from(hex, "hex");
    length = Buffer.concat([Buffer.from([128 + encoded.length]), encoded]);
  }
  return Buffer.concat([Buffer.from([tag]), length, bytes]);
}

const seq = (...parts) => der(0x30, ...parts);
function selfSignedServer(servername) {
  const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const algorithm = Buffer.from("300d06092a864886f70d01010b0500", "hex");
  const name = seq(der(0x31, seq(Buffer.from("0603550403", "hex"), der(0x0c, Buffer.from(servername)))));
  const time = (milliseconds) => der(0x18, Buffer.from(new Date(milliseconds).toISOString().replace(/[-:]/g, "").replace("T", "").replace(/\.\d{3}Z$/, "Z")));
  const tbs = seq(
    Buffer.from("a003020102020101", "hex"), algorithm, name,
    seq(time(Date.now() - 3600000), time(Date.now() + 86400000)), name,
    keys.publicKey.export({ format: "der", type: "spki" }),
    der(0xa3, seq(
      seq(Buffer.from("0603551d130101ff", "hex"), der(0x04, seq())),
      seq(Buffer.from("0603551d0f0101ff", "hex"), der(0x04, der(0x03, Buffer.from([5, 0xa0])))),
      seq(Buffer.from("0603551d25", "hex"), der(0x04, seq(Buffer.from("06082b06010505070301", "hex")))),
      seq(Buffer.from("0603551d11", "hex"), der(0x04, seq(der(0x82, Buffer.from(servername))))),
    )),
  );
  const certificate = new crypto.X509Certificate(seq(tbs, algorithm, der(0x03, Buffer.from([0]), crypto.sign("sha256", tbs, keys.privateKey))));
  assert.equal(certificate.ca, false, "The fixture must be a server leaf, not a CA");
  return { key: keys.privateKey.export({ type: "pkcs8", format: "pem" }), cert: certificate.toString(), fingerprint: crypto.createHash("sha256").update(certificate.raw).digest("hex") };
}

const owner = "tt-core-delta-" + "a".repeat(24);
const servername = owner + ".invalid";
const fixture = selfSignedServer(servername);
const unrelatedFixture = selfSignedServer(servername);

async function ownedServer(t, body = owner) {
  const requests = [], sockets = new Set();
  const server = https.createServer(fixture, (request, response) => {
    requests.push({ path: request.url, servername: request.socket.servername });
    response.writeHead(200, { "content-type": "text/plain" }).end(body);
  });
  server.on("connection", (socket) => { sockets.add(socket); socket.once("close", () => sockets.delete(socket)); });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  });
  return { port: server.address().port, requests };
}

function probeOptions(port, overrides = {}) {
  return { port, certificatePem: fixture.cert, expectedFingerprint: fixture.fingerprint, servername, owner, ...overrides };
}

test("IIS TLS probe verifies its explicit self-signed leaf and hostname over real TLS", async (t) => {
  const remote = await ownedServer(t);
  const result = await inspectTls(probeOptions(remote.port));
  assert.deepEqual(result, { peerFingerprintSha256: fixture.fingerprint, ownedIisContent: true, fixtureCertificateVerified: true, verifiedServername: servername });
  assert.deepEqual(remote.requests, [{ path: "/index.html", servername }]);
});

test("IIS TLS probe rejects an untrusted certificate before sending HTTP", async (t) => {
  const remote = await ownedServer(t);
  await assert.rejects(inspectTls(probeOptions(remote.port, { certificatePem: unrelatedFixture.cert })), { code: "DEPTH_ZERO_SELF_SIGNED_CERT" });
  assert.deepEqual(remote.requests, []);
});

test("IIS TLS probe rejects a trusted certificate for the wrong hostname before HTTP", async (t) => {
  const remote = await ownedServer(t);
  await assert.rejects(inspectTls(probeOptions(remote.port, { servername: "other.invalid" })), { code: "ERR_TLS_CERT_ALTNAME_INVALID" });
  assert.deepEqual(remote.requests, []);
});

test("IIS TLS probe retains its exact certificate pin after TLS verification", async (t) => {
  const remote = await ownedServer(t);
  await assert.rejects(inspectTls(probeOptions(remote.port, { expectedFingerprint: unrelatedFixture.fingerprint })), /TLS served a different certificate/);
  assert.equal(remote.requests.length, 1);
});

test("IIS TLS probe rejects content belonging to another site", async (t) => {
  const remote = await ownedServer(t, "foreign site");
  await assert.rejects(inspectTls(probeOptions(remote.port)), /TLS served unexpected site content/);
  assert.equal(remote.requests.length, 1);
});
