"use strict";

// Disposable ACME CA for the installed-agent revocation qualification.
//
//   agent --> https://acme.lab.test (counting proxy) --> Pebble on loopback
//   agent --> http://status.lab.test (OCSP or CRL signed by Pebble's issuer)
//
// The production CA transport rejects loopback and documentation ranges.
// Keep the simulated public endpoint on this disposable host. Install a
// fallback unreachable route before publishing either test name.
//
// The proxy's own TLS root enters the host trust store for the run and is
// removed in close(). Pebble's issuing root is trusted only by the agent's
// revocation settings. The responder signs with Pebble's throwaway issuing key,
// read from its loopback management port; the key never leaves the lab directory.
const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const { setTimeout: delay } = require("node:timers/promises");

const ADDRESS = "192.31.196.254";
const ACME_HOST = "acme.lab.test";
const STATUS_HOST = "status.lab.test";
const HOST_ROOT = "/usr/local/share/ca-certificates/tokentimer-issuer-revocation-lab.crt";
const HOSTS_MARK = "# tokentimer issuer revocation lab";

function run(file, args, options = {}) {
  const result = spawnSync(file, args, { encoding: "utf8", timeout: 60000, maxBuffer: 16 * 1024 * 1024, ...options });
  assert.ifError(result.error);
  assert.equal(result.status, 0, `${path.basename(file)} ${args[0]} failed: ${String(result.stderr).slice(-600)}`);
  return result.stdout;
}

function pem(directory, name) { return path.join(directory, name); }

function createTls(directory) {
  const openssl = args => run("openssl", args, { cwd: directory });
  openssl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "tls-root.key", "-out", "tls-root.pem", "-days", "2",
    "-subj", "/CN=TokenTimer revocation lab TLS root", "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
  openssl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tls.key", "-out", "tls.csr", "-subj", `/CN=${ACME_HOST}`]);
  fs.writeFileSync(pem(directory, "tls.ext"), `subjectAltName=DNS:${ACME_HOST},DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n`);
  openssl(["x509", "-req", "-in", "tls.csr", "-CA", "tls-root.pem", "-CAkey", "tls-root.key", "-CAcreateserial", "-days", "2",
    "-extfile", "tls.ext", "-out", "tls.pem"]);
}

function request(url, { ca, ...options } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { ca, timeout: 10000, ...options }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("lab request timed out")));
    req.on("error", reject);
    req.end();
  });
}

async function startLab({ directory, statusKind = "ocsp" }) {
  assert.ok(["ocsp", "crl"].includes(statusKind));
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid(), 0);
  assert.equal(fs.existsSync(HOST_ROOT), false, "A previous lab was not removed from this host");
  assert.ok(!fs.readFileSync("/etc/hosts", "utf8").includes(HOSTS_MARK), "A previous lab still owns /etc/hosts entries");
  const children = [], servers = [];
  const undo = [];
  const revocations = [];
  const faults = { directory: null, revocation: null };
  let statusMode = "live", partitionedReads = 0;

  async function close() {
    for (const server of servers) { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
    for (const child of children) if (child.exitCode === null) child.kill("SIGKILL");
    for (const step of undo.reverse()) step();
  }

  try {
    createTls(directory);
    const tlsRoot = fs.readFileSync(pem(directory, "tls-root.pem"));
    undo.push(() => { fs.rmSync(HOST_ROOT, { force: true }); run("update-ca-certificates", ["--fresh"]); });
    fs.copyFileSync(pem(directory, "tls-root.pem"), HOST_ROOT);
    run("update-ca-certificates", []);
    const prefix = `${ADDRESS}/32`;
    run("ip", ["route", "add", "unreachable", prefix]);
    undo.push(() => run("ip", ["route", "del", "unreachable", prefix]));
    run("ip", ["addr", "add", prefix, "dev", "lo", "noprefixroute"]);
    undo.push(() => run("ip", ["addr", "del", prefix, "dev", "lo"]));
    const [route] = JSON.parse(run("ip", ["-j", "route", "get", ADDRESS]));
    assert.equal(route.type, "local");
    assert.equal(route.dev, "lo");
    // Rewritten in place: containers bind-mount this file.
    const hosts = fs.readFileSync("/etc/hosts", "utf8");
    undo.push(() => fs.writeFileSync("/etc/hosts", hosts));
    fs.writeFileSync("/etc/hosts", `${hosts.replace(/\n?$/, "\n")}${ADDRESS} ${ACME_HOST} ${STATUS_HOST} ${HOSTS_MARK}\n`);

    fs.writeFileSync(pem(directory, "pebble.json"), JSON.stringify({ pebble: {
      listenAddress: "127.0.0.1:14000", managementListenAddress: "127.0.0.1:15000",
      certificate: pem(directory, "tls.pem"), privateKey: pem(directory, "tls.key"), httpPort: 5002, tlsPort: 5001,
      // The CRL build of Pebble writes this address as a CRL distribution point.
      ocspResponderURL: `http://${STATUS_HOST}/${statusKind}`,
      externalAccountBindingRequired: false,
      profiles: { default: { description: "Qualification certificate", validityPeriod: 30 * 86400 } },
    } }));
    const start = (command, args) => {
      const child = spawn(command, args, { stdio: "ignore", env: { ...process.env, PEBBLE_VA_NOSLEEP: "1", PEBBLE_AUTHZREUSE: "0",
        // Random nonce rejections would look like rejections by the CA.
        PEBBLE_WFE_NONCEREJECT: "0" } });
      children.push(child);
      return child;
    };
    start("pebble-challtestsrv", ["-management", "127.0.0.1:8055", "-dns01", "127.0.0.1:8053", "-http01", "", "-https01", "",
      "-tlsalpn01", "", "-doh", "", "-defaultIPv6", ""]);
    const upstream = (route, options) => request(`https://127.0.0.1:14000${route}`, { ca: tlsRoot, ...options });
    const management = async route => {
      const response = await request(`https://127.0.0.1:15000${route}`, { ca: tlsRoot });
      assert.equal(response.status, 200, `Pebble management ${route.split("/")[1]}`);
      return response.body;
    };
    let pebble;
    async function startCa() {
      pebble = start("pebble", ["-config", pem(directory, "pebble.json"), "-strict", "-dnsserver", "127.0.0.1:8053"]);
      for (let attempt = 0; ; attempt++) {
        assert.equal(pebble.exitCode, null, "Pebble exited");
        const ready = await upstream("/dir").catch(() => null);
        if (ready?.status === 200) return;
        assert.ok(attempt < 100, "Pebble did not start");
        await delay(200);
      }
    }
    await startCa();
    fs.writeFileSync(pem(directory, "ca-root.pem"), await management("/roots/0"));
    fs.writeFileSync(pem(directory, "ca.pem"), await management("/intermediates/0"));
    fs.writeFileSync(pem(directory, "ca.key"), await management("/intermediate-keys/0"), { mode: 0o600 });
    const { revokeCert } = JSON.parse((await upstream("/dir", { headers: { Host: ACME_HOST } })).body);
    assert.equal(new URL(revokeCert).host, ACME_HOST, "Pebble must publish the approved origin");

    const statusBySerial = async serial => JSON.parse(await management(`/cert-status-by-serial/${serial}`));
    const issued = new Map(), revokedAt = new Map(), published = new Map();
    // Signs the CA's current records as the real issuer of each leaf, before
    // anyone asks. The lab stays inside two limits of the status reader: it
    // refuses an answer dated after the check started, and an OCSP answer that
    // embeds the issuing CA certificate. The usual CRL covers the whole CA. The
    // "partitioned" one carries the critical scope extension of large public CAs.
    async function publish() {
      const stamp = date => `${date.toISOString().replace(/[-:T]/g, "").slice(2, 14)}Z`;
      const lines = [];
      for (const [serial, expiry] of issued) {
        const revoked = (await statusBySerial(serial)).Status === "Revoked";
        if (revoked && !revokedAt.has(serial)) revokedAt.set(serial, new Date(Date.now() - 1000));
        lines.push([revoked ? "R" : "V", stamp(expiry), revoked ? stamp(revokedAt.get(serial)) : "", serial, "unknown", "/CN=lab"].join("\t"));
      }
      fs.writeFileSync(pem(directory, "index.txt"), lines.map(line => `${line}\n`).join(""));
      fs.writeFileSync(pem(directory, "index.txt.attr"), "unique_subject = no\n");
      const openssl = args => run("openssl", args, { cwd: directory });
      if (statusKind === "crl") {
        fs.writeFileSync(pem(directory, "crl.cnf"), "[ca]\ndefault_ca=lab\n[lab]\ndatabase=index.txt\ndefault_md=sha256\ncrlnumber=crlnumber\n"
          + "[full]\nauthorityKeyIdentifier=keyid:always\n[partitioned]\nauthorityKeyIdentifier=keyid:always\nissuingDistributionPoint=critical,@scope\n"
          + `[scope]\nfullname=URI:http://${STATUS_HOST}/crl\nonlyuser=TRUE\n`);
        if (!fs.existsSync(pem(directory, "crlnumber"))) fs.writeFileSync(pem(directory, "crlnumber"), "1000\n");
        for (const scope of ["full", "partitioned"]) {
          openssl(["ca", "-gencrl", "-config", "crl.cnf", "-crlexts", scope, "-keyfile", "ca.key", "-cert", "ca.pem", "-crlhours", "2", "-out", "crl.pem"]);
          openssl(["crl", "-in", "crl.pem", "-outform", "DER", "-out", "status.der"]);
          published.set(scope, fs.readFileSync(pem(directory, "status.der")));
        }
        return;
      }
      for (const serial of issued.keys()) {
        openssl(["ocsp", "-issuer", "ca.pem", "-serial", `0x${serial}`, "-no_nonce", "-reqout", "status.req"]);
        openssl(["ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ca.pem", "-rkey", "ca.key", "-resp_no_certs", "-nmin", "120",
          "-reqin", "status.req", "-respout", "status.der"]);
        published.set(serial, fs.readFileSync(pem(directory, "status.der")));
      }
    }

    const proxy = https.createServer({ cert: fs.readFileSync(pem(directory, "tls.pem")), key: fs.readFileSync(pem(directory, "tls.key")) }, (req, res) => {
      const chunks = [];
      req.on("data", chunk => chunks.push(chunk));
      req.on("error", () => res.destroy());
      req.on("end", async () => {
        const body = Buffer.concat(chunks);
        const isRevocation = req.method === "POST" && req.url === new URL(revokeCert).pathname;
        const fault = isRevocation ? faults.revocation : req.url === "/dir" ? faults.directory : null;
        if (fault?.before) { fault.reached(); await fault.before; }
        const entry = isRevocation ? { certificateSha256: null, status: null, problem: null } : null;
        if (entry) {
          const payload = JSON.parse(Buffer.from(JSON.parse(body).payload, "base64url"));
          entry.certificateSha256 = createHash("sha256").update(Buffer.from(payload.certificate, "base64url")).digest("hex");
          revocations.push(entry);
        }
        const forward = https.request(`https://127.0.0.1:14000${req.url}`, { method: req.method, headers: req.headers, ca: tlsRoot,
          servername: "localhost", timeout: 20000 }, reply => {
          const answer = [];
          reply.on("data", chunk => answer.push(chunk));
          reply.on("end", async () => {
            const content = Buffer.concat(answer);
            if (entry) {
              entry.status = reply.statusCode;
              if (reply.statusCode >= 400) entry.problem = JSON.parse(content).type;
              else await publish();
            }
            // The CA has applied the request; only its answer is lost.
            if (fault?.after) { fault.reached(); await fault.after; res.destroy(); return; }
            res.writeHead(reply.statusCode, reply.headers);
            res.end(content);
          });
        });
        forward.on("error", () => res.destroy());
        forward.end(body);
      });
    });
    const status = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", chunk => chunks.push(chunk));
      req.on("end", () => {
        const query = Buffer.concat(chunks);
        const answer = statusKind === "crl" ? published.get(statusMode === "partitioned" ? "partitioned" : "full")
          : [...published].find(([serial]) => query.includes(Buffer.from(serial, "hex")))?.[1];
        if (statusMode === "offline" || !answer) return void res.destroy();
        if (statusMode === "partitioned") partitionedReads++;
        res.writeHead(200, { "Content-Type": statusKind === "crl" ? "application/pkix-crl" : "application/ocsp-response" }).end(answer);
      });
    });
    for (const [server, port] of [[proxy, 443], [status, 80]]) {
      await new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, ADDRESS, resolve); });
      servers.push(server);
    }

    // Holds one kind of call. "before" delays it; "after" loses the CA's answer.
    function interrupt(kind, when) {
      let reached, release;
      const seen = new Promise(resolve => { reached = resolve; });
      const until = new Promise(resolve => { release = resolve; });
      faults[kind] = { reached, [when]: until };
      return { seen, release: () => { faults[kind] = null; release(); } };
    }

    return {
      directoryUrl: `https://${ACME_HOST}/dir`,
      statusOrigin: `http://${STATUS_HOST}`,
      issuerRoot: pem(directory, "ca-root.pem"),
      dns: { api: "http://127.0.0.1:8055", resolver: "127.0.0.1:8053" },
      interrupt,
      setStatus(mode) { assert.ok(["live", "offline", ...(statusKind === "crl" ? ["partitioned"] : [])].includes(mode)); statusMode = mode; },
      partitionedReads: () => partitionedReads,
      posts: fingerprint => revocations.filter(entry => entry.certificateSha256 === fingerprint).map(({ status: code, problem }) => ({ status: code, problem })),
      allPosts: () => revocations.length,
      // Independent of TokenTimer: what the CA itself records for this leaf.
      async certificate(leafPem) {
        const leaf = new X509Certificate(leafPem);
        // openssl looks serial numbers up in upper case with whole bytes.
        const serial = leaf.serialNumber.toUpperCase();
        if (!issued.has(serial)) { issued.set(serial, leaf.validToDate); await publish(); }
        return (await statusBySerial(serial)).Status;
      },
      // Pebble keeps its accounts in memory, so a restarted CA refuses them all.
      async forgetAccounts() {
        const exited = new Promise(resolve => pebble.once("exit", resolve));
        pebble.kill("SIGKILL");
        await exited;
        await startCa();
      },
      close,
    };
  } catch (error) { await close().catch(() => {}); throw error; }
}

module.exports = { ACME_HOST, startLab };
