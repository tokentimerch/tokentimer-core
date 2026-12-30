"use strict";

// The outputs below were recorded from acme.sh 3.1.2 and Certbot 2.1.0 against
// a test CA that counted its orders, then shortened. acme.sh 3.1.8 prints the same.

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { provesNoOrder } = require("./order-proof");

const CA_ENDPOINT = "https://127.0.0.1:14000/dir";
const OWN_CSR = "/state/keys/22222222-2222-4222-8222-222222222222.csr.pem";
const OTHER_CSR = "/state/keys/11111111-1111-4111-8111-111111111111.csr.pem";

const stamped = (...lines) => lines.map((line) => (/^[ {}]/.test(line) ? line : `[Wed Dec 30 09:24:02 UTC 2026] ${line}`)).join("\n");
const NO_DIRECTORY = [
  `Cannot init API for: ${CA_ENDPOINT}.`,
  "Sleeping for 10 seconds and retrying.",
  "Please refer to https://curl.haxx.se/libcurl/c/libcurl-errors.html for error code: 7",
  `Cannot init API for ${CA_ENDPOINT}`,
];
const START = [`Using CA: ${CA_ENDPOINT}`, "Account key creation OK.", `Registering account: ${CA_ENDPOINT}`];
const REFUSED_ACCOUNT = ["Account registration error: {", '   "type": "urn:ietf:params:acme:error:externalAccountRequired",', '   "status": 403', "}"];
const ORDERED = [...START, "Registered", "Signing from existing CSR.", "Getting webroot for domain='one.example.test'"];
const FAILED_HOOK = [...ORDERED, "Error adding TXT record to domain: _acme-challenge.one.example.test"];

const acmeSh = (output, options = {}) => provesNoOrder({ kind: "acme.sh", exitCode: 1, output, caEndpoint: CA_ENDPOINT, csrPath: OWN_CSR, certbotLogsDir: "unused", ...options });

test("acme.sh proves that it placed no order when it stopped at the CA directory or the account", () => {
  const cases = {
    "the CA is unreachable": stamped(...NO_DIRECTORY),
    "the CA refused the account": stamped(...START, ...REFUSED_ACCOUNT),
    "the CA did not answer the account request": stamped(...START, "Error registering account: "),
  };
  for (const [name, output] of Object.entries(cases)) {
    assert.equal(acmeSh(output), true, name);
    assert.equal(acmeSh(output.replaceAll("\n", "\r\n")), true, `${name}, CRLF`);
    assert.equal(acmeSh(output.replace(/^\[[^\]]*\] /gm, "")), true, `${name}, without timestamps`);
  }
});

test("any other acme.sh failure proves nothing", () => {
  const cases = {
    "no output": "",
    "the CA refused the order": stamped(...ORDERED.slice(0, -1), "Create new order error. Le_OrderFinalize not found. {", '   "status": 400', "}"),
    "the DNS hook failed": stamped(...FAILED_HOOK),
    "the challenge failed": stamped(...ORDERED, "one.example.test: Invalid status. Verification error details: No TXT records found for DNS challenge"),
    "it was still trying to reach the CA": stamped(...NO_DIRECTORY.slice(0, -1)),
    "it could not reach another CA": stamped(...NO_DIRECTORY).replaceAll(CA_ENDPOINT, "https://other-ca.example.test/dir"),
    "a DNS hook repeated the message of a refused account": stamped(...FAILED_HOOK, ...REFUSED_ACCOUNT),
    "a first run ordered, a second one had its account refused": stamped(...FAILED_HOOK, ...START, ...REFUSED_ACCOUNT),
    "a first run ordered, a second one did not reach the CA": stamped(...FAILED_HOOK, ...NO_DIRECTORY),
    "two runs that show no order": stamped(...START, "Registered", ...START, ...REFUSED_ACCOUNT),
  };
  for (const [name, output] of Object.entries(cases)) assert.equal(acmeSh(output), false, name);
});

test("a client that succeeded or was stopped proves nothing", (t) => {
  const logs = certbotLogs(t, { "letsencrypt.log": run(OWN_CSR, BEFORE_ORDER) });
  for (const exitCode of [null, undefined, 0, 128, 137, 143, -1, 3221225786]) {
    assert.equal(acmeSh(stamped(...NO_DIRECTORY), { exitCode }), false, `acme.sh ${exitCode}`);
    assert.equal(certbot(logs, { exitCode }), false, `Certbot ${exitCode}`);
  }
});

const main = (line, name) => `  File "/usr/lib/python3/dist-packages/certbot/_internal/main.py", line ${line}, in ${name}`;
const BEFORE_ORDER = [
  "2026-12-30 09:24:02,648:DEBUG:acme.client:Sending GET request to https://127.0.0.1:14999/dir.",
  "2026-12-30 09:24:02,650:DEBUG:certbot._internal.log:Exiting abnormally:",
  "Traceback (most recent call last):",
  main(1572, "certonly"),
  "    le_client = _init_le_client(config, auth, installer)",
  main(827, "_init_le_client"),
  "    acc, acme = _determine_account(config)",
  "ValueError: Requesting 127.0.0.1/dir: Connection refused",
  "2026-12-30 09:24:02,651:ERROR:certbot._internal.log:An unexpected error occurred:",
];
const AFTER_ORDER = [
  "2026-12-30 09:24:04,126:DEBUG:certbot._internal.log:Exiting abnormally:",
  "Traceback (most recent call last):",
  main(1575, "certonly"),
  "    cert_path, chain_path, fullchain_path = _csr_get_and_save_cert(config, le_client)",
  main(1506, "_csr_get_and_save_cert"),
  "certbot.errors.AuthorizationError: Some challenges have failed.",
];
const run = (csrPath, lines) => [
  "2026-12-30 09:24:02,423:DEBUG:certbot._internal.main:certbot version: 2.1.0",
  `2026-12-30 09:24:02,424:DEBUG:certbot._internal.main:Arguments: ['--non-interactive', '--csr', '${csrPath}', '--eab-hmac-key', 'private-hmac-needle']`,
  ...lines,
  "",
].join("\n");

function certbotLogs(t, files) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "certops-order-proof-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(directory, name), text);
  return directory;
}
const certbot = (certbotLogsDir, options = {}) => provesNoOrder({ kind: "certbot", exitCode: 1, output: "", caEndpoint: CA_ENDPOINT, csrPath: OWN_CSR, certbotLogsDir, ...options });

test("Certbot proves that it placed no order when it stopped at the CA directory or the account", (t) => {
  const own = run(OWN_CSR, BEFORE_ORDER);
  const cases = {
    "one file per run": { "letsencrypt.log": own, "letsencrypt.log.1": run(OTHER_CSR, AFTER_ORDER) },
    "every run in one file": { "letsencrypt.log": run(OTHER_CSR, AFTER_ORDER) + own },
    "a file that holds many runs": { "letsencrypt.log": run(OTHER_CSR, AFTER_ORDER).repeat(1000) + own },
    "Windows line endings": { "letsencrypt.log": own.replaceAll("\n", "\r\n") },
    "a Windows path": { "letsencrypt.log": own.replace(OWN_CSR, `C:\\\\ProgramData\\\\TokenTimer\\\\keys\\\\${path.posix.basename(OWN_CSR)}`) },
  };
  for (const [name, files] of Object.entries(cases)) assert.equal(certbot(certbotLogs(t, files)), true, name);
});

test("any other Certbot failure proves nothing", (t) => {
  const own = run(OWN_CSR, BEFORE_ORDER);
  const cases = {
    "no log": {},
    "the challenge failed": { "letsencrypt.log": run(OWN_CSR, AFTER_ORDER) },
    "another job stopped before its order, this one after it": { "letsencrypt.log": run(OTHER_CSR, BEFORE_ORDER) + run(OWN_CSR, AFTER_ORDER) },
    "only another job is in the log": { "letsencrypt.log": run(OTHER_CSR, BEFORE_ORDER) },
    "another job ran since": { "letsencrypt.log": own + run(OTHER_CSR, BEFORE_ORDER) },
    "a first run of this job ordered": { "letsencrypt.log.1": run(OWN_CSR, AFTER_ORDER), "letsencrypt.log": own },
    "it stopped without an error": { "letsencrypt.log": run(OWN_CSR, BEFORE_ORDER.slice(0, 1)) },
    "it failed at an unknown step": { "letsencrypt.log": own.replaceAll("_init_le_client", "_another_step") },
    "the start of the run is out of reach": { "letsencrypt.log": run(OWN_CSR, [`${"x".repeat(300 * 1024)}`, ...BEFORE_ORDER]) },
  };
  for (const [name, files] of Object.entries(cases)) assert.equal(certbot(certbotLogs(t, files)), false, name);
});
