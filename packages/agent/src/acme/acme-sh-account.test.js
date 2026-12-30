"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { prepareAccount, sharedCaFolder } = require("./acme-sh-account.js");
const { createAcmeAdapter, resolveAcmeStatePaths } = require("./index.js");
const { createAcmeIssuer } = require("../issuers/acme.js");

const CA_ENDPOINT = "https://ca.example.test:14000/acme/directory";
const OTHER_CA_ENDPOINT = "https://ca.example.test:15000/acme/directory";
const HMAC_ONE = crypto.randomBytes(32).toString("base64url");
const HMAC_TWO = crypto.randomBytes(32).toString("base64url");
const HMAC_WRONG = crypto.randomBytes(32).toString("base64url");
// Windows PowerShell start-up dominates each run there.
const BUDGET = process.platform === "win32" ? 60000 : 10000;
const TEST_BUDGET = BUDGET * 6;

/**
 * Behaves like acme.sh 3.1.2 for the parts that decide which account is used:
 * --signcsr ignores --eab-kid and --eab-hmac-key, the account settings come
 * from ca.conf, and an account is registered only when none is recorded there.
 * CA_HOME and CA_CONF replace the default folder, as in _initpath().
 */
const ACME_SH_CLIENT = `
const crypto = require("node:crypto"), fs = require("node:fs"), path = require("node:path");
const args = process.argv.slice(2), value = (name) => args[args.indexOf(name) + 1];
const ca = JSON.parse(fs.readFileSync(path.join(__dirname, "ca.json"), "utf8"));
const url = value("--server"), rest = url.slice(url.indexOf(":") + 1).replace(/\\/+/g, "/").split("/");
const caHome = process.env.CA_HOME || path.join(value("--config-home"), "ca");
const caDir = path.join(caHome, rest[1].split(":")[0], ...rest.slice(2));
const caConf = process.env.CA_CONF || path.join(caDir, "ca.conf"), accountKey = path.join(caDir, "account.key");
const read = () => (fs.existsSync(caConf) ? fs.readFileSync(caConf, "utf8") : "");
const setting = (name) => (new RegExp("^" + name + "='(.*)'$", "m").exec(read()) || [, ""])[1];
const save = (name, text) => fs.writeFileSync(caConf, read().split("\\n").filter((line) => line && !line.startsWith(name + "=")).concat(name + "='" + text + "'", "").join("\\n"));
const keyHash = () => (fs.existsSync(accountKey) ? crypto.createHash("sha256").update(fs.readFileSync(accountKey)).digest("base64") : "");
const refuse = (type, detail) => {
  process.stderr.write("[now] Account registration error: " + JSON.stringify({ type: "urn:ietf:params:acme:error:" + type, detail, status: 403 }, null, 3) + "\\n[now] Please add '--debug' or '--log' to see more information.\\n");
  process.exit(1);
};
const record = (entry) => fs.appendFileSync(path.join(__dirname, "requests.jsonl"), JSON.stringify(entry) + "\\n");
if (!args.includes("--signcsr")) process.exit(3);
process.stdout.write("[now] Using CA: " + url + "\\n");
if (!setting("ACCOUNT_URL") || setting("CA_KEY_HASH") !== keyHash()) {
  if (ca.unreachable) {
    process.stderr.write("[now] Error registering account: \\n");
    process.exit(1);
  }
  fs.mkdirSync(caDir, { recursive: true });
  if (!fs.existsSync(accountKey)) fs.writeFileSync(accountKey, crypto.randomUUID(), { mode: 0o600 });
  const kid = setting("CA_EAB_KEY_ID"), hmac = setting("CA_EAB_HMAC_KEY");
  record({ request: "register", url, kid });
  if (ca.showSecret) process.stdout.write(ca.showSecret + "\\n");
  if (ca.eabRequired && (!kid || !hmac)) refuse("externalAccountRequired", "externalAccountBinding is required");
  if (ca.eabRequired && ca.accounts[kid] !== hmac) refuse("unauthorized", "external account binding JWS verification error");
  save("ACCOUNT_URL", url + "/account/" + (kid || "none"));
  save("CA_KEY_HASH", keyHash());
  process.stdout.write("[now] Registered\\n");
}
record({ request: "order", url, account: setting("ACCOUNT_URL"), args, cwd: process.cwd(), env: { CA_HOME: process.env.CA_HOME, CA_CONF: process.env.CA_CONF, LE_CONFIG_HOME: process.env.LE_CONFIG_HOME } });
for (const name of ["--cert-file", "--ca-file", "--fullchain-file"]) fs.writeFileSync(value(name), "public certificate");
`;

function fixture(t, { folder = "state", ca = {} } = {}) {
  const directory = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "acme-sh-account-")));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const client = path.join(directory, "acme.js");
  const stateDir = path.join(directory, folder);
  const { acmeShHome: home } = resolveAcmeStatePaths(stateDir);
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(client, ACME_SH_CLIENT);
  const setCa = (settings) =>
    fs.writeFileSync(
      path.join(directory, "ca.json"),
      JSON.stringify({ eabRequired: true, accounts: { "kid-one": HMAC_ONE, "kid-two": HMAC_TWO }, ...ca, ...settings }),
    );
  setCa({});
  const commandProfile = { argv: [process.execPath, client] };
  const requests = (kind) => {
    const file = path.join(directory, "requests.jsonl");
    const all = fs.existsSync(file) ? fs.readFileSync(file, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [];
    return all.filter((entry) => entry.request === kind);
  };
  const run = (options = {}) =>
    createAcmeAdapter({ kind: "acme.sh", commandProfile, timeoutMs: BUDGET }).runRenewal({
      caEndpoint: CA_ENDPOINT,
      domains: ["www.example.test"],
      csrPath: path.join(stateDir, "request.csr"),
      outCertPath: path.join(stateDir, "leaf.pem"),
      stateDir,
      checkCaEndpoint: () => ({ allowed: true }),
      ...options,
    });
  return { stateDir, home, commandProfile, requests, run, setCa };
}

const ONE = { eabKid: "kid-one", eabHmacKey: HMAC_ONE };
const TWO = { eabKid: "kid-two", eabHmacKey: HMAC_TWO };

test("acme.sh registers the EAB account on the first run and reuses it on renewal", { timeout: TEST_BUDGET }, async (t) => {
  const { requests, run } = fixture(t);

  const first = await run(ONE);
  assert.equal(first.renewed, true, first.stderrExcerpt);
  const renewal = await run(ONE);
  assert.equal(renewal.renewed, true, renewal.stderrExcerpt);

  assert.deepEqual(requests("register").map((entry) => entry.kid), ["kid-one"]);
  const orders = requests("order");
  assert.equal(orders.length, 2);
  assert.equal(orders[0].account, orders[1].account);
  // The HMAC key stays out of the process list and the evidence.
  for (const text of [JSON.stringify(orders), JSON.stringify([first, renewal])]) {
    assert.equal(text.includes(HMAC_ONE), false);
    assert.equal(text.includes("--eab-"), false);
  }
});

test("accounts of one CA, and equal key IDs at two CAs, stay apart", { timeout: TEST_BUDGET }, async (t) => {
  const { requests, run } = fixture(t);
  // acme.sh leaves the port out of its folder name, so these two CAs would share one.
  for (const options of [ONE, TWO, { ...ONE, caEndpoint: OTHER_CA_ENDPOINT }, ONE, TWO]) {
    const result = await run(options);
    assert.equal(result.renewed, true, result.stderrExcerpt);
  }

  assert.deepEqual(
    requests("order").map((entry) => entry.account),
    [
      `${CA_ENDPOINT}/account/kid-one`,
      `${CA_ENDPOINT}/account/kid-two`,
      `${OTHER_CA_ENDPOINT}/account/kid-one`,
      `${CA_ENDPOINT}/account/kid-one`,
      `${CA_ENDPOINT}/account/kid-two`,
    ],
  );
  assert.equal(requests("register").length, 3);
});

test("a wrong HMAC key fails with a code, and the corrected key then works", { timeout: TEST_BUDGET }, async (t) => {
  const { requests, run } = fixture(t);

  const refused = await run({ eabKid: "kid-one", eabHmacKey: HMAC_WRONG });
  assert.equal(refused.renewed, false);
  assert.equal(refused.exitCode, 1);
  assert.equal(refused.accountFailure.code, "ACME_ACCOUNT_REGISTRATION_FAILED");
  assert.match(refused.accountFailure.detail, /^ACME_ACCOUNT_REGISTRATION_FAILED: .*external account binding JWS verification error \(unauthorized\)$/);
  assert.equal(JSON.stringify(refused).includes(HMAC_WRONG), false);

  const corrected = await run(ONE);
  assert.equal(corrected.renewed, true, corrected.stderrExcerpt);
  assert.equal(corrected.accountFailure, undefined);
  assert.equal(requests("register").length, 2);
});

test("a new HMAC key for the same key ID registers a new account", { timeout: TEST_BUDGET }, async (t) => {
  const { requests, run, setCa } = fixture(t);
  assert.equal((await run(ONE)).renewed, true);

  // The CA replaced the key and may have closed the first account.
  setCa({ accounts: { "kid-one": HMAC_TWO } });
  const replaced = await run({ eabKid: "kid-one", eabHmacKey: HMAC_TWO });
  assert.equal(replaced.renewed, true, replaced.stderrExcerpt);
  assert.equal(requests("register").length, 2);
});

test("a CA that does not answer is not reported as a refused key", { timeout: TEST_BUDGET }, async (t) => {
  const { run } = fixture(t, { ca: { unreachable: true } });

  const result = await run(ONE);
  assert.equal(result.exitCode, 1);
  assert.equal(result.accountFailure, undefined);
  assert.match(result.stderrExcerpt, /Error registering account/);
});

test("an account already registered in the shared acme.sh home stays in use", { timeout: TEST_BUDGET }, async (t) => {
  const { home, requests, run } = fixture(t);
  // As left by acme.sh 3.1.4 or later, or by acme.sh --register-account.
  const shared = path.join(home, "ca", "ca.example.test", "acme", "directory");
  const accountKey = "existing account key";
  const settings =
    `CA_EAB_KEY_ID='kid-one'\nCA_EAB_HMAC_KEY='${HMAC_ONE}'\nACCOUNT_URL='${CA_ENDPOINT}/account/existing'\n` +
    `CA_KEY_HASH='${crypto.createHash("sha256").update(accountKey).digest("base64")}'\n`;
  fs.mkdirSync(shared, { recursive: true });
  fs.writeFileSync(path.join(shared, "account.key"), accountKey);
  fs.writeFileSync(path.join(shared, "ca.conf"), settings);

  assert.equal((await run(ONE)).renewed, true);
  assert.equal((await run(TWO)).renewed, true);

  assert.deepEqual(requests("register").map((entry) => entry.kid), ["kid-two"]);
  assert.deepEqual(requests("order").map((entry) => entry.account), [`${CA_ENDPOINT}/account/existing`, `${CA_ENDPOINT}/account/kid-two`]);
  assert.equal(fs.readFileSync(path.join(shared, "ca.conf"), "utf8"), settings);
});

test("an account without EAB keeps the acme.sh arguments and folders", { timeout: TEST_BUDGET }, async (t) => {
  const { home, requests, run } = fixture(t, { ca: { eabRequired: false } });

  assert.equal((await run()).renewed, true);
  assert.equal((await run(ONE)).renewed, true);

  const [plain, bound] = requests("order");
  assert.deepEqual(plain.args, bound.args, "EAB must not change the arguments");
  assert.deepEqual(plain.env, { LE_CONFIG_HOME: home });
  assert.equal(fs.existsSync(path.join(home, "ca", "ca.example.test", "acme", "directory", "account.key")), true);
});

test("EAB accounts work when the state path has spaces", { timeout: TEST_BUDGET }, async (t) => {
  const { home, requests, run } = fixture(t, { folder: "state in Program Files" });

  const result = await run(ONE);
  assert.equal(result.renewed, true, result.stderrExcerpt);
  const [order] = requests("order");
  // acme.sh 3.1.2 and 3.1.3 use these paths without quotes.
  for (const value of Object.values(order.env)) assert.match(value, /^\.(?:\/[A-Za-z0-9./]+)?$/);
  assert.equal(fs.realpathSync(order.cwd), fs.realpathSync(home));
  assert.equal(fs.existsSync(path.join(home, order.env.CA_CONF)), true);
});

test("the stored EAB values are private and keep the settings acme.sh added", { timeout: TEST_BUDGET }, async (t) => {
  const { home, run } = fixture(t);
  const { CA_HOME: folder, CA_CONF: file } = prepareAccount({ home, caEndpoint: CA_ENDPOINT, ...ONE });
  // As left by a run that was killed before the file had its final name.
  fs.renameSync(file, `${file}.tmp`);
  assert.equal((await run(ONE)).renewed, true);

  const settings = fs.readFileSync(file, "utf8");
  assert.match(settings, new RegExp(`^CA_EAB_KEY_ID='kid-one'\nCA_EAB_HMAC_KEY='${HMAC_ONE}'\nACCOUNT_URL='.+'\nCA_KEY_HASH='.+'\n$`));
  assert.equal(path.basename(folder).includes("kid-one"), false);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    assert.equal(fs.statSync(folder).mode & 0o777, 0o700);
  }
  assert.deepEqual(fs.readdirSync(folder).filter((name) => name.endsWith(".tmp")), []);
});

test("credentials acme.sh cannot store are refused before it starts, without showing them", { timeout: TEST_BUDGET }, async (t) => {
  const { home, requests, run } = fixture(t);
  for (const credentials of [
    { eabKid: "kid'one", eabHmacKey: HMAC_ONE },
    { eabKid: 'kid"one', eabHmacKey: HMAC_ONE },
    { eabKid: "kid\\one", eabHmacKey: HMAC_ONE },
    { eabKid: "kid\none", eabHmacKey: HMAC_ONE },
    { eabKid: "kid$(id)", eabHmacKey: HMAC_ONE },
    { eabKid: "kid-one", eabHmacKey: `${HMAC_ONE}\n` },
    { eabKid: "kid-one", eabHmacKey: `${HMAC_ONE.slice(0, 20)}'${HMAC_ONE.slice(20)}` },
    { eabKid: "kid-one", eabHmacKey: `${HMAC_ONE} ` },
    { eabKid: "kid-one", eabHmacKey: "abcde" },
  ]) {
    const refused = await run(credentials);
    assert.equal(refused.renewed, false);
    assert.equal(refused.exitCode, null);
    assert.equal(refused.clientStarted, false);
    assert.equal(refused.noOrderPlaced, true);
    assert.equal(refused.accountFailure.code, "ACME_EAB_CREDENTIALS_INVALID");
    assert.equal(JSON.stringify(refused).includes(HMAC_ONE.slice(0, 20)), false);
  }
  assert.deepEqual(requests("register"), []);
  assert.equal(fs.existsSync(path.join(home, "accounts")), false);
});

test("client output that shows the HMAC key is hidden, whatever its encoding", { timeout: TEST_BUDGET }, async (t) => {
  const { run, setCa } = fixture(t);
  const bytes = Buffer.from(HMAC_WRONG, "base64url");
  for (const shown of [HMAC_WRONG, bytes.toString("base64"), bytes.toString("hex"), bytes.toString("hex").toUpperCase()]) {
    setCa({ showSecret: `key_hex='${shown}'` });
    const refused = await run({ eabKid: "kid-one", eabHmacKey: HMAC_WRONG });
    assert.equal(refused.renewed, false);
    assert.equal(refused.stdoutExcerpt, "[redacted]");
    assert.equal(refused.accountFailure.code, "ACME_ACCOUNT_REGISTRATION_FAILED");
    assert.equal(JSON.stringify(refused).includes(shown), false);
  }
});

test("a malformed HMAC key never reaches an error message for Certbot either", async () => {
  const adapter = createAcmeAdapter({ kind: "certbot", commandProfile: { argv: ["certbot"] }, execFileImpl: () => assert.fail("must not start") });
  await assert.rejects(
    adapter.runRenewal({
      caEndpoint: CA_ENDPOINT,
      domains: ["www.example.test"],
      csrPath: "/state/request.csr",
      outCertPath: "/state/leaf.pem",
      stateDir: "/state",
      checkCaEndpoint: () => ({ allowed: true }),
      eabKid: "kid-one",
      eabHmacKey: `${HMAC_ONE}\n`,
    }),
    (error) => /eabHmacKey/.test(error.message) && !error.message.includes(HMAC_ONE),
  );
});

test("the issuer reports the code, and whether acme.sh ran, in its evidence", { timeout: TEST_BUDGET }, async (t) => {
  const { commandProfile, stateDir } = fixture(t);
  const submit = (eabCredentials) =>
    createAcmeIssuer({
      acmeKind: "acme.sh",
      argv: commandProfile.argv,
      caEndpoint: CA_ENDPOINT,
      eabCredentials,
      stateDir,
      scratchDir: path.join(stateDir, "keys"),
      jobId: "job-1",
      checkCaEndpoint: () => ({ allowed: true }),
    }).submit({ csrPem: "public request", domains: ["www.example.test"] });
  const facts = ({ evidence }) => Object.fromEntries(evidence[0].metadata.map(({ name, value }) => [name, value]));

  const refused = await submit({ eabKid: "kid-one", eabHmacKey: HMAC_WRONG });
  assert.equal(refused.outcome, "failed");
  assert.match(refused.detail, /^ACME_ACCOUNT_REGISTRATION_FAILED: /);
  assert.equal(facts(refused).code, "ACME_ACCOUNT_REGISTRATION_FAILED");
  assert.equal(facts(refused).step, "acme");
  assert.equal(facts(refused).exitCode, 1);
  assert.equal(refused.noOrderPlaced, true);

  const invalid = await submit({ eabKid: "kid'one", eabHmacKey: HMAC_ONE });
  assert.equal(invalid.outcome, "failed");
  assert.match(invalid.detail, /^ACME_EAB_CREDENTIALS_INVALID: /);
  assert.equal(invalid.noOrderPlaced, true);
  assert.deepEqual(facts(invalid), { step: "acme", clientStarted: false, code: "ACME_EAB_CREDENTIALS_INVALID" });

  assert.equal(JSON.stringify([refused, invalid]).includes(HMAC_WRONG), false);
  assert.equal((await submit(ONE)).outcome, "issued");
});

test("the shared CA folder is the one acme.sh uses", () => {
  // Printed by the shell commands of _initpath() in acme.sh 3.1.2.
  for (const [caEndpoint, folder] of [
    [CA_ENDPOINT, "ca.example.test/acme/directory"],
    ["https://acme.example.test/v2/DV90", "acme.example.test/v2/DV90"],
    ["https://acme.example.test/directory/", "acme.example.test/directory"],
    ["https://acme.example.test//a//b", "acme.example.test/a/b"],
    ["https://acme.example.test", "acme.example.test"],
    ["https://[::1]:14000/dir", "[/dir"],
  ]) {
    assert.equal(path.resolve(sharedCaFolder("home", caEndpoint)), path.resolve("home/ca", folder), caEndpoint);
  }
});

test("the same CA and key written another way keep their account", (t) => {
  const { home } = fixture(t);
  const own = prepareAccount({ home, caEndpoint: CA_ENDPOINT, ...ONE });
  for (const caEndpoint of [`${CA_ENDPOINT}/`, `${CA_ENDPOINT}?action=renew`, CA_ENDPOINT.toUpperCase().replace("/ACME/DIRECTORY", "/acme/directory")]) {
    assert.deepEqual(prepareAccount({ home, caEndpoint, ...ONE }), own, caEndpoint);
  }
  const padded = Buffer.from(HMAC_ONE, "base64url").toString("base64");
  assert.deepEqual(prepareAccount({ home, caEndpoint: CA_ENDPOINT, eabKid: "kid-one", eabHmacKey: padded }), own);

  const shared = path.join(home, "ca", "ca.example.test", "acme", "directory");
  fs.mkdirSync(shared, { recursive: true });
  fs.writeFileSync(path.join(shared, "account.key"), "existing account key");
  fs.writeFileSync(path.join(shared, "ca.conf"), `CA_EAB_KEY_ID='kid-one'\nCA_EAB_HMAC_KEY='${padded}'\nACCOUNT_URL='https://ca.example.test/account/1'\n`);
  // acme.sh 3.1.8 leaves the query string out of the folder name.
  assert.deepEqual(prepareAccount({ home, caEndpoint: `${CA_ENDPOINT}?action=renew`, ...ONE }), {});

  // An account registered with another key is not the configured one.
  assert.notDeepEqual(prepareAccount({ home, caEndpoint: CA_ENDPOINT, eabKid: "kid-one", eabHmacKey: HMAC_TWO }), {});

  // Without its key the shared account is unusable, so the agent keeps its own.
  fs.rmSync(path.join(shared, "account.key"));
  assert.deepEqual(prepareAccount({ home, caEndpoint: CA_ENDPOINT, ...ONE }), own);
});
