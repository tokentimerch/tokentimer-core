"use strict";

/**
 * External Account Binding (EAB) accounts for acme.sh.
 *
 * acme.sh 3.1.2 and 3.1.3 ignore --eab-kid and --eab-hmac-key with --signcsr,
 * so a CA that requires EAB refuses the account. When acme.sh registers an
 * account it also reads both values from its CA settings file, ca.conf. The
 * agent writes them there: this works with every version, and the HMAC key
 * stays out of the command line.
 *
 * acme.sh keeps a single account per CA. Each CA endpoint and EAB key therefore
 * gets a folder of its own, selected with CA_HOME and CA_CONF: new credentials
 * register a new account. The rest of the acme.sh home (account.conf, DNS hook,
 * domain folders) stays shared.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const ACCOUNT_CODES = Object.freeze({
  CREDENTIALS_INVALID: "ACME_EAB_CREDENTIALS_INVALID",
  REGISTRATION_FAILED: "ACME_ACCOUNT_REGISTRATION_FAILED",
});

const MAX_CA_DETAIL_CHARS = 300;

/** Characters with a meaning in ca.conf (a shell file) or in JSON. */
const UNSAFE_KEY_ID_PATTERN = /[^!-~]|["'\\$&;<>`|]/;
const HMAC_KEY_PATTERN = /^[A-Za-z0-9+/_-]+={0,2}$/;

function failure(code, detail) {
  return { code, detail: `${code}: ${detail}` };
}

/** @returns {{ code: string, detail: string }|null} never quotes a value */
function findCredentialProblem({ eabKid, eabHmacKey }) {
  if (UNSAFE_KEY_ID_PATTERN.test(eabKid)) {
    return failure(
      ACCOUNT_CODES.CREDENTIALS_INVALID,
      "eabKid contains a character that acme.sh cannot store. Copy the key ID again from your CA",
    );
  }
  if (!HMAC_KEY_PATTERN.test(eabHmacKey) || eabHmacKey.replace(/=+$/, "").length % 4 === 1) {
    return failure(
      ACCOUNT_CODES.CREDENTIALS_INVALID,
      "eabHmacKey is not valid base64url. Copy the HMAC key again from your CA",
    );
  }
  return null;
}

/**
 * Folder where acme.sh itself keeps the account of a CA. It cuts the URL as
 * text and drops the port, so URL parsing would give another result.
 */
function sharedCaFolder(home, caEndpoint) {
  const [, host = "", ...rest] = caEndpoint
    .slice(caEndpoint.indexOf(":") + 1)
    .replace(/\/+/g, "/")
    .split("/");
  return path.join(home, "ca", host.split(":")[0], ...rest);
}

/** One value for a key written in base64 or base64url, with or without padding. */
function keyBytes(eabHmacKey) {
  return Buffer.from(eabHmacKey, "base64url").toString("hex");
}

function readSetting(settings, name) {
  return new RegExp(`^${name}=(['"]?)(.*)\\1\\r?$`, "m").exec(settings)?.[2] ?? "";
}

/**
 * An account that already works must stay in use: a CA may accept an EAB key
 * only once. acme.sh 3.1.4 and later, and a manual --register-account, leave it
 * in the shared folder.
 */
function isRegisteredInSharedHome(home, caEndpoint, { eabKid, eabHmacKey }) {
  // acme.sh 3.1.8 leaves a query string out of the folder name.
  return [caEndpoint, caEndpoint.split("?")[0]].some((url) => {
    const folder = sharedCaFolder(home, url);
    try {
      const settings = fs.readFileSync(path.join(folder, "ca.conf"), "utf8");
      fs.accessSync(path.join(folder, "account.key"), fs.constants.R_OK);
      return (
        readSetting(settings, "CA_EAB_KEY_ID") === eabKid &&
        keyBytes(readSetting(settings, "CA_EAB_HMAC_KEY")) === keyBytes(eabHmacKey) &&
        readSetting(settings, "ACCOUNT_URL") !== ""
      );
    } catch {
      // Missing, or registered by another user such as root: unusable here.
      return false;
    }
  });
}

/** Sets both values and keeps every line acme.sh added, such as the account URL. */
function storeCredentials(file, { eabKid, eabHmacKey }) {
  const current = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "";
  const kept = current
    .split(/\r?\n/)
    .filter((line) => line !== "" && !/^CA_EAB_(?:KEY_ID|HMAC_KEY)=/.test(line));
  const next = [`CA_EAB_KEY_ID='${eabKid}'`, `CA_EAB_HMAC_KEY='${eabHmacKey}'`, ...kept, ""].join("\n");
  if (next === current) return;

  // The agent runs one job at a time. With a fixed name, the next run replaces
  // what a killed one left behind.
  const temporary = `${file}.tmp`;
  // On Windows the file inherits the restricted ACL of the state directory.
  fs.writeFileSync(temporary, next, { mode: 0o600 });
  fs.renameSync(temporary, file);
}

/**
 * Makes the EAB account available to acme.sh, which registers it only when
 * ca.conf records no account yet.
 *
 * @param {{ home: string, caEndpoint: string, eabKid: string, eabHmacKey: string }} account
 * @returns {{ CA_HOME?: string, CA_CONF?: string }} environment for acme.sh
 */
function prepareAccount({ home, caEndpoint, eabKid, eabHmacKey }) {
  if (isRegisteredInSharedHome(home, caEndpoint, { eabKid, eabHmacKey })) return {};
  // A query string can select an order at the CA, never another account.
  const { origin, pathname } = new URL(caEndpoint);
  const endpoint = origin + pathname.replace(/\/+$/, "");
  const account = [endpoint, eabKid, keyBytes(eabHmacKey)].join("\n");
  const id = crypto.createHash("sha256").update(account).digest("hex").slice(0, 32);
  const folder = path.join(home, "accounts", id);
  const settingsFile = path.join(folder, "ca.conf");
  fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  storeCredentials(settingsFile, { eabKid, eabHmacKey });
  return { CA_HOME: folder, CA_CONF: settingsFile };
}

/** The HMAC key as a client can print it: as given, in base64, or in hexadecimal. */
function hmacKeyForms(eabHmacKey) {
  const bytes = Buffer.from(eabHmacKey, "base64url");
  const base64 = bytes.toString("base64").replace(/=+$/, "");
  return [eabHmacKey, base64, bytes.toString("base64url"), bytes.toString("hex")].filter((form) => form !== "");
}

function readJsonString(text, name) {
  const match = new RegExp(`"${name}"\\s*:\\s*("(?:[^"\\\\]|\\\\.)*")`).exec(text);
  try {
    return match ? JSON.parse(match[1]) : "";
  } catch {
    return "";
  }
}

/**
 * Explains a run in which the CA refused to register the account.
 *
 * @param {string} output complete stdout and stderr of acme.sh
 * @param {(text: string) => string} redact hides a text that shows a secret
 * @returns {{ code: string, detail: string }|null} null for any other failure,
 *   such as a CA that did not answer
 */
function explainRegistrationFailure(output, redact) {
  const reported = /(?:Account registration error|Error registering account): ?([^]*)/.exec(output)?.[1] ?? "";
  // Only the CA's own problem document is quoted, never the rest of the output.
  const type = readJsonString(reported, "type").replace(/^urn:ietf:params:acme:error:/, "");
  const reason = [readJsonString(reported, "detail"), type && `(${type})`].filter(Boolean).join(" ");
  if (!reason) return null;
  return failure(
    ACCOUNT_CODES.REGISTRATION_FAILED,
    "the CA refused to register the ACME account. Check the key ID and the HMAC key in the local " +
      `credentials file. CA response: ${redact(reason).replace(/\p{Cc}+/gu, " ").slice(0, MAX_CA_DETAIL_CHARS)}`,
  );
}

module.exports = {
  ACCOUNT_CODES,
  findCredentialProblem,
  sharedCaFolder,
  prepareAccount,
  hmacKeyForms,
  explainRegistrationFailure,
};
