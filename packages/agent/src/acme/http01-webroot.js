"use strict";

/**
 * Selection and checks for ACME HTTP-01 through a local webroot (ADR-0020).
 *
 * A job names a webroot by reference. Only this host's configuration and policy
 * turn that name into a path, so a remote job can never choose where the agent
 * writes. Failures are returned as `{ ok: false, code, detail }`, plus a
 * `rejectionReason` when local policy refused the job. Only malformed local
 * configuration throws.
 */

const fs = require("node:fs");
const path = require("node:path");

const CHALLENGE_SUBDIRECTORY = ".well-known/acme-challenge";
const WEBROOT_REF_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
const WEBROOT_PATH_PATTERN = /^(?:\/[A-Za-z0-9_.@+:=-]+)+$/;
const HOSTNAME_PATTERN =
  /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const MAX_WEBROOTS = 64;
const MAX_CA_DETAIL_CHARS = 300;

// The packaged service hides these directories (PrivateTmp, ProtectHome).
const SANDBOX_HIDDEN_ROOTS = Object.freeze(["/tmp", "/var/tmp", "/home", "/root", "/run/user"]);

const HTTP01_CODES = Object.freeze({
  PLATFORM_UNSUPPORTED: "HTTP01_PLATFORM_UNSUPPORTED",
  CLIENT_UNSUPPORTED: "HTTP01_CLIENT_UNSUPPORTED",
  WILDCARD_UNSUPPORTED: "HTTP01_WILDCARD_UNSUPPORTED",
  DOMAIN_NOT_ALLOWED: "HTTP01_DOMAIN_NOT_ALLOWED",
  WEBROOT_NOT_ALLOWED: "HTTP01_WEBROOT_NOT_ALLOWED",
  WEBROOT_OVERLAP: "HTTP01_WEBROOT_OVERLAP",
  WEBROOT_MISSING: "HTTP01_WEBROOT_MISSING",
  WEBROOT_SYMLINK: "HTTP01_WEBROOT_SYMLINK",
  WEBROOT_WORLD_WRITABLE: "HTTP01_WEBROOT_WORLD_WRITABLE",
  WEBROOT_READ_ONLY: "HTTP01_WEBROOT_READ_ONLY",
  WEBROOT_NOT_WRITABLE: "HTTP01_WEBROOT_NOT_WRITABLE",
  STATE_LOCK_FAILED: "HTTP01_STATE_LOCK_FAILED",
  CLIENT_BUSY: "HTTP01_CLIENT_BUSY",
  PORT80_UNREACHABLE: "HTTP01_PORT80_UNREACHABLE",
  CHALLENGE_NOT_SERVED: "HTTP01_CHALLENGE_NOT_SERVED",
  DNS_LOOKUP_FAILED: "HTTP01_DNS_LOOKUP_FAILED",
  CAA_DENIED: "HTTP01_CAA_DENIED",
});

function failure(code, detail, rejectionReason) {
  return { ok: false, code, detail: `${code}: ${detail}`, ...(rejectionReason ? { rejectionReason } : {}) };
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function contains(root, candidate) {
  const relative = path.posix.relative(root, candidate);
  return relative === "" || (relative !== ".." && !relative.startsWith("../"));
}

function overlaps(left, right) {
  return contains(left, right) || contains(right, left);
}

/** Same dot-boundary rule as the DNS zone allowlist. */
function isDomainCovered(name, allowed) {
  return name === allowed || name.endsWith(`.${allowed}`);
}

function isWebrootPath(value) {
  return (
    typeof value === "string" &&
    value !== "/etc" &&
    WEBROOT_PATH_PATTERN.test(value) &&
    path.posix.normalize(value) === value
  );
}

/**
 * Validates the optional `acmeWebroots` block of the agent's config.json.
 *
 * @param {unknown} raw
 * @returns {Record<string, { path: string, domains: string[] }>|null}
 */
function validateAcmeWebroots(raw) {
  if (raw === undefined || raw === null) return null;
  const invalid = (detail) => new Error(`tokentimer-agent: acmeWebroots${detail}`);
  if (!isPlainObject(raw)) throw invalid(" in config.json must be an object of { path, domains } entries");
  const refs = Object.keys(raw);
  if (refs.length > MAX_WEBROOTS) throw invalid(` accepts at most ${MAX_WEBROOTS} entries`);

  // No prototype: a job-supplied name such as "constructor" must not resolve.
  const webroots = Object.create(null);
  for (const ref of refs) {
    const entry = raw[ref];
    if (!WEBROOT_REF_PATTERN.test(ref)) throw invalid(` has an invalid name: ${JSON.stringify(ref)}`);
    if (!isPlainObject(entry)) throw invalid(`.${ref} must be an object`);
    const unknown = Object.keys(entry).filter((key) => key !== "path" && key !== "domains");
    if (unknown.length > 0) throw invalid(`.${ref} has unknown field(s): ${unknown.join(", ")}`);
    if (!isWebrootPath(entry.path)) {
      throw invalid(
        `.${ref}.path must name an absolute site directory without "..", spaces, a trailing slash or special characters`,
      );
    }
    if (!Array.isArray(entry.domains) || entry.domains.length === 0) {
      throw invalid(`.${ref}.domains must list the names this webroot serves`);
    }
    const domains = entry.domains.map((domain) => {
      const name = typeof domain === "string" ? domain.toLowerCase() : "";
      if (!HOSTNAME_PATTERN.test(name)) {
        throw invalid(`.${ref}.domains has an invalid name: ${JSON.stringify(domain)} (subdomains are covered without a wildcard)`);
      }
      return name;
    });
    webroots[ref] = Object.freeze({ path: entry.path, domains: Object.freeze(domains) });
  }
  return Object.freeze(webroots);
}

/**
 * Decides whether this host allows an HTTP-01 job, without touching the disk.
 *
 * @param {object} request
 * @param {string} request.webrootRef name carried by the job
 * @param {string[]} request.domains every name the certificate will contain
 * @param {string} request.acmeKind
 * @param {ReturnType<typeof validateAcmeWebroots>} request.acmeWebroots
 * @param {string[]} request.allowedWebroots names allowed by local policy
 * @param {string[]} [request.protectedPaths] state, key and deploy directories
 * @param {string} [request.platform]
 * @returns {{ ok: true, webroot: { ref: string, webrootPath: string, challengeDir: string } }
 *   | ReturnType<typeof failure>}
 */
function authorizeHttp01({
  webrootRef,
  domains,
  acmeKind,
  acmeWebroots,
  allowedWebroots,
  protectedPaths = [],
  platform = process.platform,
}) {
  if (platform !== "linux") {
    return failure(HTTP01_CODES.PLATFORM_UNSUPPORTED, "HTTP-01 webroot issuance requires a Linux agent");
  }
  if (acmeKind !== "certbot") {
    return failure(HTTP01_CODES.CLIENT_UNSUPPORTED, "HTTP-01 webroot issuance requires Certbot");
  }
  const names = Array.isArray(domains) ? domains.map((domain) => String(domain).toLowerCase()) : [];
  const wildcard = names.find((name) => name.includes("*"));
  if (wildcard) {
    return failure(
      HTTP01_CODES.WILDCARD_UNSUPPORTED,
      `HTTP-01 cannot validate ${wildcard}. Use DNS-01 for wildcard certificates`,
    );
  }

  const entry = typeof webrootRef === "string" ? acmeWebroots?.[webrootRef] : undefined;
  if (!entry || !Array.isArray(allowedWebroots) || !allowedWebroots.includes(webrootRef)) {
    return failure(
      HTTP01_CODES.WEBROOT_NOT_ALLOWED,
      `webroot ${JSON.stringify(webrootRef)} must be defined in acmeWebroots and listed in policy.allowedWebroots on this agent`,
      "path_not_allowlisted",
    );
  }
  const refused = names.find(
    (name) => !HOSTNAME_PATTERN.test(name) || !entry.domains.some((allowed) => isDomainCovered(name, allowed)),
  );
  if (names.length === 0 || refused !== undefined) {
    return failure(
      HTTP01_CODES.DOMAIN_NOT_ALLOWED,
      `${refused === undefined ? "an empty name list" : JSON.stringify(refused)} is not covered by acmeWebroots.${webrootRef}.domains on this agent`,
      "target_out_of_scope",
    );
  }
  const overlap = findOverlap(entry.path, protectedPaths);
  if (overlap) return overlap;
  return {
    ok: true,
    webroot: Object.freeze({
      ref: webrootRef,
      webrootPath: entry.path,
      challengeDir: path.posix.join(entry.path, CHALLENGE_SUBDIRECTORY),
    }),
  };
}

function findOverlap(webrootPath, protectedPaths) {
  const conflict = protectedPaths.find((candidate) => overlaps(webrootPath, candidate));
  return conflict === undefined
    ? null
    : failure(
        HTTP01_CODES.WEBROOT_OVERLAP,
        `webroot ${webrootPath} overlaps ${conflict}, which can hold private keys. Use separate directories`,
        "path_not_allowlisted",
      );
}

function resolveExisting(candidate) {
  try {
    return fs.realpathSync(candidate);
  } catch (_err) {
    return candidate;
  }
}

/**
 * Checks the real directories immediately before Certbot runs.
 *
 * @param {{ webrootPath: string, challengeDir: string }} webroot
 * @param {{ protectedPaths?: string[], access?: typeof fs.accessSync }} [options]
 *   `access` is a test seam for a read-only service sandbox
 * @returns {{ ok: true } | ReturnType<typeof failure>}
 */
function inspectWebroot({ webrootPath, challengeDir }, { protectedPaths = [], access = fs.accessSync } = {}) {
  const hidden = SANDBOX_HIDDEN_ROOTS.find((root) => contains(root, webrootPath));
  const hiddenHint = hidden ? `. The packaged service cannot see ${hidden}` : "";
  let realPath;
  try {
    realPath = fs.realpathSync(challengeDir);
  } catch (err) {
    if (err.code === "EACCES") {
      return failure(HTTP01_CODES.WEBROOT_NOT_WRITABLE, `the agent user cannot reach ${challengeDir}${hiddenHint}`);
    }
    return failure(
      HTTP01_CODES.WEBROOT_MISSING,
      `${challengeDir} is not available (${err.code}). Create it before starting the agent${hiddenHint}`,
    );
  }
  if (realPath !== challengeDir) {
    return failure(
      HTTP01_CODES.WEBROOT_SYMLINK,
      `${challengeDir} goes through a symbolic link to ${realPath}. Configure the real webroot path`,
    );
  }

  for (const directory of [webrootPath, path.posix.dirname(challengeDir), challengeDir]) {
    const stat = fs.lstatSync(directory);
    if (!stat.isDirectory()) {
      return failure(HTTP01_CODES.WEBROOT_MISSING, `${directory} is not a directory`);
    }
    if ((stat.mode & 0o002) !== 0) {
      return failure(
        HTTP01_CODES.WEBROOT_WORLD_WRITABLE,
        `${directory} is writable by every local user. Remove that permission`,
      );
    }
  }
  const overlap = findOverlap(webrootPath, protectedPaths.map(resolveExisting));
  if (overlap) return overlap;

  try {
    access(challengeDir, fs.constants.R_OK | fs.constants.W_OK | fs.constants.X_OK);
  } catch (err) {
    return err.code === "EROFS"
      ? failure(
          HTTP01_CODES.WEBROOT_READ_ONLY,
          `${challengeDir} is read-only for the agent. Restart the agent if the directory was recreated. Otherwise run the installer again with all its earlier options, every --write-path included, and --acme-webroot ${webrootPath}`,
        )
      : failure(
          HTTP01_CODES.WEBROOT_NOT_WRITABLE,
          `the agent user cannot write to ${challengeDir}. Give it ownership of that directory only`,
        );
  }
  return { ok: true };
}

/** Certbot arguments that replace the DNS-01 hook arguments. */
function buildCertbotWebrootArgs({ webrootPath }) {
  return ["--preferred-challenges", "http", "--webroot", "--webroot-path", webrootPath];
}

const CA_PROBLEMS = Object.freeze({
  connection: {
    code: HTTP01_CODES.PORT80_UNREACHABLE,
    hint: "The CA could not connect. Allow inbound TCP port 80 to the web server for every requested name",
  },
  unauthorized: {
    code: HTTP01_CODES.CHALLENGE_NOT_SERVED,
    hint: "The CA received another response. Check the webroot, directory permissions, rewrites, login pages and other backends",
  },
  dns: {
    code: HTTP01_CODES.DNS_LOOKUP_FAILED,
    hint: "The name does not resolve for the CA. Fix its public A or AAAA record",
  },
  caa: {
    code: HTTP01_CODES.CAA_DENIED,
    hint: "A CAA record forbids this CA. Update the CAA record or choose another CA",
  },
});

function printable(value) {
  return Array.from(value, (character) => (character < " " || character === "\u007f" ? " " : character))
    .join("")
    .trim()
    .slice(0, MAX_CA_DETAIL_CHARS);
}

/**
 * Explains a failed Certbot HTTP-01 run. Certbot prints the CA's reason on
 * stdout and only a generic sentence on stderr, so both are needed.
 *
 * @param {{ stdout?: string, stderr?: string }} output
 * @returns {ReturnType<typeof failure>|null} null when the failure is unrelated
 *   to HTTP-01 validation and the generic ACME error should be reported
 */
function classifyCertbotHttp01Failure({ stdout = "", stderr = "" }) {
  if (/Another instance of Certbot is already running/.test(`${stdout}\n${stderr}`)) {
    return failure(HTTP01_CODES.CLIENT_BUSY, "another Certbot run uses this agent's state directory. Retry later");
  }
  const reported = /^ *(?:Domain|Identifier): *(\S+)\n *Type: *(\S+)\n *Detail: *(.*)$/m.exec(stdout.replace(/\r\n/g, "\n"));
  const problem = reported && Object.hasOwn(CA_PROBLEMS, reported[2]) ? CA_PROBLEMS[reported[2]] : null;
  if (!problem) return null;
  return failure(problem.code, `${printable(reported[1])}: ${problem.hint}. CA response: ${printable(reported[3])}`);
}

module.exports = {
  HTTP01_CODES,
  WEBROOT_REF_PATTERN,
  isWebrootPath,
  validateAcmeWebroots,
  authorizeHttp01,
  inspectWebroot,
  buildCertbotWebrootArgs,
  classifyCertbotHttp01Failure,
};
