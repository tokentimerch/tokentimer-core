"use strict";

/**
 * ACME exec adapters.
 *
 * Renewal happens agent-side by shelling out to an
 * operator-installed ACME tool (certbot or acme.sh) rather than embedding an
 * ACME client library. This is a deliberate decision to avoid adding new
 * dependencies for now; the exec-adapter surface below is intentionally
 * small so an embedded client could replace it later without changing the
 * dispatch layer's contract.
 *
 * Trust and policy model:
 *   - All exec goes through the agent-local policy command allowlist. The
 *     dispatch layer resolves a command profile *name* to concrete argv via
 *     the policy engine (policy.checkCommandRef) and hands this module the
 *     resulting `{ argv: string[] }` profile. This module never receives a
 *     profile name and never consults policy config itself.
 *   - CA endpoints must be checked against the policy caEndpoints allowlist
 *     BY THE CALLER before dispatch. runRenewal additionally requires a
 *     `checkCaEndpoint` callback and re-checks the endpoint as defense in
 *     depth; a `{ allowed: false, rejectionReason, detail }` rejection from
 *     that callback is returned unchanged so dispatch reports it uniformly
 *     with every other policy rejection shape.
 *   - Commands are exec'd via child_process.execFile WITHOUT a shell. This
 *     module never builds shell strings, and it re-validates every argv
 *     element (profile, mapped arguments, typed options) against the same
 *     shell-metacharacter pattern the policy module uses, as defense in
 *     depth against a misconfigured profile or malicious job input.
 *   - There is NO generic `extraArgs` passthrough. Callers may only pass
 *     the typed options documented below; unknown keys are rejected.
 *
 * Zero-custody-preserving design (D5 / ADR-0001):
 *   - No private key is ever passed to, read by, or produced by this
 *     module. Renewal is CSR-based: the keys module generates the keypair
 *     and CSR on the host; this module only points the ACME tool at the CSR
 *     file. certbot's `--csr` mode (and acme.sh's `--signcsr`) sign an
 *     externally supplied CSR and therefore never need the private key.
 *   - DNS credentials never appear in argv or the subprocess environment:
 *     the adapter wires certbot/acme.sh to `certops-dns-hook` (and the
 *     acme.sh `dns_certops` dnsapi hook name). The hook loads credentials
 *     from agent-local 0600 files referenced only by path in config.json.
 *   - The External Account Binding (EAB) HMAC key is a command argument for
 *     certbot, which other local users can read while it runs. acme.sh gets it
 *     through its CA settings file instead (see ./acme-sh-account). It is
 *     redacted from argvUsed, and output that shows it is hidden, so both are
 *     safe to include in evidence.
 *
 * Adapter argv contract (documented here as the source of truth; the exact
 * flags may be tuned when real-world testing against live CAs happens, but
 * any change must update this table and the sibling tests):
 *
 *   certbot  : profile.argv ++ [
 *                "certonly", "--non-interactive",
 *                "--preferred-challenges", "dns",
 *                "--manual",
 *                "--manual-auth-hook", "<hookPath> present",
 *                "--manual-cleanup-hook", "<hookPath> cleanup",
 *                // on win32: "\"<nodeExecPath>\" \"<hookPath>\" present" /
 *                // "...cleanup" instead -- certbot invokes the hook string
 *                // through a shell (subprocess shell=True), and a bare
 *                // ".js" path has no useful Windows file association (it
 *                // is not Node); the node executable must be named
 *                // explicitly. See buildDnsHookCommand.
 *                "--csr", csrPath,
 *                "--server", caEndpoint,
 *                "--account", certbotAccountId       (optional),
 *                "-d", domain      (repeated per domain, in input order),
 *                "--cert-path", outCertPath,
 *                "--chain-path", "<outCertPath sibling>.chain.pem",
 *                "--fullchain-path", "<outCertPath sibling>.fullchain.pem",
 *                "--config-dir", "<stateDir>/acme/certbot/config",
 *                "--work-dir",   "<stateDir>/acme/certbot/work",
 *                "--logs-dir",   "<stateDir>/acme/certbot/logs",
 *                "--preferred-chain", preferredChain   (optional),
 *                "--eab-kid", eabKid                   (optional, with hmac),
 *                "--eab-hmac-key", eabHmacKey           (optional, with kid),
 *                // never --dry-run: certbot rejects --dry-run with --csr,
 *                // which this adapter always uses; runRenewal rejects
 *                // dryRun:true for kind === "certbot" before this point.
 *              ]
 *
 *   acme.sh  : profile.argv ++ [
 *                "--home", "<stateDir>/acme/acme.sh",
 *                "--config-home", "<stateDir>/acme/acme.sh",
 *                "--signcsr",
 *                "--csr", csrPath,
 *                "--server", caEndpoint,
 *                "-d", domain      (repeated per domain, in input order),
 *                "--dns", "dns_certops",  // hook NAME (dnsapi/dns_certops.sh)
 *                "--dnssleep", "0",  // our hook already polls authoritative
 *                                    // propagation (waitForTxtPresent)
 *                                    // before returning 0; without this,
 *                                    // acme.sh's own generic public-DNS
 *                                    // recheck queries the *system*
 *                                    // resolver for the TXT record, which
 *                                    // never succeeds for an internal/
 *                                    // test-only zone (no public
 *                                    // delegation) and hangs for minutes
 *                                    // retrying before giving up.
 *                "--cert-file", outCertPath,
 *                "--ca-file", "<outCertPath sibling>.chain.pem",
 *                "--fullchain-file", "<outCertPath sibling>.fullchain.pem",
 *                "--preferred-chain", preferredChain   (optional),
 *                "--test"          (only when dryRun),
 *              ]
 *              EAB changes no argument: acme.sh 3.1.2 and 3.1.3 ignore
 *              --eab-kid and --eab-hmac-key with --signcsr. CA_HOME and CA_CONF
 *              select the account folder "<acme.sh home>/accounts/<id>".
 *
 * Domain vs TXT record name (DNS-01):
 *   - `-d` domains passed to certbot/acme.sh are BASE domains (FQDNs from
 *     the job), never the `_acme-challenge.` TXT name.
 *   - acme.sh calls dns_certops_add/rm with the COMPLETE TXT name
 *     (`_acme-challenge.<base>`); dns_certops.sh strips that prefix before
 *     exporting ACME_DOMAIN so certops-dns-hook (which prepends
 *     `_acme-challenge.`) does not double-prefix.
 *
 * Account-key reuse: achieved by the stable stateDir paths above (certbot
 * config-dir / acme.sh --home). No separate CLI flag is required for
 * CSR-based issuance; both tools persist the ACME account under those dirs and
 * register it only once.
 *
 * This module is self-contained: it accepts plain data as function
 * parameters and does not import sibling agent modules (policy, config,
 * keys, etc.). Wiring profile resolution + policy checks + this adapter
 * together is the dispatch layer's job. Callers pass `stateDir` from
 * `resolveConfigDir()` / `TOKENTIMER_AGENT_CONFIG_DIR` (the agent state
 * directory; see COORDINATION-ACME-ADAPTER.md).
 */

const childProcess = require("node:child_process");
const path = require("node:path");
const { buildMinimalSubprocessEnv } = require("../exec-env");
const {
  explainRegistrationFailure,
  findCredentialProblem,
  hmacKeyForms,
  prepareAccount,
} = require("./acme-sh-account");
const { classifyCertbotHttp01Failure } = require("./http01-webroot");
const { provesNoOrder } = require("./order-proof");

/**
 * Mirrors the policy module's SHELL_METACHARACTER_PATTERN (duplicated, not
 * imported, to keep this module self-contained): ; | & $ ` > < CR LF.
 * Commands run without a shell, so this is defense in depth against
 * misconfigured profiles / hostile job input, not a shell-injection vector
 * by itself. Spaces are intentionally allowed so certbot can receive a
 * single `--manual-auth-hook` argument of the form "<hook> present".
 */
const SHELL_METACHARACTER_PATTERN = /[;|&$`><\r\n]/;

/** Default exec timeout: ACME issuance can legitimately be slow (DNS-01
 * propagation waits, CA retries), so default generously to 10 minutes. */
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;

/** Hard cap on stdout/stderr excerpt length carried into results/evidence. */
const OUTPUT_EXCERPT_MAX_CHARS = 1024;

/** Marker whose presence anywhere in an output excerpt causes the whole
 * excerpt to be replaced, never partially scrubbed: a tool that echoes key
 * material is a config problem and its output must not leak into evidence. */
const PRIVATE_KEY_MARKER = "PRIVATE KEY";
const REDACTED_EXCERPT_PLACEHOLDER = "[redacted]";

const SUPPORTED_ADAPTER_KINDS = Object.freeze(["certbot", "acme.sh"]);

/**
 * acme.sh `--dns` hook name: basename of `dns_certops.sh` without `.sh`.
 * acme.sh sources `$LE_WORKING_DIR/dnsapi/dns_certops.sh` and calls
 * `dns_certops_add` / `dns_certops_rm`. Never an absolute path.
 */
const ACME_SH_DNS_HOOK_NAME = "dns_certops";

/** Allowlisted keys for runRenewal options (strict; unknown keys throw). */
const RUN_RENEWAL_ALLOWED_KEYS = Object.freeze([
  "caEndpoint",
  "domains",
  "csrPath",
  "outCertPath",
  "checkCaEndpoint",
  "dryRun",
  "stateDir",
  "preferredChain",
  "eabKid",
  "eabHmacKey",
  "certbotAccountId",
  "challengeArgs",
  "onClientStart",
]);

/**
 * Absolute path to the certops-dns-hook executable shipped with this package.
 * @returns {string}
 */
function defaultDnsHookPath() {
  return path.resolve(__dirname, "..", "..", "bin", "certops-dns-hook.js");
}

/**
 * Absolute path to the shipped acme.sh dnsapi wrapper script (source file
 * that install-agent.sh symlinks into `<stateDir>/acme/acme.sh/dnsapi/`).
 * @returns {string}
 */
function defaultAcmeDnsApiPath() {
  return path.resolve(__dirname, "..", "..", "bin", "dns_certops.sh");
}

/**
 * Builds the certbot `--manual-auth-hook`/`--manual-cleanup-hook` command
 * string for one hook mode ("present"/"cleanup").
 *
 * certbot runs this string through a shell (subprocess `shell=True`), which
 * on POSIX resolves a bare executable path via its shebang + execute bit.
 * Archives created on Windows may not preserve that bit, so explicitly use
 * the running Node executable on both platforms; do not mutate installed bytes.
 * On win32 that never works: `certops-dns-hook.js` has no meaningful
 * Windows file association as a "command" (a bare `.js` path is not
 * Node -- it is Windows Script Host at best, nothing at worst), so the
 * hook must name the Node executable explicitly. Both paths are quoted so
 * spaces in either (e.g. `Program Files`) survive the shell's own parsing.
 *
 * @param {string} dnsHookPath absolute path to certops-dns-hook.js
 * @param {"present"|"cleanup"} mode
 * @param {{ platform?: string, nodeExecPath?: string }} [options] test
 *   injection points; default to the running process's own values.
 * @returns {string}
 */
function buildDnsHookCommand(
  dnsHookPath,
  mode,
  { platform = process.platform, nodeExecPath = process.execPath } = {},
) {
  if (platform === "win32") {
    if (!["present", "cleanup"].includes(mode)) throw new TypeError("Invalid DNS hook mode");
    const systemRoot = process.env.SystemRoot;
    if (!systemRoot || !/^[A-Za-z]:\\[A-Za-z0-9_.-]+(?:\\[A-Za-z0-9_.-]+)*$/.test(systemRoot) || /(?:^|\\)\.{1,2}(?:\\|$)/.test(systemRoot)) {
      throw new Error("Unsupported SystemRoot for Certbot hook");
    }
    const powershell = path.win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const literal = (value) => `'${String(value).replace(/'/g, "''")}'`;
    const script = `& ${literal(nodeExecPath)} ${literal(dnsHookPath)} ${mode}`;
    return `${powershell} -NoProfile -NonInteractive -EncodedCommand ${Buffer.from(script, "utf16le").toString("base64")}`;
  }
  const quote = (value) => `'${value.replace(/'/g, `'"'"'`)}'`;
  // Certbot validates the first whitespace-delimited token without shell
  // parsing. Keep env unquoted, then quote the exact Node and hook paths.
  return `/usr/bin/env ${quote(nodeExecPath)} ${quote(dnsHookPath)} ${mode}`;
}

/**
 * Resolves ACME tool state subdirectories under the agent state/config dir.
 *
 * @param {string} stateDir agent state dir (`TOKENTIMER_AGENT_CONFIG_DIR` /
 *   `resolveConfigDir()` result)
 * @returns {{
 *   certbotConfigDir: string,
 *   certbotWorkDir: string,
 *   certbotLogsDir: string,
 *   acmeShHome: string,
 * }}
 */
function resolveAcmeStatePaths(stateDir) {
  const certbotRoot = path.join(stateDir, "acme", "certbot");
  return {
    certbotConfigDir: path.join(certbotRoot, "config"),
    certbotWorkDir: path.join(certbotRoot, "work"),
    certbotLogsDir: path.join(certbotRoot, "logs"),
    acmeShHome: path.join(stateDir, "acme", "acme.sh"),
  };
}

/**
 * @returns {string[]} adapter kinds accepted by createAcmeAdapter.
 */
function listSupportedAdapters() {
  return [...SUPPORTED_ADAPTER_KINDS];
}

/**
 * Derives the three certificate artifact paths an ACME run produces from the
 * caller's `outCertPath`.
 *
 * Both tools default their chain/fullchain destinations relative to their own
 * cwd, not to the leaf destination: certbot's `--csr` mode writes
 * ./chain.pem / ./fullchain.pem, which resolves against wherever the agent
 * process happens to run (e.g. a systemd-sandboxed read-only "/") and aborts
 * after the ACME order already succeeded. Pinning all three next to
 * `outCertPath` keeps every artifact inside the job-scoped directory the
 * caller controls, and lets the dispatch layer clean up staging without
 * re-deriving names.
 *
 * @param {string} outCertPath absolute path the leaf certificate is written to
 * @returns {{ leafPath: string, chainPath: string, fullchainPath: string }}
 *   frozen so a caller cannot repoint one artifact after the fact
 */
function resolveCertificateOutputPaths(outCertPath) {
  const outCertDir = path.dirname(outCertPath);
  const outCertBase = path.basename(outCertPath, ".pem");
  return Object.freeze({
    leafPath: outCertPath,
    chainPath: path.join(outCertDir, `${outCertBase}.chain.pem`),
    fullchainPath: path.join(outCertDir, `${outCertBase}.fullchain.pem`),
  });
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

/**
 * Throws if any element of `argv` is not a non-empty string or contains a
 * shell metacharacter. `label` names the offending input in the error so
 * misconfigurations fail loudly and legibly.
 *
 * @param {string} label
 * @param {unknown[]} argv
 * @returns {void}
 */
function assertSafeArgvElements(label, argv) {
  argv.forEach((element, index) => {
    if (!isNonEmptyString(element)) {
      throw new Error(
        `acme: ${label}[${index}] must be a non-empty string (got ${typeof element})`,
      );
    }
    if (SHELL_METACHARACTER_PATTERN.test(element)) {
      throw new Error(
        `acme: ${label}[${index}] contains a disallowed shell metacharacter: ${JSON.stringify(element)}`,
      );
    }
  });
}

/**
 * POSIX-or-Windows absolute path check without importing node:path
 * platform-specific behavior surprises: the agent primarily targets POSIX
 * hosts (plan framing) but tests run on Windows too, so accept either an
 * absolute POSIX path ("/...") or a Windows drive/UNC path.
 *
 * @param {string} candidate
 * @returns {boolean}
 */
function isAbsolutePathLike(candidate) {
  return (
    /^\//.test(candidate) ||
    /^[A-Za-z]:[\\/]/.test(candidate) ||
    /^\\\\/.test(candidate)
  );
}

/**
 * Bounds an output string to OUTPUT_EXCERPT_MAX_CHARS and redacts it
 * wholesale if it contains the PRIVATE KEY marker or one of `secrets`.
 * Redaction is checked on the FULL output (not just the excerpt window) so a
 * key echoed past the first 1024 chars still triggers redaction of what would
 * be kept.
 *
 * @param {unknown} output raw stdout/stderr (string or Buffer or undefined)
 * @param {string[]} [secrets] values that must not leave the host, in any case
 * @returns {string}
 */
function boundAndRedactExcerpt(output, secrets = []) {
  const text =
    typeof output === "string"
      ? output
      : Buffer.isBuffer(output)
        ? output.toString("utf8")
        : "";

  const shows = (secret) => text.toLowerCase().includes(secret.toLowerCase());
  if (text.includes(PRIVATE_KEY_MARKER) || secrets.some(shows)) {
    return REDACTED_EXCERPT_PLACEHOLDER;
  }

  return text.slice(0, OUTPUT_EXCERPT_MAX_CHARS);
}

/**
 * Replaces `--eab-hmac-key` values in argv so evidence never carries the
 * External Account Binding secret.
 *
 * @param {string[]} argv
 * @returns {string[]}
 */
function redactSensitiveArgv(argv) {
  const out = [...argv];
  for (let i = 0; i < out.length - 1; i += 1) {
    if (out[i] === "--eab-hmac-key") {
      out[i + 1] = REDACTED_EXCERPT_PLACEHOLDER;
    }
  }
  return out;
}

/**
 * Builds typed optional ACME CLI flags. certbot and acme.sh share the preferred
 * chain flag; only certbot takes EAB values as arguments.
 *
 * @param {{ preferredChain?: string, eabKid?: string, eabHmacKey?: string }} opts
 * @returns {string[]}
 */
function buildTypedOptionArgs({ preferredChain, eabKid, eabHmacKey }) {
  const args = [];
  if (preferredChain !== undefined) {
    args.push("--preferred-chain", preferredChain);
  }
  if (eabKid !== undefined) {
    args.push("--eab-kid", eabKid, "--eab-hmac-key", eabHmacKey);
  }
  return args;
}

/**
 * Builds the adapter-kind-specific argument tail (everything after the
 * allowlisted profile argv). See the module-level "Adapter argv contract"
 * table.
 *
 * @param {"certbot"|"acme.sh"} kind
 * @param {{
 *   caEndpoint: string,
 *   domains: string[],
 *   csrPath: string,
 *   outCertPath: string,
 *   dryRun: boolean,
 *   dnsHookPath: string,
 *   stateDir: string,
 *   preferredChain?: string,
 *   eabKid?: string,
 *   eabHmacKey?: string,
 *   certbotAccountId?: string,
 *   challengeArgs?: string[],
 *   hookPlatform?: string,
 *   hookNodeExecPath?: string,
 * }} inputs
 * @returns {string[]}
 */
function buildAdapterArgs(kind, {
  caEndpoint,
  domains,
  csrPath,
  outCertPath,
  dryRun,
  dnsHookPath,
  stateDir,
  preferredChain,
  eabKid,
  eabHmacKey,
  certbotAccountId,
  challengeArgs,
  hookPlatform,
  hookNodeExecPath,
}) {
  const domainFlags = domains.flatMap((domain) => ["-d", domain]);
  const typedArgs = buildTypedOptionArgs({
    preferredChain,
    ...(kind === "certbot" ? { eabKid, eabHmacKey } : {}),
  });
  const paths = resolveAcmeStatePaths(stateDir);
  const outputPaths = resolveCertificateOutputPaths(outCertPath);

  if (kind === "certbot") {
    // certbot runs the hook string via a shell-like invocation; keep the
    // mode ("present"/"cleanup") in the SAME argv element as the hook path
    // so it is not parsed as a separate certbot flag. Credentials are never
    // part of this string — only the hook binary path + mode (plus, on
    // win32, the node executable path -- see buildDnsHookCommand).
    const authHook = buildDnsHookCommand(dnsHookPath, "present", {
      platform: hookPlatform,
      nodeExecPath: hookNodeExecPath,
    });
    const cleanupHook = buildDnsHookCommand(dnsHookPath, "cleanup", {
      platform: hookPlatform,
      nodeExecPath: hookNodeExecPath,
    });
    // No --dry-run here: certbot rejects --dry-run combined with --csr, and
    // this adapter always issues via --csr. runRenewal rejects dryRun:true
    // for kind === "certbot" before this function is ever called.
    return [
      "certonly",
      "--non-interactive",
      ...(challengeArgs ?? [
        "--preferred-challenges",
        "dns",
        "--manual",
        "--manual-auth-hook",
        authHook,
        "--manual-cleanup-hook",
        cleanupHook,
      ]),
      "--csr",
      csrPath,
      "--server",
      caEndpoint,
      ...(certbotAccountId === undefined ? [] : ["--account", certbotAccountId]),
      ...domainFlags,
      "--cert-path",
      outputPaths.leafPath,
      "--chain-path",
      outputPaths.chainPath,
      "--fullchain-path",
      outputPaths.fullchainPath,
      "--config-dir",
      paths.certbotConfigDir,
      "--work-dir",
      paths.certbotWorkDir,
      "--logs-dir",
      paths.certbotLogsDir,
      ...typedArgs,
    ];
  }

  // kind === "acme.sh" — `--dns dns_certops` is the hook NAME (basename of
  // dns_certops.sh). acme.sh sources it from `$LE_WORKING_DIR/dnsapi/`
  // (set via --home to the agent-owned state subdirectory). CERTOPS_DNS_HOOK
  // in the child env points at the Node hook; no credentials travel via
  // argv or env.
  //
  // --force is mandatory here, not optional: acme.sh's --signcsr internally
  // calls the same issue() routine as a plain --renew, which persists its
  // own Le_NextRenewTime in the domain's conf directory and silently exits
  // 2 (RENEW_SKIP) on any invocation before that self-tracked time, even
  // though TokenTimer's control plane, not acme.sh, is the sole authority
  // on whether this renewal should run (per-CA cap, renewBeforeDays policy,
  // manual/forced renewal requests). Without --force, any renew job issued
  // ahead of acme.sh's own internal schedule (which will not agree with
  // TokenTimer's schedule in general, e.g. a manual off-cycle renewal)
  // fails with an unhelpful "exit code 2, no stderr" instead of running.
  // certbot's --csr mode has no equivalent stateful skip, so this is
  // acme.sh-specific.
  //
  // --dnssleep 0 is mandatory too, for a different reason: our own
  // dns_certops.sh -> certops-dns-hook already polls the authoritative
  // resolver chain (src/dns/propagate.js's waitForTxtPresent) and only
  // returns 0 to acme.sh once the TXT record is actually visible there.
  // Without --dnssleep, acme.sh follows that success with its OWN generic
  // propagation recheck against the system resolver
  // (_check_dns_entries/dns_check_txt), which cannot ever succeed for an
  // internal-only zone (no public delegation, e.g. a lab/test domain) and
  // retries for minutes before failing the whole run — even though the
  // record it is looking for was already confirmed present by the hook
  // that just ran. Passing 0 here does not skip verification; it skips
  // acme.sh's redundant, publicly-resolver-bound second check in favor of
  // the one our hook already did correctly.
  return [
    "--home",
    paths.acmeShHome,
    "--config-home",
    paths.acmeShHome,
    "--signcsr",
    "--csr",
    csrPath,
    "--server",
    caEndpoint,
    ...domainFlags,
    "--dns",
    ACME_SH_DNS_HOOK_NAME,
    "--dnssleep",
    "0",
    "--cert-file",
    outputPaths.leafPath,
    "--ca-file",
    outputPaths.chainPath,
    "--fullchain-file",
    outputPaths.fullchainPath,
    "--force",
    ...typedArgs,
    ...(dryRun ? ["--test"] : []),
  ];
}

/**
 * Promise wrapper around an execFile-shaped implementation, exec'ing
 * WITHOUT a shell, resolving with exit information instead of rejecting on
 * nonzero exit / timeout (those are operational outcomes, not programmer
 * errors).
 *
 * @param {Function} execFileImpl (file, args, options, callback) => void
 * @param {string[]} argv full argv; argv[0] is the file to execute
 * @param {number} timeoutMs
 * @param {Record<string, string>} env
 * @returns {Promise<{ exitCode: number|null, stdout: unknown, stderr: unknown, execError: Error|null }>}
 */
const { execWithoutShell } = require("./command");

/**
 * Creates an ACME exec adapter bound to one tool kind and one allowlisted
 * command profile.
 *
 * @param {object} options
 * @param {"certbot"|"acme.sh"} options.kind which tool the profile invokes.
 * @param {{ argv: string[] }} options.commandProfile the concrete argv the
 *   dispatch layer resolved from the agent-local policy command allowlist
 *   (policy.checkCommandRef). Never a shell string.
 * @param {Function} [options.execFileImpl] injection point for tests;
 *   defaults to node:child_process.execFile. Must have the same signature.
 * @param {number} [options.timeoutMs] exec timeout, default 10 minutes.
 * @param {string} [options.dnsHookPath] absolute path to certops-dns-hook.js.
 * @param {string} [options.acmeDnsApiPath] absolute path to the shipped
 *   dns_certops.sh source (installer symlink target; not passed as --dns).
 * @param {string} [options.platform] test injection point for the certbot
 *   hook-command format decision; defaults to process.platform.
 * @param {string} [options.nodeExecPath] test injection point for the node
 *   executable path used in the win32 hook-command format; defaults to
 *   process.execPath.
 * @returns {{ kind: string, runRenewal: Function, resolveCertificateOutputPaths: Function, dnsHookPath: string, acmeDnsApiPath: string }}
 */
function createAcmeAdapter({
  kind,
  commandProfile,
  execFileImpl = childProcess.execFile,
  signal = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  dnsHookPath = defaultDnsHookPath(),
  acmeDnsApiPath = defaultAcmeDnsApiPath(),
  platform = process.platform,
  nodeExecPath = process.execPath,
} = {}) {
  if (!SUPPORTED_ADAPTER_KINDS.includes(kind)) {
    throw new Error(
      `acme: unsupported adapter kind ${JSON.stringify(kind)}; supported: ${SUPPORTED_ADAPTER_KINDS.join(", ")}`,
    );
  }

  if (
    commandProfile === null ||
    typeof commandProfile !== "object" ||
    !Array.isArray(commandProfile.argv)
  ) {
    throw new Error(
      'acme: commandProfile must be an object with an "argv" array (as resolved by the policy engine)',
    );
  }

  if (commandProfile.argv.length === 0) {
    throw new Error("acme: commandProfile.argv must not be empty");
  }

  assertSafeArgvElements("commandProfile.argv", commandProfile.argv);

  if (typeof execFileImpl !== "function") {
    throw new Error("acme: execFileImpl must be a function");
  }

  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error(
      `acme: timeoutMs must be a positive integer, got ${JSON.stringify(timeoutMs)}`,
    );
  }

  if (!isNonEmptyString(dnsHookPath) || !isAbsolutePathLike(dnsHookPath)) {
    throw new Error(
      `acme: dnsHookPath must be an absolute path, got ${JSON.stringify(dnsHookPath)}`,
    );
  }
  if (!isNonEmptyString(acmeDnsApiPath) || !isAbsolutePathLike(acmeDnsApiPath)) {
    throw new Error(
      `acme: acmeDnsApiPath must be an absolute path, got ${JSON.stringify(acmeDnsApiPath)}`,
    );
  }
  assertSafeArgvElements("dnsHookPath", [dnsHookPath]);
  assertSafeArgvElements("acmeDnsApiPath", [acmeDnsApiPath]);
  // Hook command strings include a space + mode (and, on win32, quoted
  // paths); validate they remain free of shell metacharacters beyond what
  // buildDnsHookCommand itself introduces.
  assertSafeArgvElements("dnsHookCommands", [
    buildDnsHookCommand(dnsHookPath, "present", { platform, nodeExecPath }),
    buildDnsHookCommand(dnsHookPath, "cleanup", { platform, nodeExecPath }),
  ]);

  // Freeze a copy so a caller mutating its profile object after adapter
  // creation cannot alter what actually gets exec'd.
  const profileArgv = Object.freeze([...commandProfile.argv]);
  const resolvedDnsHookPath = dnsHookPath;
  const resolvedAcmeDnsApiPath = acmeDnsApiPath;

  /**
   * Runs one CSR-based renewal via the configured ACME tool.
   *
   * Never throws on operational failure (nonzero exit, timeout, spawn
   * error): those come back as `{ renewed: false, ... }`. Throws only on
   * programmer error (malformed inputs) and returns the callback's own
   * rejection object unchanged when the CA endpoint re-check fails.
   *
   * @param {object} options
   * @param {string} options.caEndpoint ACME directory URL. Already
   *   allowlist-checked by the caller; re-checked here via checkCaEndpoint.
   * @param {string[]} options.domains non-empty list of BASE domain names
   *   (FQDNs). Never `_acme-challenge.` TXT names.
   * @param {string} options.csrPath absolute path to the CSR file (produced
   *   by the keys module; the private key never passes through here).
   * @param {string} options.outCertPath absolute path where the tool writes
   *   the issued leaf certificate. The chain and fullchain artifacts are
   *   written as siblings and reported back in `certificatePaths`.
   * @param {string} options.stateDir absolute agent state/config directory
   *   (`resolveConfigDir()` / `TOKENTIMER_AGENT_CONFIG_DIR`). ACME tool
   *   writable paths are derived under `<stateDir>/acme/...`.
   * @param {string} [options.preferredChain] CA preferred chain CN
   *   (e.g. "ISRG Root X1"). Maps to `--preferred-chain` for both tools.
   * @param {string} [options.eabKid] External Account Binding key id.
   *   Requires `eabHmacKey`. Maps to `--eab-kid` for certbot and to the CA
   *   settings file for acme.sh.
   * @param {string} [options.eabHmacKey] External Account Binding HMAC key.
   *   Requires `eabKid`. Maps to `--eab-hmac-key` for certbot (redacted in
   *   argvUsed) and to the CA settings file for acme.sh.
   * @param {(url: string) => { allowed: boolean, rejectionReason?: string, detail?: string }} options.checkCaEndpoint
   *   defense-in-depth policy re-check (policy engine's checkCaEndpoint).
   * @param {string} [options.certbotAccountId] explicit local Certbot account ID.
   *   Selection alone is not proof of issuance and does not enable revocation.
   * @param {string[]} [options.challengeArgs] Certbot challenge arguments that
   *   replace the default DNS-01 hooks. Certbot only.
   * @param {boolean} [options.dryRun] map to --dry-run (certbot) / --test
   *   (acme.sh) so no real certificate is issued.
   * @param {() => void} [options.onClientStart] called just before the client
   *   starts: an error thrown before that call proves that no order exists.
   * @returns {Promise<
   *   { renewed: boolean, exitCode: number|null, stdoutExcerpt: string, stderrExcerpt: string, argvUsed: string[],
   *     certificatePaths: { leafPath: string, chainPath: string, fullchainPath: string },
   *     challengeFailure?: { code: string, detail: string },
   *     accountFailure?: { code: string, detail: string }, clientStarted?: false,
   *     noOrderPlaced?: true }
   *   | { allowed: false, rejectionReason: string, detail: string }
   * >}
   */
  async function runRenewal(options = {}) {
    if (options === null || typeof options !== "object" || Array.isArray(options)) {
      throw new Error("acme: runRenewal options must be a plain object");
    }

    const unknownKeys = Object.keys(options).filter(
      (key) => !RUN_RENEWAL_ALLOWED_KEYS.includes(key),
    );
    if (unknownKeys.length > 0) {
      throw new Error(
        `acme: runRenewal unknown option(s): ${unknownKeys.join(", ")} ` +
          `(allowed: ${RUN_RENEWAL_ALLOWED_KEYS.join(", ")})`,
      );
    }

    const {
      caEndpoint,
      domains,
      csrPath,
      outCertPath,
      checkCaEndpoint,
      dryRun = false,
      stateDir,
      preferredChain,
      eabKid,
      eabHmacKey,
      certbotAccountId,
      challengeArgs,
      onClientStart = () => {},
    } = options;

    // (1) Programmer-error validation: fail loudly before any policy call
    // or exec. These are bugs in the dispatch wiring, not job outcomes.
    if (!isNonEmptyString(caEndpoint)) {
      throw new Error("acme: runRenewal requires a non-empty caEndpoint string");
    }
    if (certbotAccountId !== undefined &&
        (kind !== "certbot" || typeof certbotAccountId !== "string" || !/^[a-f0-9]{32}$/.test(certbotAccountId))) {
      throw new Error("acme: certbotAccountId requires a Certbot account ID (32 lowercase hexadecimal characters)");
    }
    if (challengeArgs !== undefined &&
        (kind !== "certbot" || !Array.isArray(challengeArgs) || challengeArgs.length === 0)) {
      throw new Error("acme: challengeArgs requires the certbot adapter and a non-empty array");
    }
    if (!Array.isArray(domains) || domains.length === 0) {
      throw new Error("acme: runRenewal requires a non-empty domains array");
    }
    domains.forEach((domain, index) => {
      if (!isNonEmptyString(domain)) {
        throw new Error(`acme: domains[${index}] must be a non-empty string`);
      }
    });
    if (!isNonEmptyString(csrPath) || !isAbsolutePathLike(csrPath)) {
      throw new Error(
        `acme: csrPath must be an absolute path, got ${JSON.stringify(csrPath)}`,
      );
    }
    if (!isNonEmptyString(outCertPath) || !isAbsolutePathLike(outCertPath)) {
      throw new Error(
        `acme: outCertPath must be an absolute path, got ${JSON.stringify(outCertPath)}`,
      );
    }
    if (!isNonEmptyString(stateDir) || !isAbsolutePathLike(stateDir)) {
      throw new Error(
        `acme: stateDir must be an absolute path (agent config/state dir), got ${JSON.stringify(stateDir)}`,
      );
    }
    if (typeof dryRun !== "boolean") {
      throw new Error("acme: dryRun must be a boolean when provided");
    }
    if (kind === "certbot" && dryRun === true) {
      // certbot hard-errors on `--dry-run` combined with `--csr` ("--dry-run
      // cannot be used with --csr"), and this adapter always issues via CSR
      // (zero private-key-custody: the agent generates the key/CSR locally,
      // never certbot). Surfacing that as a clear programmer/config error
      // here -- before any exec -- is far better than letting the job fail
      // with a confusing certbot CLI error after dispatch already committed
      // to a certbot-configured target.
      throw new Error(
        "acme: dryRun is not supported for the certbot adapter (certbot " +
          "rejects --dry-run together with --csr, which this adapter always " +
          "uses); route dry-run renewals to a target configured with the " +
          "acme.sh adapter instead, or omit dryRun for this target",
      );
    }
    if (preferredChain !== undefined && !isNonEmptyString(preferredChain)) {
      throw new Error("acme: preferredChain must be a non-empty string when provided");
    }
    const hasEabKid = eabKid !== undefined;
    const hasEabHmac = eabHmacKey !== undefined;
    if (hasEabKid !== hasEabHmac) {
      throw new Error(
        "acme: eabKid and eabHmacKey must be provided together (External Account Binding)",
      );
    }
    if (hasEabKid && !isNonEmptyString(eabKid)) {
      throw new Error("acme: eabKid must be a non-empty string when provided");
    }
    if (hasEabHmac && !isNonEmptyString(eabHmacKey)) {
      throw new Error("acme: eabHmacKey must be a non-empty string when provided");
    }
    if (typeof checkCaEndpoint !== "function") {
      throw new Error(
        "acme: runRenewal requires a checkCaEndpoint callback (policy engine defense-in-depth re-check)",
      );
    }

    // Validate every dynamic argv element against the shell-metacharacter
    // pattern (defense in depth; exec is shell-less regardless).
    assertSafeArgvElements("domains", domains);
    assertSafeArgvElements("paths", [csrPath, outCertPath, stateDir]);
    assertSafeArgvElements("caEndpoint", [caEndpoint]);
    if (challengeArgs !== undefined) {
      assertSafeArgvElements("challengeArgs", challengeArgs);
    }
    if (preferredChain !== undefined) {
      assertSafeArgvElements("preferredChain", [preferredChain]);
    }
    const usesAcmeShAccount = kind === "acme.sh" && hasEabKid;
    if (hasEabKid && !usesAcmeShAccount) {
      for (const [name, value] of Object.entries({ eabKid, eabHmacKey })) {
        if (SHELL_METACHARACTER_PATTERN.test(value)) {
          // Never quote the value: this message reaches the control plane.
          throw new Error(`acme: ${name} contains a disallowed shell metacharacter`);
        }
      }
    }

    // (2) Defense-in-depth CA endpoint re-check. The caller has already
    // consulted the allowlist before dispatch; a rejection here is passed
    // through UNCHANGED so downstream result reporting handles it exactly
    // like any other policy rejection.
    const caCheck = checkCaEndpoint(caEndpoint);
    if (!caCheck || caCheck.allowed !== true) {
      return caCheck;
    }

    // (3) Final argv: allowlisted profile ++ adapter mapping (typed options
    // only; no generic extraArgs passthrough).
    const argvUsed = [
      ...profileArgv,
      ...buildAdapterArgs(kind, {
        caEndpoint,
        domains,
        csrPath,
        outCertPath,
        dryRun,
        dnsHookPath: resolvedDnsHookPath,
        stateDir,
        preferredChain,
        eabKid,
        eabHmacKey,
        certbotAccountId,
        challengeArgs,
        hookPlatform: platform,
        hookNodeExecPath: nodeExecPath,
      }),
    ];

    const certificatePaths = resolveCertificateOutputPaths(outCertPath);
    const credentialProblem = usesAcmeShAccount ? findCredentialProblem({ eabKid, eabHmacKey }) : null;
    if (credentialProblem) {
      return {
        renewed: false,
        exitCode: null,
        clientStarted: false,
        noOrderPlaced: true,
        stdoutExcerpt: "",
        stderrExcerpt: "",
        argvUsed,
        certificatePaths,
        accountFailure: credentialProblem,
      };
    }

    // (4) Exec without a shell, with timeout, capturing bounded excerpts.
    // CERTOPS_DNS_HOOK is a non-secret path so the acme.sh dnsapi wrapper
    // (and any nested children) can locate the Node hook without relying
    // on PATH. LE_CONFIG_HOME mirrors --config-home for tools that read
    // the env before argv. Never forward credentials.
    const env = buildMinimalSubprocessEnv();
    env.CERTOPS_DNS_HOOK = resolvedDnsHookPath;
    // The acme.sh wrapper must use this agent runtime, never an unrelated PATH Node.
    env.CERTOPS_NODE_EXEC_PATH = nodeExecPath;
    const { acmeShHome, certbotLogsDir } = resolveAcmeStatePaths(stateDir);
    env.LE_CONFIG_HOME = acmeShHome;
    if (usesAcmeShAccount) {
      Object.assign(env, prepareAccount({ home: acmeShHome, caEndpoint, eabKid, eabHmacKey }));
    }

    onClientStart();
    const { exitCode, stdout, stderr, neverStarted } = await execWithoutShell(
      execFileImpl,
      argvUsed,
      timeoutMs,
      env,
      signal,
    );

    // The CA's reason can sit past the excerpt limit, so read the full output.
    const challengeFailure =
      challengeArgs !== undefined && exitCode !== 0 && !`${stdout}${stderr}`.includes(PRIVATE_KEY_MARKER)
        ? classifyCertbotHttp01Failure({ stdout: String(stdout ?? ""), stderr: String(stderr ?? "") })
        : null;
    const secrets = hasEabKid ? hmacKeyForms(eabHmacKey) : [];
    const accountFailure =
      usesAcmeShAccount && exitCode !== 0
        ? explainRegistrationFailure(`${stdout}\n${stderr}`, (text) => boundAndRedactExcerpt(text, secrets))
        : null;
    const noOrderPlaced = neverStarted ||
      provesNoOrder({ kind, exitCode, output: `${stdout}\n${stderr}`, caEndpoint, csrPath, certbotLogsDir });

    // (5) Result. argvUsed is included for evidence: DNS credentials never
    // appear; EAB hmac is redacted. Account keys live under stateDir only.
    // certificatePaths is reported on failures too so the caller can clean
    // up whatever partial artifacts the tool already wrote.
    return {
      renewed: exitCode === 0,
      exitCode,
      stdoutExcerpt: boundAndRedactExcerpt(stdout, secrets),
      stderrExcerpt: boundAndRedactExcerpt(stderr, secrets),
      argvUsed: redactSensitiveArgv(argvUsed),
      certificatePaths,
      ...(challengeFailure ? { challengeFailure } : {}),
      ...(accountFailure ? { accountFailure } : {}),
      ...(noOrderPlaced ? { noOrderPlaced } : {}),
    };
  }

  return {
    kind,
    runRenewal,
    resolveCertificateOutputPaths,
    dnsHookPath: resolvedDnsHookPath,
    acmeDnsApiPath: resolvedAcmeDnsApiPath,
  };
}

module.exports = {
  createAcmeAdapter,
  listSupportedAdapters,
  defaultDnsHookPath,
  defaultAcmeDnsApiPath,
  buildDnsHookCommand,
  resolveAcmeStatePaths,
  resolveCertificateOutputPaths,
  ACME_SH_DNS_HOOK_NAME,
  RUN_RENEWAL_ALLOWED_KEYS,
  SHELL_METACHARACTER_PATTERN,
  OUTPUT_EXCERPT_MAX_CHARS,
  DEFAULT_TIMEOUT_MS,
};
