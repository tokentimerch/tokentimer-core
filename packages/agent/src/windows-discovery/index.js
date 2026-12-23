"use strict";

/**
 * Windows machine certificate store and http.sys binding discovery
 * (ADR-0012). Observe-only inventory, the Windows-host analogue of
 * the existing filesystem discovery module (../discovery): reports what
 * certificates exist in a Windows machine certificate store and what
 * http.sys bindings reference them, without ever exporting, reading, or
 * returning private key bytes.
 *
 * Key-presence without export: a machine-store certificate's "has a private
 * key" fact is its own `HasPrivateKey` property, never read by attempting
 * to export, unlock, or otherwise touch the key material itself. This
 * mirrors the filesystem discovery module's own "detect key presence
 * without reading content" contract, adapted to the CNG/machine-store
 * world where there is no file to peek at in the first place: the key
 * never leaves the store, so there is nothing this module could read even
 * if it wanted to.
 *
 * Implementation choice, not contract: certificate fields come from
 * PowerShell's Cert: provider as JSON, and only the key container and
 * provider names come from `certutil -store`, matched by thumbprint and by
 * line structure rather than by its labels. certutil's labels, banners and
 * dates follow the host's display language, so nothing here reads them.
 * http.sys bindings come from the registry configuration `netsh http show
 * sslcert` itself prints, whose labels are localized too. A future move to
 * a structured API would change these internals without changing this
 * module's return shapes.
 *
 * Module style follows the sibling modules: CommonJS, node builtins only,
 * self-contained plain-data functions, exec via child_process.execFile
 * WITHOUT a shell, every dynamic argv element re-validated against a
 * shell-metacharacter pattern as defense in depth.
 *
 * Status: the store query, key-container parsing and http.sys binding query
 * are real-host verified on Windows Server 2019 and 2022 (en-US) and 2025
 * (de-DE, fr-FR), also under Constrained Language Mode. The SNI binding
 * layout the query reads was observed on 2019, 2022 and 2025.
 *
 * `site` is deliberately always null. Unlike thumbprint/subject/expiry,
 * an IIS site name has no representation in the store or in http.sys's
 * configuration: http.sys bindings are keyed by IP:port or hostname:port,
 * never by IIS site, matching ../windows-iis's own documented stance that `site` is
 * caller-supplied evidence/addressing metadata, not something http.sys
 * itself understands. Resolving a real site name would require a separate
 * IIS-configuration query (e.g. `appcmd list site`) this module does not
 * perform; the field exists on every record so callers can rely on its
 * presence, but it is honestly null rather than guessed or omitted.
 */

const childProcess = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { LOAD_IIS_MODULE, LOAD_SYSTEM_MODULES } = require("../platform");

/** Mirrors the sibling modules' shell-metacharacter pattern. */
const SHELL_METACHARACTER_PATTERN = /[;|&$`><\r\n]/;

const DEFAULT_TIMEOUT_MS = 30 * 1000;
const OUTPUT_EXCERPT_MAX_CHARS = 1024;
const PRIVATE_KEY_MARKER = "PRIVATE KEY";
const REDACTED_EXCERPT_PLACEHOLDER = "[redacted]";

/** Windows machine certificate store name. Mirrors the sibling modules'
 * STORE_NAME_PATTERN copies. */
const STORE_NAME_PATTERN = /^[A-Za-z0-9 _.-]{1,64}$/;
const THUMBPRINT_PATTERN = /^[0-9A-Fa-f]{40}$/;

function buildError(message, code) {
  const error = new Error(`tokentimer-agent windows-discovery: ${message}`);
  if (code) error.code = code;
  return error;
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.length > 0;
}

function boundAndRedactExcerpt(output) {
  const text =
    typeof output === "string"
      ? output
      : Buffer.isBuffer(output)
        ? output.toString("utf8")
        : "";
  if (text.includes(PRIVATE_KEY_MARKER)) {
    return REDACTED_EXCERPT_PLACEHOLDER;
  }
  return text.slice(0, OUTPUT_EXCERPT_MAX_CHARS);
}

function assertSafeArgvElements(label, argv) {
  argv.forEach((element, index) => {
    if (!isNonEmptyString(element)) {
      throw buildError(
        `${label}[${index}] must be a non-empty string (got ${typeof element})`,
      );
    }
    if (SHELL_METACHARACTER_PATTERN.test(element)) {
      throw buildError(
        `${label}[${index}] contains a disallowed shell metacharacter: ${JSON.stringify(element)}`,
      );
    }
  });
}

/**
 * CNG/IIS helpers key cancellation on `execError.code === "ABORT_ERR"`.
 * `lock.run` aborts with STORE_/ENROLLMENT_LOCK_LOST — normalize here.
 * @param {AbortSignal|null|undefined} signal
 * @returns {Error & { code: string, cause?: Error }}
 */
function abortExecError(signal) {
  const cause =
    signal && signal.reason instanceof Error
      ? signal.reason
      : signal && signal.reason != null
        ? new Error(String(signal.reason))
        : undefined;
  const abortErr = new Error(cause ? cause.message : "aborted");
  abortErr.code = "ABORT_ERR";
  if (cause) abortErr.cause = cause;
  return abortErr;
}

/**
 * Promise wrapper around an execFile-shaped implementation. Mirrors the
 * sibling modules' execWithoutShell, plus optional extra execFile options.
 * Pass `signal` in `extraOptions` to cancel an in-flight child.
 * @param {Function} execFileImpl
 * @param {string[]} argv
 * @param {number} timeoutMs
 * @param {object} [extraOptions]
 * @returns {Promise<{exitCode: number|null, stdout: unknown, stderr: unknown, execError: Error|null}>}
 */
/** Bound wait after kill() before resolving abort if exit never arrives. */
const EXEC_ABORT_DRAIN_MS = 5_000;

function execWithoutShell(execFileImpl, argv, timeoutMs, extraOptions = {}) {
  const [file, ...args] = argv;
  const { signal, ...childOptions } = extraOptions;
  return new Promise((resolve) => {
    if (signal && signal.aborted) {
      resolve({
        exitCode: null,
        stdout: "",
        stderr: "",
        execError: abortExecError(signal),
      });
      return;
    }

    let settled = false;
    let aborted = false;
    /** @type {(() => void)|null} */
    let onAbort = null;
    /** @type {ReturnType<typeof setTimeout>|null} */
    let drainTimer = null;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      if (drainTimer != null) {
        clearTimeout(drainTimer);
        drainTimer = null;
      }
      if (signal && onAbort) {
        signal.removeEventListener("abort", onAbort);
      }
      if (aborted) {
        resolve({
          exitCode: null,
          stdout: "",
          stderr: "",
          execError: abortExecError(signal),
        });
        return;
      }
      resolve(result);
    };

    const child = execFileImpl(
      file,
      args,
      {
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 10 * 1024 * 1024,
        ...childOptions,
      },
      (error, stdout, stderr) => {
        if (error) {
          const exitCode = typeof error.code === "number" ? error.code : null;
          finish({ exitCode, stdout, stderr, execError: error });
          return;
        }
        finish({ exitCode: 0, stdout, stderr, execError: null });
      },
    );

    if (signal && child && typeof child.kill === "function") {
      onAbort = () => {
        aborted = true;
        try {
          child.kill();
        } catch {
          // best-effort
        }
        // Wait for exit before resolving so discovery holders do not
        // release while PowerShell / certutil may still be reading stores.
        if (typeof child.once === "function") {
          child.once("exit", () => finish({
            exitCode: null,
            stdout: "",
            stderr: "",
            execError: abortExecError(signal),
          }));
        }
        const drainMs =
          typeof timeoutMs === "number" && timeoutMs > 0
            ? Math.min(timeoutMs, EXEC_ABORT_DRAIN_MS)
            : EXEC_ABORT_DRAIN_MS;
        drainTimer = setTimeout(() => {
          finish({
            exitCode: null,
            stdout: "",
            stderr: "",
            execError: abortExecError(signal),
          });
        }, drainMs);
        if (typeof drainTimer.unref === "function") drainTimer.unref();
      };
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

/**
 * PowerShell that lists one LocalMachine store through the Cert: provider,
 * so no field depends on the host's display language. It only reads
 * properties, casts and calls ConvertTo-Json, which all work under
 * Constrained Language Mode. Subject and issuer travel as UTF-16 code units
 * because stdout uses the OEM code page, which that mode cannot change.
 *
 * @param {string} store validated against STORE_NAME_PATTERN, so it is
 *   inert inside a single-quoted PowerShell string.
 * @returns {string}
 */
function buildStoreQueryScript(store) {
  return [
    "$ErrorActionPreference = 'Stop'",
    LOAD_SYSTEM_MODULES,
    `$path = 'Cert:\\LocalMachine\\${store}'`,
    "$items = @()",
    "if (Test-Path -LiteralPath $path) {",
    "  $items = @(Get-ChildItem -LiteralPath $path | ForEach-Object {",
    "    @{",
    "      thumbprint = $_.Thumbprint",
    "      subject = [int[]][char[]]$_.Subject",
    "      issuer = [int[]][char[]]$_.Issuer",
    "      notBefore = $_.NotBefore",
    "      notAfter = $_.NotAfter",
    "      serialNumber = $_.SerialNumber",
    "      hasPrivateKey = $_.HasPrivateKey",
    "      rawData = [int[]]$_.RawData",
    "    }",
    "  })",
    "}",
    "ConvertTo-Json -InputObject @{ items = $items } -Compress -Depth 4",
  ].join("\n");
}

// An inherited PowerShell 7 PSModulePath can stop Windows PowerShell from
// loading the module that provides the Cert: drive.
function buildPowerShellEnv() {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === "psmodulepath") delete env[key];
  }
  return env;
}

function decodeCodeUnits(value) {
  if (typeof value === "string") return value.length > 0 ? value : null;
  if (!Array.isArray(value) || value.length === 0) return null;
  if (!value.every((unit) => Number.isInteger(unit) && unit >= 0 && unit <= 0xffff)) return null;
  const decoded = String.fromCharCode(...value);
  return decoded.length > 0 ? decoded : null;
}

// Windows PowerShell 5.1 serializes DateTime as "/Date(<epoch ms>)/".
function parsePowerShellDate(value) {
  if (typeof value !== "string") return null;
  const epochMatch = /^\/Date\((-?\d+)\)\/$/.exec(value);
  const time = epochMatch ? Number(epochMatch[1]) : Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

// Same form certutil printed (lowercase, no DER sign byte), so inventory
// already reported for a certificate keeps its serial number.
function normalizeSerialNumber(value) {
  if (typeof value !== "string" || !/^[0-9A-Fa-f]+$/.test(value)) return null;
  let serial = value.toLowerCase();
  while (serial.length > 2 && serial.startsWith("00")) serial = serial.slice(2);
  return serial;
}

/**
 * Parses Node's `X509Certificate#subjectAltName` string (e.g.
 * `"DNS:example.com, DNS:www.example.com, IP Address:10.0.0.5"`) into bare
 * values. Commas inside JSON-quoted values are not entry separators.
 *
 * @param {string|undefined} subjectAltName
 * @returns {string[]}
 */
function parseNodeSubjectAltName(subjectAltName) {
  if (typeof subjectAltName !== "string" || !subjectAltName) return [];
  const entries = [];
  let start = 0;
  let inQuotedValue = false;
  let escaped = false;
  for (let index = 0; index <= subjectAltName.length; index += 1) {
    const char = subjectAltName[index];
    if (inQuotedValue) {
      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === '"') {
        inQuotedValue = false;
      }
    } else if (char === '"') {
      inQuotedValue = true;
    }
    if (index === subjectAltName.length || (char === "," && !inQuotedValue)) {
      entries.push(subjectAltName.slice(start, index).trim());
      start = index + 1;
    }
  }

  const values = [];
  for (const entry of entries) {
    const match = /^(?:DNS|IP Address|URI|email)\s*:\s*(.+)$/i.exec(entry);
    if (!match) continue;
    let value = match[1].trim();
    if (value.startsWith('"')) {
      try {
        const decoded = JSON.parse(value);
        if (typeof decoded !== "string") continue;
        value = decoded;
      } catch (_error) {
        continue;
      }
    }
    if (value) values.push(value);
  }
  return values;
}

function readSubjectAltNames(der) {
  try {
    return parseNodeSubjectAltName(new X509Certificate(der).subjectAltName);
  } catch (_error) {
    return [];
  }
}

/**
 * Parses buildStoreQueryScript's JSON into certificate records. Entries
 * without a valid thumbprint are dropped.
 *
 * @param {string} stdout
 * @returns {{
 *   thumbprint: string,
 *   subject: string|null,
 *   issuer: string|null,
 *   notBefore: string|null,
 *   notAfter: string|null,
 *   serialNumber: string|null,
 *   subjectAlternativeNames: string[],
 *   hasPrivateKey: boolean,
 * }[]}
 * @throws when stdout is not the expected JSON.
 */
function parseStoreQueryOutput(stdout) {
  const parsed = JSON.parse(stdout);
  if (parsed === null || typeof parsed !== "object" || !("items" in parsed)) {
    throw new Error("store query output has no items field");
  }
  const items = Array.isArray(parsed.items) ? parsed.items : parsed.items === null ? [] : [parsed.items];
  return items.flatMap((item) => {
    const thumbprint = typeof item?.thumbprint === "string" ? item.thumbprint.toUpperCase() : "";
    if (!THUMBPRINT_PATTERN.test(thumbprint)) return [];
    const rawData = Array.isArray(item.rawData) ? item.rawData : null;
    return [
      {
        thumbprint,
        subject: decodeCodeUnits(item.subject),
        issuer: decodeCodeUnits(item.issuer),
        notBefore: parsePowerShellDate(item.notBefore),
        notAfter: parsePowerShellDate(item.notAfter),
        serialNumber: normalizeSerialNumber(item.serialNumber),
        subjectAlternativeNames: rawData ? readSubjectAltNames(Buffer.from(rawData)) : [],
        hasPrivateKey: item.hasPrivateKey === true,
      },
    ];
  });
}

// "================ Certificate 0 ================"; only the word is
// localized ("Zertifikat", "Certificat").
const CERTUTIL_BANNER_PATTERN = /^={2,}[^=\r\n]*\d[^=\r\n]*={2,}[ \t]*$/m;

/**
 * Splits `certutil -store` output into one text block per certificate
 * entry; the text before the first banner (a store-name header) is
 * discarded.
 * @param {string} stdout
 * @returns {string[]}
 */
function splitCertutilStoreBlocks(stdout) {
  if (!CERTUTIL_BANNER_PATTERN.test(stdout)) return [];
  return stdout
    .split(CERTUTIL_BANNER_PATTERN)
    .slice(1)
    .map((block) => block.trim())
    .filter((block) => block.length > 0);
}

/**
 * Reads each certificate's key container and provider from `certutil
 * -store` output without its localized labels. In every display language
 * the SHA-1 hash is the last value on its line, and the indented
 * "<label> = <value>" lines right after it are the key container, then
 * the provider. Blocks are matched to `thumbprints` by that hash. Labels
 * may arrive mangled by the console code page, which does not matter here.
 *
 * @param {string} stdout
 * @param {Set<string>} thumbprints uppercase thumbprints to look for.
 * @returns {Map<string, { keyContainer: string|null, keyProvider: string|null }>}
 */
function parseCertutilKeyInfo(stdout, thumbprints) {
  const keyInfo = new Map();
  for (const block of splitCertutilStoreBlocks(stdout)) {
    const lines = block.split(/\r?\n/);
    let thumbprint = null;
    const hashIndex = lines.findIndex((line) => {
      const match = /(?:^|[^0-9A-Fa-f])((?:[0-9A-Fa-f]{2} ?){19}[0-9A-Fa-f]{2})\s*$/.exec(line);
      const candidate = match ? match[1].replace(/ /g, "").toUpperCase() : null;
      if (candidate === null || !thumbprints.has(candidate)) return false;
      thumbprint = candidate;
      return true;
    });
    if (hashIndex === -1) continue;

    // The label may end in a non-breaking space (French) and the "unique
    // container name" line in between uses a colon, not "=".
    const values = [];
    for (const line of lines.slice(hashIndex + 1)) {
      if (!/^[ \t]/.test(line)) break;
      const match = /^[ \t]+[^=:\s][^=:]*=(.*)$/.exec(line);
      if (match) values.push(match[1].trim() || null);
    }
    // A lone recognized line could be either one; report neither.
    keyInfo.set(
      thumbprint,
      values.length >= 2
        ? { keyContainer: values[0], keyProvider: values[1] }
        : { keyContainer: null, keyProvider: null },
    );
  }
  return keyInfo;
}

/** Registry subkeys http.sys keeps its TLS bindings under, by selector form. */
const HTTPSYS_BINDING_KINDS = Object.freeze({
  SslBindingInfo: "ipport",
  SslSniBindingInfo: "hostnameport",
});

/**
 * PowerShell that dumps http.sys's TLS bindings from the registry, the
 * configuration `netsh http show sslcert` prints with localized labels.
 * Binary values travel as byte lists and strings as UTF-16 code units (the
 * OEM code page stdout uses would mangle a Unicode hostname). Like
 * buildStoreQueryScript, it works under Constrained Language Mode.
 * @returns {string}
 */
function buildHttpSysBindingQueryScript({ strict = false } = {}) {
  return [
    "$ErrorActionPreference = 'Stop'",
    LOAD_SYSTEM_MODULES,
    "$base = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters'",
    ...(strict ? ["Get-Item -LiteralPath $base -ErrorAction Stop | Out-Null"] : []),
    "$items = @()",
    // CCS selectors are not decoded by the regular discovery path. Include
    // them in the raw inventory so strict callers reject incomplete coverage.
    `foreach ($kind in @(${[...Object.keys(HTTPSYS_BINDING_KINDS), ...(strict ? ["SslCcsBindingInfo"] : [])].map((kind) => `'${kind}'`).join(", ")})) {`,
    "  $path = $base + '\\' + $kind",
    "  if (Test-Path -LiteralPath $path) {",
    "    $items += @(Get-ChildItem -LiteralPath $path | ForEach-Object {",
    "      $values = @{}",
    "      foreach ($p in (Get-ItemProperty -LiteralPath $_.PSPath).PSObject.Properties) {",
    "        if (@('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') -notcontains $p.Name) {",
    "          $v = $p.Value",
    "          if ($v -is [byte[]]) { $v = [int[]]$v }",
    "          elseif ($v -is [string]) { $v = @{ chars = [int[]][char[]]$v } }",
    "          $values[$p.Name] = $v",
    "        }",
    "      }",
    "      @{ kind = $kind; key = $_.PSChildName; values = $values }",
    "    })",
    "  }",
    "}",
    "ConvertTo-Json -InputObject @{ items = $items } -Compress -Depth 6",
  ].join("\n");
}

function decodeRegistryValue(value) {
  if (value !== null && typeof value === "object" && !Array.isArray(value) && Array.isArray(value.chars)) {
    return value.chars.length === 0 ? "" : decodeCodeUnits(value.chars);
  }
  // DWORDs come back as signed 32-bit integers.
  if (Number.isInteger(value) && value < 0 && value >= -0x80000000) return value >>> 0;
  return value;
}

function decodeBytes(value, length) {
  if (!Array.isArray(value) || value.length !== length) return null;
  if (!value.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 0xff)) return null;
  return Buffer.from(value);
}

// GUIDs are stored with their first three fields little-endian.
function formatGuid(bytes) {
  if (!bytes) return null;
  const hex = (start, end, reverse) => {
    const slice = Array.from(bytes.subarray(start, end));
    return Buffer.from(reverse ? slice.reverse() : slice).toString("hex");
  };
  return `{${hex(0, 4, true)}-${hex(4, 6, true)}-${hex(6, 8, true)}-${hex(8, 10)}-${hex(10, 16)}}`;
}

/**
 * Parses buildHttpSysBindingQueryScript's JSON into one record per binding.
 * `ipPort` holds the IP:port or hostname:port selector for both forms and
 * `keyedBy` says which one it is. `settings` carries every other registry
 * value under its own name, for ../windows-iis to carry over on a rebind.
 *
 * @param {string} stdout
 * @returns {{ ipPort: string|null, keyedBy: "ipport"|"hostnameport", thumbprint: string|null, storeName: string|null, appId: string|null, settings: Record<string, unknown> }[]}
 * @throws when stdout is not the expected JSON.
 */
function parseHttpSysBindingQueryOutput(stdout) {
  const parsed = JSON.parse(stdout);
  if (parsed === null || typeof parsed !== "object" || !("items" in parsed)) {
    throw new Error("http.sys binding query output has no items field");
  }
  const items = Array.isArray(parsed.items) ? parsed.items : parsed.items === null ? [] : [parsed.items];
  return items.flatMap((item) => {
    const keyedBy = HTTPSYS_BINDING_KINDS[item?.kind];
    if (!keyedBy) return [];
    const values = {};
    if (item.values !== null && typeof item.values === "object") {
      for (const [name, value] of Object.entries(item.values)) values[name] = decodeRegistryValue(value);
    }
    const { AppId, SslCertHash, SslCertStoreName, ...settings } = values;
    let ipPort = typeof item.key === "string" && item.key ? item.key : null;
    // SNI bindings live under a GUID-named key with the selector in a value.
    if (keyedBy === "hostnameport") {
      ipPort = typeof settings.HostnamePort === "string" && settings.HostnamePort ? settings.HostnamePort : null;
      delete settings.HostnamePort;
    }
    const hash = decodeBytes(SslCertHash, 20);
    return [
      {
        ipPort,
        keyedBy,
        thumbprint: hash ? hash.toString("hex").toUpperCase() : null,
        storeName: typeof SslCertStoreName === "string" && SslCertStoreName ? SslCertStoreName : null,
        appId: formatGuid(decodeBytes(AppId, 16)),
        settings,
      },
    ];
  });
}

/**
 * Lists every certificate in one LocalMachine store, each annotated with
 * hasPrivateKey and, for keyed certificates, the key container and
 * provider. A store that does not exist is reported as
 * `ok: true, certificates: []`.
 *
 * Fails closed: the orphan-container sweep and the retention gates treat a
 * container that no certificate claims as free to delete, so a keyed
 * certificate whose container cannot be read fails the whole query rather
 * than coming back with a null keyContainer.
 *
 * @param {object} input
 * @param {string} input.store Windows certificate store name (e.g. "My").
 * @param {Function} [input.execFileImpl]
 * @param {string} [input.certutilPath]
 * @param {string} [input.powershellPath]
 * @param {number} [input.timeoutMs]
 * @returns {Promise<
 *   | { ok: true, certificates: (ReturnType<typeof parseStoreQueryOutput>[number] & {
 *       keyContainer: string|null, keyProvider: string|null, store: string })[] }
 *   | { ok: false, exitCode: number|null, stderrExcerpt: string }
 * >}
 */
async function listMachineStoreCertificates({
  store,
  execFileImpl = childProcess.execFile,
  certutilPath = "certutil.exe",
  powershellPath = "powershell.exe",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal = undefined,
} = {}) {
  if (!isNonEmptyString(store) || !STORE_NAME_PATTERN.test(store) || /^\.+$/.test(store)) {
    throw buildError(`store must be a valid Windows certificate store name (got ${JSON.stringify(store)})`);
  }
  assertSafeArgvElements("certutilPath", [certutilPath]);
  assertSafeArgvElements("powershellPath", [powershellPath]);

  // The script carries PowerShell syntax by design; the store name is its
  // only variable part and is validated above.
  const powershellArgv = [powershellPath, "-NoProfile", "-NonInteractive", "-Command"];
  assertSafeArgvElements("argv", powershellArgv);
  const query = await execWithoutShell(
    execFileImpl,
    [...powershellArgv, buildStoreQueryScript(store)],
    timeoutMs,
    { env: buildPowerShellEnv(), ...(signal ? { signal } : {}) },
  );
  if (query.exitCode !== 0) {
    return { ok: false, exitCode: query.exitCode, stderrExcerpt: boundAndRedactExcerpt(query.stderr || query.stdout) };
  }
  let certificates;
  try {
    certificates = parseStoreQueryOutput(typeof query.stdout === "string" ? query.stdout : String(query.stdout ?? ""));
  } catch (error) {
    return { ok: false, exitCode: null, stderrExcerpt: boundAndRedactExcerpt(`unreadable store query output: ${error.message}`) };
  }

  const keyed = certificates.filter((certificate) => certificate.hasPrivateKey);
  let keyInfo = new Map();
  if (keyed.length > 0) {
    const argv = [certutilPath, "-store", store];
    assertSafeArgvElements("argv", argv);
    const { exitCode, stdout, stderr } = await execWithoutShell(execFileImpl, argv, timeoutMs, signal ? { signal } : {});
    if (exitCode !== 0) {
      return { ok: false, exitCode, stderrExcerpt: boundAndRedactExcerpt(stderr || stdout) };
    }
    keyInfo = parseCertutilKeyInfo(
      typeof stdout === "string" ? stdout : String(stdout ?? ""),
      new Set(keyed.map((certificate) => certificate.thumbprint)),
    );
    const unresolved = keyed.find((certificate) => !keyInfo.get(certificate.thumbprint)?.keyContainer);
    if (unresolved) {
      return {
        ok: false,
        exitCode: null,
        stderrExcerpt: `certutil -store ${store} reported no key container for ${unresolved.thumbprint}`,
      };
    }
  }

  return {
    ok: true,
    certificates: certificates.map((certificate) => ({
      ...certificate,
      keyContainer: keyInfo.get(certificate.thumbprint)?.keyContainer ?? null,
      keyProvider: keyInfo.get(certificate.thumbprint)?.keyProvider ?? null,
      store,
    })),
  };
}

/**
 * Returns every http.sys TLS binding on the host (IP- and SNI-keyed; CCS
 * bindings are not reported). A host with none is `ok: true, bindings: []`.
 *
 * @param {object} input
 * @param {Function} [input.execFileImpl]
 * @param {string} [input.powershellPath]
 * @param {number} [input.timeoutMs]
 * @returns {Promise<
 *   | { ok: true, bindings: ReturnType<typeof parseHttpSysBindingQueryOutput> }
 *   | { ok: false, exitCode: number|null, stderrExcerpt: string }
 * >}
 */
async function listHttpSysBindings({
  execFileImpl = childProcess.execFile,
  powershellPath = "powershell.exe",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  signal = undefined,
  strict = false,
} = {}) {
  assertSafeArgvElements("powershellPath", [powershellPath]);
  const powershellArgv = [powershellPath, "-NoProfile", "-NonInteractive", "-Command"];
  assertSafeArgvElements("argv", powershellArgv);

  const { exitCode, stdout, stderr, execError } = await execWithoutShell(
    execFileImpl,
    [...powershellArgv, buildHttpSysBindingQueryScript({ strict })],
    timeoutMs,
    { env: buildPowerShellEnv(), ...(signal ? { signal } : {}) },
  );
  if (execError && execError.code === "ABORT_ERR") {
    return {
      ok: false,
      exitCode: null,
      reason: "aborted",
      stderrExcerpt: "http.sys binding query aborted",
    };
  }
  if (exitCode !== 0) {
    return { ok: false, exitCode, stderrExcerpt: boundAndRedactExcerpt(stderr || stdout) };
  }
  try {
    const text = typeof stdout === "string" ? stdout : String(stdout ?? "");
    const bindings = parseHttpSysBindingQueryOutput(text);
    if (strict) {
      const raw = JSON.parse(text).items;
      const items = Array.isArray(raw) ? raw : raw === null ? [] : [raw];
      if (items.length !== bindings.length) throw new Error("unrecognized http.sys binding kind");
      for (const binding of bindings) {
        if (!binding.thumbprint || typeof binding.ipPort !== "string") throw new Error("incomplete http.sys binding");
        const split = binding.ipPort.lastIndexOf(":");
        const host = binding.ipPort.slice(0, split).replace(/^\[|\]$/g, "");
        const port = binding.ipPort.slice(split + 1);
        if (split <= 0 || !/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535 ||
            (binding.keyedBy === "ipport" ? !require("node:net").isIP(host) : !/^[A-Za-z0-9.-]+$/.test(host))) {
          throw new Error("invalid http.sys binding selector");
        }
      }
    }
    return { ok: true, bindings };
  } catch (error) {
    return {
      ok: false,
      exitCode: null,
      stderrExcerpt: boundAndRedactExcerpt(`unreadable http.sys binding query output: ${error.message}`),
    };
  }
}

/**
 * Parses `appcmd list site` output into one record per IIS site, with its
 * binding list decoded into structured `{ protocol, address, port,
 * hostHeader }` entries. Best-effort only: this is auxiliary evidence used
 * to resolve a binding's `site` name, not part of this module's core
 * store/binding contract, so a caller must never treat a parse miss on
 * one line as reason to fail the whole call -- unrecognized `SITE` lines
 * are silently skipped rather than thrown.
 *
 * Real `appcmd list site` line shape:
 *   SITE "Default Web Site" (id:1,bindings:http/*:80:,https/*:443:www.example.com,state:Started)
 *
 * @param {string} stdout
 * @returns {{ name: string, id: string, state: string, bindings: { protocol: string, address: string, port: string, hostHeader: string }[] }[]}
 */
function canonicalIisAddress(value) {
  if (typeof value !== "string" || value.includes("%")) return null;
  if (value === "*") return value;
  const bracketed = /^\[([^\]]+)\]$/.exec(value);
  if ((value.includes("[") || value.includes("]")) && !bracketed) return null;
  const address = bracketed ? bracketed[1] : value;
  const family = require("node:net").isIP(address);
  if (bracketed && family !== 6) return null;
  if (family === 4) return address;
  if (family !== 6) return null;
  try { return new URL(`http://[${address}]/`).hostname.slice(1,-1); } catch { return null; }
}

function parseIisBindingInformation(value) {
  const match = /^(\[[^\]]+\]|[^:]*):(\d+):(.*)$/.exec(value);
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535 || canonicalIisAddress(match[1]) === null) return null;
  return { address: match[1], port: match[2], hostHeader: match[3] };
}

function iisMetadataKey(site, binding) {
  const address = canonicalIisAddress(binding.address);
  return address === null ? null : JSON.stringify([site.toLowerCase(), address, Number(binding.port), binding.hostHeader.toLowerCase()]);
}

function parseAppcmdSiteListOutput(stdout) {
  const sitePattern = /^SITE\s+"([^"]+)"\s+\(id:(\d+),bindings:(.*?),state:([^)]*)\)\s*$/gim;
  const sites = [];
  let match;
  while ((match = sitePattern.exec(stdout)) !== null) {
    const [, name, id, bindingsField, state] = match;
    const bindings = bindingsField
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0)
      .map((entry) => {
        const bindingMatch = /^([A-Za-z]+)\/(.*)$/.exec(entry);
        if (!bindingMatch) return null;
        const binding = parseIisBindingInformation(bindingMatch[2]);
        return binding ? { protocol: bindingMatch[1], ...binding } : null;
      })
      .filter((binding) => binding !== null);
    sites.push({ name, id, state: state.trim(), bindings });
  }
  return sites;
}

/**
 * Runs `appcmd list site` and returns the parsed site/binding list. Unlike
 * listMachineStoreCertificates/listHttpSysBindings, a failure here (missing
 * appcmd, IIS management tools not installed, access denied) is reported as
 * `ok: true, sites: []` rather than `ok: false`: site-name resolution is
 * supplementary evidence layered on top of the real http.sys binding facts,
 * and a host running plain http.sys without the IIS management console
 * feature installed is a normal configuration, not an error condition.
 *
 * @param {object} input
 * @param {Function} [input.execFileImpl]
 * @param {string} [input.appcmdPath]
 * @param {number} [input.timeoutMs]
 * @returns {Promise<{ ok: true, sites: ReturnType<typeof parseAppcmdSiteListOutput> }>}
 */
async function listIisSites({
  execFileImpl = childProcess.execFile,
  appcmdPath = `${process.env.SystemRoot || "C:\\Windows"}\\System32\\inetsrv\\appcmd.exe`,
  powershellPath = "powershell.exe",
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  assertSafeArgvElements("appcmdPath", [appcmdPath]);
  const argv = [appcmdPath, "list", "site"];
  assertSafeArgvElements("argv", argv);

  const { exitCode, stdout } = await execWithoutShell(execFileImpl, argv, timeoutMs);
  const stdoutText = typeof stdout === "string" ? stdout : String(stdout ?? "");
  if (exitCode !== 0) {
    return { ok: true, sites: [] };
  }
  const sites = parseAppcmdSiteListOutput(stdoutText);
  if (!sites.some((site) => site.bindings.some((binding) => binding.protocol.toLowerCase() === "https"))) {
    return { ok: true, sites };
  }

  // Appcmd's site summary omits sslFlags. Resolve them separately so a
  // hostname-bearing non-SNI site is not confused with an SNI binding.
  // If IIS metadata cannot be read, leave flags unknown: HTTP.sys is still
  // observed, but it cannot safely be attributed to an IIS site.
  const script = [
    "$ErrorActionPreference = 'Stop'",
    LOAD_SYSTEM_MODULES,
    LOAD_IIS_MODULE,
    "$items = @(foreach ($site in @(Get-Website)) {",
    "  foreach ($binding in @(Get-WebBinding -Name $site.Name)) {",
    "    if ($binding.protocol -eq 'https') {",
    "      @{ site = $site.Name; bindingInformation = $binding.bindingInformation; sslFlags = $binding.sslFlags }",
    "    }",
    "  }",
    "})",
    "ConvertTo-Json -InputObject @{ items = $items } -Compress -Depth 4",
  ].join("\n");
  const psArgv = [powershellPath, "-NoProfile", "-NonInteractive", "-Command"];
  assertSafeArgvElements("powershellPath", psArgv);
  const metadata = await execWithoutShell(execFileImpl, [...psArgv, script], timeoutMs, { env: buildPowerShellEnv() });
  if (metadata.exitCode !== 0) return { ok: true, sites };
  let items;
  try {
    items = JSON.parse(String(metadata.stdout ?? "")).items;
  } catch {
    return { ok: true, sites };
  }
  if (!Array.isArray(items)) return { ok: true, sites };
  const flags = new Map();
  for (const item of items) {
    if (typeof item?.site !== "string" || typeof item.bindingInformation !== "string" || !Number.isSafeInteger(item.sslFlags) || item.sslFlags < 0 || item.sslFlags > 0xffffffff) continue;
    const parsed = parseIisBindingInformation(item.bindingInformation);
    const key = parsed && iisMetadataKey(item.site, parsed);
    if (!key) continue;
    // Conflicting metadata is ambiguous and cannot establish a non-SNI match.
    if (flags.has(key) && flags.get(key) !== item.sslFlags) flags.set(key, null);
    else if (!flags.has(key)) flags.set(key, item.sslFlags);
  }
  for (const site of sites) {
    for (const binding of site.bindings) {
      if (binding.protocol.toLowerCase() !== "https") continue;
      const key = iisMetadataKey(site.name, binding);
      if (Number.isSafeInteger(flags.get(key))) binding.sslFlags = flags.get(key);
    }
  }
  return { ok: true, sites };
}

/**
 * Resolves the IIS site name(s) whose bindings match a given http.sys
 * binding, by port plus either host header (hostname-keyed / SNI bindings)
 * or address (IP-keyed bindings include host-header sites only when IIS
 * explicitly reports that SNI is disabled). Returns `[]` when no site's
 * bindings match, which is a normal outcome (e.g. a binding created
 * directly via `netsh` with no matching IIS site), not a parse failure.
 *
 * @param {ReturnType<typeof parseAppcmdSiteListOutput>} sites
 * @param {{ ipPort: string|null, keyedBy: "ipport"|"hostnameport" }} binding
 * @returns {string[]}
 */
function findSitesForBinding(sites, binding) {
  if (!binding.ipPort) return [];
  const lastColon = binding.ipPort.lastIndexOf(":");
  if (lastColon === -1) return [];
  const addressOrHost = binding.ipPort.slice(0, lastColon);
  const port = binding.ipPort.slice(lastColon + 1);

  const matches = [];
  for (const site of sites) {
    const matched = site.bindings.some((siteBinding) => {
      if (siteBinding.protocol.toLowerCase() !== "https") return false;
      if (siteBinding.port !== port) return false;
      if (!Number.isSafeInteger(siteBinding.sslFlags)) return false;
      // Centralized certificate store bindings select a certificate outside
      // this HTTP.sys IP/hostname binding and cannot be attributed to it.
      if (Number.isSafeInteger(siteBinding.sslFlags) && (siteBinding.sslFlags & 2) !== 0) return false;
      if (binding.keyedBy === "hostnameport") {
        if (!Number.isSafeInteger(siteBinding.sslFlags) || (siteBinding.sslFlags & 1) === 0) return false;
        return siteBinding.hostHeader.toLowerCase() === addressOrHost.toLowerCase();
      }
      if (Number.isSafeInteger(siteBinding.sslFlags) && (siteBinding.sslFlags & 1) !== 0) return false;
      if (siteBinding.hostHeader && (!Number.isSafeInteger(siteBinding.sslFlags) || (siteBinding.sslFlags & 1) !== 0)) return false;
      const siteAddress = canonicalIisAddress(siteBinding.address);
      const httpAddress = canonicalIisAddress(addressOrHost);
      if (!siteAddress || !httpAddress) return false;
      return siteAddress === "*" || siteAddress === httpAddress ||
        (httpAddress === "0.0.0.0" && require("node:net").isIP(siteAddress) === 4);
    });
    if (matched) matches.push(site.name);
  }
  return matches;
}

/**
 * Combines the machine store and http.sys binding enumerations into one
 * inventory: each certificate found in the store, cross-referenced with
 * every binding that currently references its thumbprint, and (best-effort)
 * every IIS site name whose own binding matches that same address/port.
 * Mirrors the shape of the filesystem discovery module's per-certificate
 * result objects (subject/issuer/validity/serial/hasPrivateKey-style
 * fields) so a caller feeding both discovery sources into one
 * evidence/inventory report does not have to reconcile two unrelated
 * shapes.
 *
 * Partial failure: if either the store or the binding sub-enumeration
 * fails outright (ok: false), that failure is surfaced directly rather
 * than silently treated as "nothing found" (an operator needs to know the
 * difference between "the store is empty" and "we could not ask the store
 * at all"). Site-name resolution is intentionally exempt from this
 * strictness: `listIisSites` never returns `ok: false` (see its own doc
 * comment), so `boundSites` is simply `[]` on a host with no IIS
 * management tools installed, which is a normal outcome, not a failure.
 *
 * @param {object} input
 * @param {string} input.store
 * @param {Function} [input.execFileImpl]
 * @param {string} [input.certutilPath]
 * @param {string} [input.powershellPath]
 * @param {string} [input.appcmdPath]
 * @param {number} [input.timeoutMs]
 * @returns {Promise<
 *   | { ok: true, certificates: (Extract<Awaited<ReturnType<typeof listMachineStoreCertificates>>, { ok: true }>["certificates"][number] & { boundAt: string[], boundSites: string[] })[] }
 *   | { ok: false, code: "STORE_QUERY_FAILED"|"BINDING_QUERY_FAILED", detail: string }
 * >}
 */
async function discoverWindowsCertificateInventory({
  store,
  execFileImpl = childProcess.execFile,
  certutilPath = "certutil.exe",
  powershellPath = "powershell.exe",
  appcmdPath,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const storeResult = await listMachineStoreCertificates({ store, execFileImpl, certutilPath, powershellPath, timeoutMs });
  if (!storeResult.ok) {
    return {
      ok: false,
      code: "STORE_QUERY_FAILED",
      detail: `store query for ${store} failed: ${storeResult.stderrExcerpt}`,
    };
  }

  const bindingsResult = await listHttpSysBindings({ execFileImpl, powershellPath, timeoutMs });
  if (!bindingsResult.ok) {
    return {
      ok: false,
      code: "BINDING_QUERY_FAILED",
      detail: `http.sys binding query failed: ${bindingsResult.stderrExcerpt}`,
    };
  }

  const sitesResult = await listIisSites(
    appcmdPath ? { execFileImpl, appcmdPath, timeoutMs } : { execFileImpl, timeoutMs },
  );

  const bindingsByThumbprint = new Map();
  const sitesByThumbprint = new Map();
  for (const binding of bindingsResult.bindings) {
    if (!binding.thumbprint || !binding.ipPort) continue;
    const existingBindings = bindingsByThumbprint.get(binding.thumbprint) || [];
    existingBindings.push(binding.ipPort);
    bindingsByThumbprint.set(binding.thumbprint, existingBindings);

    const matchedSites = findSitesForBinding(sitesResult.sites, binding);
    if (matchedSites.length > 0) {
      const existingSites = sitesByThumbprint.get(binding.thumbprint) || new Set();
      matchedSites.forEach((siteName) => existingSites.add(siteName));
      sitesByThumbprint.set(binding.thumbprint, existingSites);
    }
  }

  const certificates = storeResult.certificates.map((cert) => ({
    ...cert,
    boundAt: cert.thumbprint ? bindingsByThumbprint.get(cert.thumbprint) || [] : [],
    boundSites: cert.thumbprint ? Array.from(sitesByThumbprint.get(cert.thumbprint) || []) : [],
  }));

  return { ok: true, certificates };
}

module.exports = {
  SHELL_METACHARACTER_PATTERN,
  STORE_NAME_PATTERN,
  THUMBPRINT_PATTERN,
  DEFAULT_TIMEOUT_MS,
  OUTPUT_EXCERPT_MAX_CHARS,
  boundAndRedactExcerpt,
  assertSafeArgvElements,
  execWithoutShell,
  buildStoreQueryScript,
  parseStoreQueryOutput,
  parseNodeSubjectAltName,
  splitCertutilStoreBlocks,
  parseCertutilKeyInfo,
  buildHttpSysBindingQueryScript,
  parseHttpSysBindingQueryOutput,
  canonicalIisAddress,
  parseAppcmdSiteListOutput,
  findSitesForBinding,
  listMachineStoreCertificates,
  listHttpSysBindings,
  listIisSites,
  discoverWindowsCertificateInventory,
};
