"use strict";

/**
 * Platform permission enforcement and durability limits.
 *
 * POSIX hosts express "only this identity may read this file" with chmod 0600
 * / 0700, and the agent has always asserted those modes. Windows has no chmod
 * equivalent, so before this module every chmod was wrapped in an empty catch
 * and every permission preflight was skipped outright on win32. That is the
 * one thing the agent must never do: treat "this platform cannot express the
 * permission I need" as success.
 *
 * Enforcement on win32 uses `icacls`, which ships with Windows:
 *
 *   - apply: `icacls <path> /inheritance:r /grant:r <sid>:(F) ...` drops every
 *     inherited ACE and leaves exactly the agent's own identity plus SYSTEM.
 *     ADR-0012 decision 5 fixes the Windows agent service at `LocalSystem`, so
 *     SYSTEM is the principal that must read these files; the ACL's job is
 *     excluding everyone else, not excluding the service that owns the file.
 *   - verify: `icacls <path> /save <file>` writes SDDL, which is SID-based and
 *     therefore locale-independent. icacls' human-readable output is localized
 *     ("AUTORITE NT\\Systeme" on a French host) and is never parsed here.
 *
 * Both operations fail loudly: a missing icacls, a non-zero exit, or an
 * unparseable SDDL is an error, never a silent skip.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");

/** Well-known SID of the local SYSTEM account (SDDL alias `SY`). */
const SYSTEM_SID = "S-1-5-18";
/** Well-known SID of the local Administrators group (SDDL alias `BA`). */
const ADMINISTRATORS_SID = "S-1-5-32-544";

/**
 * SDDL two-letter aliases the parser resolves to SIDs. Only the aliases that
 * can legitimately or dangerously appear on an agent state file are listed;
 * anything unrecognized is surfaced verbatim so verification refuses it
 * rather than silently ignoring it.
 */
const SDDL_ALIAS_SIDS = Object.freeze({
  SY: SYSTEM_SID,
  BA: ADMINISTRATORS_SID,
  // `LA` (the built-in local Administrator account, RID 500) has no fixed
  // well-known SID string: its real value is machine/domain-relative
  // (<machine-or-domain-SID>-500), so it cannot be a literal constant here.
  // It is mapped to the Administrators *group* SID instead, which is the
  // correct outcome for this allowlist's purposes: the built-in Administrator
  // account is always a member of Administrators and carries the identical
  // "accepted but never granted" trust tier this module already applies to
  // BA, for the identical reason (it can take ownership of any file on the
  // machine, so excluding it from the DACL buys no confidentiality). A
  // fabricated, syntactically invalid SID string was here before
  // (`S-1-5-32-544-administrator`), which made `icacls` fail with exit code
  // 1337 (ERROR_INVALID_SID) every time a DACL contained this alias, which
  // real Windows hosts running as a built-in Administrator account (as
  // GitHub-hosted Windows runners do) do by default.
  LA: ADMINISTRATORS_SID,
  BU: "S-1-5-32-545",
  AU: "S-1-5-11",
  WD: "S-1-1-0",
  IU: "S-1-5-4",
  AN: "S-1-5-7",
  LS: "S-1-5-19",
  NS: "S-1-5-20",
  CO: "S-1-3-0",
  OW: "S-1-3-4",
});

const FILE_MODE = 0o600;
const DIRECTORY_MODE = 0o700;

function isWindows(platform = process.platform) {
  return platform === "win32";
}

function buildError(message) {
  return new Error(`tokentimer-agent platform: ${message}`);
}

/**
 * Absolute path to a System32 tool. Bare names like `whoami` resolve to Git
 * Bash's POSIX stub when PATH puts `usr\bin` first (the ACME dns_certops
 * child inherits that PATH), and that stub exits 1 on `/user /fo csv`.
 *
 * @param {string} toolBaseName e.g. "whoami" or "icacls" (no .exe)
 * @returns {string}
 */
function windowsSystem32Tool(toolBaseName) {
  const root = process.env.SystemRoot || "C:\\Windows";
  return path.join(root, "System32", `${toolBaseName}.exe`);
}

/**
 * Runs a Windows utility and returns its exit status plus streams. Kept behind
 * a single seam so tests can inject a fake without spawning processes.
 *
 * @param {string} file
 * @param {string[]} args
 * @param {(file: string, args: string[], options: object) => { status: number|null, stdout: string, stderr: string, error?: Error }} [spawn]
 * @returns {{ status: number|null, stdout: string, stderr: string, error?: Error }}
 */
function runTool(file, args, spawn = spawnSync) {
  const result = spawn(file, args, {
    encoding: "utf8",
    windowsHide: true,
    timeout: 30000,
  });
  const toolLabel = path.parse(file).name;
  if (!result || (result.error && result.error.code === "ENOENT")) {
    throw buildError(
      `${toolLabel} is not available on this host, so file permissions cannot be ` +
        "enforced; refusing to continue with unprotected state files",
    );
  }
  if (result.error) {
    throw buildError(`${toolLabel} failed to run: ${result.error.message}`);
  }
  return result;
}

let cachedUserSid = null;

/**
 * Resolves the SID of the identity this process runs as. `whoami /user` is
 * used with CSV output so the SID is machine-readable and unaffected by the
 * host language.
 *
 * @param {{ spawn?: Function, useCache?: boolean }} [options]
 * @returns {string}
 */
function currentUserSid({ spawn = spawnSync, useCache = true } = {}) {
  if (useCache && cachedUserSid !== null) return cachedUserSid;
  // Absolute System32 whoami: Git Bash can shadow PATH with an MSYS whoami
  // that rejects /user /fo csv. windowsSystem32Tool keeps POSIX bare names.
  const result = runTool(windowsSystem32Tool("whoami"), ["/user", "/fo", "csv", "/nh"], spawn);
  if (result.status !== 0) {
    throw buildError(
      `whoami exited ${result.status} while resolving the agent's own SID`,
    );
  }
  const match = /(S-1-[0-9-]+)/.exec(String(result.stdout || ""));
  if (!match) {
    throw buildError("could not parse a SID out of whoami /user output");
  }
  if (useCache) cachedUserSid = match[1];
  return match[1];
}

/** How long one owner check stays valid for the same file system object. */
const OWNER_REUSE_MS = 60_000;
const OWNER_CACHE_LIMIT = 512;
/** Windows can give the same change time to two changes within one clock tick. */
const OWNER_SETTLED_MS = 1000;
const verifiedOwners = new Map();

/** Test helper: clears the memoized process SID and the verified owners. */
function resetPlatformCaches() {
  cachedUserSid = null;
  verifiedOwners.clear();
}

/**
 * Identifies one state of a file system object, not its path: a replaced file
 * has another file ID, and a new owner, access list or content has another
 * change time. Returns null, so that the owner is read every time, when the
 * volume does not report file IDs or when the object changed less than a
 * second before `at`: a later change could then have the same change time.
 */
function settledFileState(targetPath, at) {
  const { dev, ino, birthtimeNs, ctimeNs } = fs.lstatSync(targetPath, { bigint: true });
  if (ino === 0n || at - Number(ctimeNs / 1_000_000n) < OWNER_SETTLED_MS) return null;
  return `${dev}:${ino}:${birthtimeNs}:${ctimeNs}`;
}

/**
 * The principals an agent-controlled sensitive file may grant.
 *
 * SYSTEM is required (the service runs as LocalSystem). The agent's own
 * identity is required for a non-service, operator-run agent. Administrators
 * is accepted and granted explicitly only where operator configuration needs
 * it. A member can take ownership, so excluding it from the allowlist buys no
 * confidentiality and breaks routine operator maintenance.
 *
 * @param {string} ownSid
 * @returns {Set<string>}
 */
function allowedPrincipals(ownSid) {
  return new Set([ownSid, SYSTEM_SID, ADMINISTRATORS_SID]);
}

/**
 * Applies the restrictive ACL to a file or directory and verifies the result.
 *
 * `/grant:r` only replaces the entries of the principals it names, so a
 * pre-existing explicit ACE for someone else (an operator who ran
 * `icacls /grant`, a tool that added Everyone) survives it. Enforcement
 * therefore grants, re-reads the resulting DACL, removes every principal
 * outside the allowlist, and re-reads again. If anything foreign is still
 * there the call raises: a partially restricted credential file is not an
 * acceptable outcome of a successful write.
 *
 * Directories also get object/container inheritance so files created inside
 * them (including the temp file of an atomic write, which is created fresh on
 * every write) start out restricted instead of inheriting the parent's ACL.
 *
 * @param {string} targetPath
 * @param {{ kind?: "file"|"directory", includeAdministrators?: boolean, spawn?: Function, fsImpl?: typeof fs, tmpDir?: string }} [options]
 * @returns {{ mechanism: "windows-acl", principals: string[], removed: string[], inheritance: "removed" }}
 */
function applyWindowsAcl(
  targetPath,
  { kind = "file", includeAdministrators = false, spawn = spawnSync, fsImpl = fs, tmpDir } = {},
) {
  const ownSid = currentUserSid({ spawn });
  const rights = kind === "directory" ? "(OI)(CI)(F)" : "(F)";
  const granted = [SYSTEM_SID, ownSid, ...(includeAdministrators ? [ADMINISTRATORS_SID] : [])].filter(
    (sid, index, all) => all.indexOf(sid) === index,
  );
  const grantResult = runTool(
    windowsSystem32Tool("icacls"),
    [
      targetPath,
      "/inheritance:r",
      "/grant:r",
      ...granted.map((sid) => `*${sid}:${includeAdministrators && sid === ADMINISTRATORS_SID && kind === "directory" ? "(RX)" : rights}`),
    ],
    spawn,
  );
  if (grantResult.status !== 0) {
    throw buildError(
      `icacls exited ${grantResult.status} while restricting ${targetPath}; ` +
        "the file remains unprotected, so this is treated as a failure",
    );
  }

  const allowed = allowedPrincipals(ownSid);
  const foreign = parseDaclSddl(readWindowsSddl(targetPath, { spawn, fsImpl, tmpDir }))
    .aces.map((ace) => ace.sid)
    .filter((sid) => !allowed.has(sid))
    .filter((sid, index, all) => all.indexOf(sid) === index);

  if (foreign.length > 0) {
    const removeResult = runTool(
      windowsSystem32Tool("icacls"),
      [
        targetPath,
        ...foreign.flatMap((sid) => ["/remove:g", `*${sid}`, "/remove:d", `*${sid}`]),
      ],
      spawn,
    );
    if (removeResult.status !== 0) {
      throw buildError(
        `icacls exited ${removeResult.status} while removing ${foreign.join(", ")} ` +
          `from ${targetPath}`,
      );
    }
    const stillForeign = parseDaclSddl(
      readWindowsSddl(targetPath, { spawn, fsImpl, tmpDir }),
    )
      .aces.map((ace) => ace.sid)
      .filter((sid) => !allowed.has(sid));
    if (stillForeign.length > 0) {
      throw buildError(
        `could not restrict ${targetPath}: it still grants ` +
          `${stillForeign.join(", ")} after enforcement`,
      );
    }
  }

  assertTrustedOwner(targetPath, allowed, { label: targetPath, spawn });

  return {
    mechanism: "windows-acl",
    principals: granted,
    removed: foreign,
    inheritance: "removed",
  };
}

/**
 * Reads a path's DACL as SDDL via `icacls /save`. The saved file is UTF-16LE
 * and holds one `name` line followed by one SDDL line per processed path.
 *
 * @param {string} targetPath
 * @param {{ spawn?: Function, fsImpl?: typeof fs, tmpDir?: string }} [options]
 * @returns {string} the SDDL descriptor
 */
function readWindowsSddl(
  targetPath,
  { spawn = spawnSync, fsImpl = fs, tmpDir = os.tmpdir() } = {},
) {
  const savePath = path.join(
    tmpDir,
    `tokentimer-acl-${process.pid}-${crypto.randomBytes(6).toString("hex")}.sddl`,
  );
  try {
    const result = runTool(windowsSystem32Tool("icacls"), [targetPath, "/save", savePath], spawn);
    if (result.status !== 0) {
      throw buildError(
        `icacls exited ${result.status} while reading the ACL of ${targetPath}`,
      );
    }
    const saved = fsImpl.readFileSync(savePath, "utf16le");
    const sddl = /(D:[^\r\n]*)/.exec(String(saved).replace(/\uFEFF/g, ""));
    if (!sddl) {
      throw buildError(
        `icacls did not report a DACL for ${targetPath}; refusing to assume ` +
          "the path is protected",
      );
    }
    return sddl[1].trim();
  } finally {
    try {
      fsImpl.unlinkSync(savePath);
    } catch (_err) {
      // The save file may never have been created.
    }
  }
}

/**
 * Parses the DACL portion of an SDDL string.
 *
 * @param {string} sddl
 * @returns {{ protectedDacl: boolean, autoInherited: boolean, aces: Array<{ type: string, flags: string, sid: string, inherited: boolean }> }}
 */
function parseDaclSddl(sddl) {
  const daclStart = sddl.indexOf("D:");
  if (daclStart === -1) throw buildError(`SDDL has no DACL: ${sddl}`);
  const body = sddl.slice(daclStart + 2);
  const flagsEnd = body.indexOf("(");
  const flags = (flagsEnd === -1 ? body : body.slice(0, flagsEnd)).trim();
  const aces = [];
  const acePattern = /\(([^)]*)\)/g;
  let match;
  while ((match = acePattern.exec(body))) {
    const fields = match[1].split(";");
    const rawSid = (fields[5] || "").trim();
    if (rawSid.length === 0) continue;
    const aceFlags = (fields[1] || "").trim().toUpperCase();
    aces.push({
      type: (fields[0] || "").trim().toUpperCase(),
      flags: aceFlags,
      sid: SDDL_ALIAS_SIDS[rawSid.toUpperCase()] || rawSid,
      inherited: aceFlags.includes("ID"),
    });
  }
  return {
    protectedDacl: flags.toUpperCase().includes("P"),
    autoInherited: flags.toUpperCase().includes("AI"),
    aces,
  };
}

/**
 * First statement of every inline PowerShell command of the agent. It loads the
 * built-in modules from the Windows PowerShell folder and turns off automatic
 * module loading.
 *
 * Automatic loading searches all installed modules in `PSModulePath` order,
 * starting with the Documents folder of the user. On a host with many modules
 * that takes longer than the time limit of these commands, and a module found
 * there could replace a cmdlet that a security check relies on. `$PSHOME` is a
 * constant that names the folder of `powershell.exe`. The statement calls no
 * .NET method, so Constrained Language Mode accepts it.
 */
const LOAD_SYSTEM_MODULES =
  "$PSModuleAutoLoadingPreference = 'None'; " +
  "foreach ($module in 'Management', 'Security', 'Utility') { " +
  "$module = 'Microsoft.PowerShell.' + $module; " +
  "Import-Module ($PSHOME + '\\Modules\\' + $module + '\\' + $module + '.psd1') -ErrorAction Stop }; ";

/** The same for the IIS module, after `LOAD_SYSTEM_MODULES`. */
const LOAD_IIS_MODULE =
  "Import-Module ($PSHOME + '\\Modules\\WebAdministration\\WebAdministration.psd1') -ErrorAction Stop";

/**
 * Reads the owner SID of a path via .NET's `ObjectSecurity.GetOwner`,
 * translated to a `SecurityIdentifier` rather than an `NTAccount`.
 * Requesting the SID type directly (instead of reading the display name
 * `Get-Acl` normally prints and translating it back) means the result is
 * correct even on a localized host and even for an owner whose display
 * name cannot be resolved (an orphaned SID from a deleted account).
 *
 * `icacls /save` was evaluated for this and rejected: its saved SDDL only
 * ever contains the `D:` (DACL) component on this codebase's target OS
 * versions, never `O:` (owner), so owner cannot be recovered from it.
 *
 * App Control and AppLocker run this command in PowerShell's Constrained
 * Language Mode, which refuses that method call. There the script returns the
 * security descriptor text instead, and `parseSddlOwnerSid` reads its owner.
 *
 * The path is passed through an environment variable rather than
 * interpolated into the PowerShell command string, so a path containing
 * quotes or `$` cannot affect what the script executes.
 *
 * `LOAD_SYSTEM_MODULES` provides `Get-Acl`. `PSModulePath` is also deleted from
 * the child environment: a value inherited from PowerShell 7 lists modules that
 * Windows PowerShell 5.1 cannot load.
 *
 * @param {string} targetPath
 * @param {{ spawn?: Function }} [options]
 * @returns {string} the owner SID
 */
function readWindowsOwnerSid(targetPath, { spawn = spawnSync } = {}) {
  const script =
    LOAD_SYSTEM_MODULES +
    "$p = $env:TOKENTIMER_ACL_PATH; " +
    "$acl = Get-Acl -LiteralPath $p -ErrorAction Stop; " +
    "if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { " +
    "$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value " +
    "} else { 'sddl=' + $acl.Sddl }";
  const env = { ...process.env, TOKENTIMER_ACL_PATH: targetPath };
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === "psmodulepath") delete env[key];
  }
  // Do not rely on the service PATH, which may omit WindowsPowerShell or
  // resolve a different executable ahead of the Windows component.
  const powershell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const result = spawn(
    powershell,
    ["-NoProfile", "-NonInteractive", "-Command", script],
    {
      encoding: "utf8",
      windowsHide: true,
      timeout: 30000,
      env,
    },
  );
  if (!result || (result.error && result.error.code === "ENOENT")) {
    throw buildError(
      "powershell is not available on this host, so the owner of " +
        `${targetPath} cannot be verified; refusing to trust an unverifiable owner`,
    );
  }
  if (result.error) {
    throw buildError(
      `powershell failed to run while reading the owner of ${targetPath}: ${result.error.message}`,
    );
  }
  if (result.status !== 0) {
    throw buildError(
      `powershell exited ${result.status} while reading the owner of ${targetPath}: ` +
        `${String(result.stderr || "").trim()}`,
    );
  }
  const output = String(result.stdout || "").trim();
  const owner = output.startsWith("sddl=")
    ? parseSddlOwnerSid(output.slice("sddl=".length))
    : /^S-1-\d+(?:-\d+)+$/.exec(output)?.[0];
  if (!owner) {
    throw buildError(`could not parse an owner SID for ${targetPath}`);
  }
  return owner;
}

/**
 * Reads the owner SID from a full security descriptor (`O:...G:...D:...`).
 *
 * An alias is accepted only when it names one fixed SID. `LA` is excluded: it
 * is one specific account whose SID depends on the machine, and the DACL
 * mapping to the Administrators group would trust an owner that the direct SID
 * check refuses.
 *
 * @param {string} sddl
 * @returns {string|null} the owner SID, or null when it is absent or ambiguous
 */
function parseSddlOwnerSid(sddl) {
  const match = /^O:(S-1-\d+(?:-\d+)+|[A-Z]{2})(?=[GDS]:|$)/.exec(sddl);
  if (!match) return null;
  if (match[1].startsWith("S-1-")) return match[1];
  if (match[1] === "LA" || !Object.hasOwn(SDDL_ALIAS_SIDS, match[1])) return null;
  return SDDL_ALIAS_SIDS[match[1]];
}

/**
 * Validates that a path's owner SID is inside the trusted allowlist,
 * raising with the same fail-closed severity as a foreign DACL entry: an
 * untrusted owner can rewrite the DACL at will (`WRITE_DAC`/`WRITE_OWNER`
 * semantics), which makes a DACL check that ignores the owner no
 * protection at all.
 *
 * Each read starts PowerShell, which can take more than a second. An appliance
 * validation needs about twenty of them within its 30-second limit, so a
 * trusted owner is reused for one minute while the object stays unchanged. The
 * callers still read the DACL at every check. An untrusted owner or a failed
 * read is never kept.
 *
 * @param {string} targetPath
 * @param {Set<string>} allowed
 * @param {{ label?: string, spawn?: Function, useCache?: boolean, now?: () => number }} [options]
 * @returns {string} the validated owner SID
 */
function assertTrustedOwner(
  targetPath,
  allowed,
  { label = targetPath, spawn = spawnSync, useCache = spawn === spawnSync, now = Date.now } = {},
) {
  const checkedAt = now();
  const state = useCache ? settledFileState(targetPath, checkedAt) : null;
  const known = state === null ? undefined : verifiedOwners.get(state);
  const age = known ? checkedAt - known.checkedAt : -1;
  if (age >= 0 && age < OWNER_REUSE_MS && allowed.has(known.ownerSid)) return known.ownerSid;
  const ownerSid = readWindowsOwnerSid(targetPath, { spawn });
  if (!allowed.has(ownerSid)) {
    throw buildError(
      `refusing to use ${label}: its owner is ${ownerSid}, which is not one ` +
        "of the trusted owners (the agent's own identity, SYSTEM, or " +
        "Administrators); an untrusted owner can rewrite the ACL at will, " +
        "which makes the DACL check above meaningless",
    );
  }
  if (state !== null && settledFileState(targetPath, checkedAt) === state) {
    if (verifiedOwners.size >= OWNER_CACHE_LIMIT) verifiedOwners.clear();
    verifiedOwners.set(state, { ownerSid, checkedAt });
  }
  return ownerSid;
}

/**
 * Verifies that a path's DACL grants nothing outside the allowlist. Every
 * failure mode (unreadable ACL, unparseable SDDL, an extra principal) raises,
 * so a caller can never mistake "could not check" for "checked and fine".
 *
 * `requireProtected` is for paths the agent creates itself, where inheritance
 * removal is guaranteed. It stays off for operator-provided credential files:
 * a file that inherits owner-plus-SYSTEM from a locked-down parent is exactly
 * as confidential as one with an explicit DACL, and refusing it would be a
 * false rejection. The principal allowlist is the security property; the
 * protected flag is a durability-of-intent property.
 *
 * @param {string} targetPath
 * @param {{ label?: string, requireProtected?: boolean, spawn?: Function, fsImpl?: typeof fs, tmpDir?: string }} [options]
 * @returns {{ mechanism: "windows-acl", principals: string[], protectedDacl: boolean, sddl: string }}
 */
function assertWindowsAcl(
  targetPath,
  {
    label = targetPath,
    requireProtected = false,
    spawn = spawnSync,
    fsImpl = fs,
    tmpDir,
  } = {},
) {
  const sddl = readWindowsSddl(targetPath, { spawn, fsImpl, tmpDir });
  const parsed = parseDaclSddl(sddl);
  const allowed = allowedPrincipals(currentUserSid({ spawn }));

  if (requireProtected && !parsed.protectedDacl) {
    throw buildError(
      `refusing to use ${label}: its ACL still inherits from its parent ` +
        "directory (run icacls with /inheritance:r, or let the agent create it)",
    );
  }
  if (parsed.aces.length === 0) {
    throw buildError(
      `refusing to use ${label}: its DACL is empty or could not be read, so ` +
        "the agent cannot confirm who has access",
    );
  }
  const foreign = parsed.aces
    .filter((ace) => !allowed.has(ace.sid))
    .map((ace) => ace.sid);
  if (foreign.length > 0) {
    throw buildError(
      `refusing to use ${label}: its ACL grants access to ` +
        `${foreign.join(", ")} (only the agent's own identity, SYSTEM and ` +
        "Administrators are allowed)",
    );
  }
  assertTrustedOwner(targetPath, allowed, { label, spawn });
  return {
    mechanism: "windows-acl",
    principals: parsed.aces.map((ace) => ace.sid),
    protectedDacl: parsed.protectedDacl,
    sddl,
  };
}

/**
 * Applies the strongest permission the platform can express: POSIX modes on
 * POSIX hosts, a restricted ACL on win32. Unlike the previous best-effort
 * chmod, a failure here propagates.
 *
 * @param {string} targetPath
 * @param {{ kind?: "file"|"directory", mode?: number, includeAdministrators?: boolean, platform?: string, spawn?: Function, fsImpl?: typeof fs }} [options]
 * @returns {{ mechanism: "posix-mode"|"windows-acl", principals?: string[], mode?: number }}
 */
function applyRestrictivePermissions(
  targetPath,
  {
    kind = "file",
    mode,
    platform = process.platform,
    spawn = spawnSync,
    fsImpl = fs,
    tmpDir,
    includeAdministrators = false,
  } = {},
) {
  if (isWindows(platform)) {
    return applyWindowsAcl(targetPath, { kind, spawn, fsImpl, tmpDir, includeAdministrators });
  }
  const posixMode =
    typeof mode === "number" ? mode : kind === "directory" ? DIRECTORY_MODE : FILE_MODE;
  fsImpl.chmodSync(targetPath, posixMode);
  return { mechanism: "posix-mode", mode: posixMode };
}

/**
 * Verifies that a path the agent is about to read secrets from is not exposed
 * to other principals. POSIX: regular non-symlink file, no group/other bits,
 * owned by this user or root. win32: allowlisted DACL.
 *
 * @param {string} targetPath
 * @param {{ label: string, requireProtected?: boolean, platform?: string, spawn?: Function, fsImpl?: typeof fs, tmpDir?: string }} options
 * @returns {{ mechanism: "posix-mode"|"windows-acl" }}
 */
function assertRestrictivePermissions(
  targetPath,
  {
    label,
    requireProtected = false,
    platform = process.platform,
    spawn = spawnSync,
    fsImpl = fs,
    tmpDir,
  } = {},
) {
  const name = label || targetPath;
  let stats;
  try {
    stats = fsImpl.lstatSync(targetPath);
  } catch (err) {
    throw new Error(
      `tokentimer-agent: failed to stat ${name} ${targetPath}: ${err.message}`,
    );
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new Error(
      `tokentimer-agent: ${name} ${targetPath} must be a regular non-symlink file`,
    );
  }

  if (isWindows(platform)) {
    assertWindowsAcl(targetPath, {
      label: `${name} ${targetPath}`,
      requireProtected,
      spawn,
      fsImpl,
      tmpDir,
    });
    return { mechanism: "windows-acl" };
  }

  if ((stats.mode & 0o077) !== 0) {
    throw new Error(
      `tokentimer-agent: refusing to read ${name} ${targetPath}: ` +
        "it is readable by group/other (chmod 600 it)",
    );
  }
  if (typeof process.getuid === "function") {
    const uid = process.getuid();
    if (stats.uid !== uid && stats.uid !== 0) {
      throw new Error(
        `tokentimer-agent: refusing to read ${name} ${targetPath}: ` +
          "it is not owned by the agent user or root",
      );
    }
  }
  return { mechanism: "posix-mode" };
}

/** Default service name for installations made before generation isolation. */
const SERVICE_NAME = "TokenTimerAgent";
const GENERATION_SERVICE_NAME = /^TokenTimerAgent-[a-f0-9]{64}$/;

// Constrained Language Mode refuses the .NET registry and hashing calls of the
// second part, so the first part uses the registry provider. It cannot compute
// the digest: the write call receives the owner that Node.js approved, reads
// the value again and removes only the token entries.
const WINDOWS_BOOTSTRAP_REGISTRY_SCRIPT = String.raw`
$ErrorActionPreference = 'Stop'
${LOAD_SYSTEM_MODULES}
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
  try {
    $expected = $env:TOKENTIMER_BOOTSTRAP_REGISTRY_SNAPSHOT
    $path = 'Registry::HKEY_LOCAL_MACHINE\' + $env:TOKENTIMER_BOOTSTRAP_REGISTRY_SUBKEY
    if (!(Test-Path -LiteralPath $path)) { '{"state":"missing"}'; return }
    $entries = (Get-ItemProperty -LiteralPath $path).Environment
    if ($null -eq $entries) { '{"state":"missing"}'; return }
    if ($entries -isnot [string[]] -or $entries.Count -eq 0 -or
        @($entries | Where-Object { $_ -notmatch '^[^=]+=' -or $_ -match '[\0\r\n]' }).Count -ne 0) {
      '{"state":"invalid"}'; return
    }
    $owners = @($entries | Where-Object { $_ -like 'TOKENTIMER_AGENT_CONFIG_DIR=*' })
    if ($owners.Count -ne 1) { '{"state":"owner-mismatch"}'; return }
    $owner = $owners[0].Substring('TOKENTIMER_AGENT_CONFIG_DIR='.Length)
    $isToken = { $_ -like 'TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=*' -or $_ -like 'TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID=*' }
    $hasToken = @($entries | Where-Object $isToken).Count -ne 0
    if (!$expected) {
      # Code units keep the path intact on any console code page.
      @{state='ready'; ownerCodeUnits=[int[]][char[]]$owner; hasToken=$hasToken} | ConvertTo-Json -Compress
      return
    }
    if (!$hasToken -or ('owner=' + $owner) -cne $expected) { '{"state":"changed"}'; return }
    $retained = [string[]]@($entries | Where-Object { !(& $isToken) })
    Set-ItemProperty -LiteralPath $path -Name Environment -Type MultiString -Value $retained
    $written = @((Get-ItemProperty -LiteralPath $path).Environment | Where-Object $isToken)
    if ($written.Count -ne 0) { '{"state":"unavailable"}'; return }
    '{"state":"cleared"}'
  } catch {
    '{"state":"unavailable"}'
  }
  return
}
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$expected = $env:TOKENTIMER_BOOTSTRAP_REGISTRY_SNAPSHOT
$write = ![string]::IsNullOrEmpty($expected)
$ordinal = [StringComparison]::OrdinalIgnoreCase
$ownerPrefix = 'TOKENTIMER_AGENT_CONFIG_DIR='
$key = $null
try {
  $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($env:TOKENTIMER_BOOTSTRAP_REGISTRY_SUBKEY, $write)
  if ($null -eq $key) { '{"state":"missing"}'; return }
  $entries = $key.GetValue('Environment', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
  if ($null -eq $entries) { '{"state":"missing"}'; return }
  if ($key.GetValueKind('Environment') -ne [Microsoft.Win32.RegistryValueKind]::MultiString -or $entries -isnot [string[]] -or $entries.Count -eq 0) {
    '{"state":"invalid"}'; return
  }
  foreach ($entry in $entries) {
    if ([string]::IsNullOrEmpty($entry) -or $entry.IndexOf('=') -le 0 -or $entry -match '[\0\r\n]') {
      '{"state":"invalid"}'; return
    }
  }
  $owners = @($entries | Where-Object { $_.StartsWith($ownerPrefix, $ordinal) })
  if ($owners.Count -ne 1) { '{"state":"owner-mismatch"}'; return }
  $retained = [string[]]@($entries | Where-Object {
    !$_.StartsWith('TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=', $ordinal) -and
    !$_.StartsWith('TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID=', $ordinal)
  })
  $digest = $null
  if ($retained.Count -ne $entries.Count) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
      $encoding = [Text.UnicodeEncoding]::new($false, $false, $true)
      $digest = [Convert]::ToBase64String($sha.ComputeHash($encoding.GetBytes([string]::Join([string][char]0, $entries))))
    } finally { $sha.Dispose() }
  }
  if (!$write) {
    @{state='ready'; owner=$owners[0].Substring($ownerPrefix.Length); digest=$digest} | ConvertTo-Json -Compress
    return
  }
  if ($digest -cne $expected) { '{"state":"changed"}'; return }
  $key.SetValue('Environment', $retained, [Microsoft.Win32.RegistryValueKind]::MultiString)
  '{"state":"cleared"}'
} catch {
  '{"state":"unavailable"}'
} finally {
  if ($null -ne $key) { $key.Dispose() }
}
`;

const WINDOWS_BOOTSTRAP_REGISTRY_COMMAND = Buffer.from(WINDOWS_BOOTSTRAP_REGISTRY_SCRIPT, "utf16le").toString("base64");

/**
 * Remove the consumed bootstrap token and ID from the owning Windows service.
 * Keep the typed Unicode REG_MULTI_SZ in PowerShell and compare a snapshot
 * before the write. Only the owner path, snapshot digest and bounded state
 * cross the subprocess boundary. Opening an existing subkey cannot create it.
 *
 * Best-effort and Windows-only: failures are reported without raw registry
 * contents or native errors so they cannot fail registration or expose secrets.
 *
 * @param {{ configDir: string, serviceName?: string, spawn?: Function, platform?: string }} options
 * @returns {{ attempted: boolean, cleared: boolean, reason?: string }}
 */
function clearWindowsServiceBootstrapToken({
  configDir,
  serviceName = SERVICE_NAME,
  spawn = spawnSync,
  platform = process.platform,
} = {}) {
  if (!isWindows(platform)) {
    return { attempted: false, cleared: false, reason: "not running on Windows" };
  }

  if (serviceName !== SERVICE_NAME && (typeof serviceName !== "string" ||
      serviceName.length !== SERVICE_NAME.length + 65 || !GENERATION_SERVICE_NAME.test(serviceName))) {
    return { attempted: false, cleared: false, reason: "invalid Windows service name" };
  }
  const serviceRegistryKey = `SYSTEM\\CurrentControlSet\\Services\\${serviceName}`;

  const normalizeOwnedPath = (value) => {
    if (typeof value !== "string" || /[\0\r\n]/.test(value) ||
        !/^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/]+[\\/][^\\/]+(?:[\\/]|$))/.test(value) ||
        /^\\\\[?.]\\/.test(value)) return null;
    const normalized = path.win32.normalize(value);
    return normalized === path.win32.parse(normalized).root ? normalized : normalized.replace(/\\+$/, "");
  };
  const callerPath = normalizeOwnedPath(configDir);
  if (!callerPath) return { attempted: false, cleared: false, reason: "caller config directory is not an unambiguous absolute Windows path" };

  const runRegistry = (expected = "") => {
    const env = { ...process.env };
    for (const key of Object.keys(env)) {
      if (/^(?:PSMODULEPATH|TOKENTIMER_BOOTSTRAP_REGISTRY_(?:SUBKEY|SNAPSHOT)|TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?)$/i.test(key)) {
        delete env[key];
      }
    }
    env.TOKENTIMER_BOOTSTRAP_REGISTRY_SUBKEY = serviceRegistryKey;
    env.TOKENTIMER_BOOTSTRAP_REGISTRY_SNAPSHOT = expected;
    const powershell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    try {
      const result = spawn(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", WINDOWS_BOOTSTRAP_REGISTRY_COMMAND], {
        encoding: "utf8",
        windowsHide: true,
        timeout: 30000,
        stdio: ["ignore", "pipe", "ignore"],
        env,
      });
      if (result?.error?.code === "ENOENT") return { state: "powershell-missing" };
      if (result?.error || result?.status !== 0) return { state: "unavailable" };
      return JSON.parse(result.stdout) ?? { state: "unavailable" };
    } catch (error) {
      return { state: error?.code === "ENOENT" ? "powershell-missing" : "unavailable" };
    }
  };
  const refused = (reason) => ({ attempted: true, cleared: false, reason });
  const snapshot = runRegistry();
  if (snapshot.state === "ready" && Array.isArray(snapshot.ownerCodeUnits)) {
    snapshot.owner = String.fromCharCode(...snapshot.ownerCodeUnits);
    snapshot.confirmation = snapshot.hasToken === true ? `owner=${snapshot.owner}` : null;
  } else if (snapshot.state === "ready") {
    snapshot.confirmation = snapshot.digest;
  }
  switch (snapshot.state) {
    case "missing": return refused("no service Environment registry value is present");
    case "invalid": return refused("service Environment is not an unambiguous REG_MULTI_SZ");
    case "owner-mismatch": return refused("service config directory does not match this agent");
    case "powershell-missing": return refused("PowerShell is not available on this host");
    case "ready": break;
    default: return refused("could not read the Windows service Environment");
  }
  if (normalizeOwnedPath(snapshot.owner) !== callerPath) {
    return refused("service config directory does not match this agent");
  }
  if (snapshot.confirmation === null) return refused("registry value already has no token");
  if (typeof snapshot.confirmation !== "string" ||
      (!snapshot.ownerCodeUnits && !/^[A-Za-z0-9+/]{43}=$/.test(snapshot.confirmation))) {
    return refused("could not read the Windows service Environment");
  }

  const updated = runRegistry(snapshot.confirmation);
  if (updated.state === "cleared") return { attempted: true, cleared: true };
  if (["changed", "invalid", "missing", "owner-mismatch"].includes(updated.state)) {
    return refused("service Environment changed before the registry update");
  }
  return refused("could not update the Windows service Environment");
}

module.exports = {
  ADMINISTRATORS_SID,
  LOAD_IIS_MODULE,
  LOAD_SYSTEM_MODULES,
  SYSTEM_SID,
  applyRestrictivePermissions,
  applyWindowsAcl,
  assertRestrictivePermissions,
  assertTrustedOwner,
  assertWindowsAcl,
  clearWindowsServiceBootstrapToken,
  currentUserSid,
  isWindows,
  parseDaclSddl,
  readWindowsOwnerSid,
  readWindowsSddl,
  resetPlatformCaches,
  windowsSystem32Tool,
};
