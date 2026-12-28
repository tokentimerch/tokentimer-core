"use strict";

function normalizeVaultKvScanPrefix(mountPath, pathPrefix) {
  const prefix = typeof pathPrefix === "string" ? pathPrefix.replace(/^\/+|\/+$/g, "") : "";
  const mountName = typeof mountPath === "string" ? mountPath.replace(/\/$/, "") : "";
  if (!mountName) return prefix;
  if (prefix === mountName) return "";
  return prefix.startsWith(`${mountName}/`)
    ? prefix.slice(mountName.length + 1)
    : prefix;
}

function isUnambiguousPath(path) {
  return path.split("/").every((segment) =>
    segment && segment !== "." && segment !== ".." && !/[%\\\x00-\x1f\x7f]/u.test(segment),
  );
}

function vaultKvCleanupPathPrefix(dimensions) {
  const { mount, pathPrefix, vaultPathPrefixMountRelative } = dimensions || {};
  // Null identifies an enumerated mount root. Undefined means the scan cannot
  // prove the scope even when it was recorded as complete.
  if (typeof mount !== "string" || !isUnambiguousPath(mount.replace(/\/$/, ""))) return undefined;
  if (pathPrefix == null || pathPrefix === "") return null;
  if (typeof pathPrefix !== "string") return undefined;
  const prefix = vaultPathPrefixMountRelative === true
    ? pathPrefix
    : normalizeVaultKvScanPrefix(mount, pathPrefix);
  if (!prefix) return null;
  return isUnambiguousPath(prefix) ? prefix : undefined;
}

module.exports = { normalizeVaultKvScanPrefix, vaultKvCleanupPathPrefix };
