"use strict";

const { execFileSync } = require("node:child_process");
const { lstatSync } = require("node:fs");
const path = require("node:path");

const probeHost = path.join(__dirname, "..", "..", "bin", "tokentimer-agent-host-amd64.exe");

function probeNativeWindowsAmd64({
  platform = process.platform,
  arch = process.arch,
  stat = lstatSync,
  run = execFileSync,
} = {}) {
  // Node's arch identifies the runtime binary, including under emulation.
  if (platform !== "win32" || arch !== "x64") return false;

  try {
    const info = stat(probeHost);
    if (!info.isFile() || info.isSymbolicLink()) return false;
    const result = run(probeHost, ["--check-native-amd64"], {
      encoding: "utf8",
      maxBuffer: 256,
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 1000,
      windowsHide: true,
    });
    return result === "windows-native-amd64-v1\n";
  } catch {
    return false;
  }
}

let nativeWindowsAmd64;

function isNativeWindowsAmd64() {
  nativeWindowsAmd64 ??= probeNativeWindowsAmd64();
  return nativeWindowsAmd64;
}

module.exports = { isNativeWindowsAmd64, probeNativeWindowsAmd64 };
