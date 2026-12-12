"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { test } = require("node:test");
const { probeNativeWindowsAmd64 } = require("./store-platform.js");

const regularFile = () => ({ isFile: () => true, isSymbolicLink: () => false });

test("the package host is queried by absolute path with a bounded argument and exact response", () => {
  assert.equal(probeNativeWindowsAmd64({
    platform: "win32", arch: "x64", stat: regularFile,
    run(executable, args, options) {
      assert.equal(executable, path.resolve(__dirname, "../../bin/tokentimer-agent-host-amd64.exe"));
      assert.deepEqual(args, ["--check-native-amd64"]);
      assert.equal(options.timeout, 1000);
      assert.equal(options.windowsHide, true);
      return "windows-native-amd64-v1\n";
    },
  }), true);
});

test("ARM64, unknown runtime architecture and other operating systems never start the host", () => {
  let probes = 0;
  const run = () => { probes++; };
  for (const [platform, arch] of [["win32", "arm64"], ["win32", ""], ["linux", "x64"], ["darwin", "x64"]]) {
    assert.equal(probeNativeWindowsAmd64({ platform, arch, stat: regularFile, run }), false);
  }
  assert.equal(probes, 0);
});

test("legacy host binaries, failures, ambiguous output and linked executables fail closed", () => {
  const options = { platform: "win32", arch: "x64", stat: regularFile };
  for (const result of ["amd64\n", "", "windows-native-amd64-v1\nextra\n"]) {
    assert.equal(probeNativeWindowsAmd64({ ...options, run: () => result }), false);
  }
  assert.equal(probeNativeWindowsAmd64({ ...options, run() { throw new Error("timeout or nonzero exit"); } }), false);
  assert.equal(probeNativeWindowsAmd64({ ...options, stat() { throw new Error("missing host"); } }), false);
  let invoked = false;
  assert.equal(probeNativeWindowsAmd64({
    ...options, stat: () => ({ isFile: () => true, isSymbolicLink: () => true }),
    run() { invoked = true; },
  }), false);
  assert.equal(invoked, false);
});
