"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { collect, OWNED } = require("./windows-signing-targets.cjs");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "agent-sign-targets-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const name of [...OWNED, "runtime/amd64/node.exe"]) {
    const file = path.join(root, ...name.split("/"));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, "fixture");
  }
  return root;
}

test("selects every first-party executable and leaves the Node runtime untouched", t => {
  const root = fixture(t);
  const list = collect(root, "amd64");
  assert.equal(list.length, 14);
  assert.ok(list.includes(path.join(root, "src/windows-cert-store/find-predecessor.ps1")));
  assert.ok(list.includes(path.join(root, "src/windows-cert-store/inspect-pending-request.ps1")));
  assert.ok(list.includes(path.join(root, "src/windows-cert-store/inspect-store.ps1")));
  assert.ok(list.every(name => !name.toLowerCase().endsWith("node.exe")));
});

test("generic release requires both architectures and excludes runtime and launcher", t => {
  const root = fixture(t);
  const runtime = path.join(root, "runtime", "amd64", "node.exe");
  assert.throws(() => collect(root, "generic"), /Unsupported|Unexpected/);
  fs.unlinkSync(runtime);
  assert.equal(collect(root, "generic").length, 14);
  const launcher = path.join(root, "tokentimer-agent-launcher.exe");
  fs.writeFileSync(launcher, "fixture");
  assert.throws(() => collect(root, "generic"), /Unexpected/);
  fs.unlinkSync(launcher);
  fs.unlinkSync(path.join(root, "bin", "tokentimer-agent-host-arm64.exe"));
  assert.throws(() => collect(root, "generic"), /missing/);
});

test("the release Store-only connector must be present and signed", t => {
  const root = fixture(t);
  fs.unlinkSync(path.join(root, "runtime/amd64/node.exe"));
  const manifest = path.join(root, "src/capabilities/qualified-capabilities.json");
  fs.mkdirSync(path.dirname(manifest), { recursive: true });
  fs.writeFileSync(manifest, JSON.stringify({ qualified: ["windows-material-store-only-v1"] }));
  const connector = path.join(root, "src/windows-material/store-connector.ps1");
  assert.throws(() => collect(root, "generic"), /missing/);
  fs.writeFileSync(connector, "fixture");
  const files = collect(root, "generic");
  assert.equal(files.length, OWNED.length + 1);
  assert.ok(files.includes(connector));
});

test("fails closed for unexpected, missing or linked executable material", async t => {
  await t.test("unexpected executable", t => {
    const root = fixture(t);
    fs.writeFileSync(path.join(root, "extra.exe"), "unknown");
    assert.throws(() => collect(root, "amd64"), /Unexpected/);
  });
  await t.test("unexpected PowerShell modules and data files", t => {
    for (const extension of ["psm1", "psd1"]) {
      const root = fixture(t);
      fs.writeFileSync(path.join(root, `extra.${extension}`), "unknown");
      assert.throws(() => collect(root, "amd64"), /Unexpected/);
    }
  });
  await t.test("unsupported Windows executable scripts", t => {
    for (const extension of ["cmd", "bat", "vbs", "vbe", "wsf", "hta"]) {
      const root = fixture(t);
      fs.writeFileSync(path.join(root, `extra.${extension}`), "unknown");
      assert.throws(() => collect(root, "amd64"), /Unsupported Windows executable script/);
    }
  });
  await t.test("unsupported native formats, including case variations", t => {
    for (const extension of ["dll", "COM", "node", "msi", "sys", "scr", "ocx", "cpl", "drv", "efi", "msp", "msix", "msixbundle", "appx", "appxbundle", "pif", "xll", "ax", "acm", "tsp", "ime"]) {
      const root = fixture(t);
      fs.writeFileSync(path.join(root, `extra.${extension}`), "unknown");
      assert.throws(() => collect(root, "amd64"), /Unsupported Windows native executable/);
    }
  });
  await t.test("rejects a renamed PE but accepts ordinary JavaScript", t => {
    const root = fixture(t);
    const file = path.join(root, "extra.js");
    fs.writeFileSync(file, "console.log('agent JavaScript')");
    assert.equal(collect(root, "amd64").length, OWNED.length);
    const executable = Buffer.alloc(128);
    executable.write("MZ");
    executable.writeUInt32LE(64, 0x3c);
    executable.write("PE\0\0", 64, "ascii");
    fs.writeFileSync(file, executable);
    assert.throws(() => collect(root, "amd64"), /Unsupported Windows native executable/);
  });
  await t.test("missing installer or Store script", t => {
    for (const missing of ["scripts/install-agent.ps1", "src/windows-cert-store/inspect-store.ps1"]) {
      const root = fixture(t);
      fs.unlinkSync(path.join(root, missing));
      assert.throws(() => collect(root, "amd64"), /missing/);
    }
  });
  await t.test("wrong runtime architecture", t => {
    const root = fixture(t);
    assert.throws(() => collect(root, "arm64"), /missing/);
  });
  await t.test("hard link", t => {
    const root = fixture(t);
    const source = path.join(root, "bin", "tokentimer-agent-host-amd64.exe");
    fs.linkSync(source, path.join(root, "linked.txt"));
    assert.throws(() => collect(root, "amd64"), /Nonregular/);
  });
});

test("preflight requires an independently configured public profile, issuer and runtime pin", t => {
  const root = fixture(t);
  const output = path.join(root, "output.txt");
  const runtimeHash = crypto.createHash("sha256").update("fixture").digest("hex");
  const env = { ...process.env, TT_SIGNING_PACKAGE_ROOT: root, TT_SIGNING_ARCHITECTURE: "amd64",
    TT_SIGNING_NODE_EXPECTED: runtimeHash, TT_SIGNING_ISSUER_SHA256: "b".repeat(64),
    TT_SIGNING_PROFILE_EKU: "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583", GITHUB_OUTPUT: output };
  const run = patch => spawnSync(process.execPath, [require.resolve("./windows-signing-targets.cjs")], { env: { ...env, ...patch }, encoding: "utf8" });
  assert.equal(run({}).status, 0);
  assert.match(fs.readFileSync(output, "utf8"), new RegExp(`node_sha256=${runtimeHash}`));
  for (const patch of [
    { TT_SIGNING_NODE_EXPECTED: "a".repeat(64) },
    { TT_SIGNING_ISSUER_SHA256: "" },
    { TT_SIGNING_PROFILE_EKU: "1.3.6.1.4.1.311.97.1.0" },
    { TT_SIGNING_PROFILE_EKU: "1.3.6.1.4.1.311.97.1.3.1.123.456" },
    { TT_SIGNING_PACKAGE_ROOT: `${root},evil` },
  ]) assert.notEqual(run(patch).status, 0);
});

test("signs one standalone script beside the package and never an arbitrary file", t => {
  const root = fixture(t);
  const beside = fs.mkdtempSync(path.join(os.tmpdir(), "agent-sign-script-"));
  t.after(() => fs.rmSync(beside, { recursive: true, force: true }));
  const script = path.join(beside, "verify-agent.ps1");
  fs.writeFileSync(script, "fixture");
  const output = path.join(beside, "output.txt");
  const run = file => {
    fs.writeFileSync(output, "");
    const result = spawnSync(process.execPath, [require.resolve("./windows-signing-targets.cjs")], { cwd: beside, encoding: "utf8", env: {
      ...process.env, TT_SIGNING_PACKAGE_ROOT: root, TT_SIGNING_ARCHITECTURE: "generic", TT_SIGNING_STANDALONE_SCRIPT: file,
      TT_SIGNING_ISSUER_SHA256: "b".repeat(64), TT_SIGNING_PROFILE_EKU: "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583",
      GITHUB_OUTPUT: output } });
    return { status: result.status, files: fs.readFileSync(output, "utf8").split("\n").slice(1, -3) };
  };
  fs.unlinkSync(path.join(root, "runtime/amd64/node.exe"));
  const packaged = collect(root, "generic");
  assert.deepEqual(run(""), { status: 0, files: packaged });
  assert.deepEqual(run(script.split(path.sep).join("/")), { status: 0, files: [...packaged, script] });
  const other = path.join(beside, "verify-agent.exe");
  fs.writeFileSync(other, "fixture");
  const comma = path.join(beside, "signed,script.ps1");
  const directory = path.join(beside, "directory.ps1");
  fs.writeFileSync(comma, "fixture");
  fs.mkdirSync(directory);
  for (const file of [comma, directory, other, path.join(beside, "missing.ps1"), "verify-agent.ps1", beside, path.join(root, "scripts/install-agent.ps1"),
    `${script}\n${other}`]) assert.deepEqual(run(file), { status: 1, files: [] }, file);
  fs.linkSync(script, path.join(beside, "linked.ps1"));
  assert.equal(run(script).status, 1);
});
