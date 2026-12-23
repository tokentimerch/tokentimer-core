"use strict";
// Supporting oracle tests only: no Windows service, certificate or native child.
const test = require("node:test"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path");
const helper = require("../tests/e2e/helpers/certops-windows-installed-paths");
const { writeOwnedInstallerAdapter, refusedUnreadableSource } = require("../tests/e2e/windows-real-journey");
const { installerEnvironment } = require("../tests/e2e/helpers/certops-windows-rename-refusal");
const { refusedSourceJunction } = require("../tests/e2e/helpers/certops-windows-source-junction");

test("installer fault fixtures pass native architecture without inheriting unrelated settings", () => {
  const env = { PATH: "tools", PROCESSOR_ARCHITECTURE: "AMD64", NODE_OPTIONS: "private", PSModulePath: "private", TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: "private" };
  assert.deepEqual(installerEnvironment(env), { PATH: "tools", PROCESSOR_ARCHITECTURE: "AMD64" });
  assert.deepEqual(installerEnvironment({ PROCESSOR_ARCHITECTURE: "x86", PROCESSOR_ARCHITEW6432: "ARM64" }),
    { PROCESSOR_ARCHITECTURE: "x86", PROCESSOR_ARCHITEW6432: "ARM64" });
  assert.deepEqual(installerEnvironment({}), {});
});

test("the expected job profile matches the snapshot stored by the API", () => {
  const { deriveRenewalProfileFromIssuedCertificate } = require("../apps/api/services/certops/renewalProfileDerivation");
  const { resolveRenewalProfileSnapshot } = require("../apps/api/services/certops/renewalProfile");
  const domain = "agent.example.test";
  const renewalProfile = deriveRenewalProfileFromIssuedCertificate({
    payload: {
      caEndpoint: "https://127.0.0.1:14000/dir", commandRef: "qualification-acmesh", acmeKind: "acme.sh",
      dnsProvider: "pebble-challtestsrv", dnsZone: "example.test", keyAlgorithm: "rsa", keySize: 2048,
      verifyHost: "127.0.0.1", verifyPort: 8443,
      target: { type: "windows-iis", reference: "iis", store: "My", binding: { site: "Fixture", port: 8443, sniHost: domain } },
    },
    certificate: { commonName: domain, subjectAltNames: [domain] },
  });
  const row = { id: 7, name: "Stored profile", public_metadata: { renewalProfile } };
  const snapshot = resolveRenewalProfileSnapshot({ id: 1, profile_id: row.id, profile_name: row.name, profile_public_metadata: row.public_metadata });
  assert.notDeepEqual(snapshot, renewalProfile);
  assert.deepEqual(snapshot, helper.jobRenewalProfile(row));
});

test("installer source failures must identify the owned fixture and exact preflight", () => {
  const prefix = "install-agent: ERROR: use a verified package extracted into a protected directory (";
  const token = "a".repeat(32);
  const link = prefix + "refusing linked or unexpected installation path: C:\\owned\\qualification-source-junction-" + token + ")\r\n";
  const file = prefix + "Exception calling \"OpenRead\" with \"1\" argument(s): \"Access to the path 'C:\\owned\\qualification-copy-denied.txt' is denied.\")\r\n";
  assert.equal(refusedSourceJunction(link, token), true);
  assert.equal(refusedSourceJunction(link, "b".repeat(32)), false);
  assert.equal(refusedUnreadableSource(file), true);
  for (const other of ["", "unsupported architecture", "failed to stage the agent package", link.slice(prefix.length), file.slice(prefix.length)]) {
    assert.equal(refusedSourceJunction(other, token), false);
    assert.equal(refusedUnreadableSource(other), false);
  }
  assert.equal(refusedUnreadableSource(file.replace("OpenRead", "Write")), false);
  assert.equal(refusedUnreadableSource(file.replace("qualification-copy-denied", "unrelated")), false);
});

function withInstallerPackage(t, source, manifest = {}) {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-adapter-"));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  fs.mkdirSync(path.join(fixture, "scripts"));
  fs.writeFileSync(path.join(fixture, "package.json"), JSON.stringify(manifest));
  const original = path.join(fixture, "scripts/install-agent.ps1");
  fs.writeFileSync(original, source);
  return { fixture, original };
}

test("qualification Node is a fresh copy and only its child PATH selects it", (t) => {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-node-fixture-"));
  t.after(() => fs.rmSync(fixture, { recursive: true, force: true }));
  const root = path.join(fixture, "owned runtime");
  fs.mkdirSync(root);
  const original = path.join(fixture, "workflow-node.exe");
  const contents = Buffer.from([0x4d, 0x5a, 0x00, 0xff]);
  fs.writeFileSync(original, contents);
  const staged = helper.stageQualificationNode(root, original);
  assert.equal(staged.executable, path.join(root, "node.exe"));
  assert.deepEqual(fs.readFileSync(staged.executable), contents);
  assert.deepEqual(fs.readFileSync(original), contents);
  assert.throws(() => helper.stageQualificationNode(root, original), { code: "EEXIST" });

  const caller = { PATH: "C:\\verified-workflow-tools", KEEP_ME: "yes" };
  assert.deepEqual(helper.qualificationNodeEnvironment(root, caller), {
    Path: root + ";C:\\verified-workflow-tools",
    KEEP_ME: "yes",
  });
  assert.equal(caller.PATH, "C:\\verified-workflow-tools");
});

test("protected install root uses the native allocator and keeps its owned path identity", (t) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "tt-windows-protected-root-"));
  t.after(() => fs.rmSync(temporary, { recursive: true, force: true }));
  for (const historical of [false, true]) {
    const receipt = helper.createProtectedOwnedRoot((script) => {
      const [, encoded] = script.match(/^\$name = .*FromBase64String\('([^']+)'\)/m);
      const name = Buffer.from(encoded, "base64").toString("utf8");
      assert.ok(name.startsWith(historical ? "certops-historical-supporting-" : helper.PREFIX));
      let previous = script.indexOf("$root =");
      for (const command of [
        "Join-Path (Get-NativeProgramFiles) $name",
        "Assert-TrustedInstallAncestors -Path $root",
        "New-FreshInstallDirectoryNative -Directory $root",
        "Assert-TrustedInstallAccess -Path $root -MutationMask 0 -PackageRoot",
      ]) {
        const current = script.indexOf(command);
        assert.ok(current >= 0 && current > previous);
        previous = current;
      }
      const root = path.join(temporary, name);
      fs.mkdirSync(root);
      return JSON.stringify(root);
    }, path.join(temporary, "product installer.ps1"), historical);
    assert.equal(receipt.historicalSupportingOnly, historical);
    assert.equal(helper.assertOwnedRoot(receipt), true);
  }
});

test("ACME scratch root uses the protected native allocator and retains its identity", (t) => {
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), "tt-acme-root-"));
  t.after(() => fs.rmSync(temporary, { recursive: true, force: true }));
  const receipt = helper.createProtectedOwnedRoot((script) => {
    const [, encoded] = script.match(/^\$name = .*FromBase64String\('([^']+)'\)/m);
    const name = Buffer.from(encoded, "base64").toString("utf8");
    assert.match(name, /^certops-acme-[a-f0-9]{16}$/);
    assert.match(script, /Join-Path \(\$env:SystemDrive/);
    assert.match(script, /New-FreshInstallDirectoryNative -Directory \$root/);
    assert.match(script, /Assert-TrustedInstallAccess -Path \$root -MutationMask 0 -PackageRoot/);
    const root = path.join(temporary, name); fs.mkdirSync(root); return JSON.stringify(root);
  }, "installer.ps1", false, { acmeScratch: true });
  assert.equal(helper.assertOwnedRoot(receipt), true);
  fs.renameSync(receipt.root, receipt.root + "-old"); fs.mkdirSync(receipt.root);
  assert.throws(() => helper.assertOwnedRoot(receipt));
  assert.throws(() => helper.createProtectedOwnedRoot(() => "", "installer.ps1", true, { acmeScratch: true }));
});

test("installer adapters change only the owned root in staged generic and historical scripts", (t) => {
  const generic = fs.readFileSync(path.join(__dirname, "../packages/agent/scripts/install-agent.ps1"), "utf8");
  const historical = '$script:RequiresBundledRuntime = $false\r\n$LegacyInstallRoot = "C:\\ProgramData\\TokenTimerAgent"\r\n';
  const ownedRoot = "C:\\fixture\\Unicode \u00e9 apostrophe' dollar$&";
  const variable = "$LegacyInstallRoot";
  for (const source of [generic, historical]) {
    const { fixture, original } = withInstallerPackage(t, source);
    const staged = writeOwnedInstallerAdapter(fixture, ownedRoot);
    const expected = source.replace(/^\uFEFF/, "").replace(
      variable + ' = "C:\\ProgramData\\TokenTimerAgent"',
      () => variable + " = 'C:\\fixture\\Unicode \u00e9 apostrophe'' dollar$&'",
    );
    assert.equal(fs.readFileSync(staged, "utf8"), "\uFEFF" + expected);
    assert.deepEqual(fs.readFileSync(original), Buffer.from(source));
    assert.throws(() => writeOwnedInstallerAdapter(fixture, ownedRoot), { code: "EEXIST" });
  }
});

test("installer adapter refuses unsupported, ambiguous and bundled fixtures before writing", (t) => {
  const selector = "$script:RequiresBundledRuntime = $false";
  const fixed = '$LegacyInstallRoot = "C:\\ProgramData\\TokenTimerAgent"';
  const generic = selector + "\n" + fixed + "\n";
  const duplicate = generic + "  $legacyinstallroot = 'other'\n";
  const cases = [
    ['$InstallRoot = "C:\\ProgramData\\TokenTimerAgent"\n', undefined, /Unexpected installer runtime selector/],
    [selector, undefined, /exactly one installer fixture root/],
    [duplicate, undefined, /exactly one installer fixture root/],
    [generic.replace("C:", "D:"), undefined, /Unexpected installer fixture root/],
    [generic.replace("$false", "$true"), undefined, /Expected the generic installer runtime/],
    [generic + selector, undefined, /Unexpected installer runtime selector/],
    [generic, { windowsBundledRuntime: {} }, /Expected an unbundled Windows qualification package/],
  ];
  for (const [source, manifest, failure] of cases) {
    const { fixture } = withInstallerPackage(t, source, manifest);
    assert.throws(() => writeOwnedInstallerAdapter(fixture, "C:\\fixture"), failure);
    assert.ok(!fs.existsSync(path.join(fixture, "scripts/qualification-install.ps1")));
  }
  const { fixture } = withInstallerPackage(t, generic);
  fs.mkdirSync(path.join(fixture, "runtime"));
  assert.throws(() => writeOwnedInstallerAdapter(fixture, "C:\\fixture"), /Expected an unbundled Windows qualification package/);
});

test("historical supporting cleanup precedes current qualification and failures preserve sequence", async () => {
  for (const failure of [null, "supporting", "current"]) {
    const environment = {
      CERTOPS_WINDOWS_HISTORICAL_PACKAGE: "owned-historical-package",
    };
    const calls = [];
    let supportingDrained = false;
    const execution = helper.runHistoricalThenCurrent(async (supporting) => {
      calls.push(supporting);
      if (supporting) {
        assert.equal(
          environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE,
          "owned-historical-package",
        );
        if (failure === "supporting")
          throw new Error("supporting cleanup unresolved");
        await Promise.resolve();
        supportingDrained = true;
      } else {
        assert.equal(supportingDrained, true);
        assert.equal(environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE, undefined);
        if (failure === "current")
          throw new Error("current qualification failed");
        return "actual-current-result";
      }
    }, environment);
    if (failure) await assert.rejects(execution);
    else assert.equal(await execution, "actual-current-result");
    assert.deepEqual(calls, failure === "supporting" ? [true] : [true, false]);
    assert.equal(
      environment.CERTOPS_WINDOWS_HISTORICAL_PACKAGE,
      "owned-historical-package",
    );
  }
});
function fixture() {
  const root = "C:\\runner\\certops Windows-é-[literal]-abc123",
    expected = {
      host: root + "\\app\\bin\\tokentimer-agent-host-amd64.exe",
      node: "C:\\Program Files\\nodejs\\node.exe",
      entry: root + "\\app\\bin\\tokentimer-agent.js",
      config: root + "\\state",
    };
  return {
    expected,
    value: {
      serviceArgs: [expected.host, expected.node, expected.entry],
      hostExe: expected.host,
      hostId: 100,
      hostCreation: "2026-10-14T10:00:00Z",
      hostSid: "S-1-5-18",
      childArgs: [expected.node, expected.entry],
      childExe: expected.node,
      childId: 101,
      childCreation: "2026-10-14T10:00:01Z",
      childSid: "S-1-5-18",
      parentId: 100,
      environment: ["TOKENTIMER_AGENT_CONFIG_DIR=" + expected.config],
    },
  };
}
test("actual parsed paths require exact SCM/native child/config identities", () => {
  const { value, expected } = fixture();
  assert.equal(helper.validateObservation(value, expected), true);
  for (const change of [
    (v) => v.serviceArgs.push("foreign"),
    (v) => (v.serviceArgs[2] += "-foreign"),
    (v) => (v.childArgs[1] = expected.entry.replace("[literal]", "l")),
    (v) => (v.hostExe = expected.node),
    (v) => (v.childExe = expected.host),
    (v) => (v.parentId = 999),
    (v) => (v.childSid = "S-1-5-32-544"),
    (v) => (v.hostId = 0),
    (v) => (v.childId = v.hostId),
    (v) => v.environment.push("TOKENTIMER_AGENT_CONFIG_DIR=" + expected.config),
    (v) => (v.environment[0] += "-foreign"),
    (v) => v.environment.push("TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=secret"),
  ]) {
    const bad = structuredClone(value);
    change(bad);
    assert.throws(() => helper.validateObservation(bad, expected));
  }
});
test("closed public proof refuses every absent/false flag and private extra", () => {
  const value = {
    scope: helper.SCOPE,
    ...Object.fromEntries(helper.FLAGS.map((k) => [k, true])),
  };
  assert.equal(helper.verifyProof(value), true);
  for (const flag of helper.FLAGS) {
    assert.throws(() => helper.verifyProof({ ...value, [flag]: false }));
    const missing = { ...value };
    delete missing[flag];
    assert.throws(() => helper.verifyProof(missing));
  }
  assert.throws(() => helper.verifyProof({ ...value, privatePath: "secret" }));
  assert.throws(() => helper.verifyProof({ ...value, scope: "default-root" }));
});
test("owned Unicode root receipt refuses a replaced directory", () => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), "certops-path-proof-"));
  let receipt;
  try {
    receipt = helper.createOwnedRoot(parent);
    assert.ok(receipt.root.includes("é-[literal]"));
    assert.equal(helper.assertOwnedRoot(receipt), true);
    fs.renameSync(receipt.root, receipt.root + "-original");
    fs.mkdirSync(receipt.root);
    assert.throws(() => helper.assertOwnedRoot(receipt));
    fs.rmdirSync(receipt.root);
    fs.rmdirSync(receipt.root + "-original");
  } finally {
    fs.rmdirSync(parent);
  }
});
test("source manifest names actual critical files and native parser is read-only", () => {
  for (const file of helper.REQUIRED_SOURCES)
    assert.ok(fs.statSync(path.resolve(__dirname, "..", file)).isFile(), file);
  const script = helper.observationScript();
  assert.match(script, /CommandLineToArgvW/);
  assert.match(script, /GetOwnerSid/);
  assert.doesNotMatch(script, /Stop-Process|Remove-Item|New-Service/);
});
