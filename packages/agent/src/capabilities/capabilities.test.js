"use strict";

const { describe, it, beforeEach, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const {
  GATED_CAPABILITIES,
  DEFAULT_MANIFEST_MODULE_PATH,
  loadQualifiedCapabilitiesManifest,
  filterQualifiedCapabilities,
  filterRuntimeQualifiedCapabilities,
  _setManifestModulePathForTests,
  _resetQualifiedCapabilitiesCacheForTests,
} = require("./index.js");
const storePlatform = require("./store-platform.js");

describe("qualified-capabilities manifest gate (ADR-0012 decision 14)", () => {
  it("names exactly the real-host-evidence-gated capability strings", () => {
    assert.deepEqual(
      [...GATED_CAPABILITIES],
      [
        "windows-cert-store-v1",
        "iis-binding-v1",
        "iis-explicit-ip-v1",
        "trust-anchor-deploy-v1",
        "adcs-enroll-v1",
        "windows-store-only-adcs-v1",
        "windows-store-only-acme-v1",
        "windows-store-iis-consumers-v1",
        "adcs-store-proof-only-v1",
        "material-store-vault-kv2-v1",
        "certificate-publication-v1",
        "windows-openbao-publication-v1",
        "deploy-from-store-v1",
        "material-store-openbao-kv2-v1",
        "material-store-azure-key-vault-v1",
        "windows-material-iis-v1",
        "windows-material-store-only-v1",
        "material-cleanup-vault-kv2-v1",
        "material-cleanup-openbao-kv2-v1",
        "material-consumer-staging-v1",
        "certbot-account-evidence-v1",
        "issuer-acme-revocation-v1",
        "acme-http01-webroot-v1",
      ],
    );
  });

  it("qualifies adcs-enroll-v1 in the shipped manifest", () => {
    const manifest = loadQualifiedCapabilitiesManifest();
    assert.equal(manifest.qualified.includes("adcs-enroll-v1"), true);
  });

  it("does not advertise explicit-IP IIS support before qualification", () => {
    assert.deepEqual(filterQualifiedCapabilities(["iis-explicit-ip-v1"]), []);
  });

  it("keeps ACME account evidence and issuer revocation unadvertised before qualification", () => {
    assert.deepEqual(filterQualifiedCapabilities(["certbot-account-evidence-v1", "issuer-acme-revocation-v1"]), []);
  });

  it("advertises AD CS and distribution capabilities once the manifest qualifies them", () => {
    const candidates = ["adcs-enroll-v1", "material-store-vault-kv2-v1", "material-store-openbao-kv2-v1", "material-store-azure-key-vault-v1", "certificate-publication-v1", "deploy-from-store-v1"];
    assert.deepEqual([...filterQualifiedCapabilities(candidates)].sort(), [...candidates].sort());
  });

  it("ships only the capabilities with recorded real-host verification", () => {
    // The original three passed Windows Server, Debian/Ubuntu and
    // RHEL/AlmaLinux verification. AD CS enrollment and Vault distribution
    // were qualified by the 0.18.0 release campaigns.
    const manifest = loadQualifiedCapabilitiesManifest();
    assert.deepEqual([...manifest.qualified].sort(), [...require("./qualified-capabilities.json").qualified].sort());
    assert.equal(manifest.qualified.includes("material-store-azure-key-vault-v1"),true);
    assert.equal(manifest.qualified.includes("windows-openbao-publication-v1"), false);
    assert.equal(manifest.qualified.includes("windows-material-iis-v1"),false);
    assert.equal(manifest.qualified.includes("windows-material-store-only-v1"), true);
    assert.equal(manifest.qualified.includes("windows-store-only-adcs-v1"), true);
    assert.equal(manifest.qualified.includes("windows-store-only-acme-v1"), true);
    assert.equal(manifest.qualified.includes("adcs-store-proof-only-v1"), true);
    assert.equal(manifest.qualified.includes("windows-store-iis-consumers-v1"), true);
    assert.equal(manifest.qualified.includes("material-cleanup-vault-kv2-v1"),false);
    assert.equal(manifest.qualified.includes("material-cleanup-openbao-kv2-v1"),false);
    assert.equal(manifest.qualified.includes("material-consumer-staging-v1"),false);
  });

  it("advertises all three real-host-verified gated capabilities plus any ungated candidate", () => {
    const candidateCapabilities = [
      "evidence-claim-binding-v1",
      "windows-cert-store-v1",
      "iis-binding-v1",
      "trust-anchor-deploy-v1",
    ];
    const declared = filterQualifiedCapabilities(candidateCapabilities);
    assert.deepEqual(
      [...declared].sort(),
      [
        "evidence-claim-binding-v1",
        "iis-binding-v1",
        "trust-anchor-deploy-v1",
        "windows-cert-store-v1",
      ],
    );
  });

  it("lets an ungated capability through unconditionally", () => {
    const declared = filterQualifiedCapabilities(["evidence-claim-binding-v1"]);
    assert.deepEqual([...declared], ["evidence-claim-binding-v1"]);
  });

  it("drops unrecognized candidate strings that happen to collide with nothing (defensive: only known gated strings are ever filtered)", () => {
    const declared = filterQualifiedCapabilities(["some-future-ungated-thing"]);
    assert.deepEqual([...declared], ["some-future-ungated-thing"]);
  });

  it("treats a missing/non-array candidate list as advertising nothing rather than throwing", () => {
    assert.deepEqual([...filterQualifiedCapabilities(undefined)], []);
    assert.deepEqual([...filterQualifiedCapabilities(null)], []);
  });

  it("loads the real manifest from the build-generated module, not from JSON at runtime", () => {
    // ADR-0012 decision 14's whole point is that this is NOT operator
    // configurable at runtime: an fs.readFileSync of a sibling JSON file
    // would let anyone who can edit that file and restart the agent change
    // what it advertises. DEFAULT_MANIFEST_MODULE_PATH must point at the
    // generated module, and the file it names must actually exist (the
    // freshness describe block below proves it matches the committed
    // qualified-capabilities.json).
    assert.match(DEFAULT_MANIFEST_MODULE_PATH, /qualified-capabilities\.generated\.js$/);
    assert.ok(fs.existsSync(DEFAULT_MANIFEST_MODULE_PATH));
  });
});

describe("Windows Store runtime qualification", () => {
  const storeCapabilities = [
    "windows-store-only-adcs-v1",
    "windows-store-only-acme-v1",
    "windows-store-iis-consumers-v1",
    "adcs-store-proof-only-v1",
    "windows-material-store-only-v1",
  ];

  it("probes native AMD64 before advertising the shipped Store capabilities", (t) => {
    const probe = t.mock.method(storePlatform, "isNativeWindowsAmd64", () => false);
    const candidates = ["adcs-enroll-v1", ...storeCapabilities];
    assert.deepEqual(filterRuntimeQualifiedCapabilities(candidates), ["adcs-enroll-v1"]);
    assert.equal(probe.mock.callCount(), 1);
    probe.mock.mockImplementation(() => true);
    assert.deepEqual(filterRuntimeQualifiedCapabilities(candidates), candidates);
  });

  it("requires native AMD64 evidence for the build-qualified Store capabilities", (t) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "store-runtime-qualification-"));
    const manifest = path.join(dir, "qualified.cjs");
    const qualified = ["adcs-enroll-v1", ...storeCapabilities];
    fs.writeFileSync(manifest, "module.exports = " + JSON.stringify({ qualified }));
    _setManifestModulePathForTests(manifest);
    t.after(() => {
      _resetQualifiedCapabilitiesCacheForTests();
      fs.unlinkSync(manifest);
      fs.rmdirSync(dir);
    });
    let hasNativeAmd64Proof = false;
    t.mock.method(storePlatform, "isNativeWindowsAmd64", () => hasNativeAmd64Proof);
    const platformDescriptor = Object.getOwnPropertyDescriptor(process, "platform");
    Object.defineProperty(process, "platform", { value: "win32" });
    t.after(() => { Object.defineProperty(process, "platform", platformDescriptor); });
    const entrypoint = require.resolve("../index.js");
    t.after(() => { delete require.cache[entrypoint]; });

    assert.deepEqual(filterRuntimeQualifiedCapabilities(qualified), ["adcs-enroll-v1"]);
    const unqualifiedAgent = require(entrypoint);
    assert.deepEqual(unqualifiedAgent.resolveDeclaredCapabilities(false)
      .filter((capability) => storeCapabilities.includes(capability)), []);
    assert.equal(unqualifiedAgent.resolveClaimSupportedActions({ enabled: true }).includes("adcs-installation-proof"), false);
    assert.equal(unqualifiedAgent.isStoreOnlyQualified({ issuerKind: "acme" }), false);
    assert.equal(unqualifiedAgent.isStoreOnlyQualified({ issuerKind: "adcs" }), false);

    hasNativeAmd64Proof = true;
    delete require.cache[entrypoint];
    assert.deepEqual(filterRuntimeQualifiedCapabilities(qualified), qualified);
    const eligibleAgent = require(entrypoint);
    assert.deepEqual(eligibleAgent.resolveDeclaredCapabilities(false)
      .filter((capability) => storeCapabilities.includes(capability)), storeCapabilities);
    assert.equal(eligibleAgent.resolveClaimSupportedActions({ enabled: true }).includes("adcs-installation-proof"), true);
    assert.equal(eligibleAgent.resolveClaimSupportedActions({ enabled: false }).includes("adcs-installation-proof"), false);
    assert.equal(eligibleAgent.isStoreOnlyQualified({ issuerKind: "acme" }), true);
    assert.equal(eligibleAgent.isStoreOnlyQualified({ issuerKind: "adcs" }), true);
  });
});

describe("qualified-capabilities loader startup rejection (defense in depth against a corrupted or hand-edited generated module)", () => {
  let tempDir;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "qualified-capabilities-loader-"));
  });

  afterEach(() => {
    _resetQualifiedCapabilitiesCacheForTests();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  function writeFixtureModule(source) {
    const fixturePath = path.join(tempDir, "fixture-manifest.js");
    fs.writeFileSync(fixturePath, source);
    return fixturePath;
  }

  it("rejects a missing manifest module at load time (startup rejection, not silent acceptance)", () => {
    // Points at a path that has never existed, simulating the generated
    // module being absent (e.g. build step never ran).
    _setManifestModulePathForTests(path.join(tempDir, "does-not-exist.js"));
    assert.throws(
      () => loadQualifiedCapabilitiesManifest(),
      /qualified-capabilities manifest module is missing or failed to load/,
    );
  });

  it("rejects a manifest module that fails to parse as JavaScript (the generated-module analogue of invalid JSON)", () => {
    const fixturePath = writeFixtureModule("this is not { valid javascript (((");
    _setManifestModulePathForTests(fixturePath);
    assert.throws(
      () => loadQualifiedCapabilitiesManifest(),
      /qualified-capabilities manifest module is missing or failed to load/,
    );
  });

  it("rejects a manifest module that does not export a qualified array", () => {
    const fixturePath = writeFixtureModule("module.exports = { notQualified: [] };");
    _setManifestModulePathForTests(fixturePath);
    assert.throws(
      () => loadQualifiedCapabilitiesManifest(),
      /must export a "qualified" array/,
    );
  });

  it("rejects a manifest module naming an unrecognized capability entry", () => {
    const fixturePath = writeFixtureModule(
      'module.exports = { qualified: ["windows-cert-store-v1", "some-typo-v1"] };',
    );
    _setManifestModulePathForTests(fixturePath);
    assert.throws(
      () => loadQualifiedCapabilitiesManifest(),
      /names unrecognized capability "some-typo-v1"/,
    );
  });

  it("accepts a well-formed fixture manifest naming a subset of the gated capabilities", () => {
    const fixturePath = writeFixtureModule(
      'module.exports = { qualified: ["iis-binding-v1"] };',
    );
    _setManifestModulePathForTests(fixturePath);
    const manifest = loadQualifiedCapabilitiesManifest();
    assert.deepEqual([...manifest.qualified], ["iis-binding-v1"]);

    const declared = filterQualifiedCapabilities([
      "evidence-claim-binding-v1",
      "windows-cert-store-v1",
      "iis-binding-v1",
    ]);
    assert.deepEqual([...declared].sort(), ["evidence-claim-binding-v1", "iis-binding-v1"]);
  });

  it("resets back to the real generated module after a test override", () => {
    const fixturePath = writeFixtureModule('module.exports = { qualified: [] };');
    _setManifestModulePathForTests(fixturePath);
    loadQualifiedCapabilitiesManifest();

    _resetQualifiedCapabilitiesCacheForTests();
    const manifest = loadQualifiedCapabilitiesManifest();
    assert.deepEqual([...manifest.qualified].sort(), [...require("./qualified-capabilities.json").qualified].sort());
    assert.equal(manifest.qualified.includes("material-cleanup-vault-kv2-v1"),false);
  });
});

describe("qualified-capabilities.generated.js freshness", () => {
  it("stays in sync with qualified-capabilities.json (regenerating reproduces the committed file byte-for-byte)", (t) => {
    const { main } = require("../../scripts/build-qualified-capabilities.js");
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "qualified-capabilities-freshness-"));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const outputPath = path.join(directory, "qualified-capabilities.generated.js");
    // Other agent tests load the committed module in parallel.
    main({ outputPath });
    assert.equal(
      fs.readFileSync(outputPath, "utf8"),
      fs.readFileSync(DEFAULT_MANIFEST_MODULE_PATH, "utf8"),
      "qualified-capabilities.generated.js is stale; run " +
        "node packages/agent/scripts/build-qualified-capabilities.js and commit the result",
    );
  });
});
