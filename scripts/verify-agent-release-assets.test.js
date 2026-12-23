"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");

const root = path.resolve(__dirname, "..");
const workflow = fs.readFileSync(path.join(root, ".github/workflows/release.yml"), "utf8").replace(/\r\n/g, "\n");
const marker = "      - name: Create GitHub Release with agent tarball attached";
const job = workflow.slice(workflow.indexOf(marker));
assert.ok(job.startsWith(marker), "release creation step is required");
const body = job.split("        run: |\n")[1];
assert.ok(body, "release creation script is required");
const lines = [];
for (const line of body.split("\n")) {
  if (line && !line.startsWith("          ")) break;
  lines.push(line.slice(10));
}
const script = lines.join("\n").replaceAll("${{ github.repository }}", "test/repo");
const bash = process.platform === "win32" ? "C:\\Program Files\\Git\\bin\\bash.exe" : "bash";
const expectedCommit = "a".repeat(40);
const fixtureVersion = "1.2.3";
const genericArchive = `tokentimer-agent-${fixtureVersion}.tgz`;
const genericInventory = `tokentimer-agent-${fixtureVersion}.inventory.json`;
const mockCommands = `
function node() {
  if [ "$#" -ne 2 ] || [ "$1" != scripts/check-release-provenance.cjs ] ||
      [ "$2" != --verify-tag ] || [ "$EXPECTED_RELEASE_COMMIT" != "${expectedCommit}" ]; then
    return 2
  fi
  printf 'CHECK_TAG\\n'
  [ "$MOCK_RELEASE_TAG_MATCHES" = true ]
}
function gh() { printf 'ARG:%s\\n' "$@"; }
`;

// Locked bundle files in the order the release step checks and attaches them.
const bundlePrefix = `tokentimer-agent-${fixtureVersion}-windows-amd64`;
const lockedBundle = [
  ["candidate", `${bundlePrefix}.tgz`, "BUNDLE_ARCHIVE_SHA256"],
  ["candidate", `${bundlePrefix}.tgz.sha256`, "BUNDLE_CHECKSUM_SHA256"],
  ["candidate", `${bundlePrefix}.cdx.json`, "BUNDLE_SBOM_SHA256"],
  ["candidate", `${bundlePrefix}.inventory.json`, "BUNDLE_INVENTORY_SHA256"],
  ["candidate", `${bundlePrefix}.inventory.json.p7`, "BUNDLE_INVENTORY_SIGNATURE_SHA256"],
  ["candidate", "windows-bundle-authenticode.json", "BUNDLE_RECEIPT_SHA256"],
  ["qualification", "windows-bundle-qualification.json", "BUNDLE_QUALIFICATION_SHA256"],
];

function runRelease({ windows = false, generic = true, receipt = true, inventory = "signed", signature = "signature", verifyScript = "script", emptyDigest = "", tagMatches = true, tampered = false,
  publication = "withheld", locked = false, bundleTampered = false, bundlePresent = locked } = {}) {
  const parent = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(parent, "tt-release-assets-"));
  try {
    const artifacts = path.join(dir, "agent-dist");
    fs.mkdirSync(artifacts);
    const names = [];
    if (generic) names.push(genericArchive, `${genericArchive}.sha256`);
    if (windows) {
      for (const arch of ["amd64", "arm64"]) {
        const bundle = `tokentimer-agent-${fixtureVersion}-windows-${arch}.tgz`;
        names.push(bundle, `${bundle}.sha256`);
      }
    }
    const digest = createHash("sha256").update("fixture").digest("hex");
    if (receipt) fs.writeFileSync(path.join(artifacts, "windows-authenticode.json"), JSON.stringify({ archiveSha256: digest }));
    for (const [name, content] of [[genericInventory, inventory], [`${genericInventory}.p7`, signature], ["verify-agent.ps1", verifyScript]]) {
      if (content) fs.writeFileSync(path.join(artifacts, name), content);
    }
    for (const name of names) {
      const content = name.endsWith(".sha256") ? `${digest}  ${name.slice(0, -7)}\n` : tampered ? "changed" : "fixture";
      fs.writeFileSync(path.join(artifacts, name), content);
    }
    // The lock digests are recorded from the verified bytes; a tampered download differs from them.
    const lockEnv = Object.fromEntries(lockedBundle.map(([, , key]) => [key, ""]));
    for (const [directory, name, key] of lockedBundle) {
      const bytes = `bundle ${name}\n`;
      if (locked) {
        const target = path.join(dir, "windows-bundle", directory);
        fs.mkdirSync(target, { recursive: true });
        fs.writeFileSync(path.join(target, name), bundleTampered && key === "BUNDLE_ARCHIVE_SHA256" ? "changed" : bytes);
      }
      lockEnv[key] = createHash("sha256").update(bytes).digest("hex");
    }
    const result = spawnSync(bash, ["-c", mockCommands + script], {
      cwd: dir,
      env: {
        ...process.env,
        GITHUB_REF: `refs/tags/v${fixtureVersion}`,
        EXPECTED_RELEASE_COMMIT: expectedCommit,
        EXPECTED_ARCHIVE_SHA256: digest,
        EXPECTED_INVENTORY_SHA256: createHash("sha256").update("signed").digest("hex"),
        EXPECTED_INVENTORY_SIGNATURE_SHA256: createHash("sha256").update("signature").digest("hex"),
        EXPECTED_VERIFY_SCRIPT_SHA256: createHash("sha256").update("script").digest("hex"),
        ...(emptyDigest && { [emptyDigest]: "" }),
        MOCK_RELEASE_TAG_MATCHES: String(tagMatches),
        WINDOWS_BUNDLE_PUBLICATION: publication,
        BUNDLE_PRESENT: String(bundlePresent),
        ...lockEnv,
      },
      encoding: "utf8",
    });
    if (result.error) throw result.error;
    return result;
  } finally {
    if (path.dirname(dir) !== parent) throw new Error("refusing unsafe test cleanup");
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test("release creation attaches the generic archive, checksum, signed inventory, receipt and verification script and withholds unqualified Windows bundles", () => {
  const result = runRelease({ windows: true });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^CHECK_TAG\nARG:release$/m);
  const args = result.stdout.split("\n").filter((line) => line.startsWith("ARG:agent-dist/"));
  assert.deepEqual(args, [
    `ARG:agent-dist/${genericArchive}`,
    `ARG:agent-dist/${genericArchive}.sha256`,
    `ARG:agent-dist/${genericInventory}`,
    `ARG:agent-dist/${genericInventory}.p7`,
    "ARG:agent-dist/windows-authenticode.json",
    "ARG:agent-dist/verify-agent.ps1",
  ]);
  assert.match(result.stdout, /Windows bundled-runtime archives are withheld/);
});

test("a generic archive is required even when Windows bundles exist", () => {
  const normal = runRelease();
  assert.equal(normal.status, 0, normal.stderr);
  assert.doesNotMatch(normal.stdout, /::warning::/);
  const missing = runRelease({ windows: true, generic: false });
  assert.notEqual(missing.status, 0);
  assert.doesNotMatch(missing.stdout, /ARG:release/);
});

test("a rejected release tag check blocks GitHub release creation", () => {
  const result = runRelease({ tagMatches: false });
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /^CHECK_TAG$/m);
  assert.doesNotMatch(result.stdout, /ARG:release/);
});

test("a changed archive fails before GitHub release creation", () => {
  const result = runRelease({ tampered: true });
  assert.notEqual(result.status, 0);
  assert.doesNotMatch(result.stdout, /CHECK_TAG|ARG:release/);
});

test("a missing Windows verification receipt blocks publication", () => {
  const result = runRelease({ receipt: false });
  assert.notEqual(result.status, 0);
  assert.doesNotMatch(result.stdout, /CHECK_TAG|ARG:release/);
});

test("a missing or changed signed inventory or verification script blocks publication", () => {
  for (const change of [{ inventory: "" }, { signature: "" }, { inventory: "changed" }, { signature: "changed" },
    { verifyScript: "" }, { verifyScript: "changed" }]) {
    const result = runRelease(change);
    assert.notEqual(result.status, 0, JSON.stringify(change));
    assert.doesNotMatch(result.stdout, /CHECK_TAG|ARG:release/);
  }
});

test("an empty expected digest blocks publication", () => {
  for (const emptyDigest of ["EXPECTED_ARCHIVE_SHA256", "EXPECTED_INVENTORY_SHA256", "EXPECTED_INVENTORY_SIGNATURE_SHA256", "EXPECTED_VERIFY_SCRIPT_SHA256"]) {
    const result = runRelease({ emptyDigest });
    assert.notEqual(result.status, 0, emptyDigest);
    assert.doesNotMatch(result.stdout, /CHECK_TAG|ARG:release/);
  }
});

const bundleArgs = lockedBundle.map(([directory, name]) => `ARG:windows-bundle/${directory}/${name}`);

test("the default switch withholds the locked bundle even when its lock passed", () => {
  const result = runRelease({ windows: true, locked: true });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Windows bundled-runtime archives are withheld/);
  for (const arg of bundleArgs) assert.ok(!result.stdout.includes(arg), arg);
  const args = result.stdout.split("\n").filter(line => line.startsWith("ARG:agent-dist/"));
  assert.equal(args.length, 6);
});

test("enabled attaches the locked bundle only after re-checking its bytes against the lock", () => {
  const result = runRelease({ windows: true, locked: true, publication: "enabled" });
  assert.equal(result.status, 0, result.stderr);
  assert.doesNotMatch(result.stdout, /withheld/);
  const args = result.stdout.split("\n").filter(line => line.startsWith("ARG:windows-bundle/"));
  assert.deepEqual(args, bundleArgs);
});

test("enabled refuses a locked bundle whose bytes differ from the recorded digest", () => {
  const result = runRelease({ windows: true, locked: true, publication: "enabled", bundleTampered: true });
  assert.notEqual(result.status, 0);
  assert.doesNotMatch(result.stdout, /ARG:release/);
});

test("enabled without a verified bundle lock fails instead of publishing unlocked bytes", () => {
  const result = runRelease({ windows: true, publication: "enabled" });
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /does not pin a verified bundle lock/);
  assert.doesNotMatch(result.stdout, /ARG:release/);
});

test("any other publication switch value fails the release", () => {
  for (const publication of ["maybe", "", "Enabled"]) {
    const result = runRelease({ windows: true, locked: true, publication });
    assert.notEqual(result.status, 0, publication);
    assert.match(result.stdout, /must be withheld or enabled/);
    assert.doesNotMatch(result.stdout, /ARG:release/);
  }
});
