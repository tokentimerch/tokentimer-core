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

function runRelease({ windows = false, generic = true, receipt = true, tagMatches = true, tampered = false } = {}) {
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
    for (const name of names) {
      const content = name.endsWith(".sha256") ? `${digest}  ${name.slice(0, -7)}\n` : tampered ? "changed" : "fixture";
      fs.writeFileSync(path.join(artifacts, name), content);
    }
    const result = spawnSync(bash, ["-c", mockCommands + script], {
      cwd: dir,
      env: {
        ...process.env,
        GITHUB_REF: `refs/tags/v${fixtureVersion}`,
        EXPECTED_RELEASE_COMMIT: expectedCommit,
        EXPECTED_ARCHIVE_SHA256: digest,
        MOCK_RELEASE_TAG_MATCHES: String(tagMatches),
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

test("release creation attaches the generic archive, checksum and receipt and withholds unqualified Windows bundles", () => {
  const result = runRelease({ windows: true });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^CHECK_TAG\nARG:release$/m);
  const args = result.stdout.split("\n").filter((line) => line.startsWith("ARG:agent-dist/"));
  assert.deepEqual(args, [
    `ARG:agent-dist/${genericArchive}`,
    `ARG:agent-dist/${genericArchive}.sha256`,
    "ARG:agent-dist/windows-authenticode.json",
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
