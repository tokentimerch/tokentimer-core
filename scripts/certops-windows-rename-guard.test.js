"use strict";
// Portable guard tests use only owned public text files and controlled emitters.
const test = require("node:test"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path"),
  { spawnSync } = require("node:child_process"),
  { EventEmitter } = require("node:events");
const helper = require("../tests/e2e/helpers/certops-windows-rename-guard");
function fixtureRoot() {
  const base = path.resolve(__dirname, "../.build");
  fs.mkdirSync(base, { recursive: true });
  return fs.mkdtempSync(path.join(base, "rename-guard-"));
}
function fixture(kind, root = fixtureRoot()) {
  return {
    root,
    kind,
    receipt: helper.createGuard(root, kind),
    child: new EventEmitter(),
    file: path.join(root, `.preserve-${kind}-holder.json`),
  };
}
function assertUnresolvedHolders(directory) {
  for (const kind of helper.KINDS) {
    const root = path.join(directory, kind);
    fs.mkdirSync(root);
    const f = fixture(kind, root);
    assert.throws(() => helper.assertCleanupSafe(f.root, kind));
    assert.throws(() => f.receipt.complete(true));
    f.receipt.attach(f.child);
    assert.throws(() => f.receipt.complete(true));
    f.child.emit("exit", 0);
    assert.throws(() => f.receipt.complete(true));
    const original = fs.readFileSync(f.file);
    fs.writeFileSync(f.file, "tampered");
    f.child.emit("close", 0);
    assert.throws(() => f.receipt.complete(true));
    assert.throws(() => helper.assertCleanupSafe(f.root, kind));
    // Windows can keep an unlinked name pending deletion while the receipt
    // descriptor is open. Move the original aside while retaining that handle.
    fs.renameSync(f.file, `${f.file}.original`);
    assert.equal(fs.existsSync(f.file), false);
    assert.throws(() => helper.assertCleanupSafe(f.root, kind));
    fs.writeFileSync(f.file, original, { flag: "wx" });
    assert.throws(
      () => f.receipt.complete(true),
      /Owned holder receipt replacement preserves native state/,
    );
  }
}

if (require.main === module && process.argv[2] === "--unresolved-rename-holder-fixtures") {
  assertUnresolvedHolders(process.argv[3]);
} else {
  test("both rename holders preserve active/missing/tampered custody until actual close and native release", (t) => {
    const root = fixtureRoot();
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    // The rejected release intentionally retains the real receipt handles. Let
    // the fixture process exit before removing its directory on Windows.
    const result = spawnSync(process.execPath, [__filename, "--unresolved-rename-holder-fixtures", root], {
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr || result.stdout || `Fixture exited with ${result.signal}`);
  });
  test("completed holder cannot remove a later owner's receipt", () => {
    for (const kind of helper.KINDS) {
      const f = fixture(kind);
      try {
        f.receipt.attach(f.child);
        f.child.emit("close", 0);
        assert.throws(() => f.receipt.complete(false));
        f.receipt.complete(true);
        assert.equal(helper.assertCleanupSafe(f.root, kind), true);
        const later = helper.createGuard(f.root, kind),
          laterChild = new EventEmitter();
        later.attach(laterChild);
        assert.throws(() => f.receipt.complete(true));
        assert.ok(fs.existsSync(f.file));
        assert.throws(() => helper.assertCleanupSafe(f.root, kind));
        laterChild.emit("close", 0);
        later.complete(true);
        assert.equal(helper.assertCleanupSafe(f.root, kind), true);
      } finally {
        fs.rmSync(f.root, { recursive: true, force: true });
      }
    }
  });
}
