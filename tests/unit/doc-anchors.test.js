const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");

test("GitHub headings, repeated sections and explicit aliases survive Markdown rendering", async () => {
  const { markdownPage } = await import("../../scripts/lib/doc-anchors.mjs");
  const page = markdownPage([
    "# Use `TOKEN_NAME` & **SSO**", "## Setup", "## Setup",
    '<a id="legacy"></a>', "<a name='old'></a>", "",
    "<!-- <a id='hidden'></a> -->", "", "`<a id='inline'></a>`", "",
    "~~~md", "## Example", "[sample](#missing)", '<a id="fake"></a>', "~~~",
  ].join("\n"));
  assert.deepEqual([...page.ids], ["use-token_name--sso", "setup", "setup-1", "legacy", "old"]);
  assert.deepEqual(page.links, []);
});

test("an unlinked bookmark must stay on the original page, even during updates", async (t) => {
  const { checkBookmarks, indexMarkdown } = await import("../../scripts/lib/doc-anchors.mjs");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "doc-anchors-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const list = path.join(dir, "anchors.txt");
  fs.writeFileSync(list, "guide.md#setup\n");
  fs.writeFileSync(path.join(dir, "guide.md"), "## New name\n");
  fs.writeFileSync(path.join(dir, "other.md"), "## Setup\n");
  const index = () => indexMarkdown(dir, ["guide.md", "other.md"]);
  assert.throws(() => checkBookmarks(list, index().bookmarks, true), /guide\.md#setup/);
  assert.equal(fs.readFileSync(list, "utf8"), "guide.md#setup\n");
  fs.appendFileSync(path.join(dir, "guide.md"), '\n<a id="setup"></a>\n');
  assert.equal(checkBookmarks(list, index().bookmarks, true), 3);
  fs.appendFileSync(path.join(dir, "other.md"), [
    "", "[same](#setup)", "[alias](./guide.md?tab=1#%73etup)",
    "[external](https://example.org/#skip)", "[bad](guide.md#Setup)", "[gone](missing.md#setup)",
  ].join("\n"));
  assert.deepEqual(index().errors, [
    "other.md: guide.md#Setup -> guide.md#Setup",
    "other.md: missing.md#setup -> missing.md#setup",
  ]);
});

test("the CI guard protects the previous GitHub and explicit approval bookmarks", () => {
  const list = fs.readFileSync(path.resolve(__dirname, "../../scripts/ci-guards/doc-anchors.txt"), "utf8");
  for (const id of ["job-approval-certops-job-approval", "certops-job-approval", "job-approval"]) {
    assert.ok(list.split(/\r?\n/).includes("docs/CONFIGURATION.md#" + id));
  }
});
