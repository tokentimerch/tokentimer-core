import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { marked } from "marked";
import { parseFragment } from "parse5";
import GithubSlugger from "github-slugger";

// One URL per line. Never replace a lost bookmark by accepting a smaller list.
export function checkBookmarks(file, current, update = false) {
  const saved = readFileSync(file, "utf8").split(/\r?\n/).filter(Boolean);
  if (!saved.length) throw new Error(`Empty bookmark list: ${file}`);
  const missing = saved.filter((key) => !current.has(key));
  if (missing.length) {
    throw new Error([
      "Restore these anchors on their original pages. Add an alias if a heading moved.",
      ...missing,
    ].join("\n"));
  }
  if (update) writeFileSync(file, [...current].sort().join("\n") + "\n");
  return update ? current.size : saved.length;
}

function headingText(node) {
  if (node.nodeName === "#text") return node.value;
  return (node.childNodes ?? []).map(headingText).join("");
}

// Parse the rendered Markdown so examples, comments and inline code never
// create links or aliases. Repeated headings get GitHub's -1, -2 suffixes.
export function markdownPage(text) {
  const ids = new Set();
  const links = [];
  const slugger = new GithubSlugger();
  function visit(node) {
    const attrs = Object.fromEntries((node.attrs ?? []).map(({ name, value }) => [name, value]));
    if (/^h[1-6]$/.test(node.tagName) && !attrs.id) {
      const slug = slugger.slug(headingText(node));
      if (slug) ids.add(slug);
    }
    if (attrs.id) ids.add(attrs.id);
    if (node.tagName === "a") {
      if (attrs.name) ids.add(attrs.name);
      if (attrs.href?.includes("#")) links.push(attrs.href);
    }
    node.childNodes?.forEach(visit);
  }
  visit(parseFragment(marked.parse(text)));
  return { ids, links };
}

export function markdownFiles(root, dir = "") {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap((entry) => {
    const file = dir ? dir + "/" + entry.name : entry.name;
    if (entry.isDirectory()) return markdownFiles(root, file);
    return entry.isFile() && /\.md$/i.test(file) ? [file] : [];
  });
}

export function indexMarkdown(root, files, staged = new Set()) {
  const pages = new Map();
  const bookmarks = new Set();
  const errors = [];
  let checked = 0;
  for (const file of files) {
    const page = markdownPage(readFileSync(join(root, file), "utf8"));
    pages.set(file, page);
    for (const id of page.ids) bookmarks.add(file + "#" + id);
  }
  for (const [file, page] of pages) {
    // Files shipped under different paths are checked in the assembled bundle.
    if (staged.has(file)) continue;
    for (const href of page.links) {
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;
      const url = new URL(href, "https://local.invalid/" + file);
      if (!url.hash) continue;
      let path = decodeURIComponent(url.pathname.slice(1));
      if (pages.has(path.replace(/\/$/, "") + "/README.md")) path = path.replace(/\/$/, "") + "/README.md";
      if (!/\.md$/i.test(path)) continue;
      const key = path + "#" + decodeURIComponent(url.hash.slice(1));
      checked++;
      if (!bookmarks.has(key)) errors.push(`${file}: ${href} -> ${key}`);
    }
  }
  return { bookmarks, errors, checked };
}

export function checkMarkdown(root, files, baseline, { update = false, staged } = {}) {
  const { bookmarks, errors, checked } = indexMarkdown(root, files, staged);
  if (errors.length) throw new Error("Broken Markdown anchors:\n" + errors.join("\n"));
  const saved = checkBookmarks(baseline, bookmarks, update);
  console.log(`Markdown: ${files.length} files, ${saved} bookmarks, ${checked} fragment links verified`);
}
