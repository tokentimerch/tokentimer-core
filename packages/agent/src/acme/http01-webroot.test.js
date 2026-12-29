"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { afterEach, describe, it } = require("node:test");

const {
  HTTP01_CODES,
  authorizeHttp01,
  buildCertbotWebrootArgs,
  classifyCertbotHttp01Failure,
  inspectWebroot,
  validateAcmeWebroots,
} = require("./http01-webroot");

// Root bypasses the ownership checks these tests exercise.
const LINUX_USER_SKIP =
  process.platform === "linux" && process.geteuid() !== 0 ? false : "requires a non-root Linux user";

const WEBROOTS = validateAcmeWebroots({
  "public-site": { path: "/var/www/html", domains: ["Example.com"] },
  intranet: { path: "/srv/intranet", domains: ["intranet.example.net"] },
});

function authorize(overrides = {}) {
  return authorizeHttp01({
    webrootRef: "public-site",
    domains: ["example.com", "www.example.com"],
    acmeKind: "certbot",
    acmeWebroots: WEBROOTS,
    allowedWebroots: ["public-site"],
    protectedPaths: ["/opt/tokentimer-agent/state", "/etc/nginx/tls"],
    platform: "linux",
    ...overrides,
  });
}

function assertRefused(result, code, rejectionReason) {
  assert.equal(result.ok, false);
  assert.equal(result.code, code);
  assert.ok(result.detail.startsWith(`${code}: `));
  assert.equal(result.rejectionReason, rejectionReason);
}

describe("acmeWebroots configuration", () => {
  it("is optional and normalizes names", () => {
    assert.equal(validateAcmeWebroots(undefined), null);
    assert.equal(validateAcmeWebroots(null), null);
    assert.deepEqual({ ...WEBROOTS["public-site"] }, { path: "/var/www/html", domains: ["example.com"] });
  });

  for (const [title, value] of [
    ["an array", []],
    ["an invalid name", { "a/b": { path: "/var/www", domains: ["example.com"] } }],
    ["a string entry", { site: "/var/www" }],
    ["an unknown field", { site: { path: "/var/www", domains: ["example.com"], follow: true } }],
    ["a relative path", { site: { path: "var/www", domains: ["example.com"] } }],
    ["the filesystem root", { site: { path: "/", domains: ["example.com"] } }],
    ["the system configuration directory", { site: { path: "/etc", domains: ["example.com"] } }],
    ["a parent segment", { site: { path: "/var/www/../lib", domains: ["example.com"] } }],
    ["a trailing slash", { site: { path: "/var/www/", domains: ["example.com"] } }],
    ["a space in the path", { site: { path: "/var/www/my site", domains: ["example.com"] } }],
    ["an unsupported punctuation mark", { site: { path: "/var/www/a,b", domains: ["example.com"] } }],
    ["a shell character", { site: { path: "/var/www;id", domains: ["example.com"] } }],
    ["no domains", { site: { path: "/var/www", domains: [] } }],
    ["a wildcard domain", { site: { path: "/var/www", domains: ["*.example.com"] } }],
  ]) {
    it(`refuses ${title}`, () => {
      assert.throws(() => validateAcmeWebroots(value), /^Error: tokentimer-agent: acmeWebroots/);
    });
  }
});

describe("HTTP-01 authorization", () => {
  it("resolves an allowed name to a local path", () => {
    assert.deepEqual(authorize(), {
      ok: true,
      webroot: {
        ref: "public-site",
        webrootPath: "/var/www/html",
        challengeDir: "/var/www/html/.well-known/acme-challenge",
      },
    });
  });

  it("refuses wildcards with guidance to use DNS-01", () => {
    const result = authorize({ domains: ["example.com", "*.example.com"] });
    assertRefused(result, HTTP01_CODES.WILDCARD_UNSUPPORTED, undefined);
    assert.match(result.detail, /Use DNS-01/);
  });

  it("never treats a job value as a path", () => {
    for (const webrootRef of ["/etc", "../html", "/var/www/html", "constructor", "__proto__", "", null, undefined, ["public-site"]]) {
      assertRefused(authorize({ webrootRef, allowedWebroots: [webrootRef] }), HTTP01_CODES.WEBROOT_NOT_ALLOWED, "path_not_allowlisted");
    }
  });

  it("requires both the configuration entry and the policy entry", () => {
    assertRefused(authorize({ webrootRef: "intranet" }), HTTP01_CODES.WEBROOT_NOT_ALLOWED, "path_not_allowlisted");
    assertRefused(authorize({ allowedWebroots: [] }), HTTP01_CODES.WEBROOT_NOT_ALLOWED, "path_not_allowlisted");
    assertRefused(authorize({ allowedWebroots: undefined }), HTTP01_CODES.WEBROOT_NOT_ALLOWED, "path_not_allowlisted");
    assertRefused(authorize({ acmeWebroots: null }), HTTP01_CODES.WEBROOT_NOT_ALLOWED, "path_not_allowlisted");
  });

  it("checks every requested name at a dot boundary", () => {
    for (const domains of [["example.com", "example.org"], ["evilexample.com"], ["example.com."], [""], []]) {
      assertRefused(authorize({ domains }), HTTP01_CODES.DOMAIN_NOT_ALLOWED, "target_out_of_scope");
    }
    assert.equal(authorize({ domains: ["WWW.Example.com"] }).ok, true);
  });

  it("refuses a webroot that overlaps a directory that can hold keys", () => {
    for (const protectedPath of ["/var/www/html/certs", "/var/www/html", "/var/www", "/"]) {
      assertRefused(authorize({ protectedPaths: [protectedPath] }), HTTP01_CODES.WEBROOT_OVERLAP, "path_not_allowlisted");
    }
    assert.equal(authorize({ protectedPaths: ["/var/www/html-private"] }).ok, true);
  });

  it("refuses unsupported platforms and clients", () => {
    assertRefused(authorize({ platform: "win32" }), HTTP01_CODES.PLATFORM_UNSUPPORTED, undefined);
    assertRefused(authorize({ acmeKind: "acme.sh" }), HTTP01_CODES.CLIENT_UNSUPPORTED, undefined);
  });
});

describe("Certbot arguments", () => {
  it("selects the webroot plugin and no DNS hook", () => {
    assert.deepEqual(buildCertbotWebrootArgs({ webrootPath: "/var/www/html" }), [
      "--preferred-challenges", "http", "--webroot", "--webroot-path", "/var/www/html",
    ]);
  });
});

describe("Certbot HTTP-01 failures", () => {
  const caOutput = (type, detail) =>
    "\nCertbot failed to authenticate some domains (authenticator: webroot). " +
    "The Certificate Authority reported these problems:\n" +
    `  Domain: example.com\n  Type:   ${type}\n  Detail: ${detail}\n\nHint: The Certificate Authority failed\n`;

  it("reads the Identifier label from newer Certbot versions", () => {
    const stdout = caOutput("connection", "connect failed").replace("Domain:", "Identifier:");
    const result = classifyCertbotHttp01Failure({ stdout });
    assertRefused(result, HTTP01_CODES.PORT80_UNREACHABLE, undefined);
    assert.match(result.detail, /example\.com: .*connect failed$/);
  });

  for (const [type, code] of [
    ["connection", HTTP01_CODES.PORT80_UNREACHABLE],
    ["unauthorized", HTTP01_CODES.CHALLENGE_NOT_SERVED],
    ["dns", HTTP01_CODES.DNS_LOOKUP_FAILED],
    ["caa", HTTP01_CODES.CAA_DENIED],
  ]) {
    it(`explains a ${type} problem`, () => {
      const result = classifyCertbotHttp01Failure({
        stdout: caOutput(type, "192.0.2.1: detail from the CA"),
        stderr: "Some challenges have failed.",
      });
      assertRefused(result, code, undefined);
      assert.match(result.detail, /example\.com: .*CA response: 192\.0\.2\.1: detail from the CA$/);
    });
  }

  it("bounds and cleans text controlled by the remote server", () => {
    const result = classifyCertbotHttp01Failure({ stdout: caOutput("unauthorized", `\u001b[31m${"x".repeat(5000)}`) });
    assert.ok(result.detail.length < 700);
    assert.ok(!result.detail.includes("\u001b"));
  });

  it("reports a concurrent Certbot run as busy", () => {
    const result = classifyCertbotHttp01Failure({ stderr: "Another instance of Certbot is already running." });
    assertRefused(result, HTTP01_CODES.CLIENT_BUSY, undefined);
  });

  it("leaves unrelated failures to the generic ACME error", () => {
    assert.equal(classifyCertbotHttp01Failure({ stdout: caOutput("constructor", "x") }), null);
    assert.equal(classifyCertbotHttp01Failure({ stderr: "urn:ietf:params:acme:error:rateLimited" }), null);
    assert.equal(classifyCertbotHttp01Failure({}), null);
  });
});

// skip-reason: platform - webroot ownership, modes and links are Linux-only.
describe("webroot inspection on a POSIX host", { skip: LINUX_USER_SKIP }, () => {
  const roots = [];

  function createWebroot({ challenge = true } = {}) {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "http01-webroot-")));
    roots.push(root);
    const webrootPath = path.join(root, "html");
    const challengeDir = path.join(webrootPath, ".well-known", "acme-challenge");
    fs.mkdirSync(challenge ? challengeDir : webrootPath, { recursive: true });
    return { root, webrootPath, challengeDir };
  }

  afterEach(() => {
    for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
  });

  it("accepts a real, writable challenge directory", () => {
    assert.deepEqual(inspectWebroot(createWebroot()), { ok: true });
  });

  it("needs write access to the challenge directory only", () => {
    const webroot = createWebroot();
    fs.chmodSync(path.dirname(webroot.challengeDir), 0o555);
    fs.chmodSync(webroot.webrootPath, 0o555);
    const result = inspectWebroot(webroot);
    fs.chmodSync(webroot.webrootPath, 0o755);
    fs.chmodSync(path.dirname(webroot.challengeDir), 0o755);
    assert.deepEqual(result, { ok: true });
  });

  it("reports a missing challenge directory", () => {
    const result = inspectWebroot(createWebroot({ challenge: false }));
    assertRefused(result, HTTP01_CODES.WEBROOT_MISSING, undefined);
    assert.match(result.detail, /packaged service cannot see \/tmp/);
  });

  it("reports a file in place of the challenge directory", () => {
    const webroot = createWebroot();
    fs.rmdirSync(webroot.challengeDir);
    fs.writeFileSync(webroot.challengeDir, "");
    assertRefused(inspectWebroot(webroot), HTTP01_CODES.WEBROOT_MISSING, undefined);
  });

  it("refuses a symbolic link at any level and names the real path", () => {
    for (const level of ["webroot", ".well-known", "acme-challenge"]) {
      const outside = createWebroot();
      const webroot = createWebroot();
      const [link, target] = {
        webroot: [webroot.webrootPath, outside.webrootPath],
        ".well-known": [path.dirname(webroot.challengeDir), path.dirname(outside.challengeDir)],
        "acme-challenge": [webroot.challengeDir, outside.challengeDir],
      }[level];
      fs.rmSync(link, { recursive: true });
      fs.symlinkSync(target, link);
      const result = inspectWebroot(webroot);
      assertRefused(result, HTTP01_CODES.WEBROOT_SYMLINK, undefined);
      assert.ok(result.detail.includes(outside.challengeDir), level);
    }
  });

  it("refuses a world-writable directory at any level", () => {
    for (const select of [(w) => w.webrootPath, (w) => path.dirname(w.challengeDir), (w) => w.challengeDir]) {
      const webroot = createWebroot();
      fs.chmodSync(select(webroot), 0o777);
      assertRefused(inspectWebroot(webroot), HTTP01_CODES.WEBROOT_WORLD_WRITABLE, undefined);
    }
  });

  it("refuses a protected directory that is a link into the webroot", () => {
    const webroot = createWebroot();
    const published = path.join(webroot.webrootPath, "certs");
    const alias = path.join(webroot.root, "tls");
    fs.mkdirSync(published);
    fs.symlinkSync(published, alias);
    assertRefused(inspectWebroot(webroot, { protectedPaths: [alias] }), HTTP01_CODES.WEBROOT_OVERLAP, "path_not_allowlisted");
  });

  it("separates wrong ownership from a read-only service sandbox", () => {
    const webroot = createWebroot();
    fs.chmodSync(webroot.challengeDir, 0o555);
    const denied = inspectWebroot(webroot);
    fs.chmodSync(webroot.challengeDir, 0o755);
    assertRefused(denied, HTTP01_CODES.WEBROOT_NOT_WRITABLE, undefined);

    const access = () => {
      throw Object.assign(new Error("read-only file system"), { code: "EROFS" });
    };
    const readOnly = inspectWebroot(webroot, { access });
    assertRefused(readOnly, HTTP01_CODES.WEBROOT_READ_ONLY, undefined);
    // Each installer run replaces the folders of the earlier one.
    assert.match(readOnly.detail, /every --write-path included, and --acme-webroot \S+$/);
  });
});
