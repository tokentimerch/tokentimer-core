"use strict";

// Builds the disposable CA: node build-issuer-revocation-pebble.js <directory> <ocsp|crl>
//
// Pebble only writes an OCSP address into its certificates, and its issuer may
// not sign CRLs. For the CRL run, two lines of the pinned source change: the
// configured address becomes a CRL distribution point, and the issuer gets the
// cRLSign key usage. A different source stops the build.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const MODULE = "github.com/letsencrypt/pebble/v2@v2.8.0";
const CRL_CHANGES = [
  ["template.OCSPServer = []string{ca.ocspResponderURL}", "template.CRLDistributionPoints = []string{ca.ocspResponderURL}"],
  ["x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,", "x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,"],
];

const [output, statusKind] = process.argv.slice(2);
assert.ok(output && ["ocsp", "crl"].includes(statusKind), "Expected a directory and ocsp or crl");
const work = fs.mkdtempSync(path.join(os.tmpdir(), "revocation-pebble-"));
const go = (args, cwd) => execFileSync("go", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
try {
  const { Dir } = JSON.parse(go(["mod", "download", "-json", MODULE], work));
  const source = path.join(work, "pebble");
  fs.cpSync(Dir, source, { recursive: true });
  const authority = path.join(source, "ca/ca.go");
  for (const entry of [source, path.dirname(authority)]) fs.chmodSync(entry, 0o755);
  fs.chmodSync(authority, 0o644);
  if (statusKind === "crl") {
    let code = fs.readFileSync(authority, "utf8");
    for (const [original, replacement] of CRL_CHANGES) {
      const parts = code.split(original);
      assert.equal(parts.length, 2, "The pinned Pebble source changed");
      code = parts.join(replacement);
    }
    fs.writeFileSync(authority, code);
  }
  fs.mkdirSync(output, { recursive: true });
  go(["build", "-buildvcs=false", "-o", path.join(path.resolve(output), "pebble"), "./cmd/pebble"], source);
} finally {
  // Module copies are read-only directories.
  if (process.platform !== "win32") execFileSync("chmod", ["-R", "u+w", work]);
  fs.rmSync(work, { recursive: true, force: true });
}
