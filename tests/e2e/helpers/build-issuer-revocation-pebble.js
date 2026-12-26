"use strict";

// Builds the disposable CA: node build-issuer-revocation-pebble.js <directory> <ocsp|crl>
//
// Pebble finds a revoked certificate among the issued ones first, so it accepts
// every repeated revocation. Both runs look for a revoked certificate first, and
// the CA then answers alreadyRevoked (RFC 8555, section 7.6).
//
// Pebble only writes an OCSP address into its certificates, and its issuer may
// not sign CRLs. For the CRL run, two more lines of the pinned source change: the
// configured address becomes a CRL distribution point, and the issuer gets the
// cRLSign key usage. A different source stops the build.
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const MODULE = "github.com/letsencrypt/pebble/v2@v2.8.0";
const REPEATED_REVOCATION = [
  ["\tcert := wfe.db.GetCertificateByDER(derBytes)\n\tif cert == nil {\n",
    "\tcert := wfe.db.GetCertificateByDER(derBytes)\n\tif wfe.db.GetRevokedCertificateByDER(derBytes) != nil {\n\t\tcert = nil\n\t}\n\tif cert == nil {\n"],
];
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
  fs.chmodSync(source, 0o755);
  for (const [file, changes] of [["wfe/wfe.go", REPEATED_REVOCATION], ["ca/ca.go", statusKind === "crl" ? CRL_CHANGES : []]]) {
    const target = path.join(source, file);
    fs.chmodSync(path.dirname(target), 0o755);
    fs.chmodSync(target, 0o644);
    let code = fs.readFileSync(target, "utf8");
    for (const [original, replacement] of changes) {
      const parts = code.split(original);
      assert.equal(parts.length, 2, "The pinned Pebble source changed");
      code = parts.join(replacement);
    }
    fs.writeFileSync(target, code);
  }
  fs.mkdirSync(output, { recursive: true });
  go(["build", "-buildvcs=false", "-o", path.join(path.resolve(output), "pebble"), "./cmd/pebble"], source);
} finally {
  // Module copies are read-only directories.
  if (process.platform !== "win32") execFileSync("chmod", ["-R", "u+w", work]);
  fs.rmSync(work, { recursive: true, force: true });
}
