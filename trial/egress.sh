#!/usr/bin/env bash
# Trial only: removes each protection in turn and expects the tests to fail,
# then traces the network calls of the shipped helper and of the agent checker.
set -euo pipefail
root=$PWD
module=$root/packages/agent/reference/observed-revocation
helper=$root/packages/agent/bin/tokentimer-observed-revocation-linux-amd64
work=$(mktemp -d)

echo "== mutations =="
mutate() { # name, test expected to fail, python expression on source text, file
  cp "$module/$4" "$work/original"
  python3 - "$module/$4" "$3" <<'P'
import sys
path, code = sys.argv[1:3]
s = open(path).read(); before = s
ns = {"s": s}; exec(code, ns); s = ns["s"]
assert s != before, "mutation did not apply"
open(path, "w").write(s)
P
  set +e
  (cd "$module" && go test -count=1 -timeout 60s ./... > "$work/log" 2>&1); code=$?
  set -e
  cp "$work/original" "$module/$4"
  if [ "$code" = 0 ] || ! grep -qE "FAIL: $2|panic: test timed out" "$work/log"; then echo "MUTATION SURVIVED: $1"; tail -30 "$work/log"; exit 1; fi
  echo "caught: $1 -> $(grep -oE '^ *--- FAIL: [^ ]+|panic: test timed out' "$work/log" | sort -u | tr '\n' ' ')"
}
mutate "connect by name instead of the checked address" TestNameCannotChangeAddressAfterTheCheck 's = s.replace("net.JoinHostPort(ip.String(), port))", "func() string { _ = ip; return address }())")' fetch.go
mutate "resolve before checking the approval" TestUnapprovedOriginIsNeverResolved 's = s.replace("\tif !originAllowed(u, allowedOrigins) {", "\t_, _ = net.DefaultResolver.LookupNetIP(ctx, \"ip\", u.Hostname())\n\tif !originAllowed(u, allowedOrigins) {")' fetch.go
mutate "skip the approval" TestUnapprovedOriginIsNeverResolved 's = s.replace("if !originAllowed(u, allowedOrigins) {", "if false {")' fetch.go
mutate "allow metadata addresses outside link-local" TestApprovedNameCannotReachDeniedAddresses 's = s.replace("!metadataAddresses[ip] && ", "")' fetch.go
mutate "allow link-local" TestApprovedNameCannotReachDeniedAddresses 's = s.replace("!ip.IsLinkLocalUnicast() && ", "")' fetch.go
mutate "allow loopback" TestApprovedNameCannotReachDeniedAddresses 's = s.replace("!ip.IsLoopback() && ", "")' fetch.go
mutate "check only the first address" TestApprovedNameCannotReachDeniedAddresses 's = s.replace("range ips {\n\t\tif !safeResponderIP", "range ips[:1] {\n\t\tif !safeResponderIP")' fetch.go
mutate "follow redirects" TestNetworkFailureReasons 's = s.replace("return http.ErrUseLastResponse", "return nil")' fetch.go
mutate "no size limit" TestNetworkFailureReasons 's = s.replace("if len(result) > maxBytes {", "if false {")' fetch.go
mutate "no time limit" TestResponderCannotHoldTheCheck 's = s.replace("15*time.Second", "15*time.Hour")' fetch.go
mutate "accept any HTTPS certificate" TestNetworkFailureReasons 's = s.replace("RootCAs: pool, VerifyConnection:", "RootCAs: pool, InsecureSkipVerify: true, VerifyConnection:").replace("return errDistrustedResponder\n\t}}", "return nil\n\t}}")' fetch.go
(cd "$module" && git diff --exit-code --stat -- . && go test -count=1 ./...)

echo "== traced network calls of the shipped helper =="
cd "$work"
cat > ca.cnf <<'C'
[ca]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[leaf]
basicConstraints=CA:false
crlDistributionPoints=URI:http://pki.example.test/ca.crl
authorityInfoAccess=OCSP;URI:http://pki.example.test/ocsp,caIssuers;URI:http://pki.example.test/ca.crt
C
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.pem -subj "/CN=Trial CA" -days 2 -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n'; cat ca.cnf) -extensions ca 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=app.example.test" 2>/dev/null
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ca.cnf -extensions leaf -out leaf.pem 2>/dev/null
install -m 0755 "$helper" helper
sha256sum helper
trace() { # label, expected(none|some), command...
  local label=$1 expected=$2; shift 2
  strace -f -qq -e trace=network -o trace.log "$@" > out.json
  local calls; calls=$(grep -cE 'socket\(AF_INET|connect\(.*AF_INET|sendto\(.*AF_INET' trace.log || true)
  echo "$label: internet socket calls=$calls result=$(node -e 'const r=JSON.parse(require("fs").readFileSync("out.json"));const l=Array.isArray(r)?r:[r];console.log(l.map(x=>[x.state||x.verdict,x.reason||"-",(x.endpoints||[]).map(e=>e.kind+":"+e.approval+":"+e.outcome).join(",")].join(" ")).join(" | "))')"
  if { [ "$expected" = none ] && [ "$calls" != 0 ]; } || { [ "$expected" = some ] && [ "$calls" = 0 ]; }; then cat trace.log; echo "unexpected network calls"; exit 1; fi
}
input() { node -e 'const fs=require("fs");const p=f=>fs.readFileSync(f,"utf8");console.log(JSON.stringify({...JSON.parse(process.argv[1]),leaf:p("leaf.pem"),roots:[p("ca.pem")],intermediates:[]}))' "$1" > input.json; }
run_helper() { ./helper < input.json; }; export -f run_helper
input '{"mode":"inspect","allowedOrigins":[]}'; trace "helper, addresses only" none bash -c run_helper
input '{"mode":"inspect","allowedOrigins":["http://pki.example.test"]}'; trace "helper, addresses only, approved" none bash -c run_helper
input '{"allowedOrigins":[]}'; trace "helper, check, nothing approved" none bash -c run_helper
input '{"allowedOrigins":["http://other.example.test","https://pki.example.test"]}'; trace "helper, check, other origins approved" none bash -c run_helper
input '{"allowedOrigins":["http://pki.example.test"]}'; trace "helper, check, approved (control)" some bash -c run_helper

echo "== traced network calls of the agent checker =="
cat > checker.cjs <<C
const { createScanChecker } = require("$root/packages/agent/src/revocation/observation");
const { validateObservedRevocation } = require("$root/packages/agent/src/revocation/config");
const { X509Certificate } = require("node:crypto");
const pem = require("node:fs").readFileSync("leaf.pem", "utf8");
const fingerprintSha256 = new X509Certificate(pem).fingerprint256.replace(/:/g, "").toLowerCase();
(async () => {
  const config = validateObservedRevocation(JSON.parse(process.argv[2]));
  const check = await createScanChecker(config);
  process.stdout.write(JSON.stringify(await check({ certificatePem: pem, fingerprintSha256, intermediateCertificates: [] })));
})();
C
trace "agent, turned off" none node checker.cjs '{"enabled":false,"allowedOrigins":["http://pki.example.test"]}'
trace "agent, nothing approved" none node checker.cjs '{"enabled":true,"allowedOrigins":[],"trustAnchorFiles":["ca.pem"]}'
trace "agent, another origin approved" none node checker.cjs '{"enabled":true,"allowedOrigins":["http://other.example.test"],"trustAnchorFiles":["ca.pem"]}'
trace "agent, approved (control)" some node checker.cjs '{"enabled":true,"allowedOrigins":["http://pki.example.test"],"trustAnchorFiles":["ca.pem"]}'
echo "EGRESS TRIAL PASSED"
