#!/usr/bin/env bash
# Trial only: a real OpenBao CA answers OCSP and publishes CRLs for the shipped helper.
set -euo pipefail
root=$PWD; work=$(mktemp -d); cd "$work"
install -m 0755 "$root/packages/agent/bin/tokentimer-observed-revocation-linux-amd64" helper
export BAO_IP=$1 TOKEN=trial-only
origin=http://$BAO_IP:8200
docker run -d --name trial-bao -p "$BAO_IP:8200:8200" -e BAO_DEV_ROOT_TOKEN_ID=$TOKEN -e VAULT_DEV_ROOT_TOKEN_ID=$TOKEN "$2" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null
trap 'docker rm -f trial-bao >/dev/null' EXIT
for _ in $(seq 60); do curl -fsS "$origin/v1/sys/health" >/dev/null 2>&1 && break; sleep 1; done
docker exec trial-bao sh -c 'bao version 2>/dev/null || vault version'
api() { curl -fsS -H "X-Vault-Token: $TOKEN" -X "$1" "$origin/v1/$2" ${3:+-d "$3"}; }
field() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{let v=JSON.parse(s).data;for(const k of process.argv[1].split("."))v=v[k];process.stdout.write(String(v))})' "$1"; }
for mount in root inter; do api POST sys/mounts/$mount '{"type":"pki","config":{"max_lease_ttl":"87600h"}}'; done
api POST root/config/urls "{\"crl_distribution_points\":\"$origin/v1/root/crl\"}" >/dev/null
api POST root/root/generate/internal '{"common_name":"Trial Root CA","ttl":"8760h","key_type":"ec","key_bits":256}' | field certificate > root.pem
api POST inter/intermediate/generate/internal '{"common_name":"Trial Issuing CA","key_type":"ec","key_bits":256}' | field csr > inter.csr
api POST root/root/sign-intermediate "$(node -e 'console.log(JSON.stringify({csr:require("fs").readFileSync("inter.csr","utf8"),ttl:"4380h",format:"pem"}))')" | field certificate > inter.pem
api POST inter/intermediate/set-signed "$(node -e 'console.log(JSON.stringify({certificate:require("fs").readFileSync("inter.pem","utf8")}))')" >/dev/null
api POST inter/roles/app '{"allow_any_name":true,"max_ttl":"72h","key_type":"ec","key_bits":256}' >/dev/null
issue() { api POST inter/issue/app '{"common_name":"app.example.test"}' > issued.json; field certificate < issued.json > leaf.pem; field serial_number < issued.json > serial; }
check() {
  node -e 'const p=f=>require("fs").readFileSync(f,"utf8").trim()+"\n";console.log(JSON.stringify({leaf:p("leaf.pem"),roots:[p("root.pem")],intermediates:[p("inter.pem")],allowedOrigins:[process.argv[1]]}))' "$origin" | ./helper > out.json
  node -e 'const r=JSON.parse(require("fs").readFileSync("out.json"));console.log(process.argv[1]+": "+r.verdict+" "+(r.reason||"-")+" "+(r.endpoints||[]).map(e=>e.source+"/"+e.kind+"="+e.outcome).join(", "));' "$1"
}
api POST inter/config/urls "{\"ocsp_servers\":\"$origin/v1/inter/ocsp\"}" >/dev/null
issue; check "OCSP only, valid"
openssl ocsp -issuer inter.pem -cert leaf.pem -url "$origin/v1/inter/ocsp" -CAfile root.pem -resp_text -respout ocsp.der 2>&1 | tee ocsp.txt | grep -E "Responder Id|Cert Status|Response verify|leaf.pem:|Subject: " || true
echo "certificates embedded in the OCSP response: $(grep -c 'BEGIN CERTIFICATE' ocsp.txt || true)"
api POST inter/revoke "{\"serial_number\":\"$(cat serial)\"}" >/dev/null; check "OCSP only, revoked"
api POST inter/config/urls "{\"crl_distribution_points\":\"$origin/v1/inter/crl\",\"ocsp_servers\":\"\"}" >/dev/null
issue; check "CRL only, valid"
api POST inter/revoke "{\"serial_number\":\"$(cat serial)\"}" >/dev/null; check "CRL only, revoked"
api POST inter/config/urls "{\"crl_distribution_points\":\"$origin/v1/inter/crl\",\"ocsp_servers\":\"$origin/v1/inter/ocsp\"}" >/dev/null
issue; check "OCSP and CRL, valid"
