#!/usr/bin/env bash
# Item 1 setup: the 0.23.0 release (existing Secrets, CloudNativePG, NetworkPolicy on).
source "$(dirname "$0")/lib.sh"
kubectl --context "$CTX" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "$CTX" apply -f -
DBPW=$(openssl rand -hex 16)
SESSION=$(openssl rand -hex 32)
ADMINPW=$(openssl rand -hex 12)
SIGN=$(openssl rand -hex 32)
REG=$(openssl rand -hex 32)
for name in DBPW SESSION ADMINPW SIGN REG; do
  val=${!name}
  echo "synthetic secret $name sha256 prefix: $(printf '%s' "$val" | sha256sum | cut -c1-12)"
done
K create secret generic custom-app \
  --from-literal=SESSION_SECRET="$SESSION" \
  --from-literal=ADMIN_EMAIL="admin@example.test" \
  --from-literal=ADMIN_PASSWORD="$ADMINPW" \
  --from-literal=DB_PASSWORD="$DBPW" \
  --from-literal=CERTOPS_SIGNING_ENCRYPTION_KEY="$SIGN" \
  --from-literal=CERTOPS_REGISTRATION_ENCRYPTION_KEY="$REG"
K create secret generic custom-db --type=kubernetes.io/basic-auth \
  --from-literal=username=tokentimer --from-literal=password="$DBPW"
K create secret generic certops-api-token \
  --from-literal=token="$(printf 'ttx_%016x_%064x' 0 0)"
K apply -f "$(dirname "$0")/fake-gitlab.yaml"
K rollout status deploy/tt1166-fake-gitlab --timeout=180s
