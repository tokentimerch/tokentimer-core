#!/usr/bin/env bash
# Item 1: install the published 0.23.0 chart with CloudNativePG, existing Secrets and NetworkPolicy on.
source "$(dirname "$0")/lib.sh"
helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
helm repo update >/dev/null
helm install cnpg-operator cnpg/cloudnative-pg --namespace cnpg-system --create-namespace --version 0.23.0 --kube-context "$CTX" --wait
API_IP=$(kubectl --context "$CTX" get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')
echo "kube API endpoint: $API_IP"
helm install "$REL" oci://ghcr.io/tokentimerch/charts/tokentimer --version 0.23.0 \
  --kube-context "$CTX" --namespace "$NS" \
  -f "$(dirname "$0")/values-common.yaml" \
  --set-json "networkPolicy.egress.kubeApiServerCidrs=[\"${API_IP}/32\"]" \
  --set worker.cronjobs.autoSync.schedule='*/1 * * * *' \
  --wait --timeout 10m
rc=$?
helm list -n "$NS" --kube-context "$CTX"
K get deploy,cronjob,pods -o wide
assert "install-0.23.0" "$([[ $rc == 0 ]] && echo 1 || echo 0)" "helm exit $rc"
