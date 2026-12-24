# Runs the installed-agent check of the pull request, unchanged, on this machine.
set -euo pipefail
export GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted # the machine lives on such a runner
export NODE_ENV=test CERTOPS_ENABLED=true CERTOPS_CSR_DISPOSABLE_STACK=1 GOTOOLCHAIN=auto CI=true
export CERTOPS_SIGNING_ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
export CERTOPS_REGISTRATION_ENCRYPTION_KEY=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789
git init -q /srv/core && cd /srv/core
git fetch -q --depth 1 "$REPOSITORY" "$SHA" && git checkout -q FETCH_HEAD
bash trial/http01-distros/lab-pki.sh tests/e2e/http01-webroot
pnpm install --frozen-lockfile --reporter=append-only | tail -3
docker compose -f deploy/compose/docker-compose.test.yml up --detach --build --wait api 2>&1 | tail -5
node --test tests/e2e/http01-webroot/installed-agent.js </dev/null
if command -v getenforce >/dev/null; then
  getenforce; systemctl is-active auditd
  echo "SELinux refusals:"; ausearch --input-logs -m AVC,USER_AVC -i 2>&1 || true
fi
