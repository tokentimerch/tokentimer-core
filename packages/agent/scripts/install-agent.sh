#!/bin/sh
# install-agent.sh - install the TokenTimer CertOps Agent as a systemd service.
#
# This script installs FROM THE LOCAL PACKAGE DIRECTORY it lives in
# (packages/agent of a checked-out or unpacked release); it never downloads
# remote artifacts. A hosted one-liner installer will come later.
#
# What it does (see --help for flags):
#   1. Verifies OS/arch (Linux amd64/arm64; macOS best-effort for dev) and
#      that the installed Node satisfies the package.json "engines" range.
#   2. Creates the tokentimer-agent system user.
#   3. Copies the agent package to /opt/tokentimer-agent/app and creates the
#      state (config + credential) dir /opt/tokentimer-agent/state with 0700.
#   4. Writes a config.json skeleton (0600) from flags/env.
#   5. Stores the bootstrap token in state/bootstrap.env (0600) for the
#      service's first-run registration. The token is single-use and is
#      NEVER echoed back to the terminal by this script.
#   6. Installs, enables       and starts the tokentimer-agent systemd unit
#      (template: tokentimer-agent.service next to this script), writes a
#      target-specific drop-in override for ReadWritePaths from --write-path
#      plus auto-detected OS trust-store dirs (Ubuntu/Debian and
#      RHEL/AlmaLinux), and optionally installs a polkit rule for
#      --reload-service units.
#
# Security notes:
#   - config.json is 0600 and the state dir is 0700, matching what the agent
#     itself enforces (src/config/index.js re-asserts modes on every write).
#   - Prefer passing the bootstrap token via the TOKENTIMER_AGENT_BOOTSTRAP_TOKEN
#     environment variable over --bootstrap-token so it does not land in
#     shell history or process listings.

set -eu

INSTALL_ROOT="/opt/tokentimer-agent"
APP_DIR="$INSTALL_ROOT/app"
STATE_DIR="$INSTALL_ROOT/state"
AGENT_USER="tokentimer-agent"
UNIT_NAME="tokentimer-agent.service"
UNIT_DEST="/etc/systemd/system/$UNIT_NAME"

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PACKAGE_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
UNIT_TEMPLATE="$SCRIPT_DIR/$UNIT_NAME"

API_URL=""
WORKSPACE_ID=""
BOOTSTRAP_TOKEN="${TOKENTIMER_AGENT_BOOTSTRAP_TOKEN:-}"
CA_BUNDLE=""
DRY_RUN=0
UNINSTALL=0
# Space-separated absolute paths for cert/deploy writes (B16). Populated via
# repeated --write-path flags and/or --write-paths-file.
WRITE_PATHS=""
# Webroots served by an existing web server. The agent gets write access to
# <webroot>/.well-known/acme-challenge only.
ACME_WEBROOTS=""
# Space-separated reload service names (nginx|apache|httpd|haproxy).
RELOAD_SERVICES=""
# 0 (default): merge --reload-service with grants from an earlier install.
# 1: the --reload-service list replaces them (see --replace-reload-services).
POLKIT_REPLACE=0
WRITE_PATHS_FILE=""
# Empty: keep the limit already on the host. "default": packaged limit.
MEMORY_MAX=""
ALLOW_INSECURE_LOCAL_HTTP=0
# auto: grant when Debian/RHEL trust-store tools are present (Ubuntu
# 22/24/26 and AlmaLinux 9). on: require them. off: skip.
TRUST_STORE_MODE=auto
VALIDATE_SERVER_URL_JS="$SCRIPT_DIR/validate-server-url.js"

UNIT_DROPIN_DIR="/etc/systemd/system/${UNIT_NAME}.d"
UNIT_DROPIN_FILE="$UNIT_DROPIN_DIR/override.conf"
MEMORY_DROPIN_FILE="$UNIT_DROPIN_DIR/memory.conf"
POLKIT_RULE_FILE="/etc/polkit-1/rules.d/50-tokentimer-agent.rules"
HOST_SANDBOX_JS="$SCRIPT_DIR/host-sandbox.js"

usage() {
  cat <<'EOF'
Usage:
  sudo ./install-agent.sh --api-url URL --workspace-id ID [options]
  sudo ./install-agent.sh --uninstall [--dry-run]

Installs the TokenTimer CertOps Agent from this local package directory as a
hardened systemd service running as the tokentimer-agent system user.
(No remote downloads; a hosted one-liner installer comes later.)

Required for install:
  --api-url URL          Control plane base URL (config.json serverUrl).
                         Must be https:// unless --allow-insecure-local-http
                         is set AND the host is loopback (localhost / 127/8 /
                         ::1 / *.localhost), matching the agent runtime.
  --workspace-id ID      Workspace the agent belongs to (recorded in
                         config.json; the bootstrap token is already
                         workspace-scoped server-side).
  Bootstrap token        Supplied interactively: when neither the
                         TOKENTIMER_AGENT_BOOTSTRAP_TOKEN env var nor
                         --bootstrap-token is given, the installer reads the
                         token from a hidden prompt (recommended; nothing
                         lands in shell history or process listings). The
                         env var is the non-interactive alternative.
                         --bootstrap-token TOKEN still works but is
                         discouraged: argv is visible in process listings.
                         Single-use ttboot_ token created in the dashboard
                         (CertOps > Deploy an agent).

Options:
  --ca-bundle PATH       PEM CA bundle for a private-CA control plane
                         (copied into the state dir, config.json caBundlePath).
  --write-path PATH      Absolute directory the agent may write certificates
                         into (repeatable). Examples: /etc/letsencrypt,
                         /etc/nginx/certs, /etc/ssl/tokentimer. Never grants
                         all of /etc. Paths are installed into a systemd
                         drop-in ReadWritePaths list. Do not use this for the
                         OS trust store: the installer takes ownership of
                         --write-path dirs, which would break /etc/ssl/certs
                         for the rest of the host. Trust-store dirs are
                         granted automatically (see --trust-store). Pass
                         every path again on each re-run: the installer lists
                         the ones it removes.
  --write-paths-file F   File with one absolute write path per line (# comments
                         and blank lines allowed). Merged with --write-path.
  --acme-webroot PATH    Existing web server directory to use for ACME HTTP-01
                         (repeatable, Linux only, no spaces). Creates
                         PATH/.well-known/acme-challenge when missing and lets
                         the agent write there and nowhere else in PATH. Pass
                         it again on every re-run. Do not use --write-path for
                         a webroot: it takes ownership of the directory.
  --trust-store          Require the OS machine trust-store grant (default
                         is to apply it automatically when this host is
                         Debian/Ubuntu or RHEL/AlmaLinux). Ubuntu/Debian:
                         /usr/local/share/ca-certificates and /etc/ssl/certs.
                         RHEL/AlmaLinux: pki anchors, extracted bundles, and
                         /etc/pki/tls/certs. Opens those paths in
                         ReadWritePaths and grants tokentimer-agent write
                         via setfacl, or group-write with owner left root
                         when setfacl is missing. Never chowns the store.
                         Fails if neither update-ca-certificates nor
                         update-ca-trust is on PATH.
  --no-trust-store       Skip the OS trust-store grant (renew-only hosts).
  --reload-service NAME  Allow the agent to `systemctl reload` this service
                         via a generated polkit rule (repeatable). Allowed:
                         nginx, apache/apache2, httpd, haproxy. Polkit is used
                         instead of sudoers because the unit keeps
                         NoNewPrivileges=true (sudo cannot escalate).
                         A re-run MERGES with the reload grants already on
                         the host, so adding one service never drops another.
  --replace-reload-services
                         Make the --reload-service list authoritative: grants
                         not listed are removed (the installer prints each
                         dropped unit). With no --reload-service this removes
                         the polkit rule entirely.
  --memory-max SIZE      Memory ceiling for the agent and the processes it
                         starts, for example 768M or 1G, at least 128M.
                         "infinity" removes the ceiling. Later runs keep the
                         value; "default" returns to the packaged limit (512M).
                         Reapply all --write-path options or lose write access.
                         Check systemctl cat tokentimer-agent for ReadWritePaths.
  --allow-insecure-local-http
                         Permit plain http:// ONLY for loopback hosts, matching
                         the runtime allowInsecureLocalHttp gate. Required for
                         local development; never use for production. Also
                         writes allowInsecureLocalHttp=true into config.json.
  --dry-run              Print every action without executing anything.
  --uninstall            Stop/disable the service and remove the app dir,
                         unit file, generated drop-ins, and polkit rule. The
                         state dir (credential, keys) and the system user are
                         preserved; remove them manually once you are sure
                         (rm -rf /opt/tokentimer-agent &&
                         userdel tokentimer-agent).
  -h, --help             Show this help.

Layout created:
  /opt/tokentimer-agent/app     agent package (read-only at runtime)
  /opt/tokentimer-agent/state   config dir, mode 0700, owner tokentimer-agent:
                                config.json (0600), credential (0600, written
                                by the agent at registration), bootstrap.env
                                (0600, deleted automatically by the agent
                                after its first successful registration),
                                acme/certbot/{config,work,logs} (certbot
                                --config-dir/--work-dir/--logs-dir),
                                acme/acme.sh/ (acme.sh --home/--config-home)
                                with dnsapi/dns_certops.sh -> app/bin symlink
  .../tokentimer-agent.service.d/override.conf
                                generated ReadWritePaths (state + --write-path
                                + --acme-webroot + auto-detected OS trust-store
                                dirs)
  .../tokentimer-agent.service.d/memory.conf
                                optional, only when --memory-max is set
                                (re-runs keep it)
  /etc/polkit-1/rules.d/50-tokentimer-agent.rules
                                optional, only when --reload-service is set
                                (re-runs merge; see --replace-reload-services)

After install:
  systemctl status tokentimer-agent
  journalctl -u tokentimer-agent -f

Host permissions note:
  ReadWritePaths lets the sandbox reach a path; the tokentimer-agent user
  must still own or have write ACL on those directories. Ensure that before
  enabling deploy jobs (for example: setfacl -m u:tokentimer-agent:rwx DIR).
  --trust-store applies that ACL (or a group-write fallback) on the OS
  trust-store directories itself when Debian/Ubuntu or RHEL/AlmaLinux
  tools are present. Pass --no-trust-store to skip.
EOF
}

log() { printf '%s\n' "install-agent: $*"; }
fail() { printf '%s\n' "install-agent: ERROR: $*" >&2; exit 1; }

# Runs (or prints, under --dry-run) a non-secret command. Never pass the
# bootstrap token through this function: its arguments are echoed.
run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '%s\n' "[dry-run] $*"
  else
    "$@"
  fi
}

# Grant the unprivileged agent user write on an OS-owned CA directory
# without taking ownership. Prefer setfacl (Ubuntu 22/24/26); fall back to
# group-write with owner left root when the acl package is missing
# (AlmaLinux 9 minimal). Recursive on RHEL extracted/ because
# update-ca-trust extract writes into pem/openssl/java children.
grant_trust_store_write() {
  trust_path="$1"
  if [ ! -d "$trust_path" ]; then
    log "Creating trust-store directory $trust_path (root-owned, mode 0755)"
    run mkdir -p "$trust_path"
    run chmod 0755 "$trust_path"
  fi
  recursive=no
  if [ "$(node "$HOST_SANDBOX_JS" is-trust-store-recursive-acl "$trust_path")" = "yes" ]; then
    recursive=yes
  fi
  if command -v setfacl >/dev/null 2>&1; then
    if [ "$recursive" = yes ]; then
      run setfacl -R -m "u:${AGENT_USER}:rwx" "$trust_path"
    else
      run setfacl -m "u:${AGENT_USER}:rwx" "$trust_path"
    fi
  else
    log "setfacl not found; granting group-write on $trust_path to $AGENT_USER (owner stays root)"
    if [ "$recursive" = yes ]; then
      run chgrp -R "$AGENT_USER" "$trust_path"
      run chmod -R g+w "$trust_path"
    else
      run chgrp "$AGENT_USER" "$trust_path"
      run chmod g+w "$trust_path"
    fi
  fi
}

# Validate the whole argument before adding it to the space-separated path list.
add_webroot() {
  validated=$(node "$HOST_SANDBOX_JS" validate-webroot "$1") \
    || fail "invalid --acme-webroot: $1"
  ACME_WEBROOTS="$ACME_WEBROOTS $validated"
}

# Let the agent write ACME HTTP-01 challenge files under one webroot. Existing
# directories keep their owner and mode: the web server must still read them.
grant_challenge_write() {
  webroot="$1"
  challenge_dir="$webroot/.well-known/acme-challenge"
  for directory in "$webroot/.well-known" "$challenge_dir"; do
    if [ ! -d "$directory" ]; then
      run mkdir "$directory"
      run chmod 0755 "$directory"
    fi
  done
  if command -v setfacl >/dev/null 2>&1; then
    run setfacl -m "u:${AGENT_USER}:rwx" "$challenge_dir" \
      || fail "cannot grant $AGENT_USER access to $challenge_dir. Check POSIX ACL support on this filesystem before retrying."
  else
    # The web server may read a private folder through the group replaced here.
    [ ! -d "$challenge_dir" ] || [ -n "$(find "$challenge_dir" -prune -perm -005)" ] \
      || fail "setfacl is not installed and $challenge_dir is private: changing its group could block the web server. Install the acl package, then retry."
    log "setfacl not found; granting group-write on $challenge_dir to $AGENT_USER (owner unchanged)"
    run chgrp "$AGENT_USER" "$challenge_dir"
    run chmod g+w "$challenge_dir"
  fi
  if [ "$DRY_RUN" -eq 0 ]; then
    node "$HOST_SANDBOX_JS" check-challenge-access --user "$AGENT_USER" "$challenge_dir" \
      || fail "$AGENT_USER needs search permission on every parent directory and write and search permissions on $challenge_dir."
  fi
}

while [ $# -gt 0 ]; do
  case "$1" in
    --api-url) API_URL="${2:-}"; shift 2 ;;
    --api-url=*) API_URL="${1#--api-url=}"; shift ;;
    --workspace-id) WORKSPACE_ID="${2:-}"; shift 2 ;;
    --workspace-id=*) WORKSPACE_ID="${1#--workspace-id=}"; shift ;;
    --bootstrap-token) BOOTSTRAP_TOKEN="${2:-}"; shift 2 ;;
    --bootstrap-token=*) BOOTSTRAP_TOKEN="${1#--bootstrap-token=}"; shift ;;
    --ca-bundle) CA_BUNDLE="${2:-}"; shift 2 ;;
    --ca-bundle=*) CA_BUNDLE="${1#--ca-bundle=}"; shift ;;
    --write-path)
      [ -n "${2:-}" ] || fail "--write-path requires an absolute directory path"
      WRITE_PATHS="$WRITE_PATHS ${2}"
      shift 2
      ;;
    --write-path=*)
      WRITE_PATHS="$WRITE_PATHS ${1#--write-path=}"
      shift
      ;;
    --acme-webroot)
      [ -n "${2:-}" ] || fail "--acme-webroot requires an absolute directory path"
      add_webroot "$2"
      shift 2
      ;;
    --acme-webroot=*)
      add_webroot "${1#--acme-webroot=}"
      shift
      ;;
    --write-paths-file) WRITE_PATHS_FILE="${2:-}"; shift 2 ;;
    --write-paths-file=*) WRITE_PATHS_FILE="${1#--write-paths-file=}"; shift ;;
    --reload-service)
      [ -n "${2:-}" ] || fail "--reload-service requires a service name"
      RELOAD_SERVICES="$RELOAD_SERVICES ${2}"
      shift 2
      ;;
    --reload-service=*)
      RELOAD_SERVICES="$RELOAD_SERVICES ${1#--reload-service=}"
      shift
      ;;
    --replace-reload-services) POLKIT_REPLACE=1; shift ;;
    --memory-max)
      [ -n "${2:-}" ] || fail "--memory-max requires a size such as 768M"
      MEMORY_MAX="$2"
      shift 2
      ;;
    --memory-max=*)
      MEMORY_MAX="${1#--memory-max=}"
      [ -n "$MEMORY_MAX" ] || fail "--memory-max requires a size such as 768M"
      shift
      ;;
    --allow-insecure-local-http) ALLOW_INSECURE_LOCAL_HTTP=1; shift ;;
    --trust-store)
      [ "$TRUST_STORE_MODE" = off ] && fail "cannot combine --trust-store and --no-trust-store"
      TRUST_STORE_MODE=on
      shift
      ;;
    --no-trust-store)
      [ "$TRUST_STORE_MODE" = on ] && fail "cannot combine --trust-store and --no-trust-store"
      TRUST_STORE_MODE=off
      shift
      ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1 (see --help)" ;;
  esac
done

OS=$(uname -s)
ARCH=$(uname -m)
IS_DARWIN=0
case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64|aarch64|arm64) : ;;
      *) fail "unsupported architecture '$ARCH' (supported: amd64/x86_64, arm64/aarch64)" ;;
    esac
    ;;
  Darwin)
    IS_DARWIN=1
    log "macOS detected: best-effort dev install (no system user, no systemd unit)."
    ;;
  *)
    fail "unsupported OS '$OS'. The agent installer supports Linux (amd64/arm64) and, best-effort for development, macOS."
    ;;
esac

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" -eq 1 ]; then
  if [ "$IS_DARWIN" -eq 1 ]; then
    log "macOS: no systemd unit to remove. Removing app dir only."
    run rm -rf "$APP_DIR"
    log "Done. State dir $STATE_DIR (credential, keys) was preserved."
    exit 0
  fi
  [ "$DRY_RUN" -eq 1 ] || [ "$(id -u)" -eq 0 ] || fail "uninstall must run as root (use sudo)"
  if [ -f "$UNIT_DEST" ] || systemctl list-unit-files "$UNIT_NAME" >/dev/null 2>&1; then
    run systemctl stop "$UNIT_NAME" || true
    run systemctl disable "$UNIT_NAME" || true
  fi
  run rm -f "$UNIT_DEST"
  run rm -f "$UNIT_DROPIN_FILE" "$MEMORY_DROPIN_FILE"
  run rmdir "$UNIT_DROPIN_DIR" 2>/dev/null || true
  run rm -f "$POLKIT_RULE_FILE"
  run systemctl daemon-reload
  run rm -rf "$APP_DIR"
  log "Uninstalled the service, generated drop-ins, polkit rule, and app dir."
  log "Preserved (remove manually once you are sure):"
  log "  - $STATE_DIR (agent credential, keys, replay store)"
  log "  - system user $AGENT_USER (userdel $AGENT_USER)"
  exit 0
fi

# ----------------------------------------------------------- validate input
[ -n "$API_URL" ] || fail "--api-url is required (control plane base URL)"
[ -n "$WORKSPACE_ID" ] || fail "--workspace-id is required"

# Hidden interactive prompt (preferred path): the dashboard's copyable
# command carries no token; the operator pastes it here, with terminal echo
# disabled, so it never touches shell history or process listings.
if [ -z "$BOOTSTRAP_TOKEN" ] && [ "$DRY_RUN" -eq 0 ]; then
  if [ -t 0 ]; then
    printf '%s' "install-agent: paste the bootstrap token (input hidden): " >&2
    stty -echo
    # Restore echo even if the read is interrupted.
    trap 'stty echo 2>/dev/null || true' EXIT INT TERM
    IFS= read -r BOOTSTRAP_TOKEN
    stty echo
    trap - EXIT INT TERM
    printf '\n' >&2
  fi
fi
if [ -z "$BOOTSTRAP_TOKEN" ] && [ "$DRY_RUN" -eq 1 ]; then
  log "dry-run: no bootstrap token supplied; a real install prompts for it interactively."
else
  [ -n "$BOOTSTRAP_TOKEN" ] || fail "bootstrap token is required: paste it at the interactive prompt, or set TOKENTIMER_AGENT_BOOTSTRAP_TOKEN"
  case "$BOOTSTRAP_TOKEN" in
    ttboot_*) : ;;
    *) fail "bootstrap token does not look like a ttboot_ token (value not shown)" ;;
  esac
fi
case "$API_URL" in
  http://*|https://*) : ;;
  *) fail "--api-url must start with http:// or https://" ;;
esac
# These values are interpolated into config.json below; refuse anything that
# could break out of a JSON string instead of trying to escape it.
case "$API_URL" in
  *\"*|*\\*) fail "--api-url must not contain double quotes or backslashes" ;;
esac
case "$WORKSPACE_ID" in
  *\"*|*\\*) fail "--workspace-id must not contain double quotes or backslashes" ;;
esac
if printf '%s%s' "$API_URL" "$WORKSPACE_ID" | LC_ALL=C tr -d '[:print:]' | grep -q .; then
  fail "--api-url and --workspace-id must not contain control or non-printable characters"
fi

# Match the agent runtime serverUrl gate exactly (src/protocol parseServerUrl):
# https always ok; plain http only for loopback when --allow-insecure-local-http.
[ -f "$VALIDATE_SERVER_URL_JS" ] || fail "server URL validator not found: $VALIDATE_SERVER_URL_JS"
VALIDATE_ARGS="$API_URL"
if [ "$ALLOW_INSECURE_LOCAL_HTTP" -eq 1 ]; then
  VALIDATE_ARGS="$VALIDATE_ARGS --allow-insecure-local-http"
fi
# shellcheck disable=SC2086
NORMALIZED_API_URL=$(node "$VALIDATE_SERVER_URL_JS" $VALIDATE_ARGS) \
  || fail "--api-url was rejected by the same rule the agent runtime uses (https required; http only for loopback with --allow-insecure-local-http)"
API_URL="$NORMALIZED_API_URL"
if [ -n "$CA_BUNDLE" ]; then
  [ -f "$CA_BUNDLE" ] || fail "--ca-bundle file not found: $CA_BUNDLE"
  grep -q "BEGIN CERTIFICATE" "$CA_BUNDLE" || fail "--ca-bundle contains no PEM certificate block"
  if grep -q "PRIVATE KEY" "$CA_BUNDLE"; then
    fail "--ca-bundle contains private key material; a CA bundle must hold public certificates only"
  fi
fi

[ -f "$PACKAGE_DIR/package.json" ] || fail "agent package.json not found next to this script (expected $PACKAGE_DIR/package.json); run from an unpacked agent package"
[ -f "$PACKAGE_DIR/bin/tokentimer-agent.js" ] || fail "agent entrypoint bin/tokentimer-agent.js not found in $PACKAGE_DIR"
[ -f "$UNIT_TEMPLATE" ] || { [ "$IS_DARWIN" -eq 1 ] || fail "systemd unit template not found: $UNIT_TEMPLATE"; }
[ -f "$HOST_SANDBOX_JS" ] || fail "host sandbox helper not found: $HOST_SANDBOX_JS"

# Merge --write-paths-file into WRITE_PATHS, then validate every path through
# host-sandbox.js (rejects /, /etc, relative paths, and shell metacharacters).
if [ -n "$WRITE_PATHS_FILE" ]; then
  [ -f "$WRITE_PATHS_FILE" ] || fail "--write-paths-file not found: $WRITE_PATHS_FILE"
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ""|\#*) continue ;;
    esac
    WRITE_PATHS="$WRITE_PATHS $line"
  done < "$WRITE_PATHS_FILE"
fi
VALIDATED_WRITE_PATHS=""
for write_path in $WRITE_PATHS; do
  validated=$(node "$HOST_SANDBOX_JS" validate-path "$write_path") \
    || fail "invalid --write-path: $write_path"
  VALIDATED_WRITE_PATHS="$VALIDATED_WRITE_PATHS $validated"
done
WRITE_PATHS=$VALIDATED_WRITE_PATHS

for validated in $ACME_WEBROOTS; do
  [ "$IS_DARWIN" -eq 0 ] || fail "--acme-webroot requires a Linux host"
  [ -d "$validated" ] || fail "--acme-webroot is not an existing directory: $validated"
  [ "$(readlink -f "$validated")" = "$validated" ] \
    || fail "--acme-webroot goes through a symbolic link; pass the real path $(readlink -f "$validated")"
  for directory in "$validated/.well-known" "$validated/.well-known/acme-challenge"; do
    [ ! -L "$directory" ] || fail "$directory is a symbolic link; the agent refuses a webroot that uses one"
  done
done

# OS-owned CA directories for this host family. Kept separate from
# WRITE_PATHS so the mkdir/chown/chmod loop below never takes ownership of
# /etc/ssl/certs (or the RHEL pki store). Default is auto: Ubuntu 22/24/26
# and AlmaLinux 9 all get the grant when their update command exists.
TRUST_STORE_PATHS=""
if [ "$TRUST_STORE_MODE" != off ]; then
  TRUST_STORE_FAMILY=""
  if command -v update-ca-certificates >/dev/null 2>&1 || [ -x /usr/sbin/update-ca-certificates ]; then
    TRUST_STORE_FAMILY="debian"
  elif command -v update-ca-trust >/dev/null 2>&1 || [ -x /usr/bin/update-ca-trust ]; then
    TRUST_STORE_FAMILY="rhel"
  fi
  if [ -n "$TRUST_STORE_FAMILY" ]; then
    TRUST_STORE_PATHS=$(node "$HOST_SANDBOX_JS" trust-store-paths "$TRUST_STORE_FAMILY") \
      || fail "could not resolve trust-store write paths for family $TRUST_STORE_FAMILY"
    log "Trust-store family $TRUST_STORE_FAMILY: opening $(printf '%s' "$TRUST_STORE_PATHS" | tr '\n' ' ')"
  elif [ "$TRUST_STORE_MODE" = on ]; then
    fail "--trust-store requires update-ca-certificates (Debian/Ubuntu) or update-ca-trust (RHEL/AlmaLinux) on PATH"
  else
    log "No Debian/Ubuntu or RHEL/AlmaLinux trust-store tools on PATH; skipping OS trust-store grant."
  fi
else
  log "Skipping OS trust-store grant (--no-trust-store)."
fi

if [ -n "$MEMORY_MAX" ] && [ "$MEMORY_MAX" != default ]; then
  node "$HOST_SANDBOX_JS" memory-override "$MEMORY_MAX" >/dev/null \
    || fail "invalid --memory-max: $MEMORY_MAX"
fi

VALIDATED_RELOAD_SERVICES=""
for reload_service in $RELOAD_SERVICES; do
  node "$HOST_SANDBOX_JS" map-reload-service "$reload_service" >/dev/null \
    || fail "invalid --reload-service: $reload_service"
  VALIDATED_RELOAD_SERVICES="$VALIDATED_RELOAD_SERVICES $reload_service"
done
RELOAD_SERVICES=$VALIDATED_RELOAD_SERVICES

if [ "$DRY_RUN" -eq 0 ] && [ "$IS_DARWIN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  fail "install must run as root (use sudo)"
fi

# -------------------------------------------------------- node version gate
REQUIRED_RANGE=$(sed -n 's/.*"node"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PACKAGE_DIR/package.json")
command -v node >/dev/null 2>&1 || fail "node is not installed or not on PATH; the agent requires Node '$REQUIRED_RANGE'"
NODE_VERSION=$(node -v) || fail "could not determine installed Node version"
[ -f "$SCRIPT_DIR/check-node-engine.js" ] || fail "Node version validator is missing from the agent package"
node "$SCRIPT_DIR/check-node-engine.js" "$REQUIRED_RANGE" "$NODE_VERSION" || fail "Node $NODE_VERSION does not satisfy the agent's engines.node '$REQUIRED_RANGE'"
log "Node $NODE_VERSION satisfies engines.node '$REQUIRED_RANGE'."

# Reject ineffective reload grants before changing users, files or services.
# The legacy local authority cannot constrain a grant by systemd unit/verb.
if [ -n "$RELOAD_SERVICES" ] && [ "$IS_DARWIN" -eq 0 ]; then
  if command -v pkaction >/dev/null 2>&1; then
    POLKIT_VERSION=$(pkaction --version 2>/dev/null) || fail "could not inspect polkit for service reload"
    node "$HOST_SANDBOX_JS" check-polkit "$POLKIT_VERSION" \
      || fail "service reload authorization is unavailable; no installation changes were made"
  elif [ "$DRY_RUN" -eq 0 ]; then
    fail "--reload-service needs polkit with JavaScript rules (0.106 or newer). Install a supported polkit package before retrying; no broad sudo/pkla grant is installed."
  else
    log "[dry-run] --reload-service requires polkit JavaScript rules (0.106 or newer) before installation."
  fi
fi

# ------------------------------------------------------------- system user
if [ "$IS_DARWIN" -eq 0 ]; then
  # The unit and installed files use a named group. Create it explicitly even
  # when an earlier attempt or the operator already created the account.
  if ! getent group "$AGENT_USER" >/dev/null 2>&1; then
    if command -v groupadd >/dev/null 2>&1; then
      run groupadd --system "$AGENT_USER"
    elif command -v addgroup >/dev/null 2>&1; then
      run addgroup -S "$AGENT_USER"
    else
      fail "neither groupadd nor addgroup is available to create the $AGENT_USER system group"
    fi
  fi
  if id "$AGENT_USER" >/dev/null 2>&1; then
    log "System user $AGENT_USER already exists."
  elif command -v useradd >/dev/null 2>&1; then
    run useradd --system --gid "$AGENT_USER" --home-dir "$INSTALL_ROOT" --no-create-home --shell /usr/sbin/nologin "$AGENT_USER"
  elif command -v adduser >/dev/null 2>&1; then
    run adduser -S -G "$AGENT_USER" -H -h "$INSTALL_ROOT" -s /sbin/nologin "$AGENT_USER"
  else
    fail "neither useradd nor adduser is available to create the $AGENT_USER system user"
  fi
fi

# Keep an existing service and its configuration intact if a webroot is unusable.
for webroot in $ACME_WEBROOTS; do
  grant_challenge_write "$webroot"
done

# ------------------------------------------------------------ install files
# Staged, atomic-swap install: extract into a fresh staging dir next to the
# app dir, then swap it into place. A failed copy can never leave a
# half-written app dir behind, and a running agent keeps its old files until
# the swap (systemd restart picks up the new tree).
log "Installing agent package from $PACKAGE_DIR to $APP_DIR"
run mkdir -p "$INSTALL_ROOT"
# The service user must traverse this public parent even under umask 077.
# Private runtime state is separately restricted to 0700 below.
run chmod 0755 "$INSTALL_ROOT"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] stage $PACKAGE_DIR into $APP_DIR.staging.\$\$ (excluding node_modules), then atomically swap into $APP_DIR"
else
  APP_STAGING="$APP_DIR.staging.$$"
  APP_PREVIOUS="$APP_DIR.previous.$$"
  rm -rf "$APP_STAGING"
  mkdir -p "$APP_STAGING"
  # tar pipe preserves layout and lets us exclude node_modules portably.
  if ! (cd "$PACKAGE_DIR" && tar -cf - --exclude=./node_modules .) | (cd "$APP_STAGING" && tar -xf -); then
    rm -rf "$APP_STAGING"
    fail "failed to stage the agent package; $APP_DIR was left untouched"
  fi
  # npm archives can omit directory entries. A restrictive extraction umask
  # must not leave public package code inaccessible to the service account.
  # Runtime state/credentials live outside APP_STAGING and remain private.
  if ! find "$APP_STAGING" -type d -exec chmod 0755 {} +; then
    rm -rf "$APP_STAGING"
    fail "could not prepare public package directory permissions; the previous install was left untouched"
  fi
  if [ -d "$APP_DIR" ]; then
    mv "$APP_DIR" "$APP_PREVIOUS"
  fi
  if ! mv "$APP_STAGING" "$APP_DIR"; then
    [ -d "$APP_PREVIOUS" ] && mv "$APP_PREVIOUS" "$APP_DIR"
    rm -rf "$APP_STAGING"
    fail "failed to activate the staged agent package; the previous install was restored"
  fi
  rm -rf "$APP_PREVIOUS"
fi

run mkdir -p "$STATE_DIR"
run chmod 0700 "$STATE_DIR"

# Every operator-supplied --write-path is bound into the hardened unit's
# ReadWritePaths= sandbox below, but systemd's mount-namespace setup requires
# the target to already exist on disk - it does not create it. Without this,
# the very first `systemctl start` after install fails closed with
# "Failed to set up mount namespacing: <path>: No such file or directory" /
# status=226/NAMESPACE, reproduced on every fresh Linux install across every
# distro tested (Ubuntu 22.04/24.04/26.04, AlmaLinux 9), not an environment
# fluke. Create and own each path now, matching $STATE_DIR's own treatment
# above, so the unit started later in this script comes up clean on its
# first try.
for write_path in $WRITE_PATHS; do
  # System trust-store dirs stay root-owned; chown/chmod 0750 would lock
  # the host CA bundle away from every other process. ACL is applied later.
  if [ "$(node "$HOST_SANDBOX_JS" is-trust-store-path "$write_path")" = "yes" ]; then
    log "Leaving ownership of system trust-store path $write_path unchanged (OS trust-store grant, not --write-path)."
    continue
  fi
  run mkdir -p "$write_path"
  if [ "$IS_DARWIN" -eq 0 ]; then
    run chown "$AGENT_USER:$AGENT_USER" "$write_path"
  fi
  run chmod 0750 "$write_path"
done

# ACME tool writable state under the agent state dir (ProtectSystem=strict
# + ProtectHome=true block /etc/letsencrypt and ~/.acme.sh). The ACME
# adapter passes --config-dir/--work-dir/--logs-dir (certbot) and
# --home/--config-home (acme.sh) pointed at these subdirectories.
# dns_certops.sh is symlinked into acme.sh's dnsapi/ so `--dns dns_certops`
# resolves (acme.sh sources the hook by name, never by absolute path).
#
# certbot/acme.sh create these directories themselves via their own
# mkdir -p calls (config/work/logs dirs, acme.sh's per-domain cert dirs,
# dnsapi/), inheriting the ambient umask (0755) rather than $STATE_DIR's
# 0700. That is currently only harmless because $STATE_DIR itself blocks
# traversal; explicitly re-hardening the acme/ subtree here (both the
# dirs created up front and, defensively, anything either tool creates
# underneath later) keeps the "0700 everywhere under state/" invariant
# true on its own rather than depending on the parent dir as the only
# line of defense.
ACME_CERTBOT_DIR="$STATE_DIR/acme/certbot"
ACME_SH_HOME="$STATE_DIR/acme/acme.sh"
ACME_SH_DNSAPI_DIR="$ACME_SH_HOME/dnsapi"
run mkdir -p "$ACME_CERTBOT_DIR/config" "$ACME_CERTBOT_DIR/work" "$ACME_CERTBOT_DIR/logs"
run mkdir -p "$ACME_SH_DNSAPI_DIR"
run chmod -R go-rwx "$STATE_DIR/acme"
DNS_CERTOPS_SRC="$APP_DIR/bin/dns_certops.sh"
DNS_CERTOPS_LINK="$ACME_SH_DNSAPI_DIR/dns_certops.sh"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] ln -sfn $DNS_CERTOPS_SRC $DNS_CERTOPS_LINK"
else
  if [ -f "$DNS_CERTOPS_SRC" ]; then
    ln -sfn "$DNS_CERTOPS_SRC" "$DNS_CERTOPS_LINK"
  else
    log "WARNING: $DNS_CERTOPS_SRC not found; acme.sh --dns dns_certops will fail until the package includes bin/dns_certops.sh"
  fi
fi

# ------------------------------------------------------- config.json (0600)
# Fields consumed by the agent's config loader (src/config/index.js):
# serverUrl (required) and caBundlePath (optional). workspaceId is recorded
# for operators; the loader ignores unknown fields and the bootstrap token
# is already workspace-scoped server-side. agentId and the credential are
# written by the agent itself at first-run registration.
CONFIG_PATH="$STATE_DIR/config.json"
CA_BUNDLE_DEST=""
if [ -n "$CA_BUNDLE" ]; then
  CA_BUNDLE_DEST="$STATE_DIR/ca-bundle.pem"
  run cp "$CA_BUNDLE" "$CA_BUNDLE_DEST"
  run chmod 0644 "$CA_BUNDLE_DEST"
fi

if [ -f "$CONFIG_PATH" ] && [ "$DRY_RUN" -eq 0 ]; then
  log "Existing $CONFIG_PATH found; leaving it untouched (delete it to re-generate)."
elif [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] write $CONFIG_PATH (0600) with serverUrl=$API_URL workspaceId=$WORKSPACE_ID${CA_BUNDLE_DEST:+ caBundlePath=$CA_BUNDLE_DEST}"
else
  # Values were charset-validated above (no quotes/backslashes/control
  # chars), so plain interpolation cannot produce malformed JSON. Written
  # to a temp file first and renamed so a crash never leaves a torn file.
  CONFIG_TMP="$CONFIG_PATH.tmp.$$"
  umask 177
  {
    printf '{\n'
    printf '  "serverUrl": "%s",\n' "$API_URL"
    printf '  "workspaceId": "%s"' "$WORKSPACE_ID"
    if [ -n "$CA_BUNDLE_DEST" ]; then
      printf ',\n  "caBundlePath": "%s"' "$CA_BUNDLE_DEST"
    fi
    if [ "$ALLOW_INSECURE_LOCAL_HTTP" -eq 1 ]; then
      printf ',\n  "allowInsecureLocalHttp": true'
    fi
    printf ',\n  "observedRevocation": { "enabled": true, "allowedOrigins": [] }'
    printf '\n}\n'
  } > "$CONFIG_TMP"
  umask 022
  chmod 0600 "$CONFIG_TMP"
  mv "$CONFIG_TMP" "$CONFIG_PATH"
  # Sanity-parse the result with the node we already verified, so a bad
  # value can never install an unreadable config.
  node -e "JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'))" "$CONFIG_PATH" \
    || fail "generated $CONFIG_PATH is not valid JSON (unexpected characters in --api-url/--workspace-id?)"
fi

# --------------------------------------- bootstrap token env file (0600)
# The single-use ttboot_ token is stored only for the service's first-run
# registration and is never printed by this script. The agent deletes
# bootstrap.env itself right after a successful registration.
BOOTSTRAP_ENV="$STATE_DIR/bootstrap.env"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] write $BOOTSTRAP_ENV (0600) with TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=<redacted>"
else
  BOOTSTRAP_ENV_TMP="$BOOTSTRAP_ENV.tmp.$$"
  umask 177
  printf 'TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=%s\n' "$BOOTSTRAP_TOKEN" > "$BOOTSTRAP_ENV_TMP"
  umask 022
  chmod 0600 "$BOOTSTRAP_ENV_TMP"
  mv "$BOOTSTRAP_ENV_TMP" "$BOOTSTRAP_ENV"
fi

if [ "$IS_DARWIN" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
  chown -R "$AGENT_USER:$AGENT_USER" "$STATE_DIR"
  chown -R root:root "$APP_DIR"
elif [ "$IS_DARWIN" -eq 0 ]; then
  printf '%s\n' "[dry-run] chown -R $AGENT_USER:$AGENT_USER $STATE_DIR; chown -R root:root $APP_DIR"
fi

# ------------------------------------------------------------ systemd unit
if [ "$IS_DARWIN" -eq 1 ]; then
  log "macOS dev install complete. Run the agent manually with:"
  log "  TOKENTIMER_AGENT_CONFIG_DIR=$STATE_DIR TOKENTIMER_AGENT_BOOTSTRAP_TOKEN=<token> node $APP_DIR/bin/tokentimer-agent.js"
  exit 0
fi

run cp "$UNIT_TEMPLATE" "$UNIT_DEST"
run chmod 0644 "$UNIT_DEST"

# Target-specific sandbox drop-in: state dir + operator --write-path list
# + optional OS trust-store dirs from --trust-store.
# Always written so upgrades replace a previous broader (or empty) override.
OVERRIDE_ARGS="--state-dir $STATE_DIR"
for write_path in $WRITE_PATHS; do
  OVERRIDE_ARGS="$OVERRIDE_ARGS --write-path $write_path"
done
for webroot in $ACME_WEBROOTS; do
  OVERRIDE_ARGS="$OVERRIDE_ARGS --optional-write-path $webroot/.well-known/acme-challenge"
done
# TRUST_STORE_PATHS is newline-separated from host-sandbox.js.
# shellcheck disable=SC2086
for trust_path in $TRUST_STORE_PATHS; do
  OVERRIDE_ARGS="$OVERRIDE_ARGS --write-path $trust_path"
done
# Read before the file below is replaced. One option per line.
# shellcheck disable=SC2086
REMOVED_OPTIONS=$(node "$HOST_SANDBOX_JS" removed-options --previous-file "$UNIT_DROPIN_FILE" $OVERRIDE_ARGS)
if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] mkdir -p $UNIT_DROPIN_DIR"
  # shellcheck disable=SC2086
  printf '%s\n' "[dry-run] write $UNIT_DROPIN_FILE from: node $HOST_SANDBOX_JS override $OVERRIDE_ARGS"
  # shellcheck disable=SC2086
  node "$HOST_SANDBOX_JS" override $OVERRIDE_ARGS | sed 's/^/[dry-run]   /'
else
  mkdir -p "$UNIT_DROPIN_DIR"
  OVERRIDE_TMP="$UNIT_DROPIN_FILE.tmp.$$"
  # shellcheck disable=SC2086
  node "$HOST_SANDBOX_JS" override $OVERRIDE_ARGS > "$OVERRIDE_TMP"
  chmod 0644 "$OVERRIDE_TMP"
  mv "$OVERRIDE_TMP" "$UNIT_DROPIN_FILE"
fi

# Operator memory ceiling, in its own drop-in because override.conf above is
# rewritten on every run.
if [ "$MEMORY_MAX" = default ]; then
  run rm -f "$MEMORY_DROPIN_FILE"
elif [ -n "$MEMORY_MAX" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '%s\n' "[dry-run] write $MEMORY_DROPIN_FILE from: node $HOST_SANDBOX_JS memory-override $MEMORY_MAX"
    node "$HOST_SANDBOX_JS" memory-override "$MEMORY_MAX" | sed 's/^/[dry-run]   /'
  else
    MEMORY_TMP="$MEMORY_DROPIN_FILE.tmp.$$"
    node "$HOST_SANDBOX_JS" memory-override "$MEMORY_MAX" > "$MEMORY_TMP"
    chmod 0644 "$MEMORY_TMP"
    mv "$MEMORY_TMP" "$MEMORY_DROPIN_FILE"
  fi
elif [ -f "$MEMORY_DROPIN_FILE" ]; then
  # Report only the sizes the installer writes. Never source a unit file.
  kept_limit=$(sed -nE 's/^MemoryMax=([1-9][0-9]{0,6}[MG]|infinity)$/\1/p' "$MEMORY_DROPIN_FILE" | tail -n 1)
  log "Keeping existing memory limit (${kept_limit:-see memory.conf}). Use --memory-max default to restore the packaged limit."
fi

# Write grant on OS trust-store directories. Never chown: that would steal
# the host CA store. Create a missing dir as root 0755 so systemd
# ReadWritePaths does not fail with 226/NAMESPACE (same trap as --write-path
# on Ubuntu 22/24/26 and AlmaLinux 9).
if [ -n "$TRUST_STORE_PATHS" ]; then
  for trust_path in $TRUST_STORE_PATHS; do
    grant_trust_store_write "$trust_path"
  done
fi

# Optional polkit rule for narrowly scoped systemctl reload. Prefer polkit
# over sudoers: NoNewPrivileges=true blocks setuid helpers such as sudo.
# A re-run merges with the rule already on the host (host-sandbox.js reads
# --rule-file), so a later install for one service cannot drop the grants of
# another. --replace-reload-services opts into a replace and the helper prints
# every unit it drops.
if [ -n "$RELOAD_SERVICES" ] || [ "$POLKIT_REPLACE" -eq 1 ]; then
  POLKIT_ARGS="--user $AGENT_USER --rule-file $POLKIT_RULE_FILE"
  if [ "$POLKIT_REPLACE" -eq 1 ]; then
    POLKIT_ARGS="$POLKIT_ARGS --replace"
  fi
  for reload_service in $RELOAD_SERVICES; do
    POLKIT_ARGS="$POLKIT_ARGS --reload-service $reload_service"
  done
  if [ "$DRY_RUN" -eq 1 ]; then
    # shellcheck disable=SC2086
    printf '%s\n' "[dry-run] write $POLKIT_RULE_FILE from: node $HOST_SANDBOX_JS polkit $POLKIT_ARGS"
    # shellcheck disable=SC2086
    node "$HOST_SANDBOX_JS" polkit $POLKIT_ARGS | sed 's/^/[dry-run]   /'
  else
    POLKIT_TMP="$POLKIT_RULE_FILE.tmp.$$"
    mkdir -p "$(dirname -- "$POLKIT_RULE_FILE")"
    # shellcheck disable=SC2086
    node "$HOST_SANDBOX_JS" polkit $POLKIT_ARGS > "$POLKIT_TMP" \
      || { rm -f "$POLKIT_TMP"; fail "could not build the polkit rule; $POLKIT_RULE_FILE was left untouched"; }
    if [ -s "$POLKIT_TMP" ]; then
      chmod 0644 "$POLKIT_TMP"
      mv "$POLKIT_TMP" "$POLKIT_RULE_FILE"
    else
      # --replace-reload-services with nothing left to grant.
      rm -f "$POLKIT_TMP" "$POLKIT_RULE_FILE"
    fi
  fi
elif [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "[dry-run] no --reload-service set; leaving $POLKIT_RULE_FILE untouched (pass --replace-reload-services to remove it)"
fi

run systemctl daemon-reload
run systemctl enable "$UNIT_NAME"
# restart, not start: on a re-run (upgrade) the unit is usually already active,
# and `start` is a no-op there, so the freshly swapped app dir would keep being
# ignored while the old process ran on. restart also starts a stopped/fresh
# unit, so it is the correct verb for both the install and the upgrade path.
run systemctl restart "$UNIT_NAME"

log ""
log "Install complete. Next steps:"
log "  1. Check the service:      systemctl status $UNIT_NAME"
log "  2. Follow the logs:        journalctl -u $UNIT_NAME -f"
log "  3. Confirm registration in the dashboard (CertOps > Agent fleet):"
log "     the agent should appear as active within about a minute."
log "     (The agent deletes the single-use $BOOTSTRAP_ENV itself after"
log "     registering; no manual cleanup is needed.)"
log "  4. Configure agent-local policy and discovery in $CONFIG_PATH"
log "     (allowlists are default-deny until you set them), then:"
log "     systemctl restart $UNIT_NAME"
if [ -n "$WRITE_PATHS" ] || [ -n "$TRUST_STORE_PATHS" ]; then
  log "  5. Ensure $AGENT_USER can write the configured cert/trust-store paths:"
  for write_path in $WRITE_PATHS; do
    log "       $write_path"
  done
  for trust_path in $TRUST_STORE_PATHS; do
    log "       $trust_path (OS trust-store grant)"
  done
  log "     (ReadWritePaths opens the sandbox; ownership/ACLs still required"
  log "      for --write-path dirs. The OS trust-store grant applies ACL or"
  log "      group-write itself and does not chown the system CA store.)"
fi
if [ -n "$ACME_WEBROOTS" ]; then
  log "  -  For ACME HTTP-01, name each webroot in acmeWebroots and allow that"
  log "     name in policy.allowedWebroots, both in $CONFIG_PATH:"
  for webroot in $ACME_WEBROOTS; do
    log "       $webroot"
  done
fi
if [ -n "$RELOAD_SERVICES" ]; then
  log "  6. Reload authorization installed via polkit for: $RELOAD_SERVICES"
  log "     (merged with grants from earlier installs; see $POLKIT_RULE_FILE)"
  log "     Configure policy commandProfiles.reloadArgv as"
  log "     [\"systemctl\",\"reload\",\"<unit>\"] (no sudo)."
fi
if [ -n "$REMOVED_OPTIONS" ]; then
  log ""
  log "WARNING: the agent loses access to folders of an earlier installation,"
  log "because this run did not include these options:"
  printf '%s\n' "$REMOVED_OPTIONS" | while IFS= read -r removed_option; do
    log "       $removed_option"
  done
  log "Certificates that use these folders can no longer be renewed. To keep"
  log "them, run the installer again with your other options and these ones."
fi
