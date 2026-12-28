#!/usr/bin/env bash
set -euo pipefail

# Control API + Web UI Server Installer for Linux (systemd)
# Usage:
#   sudo ./scripts/install-server.sh --bind 127.0.0.1:8080 --auth-header X-authentik-username
#   sudo ./scripts/install-server.sh --uninstall

BIND_ADDR="${CONTROL_BIND:-}"
BIND_EXPLICIT="0"
AGENT_BIND="${CONTROL_AGENT_BIND:-}"
TLS_CERT="${CONTROL_TLS_CERT:-}"
TLS_KEY="${CONTROL_TLS_KEY:-}"
TLS_CLIENT_CA="${CONTROL_TLS_CLIENT_CA:-}"
AUTH_HEADER="${CONTROL_AUTH_HEADER:-}"
ALLOWED_USERS="${CONTROL_ALLOWED_USERS:-}"
TRUSTED_PROXIES="${CONTROL_TRUSTED_PROXIES:-}"
PROXY_SECRET="${CONTROL_PROXY_SECRET:-}"
DEVICE_DOMAIN="${CONTROL_DEVICE_DOMAIN:-}"
PUBLIC_URL="${CONTROL_PUBLIC_URL:-}"
AGENT_URL="${CONTROL_AGENT_URL:-}"
STEP_CA_URL="${CONTROL_STEP_CA_URL:-}"
OTA_PUBKEY="${CONTROL_OTA_PUBKEY:-}"
RESET_CONFIG="0"
UNINSTALL="0"

INSTALL_BIN="/usr/local/bin/control-api"
SHARE_DIR="/usr/share/control"
UI_DIR="${SHARE_DIR}/ui"
BINARIES_DIR="${SHARE_DIR}/binaries"
DATA_DIR="/var/lib/control"
ENV_FILE="/etc/default/control-api"
UNIT_FILE="/etc/systemd/system/control-api.service"
SERVICE_USER="control"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
err() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

validate_no_newlines() {
  local label="$1" val="$2"
  [[ "$val" != *$'\n'* && "$val" != *$'\r'* ]] || err "Invalid control characters in ${label}"
}

validate_hex_64() {
  local label="$1" val="$2"
  [[ "$val" =~ ^[0-9a-fA-F]{64}$ ]] || err "Invalid ${label}: expected 64 hex characters"
}

# Upsert KEY=VALUE into a target env file while preserving all other existing keys (auth, DB, TLS, etc.).
upsert_env_kv() {
  local file="$1" key="$2" val="$3"
  validate_no_newlines "$key" "$val"
  if [[ -f "$file" ]] && grep -q "^${key}=" "$file"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$val" '
      BEGIN { done=0 }
      index($0, k "=") == 1 {
        if (!done) { print k "=" v; done=1 }
        next
      }
      { print }
    ' "$file" > "$tmp"
    mv -f "$tmp" "$file"
  else
    printf '%s=%s\n' "$key" "$val" >> "$file"
  fi
}

render_server_unit() {
  local svc_user="$1" data_dir="$2"
  cat <<EOF
[Unit]
Description=Control API & Web UI Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${svc_user}
Group=${svc_user}
EnvironmentFile=-/etc/default/control-api
ExecStart=/usr/local/bin/control-api
Restart=always
RestartSec=3

MemoryMax=64M
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
ReadWritePaths=${data_dir}

[Install]
WantedBy=multi-user.target
EOF
}

usage() {
  cat <<'EOF'
control-api server installer (bare-metal / VM Linux with systemd)

OPTIONS:
  -b, --bind <ADDR>            UI/REST listen address [default: 127.0.0.1:8080]
      --agent-bind <ADDR>      Dedicated mTLS listener for agents (e.g. 0.0.0.0:8443)
      --tls-cert <PATH>        Server TLS cert PEM (step-ca)
      --tls-key <PATH>         Server TLS key PEM (step-ca)
      --tls-client-ca <PATH>   Client CA PEM for mTLS enforcement (step-ca)
      --auth-header <NAME>     Required proxy identity header (e.g. X-authentik-username)
      --allowed-users <LIST>   Comma-separated allowlist for --auth-header
      --trusted-proxies <CIDR> Comma-separated proxy IPs/CIDRs (default: loopback)
      --proxy-secret <SECRET>  Shared secret verified via X-Control-Proxy-Secret
      --device-domain <DOM>    Enforced mTLS CN suffix (*.DOM)
      --public-url <URL>       Public UI URL injected into /install.sh
      --agent-url <URL>        Public agent URL injected into /install.sh
      --step-ca-url <URL>      step-ca URL injected into /install.sh
      --ota-pubkey <HEX>       64-hex Ed25519 pubkey injected into /install.sh
      --reset-config           Overwrite /etc/default/control-api instead of preserving existing settings
      --uninstall              Stop, disable, and remove control-api (keeps /var/lib/control)
  -h, --help                   Show this help
EOF
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -b|--bind)         BIND_ADDR="$2"; BIND_EXPLICIT="1"; shift 2 ;;
      --agent-bind)      AGENT_BIND="$2"; shift 2 ;;
      --tls-cert)        TLS_CERT="$2"; shift 2 ;;
      --tls-key)         TLS_KEY="$2"; shift 2 ;;
      --tls-client-ca)   TLS_CLIENT_CA="$2"; shift 2 ;;
      --auth-header)     AUTH_HEADER="$2"; shift 2 ;;
      --allowed-users)   ALLOWED_USERS="$2"; shift 2 ;;
      --trusted-proxies) TRUSTED_PROXIES="$2"; shift 2 ;;
      --proxy-secret)    PROXY_SECRET="$2"; shift 2 ;;
      --device-domain)   DEVICE_DOMAIN="$2"; shift 2 ;;
      --public-url)      PUBLIC_URL="$2"; shift 2 ;;
      --agent-url)       AGENT_URL="$2"; shift 2 ;;
      --step-ca-url)     STEP_CA_URL="$2"; shift 2 ;;
      --ota-pubkey)      OTA_PUBKEY="$2"; shift 2 ;;
      --reset-config)    RESET_CONFIG="1"; shift ;;
      --uninstall)       UNINSTALL="1"; shift ;;
      -h|--help)         usage; exit 0 ;;
      *)                 err "Unknown option: $1 (use --help)" ;;
    esac
  done

  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "Please run as root (e.g. with sudo)."
  fi

  if [[ "$UNINSTALL" == "1" ]]; then
    log "Uninstalling control-api..."
    systemctl disable --now control-api 2>/dev/null || true
    rm -f "$UNIT_FILE" "$INSTALL_BIN" "$ENV_FILE"
    rm -rf "$SHARE_DIR"
    systemctl daemon-reload 2>/dev/null || true
    ok "control-api removed (persisted data kept in $DATA_DIR)."
    exit 0
  fi

  [[ -n "$BIND_ADDR" ]]       && validate_no_newlines "--bind" "$BIND_ADDR"
  [[ -n "$AGENT_BIND" ]]      && validate_no_newlines "--agent-bind" "$AGENT_BIND"
  [[ -n "$TLS_CERT" ]]        && validate_no_newlines "--tls-cert" "$TLS_CERT"
  [[ -n "$TLS_KEY" ]]         && validate_no_newlines "--tls-key" "$TLS_KEY"
  [[ -n "$TLS_CLIENT_CA" ]]   && validate_no_newlines "--tls-client-ca" "$TLS_CLIENT_CA"
  [[ -n "$AUTH_HEADER" ]]     && validate_no_newlines "--auth-header" "$AUTH_HEADER"
  [[ -n "$ALLOWED_USERS" ]]   && validate_no_newlines "--allowed-users" "$ALLOWED_USERS"
  [[ -n "$TRUSTED_PROXIES" ]] && validate_no_newlines "--trusted-proxies" "$TRUSTED_PROXIES"
  [[ -n "$PROXY_SECRET" ]]    && validate_no_newlines "--proxy-secret" "$PROXY_SECRET"
  [[ -n "$DEVICE_DOMAIN" ]]   && validate_no_newlines "--device-domain" "$DEVICE_DOMAIN"
  [[ -n "$PUBLIC_URL" ]]      && validate_no_newlines "--public-url" "$PUBLIC_URL"
  [[ -n "$AGENT_URL" ]]       && validate_no_newlines "--agent-url" "$AGENT_URL"
  [[ -n "$STEP_CA_URL" ]]     && validate_no_newlines "--step-ca-url" "$STEP_CA_URL"
  [[ -n "$OTA_PUBKEY" ]]      && validate_hex_64 "--ota-pubkey" "$OTA_PUBKEY"

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

  API_SRC="$REPO_ROOT/target/release/control-api"
  AGENT_SRC="$REPO_ROOT/target/release/control-agent"
  UI_SRC="$REPO_ROOT/ui/dist"

  if [[ ! -x "$API_SRC" ]]; then
    err "Missing $API_SRC — run 'cargo build --release --workspace' first."
  fi
  if [[ ! -f "$UI_SRC/index.html" ]]; then
    err "Missing $UI_SRC/index.html — run 'npm --prefix ui run build' first."
  fi

  RAW_ARCH="$(uname -m)"
  case "$RAW_ARCH" in
    x86_64|amd64)  ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)             ARCH="$RAW_ARCH" ;;
  esac

  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "Creating dedicated system user '$SERVICE_USER'..."
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  fi

  if systemctl is-active --quiet control-api 2>/dev/null; then
    log "Stopping running control-api service..."
    systemctl stop control-api
  fi

  log "Installing control-api binary to $INSTALL_BIN"
  install -m 0755 "$API_SRC" "$INSTALL_BIN"

  log "Installing built Web UI to $UI_DIR"
  rm -rf "$UI_DIR"
  mkdir -p "$UI_DIR" "$BINARIES_DIR" "$DATA_DIR"
  cp -a "$UI_SRC/." "$UI_DIR/"

  if [[ -x "$AGENT_SRC" ]]; then
    log "Bundling control-agent (${ARCH}) into $BINARIES_DIR for one-line device installs"
    install -m 0755 "$AGENT_SRC" "${BINARIES_DIR}/control-agent-linux-${ARCH}"
  fi

  chown -R "${SERVICE_USER}:${SERVICE_USER}" "$DATA_DIR"
  chmod 0750 "$DATA_DIR"

  log "Updating environment config at $ENV_FILE (preserving existing auth/DB/TLS settings)"
  TMP_ENV="$(mktemp /etc/default/.control-api.XXXXXX)"
  trap 'rm -f "$TMP_ENV"' EXIT

  if [[ "$RESET_CONFIG" != "1" && -f "$ENV_FILE" ]]; then
    cp "$ENV_FILE" "$TMP_ENV"
  else
    echo "# Generated by control-api installer" > "$TMP_ENV"
  fi

  if [[ "$BIND_EXPLICIT" == "1" || ! -f "$ENV_FILE" || "$RESET_CONFIG" == "1" || ! $(grep -q '^CONTROL_BIND=' "$TMP_ENV" && echo 1) ]]; then
    upsert_env_kv "$TMP_ENV" "CONTROL_BIND" "${BIND_ADDR:-127.0.0.1:8080}"
  elif [[ -n "$BIND_ADDR" ]]; then
    upsert_env_kv "$TMP_ENV" "CONTROL_BIND" "$BIND_ADDR"
  fi

  upsert_env_kv "$TMP_ENV" "CONTROL_DATA_DIR" "$DATA_DIR"
  upsert_env_kv "$TMP_ENV" "CONTROL_STATIC_DIR" "$UI_DIR"
  upsert_env_kv "$TMP_ENV" "CONTROL_BINARIES_DIR" "$BINARIES_DIR"

  [[ -n "$AGENT_BIND" ]]      && upsert_env_kv "$TMP_ENV" "CONTROL_AGENT_BIND" "$AGENT_BIND"
  [[ -n "$TLS_CERT" ]]        && upsert_env_kv "$TMP_ENV" "CONTROL_TLS_CERT" "$TLS_CERT"
  [[ -n "$TLS_KEY" ]]         && upsert_env_kv "$TMP_ENV" "CONTROL_TLS_KEY" "$TLS_KEY"
  [[ -n "$TLS_CLIENT_CA" ]]   && upsert_env_kv "$TMP_ENV" "CONTROL_TLS_CLIENT_CA" "$TLS_CLIENT_CA"
  [[ -n "$AUTH_HEADER" ]]     && upsert_env_kv "$TMP_ENV" "CONTROL_AUTH_HEADER" "$AUTH_HEADER"
  [[ -n "$ALLOWED_USERS" ]]   && upsert_env_kv "$TMP_ENV" "CONTROL_ALLOWED_USERS" "$ALLOWED_USERS"
  [[ -n "$TRUSTED_PROXIES" ]] && upsert_env_kv "$TMP_ENV" "CONTROL_TRUSTED_PROXIES" "$TRUSTED_PROXIES"
  [[ -n "$PROXY_SECRET" ]]    && upsert_env_kv "$TMP_ENV" "CONTROL_PROXY_SECRET" "$PROXY_SECRET"
  [[ -n "$DEVICE_DOMAIN" ]]   && upsert_env_kv "$TMP_ENV" "CONTROL_DEVICE_DOMAIN" "$DEVICE_DOMAIN"
  [[ -n "$PUBLIC_URL" ]]      && upsert_env_kv "$TMP_ENV" "CONTROL_PUBLIC_URL" "$PUBLIC_URL"
  [[ -n "$AGENT_URL" ]]       && upsert_env_kv "$TMP_ENV" "CONTROL_AGENT_URL" "$AGENT_URL"
  [[ -n "$STEP_CA_URL" ]]     && upsert_env_kv "$TMP_ENV" "CONTROL_STEP_CA_URL" "$STEP_CA_URL"
  [[ -n "$OTA_PUBKEY" ]]      && upsert_env_kv "$TMP_ENV" "CONTROL_OTA_PUBKEY" "$OTA_PUBKEY"

  chmod 0640 "$TMP_ENV"
  chown "root:${SERVICE_USER}" "$TMP_ENV"
  mv -f "$TMP_ENV" "$ENV_FILE"

  log "Installing systemd service to $UNIT_FILE"
  render_server_unit "$SERVICE_USER" "$DATA_DIR" > "$UNIT_FILE"

  log "Enabling and starting control-api..."
  systemctl daemon-reload
  systemctl enable --now control-api
  sleep 0.5

  if systemctl is-active --quiet control-api; then
    EFFECTIVE_BIND="$(awk -F= '$1 == "CONTROL_BIND" { sub(/^[^=]*=/, ""); print; exit }' "$ENV_FILE")"
    ok "control-api is running on ${EFFECTIVE_BIND:-127.0.0.1:8080}"
    echo "    Dashboard: http://${EFFECTIVE_BIND:-127.0.0.1:8080}"
    echo "    Config:    ${ENV_FILE}"
    echo "    Logs:      journalctl -u control-api -f"
  else
    echo "warning: control-api did not reach active state yet. Check: journalctl -u control-api -n 30"
  fi
}

if [[ "${CONTROL_INSTALLER_LIB_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
