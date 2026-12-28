#!/usr/bin/env bash
set -euo pipefail

# Control Agent Installer & Uninstaller for Linux (systemd)
# Usage:
#   curl -fsSL https://control.example.com/install.sh | sudo bash -s -- --step-token <OTT> --enable-wol --watchdog
#   sudo ./scripts/install-agent.sh --server https://agent.control.example.com --tls-cert ... --tls-key ... --tls-ca ...
#   curl -fsSL https://control.example.com/install.sh | sudo bash -s -- --uninstall

DEFAULT_SERVER="__CONTROL_DEFAULT_SERVER__"
if [[ "$DEFAULT_SERVER" == __CONTROL_DEFAULT_* ]]; then
  DEFAULT_SERVER=""
fi

DOWNLOAD_SERVER="__CONTROL_DOWNLOAD_SERVER__"
if [[ "$DOWNLOAD_SERVER" == __CONTROL_DOWNLOAD_* ]]; then
  DOWNLOAD_SERVER=""
fi

DEFAULT_STEP_CA="__CONTROL_DEFAULT_STEP_CA__"
if [[ "$DEFAULT_STEP_CA" == __CONTROL_DEFAULT_* ]]; then
  DEFAULT_STEP_CA="https://ca.example.com"
fi

DEFAULT_DEVICE_DOMAIN="__CONTROL_DEFAULT_DEVICE_DOMAIN__"
if [[ "$DEFAULT_DEVICE_DOMAIN" == __CONTROL_DEFAULT_* ]]; then
  DEFAULT_DEVICE_DOMAIN="devices.local"
fi

DEFAULT_OTA_PUBKEY="__CONTROL_DEFAULT_OTA_PUBKEY__"
if [[ "$DEFAULT_OTA_PUBKEY" == __CONTROL_DEFAULT_* ]]; then
  DEFAULT_OTA_PUBKEY=""
fi

SERVER_URL="${CONTROL_SERVER:-$DEFAULT_SERVER}"
DOWNLOAD_SERVER="${CONTROL_DOWNLOAD_SERVER:-$DOWNLOAD_SERVER}"
DEVICE_ID="${CONTROL_DEVICE_ID:-}"
STATIC_LOCATION="${CONTROL_LOCATION:-}"
BINARY_PATH=""
NO_IP_GEO="${CONTROL_NO_IP_GEO:-}"
DRY_RUN_POWER="${CONTROL_DRY_RUN_POWER:-}"
TLS_CERT="${CONTROL_TLS_CERT:-}"
TLS_KEY="${CONTROL_TLS_KEY:-}"
TLS_CA="${CONTROL_TLS_CA:-}"
STEP_TOKEN="${CONTROL_STEP_TOKEN:-}"
STEP_CA_URL="${CONTROL_STEP_CA_URL:-$DEFAULT_STEP_CA}"
STEP_SUBJECT="${CONTROL_STEP_SUBJECT:-}"
OTA_PUBKEY="${CONTROL_OTA_PUBKEY:-$DEFAULT_OTA_PUBKEY}"
ALLOW_INSECURE_HTTP="${CONTROL_ALLOW_INSECURE_HTTP:-0}"
ENABLE_WOL="0"
ENABLE_WATCHDOG="0"
UNINSTALL="0"

INSTALL_BIN="/usr/local/bin/control-agent"
ENV_FILE="/etc/default/control-agent"
CERT_DIR="/etc/control"
UNIT_FILE="/etc/systemd/system/control-agent.service"
RENEW_BIN="/usr/local/bin/control-cert-renew"
RENEW_SVC_FILE="/etc/systemd/system/control-cert-renew.service"
RENEW_TMR_FILE="/etc/systemd/system/control-cert-renew.timer"
WOL_UDEV_FILE="/etc/udev/rules.d/81-control-wol.rules"
WATCHDOG_SYSCTL_FILE="/etc/sysctl.d/99-control-crash-recovery.conf"
WATCHDOG_SYSTEMD_FILE="/etc/systemd/system.conf.d/99-control-watchdog.conf"

TMP_BIN=""
TMP_KEY=""
TMP_CERT=""
TMP_CA=""
TMP_ENV=""

usage() {
  cat <<EOF
control-agent installer

OPTIONS:
  -s, --server <URL>         Control agent endpoint URL (e.g. https://agent.control.example.com)
      --binary <PATH>        Path to a pre-built control-agent binary
      --device-id <ID>       Override auto-generated device ID
      --location <L,L[,N]>   Static lat,lng[,label] for fixed wired servers
      --no-ip-geo            Disable IP geolocation fallback
      --dry-run-power        Log shutdown/reboot/suspend instead of executing
      --step-token <OTT>     Enroll mTLS client cert from step-ca using a one-time token
      --step-ca-url <URL>    step-ca URL [default: ${DEFAULT_STEP_CA}]
      --step-subject <CN>    Client cert CN/SAN [default: <hostname>.${DEFAULT_DEVICE_DOMAIN}]
      --tls-cert <PATH>      Existing client mTLS certificate PEM
      --tls-key <PATH>       Existing client mTLS private key PEM
      --tls-ca <PATH>        Existing CA root certificate PEM
      --ota-pubkey <HEX>     Pinned 64-hex Ed25519 public key for signed OTA self-updates
      --allow-insecure-http  Allow plaintext http:// to non-loopback servers (NOT recommended)
      --enable-wol           Enable Wake-on-LAN on active Ethernet NIC (udev + ethtool)
      --watchdog             Enable kernel panic auto-reboot & hardware watchdog (30s)
      --uninstall            Stop, disable, and remove control-agent from this machine
  -h, --help                 Show this help
EOF
}

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
err() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

validate_url() {
  local label="$1" val="$2"
  local re='^https?://[][A-Za-z0-9._:-]+(/[][A-Za-z0-9._~:/?#@!$&()*+,;=-]*)?$'
  [[ "$val" =~ $re ]] \
    || err "Invalid ${label} URL: ${val}"
  [[ "$val" != *\"* && "$val" != *\'* && "$val" != *\`* && "$val" != *\$* && "$val" != *$'\n'* && "$val" != *$'\r'* ]] \
    || err "Unsafe characters in ${label} URL"
}

is_loopback_url() {
  local val="$1"
  local re='^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$'
  [[ "$val" =~ $re ]]
}

require_secure_url() {
  local label="$1" val="$2" allow_insecure="${3:-0}"
  validate_url "$label" "$val"
  if [[ "$val" == http://* ]] && ! is_loopback_url "$val"; then
    if [[ "$allow_insecure" != "1" && "$allow_insecure" != "true" ]]; then
      err "Refusing unencrypted http:// ${label} URL for remote host: ${val} (use https:// or pass --allow-insecure-http for trusted LAN testing)"
    fi
  fi
}

validate_safe_token() {
  local label="$1" val="$2"
  [[ "$val" =~ ^[A-Za-z0-9._-]+$ ]] || err "Invalid characters in ${label}"
}

validate_hex_64() {
  local label="$1" val="$2"
  [[ "$val" =~ ^[0-9a-fA-F]{64}$ ]] || err "Invalid ${label}: expected 64 hex characters (32-byte Ed25519 public key)"
}

validate_no_newlines() {
  local label="$1" val="$2"
  [[ "$val" != *$'\n'* && "$val" != *$'\r'* ]] || err "Invalid control characters in ${label}"
}

extract_step_chain() {
  local json="$1"
  local out="$2"
  local crt ca
  crt="$(printf '%s' "$json" | sed -n 's/.*"crt"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  ca="$(printf '%s' "$json" | sed -n 's/.*"ca"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
  [[ -n "$crt" ]] || return 1
  {
    printf '%b\n' "$crt"
    if [[ -n "$ca" ]]; then
      printf '%b\n' "$ca"
    fi
  } > "$out"
  openssl x509 -in "$out" -noout >/dev/null 2>&1
}

read_existing_env_val() {
  local file="$1" key="$2"
  [[ -f "$file" ]] || return 0
  awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$file"
}

resolve_ethtool_bin() {
  local found=""
  if command -v ethtool >/dev/null 2>&1; then
    found="$(command -v ethtool)"
  else
    for p in /usr/sbin/ethtool /sbin/ethtool /usr/bin/ethtool /bin/ethtool; do
      if [[ -x "$p" ]]; then
        found="$p"
        break
      fi
    done
  fi
  if [[ -n "$found" && "$found" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
    printf '%s' "$found"
    return 0
  fi
  return 1
}

render_wol_udev_rule() {
  local ethtool_bin="$1"
  [[ "$ethtool_bin" =~ ^/[A-Za-z0-9._/-]+$ ]] || return 1
  printf 'ACTION=="add", SUBSYSTEM=="net", NAME=="en*|eth*", RUN+="%s -s $name wol g"\n' "$ethtool_bin"
}

render_agent_unit() {
  cat <<'EOF'
[Unit]
Description=Control Ultra-Lightweight Device Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/default/control-agent
ExecStart=/usr/local/bin/control-agent
Restart=always
RestartSec=2

# Crash-resilient priority & OOM immunity:
# Locked in physical RAM (~1.8 MiB via mlockall), immune to OOM killer,
# and scheduled ahead of runaway CPU/IO loads so Force Reboot works even when wedged.
MemoryMax=24M
TasksMax=16
LimitMEMLOCK=infinity
OOMScoreAdjust=-1000
Nice=-20
CPUWeight=10000
IOSchedulingClass=realtime
IOSchedulingPriority=0

# Sandbox hardening while preserving systemctl, SysRq, reboot(2), and atomic signed OTA self-update
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/usr/local/bin -/proc/sys/kernel/sysrq -/proc/sysrq-trigger
PrivateTmp=true
ProtectHome=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
}

cleanup() {
  local f
  for f in "$TMP_BIN" "$TMP_KEY" "$TMP_CERT" "$TMP_CA" "$TMP_ENV"; do
    if [[ -n "$f" && -f "$f" ]]; then
      rm -f "$f"
    fi
  done
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -s|--server)           SERVER_URL="$2"; shift 2 ;;
      --binary)              BINARY_PATH="$2"; shift 2 ;;
      --device-id)           DEVICE_ID="$2"; shift 2 ;;
      --location)            STATIC_LOCATION="$2"; shift 2 ;;
      --no-ip-geo)           NO_IP_GEO="true"; shift ;;
      --dry-run-power)       DRY_RUN_POWER="true"; shift ;;
      --step-token)          STEP_TOKEN="$2"; shift 2 ;;
      --step-ca-url)         STEP_CA_URL="$2"; shift 2 ;;
      --step-subject)        STEP_SUBJECT="$2"; shift 2 ;;
      --tls-cert)            TLS_CERT="$2"; shift 2 ;;
      --tls-key)             TLS_KEY="$2"; shift 2 ;;
      --tls-ca)              TLS_CA="$2"; shift 2 ;;
      --ota-pubkey)          OTA_PUBKEY="$2"; shift 2 ;;
      --allow-insecure-http) ALLOW_INSECURE_HTTP="1"; shift ;;
      --enable-wol)          ENABLE_WOL="1"; shift ;;
      --watchdog)            ENABLE_WATCHDOG="1"; shift ;;
      --uninstall)           UNINSTALL="1"; shift ;;
      -h|--help)             usage; exit 0 ;;
      *)                     err "Unknown option: $1 (use --help)" ;;
    esac
  done

  if [[ "$(uname -s)" != "Linux" ]]; then
    err "This installer currently supports Linux (systemd). Detected: $(uname -s)"
  fi

  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "Please run as root (e.g. with sudo)."
  fi

  if [[ "$UNINSTALL" == "1" ]]; then
    log "Uninstalling control-agent..."
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now control-agent control-cert-renew.timer 2>/dev/null || true
    fi
    rm -f "$UNIT_FILE" "$RENEW_SVC_FILE" "$RENEW_TMR_FILE" "$RENEW_BIN" "$INSTALL_BIN" "${INSTALL_BIN}.prev" "/usr/local/bin/.control-agent.ota-pending" "$ENV_FILE" "$WOL_UDEV_FILE" "$WATCHDOG_SYSCTL_FILE" "$WATCHDOG_SYSTEMD_FILE"
    rm -rf "$CERT_DIR"
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload 2>/dev/null || true
    fi
    ok "control-agent completely removed."
    exit 0
  fi

  # Preserve existing non-overridden settings on upgrade/reinstall
  if [[ -f "$ENV_FILE" ]]; then
    [[ -z "$DEVICE_ID" ]]       && DEVICE_ID="$(read_existing_env_val "$ENV_FILE" CONTROL_DEVICE_ID)"
    [[ -z "$STATIC_LOCATION" ]] && STATIC_LOCATION="$(read_existing_env_val "$ENV_FILE" CONTROL_LOCATION)"
    [[ -z "$NO_IP_GEO" ]]       && NO_IP_GEO="$(read_existing_env_val "$ENV_FILE" CONTROL_NO_IP_GEO)"
    [[ -z "$DRY_RUN_POWER" ]]   && DRY_RUN_POWER="$(read_existing_env_val "$ENV_FILE" CONTROL_DRY_RUN_POWER)"
    [[ -z "$OTA_PUBKEY" ]]      && OTA_PUBKEY="$(read_existing_env_val "$ENV_FILE" CONTROL_OTA_PUBKEY)"
    if [[ "$ENABLE_WATCHDOG" == "0" && "$(read_existing_env_val "$ENV_FILE" CONTROL_LOCK_MEMORY)" == "true" ]]; then
      ENABLE_WATCHDOG="1"
    fi
  fi

  if [[ -z "$SERVER_URL" ]]; then
    err "Missing --server <URL> (e.g. sudo $0 --server https://agent.control.example.com)"
  fi
  SERVER_URL="${SERVER_URL%/}"
  require_secure_url "--server" "$SERVER_URL" "$ALLOW_INSECURE_HTTP"

  DL_BASE="${DOWNLOAD_SERVER:-$SERVER_URL}"
  DL_BASE="${DL_BASE%/}"
  require_secure_url "download server" "$DL_BASE" "$ALLOW_INSECURE_HTTP"

  [[ -n "$DEVICE_ID" ]]       && validate_safe_token "--device-id" "$DEVICE_ID"
  [[ -n "$STATIC_LOCATION" ]] && validate_no_newlines "--location" "$STATIC_LOCATION"
  [[ -n "$TLS_CERT" ]]        && validate_no_newlines "--tls-cert" "$TLS_CERT"
  [[ -n "$TLS_KEY" ]]         && validate_no_newlines "--tls-key" "$TLS_KEY"
  [[ -n "$TLS_CA" ]]          && validate_no_newlines "--tls-ca" "$TLS_CA"
  [[ -n "$OTA_PUBKEY" ]]      && validate_hex_64 "--ota-pubkey" "$OTA_PUBKEY"

  RAW_ARCH="$(uname -m)"
  case "$RAW_ARCH" in
    x86_64|amd64)  ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *)             ARCH="$RAW_ARCH" ;;
  esac

  SCRIPT_DIR=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi
  REPO_ROOT=""
  if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/../Cargo.toml" ]]; then
    REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
  fi

  trap cleanup EXIT

  # Locate or fetch the control-agent binary
  if [[ -n "$BINARY_PATH" ]]; then
    [[ -f "$BINARY_PATH" ]] || err "Specified binary not found: $BINARY_PATH"
    SRC_BIN="$BINARY_PATH"
    log "Using local binary: $SRC_BIN"
  elif [[ -n "$REPO_ROOT" && -x "$REPO_ROOT/target/release/control-agent" ]]; then
    SRC_BIN="$REPO_ROOT/target/release/control-agent"
    log "Using built repo binary: $SRC_BIN"
  else
    DOWNLOAD_URL="${DL_BASE}/downloads/control-agent-linux-${ARCH}"
    TMP_BIN="$(mktemp /tmp/control-agent.XXXXXX)"
    chmod 0600 "$TMP_BIN"
    log "Downloading control-agent (${ARCH}) from ${DOWNLOAD_URL}..."
    if command -v curl >/dev/null 2>&1 && curl -fsSL "$DOWNLOAD_URL" -o "$TMP_BIN" && [[ -s "$TMP_BIN" ]]; then
      MAGIC="$(head -c 4 "$TMP_BIN" | od -An -tx1 | tr -d ' \n')"
      [[ "$MAGIC" == "7f454c46" ]] || err "Downloaded file from ${DOWNLOAD_URL} is not a valid ELF binary."
      SRC_BIN="$TMP_BIN"
    elif [[ -n "$REPO_ROOT" ]] && command -v cargo >/dev/null 2>&1; then
      log "Remote binary unavailable; compiling locally with cargo..."
      (cd "$REPO_ROOT" && cargo build --release --bin control-agent)
      SRC_BIN="$REPO_ROOT/target/release/control-agent"
    else
      err "Could not download $DOWNLOAD_URL and no local binary found. Pass --binary <path>."
    fi
  fi

  # Optional step-ca mTLS client certificate enrollment + auto-renewal timer
  # Stages key, CA, and signed cert into temp files first so a failed/expired token
  # NEVER overwrites a working certificate/key pair.
  if [[ -n "$STEP_TOKEN" ]]; then
    command -v openssl >/dev/null 2>&1 || err "'openssl' is required for --step-token enrollment."
    command -v curl >/dev/null 2>&1 || err "'curl' is required for --step-token enrollment."

    STEP_CA_URL="${STEP_CA_URL%/}"
    require_secure_url "--step-ca-url" "$STEP_CA_URL" "$ALLOW_INSECURE_HTTP"
    validate_safe_token "--step-token" "$STEP_TOKEN"

    if [[ -n "$STEP_SUBJECT" ]]; then
      SUBJECT="$STEP_SUBJECT"
    else
      HOST_RAW="$(hostname -s 2>/dev/null || uname -n 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo device)"
      HOST_SHORT="$(printf '%s' "${HOST_RAW%%.*}" | tr '[:upper:]' '[:lower:]')"
      SUBJECT="${HOST_SHORT}.${DEFAULT_DEVICE_DOMAIN}"
    fi
    validate_safe_token "--step-subject" "$SUBJECT"

    mkdir -p "$CERT_DIR"
    chmod 0750 "$CERT_DIR"

    TLS_CA="${CERT_DIR}/root_ca.crt"
    TLS_CERT="${CERT_DIR}/client.crt"
    TLS_KEY="${CERT_DIR}/client.key"

    CA_FOR_CURL="$TLS_CA"
    if [[ ! -s "$TLS_CA" ]]; then
      TMP_CA="$(mktemp "${CERT_DIR}/.root_ca.XXXXXX")"
      chmod 0644 "$TMP_CA"
      log "Fetching CA root certificate from ${STEP_CA_URL}..."
      curl -fsSL "${STEP_CA_URL}/roots.pem" -o "$TMP_CA"
      openssl x509 -in "$TMP_CA" -noout >/dev/null 2>&1 || err "Invalid root CA PEM returned from ${STEP_CA_URL}/roots.pem"
      CA_FOR_CURL="$TMP_CA"
    fi

    log "Generating ECDSA P-256 key and enrolling mTLS certificate for ${SUBJECT}..."
    umask 077
    TMP_KEY="$(mktemp "${CERT_DIR}/.client.key.XXXXXX")"
    TMP_CERT="$(mktemp "${CERT_DIR}/.client.crt.XXXXXX")"
    chmod 0600 "$TMP_KEY" "$TMP_CERT"

    openssl ecparam -name prime256v1 -genkey -noout -out "$TMP_KEY"
    CSR_ESCAPED="$(openssl req -new -key "$TMP_KEY" -subj "/CN=${SUBJECT}" -addext "subjectAltName=DNS:${SUBJECT}" | awk '{printf "%s\\n", $0}')"
    SIGN_PAYLOAD="{\"csr\":\"${CSR_ESCAPED}\",\"ott\":\"${STEP_TOKEN}\"}"

    SIGN_RESP="$(curl -fsSL -X POST -H "Content-Type: application/json" --cacert "$CA_FOR_CURL" -d "$SIGN_PAYLOAD" "${STEP_CA_URL}/1.0/sign")" \
      || err "step-ca /1.0/sign failed (existing certs untouched; check that your token is unused, <5m old, and matches ${SUBJECT})."

    extract_step_chain "$SIGN_RESP" "$TMP_CERT" \
      || err "Failed to parse certificate chain from step-ca response (existing certs untouched)."

    CERT_PUB="$(openssl x509 -in "$TMP_CERT" -pubkey -noout 2>/dev/null || true)"
    KEY_PUB="$(openssl pkey -in "$TMP_KEY" -pubout 2>/dev/null || true)"
    [[ -n "$CERT_PUB" && "$CERT_PUB" == "$KEY_PUB" ]] \
      || err "Signed certificate public key does not match generated private key (existing certs untouched)."

    # Commit atomically only after full verification
    if [[ -n "$TMP_CA" && -s "$TMP_CA" ]]; then
      install -m 0644 "$TMP_CA" "$TLS_CA"
      rm -f "$TMP_CA"
      TMP_CA=""
    fi
    install -m 0600 "$TMP_KEY" "$TLS_KEY"
    install -m 0640 "$TMP_CERT" "$TLS_CERT"
    rm -f "$TMP_KEY" "$TMP_CERT"
    TMP_KEY=""
    TMP_CERT=""
    ok "Enrolled 30-day mTLS certificate at ${TLS_CERT}"

    log "Installing systemd auto-renewal timer (every 12h, renews when <7d left)..."
    {
      printf '%s\n' '#!/usr/bin/env bash'
      printf '%s\n' 'set -euo pipefail'
      printf 'CERT=%q\n' "$TLS_CERT"
      printf 'KEY=%q\n' "$TLS_KEY"
      printf 'CA=%q\n' "$TLS_CA"
      printf 'CA_URL=%q\n' "$STEP_CA_URL"
      cat <<'RENEW_EOF'

# Skip renewal if more than 7 days (604800s) remain
if openssl x509 -checkend 604800 -noout -in "$CERT" >/dev/null 2>&1; then
  exit 0
fi

RESP="$(curl -fsSL -X POST --cert "$CERT" --key "$KEY" --cacert "$CA" "${CA_URL}/1.0/renew")"
CRT="$(printf '%s' "$RESP" | sed -n 's/.*"crt"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
CHAIN_CA="$(printf '%s' "$RESP" | sed -n 's/.*"ca"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
[[ -n "$CRT" ]] || { echo "renew failed: empty crt" >&2; exit 1; }

TMP="$(mktemp)"
chmod 0600 "$TMP"
trap 'rm -f "$TMP"' EXIT
{
  printf '%b\n' "$CRT"
  [[ -n "$CHAIN_CA" ]] && printf '%b\n' "$CHAIN_CA"
} > "$TMP"
openssl x509 -in "$TMP" -noout
install -m 0640 "$TMP" "$CERT"
systemctl try-restart control-agent
RENEW_EOF
    } > "$RENEW_BIN"
    chmod 0755 "$RENEW_BIN"

    cat > "$RENEW_SVC_FILE" <<EOF
[Unit]
Description=Renew control-agent step-ca mTLS client certificate
After=network-online.target

[Service]
Type=oneshot
ExecStart=${RENEW_BIN}
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=${CERT_DIR}
PrivateTmp=true
ProtectHome=true
EOF
    cat > "$RENEW_TMR_FILE" <<'EOF'
[Unit]
Description=Check & renew control-agent mTLS certificate every 12h

[Timer]
OnBootSec=5min
OnUnitActiveSec=12h
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF
  elif [[ -z "$TLS_CERT" && -s "${CERT_DIR}/client.crt" && -s "${CERT_DIR}/client.key" && -s "${CERT_DIR}/root_ca.crt" ]]; then
    TLS_CERT="${CERT_DIR}/client.crt"
    TLS_KEY="${CERT_DIR}/client.key"
    TLS_CA="${CERT_DIR}/root_ca.crt"
    log "Preserving existing step-ca mTLS certificate in ${CERT_DIR}"
  fi

  # Stop existing service before replacing binary
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet control-agent 2>/dev/null; then
    log "Stopping running control-agent service for upgrade..."
    systemctl stop control-agent
  fi

  log "Installing binary to $INSTALL_BIN"
  install -m 0755 "$SRC_BIN" "$INSTALL_BIN"

  log "Writing environment config to $ENV_FILE"
  TMP_ENV="$(mktemp /etc/default/.control-agent.XXXXXX)"
  {
    echo "# Generated by control-agent installer"
    printf 'CONTROL_SERVER=%s\n' "$SERVER_URL"
    [[ -n "$DEVICE_ID" ]]       && printf 'CONTROL_DEVICE_ID=%s\n' "$DEVICE_ID"
    [[ -n "$STATIC_LOCATION" ]] && printf 'CONTROL_LOCATION=%s\n' "$STATIC_LOCATION"
    [[ -n "$NO_IP_GEO" ]]       && printf 'CONTROL_NO_IP_GEO=%s\n' "$NO_IP_GEO"
    [[ -n "$DRY_RUN_POWER" ]]   && printf 'CONTROL_DRY_RUN_POWER=%s\n' "$DRY_RUN_POWER"
    [[ -n "$TLS_CERT" ]]        && printf 'CONTROL_TLS_CERT=%s\n' "$TLS_CERT"
    [[ -n "$TLS_KEY" ]]         && printf 'CONTROL_TLS_KEY=%s\n' "$TLS_KEY"
    [[ -n "$TLS_CA" ]]          && printf 'CONTROL_TLS_CA=%s\n' "$TLS_CA"
    [[ -n "$OTA_PUBKEY" ]]      && printf 'CONTROL_OTA_PUBKEY=%s\n' "$OTA_PUBKEY"
    [[ "$ALLOW_INSECURE_HTTP" == "1" || "$ALLOW_INSECURE_HTTP" == "true" ]] && echo "CONTROL_ALLOW_INSECURE_HTTP=true"
    [[ "$ENABLE_WATCHDOG" == "1" ]] && echo "CONTROL_LOCK_MEMORY=true"
  } > "$TMP_ENV"
  chmod 0640 "$TMP_ENV"
  mv -f "$TMP_ENV" "$ENV_FILE"
  TMP_ENV=""

  if [[ -z "$OTA_PUBKEY" ]]; then
    echo "note: no --ota-pubkey set; automatic OTA updates stay disabled (fail-closed) until CONTROL_OTA_PUBKEY is configured."
  fi

  log "Installing hardened systemd service to $UNIT_FILE"
  render_agent_unit > "$UNIT_FILE"

  if [[ "$ENABLE_WOL" == "1" ]]; then
    log "Enabling Wake-on-LAN (MagicPacket) on wired Ethernet interfaces..."
    if ETHTOOL_BIN="$(resolve_ethtool_bin)"; then
      for nic_path in /sys/class/net/*; do
        nic="$(basename "$nic_path")"
        [[ "$nic" == "lo" ]] && continue
        [[ -d "$nic_path/wireless" || -d "$nic_path/phy80211" ]] && continue
        [[ -e "$nic_path/device" ]] || continue
        if "$ETHTOOL_BIN" -s "$nic" wol g 2>/dev/null; then
          ok "Enabled WoL on $nic"
        fi
      done
      render_wol_udev_rule "$ETHTOOL_BIN" > "$WOL_UDEV_FILE"
      ok "Persisted WoL udev rule at $WOL_UDEV_FILE (using $ETHTOOL_BIN)"
    else
      echo "note: 'ethtool' is not installed; install it to enable Wake-on-LAN automatically."
    fi
  fi

  if [[ "$ENABLE_WATCHDOG" == "1" ]]; then
    log "Configuring kernel crash auto-recovery (sysctl + systemd hardware watchdog)..."
    cat > "$WATCHDOG_SYSCTL_FILE" <<'EOF'
# Auto-reboot 10s after a kernel panic / oops and enable Magic SysRq for emergency Force Reboot
kernel.panic = 10
kernel.panic_on_oops = 1
kernel.sysrq = 1
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p "$WATCHDOG_SYSCTL_FILE" >/dev/null 2>&1 || true

    mkdir -p /etc/systemd/system.conf.d
    cat > "$WATCHDOG_SYSTEMD_FILE" <<'EOF'
[Manager]
RuntimeWatchdogSec=30s
RebootWatchdogSec=2min
EOF
    ok "Enabled kernel panic auto-reboot (10s) and systemd hardware watchdog (30s)"
  fi

  if command -v systemctl >/dev/null 2>&1; then
    log "Enabling and starting control-agent..."
    systemctl daemon-reload
    if [[ -f "$RENEW_TMR_FILE" ]]; then
      systemctl enable --now control-cert-renew.timer
    fi
    systemctl enable --now control-agent
    sleep 0.5
    if systemctl is-active --quiet control-agent; then
      PID="$(systemctl show -p MainPID --value control-agent 2>/dev/null || true)"
      RSS_KB="$(awk '/VmRSS:/ {print $2}' "/proc/${PID}/status" 2>/dev/null || echo "")"
      if [[ -n "$RSS_KB" ]]; then
        ok "control-agent is running (PID ${PID}, RSS ${RSS_KB} KiB) -> ${SERVER_URL}"
      else
        ok "control-agent is running -> ${SERVER_URL}"
      fi
      echo "    Logs:      journalctl -u control-agent -f"
      echo "    Config:    ${ENV_FILE}"
      echo "    Uninstall: curl -fsSL ${DL_BASE}/install.sh | sudo bash -s -- --uninstall"
    else
      echo "warning: service started but is not active yet. Check: journalctl -u control-agent -n 30"
    fi
  else
    ok "Binary installed to $INSTALL_BIN (systemd not detected; run manually with: CONTROL_SERVER=$SERVER_URL $INSTALL_BIN)"
  fi
}

if [[ "${CONTROL_INSTALLER_LIB_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
