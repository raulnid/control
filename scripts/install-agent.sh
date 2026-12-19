#!/usr/bin/env bash
set -euo pipefail

# Control Agent Installer & Uninstaller for Linux (systemd)
# Usage:
#   curl -fsSL http://your-server:8080/install.sh | sudo bash
#   sudo ./scripts/install-agent.sh --server http://192.168.1.10:8080
#   sudo ./scripts/install-agent.sh --uninstall

DEFAULT_SERVER="__CONTROL_DEFAULT_SERVER__"
if [[ "$DEFAULT_SERVER" == __CONTROL_DEFAULT_* ]]; then
  DEFAULT_SERVER=""
fi

SERVER_URL="${CONTROL_SERVER:-$DEFAULT_SERVER}"
DEVICE_ID="${CONTROL_DEVICE_ID:-}"
STATIC_LOCATION="${CONTROL_LOCATION:-}"
BINARY_PATH=""
ENABLE_HTTP2="${CONTROL_HTTP2:-}"
NO_IP_GEO="${CONTROL_NO_IP_GEO:-}"
DRY_RUN_POWER="${CONTROL_DRY_RUN_POWER:-}"
TLS_CERT="${CONTROL_TLS_CERT:-}"
TLS_KEY="${CONTROL_TLS_KEY:-}"
TLS_CA="${CONTROL_TLS_CA:-}"
ENABLE_WOL="0"
ENABLE_WATCHDOG="0"
UNINSTALL="0"

INSTALL_BIN="/usr/local/bin/control-agent"
ENV_FILE="/etc/default/control-agent"
UNIT_FILE="/etc/systemd/system/control-agent.service"
WOL_UDEV_FILE="/etc/udev/rules.d/81-control-wol.rules"
WATCHDOG_SYSCTL_FILE="/etc/sysctl.d/99-control-crash-recovery.conf"
WATCHDOG_SYSTEMD_FILE="/etc/systemd/system.conf.d/99-control-watchdog.conf"

usage() {
  cat <<'EOF'
control-agent installer

OPTIONS:
  -s, --server <URL>       Control API URL (e.g. http://192.168.1.10:8080)
      --binary <PATH>      Path to a pre-built control-agent binary
      --device-id <ID>     Override auto-generated device ID
      --location <L,L[,N]> Static lat,lng[,label] for fixed wired servers
      --http2              Enable HTTP/2 streaming (h2 / h2c)
      --no-ip-geo          Disable IP geolocation fallback
      --dry-run-power      Log shutdown/reboot/suspend instead of executing
      --tls-cert <PATH>    Client mTLS certificate PEM (step-ca)
      --tls-key <PATH>     Client mTLS private key PEM (step-ca)
      --tls-ca <PATH>      Custom CA certificate PEM (step-ca)
      --enable-wol         Enable Wake-on-LAN on active Ethernet NIC (udev + ethtool)
      --watchdog           Enable kernel panic auto-reboot & hardware watchdog (30s)
      --uninstall          Stop, disable, and remove control-agent from this machine
  -h, --help               Show this help
EOF
}

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
err() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--server)    SERVER_URL="$2"; shift 2 ;;
    --binary)       BINARY_PATH="$2"; shift 2 ;;
    --device-id)    DEVICE_ID="$2"; shift 2 ;;
    --location)     STATIC_LOCATION="$2"; shift 2 ;;
    --http2)        ENABLE_HTTP2="true"; shift ;;
    --no-ip-geo)    NO_IP_GEO="true"; shift ;;
    --dry-run-power) DRY_RUN_POWER="true"; shift ;;
    --tls-cert)     TLS_CERT="$2"; shift 2 ;;
    --tls-key)      TLS_KEY="$2"; shift 2 ;;
    --tls-ca)       TLS_CA="$2"; shift 2 ;;
    --enable-wol)   ENABLE_WOL="1"; shift ;;
    --watchdog)     ENABLE_WATCHDOG="1"; shift ;;
    --uninstall)    UNINSTALL="1"; shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              err "Unknown option: $1 (use --help)" ;;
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
    systemctl disable --now control-agent 2>/dev/null || true
  fi
  rm -f "$UNIT_FILE" "$INSTALL_BIN" "$ENV_FILE" "$WOL_UDEV_FILE" "$WATCHDOG_SYSCTL_FILE" "$WATCHDOG_SYSTEMD_FILE"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
  fi
  ok "control-agent completely removed."
  exit 0
fi

if [[ -z "$SERVER_URL" ]]; then
  err "Missing --server <URL> (e.g. sudo $0 --server http://192.168.1.10:8080)"
fi
SERVER_URL="${SERVER_URL%/}"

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

TMP_BIN=""
cleanup() {
  [[ -n "$TMP_BIN" && -f "$TMP_BIN" ]] && rm -f "$TMP_BIN"
}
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
  # Try downloading directly from the Control API server
  DOWNLOAD_URL="${SERVER_URL}/downloads/control-agent-linux-${ARCH}"
  TMP_BIN="$(mktemp /tmp/control-agent.XXXXXX)"
  log "Downloading control-agent (${ARCH}) from ${DOWNLOAD_URL}..."
  if command -v curl >/dev/null 2>&1 && curl -fsSL "$DOWNLOAD_URL" -o "$TMP_BIN" 2>/dev/null && [[ -s "$TMP_BIN" ]]; then
    SRC_BIN="$TMP_BIN"
  elif [[ -n "$REPO_ROOT" ]] && command -v cargo >/dev/null 2>&1; then
    log "Remote binary unavailable; compiling locally with cargo..."
    (cd "$REPO_ROOT" && cargo build --release --bin control-agent)
    SRC_BIN="$REPO_ROOT/target/release/control-agent"
  else
    err "Could not download $DOWNLOAD_URL and no local binary found. Build with 'cargo build --release --bin control-agent' or pass --binary <path>."
  fi
fi

# Stop existing service before replacing binary
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet control-agent 2>/dev/null; then
  log "Stopping running control-agent service for upgrade..."
  systemctl stop control-agent
fi

log "Installing binary to $INSTALL_BIN"
install -m 0755 "$SRC_BIN" "$INSTALL_BIN"

log "Writing environment config to $ENV_FILE"
{
  echo "# Generated by control-agent installer"
  echo "CONTROL_SERVER=${SERVER_URL}"
  [[ -n "$DEVICE_ID" ]]       && echo "CONTROL_DEVICE_ID=${DEVICE_ID}"
  [[ -n "$STATIC_LOCATION" ]] && echo "CONTROL_LOCATION=${STATIC_LOCATION}"
  [[ -n "$ENABLE_HTTP2" ]]  && echo "CONTROL_HTTP2=${ENABLE_HTTP2}"
  [[ -n "$NO_IP_GEO" ]]     && echo "CONTROL_NO_IP_GEO=${NO_IP_GEO}"
  [[ -n "$DRY_RUN_POWER" ]] && echo "CONTROL_DRY_RUN_POWER=${DRY_RUN_POWER}"
  [[ -n "$TLS_CERT" ]]      && echo "CONTROL_TLS_CERT=${TLS_CERT}"
  [[ -n "$TLS_KEY" ]]       && echo "CONTROL_TLS_KEY=${TLS_KEY}"
  [[ -n "$TLS_CA" ]]        && echo "CONTROL_TLS_CA=${TLS_CA}"
} > "$ENV_FILE"
chmod 0640 "$ENV_FILE"

log "Installing systemd service to $UNIT_FILE"
cat > "$UNIT_FILE" <<'EOF'
[Unit]
Description=Control Ultra-Lightweight Device Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=-/etc/default/control-agent
ExecStart=/usr/local/bin/control-agent
Restart=always
RestartSec=3

# Crash-resilient priority & OOM immunity:
# Locked in physical RAM (~3-4 MB via mlockall), immune to OOM killer,
# and scheduled ahead of runaway CPU/IO loads so Force Reboot works even when wedged.
MemoryMax=24M
TasksMax=16
LimitMEMLOCK=infinity
OOMScoreAdjust=-1000
Nice=-20
CPUWeight=10000
IOSchedulingClass=realtime
IOSchedulingPriority=0

NoNewPrivileges=no
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

if [[ "$ENABLE_WOL" == "1" ]]; then
  log "Enabling Wake-on-LAN (MagicPacket) on wired Ethernet interfaces..."
  if command -v ethtool >/dev/null 2>&1; then
    for nic_path in /sys/class/net/*; do
      nic="$(basename "$nic_path")"
      [[ "$nic" == "lo" ]] && continue
      [[ -d "$nic_path/wireless" || -d "$nic_path/phy80211" ]] && continue
      [[ -e "$nic_path/device" ]] || continue
      if ethtool -s "$nic" wol g 2>/dev/null; then
        ok "Enabled WoL on $nic"
      fi
    done
    cat > "$WOL_UDEV_FILE" <<'EOF'
ACTION=="add", SUBSYSTEM=="net", NAME=="en*|eth*", RUN+="/usr/bin/ethtool -s $name wol g"
EOF
    ok "Persisted WoL udev rule at $WOL_UDEV_FILE"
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
  systemctl enable --now control-agent
  sleep 0.5
  if systemctl is-active --quiet control-agent; then
    PID="$(systemctl show -p MainPID --value control-agent 2>/dev/null || true)"
    RSS_KB="$(awk '/VmRSS:/ {print $2}' "/proc/${PID}/status" 2>/dev/null || echo "")"
    if [[ -n "$RSS_KB" ]]; then
      ok "control-agent is running (PID ${PID}, RSS ~$((RSS_KB / 1024)).$(((RSS_KB % 1024) * 10 / 1024)) MB) -> ${SERVER_URL}"
    else
      ok "control-agent is running -> ${SERVER_URL}"
    fi
    echo "    Logs:      journalctl -u control-agent -f"
    echo "    Config:    ${ENV_FILE}"
    echo "    Uninstall: sudo $0 --uninstall"
  else
    echo "warning: service started but is not active yet. Check: journalctl -u control-agent -n 30"
  fi
else
  ok "Binary installed to $INSTALL_BIN (systemd not detected; run manually with: CONTROL_SERVER=$SERVER_URL $INSTALL_BIN)"
fi
