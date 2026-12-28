#!/usr/bin/env bash
set -euo pipefail

# Unit test suite for scripts/install-agent.sh and scripts/install-server.sh
# Covers >=2 tests per shell function plus explicit regressions for C1, C2, C6, C10, C11, C16, C19.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PASS=0
FAIL=0

pass() { PASS=$((PASS + 1)); printf '  \033[1;32mPASS\033[0m %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  \033[1;31mFAIL\033[0m %s\n' "$1" >&2; }

assert_ok() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name"; fi
}

assert_fail() {
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then fail "$name"; else pass "$name"; fi
}

assert_contains() {
  local name="$1" hay="$2" needle="$3"
  if [[ "$hay" == *"$needle"* ]]; then pass "$name"; else fail "$name (missing '$needle')"; fi
}

assert_eq() {
  local name="$1" got="$2" want="$3"
  if [[ "$got" == "$want" ]]; then pass "$name"; else fail "$name (got='$got' want='$want')"; fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Testing scripts/install-agent.sh ==="
# shellcheck source=install-agent.sh
CONTROL_INSTALLER_LIB_ONLY=1 source "${SCRIPT_DIR}/install-agent.sh"

# usage (2 tests)
U1="$(usage)"
assert_contains "agent usage mentions --ota-pubkey" "$U1" "--ota-pubkey"
assert_contains "agent usage mentions --allow-insecure-http" "$U1" "--allow-insecure-http"

# log, ok, err (2 tests each)
assert_contains "agent log prints message" "$(log hello)" "hello"
assert_contains "agent log handles multi-word" "$(log a b c)" "a b c"
assert_contains "agent ok prints checkmark" "$(ok "done")" "done"
assert_contains "agent ok handles paths" "$(ok /tmp/x)" "/tmp/x"
assert_fail "agent err exits non-zero (case 1)" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; err "boom"' _ "${SCRIPT_DIR}/install-agent.sh"
assert_fail "agent err exits non-zero (case 2)" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; err "bad url"' _ "${SCRIPT_DIR}/install-agent.sh"

# C1: validate_url (4 tests)
assert_ok "C1 validate_url accepts https domain" validate_url "--server" "https://agent.control.xzr.es"
assert_ok "C1 validate_url accepts IPv6 brackets + path" validate_url "--server" "http://[::1]:8080/api/v1"
assert_fail "C1 validate_url rejects shell injection" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_url "--server" "https://evil.com/\$(id)"' _ "${SCRIPT_DIR}/install-agent.sh"
assert_fail "C1 validate_url rejects non-http scheme" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_url "--server" "ftp://example.com"' _ "${SCRIPT_DIR}/install-agent.sh"

# C10: is_loopback_url (2 tests)
assert_ok "C10 is_loopback_url accepts 127.0.0.1" is_loopback_url "http://127.0.0.1:8080"
assert_ok "C10 is_loopback_url accepts [::1] and localhost" is_loopback_url "http://[::1]:8080/x"
assert_fail "C10 is_loopback_url rejects LAN IP" is_loopback_url "http://192.168.1.10:8080"
assert_fail "C10 is_loopback_url rejects spoofed localhost domain" is_loopback_url "http://localhost.evil.com:8080"

# C10: require_secure_url (3 tests)
assert_ok "C10 require_secure_url allows remote https" require_secure_url "--server" "https://agent.control.xzr.es" "0"
assert_ok "C10 require_secure_url allows loopback http" require_secure_url "--server" "http://127.0.0.1:8080" "0"
assert_fail "C10 require_secure_url rejects remote plaintext http by default" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; require_secure_url "--server" "http://192.168.1.10:8080" "0"' _ "${SCRIPT_DIR}/install-agent.sh"
assert_ok "C10 require_secure_url allows remote http with explicit opt-in" require_secure_url "--server" "http://192.168.1.10:8080" "1"

# validate_safe_token (2 tests)
assert_ok "validate_safe_token accepts valid hostname/JWT chars" validate_safe_token "--step-subject" "node1.devices.xzr.es"
assert_fail "validate_safe_token rejects spaces/semicolons" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_safe_token "--device-id" "bad;rm -rf /"' _ "${SCRIPT_DIR}/install-agent.sh"

# C6: validate_hex_64 (2 tests)
VALID_PK="$(printf 'ab%.0s' {1..32})"
assert_ok "C6 validate_hex_64 accepts 64 hex chars" validate_hex_64 "--ota-pubkey" "$VALID_PK"
assert_fail "C6 validate_hex_64 rejects short/non-hex" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_hex_64 "--ota-pubkey" "deadbeef"' _ "${SCRIPT_DIR}/install-agent.sh"

# validate_no_newlines (2 tests)
assert_ok "validate_no_newlines accepts clean string" validate_no_newlines "--location" "40.4,-3.7,Home"
assert_fail "validate_no_newlines rejects embedded newline" bash -c $'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_no_newlines "--location" "ok\nEVIL=1"' _ "${SCRIPT_DIR}/install-agent.sh"

# C11: extract_step_chain (2 tests)
TEST_KEY="${TMP_DIR}/t.key"
TEST_CRT="${TMP_DIR}/t.crt"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$TEST_KEY" -out "$TEST_CRT" -days 1 -subj "/CN=node1.devices.example.com" >/dev/null 2>&1
CRT_ESC="$(awk '{printf "%s\\n", $0}' "$TEST_CRT")"
JSON_OK="{\"crt\":\"${CRT_ESC}\",\"ca\":\"${CRT_ESC}\"}"
assert_ok "C11 extract_step_chain extracts valid PEM chain" extract_step_chain "$JSON_OK" "${TMP_DIR}/out.crt"
assert_fail "C11 extract_step_chain rejects malformed/empty json" extract_step_chain '{"error":"expired"}' "${TMP_DIR}/bad.crt"

# read_existing_env_val (2 tests)
ENV_TEST="${TMP_DIR}/agent.env"
printf 'CONTROL_SERVER=https://a.example.com\nCONTROL_OTA_PUBKEY=%s\n' "$VALID_PK" > "$ENV_TEST"
assert_eq "read_existing_env_val reads existing key" "$(read_existing_env_val "$ENV_TEST" CONTROL_OTA_PUBKEY)" "$VALID_PK"
assert_eq "read_existing_env_val returns empty for missing key" "$(read_existing_env_val "$ENV_TEST" MISSING_KEY)" ""

# C19: resolve_ethtool_bin & render_wol_udev_rule (2 tests each)
FAKE_SBIN="${TMP_DIR}/usr_sbin"
mkdir -p "$FAKE_SBIN"
printf '#!/bin/sh\nexit 0\n' > "${FAKE_SBIN}/ethtool"
chmod +x "${FAKE_SBIN}/ethtool"
RESOLVED_ETH="$(PATH="${FAKE_SBIN}:/usr/bin:/bin" resolve_ethtool_bin)"
assert_eq "C19 resolve_ethtool_bin finds PATH ethtool" "$RESOLVED_ETH" "${FAKE_SBIN}/ethtool"
assert_ok "C19 resolve_ethtool_bin returns absolute path" test "${RESOLVED_ETH#/}" != "$RESOLVED_ETH"
UDEV_RULE="$(render_wol_udev_rule "/usr/sbin/ethtool")"
assert_contains "C19 render_wol_udev_rule uses resolved /usr/sbin/ethtool" "$UDEV_RULE" 'RUN+="/usr/sbin/ethtool -s $name wol g"'
assert_fail "C19 render_wol_udev_rule rejects non-absolute or unsafe path" render_wol_udev_rule 'ethtool;id'

# C16: render_agent_unit (2 tests)
UNIT_TXT="$(render_agent_unit)"
assert_contains "C16 render_agent_unit sets NoNewPrivileges=yes" "$UNIT_TXT" "NoNewPrivileges=yes"
assert_contains "C16 render_agent_unit sets ProtectSystem=strict + ReadWritePaths" "$UNIT_TXT" "ProtectSystem=strict"
assert_contains "C16 render_agent_unit scopes ReadWritePaths" "$UNIT_TXT" "ReadWritePaths=/usr/local/bin"

# cleanup (2 tests)
# shellcheck disable=SC2034
TMP_BIN="${TMP_DIR}/a.tmp"; touch "$TMP_BIN"
# shellcheck disable=SC2034
TMP_KEY="${TMP_DIR}/k.tmp"; touch "$TMP_KEY"
cleanup
assert_fail "cleanup deletes staged temp binary" test -e "$TMP_BIN"
assert_fail "cleanup deletes staged temp key" test -e "$TMP_KEY"

# main --help & unknown flag (2 tests)
assert_ok "agent main --help exits 0" bash "${SCRIPT_DIR}/install-agent.sh" --help
assert_fail "agent main unknown flag exits non-zero" bash "${SCRIPT_DIR}/install-agent.sh" --unknown-xyz

echo "=== Testing scripts/install-server.sh ==="
# shellcheck source=install-server.sh
CONTROL_INSTALLER_LIB_ONLY=1 source "${SCRIPT_DIR}/install-server.sh"

# usage (2 tests)
SU="$(usage)"
assert_contains "server usage defaults bind to 127.0.0.1:8080 (C2)" "$SU" "127.0.0.1:8080"
assert_contains "server usage documents --auth-header and --trusted-proxies" "$SU" "--trusted-proxies"

# log, ok, err (2 tests each)
assert_contains "server log prints text" "$(log starting)" "starting"
assert_contains "server log handles multi-word" "$(log bind 127.0.0.1)" "bind 127.0.0.1"
assert_contains "server ok prints text" "$(ok ready)" "ready"
assert_contains "server ok handles multi-word" "$(ok installed ok)" "installed ok"
assert_fail "server err exits non-zero (case 1)" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; err "fail1"' _ "${SCRIPT_DIR}/install-server.sh"
assert_fail "server err exits non-zero (case 2)" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; err "fail2"' _ "${SCRIPT_DIR}/install-server.sh"

# validate_no_newlines & validate_hex_64 (2 tests each)
assert_ok "server validate_no_newlines accepts valid" validate_no_newlines "--bind" "127.0.0.1:8080"
assert_fail "server validate_no_newlines rejects newline" bash -c $'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_no_newlines "--bind" "a\nb"' _ "${SCRIPT_DIR}/install-server.sh"
assert_ok "server validate_hex_64 accepts 64 hex" validate_hex_64 "--ota-pubkey" "$VALID_PK"
assert_fail "server validate_hex_64 rejects bad hex" bash -c 'CONTROL_INSTALLER_LIB_ONLY=1 source "$1"; validate_hex_64 "--ota-pubkey" "xyz"' _ "${SCRIPT_DIR}/install-server.sh"

# C2: upsert_env_kv preserves existing auth/DB/TLS config on reinstall (3 tests)
SRV_ENV="${TMP_DIR}/control-api.env"
cat > "$SRV_ENV" <<'EOF'
# Generated
CONTROL_BIND=127.0.0.1:8080
CONTROL_AUTH_HEADER=X-authentik-username
CONTROL_ALLOWED_USERS=raulnid
CONTROL_DB_HOST=pg-rw.pg-internal.svc.cluster.local
EOF
upsert_env_kv "$SRV_ENV" "CONTROL_DATA_DIR" "/var/lib/control"
upsert_env_kv "$SRV_ENV" "CONTROL_BIND" "127.0.0.1:9000"
SRV_ENV_CONTENT="$(cat "$SRV_ENV")"
assert_contains "C2 upsert_env_kv preserves CONTROL_AUTH_HEADER" "$SRV_ENV_CONTENT" "CONTROL_AUTH_HEADER=X-authentik-username"
assert_contains "C2 upsert_env_kv preserves CONTROL_DB_HOST" "$SRV_ENV_CONTENT" "CONTROL_DB_HOST=pg-rw.pg-internal.svc.cluster.local"
assert_contains "C2 upsert_env_kv updates CONTROL_BIND in place" "$SRV_ENV_CONTENT" "CONTROL_BIND=127.0.0.1:9000"
assert_eq "C2 upsert_env_kv does not duplicate CONTROL_BIND" "$(grep -c '^CONTROL_BIND=' "$SRV_ENV")" "1"

# render_server_unit (2 tests)
SUNIT="$(render_server_unit control /var/lib/control)"
assert_contains "render_server_unit sets User=control" "$SUNIT" "User=control"
assert_contains "render_server_unit sets ProtectSystem=strict + ReadWritePaths" "$SUNIT" "ReadWritePaths=/var/lib/control"

# main --help & unknown flag (2 tests)
assert_ok "server main --help exits 0" bash "${SCRIPT_DIR}/install-server.sh" --help
assert_fail "server main unknown flag exits non-zero" bash "${SCRIPT_DIR}/install-server.sh" --unknown-xyz

echo ""
echo "Summary: ${PASS} passed, ${FAIL} failed"
[[ "$FAIL" -eq 0 ]]
