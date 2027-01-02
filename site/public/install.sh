#!/usr/bin/env bash
# AIXNN CLI one-step installer with install-time OAuth 2.0 authorization.
#
# Supports:
#   - Installing from a local prebuilt binary (--bin), HTTPS artifact (--download-url),
#     or compiling from source (--from-source).
#   - Immediate OAuth 2.0 authorization during installation (--login default; disable via --no-login),
#     automatically switching to RFC 8628 headless Device Flow when stdin is piped (`curl | sh`)
#     without an interactive /dev/tty or graphical browser.
# Integration options:
#   --no-ssh-config       Skip updating ~/.ssh/config
#   --no-daemon           Skip installing & starting the resident background daemon
#   --setup-systemd       Install & enable Linux system-wide systemd unit (aixnn-cli.service)
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Source options:
  --bin <path>            Install from a local aixnn-cli binary
  --download-url <url>    Download aixnn-cli executable from HTTPS URL
  --sha256 <hex>          Expected SHA-256 checksum for --download-url
  --from-source           Build aixnn-cli from Cargo source (--features cli)
  --repo-dir <dir>        Repository root used with --from-source (default: .)

Destination & OAuth options:
  --install-dir <dir>     Destination bin directory (default: /usr/local/bin or ~/.local/bin)
  --state-dir <path>      CLI state directory (default: platform private data dir)
  --login                 Run OAuth 2.0 authorization right after install (default)
  --force-login           Force OAuth re-authorization even if a valid session exists
  --no-login              Skip OAuth authorization during installation
  --server <url>          Control plane URL (default: https://aixnn.com)
  --auth-mode <mode>      OAuth mode: auto | pkce | device (default: auto)
  --no-browser            Do not open a local browser during OAuth
  --scope <scope>         OAuth scope to request (default: cli:full)

Integration options (enabled automatically unless skipped):
  --install-ssh-config    Configure ~/.ssh/config ProxyCommand for *.aixnn.com (default)
  --no-ssh-config         Skip ~/.ssh/config update
  --no-ssh-link           Skip issuing a private one-hour SSH command after setup
  --no-daemon             Skip installing & starting the resident background daemon
  --setup-systemd         Force system-wide Linux systemd unit (aixnn-cli.service)
  --personal-relay <code> Install an account-owned remote control relay (Linux systemd)
  --tun <network-uuid>    Install dedicated Linux TUN service (systemd, sudo, iproute2)
  --orca-port <port>      Local Orca HTTP upstream (--tun on your urelay server)
  --name <alias>          Optional node alias hint
  --root-dir <path>       Optional root directory for /etc/aixnn/cli.env and serve hint
  -h, --help              Show this help message
EOF
}

fail() {
  printf 'install failed: %s\n' "$*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || {
    usage >&2
    exit 2
  }
}

normalize_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'x86_64' ;;
    arm64|aarch64) printf 'aarch64' ;;
    *) uname -m ;;
  esac
}

normalize_os() {
  case "$(uname -s)" in
    Darwin) printf 'darwin' ;;
    Linux) printf 'linux' ;;
    *) printf 'unknown' ;;
  esac
}

# 仅检测 `[[ -r /dev/tty ]]` 在无控制终端的容器/沙盒中会误判（节点权限为 0666，
# 真正打开重定向 `</dev/tty` 时会报 ENXIO 并在 `set -e` 下中断安装）。
# 通过子 shell 尝试真实打开 `/dev/tty` 判断当前进程是否拥有可用的控制终端。
has_controlling_tty() {
  ( : </dev/tty ) 2>/dev/null
}

# 检测指定状态目录是否已有匹配目标控制平面的有效登录态，避免重复安装时再次触发 OAuth。
has_valid_session() {
  local bin="$1"
  local st_dir="$2"
  local target_server="$3"
  local run_as_user="${4:-}"
  local cmd=()
  if [[ -n "$run_as_user" ]]; then
    cmd+=(sudo -u "$run_as_user")
  fi
  cmd+=("$bin")
  if [[ -n "$st_dir" ]]; then
    cmd+=(--state-dir "$st_dir")
  fi
  cmd+=(status --json)

  local out=""
  out="$("${cmd[@]}" 2>/dev/null || true)"
  [[ -n "$out" ]] || return 1
  printf '%s\n' "$out" | grep -Eq '"logged_in"[[:space:]]*:[[:space:]]*true' || return 1

  local session_url=""
  session_url="$(printf '%s\n' "$out" | sed -nE 's/.*"base_url"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)"
  if [[ -n "$session_url" && "${session_url%/}" != "${target_server%/}" ]]; then
    return 1
  fi
  return 0
}

# Detect a persistent sandbox workspace volume (`/workspace`, `/workspaces`, or
# explicit AIXNN_WORKSPACE_ROOT) so binaries, state, and guardian survive container resets.
is_muse_runtime() {
  local proxy authority
  [[ "${HOSTNAME:-$(hostname 2>/dev/null || true)}" == htch-runtime ]] && return 0
  for proxy in "${https_proxy:-}" "${HTTPS_PROXY:-}" "${http_proxy:-}" "${HTTP_PROXY:-}" "${all_proxy:-}" "${ALL_PROXY:-}"; do
    authority="${proxy#*://}"
    authority="${authority%%[/?#]*}"
    authority="${authority##*@}"
    [[ "${authority%%:*}" == hatch-egress-proxy ]] && return 0
  done
  return 1
}

detect_workspace_root() {
  if [[ -n "${AIXNN_WORKSPACE_ROOT:-}" && -d "${AIXNN_WORKSPACE_ROOT}" && -w "${AIXNN_WORKSPACE_ROOT}" ]]; then
    printf '%s/aixnn-cli' "${AIXNN_WORKSPACE_ROOT%/}"
    return 0
  fi
  if [[ "$(normalize_os)" == "linux" ]]; then
    if [[ -n "${HOME:-}" && -d "$HOME/workspace" && -w "$HOME/workspace" ]] && is_muse_runtime; then
      printf '%s/workspace/aixnn' "$HOME"
      return 0
    fi
    if [[ -d /workspace && -w /workspace ]]; then
      printf '/workspace/aixnn-cli'
      return 0
    fi
    if [[ -d /workspaces && -w /workspaces ]]; then
      printf '/workspaces/.aixnn-cli'
      return 0
    fi
  fi
  return 1
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  fi
  [[ "$actual" == "$expected" ]] || fail "SHA-256 mismatch for downloaded binary (expected $expected, got $actual)"
}

# Separate service identity: never give the SSH/files daemon CAP_NET_ADMIN.
install_tun() {
  local binary="$1" network="$2" port="$3" server="$4" relay_port="" caps=CAP_NET_ADMIN
  local state=/var/lib/aixnn-tun bin=/usr/local/lib/aixnn-tun/aixnn-cli
  local host="" extra="" runtime="" dependency="" relay=/etc/aixnn-personal-relay
  if [[ -n "$port" ]]; then
    "$binary" --help | grep 'urelay /ws/orca' >/dev/null || fail "Update the CLI for shared urelay /ws/orca"
    sudo test -s "$relay/relay.key" && sudo test -s "$relay/relay.crt" || fail "Install your personal relay on this server first (Settings > General)"
    host="$(sudo openssl x509 -in "$relay/relay.crt" -noout -subject -nameopt RFC2253)"
    host="${host##*CN=}"
    [[ "$host" =~ ^urelay-[0-9a-f-]{36}\.(tun\.)?aixnn\.com$ ]] || fail "Invalid urelay certificate"
    sudo openssl x509 -in "$relay/relay.crt" -noout -checkend 0 >/dev/null || fail "Renew your personal relay certificate"
    local unit=/etc/systemd/system/aixnn-personal-relay.service
    sudo grep -Fqx 'Environment=AIXNN_ORCA_ROUTE=/run/aixnn-tun/orca.json' "$unit" || fail "Reinstall the personal relay for /ws/orca support"
    relay_port="$(sudo grep '^Environment=AIXNN_OPAQUE_RELAY_WS_BIND=' "$unit")"
    relay_port="${relay_port##*:}"
    [[ "$relay_port" =~ ^[1-9][0-9]{0,4}$ && "$relay_port" != "$port" ]] || fail "Local Orca port conflicts with relay listener"
    dependency="PartOf=aixnn-personal-relay.service"
    runtime="RuntimeDirectory=aixnn-tun
RuntimeDirectoryMode=0755"
  fi
  local run=(sudo -u aixnn-tun)
  [[ -x "$binary" ]] || chmod +x "$binary"
  "$binary" --help | grep 'tun join' >/dev/null || fail "This aixnn-cli build does not support Linux TUN"
  sudo install -d -m 0755 /usr/local/lib/aixnn-tun
  sudo install -m 0755 "$binary" "$bin"
  if ! id -u aixnn-tun >/dev/null 2>&1; then
    sudo useradd --system --user-group --home-dir "$state" --shell /usr/sbin/nologin aixnn-tun
  fi
  sudo install -d -o aixnn-tun -g aixnn-tun -m 0700 "$state"
  local cli=("${run[@]}" "$bin" --state-dir "$state")
  if ((force_login)) || ! has_valid_session "$bin" "$state" "$server" aixnn-tun; then
    "${cli[@]}" login --server "$server" --mode device --no-browser --scope "$scope" </dev/null
  fi
  "${cli[@]}" tun join "$network"
  if [[ -n "$port" ]]; then
    extra=" --orca-port $port"
    printf 'Orca: map %s to the TUN IP. Trust %s/relay.crt for https://%s:%s/ws/orca only.\n' "$host" "$relay" "$host" "$relay_port"
  fi
  sudo tee /etc/systemd/system/aixnn-tun.service >/dev/null <<UNIT
[Unit]
Description=AIXNN private TUN
$dependency
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
$runtime
User=aixnn-tun
Group=aixnn-tun
UMask=0077
AmbientCapabilities=$caps
CapabilityBoundingSet=$caps
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
StateDirectory=aixnn-tun
StateDirectoryMode=0700
Environment=AIXNN_VIRTUAL_LAN_PROVIDER=$provider
ExecStart=$bin --state-dir $state tun run $network$extra
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl daemon-reload
  sudo systemctl enable aixnn-tun.service
  sudo systemctl restart aixnn-tun.service
  printf 'TUN service enabled. Check connection with: sudo journalctl -u aixnn-tun -f\n'
}

# Remote-control forwarding uses the opaque QUIC relay, independently of
# the virtual LAN. The host needs no account session or TUN device.
install_personal_relay() {
  local code="${1#*.}" id="${1%%.*}" tmp="$2" arch url bin digest response registration heartbeat
  local host="urelay-$id.aixnn.com" legacy_host="urelay-$id.tun.aixnn.com" pin port caps=""
  [[ "$id" =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]] || fail "invalid personal relay ID"
  [[ "$code" =~ ^[A-Za-z0-9_-]{43}$ ]] || fail "invalid personal relay install code"
  [[ "$(normalize_os)" == linux && -d /run/systemd/system ]] || fail "personal relay requires Linux with systemd"
  for tool in curl python3 systemctl openssl; do
    command -v "$tool" >/dev/null || fail "missing $tool"
  done
  [[ "$(systemctl --version | awk 'NR==1 {print $2+0}')" -ge 247 ]] || fail "systemd 247+ required for private TLS credentials"
  local admin=()
  if ((EUID != 0)); then
    command -v sudo >/dev/null || fail "run as root or install sudo"
    sudo -v
    admin=(sudo)
  fi
  arch="$(normalize_arch)"
  [[ "$arch" == x86_64 || "$arch" == aarch64 ]] || fail "unsupported CPU"
  url="https://aixnn.com/downloads/relay/aixnn-opaque-relay-linux-$arch"
  bin="$tmp/relay"
  curl -fsSL "$url" -o "$bin"
  digest="$(curl -fsSL "$url.sha256")"
  digest="${digest%%[[:space:]]*}"
  [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || fail "invalid relay digest"
  verify_sha256 "$bin" "$digest"

  chmod 0700 "$bin"
  [[ "$("$bin" --supports-personal-tls)" == personal-tls-orca-v3 ]] || fail "relay download lacks TLS support"
  umask 077
  local relay=/etc/aixnn-personal-relay
  # Reuse the node identity on port changes. Include both the Cloudflare-proxied
  # single-level hostname and legacy TUN hostname in SANs so Full TLS works seamlessly.
  if "${admin[@]}" openssl x509 -in "$relay/relay.crt" -checkend 604800 -noout >/dev/null 2>&1 &&
     ( "${admin[@]}" openssl x509 -in "$relay/relay.crt" -noout -ext subjectAltName 2>/dev/null || "${admin[@]}" openssl x509 -in "$relay/relay.crt" -noout -text ) | tr ',' '\n' | awk '{$1=$1;print}' | grep -Fqx "DNS:$host" &&
     "${admin[@]}" openssl x509 -in "$relay/relay.crt" -outform PEM >"$tmp/relay.crt" &&
     [[ "$(openssl x509 -in "$tmp/relay.crt" -pubkey -noout)" == "$("${admin[@]}" openssl pkey -in "$relay/relay.key" -pubout)" ]]; then
    printf 'Reusing certificate for %s\n' "$host"
  else
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
      -subj "/CN=$host" -addext "subjectAltName=DNS:$host,DNS:$legacy_host" -addext "basicConstraints=critical,CA:FALSE" \
      -addext "extendedKeyUsage=serverAuth" -keyout "$tmp/relay.key" -out "$tmp/relay.crt"
  fi
  pin="$(openssl x509 -in "$tmp/relay.crt" -outform DER | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  python3 - "$id" "$pin" > "$tmp/enroll.json" <<'PYENV'
import json
import platform
import sys

try:
    distro = platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
except (AttributeError, OSError):
    distro = "Linux"
print(json.dumps({"id": sys.argv[1], "certificate": sys.argv[2], "hostname": platform.node()[:80], "environment": {
    "os": distro[:80], "release": platform.release()[:80], "arch": platform.machine()[:80],
}}))
PYENV
  # Redeem only after checking the download. Prefer IPv4 so zero-form nodes
  # automatically register the VPS public IPv4 on dual-stack hosts.
  response="$(printf 'Authorization: Bearer %s\n' "$code" | curl -4 -fsS --max-time 20 -X POST -H @- \
    -H "Content-Type: application/json" --data-binary "@$tmp/enroll.json" https://aixnn.com/v1/personal-relay/enroll)" \
    || response="$(printf 'Authorization: Bearer %s\n' "$code" | curl -fsS --max-time 20 -X POST -H @- \
    -H "Content-Type: application/json" --data-binary "@$tmp/enroll.json" https://aixnn.com/v1/personal-relay/enroll)" \
    || fail "expired or used code, regenerate it in General settings"
  read -r registration heartbeat port < <(printf '%s' "$response" | python3 -c 'import json,sys; v=json.load(sys.stdin); print(v["registration"],v["heartbeat"],v["port"])')
  [[ "$registration" =~ ^[A-Za-z0-9_-]{43}$ && "$heartbeat" =~ ^[A-Za-z0-9_-]{43}$ ]] || fail "invalid enrollment response"
  [[ "$port" =~ ^[1-9][0-9]{0,4}$ && "$port" -le 65535 ]] || fail "invalid relay port"
  if ((port < 1024)); then caps=CAP_NET_BIND_SERVICE; fi
  printf 'AIXNN_OPAQUE_RELAY_REGISTRATION_KEY=%s\n' "$registration" > "$tmp/relay.env"
  printf 'Authorization: Bearer %s\n' "$heartbeat" > "$tmp/heartbeat.header"
  cat >"$tmp/aixnn-personal-relay.service" <<UNIT
[Unit]
Description=AIXNN personal remote control relay (UDP and WSS $port)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
EnvironmentFile=/etc/aixnn-personal-relay/relay.env
LoadCredential=relay.key:/etc/aixnn-personal-relay/relay.key
LoadCredential=relay.crt:/etc/aixnn-personal-relay/relay.crt
LoadCredential=heartbeat.header:/etc/aixnn-personal-relay/heartbeat.header
Environment=AIXNN_RELAY_TLS_DIR=%d
Environment=AIXNN_ORCA_ROUTE=/run/aixnn-tun/orca.json
Environment=AIXNN_PERSONAL_REVOCATIONS_URL=https://aixnn.com/v1/personal-relay/orca-revocations
Environment=AIXNN_PERSONAL_HEARTBEAT_HEADER_FILE=%d/heartbeat.header
AmbientCapabilities=$caps
CapabilityBoundingSet=$caps
Environment=AIXNN_OPAQUE_RELAY_BIND=0.0.0.0:$port
Environment=AIXNN_OPAQUE_RELAY_WS_BIND=0.0.0.0:$port
ExecStart=/usr/local/bin/aixnn-personal-relay
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
UNIT
  cat >"$tmp/aixnn-personal-relay-check.service" <<'UNIT'
[Unit]
Description=Verify personal relay reachability
After=aixnn-personal-relay.service
[Service]
Type=oneshot
DynamicUser=yes
NoNewPrivileges=yes
StandardInput=file:/etc/aixnn-personal-relay/heartbeat.header
ExecStart=/usr/bin/curl -fsS --max-time 12 -X POST -H @- https://aixnn.com/v1/personal-relay/heartbeat
UNIT
  cat >"$tmp/aixnn-personal-relay.timer" <<'UNIT'
[Unit]
Description=Check AIXNN personal relay every 40 seconds
[Timer]
Unit=aixnn-personal-relay-check.service
OnActiveSec=3s
OnUnitActiveSec=40s
AccuracySec=1s
[Install]
WantedBy=timers.target
UNIT
  "${admin[@]}" install -d -m 0700 /etc/aixnn-personal-relay
  if [[ -f "$tmp/relay.key" ]]; then
    "${admin[@]}" install -m 0600 "$tmp/relay.crt" "$tmp/relay.key" /etc/aixnn-personal-relay/
  fi
  "${admin[@]}" install -m 0600 "$tmp/relay.env" "$tmp/heartbeat.header" /etc/aixnn-personal-relay/
  "${admin[@]}" install -D -m 0755 "$bin" /usr/local/bin/aixnn-personal-relay
  "${admin[@]}" install -m 0644 "$tmp"/aixnn-personal-relay* /etc/systemd/system/
  "${admin[@]}" systemctl daemon-reload
  "${admin[@]}" systemctl enable aixnn-personal-relay.service aixnn-personal-relay.timer
  "${admin[@]}" systemctl restart aixnn-personal-relay.service aixnn-personal-relay.timer
  printf 'Relay wss://%s:%s/v1/relay/ws installed. Allow inbound UDP and TCP %s and refresh General settings. Logs: journalctl -u aixnn-personal-relay -u aixnn-personal-relay-check\n' "$host" "$port" "$port"
}

install_executable() {
  local src="$1"
  local dst_dir="$2"
  local dst="$dst_dir/aixnn-cli"
  if mkdir -p "$dst_dir" 2>/dev/null && [[ -w "$dst_dir" ]]; then
    install -m 0755 "$src" "$dst"
  elif command -v sudo >/dev/null 2>&1; then
    sudo mkdir -p "$dst_dir"
    sudo install -m 0755 "$src" "$dst"
  else
    fail "cannot write to $dst_dir and sudo is unavailable; re-run with --install-dir \"\$HOME/.local/bin\""
  fi
}

INSTALL_TMP_DIR=""

cleanup_install_tmp() {
  if [[ -n "$INSTALL_TMP_DIR" && -d "$INSTALL_TMP_DIR" ]]; then
    rm -rf -- "$INSTALL_TMP_DIR"
  fi
}

main() {
  local src_bin=""
  local download_url=""
  local expected_sha256=""
  local from_source=0
  local repo_dir="."
  local install_dir=""
  local state_dir=""
  local do_login=1
  local force_login=0
  local server="${AIXNN_CONTROL_PLANE:-https://aixnn.com}"
  local auth_mode="auto"
  local no_browser=0
  local scope="cli:full"
  local install_ssh_cfg=1
  local issue_ssh_link=1
  local install_daemon=1
  local setup_systemd=0
  local personal_relay=""
  local tun="" orca_port="" provider="${AIXNN_VIRTUAL_LAN_PROVIDER:-legacy_wss}"
  local node_name=""
  local root_dir=""

  while (($# > 0)); do
    case "$1" in
      --bin) require_value "$@"; src_bin="$2"; shift 2 ;;
      --download-url) require_value "$@"; download_url="$2"; shift 2 ;;
      --sha256) require_value "$@"; expected_sha256="$2"; shift 2 ;;
      --from-source) from_source=1; shift ;;
      --repo-dir) require_value "$@"; repo_dir="$2"; shift 2 ;;
      --install-dir) require_value "$@"; install_dir="$2"; shift 2 ;;
      --state-dir) require_value "$@"; state_dir="$2"; shift 2 ;;
      --login) do_login=1; shift ;;
      --force-login) do_login=1; force_login=1; shift ;;
      --no-login) do_login=0; shift ;;
      --server) require_value "$@"; server="$2"; shift 2 ;;
      --auth-mode) require_value "$@"; auth_mode="$2"; shift 2 ;;
      --no-browser) no_browser=1; shift ;;
      --scope) require_value "$@"; scope="$2"; shift 2 ;;
      --install-ssh-config) install_ssh_cfg=1; shift ;;
      --no-ssh-config) install_ssh_cfg=0; shift ;;
      --no-ssh-link) issue_ssh_link=0; shift ;;
      --daemon) install_daemon=1; shift ;;
      --no-daemon) install_daemon=0; shift ;;
      --personal-relay) require_value "$@"; personal_relay="$2"; shift 2 ;;
      --tun) require_value "$@"; tun="$2"; shift 2 ;;
      --orca-port) require_value "$@"; orca_port="$2"; shift 2 ;;
      --setup-systemd) setup_systemd=1; shift ;;
      --name) require_value "$@"; node_name="$2"; shift 2 ;;
      --root-dir) require_value "$@"; root_dir="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) printf 'unknown option: %s\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
  done

  if [[ "$auth_mode" != "auto" && "$auth_mode" != "pkce" && "$auth_mode" != "device" ]]; then
    fail "--auth-mode must be auto, pkce, or device"
  fi
  if [[ -n "$expected_sha256" && ! "$expected_sha256" =~ ^[a-f0-9]{64}$ ]]; then
    fail "--sha256 must be 64 lowercase hex characters"
  fi

  if [[ -n "$orca_port" ]]; then
    [[ -n "$tun" && "$orca_port" =~ ^[1-9][0-9]{0,4}$ && "$orca_port" -le 65535 ]] || fail "--orca-port requires --tun and port 1-65535"
    command -v openssl >/dev/null || fail "Orca TLS requires OpenSSL 1.1.1+"
  fi
  if [[ -n "$tun" ]]; then
    [[ "$tun" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || fail "invalid --tun UUID"
    [[ "$provider" == cloudflare_turn || "$provider" == legacy_wss ]] || fail "invalid TUN provider"
    [[ "$(normalize_os)" == linux && -c /dev/net/tun && -x /sbin/ip && -d /run/systemd/system ]] || fail "TUN needs Linux systemd, /dev/net/tun and iproute2"
    command -v sudo >/dev/null || fail "TUN installation requires sudo"
    ((do_login && install_daemon && !setup_systemd)) || fail "--tun installs its own authenticated system service"
  fi
  local workspace_root=""
  if [[ -z "$install_dir" ]]; then
    if workspace_root="$(detect_workspace_root)"; then
      install_dir="${workspace_root}/bin"
      if [[ -z "$state_dir" ]]; then
        state_dir="${workspace_root}/state"
      fi
    elif [[ -d /usr/local/bin && -w /usr/local/bin ]]; then
      install_dir="/usr/local/bin"
    else
      install_dir="${HOME}/.local/bin"
    fi
  fi

  # Top-level EXIT trap needs a global variable because `local` variables inside main()
  # are torn down before EXIT triggers under `set -u`.
  trap cleanup_install_tmp EXIT
  INSTALL_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aixnn-cli-install.XXXXXX")"
  local tmp_dir="$INSTALL_TMP_DIR"

  if [[ -n "$personal_relay" ]]; then
    [[ -z "$tun" && -z "$orca_port" ]] || fail "install personal relay and virtual LAN separately"
    install_personal_relay "$personal_relay" "$tmp_dir"
    return
  fi
  local resolved_bin=""
  if [[ -n "$src_bin" ]]; then
    [[ -f "$src_bin" ]] || fail "binary not found: $src_bin"
    resolved_bin="$src_bin"
  elif ((from_source == 1)); then
    command -v cargo >/dev/null 2>&1 || fail "cargo is required for --from-source"
    [[ -f "$repo_dir/headless-node/Cargo.toml" ]] || fail "missing $repo_dir/headless-node/Cargo.toml"
    printf '==> Building aixnn-cli from source in %s...\n' "$repo_dir"
    cargo build --release --manifest-path "$repo_dir/headless-node/Cargo.toml" --features cli --bin aixnn-cli
    resolved_bin="$repo_dir/headless-node/target/release/aixnn-cli"
  elif [[ -n "$download_url" ]]; then
    [[ "$download_url" =~ ^https:// ]] || fail "--download-url must use https://"
    command -v curl >/dev/null 2>&1 || fail "curl is required to download aixnn-cli"
    resolved_bin="$tmp_dir/aixnn-cli"
    printf '==> Downloading aixnn-cli from %s...\n' "$download_url"
    curl -fsSL "$download_url" -o "$resolved_bin"
    if [[ -n "$expected_sha256" ]]; then
      verify_sha256 "$resolved_bin" "$expected_sha256"
    fi
  elif [[ -z "$tun" && -x "$repo_dir/headless-node/target/release/aixnn-cli" ]]; then
    resolved_bin="$repo_dir/headless-node/target/release/aixnn-cli"
  elif [[ -z "$tun" && -f "$repo_dir/headless-node/Cargo.toml" ]] && command -v cargo >/dev/null 2>&1; then
    printf '==> Building aixnn-cli from local source...\n'
    cargo build --release --manifest-path "$repo_dir/headless-node/Cargo.toml" --features cli --bin aixnn-cli
    resolved_bin="$repo_dir/headless-node/target/release/aixnn-cli"
  else
    local os_name arch_name default_url sha_line digest
    os_name="$(normalize_os)"
    arch_name="$(normalize_arch)"
    default_url="${server%/}/downloads/cli/aixnn-cli-${os_name}-${arch_name}"
    if command -v curl >/dev/null 2>&1 \
      && curl -fsSL "$default_url" -o "$tmp_dir/aixnn-cli" 2>/dev/null \
      && curl -fsSL "${default_url}.sha256" -o "$tmp_dir/aixnn-cli.sha256" 2>/dev/null; then
      # Fail closed if the companion .sha256 digest is missing, malformed, or does not match.
      sha_line="$(tr -d '\r\n' < "$tmp_dir/aixnn-cli.sha256")"
      digest="${sha_line%%[[:space:]]*}"
      [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || fail "invalid SHA-256 sidecar from ${default_url}.sha256"
      verify_sha256 "$tmp_dir/aixnn-cli" "$digest"
      resolved_bin="$tmp_dir/aixnn-cli"
    else
      fail "could not fetch verified binary from $default_url; supply --bin <path> or --from-source --repo-dir <path>"
    fi
  fi

  if [[ -n "$tun" ]]; then
    install_tun "$resolved_bin" "$tun" "$orca_port" "$server"
    return
  fi
  install_executable "$resolved_bin" "$install_dir"
  local target_bin="$install_dir/aixnn-cli"
  if [[ -n "$workspace_root" && -n "${HOME:-}" ]]; then
    # Keep ~/.local/bin/aixnn-cli linked to the persistent workspace binary so login PATH
    # works everywhere without duplicating stale binaries in ephemeral rootfs/home layers.
    if mkdir -p "${HOME}/.local/bin" 2>/dev/null && [[ -w "${HOME}/.local/bin" ]]; then
      if [[ "$target_bin" != "${HOME}/.local/bin/aixnn-cli" ]]; then
        ln -sf "$target_bin" "${HOME}/.local/bin/aixnn-cli"
      fi
    fi
  fi
  printf '==> Installed %s (%s)\n' "$target_bin" "$("$target_bin" --version 2>/dev/null || echo 'aixnn-cli')"

  if ((setup_systemd == 1)); then
    [[ "$(normalize_os)" == "linux" ]] || fail "--setup-systemd is only supported on Linux"
    command -v systemctl >/dev/null 2>&1 || fail "systemctl not found"
    local svc_state_dir="${state_dir:-/var/lib/aixnn-cli}"
    if ! id -u aixnn >/dev/null 2>&1; then
      sudo useradd -r -m -s /bin/bash aixnn
    fi
    sudo install -d -o aixnn -g aixnn -m 0700 "$svc_state_dir"
    sudo install -d -m 0755 /etc/aixnn
    {
      printf 'AIXNN_CONTROL_PLANE=%s\n' "$server"
      printf 'AIXNN_CLI_STATE_DIR=%s\n' "$svc_state_dir"
      if [[ -n "$root_dir" ]]; then
        printf 'AIXNN_CLI_ROOT_DIR=%s\n' "$root_dir"
      fi
      # 继承当前安装 shell 中的代理环境变量并补全大小写镜像，确保 systemd 服务在代理沙箱内可连出。
      # 使用显式 pair 映射以兼容 macOS 默认 Bash 3.2（不支持 ${var^^}）。
      local pair lower_k upper_k raw_l raw_u val
      for pair in http_proxy:HTTP_PROXY https_proxy:HTTPS_PROXY all_proxy:ALL_PROXY no_proxy:NO_PROXY; do
        lower_k="${pair%%:*}"
        upper_k="${pair#*:}"
        raw_l="${!lower_k:-}"
        raw_u="${!upper_k:-}"
        val="${raw_l:-$raw_u}"
        if [[ -n "$val" && "$val" != *$'\n'* && "$val" != *$'\r'* ]]; then
          printf '%s=%s\n' "$lower_k" "${raw_l:-$val}"
          printf '%s=%s\n' "$upper_k" "${raw_u:-$val}"
        fi
      done
    } | sudo tee /etc/aixnn/cli.env >/dev/null
    sudo chown root:aixnn /etc/aixnn/cli.env
    sudo chmod 0640 /etc/aixnn/cli.env

    local systemd_major="0" backoff_lines=""
    systemd_major="$(systemctl --version 2>/dev/null | awk 'NR==1 && $1=="systemd" {print $2+0}')"
    if [[ "${systemd_major:-0}" -ge 254 ]]; then
      backoff_lines=$'RestartSteps=5\nRestartMaxDelaySec=60s\n'
    fi

    local unit_tmp="$tmp_dir/aixnn-cli.service"
    cat > "$unit_tmp" <<UNIT
[Unit]
Description=AIXNN Headless CLI Server (SSH / WebSSH / File Directory)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=aixnn
Group=aixnn
UMask=0077
StateDirectory=aixnn-cli
StateDirectoryMode=0700
Environment=AIXNN_CLI_STATE_DIR=$svc_state_dir
EnvironmentFile=-/etc/aixnn/cli.env
ExecStart=$target_bin serve --state-dir $svc_state_dir --wait-for-login
Restart=always
RestartSec=3
${backoff_lines}KillSignal=SIGTERM
TimeoutStopSec=15
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
    sudo install -m 0644 "$unit_tmp" /etc/systemd/system/aixnn-cli.service
    if ((do_login == 1)); then
      if ((force_login == 0)) && has_valid_session "$target_bin" "$svc_state_dir" "$server" "aixnn"; then
        printf '==> Existing valid session detected for aixnn service (%s); skipping OAuth login (pass --force-login to re-authorize).\n' "$server"
      else
        printf '==> Authorizing aixnn service user via OAuth 2.0 Device Flow...\n'
        if [[ ! -t 0 ]]; then
          if has_controlling_tty; then
            sudo -u aixnn "$target_bin" --state-dir "$svc_state_dir" login \
              --server "$server" --mode device --no-browser --scope "$scope" </dev/tty
          else
            # 无控制终端（如 agent / 沙盒中 `curl | bash`）：关闭 stdin，避免打开 /dev/tty 触发 ENXIO。
            sudo -u aixnn "$target_bin" --state-dir "$svc_state_dir" login \
              --server "$server" --mode device --no-browser --scope "$scope" </dev/null
          fi
        else
          sudo -u aixnn "$target_bin" --state-dir "$svc_state_dir" login \
            --server "$server" --mode device --no-browser --scope "$scope"
        fi
      fi
    fi
    sudo systemctl daemon-reload
    sudo systemctl enable --now aixnn-cli
    printf '==> systemd service aixnn-cli enabled and started.\n'
  elif ((do_login == 1)); then
    if ((force_login == 0)) && has_valid_session "$target_bin" "$state_dir" "$server" ""; then
      printf '==> Existing valid session detected (%s); skipping OAuth login (pass --force-login to re-authorize).\n' "$server"
    else
      local login_cmd=("$target_bin")
      if [[ -n "$state_dir" ]]; then
        login_cmd+=(--state-dir "$state_dir")
      fi
      # `aixnn-cli login` defaults to dual-mode (PKCE browser callback + RFC 8628 Device Flow
      # listening simultaneously, non-fatal browser open), so pipe/SSH environments work cleanly
      # without needing forced --mode device or --no-browser flags.
      login_cmd+=(login --server "$server" --scope "$scope")
      if [[ "$auth_mode" != "auto" ]]; then
        login_cmd+=(--mode "$auth_mode")
      fi
      if ((no_browser == 1)); then
        login_cmd+=(--no-browser)
      fi
      printf '==> Authorizing CLI with OAuth 2.0 (%s)...\n' "$server"
      if [[ ! -t 0 ]]; then
        if has_controlling_tty; then
          "${login_cmd[@]}" </dev/tty
        else
          # 无控制终端（如 agent / 沙盒中 `curl | bash`）：关闭 stdin，避免打开 /dev/tty 触发 ENXIO。
          "${login_cmd[@]}" </dev/null
        fi
      else
        "${login_cmd[@]}"
      fi
    fi
  fi

  if ((install_ssh_cfg == 1)); then
    local ssh_cfg_cmd=("$target_bin")
    if [[ -n "$state_dir" ]]; then
      ssh_cfg_cmd+=(--state-dir "$state_dir")
    fi
    ssh_cfg_cmd+=(ssh-config install)
    "${ssh_cfg_cmd[@]}"
  fi

  if ((setup_systemd == 0 && install_daemon == 1)); then
    # Auto-detect host/sandbox daemon manager (launchd / systemd / background guardian)
    # and start the resident daemon immediately (waits cleanly if --no-login was used).
    local daemon_cmd=("$target_bin")
    if [[ -n "$state_dir" ]]; then
      daemon_cmd+=(--state-dir "$state_dir")
    fi
    daemon_cmd+=(daemon install)
    [[ -n "$node_name" ]] && daemon_cmd+=(--name "$node_name")
    [[ -n "$root_dir" ]] && daemon_cmd+=(--root-dir "$root_dir")
    "${daemon_cmd[@]}"
  fi

  printf '\nAIXNN CLI is ready:\n'
  printf '  Binary:    %s\n' "$target_bin"
  if [[ -n "$workspace_root" ]]; then
    printf '  Workspace: %s (persisted across sandbox refreshes)\n' "$workspace_root"
  fi
  printf '  Login:     %s login\n' "$target_bin"
  printf '  Status:    %q ' "$target_bin"
  if [[ -n "$state_dir" ]]; then printf -- '--state-dir %q ' "$state_dir"; fi
  printf 'status\n'
  printf '  Dashboard: %s/dashboard/\n' "${server%/}"
  if ((do_login && issue_ssh_link && (install_daemon || setup_systemd))); then
    local link_cmd=("$target_bin")
    if ((setup_systemd)); then
      link_cmd=(sudo -u aixnn "$target_bin" --state-dir "$svc_state_dir")
    elif [[ -n "$state_dir" ]]; then
      link_cmd+=(--state-dir "$state_dir")
    fi
    # Only this foreground installer requests a secret, never the background service.
    if ! "${link_cmd[@]}" ssh-link --wait; then
      printf 'MagicDNS SSH link unavailable. Installation completed without a link.\n' >&2
    fi
  fi
}

main "$@"
