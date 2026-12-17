#!/usr/bin/env bash
# =============================================================================
# v6node — Headless VPS Node 1-Liner Installer (https://github.com/v6nodego/v6node)
# Usage:
#   IPv6 Node:
#     curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://api.domain.com ENROLL_TOKEN=<tok> bash
#   VPN Geo-IPv4 Node (độc lập, hỗ trợ cả VPS chỉ có IPv4):
#     curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo VPN_ONLY=1 HUB_URL=https://api.domain.com VPN_ENROLL_TOKEN=<tok> bash
#   Cả IPv6 + VPN (2 systemd service tách biệt trên cùng VPS):
#     curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo WITH_VPN=1 HUB_URL=https://api.domain.com ENROLL_TOKEN=<v6tok> VPN_ENROLL_TOKEN=<vpntok> bash
#   Relay Node (VPS công cộng hỗ trợ trung chuyển P2P QUIC/TCP tới NAT Exit Node, port >= 1024):
#     curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo RELAY_ONLY=1 HUB_URL=https://api.domain.com RELAY_ENROLL_TOKEN=<tok> RELAY_PORT_START=50000 RELAY_MAX_PROXIES=1000 RELAY_TUNNEL_PORT=8443 bash
#   Linux NAT Exit Node (máy Linux sau router NAT không mở port):
#     curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo EXIT_ONLY=1 HUB_URL=https://api.domain.com EXIT_ENROLL_TOKEN=<tok> bash
# =============================================================================
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-v6nodego/v6node}"
VERSION="${VERSION:-latest}"
BIN_LOCAL="${V6NODE_BIN_LOCAL:-}"
BIN_URL="${V6NODE_BIN_URL:-}"
BIN_SHA256="${V6NODE_BIN_SHA256:-}"
HUB_URL="${HUB_URL:-}"
ENROLL_TOKEN="${ENROLL_TOKEN:-}"
RESTORE_FROM_HUB="${RESTORE_FROM_HUB:-}"
RESTORE_TOKEN="${RESTORE_TOKEN:-}"
PORT_START="${PORT_START:-}"
MAX_PROXIES="${MAX_PROXIES:-}"
DRIVER="${DRIVER:-}"
IFACE="${IFACE:-}"
SUBNET="${SUBNET:-}"
ZERO_COPY="${ZERO_COPY:-false}"
NON_INTERACTIVE="${NON_INTERACTIVE:-false}"
FORCE_REENROLL="${FORCE_REENROLL:-0}"
UPGRADE_MODE=false

# VPN Geo-IPv4 service options (v6node-vpn.service, isolated user & 0 capabilities)
WITH_VPN="${WITH_VPN:-0}"
VPN_ONLY="${VPN_ONLY:-0}"
VPN_ENROLL_TOKEN="${VPN_ENROLL_TOKEN:-}"
VPN_PORT_START="${VPN_PORT_START:-}"
VPN_MAX_PROXIES="${VPN_MAX_PROXIES:-}"
VPN_MEMORY_MAX="${VPN_MEMORY_MAX:-}"
SINGBOX_VERSION="1.14.2"
SINGBOX_SHA256_AMD64="a684484d7477d1437282ee411f4d131d0340aaad60a7868841ebd5d87dd8a0c6"
SINGBOX_SHA256_ARM64="b43a1fb1bda131c6653576741ce527eb2bdeab7c9308ca90ee8b972abb7e4a7f"

# Relay Node options (v6node-relay.service, 0 capabilities, port_start >= 1024)
WITH_RELAY="${WITH_RELAY:-0}"
RELAY_ONLY="${RELAY_ONLY:-0}"
RELAY_ENROLL_TOKEN="${RELAY_ENROLL_TOKEN:-}"
RELAY_PORT_START="${RELAY_PORT_START:-}"
RELAY_MAX_PROXIES="${RELAY_MAX_PROXIES:-}"
RELAY_TUNNEL_PORT="${RELAY_TUNNEL_PORT:-8443}"
RELAY_PUBLIC_ADDR="${RELAY_PUBLIC_ADDR:-}"

# Linux NAT Exit Node options (v6node-exit.service, 0 inbound ports)
EXIT_ONLY="${EXIT_ONLY:-0}"
EXIT_ENROLL_TOKEN="${EXIT_ENROLL_TOKEN:-}"
EXIT_TRANSPORT="${EXIT_TRANSPORT:-auto}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=true; shift ;;
    --upgrade) UPGRADE_MODE=true; NON_INTERACTIVE=true; shift ;;
    --with-vpn) WITH_VPN=1; shift ;;
    --vpn-only) VPN_ONLY=1; shift ;;
    --with-relay) WITH_RELAY=1; shift ;;
    --relay-only) RELAY_ONLY=1; shift ;;
    --exit-only) EXIT_ONLY=1; shift ;;
    --repo) GITHUB_REPO="${2:-$GITHUB_REPO}"; shift 2 ;;
    --version) VERSION="${2:-latest}"; shift 2 ;;
    --bin) BIN_LOCAL="${2:-}"; shift 2 ;;
    --bin-url) BIN_URL="${2:-}"; shift 2 ;;
    --bin-sha256) BIN_SHA256="${2:-}"; shift 2 ;;
    --hub-url) HUB_URL="${2:-}"; shift 2 ;;
    --enroll-token) ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --vpn-enroll-token) VPN_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --relay-enroll-token) RELAY_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --exit-enroll-token) EXIT_ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --restore-from-hub) RESTORE_FROM_HUB="${2:-}"; shift 2 ;;
    --restore-token) RESTORE_TOKEN="${2:-}"; shift 2 ;;
    --port-start) PORT_START="${2:-60000}"; shift 2 ;;
    --max-proxies) MAX_PROXIES="${2:-1000}"; shift 2 ;;
    --vpn-port-start) VPN_PORT_START="${2:-61000}"; shift 2 ;;
    --vpn-max-proxies) VPN_MAX_PROXIES="${2:-30}"; shift 2 ;;
    --relay-port-start) RELAY_PORT_START="${2:-50000}"; shift 2 ;;
    --relay-max-proxies) RELAY_MAX_PROXIES="${2:-1000}"; shift 2 ;;
    --relay-tunnel-port) RELAY_TUNNEL_PORT="${2:-8443}"; shift 2 ;;
    --relay-public-addr) RELAY_PUBLIC_ADDR="${2:-}"; shift 2 ;;
    --exit-transport) EXIT_TRANSPORT="${2:-auto}"; shift 2 ;;
    --driver) DRIVER="${2:-auto}"; shift 2 ;;
    --iface) IFACE="${2:-}"; shift 2 ;;
    --subnet) SUBNET="${2:-}"; shift 2 ;;
    --zero-copy) ZERO_COPY=true; shift ;;
    --force-reenroll) FORCE_REENROLL=1; shift ;;
    -h|--help)
      echo "IPv6 Node  : curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://api.domain.com ENROLL_TOKEN=<tok> bash"
      echo "VPN Node   : curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo VPN_ONLY=1 HUB_URL=https://api.domain.com VPN_ENROLL_TOKEN=<tok> bash"
      echo "Relay Node : curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo RELAY_ONLY=1 HUB_URL=https://api.domain.com RELAY_ENROLL_TOKEN=<tok> bash"
      echo "NAT Exit   : curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo EXIT_ONLY=1 HUB_URL=https://api.domain.com EXIT_ENROLL_TOKEN=<tok> bash"
      exit 0
      ;;
    *) echo "❌ Tham số không hợp lệ: $1" >&2; exit 1 ;;
  esac
done

[[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "❌ Vui lòng chạy bằng quyền root (sudo)." >&2; exit 1; }

INSTALL_IPV6=true
INSTALL_VPN=false
INSTALL_RELAY=false
INSTALL_EXIT=false
if [[ "$VPN_ONLY" == "1" || "$VPN_ONLY" == "true" ]]; then
  INSTALL_IPV6=false
  INSTALL_VPN=true
elif [[ "$WITH_VPN" == "1" || "$WITH_VPN" == "true" ]]; then
  INSTALL_VPN=true
fi
if [[ "$RELAY_ONLY" == "1" || "$RELAY_ONLY" == "true" ]]; then
  INSTALL_IPV6=false
  INSTALL_RELAY=true
elif [[ "$WITH_RELAY" == "1" || "$WITH_RELAY" == "true" ]]; then
  INSTALL_RELAY=true
fi
if [[ "$EXIT_ONLY" == "1" || "$EXIT_ONLY" == "true" ]]; then
  INSTALL_IPV6=false
  INSTALL_VPN=false
  INSTALL_RELAY=false
  INSTALL_EXIT=true
fi

# Tự động bật non-interactive nếu chạy từ 1-liner có sẵn token
if [[ -n "$ENROLL_TOKEN" || -n "$VPN_ENROLL_TOKEN" || -n "$RELAY_ENROLL_TOKEN" || -n "$EXIT_ENROLL_TOKEN" || -n "$RESTORE_TOKEN" ]]; then
  NON_INTERACTIVE=true
fi

case "$(uname -m)" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "❌ Kiến trúc chưa hỗ trợ: $(uname -m)" >&2; exit 1 ;;
esac

# Validate parameters interpolated into systemd units / CLI flags
if [[ -n "$HUB_URL" ]]; then
  if [[ ! "$HUB_URL" =~ ^https?://[][A-Za-z0-9._:@-]+(/[A-Za-z0-9._~:/?#@!%+=-]*)?$ ]]; then
    echo "❌ HUB_URL không hợp lệ hoặc chứa ký tự bị cấm: ${HUB_URL}" >&2
    exit 1
  fi
  if [[ "$HUB_URL" == http://* && "${ALLOW_INSECURE_HUB:-0}" != "1" ]]; then
    if [[ ! "$HUB_URL" =~ ^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/|$) ]]; then
      echo "❌ HUB_URL dùng HTTP không mã hóa bị từ chối (chỉ cho phép localhost hoặc bật ALLOW_INSECURE_HUB=1): ${HUB_URL}" >&2
      exit 1
    fi
  fi
fi
if [[ -n "$IFACE" && ! "$IFACE" =~ ^[A-Za-z0-9._:@-]{1,32}$ ]]; then
  echo "❌ IFACE không hợp lệ: ${IFACE}" >&2
  exit 1
fi
if [[ -n "$SUBNET" && ! "$SUBNET" =~ ^[0-9a-fA-F:]+/[0-9]{1,3}$ ]]; then
  echo "❌ SUBNET không hợp lệ: ${SUBNET}" >&2
  exit 1
fi
if [[ -n "$DRIVER" && ! "$DRIVER" =~ ^(auto|routed|onlink|mock)$ ]]; then
  echo "❌ DRIVER không hợp lệ (chỉ hỗ trợ auto|routed|onlink|mock): ${DRIVER}" >&2
  exit 1
fi
if [[ -n "$VPN_MEMORY_MAX" && ! "$VPN_MEMORY_MAX" =~ ^[0-9]+[KMG]?$ ]]; then
  echo "❌ VPN_MEMORY_MAX không hợp lệ (vd: 1024M, 2G): ${VPN_MEMORY_MAX}" >&2
  exit 1
fi
if [[ -n "$RELAY_PUBLIC_ADDR" && ! "$RELAY_PUBLIC_ADDR" =~ ^[][A-Za-z0-9._:-]+:[0-9]{1,5}$ ]]; then
  echo "❌ RELAY_PUBLIC_ADDR không hợp lệ (định dạng host:port, vd: 103.1.2.3:8443): ${RELAY_PUBLIC_ADDR}" >&2
  exit 1
fi
if [[ -n "$EXIT_TRANSPORT" && ! "$EXIT_TRANSPORT" =~ ^(auto|quic|tcp)$ ]]; then
  echo "❌ EXIT_TRANSPORT không hợp lệ (chỉ hỗ trợ auto|quic|tcp): ${EXIT_TRANSPORT}" >&2
  exit 1
fi
for _num_var in PORT_START MAX_PROXIES VPN_PORT_START VPN_MAX_PROXIES RELAY_PORT_START RELAY_MAX_PROXIES RELAY_TUNNEL_PORT; do
  _num_val="${!_num_var}"
  if [[ -n "$_num_val" && ! "$_num_val" =~ ^[0-9]+$ ]]; then
    echo "❌ ${_num_var} phải là số nguyên dương: ${_num_val}" >&2
    exit 1
  fi
done

echo "======================================================================"
echo "  v6node — Headless VPS Node Installer (${GITHUB_REPO} @ ${VERSION})"
echo "  Modes: IPv6=${INSTALL_IPV6} | VPN=${INSTALL_VPN} | Relay=${INSTALL_RELAY} | Exit=${INSTALL_EXIT} | Arch=${GOARCH}"
echo "======================================================================"

# Helper: check if an agent socket is already enrolled AND actively connected to Hub.
# Helper: wait for a systemd service to create its Unix control socket,
# aborting early if the service fails and dumping recent journalctl diagnostics.
wait_for_service_socket() {
  local svc="$1"
  local sock="$2"
  local timeout_sec="${3:-20}"
  local max_ticks=$(( timeout_sec * 5 ))
  local i=0

  while (( i < max_ticks )); do
    if [[ -S "$sock" ]]; then
      return 0
    fi
    if (( i >= 5 && i % 5 == 0 )); then
      local active_state sub_state result
      active_state=$(systemctl show -p ActiveState --value "$svc" 2>/dev/null || true)
      sub_state=$(systemctl show -p SubState --value "$svc" 2>/dev/null || true)
      result=$(systemctl show -p Result --value "$svc" 2>/dev/null || true)
      if [[ "$active_state" == "failed" || "$sub_state" == "failed" || "$sub_state" == "auto-restart" ]]; then
        echo "" >&2
        echo "❌ Dịch vụ ${svc} khởi động thất bại (state=${active_state}/${sub_state}, result=${result})!" >&2
        break
      fi
    fi
    sleep 0.2
    i=$(( i + 1 ))
  done

  if [[ -S "$sock" ]]; then
    return 0
  fi

  echo "" >&2
  echo "❌ Không thấy socket điều khiển ${sock} sau ${timeout_sec}s — kiểm tra nhật ký ${svc}:" >&2
  echo "----------------------------------------------------------------------" >&2
  journalctl -u "$svc" -n 25 --no-pager >&2 || systemctl status "$svc" --no-pager -l >&2 || true
  echo "----------------------------------------------------------------------" >&2
  if journalctl -u "$svc" -n 25 --no-pager 2>/dev/null | grep -q "226/NAMESPACE"; then
    echo "💡 Gợi ý: VPS/Container LXC chưa bật nesting cho systemd sandboxing — bật nesting hoặc gỡ các dòng Protect*/Private* trong /etc/systemd/system/${svc}." >&2
  fi
  echo "💡 Xem thêm: journalctl -u ${svc} -n 50 --no-pager" >&2
  return 1
}

# If the node was deleted/revoked on Hub (hub_connected=false) or FORCE_REENROLL=1, re-enroll with the new token!
maybe_enroll_node() {
  local sock="$1"
  local label="$2"
  local hub_url="$3"
  local token="$4"
  local st_json=""
  local is_enrolled=false
  local is_connected=false

  st_json=$(V6NODE_SOCKET="$sock" v6node status --json 2>/dev/null || true)
  if echo "$st_json" | grep -q '"enrolled":true'; then
    is_enrolled=true
    # Wait up to 3s after service restart to see if the existing identity actually connects to Hub
    for _ in $(seq 1 15); do
      st_json=$(V6NODE_SOCKET="$sock" v6node status --json 2>/dev/null || true)
      if echo "$st_json" | grep -q '"hub_connected":true'; then
        is_connected=true
        break
      fi
      sleep 0.2
    done
  fi

  if [[ "$is_enrolled" == true && "$is_connected" == true && "$FORCE_REENROLL" != "1" && "$FORCE_REENROLL" != "true" ]]; then
    echo "ℹ️  ${label} đang kết nối Hub bình thường — giữ nguyên danh tính (nếu muốn đổi danh tính mới, chạy thêm FORCE_REENROLL=1)."
    return 0
  fi

  if [[ "$is_enrolled" == true ]]; then
    echo "♻️  ${label} chưa kết nối được Hub bằng danh tính cũ (có thể đã bị xóa/thu hồi trên Hub) — đang ghi danh lại bằng token mới..."
  else
    echo "🔗 Đang ghi danh ${label} vào Central Hub (${hub_url})..."
  fi
  V6NODE_SOCKET="$sock" v6node enroll --hub-url "$hub_url" --token "$token"
}

# Helper: merge port range into net.ipv4.ip_local_reserved_ports
merge_reserved_ports() {
  local conf_file="$1"
  local ps="$2"
  local pe="$3"
  local current_reserved
  current_reserved=$(cat /proc/sys/net/ipv4/ip_local_reserved_ports 2>/dev/null || true)
  local merged
  merged=$(python3 - "$current_reserved" "$ps" "$pe" <<'PY'
import sys
raw, s_new, e_new = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ivs = []
for tok in raw.split(","):
    tok = tok.strip()
    if not tok:
        continue
    if "-" in tok:
        a, b = tok.split("-", 1)
        if a.isdigit() and b.isdigit():
            ivs.append((int(a), int(b)))
    elif tok.isdigit():
        p = int(tok)
        ivs.append((p, p))
ivs.append((s_new, e_new))
ivs.sort()
merged = [ivs[0]]
for a, b in ivs[1:]:
    la, lb = merged[-1]
    if a <= lb + 1:
        merged[-1] = (la, max(lb, b))
    else:
        merged.append((a, b))
print(",".join(f"{a}" if a == b else f"{a}-{b}" for a, b in merged))
PY
  )
  cat > "$conf_file" <<EOF
# Managed by v6node — reserve proxy listening ports from Linux ephemeral range
net.ipv4.ip_local_reserved_ports = ${merged}
net.core.somaxconn = 4096
EOF
  sysctl -p "$conf_file" >/dev/null 2>&1 || true
}

# 1. Download or install v6node binary atomically via mv -f (zero ETXTBSY even when v6node.service is running!)
if [[ ! "$GITHUB_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "❌ GITHUB_REPO không hợp lệ: ${GITHUB_REPO}" >&2
  exit 1
fi
if [[ ! "$VERSION" =~ ^(latest|[A-Za-z0-9._-]+)$ ]]; then
  echo "❌ VERSION không hợp lệ: ${VERSION}" >&2
  exit 1
fi

TARGET_BIN="/usr/local/bin/v6node"
ASSET_NAME="v6node-linux-${GOARCH}"
if [[ -n "$BIN_LOCAL" ]]; then
  if [[ ! -f "$BIN_LOCAL" ]]; then
    echo "❌ Không tìm thấy file binary local (--bin): ${BIN_LOCAL}" >&2
    exit 1
  fi
  if [[ -n "$BIN_SHA256" ]]; then
    if [[ ! "$BIN_SHA256" =~ ^[0-9a-fA-F]{64}$ ]]; then
      echo "❌ BIN_SHA256 không hợp lệ (cần 64 ký tự hex)." >&2
      exit 1
    fi
    echo "${BIN_SHA256}  ${BIN_LOCAL}" | sha256sum -c -
  fi
  cp "$BIN_LOCAL" "${TARGET_BIN}.tmp"
else
  if [[ -z "$BIN_URL" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      BASE_URL="https://github.com/${GITHUB_REPO}/releases/latest/download"
    else
      BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}"
    fi
    BIN_URL="${BASE_URL}/${ASSET_NAME}"
    SUMS_URL="${BASE_URL}/SHA256SUMS.txt"
  else
    if [[ "$BIN_URL" != https://* ]]; then
      echo "❌ BIN_URL bắt buộc dùng HTTPS để chống MITM: ${BIN_URL}" >&2
      exit 1
    fi
    SUMS_URL="${BIN_URL%/*}/SHA256SUMS.txt"
  fi
  DL_TMP=$(mktemp -d)
  echo "📥 Đang tải v6node (${GOARCH}) từ ${BIN_URL}..."
  curl -fsSL --proto '=https' --tlsv1.2 "$BIN_URL" -o "${DL_TMP}/${ASSET_NAME}"
  EXPECTED_SHA=""
  if [[ -n "$BIN_SHA256" ]]; then
    EXPECTED_SHA="$BIN_SHA256"
  else
    echo "🔐 Đang tải & kiểm tra chữ ký SHA-256 từ ${SUMS_URL}..."
    curl -fsSL --proto '=https' --tlsv1.2 "$SUMS_URL" -o "${DL_TMP}/SHA256SUMS.txt"
    EXPECTED_SHA=$(awk -v f="$ASSET_NAME" '$2 == f || $2 == "*"f {print $1; exit}' "${DL_TMP}/SHA256SUMS.txt")
  fi
  if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-fA-F]{64}$ ]]; then
    rm -rf "$DL_TMP"
    echo "❌ Không tìm thấy SHA-256 hợp lệ cho ${ASSET_NAME} trong SHA256SUMS.txt — hủy cài đặt!" >&2
    exit 1
  fi
  if ! echo "${EXPECTED_SHA}  ${DL_TMP}/${ASSET_NAME}" | sha256sum -c -; then
    rm -rf "$DL_TMP"
    echo "❌ Kiểm tra SHA-256 cho ${ASSET_NAME} thất bại — hủy cài đặt!" >&2
    exit 1
  fi
  cp "${DL_TMP}/${ASSET_NAME}" "${TARGET_BIN}.tmp"
  rm -rf "$DL_TMP"
fi
chmod 0755 "${TARGET_BIN}.tmp"
chown root:root "${TARGET_BIN}.tmp"
mv -f "${TARGET_BIN}.tmp" "$TARGET_BIN"
echo "✅ Đã cài & verify SHA-256 binary (atomic swap): $TARGET_BIN"

if [[ "$INSTALL_IPV6" == false && "$INSTALL_VPN" == true ]] && systemctl is-active --quiet v6node.service 2>/dev/null; then
  echo "ℹ️  Phát hiện v6node.service (IPv6) đang chạy trên VPS này — giữ nguyên toàn bộ proxy IPv6, chỉ cài thêm v6node-vpn.service độc lập!"
fi

# -----------------------------------------------------------------------------
# PART A: IPv6 Node Service (v6node.service, user v6node, CAP_NET_ADMIN)
# -----------------------------------------------------------------------------
if [[ "$INSTALL_IPV6" == true ]]; then
  # Giữ nguyên cấu hình cũ nếu đang nâng cấp
  if command -v v6node >/dev/null 2>&1 && [[ -S /run/v6node/agent.sock ]]; then
    EXISTING_JSON=$(v6node status --json 2>/dev/null || true)
    if [[ -n "$EXISTING_JSON" ]]; then
      read -r EX_PS EX_MP EX_DRV < <(python3 - "$EXISTING_JSON" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("port_start", ""), d.get("max_proxies", ""), d.get("driver", ""))
except Exception:
    print("", "", "")
PY
      )
      [[ -z "$PORT_START" && -n "$EX_PS" ]] && PORT_START="$EX_PS"
      [[ -z "$MAX_PROXIES" && -n "$EX_MP" ]] && MAX_PROXIES="$EX_MP"
      [[ -z "$DRIVER" && -n "$EX_DRV" && "$EX_DRV" != "mock" ]] && DRIVER="$EX_DRV"
      if [[ "$UPGRADE_MODE" == true ]]; then
        echo "🔄 Chế độ nâng cấp IPv6: giữ nguyên PORT_START=${PORT_START}, MAX_PROXIES=${MAX_PROXIES}, DRIVER=${DRIVER}"
      fi
    fi
  fi

  PORT_START="${PORT_START:-60000}"
  MAX_PROXIES="${MAX_PROXIES:-1000}"
  DRIVER="${DRIVER:-auto}"

  if (( PORT_START < 1024 || MAX_PROXIES < 1 || PORT_START + MAX_PROXIES - 1 > 65535 )); then
    echo "❌ Dải port IPv6 không hợp lệ: PORT_START=${PORT_START}, MAX_PROXIES=${MAX_PROXIES} (vượt 65535)." >&2
    exit 1
  fi
  PORT_END=$((PORT_START + MAX_PROXIES - 1))

  if command -v ss >/dev/null 2>&1 && ! systemctl is-active --quiet v6node.service 2>/dev/null; then
    OCCUPIED=$(ss -tlnH | awk '{print $4}' | awk -F: '{print $NF}' | awk -v s="$PORT_START" -v e="$PORT_END" '$1>=s && $1<=e {print $1}' | sort -nu | head -n 5 || true)
    if [[ -n "$OCCUPIED" ]]; then
      echo "⚠️  Port đang có tiến trình lắng nghe trong dải ${PORT_START}-${PORT_END}: $(tr '\n' ' ' <<< "$OCCUPIED")"
      echo "   Nếu đang dùng 3proxy cũ, chạy 'sudo v6node import-3proxy' sau khi cài."
    fi
  fi

  id -u v6node >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node
  mkdir -p /var/lib/v6node /etc/v6node /run/v6node
  chown -R v6node:v6node /var/lib/v6node /run/v6node
  chmod 700 /var/lib/v6node

  merge_reserved_ports /etc/sysctl.d/90-v6node.conf "$PORT_START" "$PORT_END"

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${PORT_START}:${PORT_END}/tcp" comment "v6node ipv6 proxies" >/dev/null 2>&1 || true
  fi

  EXTRA_FLAGS=""
  [[ -n "$IFACE" ]] && EXTRA_FLAGS="${EXTRA_FLAGS} -iface ${IFACE}"
  [[ -n "$SUBNET" ]] && EXTRA_FLAGS="${EXTRA_FLAGS} -subnet ${SUBNET}"
  [[ -n "$HUB_URL" ]] && EXTRA_FLAGS="${EXTRA_FLAGS} -hub-url ${HUB_URL}"
  [[ "$ZERO_COPY" == true ]] && EXTRA_FLAGS="${EXTRA_FLAGS} -zero-copy"

  cat > /etc/systemd/system/v6node.service <<EOF
[Unit]
Description=v6node Headless IPv6 Proxy Daemon
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=v6node
Group=v6node
RuntimeDirectory=v6node
RuntimeDirectoryMode=0750
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
ExecStartPre=+-/sbin/sysctl -p /etc/sysctl.d/90-v6node.conf
ExecStart=/usr/local/bin/v6node agent \\
  -data-dir /var/lib/v6node \\
  -socket /run/v6node/agent.sock \\
  -driver ${DRIVER} \\
  -port-start ${PORT_START} \\
  -max-proxies ${MAX_PROXIES} ${EXTRA_FLAGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/v6node /run/v6node

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now v6node.service
  systemctl restart v6node.service

  wait_for_service_socket v6node.service /run/v6node/agent.sock 20

  V6_BOOT_JSON=$(v6node status --json 2>/dev/null || true)
  if echo "$V6_BOOT_JSON" | grep -q '"driver":"ipv4-only"'; then
    echo "ℹ️  VPS hiện chưa có IPv6 khả dụng — v6node đang chạy tạm chế độ IPv4-only và tự động quét/nâng cấp sang IPv6 mỗi 30 giây."
  fi

  if [[ -n "$RESTORE_FROM_HUB" && -n "$RESTORE_TOKEN" && -n "$HUB_URL" ]]; then
    echo "♻️  Đang khôi phục Node ${RESTORE_FROM_HUB} từ Hub..."
    v6node restore --hub-url "$HUB_URL" --node-id "$RESTORE_FROM_HUB" --restore-token "$RESTORE_TOKEN"
  elif [[ -n "$ENROLL_TOKEN" && -n "$HUB_URL" ]]; then
    maybe_enroll_node /run/v6node/agent.sock "IPv6 Node" "$HUB_URL" "$ENROLL_TOKEN"
  fi

  if [[ "$NON_INTERACTIVE" != true && -r /dev/tty ]]; then
    CREATE_NOW="N"
    read -rp "Tạo ngay 5 proxy IPv6 thử nghiệm trên node này? (y/N) [N]: " CREATE_NOW </dev/tty || true
    if [[ "$CREATE_NOW" == "y" || "$CREATE_NOW" == "Y" ]]; then
      v6node bulk --count 5 --proto mixed
    fi
  fi
fi

# -----------------------------------------------------------------------------
# PART B: Independent VPN Geo-IPv4 Service (v6node-vpn.service, 0 capabilities)
# -----------------------------------------------------------------------------
if [[ "$INSTALL_VPN" == true ]]; then
  if command -v v6node >/dev/null 2>&1 && [[ -S /run/v6node-vpn/agent.sock ]]; then
    EX_VPN_JSON=$(V6NODE_SOCKET=/run/v6node-vpn/agent.sock v6node status --json 2>/dev/null || true)
    if [[ -n "$EX_VPN_JSON" ]]; then
      read -r EX_VPS EX_VMP < <(python3 - "$EX_VPN_JSON" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("port_start", ""), d.get("max_proxies", ""))
except Exception:
    print("", "")
PY
      )
      [[ -z "$VPN_PORT_START" && -n "$EX_VPS" ]] && VPN_PORT_START="$EX_VPS"
      [[ -z "$VPN_MAX_PROXIES" && -n "$EX_VMP" ]] && VPN_MAX_PROXIES="$EX_VMP"
    fi
  fi

  VPN_PORT_START="${VPN_PORT_START:-61000}"
  VPN_MAX_PROXIES="${VPN_MAX_PROXIES:-30}"
  if (( VPN_PORT_START < 1024 || VPN_MAX_PROXIES < 1 || VPN_PORT_START + VPN_MAX_PROXIES - 1 > 65535 )); then
    echo "❌ Dải port VPN không hợp lệ: VPN_PORT_START=${VPN_PORT_START}, VPN_MAX_PROXIES=${VPN_MAX_PROXIES}." >&2
    exit 1
  fi
  VPN_PORT_END=$((VPN_PORT_START + VPN_MAX_PROXIES - 1))

  # Guard against port-range collision with an existing IPv6 v6node.service on the same VPS
  if command -v v6node >/dev/null 2>&1 && [[ -S /run/v6node/agent.sock ]]; then
    EX_V6_JSON=$(v6node status --json 2>/dev/null || true)
    if [[ -n "$EX_V6_JSON" ]]; then
      read -r V6_PS V6_MP < <(python3 - "$EX_V6_JSON" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("port_start", ""), d.get("max_proxies", ""))
except Exception:
    print("", "")
PY
      )
      if [[ -n "$V6_PS" && -n "$V6_MP" ]]; then
        V6_PE=$((V6_PS + V6_MP - 1))
        if (( VPN_PORT_START <= V6_PE && VPN_PORT_END >= V6_PS )); then
          SUGGEST_PORT=$((V6_PE + 1))
          if (( SUGGEST_PORT + VPN_MAX_PROXIES - 1 > 65535 )); then
            SUGGEST_PORT=$((V6_PS - VPN_MAX_PROXIES))
            (( SUGGEST_PORT < 1024 )) && SUGGEST_PORT=50000
          fi
          if [[ -n "$VPN_ENROLL_TOKEN" ]]; then
            echo "❌ Xung đột dải port với IPv6 Node trên cùng VPS!" >&2
            echo "   • IPv6 Node (v6node.service) đang dùng : ${V6_PS}..${V6_PE}" >&2
            echo "   • VPN Node (v6node-vpn) đang chọn     : ${VPN_PORT_START}..${VPN_PORT_END}" >&2
            echo "👉 Hãy tạo Enroll Token VPN mới trên Hub với Port bắt đầu = ${SUGGEST_PORT} (không trùng ${V6_PS}..${V6_PE}) rồi chạy lại lệnh mới." >&2
            exit 1
          else
            echo "⚠️  VPN port ${VPN_PORT_START}..${VPN_PORT_END} trùng IPv6 Node (${V6_PS}..${V6_PE}) — tự động chuyển VPN sang ${SUGGEST_PORT}..$((SUGGEST_PORT + VPN_MAX_PROXIES - 1))."
            VPN_PORT_START="$SUGGEST_PORT"
            VPN_PORT_END=$((VPN_PORT_START + VPN_MAX_PROXIES - 1))
          fi
        fi
      fi
    fi
  fi

  # Download & SHA-256 verify official unmodified sing-box 1.14.2 binary (M5/H2)
  SB_BIN="/usr/local/bin/sing-box"
  NEED_SB=true
  if [[ -x "$SB_BIN" ]] && "$SB_BIN" version 2>/dev/null | grep -q "sing-box version ${SINGBOX_VERSION}"; then
    echo "✅ sing-box ${SINGBOX_VERSION} đã có sẵn tại ${SB_BIN}"
    NEED_SB=false
  fi
  if [[ "$NEED_SB" == true ]]; then
    SB_ASSET="sing-box-${SINGBOX_VERSION}-linux-${GOARCH}.tar.gz"
    SB_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/${SB_ASSET}"
    SB_SHA="$SINGBOX_SHA256_AMD64"
    [[ "$GOARCH" == "arm64" ]] && SB_SHA="$SINGBOX_SHA256_ARM64"
    SB_TMP=$(mktemp -d)
    echo "📥 Đang tải sing-box ${SINGBOX_VERSION} (${GOARCH}) từ SagerNet GitHub Releases..."
    curl -fsSL --proto '=https' --tlsv1.2 "$SB_URL" -o "${SB_TMP}/${SB_ASSET}"
    echo "${SB_SHA}  ${SB_TMP}/${SB_ASSET}" | sha256sum -c -
    tar -xzf "${SB_TMP}/${SB_ASSET}" -C "$SB_TMP"
    install -o root -g root -m 0755 "${SB_TMP}/sing-box-${SINGBOX_VERSION}-linux-${GOARCH}/sing-box" "$SB_BIN"
    rm -rf "$SB_TMP"
    echo "✅ Đã cài & verify SHA-256 sing-box: $("$SB_BIN" version | head -n 1)"
  fi

  # Compute safe MemoryMax cgroup limit (~60% host RAM, clamped 512M..2048M) if not overridden
  if [[ -z "$VPN_MEMORY_MAX" ]]; then
    MEM_KB=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 2097152)
    MEM_MB=$(( MEM_KB / 1024 ))
    CAP_MB=$(( MEM_MB * 60 / 100 ))
    (( CAP_MB < 512 )) && CAP_MB=512
    (( CAP_MB > 2048 )) && CAP_MB=2048
    VPN_MEMORY_MAX="${CAP_MB}M"
  fi

  id -u v6node-vpn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node-vpn
  mkdir -p /var/lib/v6node-vpn /run/v6node-vpn
  chown -R v6node-vpn:v6node-vpn /var/lib/v6node-vpn /run/v6node-vpn
  chmod 700 /var/lib/v6node-vpn

  # Merge VPN ports into shared /etc/sysctl.d/90-v6node.conf so IPv6 & VPN never overwrite each other's reserved ports
  merge_reserved_ports /etc/sysctl.d/90-v6node.conf "$VPN_PORT_START" "$VPN_PORT_END"

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${VPN_PORT_START}:${VPN_PORT_END}/tcp" comment "v6node vpn proxies" >/dev/null 2>&1 || true
  fi

  VPN_EXTRA_FLAGS=""
  [[ -n "$HUB_URL" ]] && VPN_EXTRA_FLAGS="${VPN_EXTRA_FLAGS} -hub-url ${HUB_URL}"
  [[ "$ZERO_COPY" == true ]] && VPN_EXTRA_FLAGS="${VPN_EXTRA_FLAGS} -zero-copy"

  # H2: 0 capabilities, isolated cgroup MemoryMax, OOMPolicy=continue, KillMode=control-group
  cat > /etc/systemd/system/v6node-vpn.service <<EOF
[Unit]
Description=v6node Independent Geo-IPv4 VPN Proxy Daemon (sing-box userspace)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=v6node-vpn
Group=v6node-vpn
RuntimeDirectory=v6node-vpn
RuntimeDirectoryMode=0750
AmbientCapabilities=
CapabilityBoundingSet=
ExecStartPre=+-/sbin/sysctl -p /etc/sysctl.d/90-v6node.conf
ExecStart=/usr/local/bin/v6node vpn-agent \\
  -data-dir /var/lib/v6node-vpn \\
  -socket /run/v6node-vpn/agent.sock \\
  -singbox-bin /usr/local/bin/sing-box \\
  -port-start ${VPN_PORT_START} \\
  -max-proxies ${VPN_MAX_PROXIES} ${VPN_EXTRA_FLAGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576
MemoryMax=${VPN_MEMORY_MAX}
TasksMax=512
OOMPolicy=continue
KillMode=control-group
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/v6node-vpn /run/v6node-vpn

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now v6node-vpn.service
  systemctl restart v6node-vpn.service

  wait_for_service_socket v6node-vpn.service /run/v6node-vpn/agent.sock 20

  if [[ "$INSTALL_IPV6" != true && -n "$RESTORE_FROM_HUB" && -n "$RESTORE_TOKEN" && -n "$HUB_URL" ]]; then
    echo "♻️  Đang khôi phục VPN Node ${RESTORE_FROM_HUB} từ Hub..."
    V6NODE_SOCKET=/run/v6node-vpn/agent.sock v6node restore --hub-url "$HUB_URL" --node-id "$RESTORE_FROM_HUB" --restore-token "$RESTORE_TOKEN"
  elif [[ -n "$VPN_ENROLL_TOKEN" && -n "$HUB_URL" ]]; then
    maybe_enroll_node /run/v6node-vpn/agent.sock "VPN Node" "$HUB_URL" "$VPN_ENROLL_TOKEN"
  fi
fi

# -----------------------------------------------------------------------------
# PART C: Independent Relay Node Service (v6node-relay.service, 0 capabilities, port >= 1024)
# -----------------------------------------------------------------------------
if [[ "$INSTALL_RELAY" == true ]]; then
  if command -v v6node >/dev/null 2>&1 && [[ -S /run/v6node-relay/agent.sock ]]; then
    EX_RL_JSON=$(V6NODE_SOCKET=/run/v6node-relay/agent.sock v6node status --json 2>/dev/null || true)
    if [[ -n "$EX_RL_JSON" ]]; then
      read -r EX_RPS EX_RMP < <(python3 - "$EX_RL_JSON" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("port_start", ""), d.get("max_proxies", ""))
except Exception:
    print("", "")
PY
      )
      [[ -z "$RELAY_PORT_START" && -n "$EX_RPS" ]] && RELAY_PORT_START="$EX_RPS"
      [[ -z "$RELAY_MAX_PROXIES" && -n "$EX_RMP" ]] && RELAY_MAX_PROXIES="$EX_RMP"
    fi
  fi

  RELAY_PORT_START="${RELAY_PORT_START:-50000}"
  RELAY_MAX_PROXIES="${RELAY_MAX_PROXIES:-1000}"
  RELAY_TUNNEL_PORT="${RELAY_TUNNEL_PORT:-8443}"

  if (( RELAY_PORT_START < 1024 )); then
    echo "❌ Relay Node không hỗ trợ port thấp < 1024 (RELAY_PORT_START=${RELAY_PORT_START}). Hãy chọn >= 1024 (mặc định 50000)." >&2
    exit 1
  fi
  if (( RELAY_MAX_PROXIES < 1 || RELAY_PORT_START + RELAY_MAX_PROXIES - 1 > 65535 )); then
    echo "❌ Dải port Relay không hợp lệ: RELAY_PORT_START=${RELAY_PORT_START}, RELAY_MAX_PROXIES=${RELAY_MAX_PROXIES}." >&2
    exit 1
  fi
  if (( RELAY_TUNNEL_PORT < 1 || RELAY_TUNNEL_PORT > 65535 )); then
    echo "❌ RELAY_TUNNEL_PORT không hợp lệ: ${RELAY_TUNNEL_PORT}." >&2
    exit 1
  fi
  RELAY_PORT_END=$((RELAY_PORT_START + RELAY_MAX_PROXIES - 1))

  # Guard against port-range collision with existing IPv6 / VPN services on the same VPS
  for _other_sock in /run/v6node/agent.sock /run/v6node-vpn/agent.sock; do
    if command -v v6node >/dev/null 2>&1 && [[ -S "$_other_sock" ]]; then
      _OTHER_JSON=$(V6NODE_SOCKET="$_other_sock" v6node status --json 2>/dev/null || true)
      if [[ -n "$_OTHER_JSON" ]]; then
        read -r O_PS O_MP < <(python3 - "$_OTHER_JSON" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1])
    print(d.get("port_start", ""), d.get("max_proxies", ""))
except Exception:
    print("", "")
PY
        )
        if [[ -n "$O_PS" && -n "$O_MP" && "$O_PS" -gt 0 ]]; then
          O_PE=$((O_PS + O_MP - 1))
          if (( RELAY_PORT_START <= O_PE && RELAY_PORT_END >= O_PS )); then
            echo "❌ Xung đột dải port giữa Relay Node (${RELAY_PORT_START}..${RELAY_PORT_END}) và dịch vụ đang chạy trên ${_other_sock} (${O_PS}..${O_PE})!" >&2
            echo "👉 Hãy chọn RELAY_PORT_START không chồng lấn (ví dụ 50000 hoặc $((O_PE + 1))) trên Hub rồi chạy lại." >&2
            exit 1
          fi
        fi
      fi
    fi
  done

  id -u v6node-relay >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node-relay
  mkdir -p /var/lib/v6node-relay /run/v6node-relay
  chown -R v6node-relay:v6node-relay /var/lib/v6node-relay /run/v6node-relay
  chmod 700 /var/lib/v6node-relay

  merge_reserved_ports /etc/sysctl.d/90-v6node.conf "$RELAY_PORT_START" "$RELAY_PORT_END"

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${RELAY_TUNNEL_PORT}/udp" comment "v6node relay tunnel quic" >/dev/null 2>&1 || true
    ufw allow "${RELAY_TUNNEL_PORT}/tcp" comment "v6node relay tunnel tcp" >/dev/null 2>&1 || true
    ufw allow "${RELAY_PORT_START}:${RELAY_PORT_END}/tcp" comment "v6node relay proxies" >/dev/null 2>&1 || true
  fi

  RELAY_EXTRA_FLAGS=""
  [[ -n "$HUB_URL" ]] && RELAY_EXTRA_FLAGS="${RELAY_EXTRA_FLAGS} -hub-url ${HUB_URL}"
  [[ -n "$RELAY_PUBLIC_ADDR" ]] && RELAY_EXTRA_FLAGS="${RELAY_EXTRA_FLAGS} -relay-public-addr ${RELAY_PUBLIC_ADDR}"
  [[ "$ZERO_COPY" == true ]] && RELAY_EXTRA_FLAGS="${RELAY_EXTRA_FLAGS} -zero-copy"

  cat > /etc/systemd/system/v6node-relay.service <<EOF
[Unit]
Description=v6node Public Relay Node (Dual-Stack QUIC/TCP Tunnel for NAT Exit Nodes)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=v6node-relay
Group=v6node-relay
RuntimeDirectory=v6node-relay
RuntimeDirectoryMode=0750
AmbientCapabilities=
CapabilityBoundingSet=
ExecStartPre=+-/sbin/sysctl -p /etc/sysctl.d/90-v6node.conf
ExecStart=/usr/local/bin/v6node relay-agent \\
  -data-dir /var/lib/v6node-relay \\
  -socket /run/v6node-relay/agent.sock \\
  -port-start ${RELAY_PORT_START} \\
  -max-proxies ${RELAY_MAX_PROXIES} \\
  -relay-listen 0.0.0.0:${RELAY_TUNNEL_PORT} ${RELAY_EXTRA_FLAGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/v6node-relay /run/v6node-relay

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now v6node-relay.service
  systemctl restart v6node-relay.service

  wait_for_service_socket v6node-relay.service /run/v6node-relay/agent.sock 20

  if [[ -n "$RELAY_ENROLL_TOKEN" && -n "$HUB_URL" ]]; then
    maybe_enroll_node /run/v6node-relay/agent.sock "Relay Node" "$HUB_URL" "$RELAY_ENROLL_TOKEN"
  fi
fi

# -----------------------------------------------------------------------------
# PART D: Linux NAT Exit Node Service (v6node-exit.service, 0 inbound ports)
# -----------------------------------------------------------------------------
if [[ "$INSTALL_EXIT" == true ]]; then
  id -u v6node-exit >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node-exit
  mkdir -p /var/lib/v6node-exit /run/v6node-exit
  chown -R v6node-exit:v6node-exit /var/lib/v6node-exit /run/v6node-exit
  chmod 700 /var/lib/v6node-exit

  EXIT_EXTRA_FLAGS=""
  [[ -n "$HUB_URL" ]] && EXIT_EXTRA_FLAGS="${EXIT_EXTRA_FLAGS} -hub-url ${HUB_URL}"
  [[ -n "$IFACE" ]] && EXIT_EXTRA_FLAGS="${EXIT_EXTRA_FLAGS} -iface ${IFACE}"
  [[ -n "$SUBNET" ]] && EXIT_EXTRA_FLAGS="${EXIT_EXTRA_FLAGS} -ipv6-subnet ${SUBNET}"

  cat > /etc/systemd/system/v6node-exit.service <<EOF
[Unit]
Description=v6node NAT Exit Node (Outbound QUIC/TCP Tunnel + Auto Multi-IPv6)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=v6node-exit
Group=v6node-exit
RuntimeDirectory=v6node-exit
RuntimeDirectoryMode=0750
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
ExecStart=/usr/local/bin/v6node exit-agent \\
  -data-dir /var/lib/v6node-exit \\
  -socket /run/v6node-exit/agent.sock \\
  -relay-transport ${EXIT_TRANSPORT} ${EXIT_EXTRA_FLAGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/v6node-exit /run/v6node-exit

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now v6node-exit.service
  systemctl restart v6node-exit.service

  wait_for_service_socket v6node-exit.service /run/v6node-exit/agent.sock 20

  if [[ -n "$EXIT_ENROLL_TOKEN" && -n "$HUB_URL" ]]; then
    maybe_enroll_node /run/v6node-exit/agent.sock "NAT Exit Node" "$HUB_URL" "$EXIT_ENROLL_TOKEN"
  fi
fi

echo ""
echo "======================================================================"
echo "  ✅ CÀI ĐẶT v6node HOÀN TẤT!"
echo "======================================================================"
if [[ "$INSTALL_IPV6" == true ]]; then
  echo "--- [IPv6 Node: v6node.service] ---"
  v6node status || true
fi
if [[ "$INSTALL_VPN" == true ]]; then
  echo "--- [VPN Node: v6node-vpn.service] ---"
  V6NODE_SOCKET=/run/v6node-vpn/agent.sock v6node status || true
fi
if [[ "$INSTALL_RELAY" == true ]]; then
  echo "--- [Relay Node: v6node-relay.service (QUIC/TCP :${RELAY_TUNNEL_PORT}, Ports ${RELAY_PORT_START}-${RELAY_PORT_END})] ---"
  V6NODE_SOCKET=/run/v6node-relay/agent.sock v6node status || true
fi
if [[ "$INSTALL_EXIT" == true ]]; then
  echo "--- [NAT Exit Node: v6node-exit.service (0 port inbound, transport=${EXIT_TRANSPORT})] ---"
  V6NODE_SOCKET=/run/v6node-exit/agent.sock v6node status || true
fi
echo ""
echo "Lệnh hữu ích: v6node --help | v6node status | V6NODE_SOCKET=/run/v6node-relay/agent.sock v6node status"
echo "======================================================================"
