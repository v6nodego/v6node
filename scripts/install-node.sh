#!/usr/bin/env bash
# =============================================================================
# v6node — Headless VPS Node 1-Liner Installer (https://github.com/v6nodego/v6node)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://api.domain.com ENROLL_TOKEN=<tok> bash
# =============================================================================
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-v6nodego/v6node}"
VERSION="${VERSION:-latest}"
BIN_LOCAL="${V6NODE_BIN_LOCAL:-}"
BIN_URL="${V6NODE_BIN_URL:-}"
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
UPGRADE_MODE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=true; shift ;;
    --upgrade) UPGRADE_MODE=true; NON_INTERACTIVE=true; shift ;;
    --repo) GITHUB_REPO="${2:-$GITHUB_REPO}"; shift 2 ;;
    --version) VERSION="${2:-latest}"; shift 2 ;;
    --bin) BIN_LOCAL="${2:-}"; shift 2 ;;
    --bin-url) BIN_URL="${2:-}"; shift 2 ;;
    --hub-url) HUB_URL="${2:-}"; shift 2 ;;
    --enroll-token) ENROLL_TOKEN="${2:-}"; shift 2 ;;
    --restore-from-hub) RESTORE_FROM_HUB="${2:-}"; shift 2 ;;
    --restore-token) RESTORE_TOKEN="${2:-}"; shift 2 ;;
    --port-start) PORT_START="${2:-60000}"; shift 2 ;;
    --max-proxies) MAX_PROXIES="${2:-1000}"; shift 2 ;;
    --driver) DRIVER="${2:-auto}"; shift 2 ;;
    --iface) IFACE="${2:-}"; shift 2 ;;
    --subnet) SUBNET="${2:-}"; shift 2 ;;
    --zero-copy) ZERO_COPY=true; shift ;;
    -h|--help)
      echo "Cài nhanh: curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://api.domain.com ENROLL_TOKEN=<tok> bash"
      exit 0
      ;;
    *) echo "❌ Tham số không hợp lệ: $1" >&2; exit 1 ;;
  esac
done

[[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "❌ Vui lòng chạy bằng quyền root (sudo)." >&2; exit 1; }

# Tự động bật non-interactive nếu chạy từ 1-liner có sẵn ENROLL_TOKEN hoặc RESTORE_TOKEN
if [[ -n "$ENROLL_TOKEN" || -n "$RESTORE_TOKEN" ]]; then
  NON_INTERACTIVE=true
fi

# Nếu VPS đã cài v6node trước đó và không truyền đè PORT_START/MAX_PROXIES/DRIVER,
# tự đọc giữ nguyên cấu hình đang chạy của Node này để tránh ghi đè sai sysctl/UFW!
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
      echo "🔄 Chế độ nâng cấp: giữ nguyên PORT_START=${PORT_START}, MAX_PROXIES=${MAX_PROXIES}, DRIVER=${DRIVER}"
    fi
  fi
fi

PORT_START="${PORT_START:-60000}"
MAX_PROXIES="${MAX_PROXIES:-1000}"
DRIVER="${DRIVER:-auto}"

echo "======================================================================"
echo "  v6node — Headless VPS Node Installer (${GITHUB_REPO} @ ${VERSION})"
echo "======================================================================"

if (( PORT_START < 1024 || MAX_PROXIES < 1 || PORT_START + MAX_PROXIES - 1 > 65535 )); then
  echo "❌ Dải port không hợp lệ: PORT_START=${PORT_START}, MAX_PROXIES=${MAX_PROXIES} (vượt 65535)." >&2
  exit 1
fi
PORT_END=$((PORT_START + MAX_PROXIES - 1))

# Cảnh báo sớm nếu port đang bị chiếm (vd: 3proxy cũ)
if command -v ss >/dev/null 2>&1 && ! systemctl is-active --quiet v6node.service 2>/dev/null; then
  OCCUPIED=$(ss -tlnH | awk '{print $4}' | awk -F: '{print $NF}' | awk -v s="$PORT_START" -v e="$PORT_END" '$1>=s && $1<=e {print $1}' | sort -nu | head -n 5 || true)
  if [[ -n "$OCCUPIED" ]]; then
    echo "⚠️  Port đang có tiến trình lắng nghe trong dải ${PORT_START}-${PORT_END}: $(tr '\n' ' ' <<< "$OCCUPIED")"
    echo "   Nếu đang dùng 3proxy cũ, chạy 'sudo v6node import-3proxy' sau khi cài."
  fi
fi

# 1. System user & directories
id -u v6node >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node
mkdir -p /var/lib/v6node /etc/v6node /run/v6node
chown -R v6node:v6node /var/lib/v6node /run/v6node
chmod 700 /var/lib/v6node

# 2. Download or install v6node binary (idempotent upgrade)
case "$(uname -m)" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "❌ Kiến trúc chưa hỗ trợ: $(uname -m)" >&2; exit 1 ;;
esac

TARGET_BIN="/usr/local/bin/v6node"
if [[ -n "$BIN_LOCAL" && -f "$BIN_LOCAL" ]]; then
  install -m 0755 "$BIN_LOCAL" "$TARGET_BIN"
elif [[ -f "./bin/v6node-linux-${GOARCH}" ]]; then
  install -m 0755 "./bin/v6node-linux-${GOARCH}" "$TARGET_BIN"
else
  if [[ -z "$BIN_URL" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      BIN_URL="https://github.com/${GITHUB_REPO}/releases/latest/download/v6node-linux-${GOARCH}"
    else
      BIN_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/v6node-linux-${GOARCH}"
    fi
  fi
  echo "📥 Đang tải v6node (${GOARCH}) từ ${BIN_URL}..."
  curl -fsSL "$BIN_URL" -o "${TARGET_BIN}.tmp"
  install -m 0755 "${TARGET_BIN}.tmp" "$TARGET_BIN"
  rm -f "${TARGET_BIN}.tmp"
fi
echo "✅ Đã cài binary: $TARGET_BIN"

# 3. Merge dải port vào net.ipv4.ip_local_reserved_ports (không ghi đè cấu hình cũ)
SYSCTL_CONF="/etc/sysctl.d/90-v6node.conf"
CURRENT_RESERVED=$(cat /proc/sys/net/ipv4/ip_local_reserved_ports 2>/dev/null || true)
MERGED_RESERVED=$(python3 - "$CURRENT_RESERVED" "$PORT_START" "$PORT_END" <<'PY'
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

cat > "$SYSCTL_CONF" <<EOF
# Managed by v6node — reserve proxy listening ports from Linux ephemeral range
net.ipv4.ip_local_reserved_ports = ${MERGED_RESERVED}
net.core.somaxconn = 4096
EOF
sysctl -p "$SYSCTL_CONF" >/dev/null 2>&1 || true

# 4. Mở firewall nếu UFW đang bật
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  ufw allow "${PORT_START}:${PORT_END}/tcp" comment "v6node proxies" >/dev/null 2>&1 || true
fi

# 5. Systemd service (user v6node + AmbientCapabilities=CAP_NET_ADMIN + ExecStartPre=+)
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
ExecStartPre=+/sbin/sysctl -p /etc/sysctl.d/90-v6node.conf
ExecStart=/usr/local/bin/v6node agent \\
  -data-dir /var/lib/v6node \\
  -socket /run/v6node/agent.sock \\
  -driver ${DRIVER} \\
  -port-start ${PORT_START} \\
  -max-proxies ${MAX_PROXIES} ${EXTRA_FLAGS}
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/v6node /run/v6node

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now v6node.service
systemctl restart v6node.service

for _ in $(seq 1 30); do
  [[ -S /run/v6node/agent.sock ]] && break
  sleep 0.2
done

# 6. Restore hoặc Enroll (idempotent: không enroll lại khi upgrade)
if [[ -n "$RESTORE_FROM_HUB" && -n "$RESTORE_TOKEN" && -n "$HUB_URL" ]]; then
  echo "♻️  Đang khôi phục Node ${RESTORE_FROM_HUB} từ Hub..."
  v6node restore --hub-url "$HUB_URL" --node-id "$RESTORE_FROM_HUB" --restore-token "$RESTORE_TOKEN"
elif [[ -n "$ENROLL_TOKEN" && -n "$HUB_URL" ]]; then
  if v6node status --json 2>/dev/null | grep -q '"enrolled":true'; then
    echo "ℹ️  Node đã enroll trước đó — giữ nguyên danh tính (idempotent upgrade)."
  else
    echo "🔗 Đang ghi danh Node vào Central Hub (${HUB_URL})..."
    v6node enroll --hub-url "$HUB_URL" --token "$ENROLL_TOKEN"
  fi
fi

# 7. Mặc định KHÔNG tạo sẵn proxy lúc cài (chỉ hỏi khi cài standalone interactive)
if [[ "$NON_INTERACTIVE" != true && -r /dev/tty ]]; then
  CREATE_NOW="N"
  read -rp "Tạo ngay 5 proxy thử nghiệm trên node này? (y/N) [N]: " CREATE_NOW </dev/tty || true
  if [[ "$CREATE_NOW" == "y" || "$CREATE_NOW" == "Y" ]]; then
    v6node bulk --count 5 --proto mixed
  fi
fi

echo ""
echo "======================================================================"
echo "  ✅ CÀI ĐẶT v6node HOÀN TẤT!"
echo "======================================================================"
v6node status || true
echo ""
echo "Lệnh hữu ích: v6node --help | v6node status | sudo v6node import-3proxy"
echo "======================================================================"
