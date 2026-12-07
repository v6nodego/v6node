#!/usr/bin/env bash
# =============================================================================
# v6node-hub — Central Hub 1-Liner Installer (https://github.com/v6nodego/v6node)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-hub.sh | sudo bash
# =============================================================================
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-v6nodego/v6node}"
VERSION="${VERSION:-latest}"
BIN_LOCAL="${V6NODE_HUB_BIN_LOCAL:-}"
BIN_URL="${V6NODE_HUB_BIN_URL:-}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-}"
PUBLIC_API_URL="${PUBLIC_API_URL:-}"
PUBLIC_UI_URL="${PUBLIC_UI_URL:-}"
CF_TUNNEL_TOKEN="${CF_TUNNEL_TOKEN:-}"
NON_INTERACTIVE="${NON_INTERACTIVE:-false}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=true; shift ;;
    --repo) GITHUB_REPO="${2:-$GITHUB_REPO}"; shift 2 ;;
    --version) VERSION="${2:-latest}"; shift 2 ;;
    --bin) BIN_LOCAL="${2:-}"; shift 2 ;;
    --bin-url) BIN_URL="${2:-}"; shift 2 ;;
    --admin-user) ADMIN_USER="${2:-admin}"; shift 2 ;;
    --admin-pass) ADMIN_PASS="${2:-}"; shift 2 ;;
    --api-url) PUBLIC_API_URL="${2:-}"; shift 2 ;;
    --ui-url) PUBLIC_UI_URL="${2:-}"; shift 2 ;;
    --cf-token) CF_TUNNEL_TOKEN="${2:-}"; shift 2 ;;
    -h|--help)
      echo "Cài nhanh: curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-hub.sh | sudo bash"
      echo "Tùy chọn : [--ui-url https://hub.domain.com] [--api-url https://api.domain.com] [--cf-token <token>] [--version v1.0.0] [--non-interactive]"
      exit 0
      ;;
    *) echo "❌ Tham số không hợp lệ: $1" >&2; exit 1 ;;
  esac
done

[[ "${EUID:-$(id -u)}" -eq 0 ]] || { echo "❌ Vui lòng chạy bằng quyền root (sudo)." >&2; exit 1; }

prompt_tty() {
  local label="$1" default_val="$2" var_name="$3" input=""
  if [[ "$NON_INTERACTIVE" == true || ! -r /dev/tty ]]; then
    eval "$var_name=\"${!var_name:-$default_val}\""
    return
  fi
  read -rp "${label} [${default_val}]: " input </dev/tty || true
  eval "$var_name=\"${input:-$default_val}\""
}

echo "======================================================================"
echo "  v6node Central Hub Installer (${GITHUB_REPO} @ ${VERSION})"
echo "======================================================================"

[[ -z "$PUBLIC_UI_URL" ]] && prompt_tty "Domain Hub của bạn (vd: https://hub.domain.com)" "https://hub.example.com" PUBLIC_UI_URL
[[ -z "$PUBLIC_API_URL" ]] && prompt_tty "API URL cho Agent/API (Enter để dùng chung ${PUBLIC_UI_URL})" "${PUBLIC_UI_URL}" PUBLIC_API_URL
[[ -z "$ADMIN_PASS" && "$NON_INTERACTIVE" != true ]] && prompt_tty "Mật khẩu Admin (Enter = random)" "" ADMIN_PASS
[[ -z "$CF_TUNNEL_TOKEN" && "$NON_INTERACTIVE" != true ]] && prompt_tty "Cloudflare Tunnel Token (Enter = bỏ qua)" "" CF_TUNNEL_TOKEN

# 1. System user & directories
id -u v6node-hub >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin v6node-hub
mkdir -p /var/lib/v6node-hub /etc/v6node-hub
chown -R v6node-hub:v6node-hub /var/lib/v6node-hub /etc/v6node-hub
chmod 700 /var/lib/v6node-hub /etc/v6node-hub

# 2. Generate AES-256-GCM master.key (idempotent, 0600)
MASTER_KEY="/etc/v6node-hub/master.key"
if [[ ! -f "$MASTER_KEY" ]]; then
  head -c 32 /dev/urandom | base64 -w 0 > "$MASTER_KEY"
  echo "" >> "$MASTER_KEY"
  chown v6node-hub:v6node-hub "$MASTER_KEY"
  chmod 600 "$MASTER_KEY"
  echo "✅ Đã sinh master.key (0600): $MASTER_KEY"
fi

# 3. Download or install v6node-hub binary
case "$(uname -m)" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "❌ Kiến trúc chưa hỗ trợ: $(uname -m)" >&2; exit 1 ;;
esac

TARGET_BIN="/usr/local/bin/v6node-hub"
if [[ -n "$BIN_LOCAL" && -f "$BIN_LOCAL" ]]; then
  install -m 0755 "$BIN_LOCAL" "$TARGET_BIN"
elif [[ -f "./bin/v6node-hub-linux-${GOARCH}" ]]; then
  install -m 0755 "./bin/v6node-hub-linux-${GOARCH}" "$TARGET_BIN"
else
  if [[ -z "$BIN_URL" ]]; then
    if [[ "$VERSION" == "latest" ]]; then
      BIN_URL="https://github.com/${GITHUB_REPO}/releases/latest/download/v6node-hub-linux-${GOARCH}"
    else
      BIN_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/v6node-hub-linux-${GOARCH}"
    fi
  fi
  echo "📥 Đang tải v6node-hub (${GOARCH}) từ ${BIN_URL}..."
  curl -fsSL "$BIN_URL" -o "${TARGET_BIN}.tmp"
  install -m 0755 "${TARGET_BIN}.tmp" "$TARGET_BIN"
  rm -f "${TARGET_BIN}.tmp"
fi
echo "✅ Đã cài binary: $TARGET_BIN"

# 4. Systemd service (127.0.0.1:8038)
cat > /etc/v6node-hub/hub.env <<EOF
V6NODE_PUBLIC_API_URL=${PUBLIC_API_URL}
V6NODE_PUBLIC_UI_URL=${PUBLIC_UI_URL}
V6NODE_ADMIN_PASS=${ADMIN_PASS}
EOF
chown v6node-hub:v6node-hub /etc/v6node-hub/hub.env
chmod 600 /etc/v6node-hub/hub.env

cat > /etc/systemd/system/v6node-hub.service <<EOF
[Unit]
Description=v6node Central Hub (Web UI + Fleet API + yamux Broker)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=v6node-hub
Group=v6node-hub
EnvironmentFile=-/etc/v6node-hub/hub.env
ExecStart=/usr/local/bin/v6node-hub \\
  -listen 127.0.0.1:8038 \\
  -data-dir /var/lib/v6node-hub \\
  -master-key /etc/v6node-hub/master.key \\
  -admin-user ${ADMIN_USER} \\
  -secure-cookies
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/v6node-hub /etc/v6node-hub

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now v6node-hub.service
systemctl restart v6node-hub.service

# 5. Optional Cloudflare Tunnel
if [[ -n "$CF_TUNNEL_TOKEN" ]]; then
  if ! command -v cloudflared >/dev/null 2>&1; then
    echo "📥 Đang cài cloudflared (${GOARCH})..."
    curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${GOARCH}" -o /usr/local/bin/cloudflared
    chmod +x /usr/local/bin/cloudflared
  fi
  cloudflared service install "$CF_TUNNEL_TOKEN" || true
  systemctl enable --now cloudflared || true
  echo "✅ Đã kích hoạt cloudflared service!"
fi

echo ""
echo "======================================================================"
echo "  ✅ CÀI ĐẶT v6node-hub HOÀN TẤT (127.0.0.1:8038)"
echo "======================================================================"
echo "Xem mật khẩu admin khởi tạo lần đầu:"
echo "  journalctl -u v6node-hub -n 15 --no-pager"
echo ""
echo "📋 Thiết lập Cloudflare Tunnel (chỉ làm 1 lần, mất ~1 phút):"
echo "  - Cách đơn giản (khuyên dùng): Trỏ ${PUBLIC_UI_URL} -> http://127.0.0.1:8038 (dùng login sẵn có của Hub)."
echo "  - Nâng cao (nếu bật Cloudflare Access cho UI): tách riêng ${PUBLIC_API_URL} bypass Access + WAF Skip cho /api/v1/agent/*, /api/v1/r/*, /api/v1/echo."
echo "  - Đảm bảo Cloudflare Network -> Pseudo IPv4 đang ở mức Off (mặc định sẵn là Off)."
echo ""
echo "💡 Dùng chung 1 VPS làm cả Hub + Node Proxy:"
echo "  Mở Web UI -> Thêm VPS Node -> copy lệnh 1-liner chạy ngay trên chính VPS này!"
echo "  (Backup định kỳ: dùng nút VACUUM INTO trong Settings + giữ file /etc/v6node-hub/master.key)"
echo "======================================================================"
