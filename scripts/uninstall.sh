#!/usr/bin/env bash
# =============================================================================
# v6node — Safe Uninstaller (tùy chọn backup DB & key trước khi gỡ)
# =============================================================================
set -euo pipefail

TARGET="${1:-node}" # node | vpn | hub | all
BACKUP_DIR="/root/v6node-backup-$(date +%Y%m%d-%H%M%S)"
DO_BACKUP=true

for arg in "$@"; do
  case "$arg" in
    --no-backup) DO_BACKUP=false ;;
    node|vpn|hub|all) TARGET="$arg" ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "❌ Vui lòng chạy với quyền root (sudo bash $0 [node|vpn|hub|all] [--no-backup])." >&2
  exit 1
fi

backup_path() {
  local src="$1"
  if [[ "$DO_BACKUP" == true && -e "$src" ]]; then
    mkdir -p "$BACKUP_DIR"
    cp -a "$src" "$BACKUP_DIR/"
    echo "💾 Đã backup $src -> $BACKUP_DIR/"
  fi
}

uninstall_node() {
  echo "🛑 Đang gỡ v6node (IPv6 VPS Node)..."
  systemctl disable --now v6node.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node.service /etc/sysctl.d/90-v6node.conf
  if [[ ! -f /etc/systemd/system/v6node-vpn.service ]]; then
    rm -f /usr/local/bin/v6node
  fi
  backup_path /var/lib/v6node
  rm -rf /var/lib/v6node /run/v6node
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node IPv6 Node."
}

uninstall_vpn() {
  echo "🛑 Đang gỡ v6node-vpn (VPN Geo-IPv4 Node)..."
  systemctl disable --now v6node-vpn.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node-vpn.service /etc/sysctl.d/90-v6node-vpn.conf /usr/local/bin/sing-box
  if [[ ! -f /etc/systemd/system/v6node.service ]]; then
    rm -f /usr/local/bin/v6node
  fi
  backup_path /var/lib/v6node-vpn
  rm -rf /var/lib/v6node-vpn /run/v6node-vpn
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node-vpn Node."
}

uninstall_hub() {
  echo "🛑 Đang gỡ v6node-hub (Central Hub)..."
  systemctl disable --now v6node-hub.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node-hub.service /usr/local/bin/v6node-hub
  backup_path /var/lib/v6node-hub
  backup_path /etc/v6node-hub
  rm -rf /var/lib/v6node-hub /etc/v6node-hub
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node-hub."
}

case "$TARGET" in
  node) uninstall_node ;;
  vpn) uninstall_vpn ;;
  hub) uninstall_hub ;;
  all) uninstall_node; uninstall_vpn; uninstall_hub ;;
  *) echo "Sử dụng: sudo bash uninstall.sh [node|vpn|hub|all] [--no-backup]"; exit 1 ;;
esac
