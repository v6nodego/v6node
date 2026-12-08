#!/usr/bin/env bash
# =============================================================================
# v6node — Safe Uninstaller (tùy chọn backup DB & key trước khi gỡ)
# =============================================================================
set -euo pipefail

TARGET="${1:-node}" # node | vpn | relay | exit | hub | all
BACKUP_DIR="/root/v6node-backup-$(date +%Y%m%d-%H%M%S)"
DO_BACKUP=true

for arg in "$@"; do
  case "$arg" in
    --no-backup) DO_BACKUP=false ;;
    node|vpn|relay|exit|hub|all) TARGET="$arg" ;;
  esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "❌ Vui lòng chạy với quyền root (sudo bash $0 [node|vpn|relay|exit|hub|all] [--no-backup])." >&2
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

remove_ufw_comment() {
  local comment="$1"
  if ! command -v ufw >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -qi "Status: active"; then
    return 0
  fi
  local nums
  nums=$(ufw status numbered 2>/dev/null | grep -F "$comment" | sed -n 's/^\[[[:space:]]*\([0-9][0-9]*\)\].*/\1/p' | sort -rn || true)
  for n in $nums; do
    yes | ufw delete "$n" >/dev/null 2>&1 || true
  done
}

cleanup_shared_node_files() {
  if [[ ! -f /etc/systemd/system/v6node.service && ! -f /etc/systemd/system/v6node-vpn.service && ! -f /etc/systemd/system/v6node-relay.service && ! -f /etc/systemd/system/v6node-exit.service ]]; then
    rm -f /etc/sysctl.d/90-v6node.conf /usr/local/bin/v6node
  fi
}

uninstall_node() {
  echo "🛑 Đang gỡ v6node (IPv6 VPS Node)..."
  systemctl disable --now v6node.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node.service
  remove_ufw_comment "v6node ipv6 proxies"
  cleanup_shared_node_files
  backup_path /var/lib/v6node
  rm -rf /var/lib/v6node /run/v6node
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node IPv6 Node."
}

uninstall_vpn() {
  echo "🛑 Đang gỡ v6node-vpn (VPN Geo-IPv4 Node)..."
  systemctl disable --now v6node-vpn.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node-vpn.service /etc/sysctl.d/90-v6node-vpn.conf /usr/local/bin/sing-box
  remove_ufw_comment "v6node vpn proxies"
  cleanup_shared_node_files
  backup_path /var/lib/v6node-vpn
  rm -rf /var/lib/v6node-vpn /run/v6node-vpn
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node-vpn Node."
}

uninstall_relay() {
  echo "🛑 Đang gỡ v6node-relay (Public Relay Node)..."
  systemctl disable --now v6node-relay.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node-relay.service
  remove_ufw_comment "v6node relay tunnel quic"
  remove_ufw_comment "v6node relay tunnel tcp"
  remove_ufw_comment "v6node relay proxies"
  cleanup_shared_node_files
  backup_path /var/lib/v6node-relay
  rm -rf /var/lib/v6node-relay /run/v6node-relay
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node-relay Node."
}

uninstall_exit() {
  echo "🛑 Đang gỡ v6node-exit (Linux NAT Exit Node)..."
  systemctl disable --now v6node-exit.service 2>/dev/null || true
  rm -f /etc/systemd/system/v6node-exit.service
  cleanup_shared_node_files
  backup_path /var/lib/v6node-exit
  rm -rf /var/lib/v6node-exit /run/v6node-exit
  systemctl daemon-reload
  echo "✅ Đã gỡ v6node-exit Node."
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
  relay) uninstall_relay ;;
  exit) uninstall_exit ;;
  hub) uninstall_hub ;;
  all) uninstall_node; uninstall_vpn; uninstall_relay; uninstall_exit; uninstall_hub ;;
  *) echo "Sử dụng: sudo bash uninstall.sh [node|vpn|relay|exit|hub|all] [--no-backup]"; exit 1 ;;
esac
