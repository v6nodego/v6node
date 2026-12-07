#!/usr/bin/env bash
# =============================================================================
# v6node — Giai đoạn 0: Linux IPv6 Network Capability & Safety Probe
# =============================================================================
# Kiểm chứng an toàn trước khi triển khai trên VPS Linux:
#   1. H2: Tự động phát hiện interface, ipv6_base (global, static, non-temp,
#          non-deprecated), prefix length thật (/48, /56, /64; từ chối /124-/128)
#          và default IPv6 gateway.
#   2. C1/F2: Kiểm chứng onlink IPv6 với `preferred_lft 0 valid_lft forever
#             nodad noprefixroute` không làm lệch RFC 6724 source selection
#             (`ip -6 route get` vẫn trả `src <ipv6_base>`).
#   3. F3: Kiểm tra an toàn chế độ `routed` (AnyIP + per-socket IPV6_FREEBIND):
#          - TUYỆT ĐỐI từ chối `routed` nếu default IPv6 gateway thuộc prefix.
#          - Nếu đủ điều kiện thử, chạy transaction có auto-rollback 10s
#            (tương tự `netplan try`) để không bao giờ gây mất mạng VPS.
#
# Sử dụng:
#   sudo bash scripts/probe-ipv6.sh [--iface eth0] [--subnet 2001:db8::/64] [--skip-routed] [--rollback-sec 10]
# =============================================================================

set -euo pipefail

IFACE=""
SUBNET_OVERRIDE=""
SKIP_ROUTED=false
ROLLBACK_SEC=10
PROBE_TARGET_V6="2606:4700:4700::1111"
PROBE_HTTP_URL="https://[2606:4700:4700::1111]/cdn-cgi/trace"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface)
      IFACE="${2:-}"
      shift 2
      ;;
    --subnet)
      SUBNET_OVERRIDE="${2:-}"
      shift 2
      ;;
    --skip-routed)
      SKIP_ROUTED=true
      shift
      ;;
    --rollback-sec)
      ROLLBACK_SEC="${2:-10}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,22p' "$0"
      exit 0
      ;;
    *)
      echo "❌ Tham số không hợp lệ: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "❌ Script này chỉ chạy trên Linux." >&2
  exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "❌ Vui lòng chạy với quyền root (sudo bash $0)." >&2
  exit 1
fi

for cmd in ip python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "❌ Thiếu lệnh bắt buộc: $cmd" >&2
    exit 1
  fi
done

# Cleanup state in case of unexpected exit
ADDED_ONLINK_CIDR=""
ADDED_LOCAL_ROUTE=""
ROLLBACK_PID=""
ROLLBACK_MARKER=""

cleanup() {
  set +e
  if [[ -n "$ROLLBACK_MARKER" && -f "$ROLLBACK_MARKER" ]]; then
    rm -f "$ROLLBACK_MARKER"
  fi
  if [[ -n "$ROLLBACK_PID" ]]; then
    kill "$ROLLBACK_PID" 2>/dev/null || true
    wait "$ROLLBACK_PID" 2>/dev/null || true
  fi
  if [[ -n "$ADDED_LOCAL_ROUTE" ]]; then
    ip -6 route del local "$ADDED_LOCAL_ROUTE" dev lo 2>/dev/null || true
  fi
  if [[ -n "$ADDED_ONLINK_CIDR" && -n "$IFACE" ]]; then
    ip -6 addr del "$ADDED_ONLINK_CIDR" dev "$IFACE" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "======================================================================"
echo "  v6node — Linux IPv6 Network Probe (C1 / F2 / F3 / H2)"
echo "======================================================================"
echo "Kernel  : $(uname -r)"
echo "iproute2: $(ip -V 2>&1 | head -n1)"
echo ""

# -----------------------------------------------------------------------------
# 1. Phát hiện default IPv6 route, interface, gateway và ipv6_base (H2)
# -----------------------------------------------------------------------------
DEFAULT_V6_ROUTE=$(ip -6 route show default 2>/dev/null | head -n1 || true)
if [[ -z "$DEFAULT_V6_ROUTE" ]]; then
  echo "❌ Không tìm thấy default IPv6 route (ip -6 route show default rỗng)." >&2
  echo "   VPS này chưa có kết nối IPv6 ra ngoài." >&2
  exit 1
fi

if [[ -z "$IFACE" ]]; then
  IFACE=$(awk '{for(i=1;i<=NF;i++) if ($i=="dev"){print $(i+1); exit}}' <<< "$DEFAULT_V6_ROUTE")
fi
GW_V6=$(awk '{for(i=1;i<=NF;i++) if ($i=="via"){print $(i+1); exit}}' <<< "$DEFAULT_V6_ROUTE")

if [[ -z "$IFACE" ]]; then
  echo "❌ Không xác định được interface IPv6 mặc định từ: $DEFAULT_V6_ROUTE" >&2
  exit 1
fi

echo "1) Phát hiện thông tin mạng IPv6 (H2)"
echo "   Default route : $DEFAULT_V6_ROUTE"
echo "   Interface     : $IFACE"
echo "   Gateway IPv6  : ${GW_V6:-<on-link / không có via>}"

# Chọn ipv6_base ưu tiên: scope global, không temporary, không deprecated, không tentative
ADDR_INFO=$(python3 - "$IFACE" "$SUBNET_OVERRIDE" <<'PY'
import ipaddress
import json
import subprocess
import sys

iface = sys.argv[1]
subnet_override = sys.argv[2]

raw = subprocess.check_output(["ip", "-j", "-6", "addr", "show", "dev", iface, "scope", "global"], text=True)
data = json.loads(raw)
candidates = []

for link in data:
    for ai in link.get("addr_info", []):
        if ai.get("family") != "inet6":
            continue
        local = ai.get("local")
        plen = ai.get("prefixlen")
        if not local or plen is None:
            continue
        addr = ipaddress.IPv6Address(local)
        if addr.is_link_local or addr.is_loopback or addr.is_multicast:
            continue
        is_temp = bool(ai.get("temporary", False))
        is_dep = bool(ai.get("deprecated", False))
        is_tent = bool(ai.get("tentative", False))
        is_dynamic = bool(ai.get("dynamic", False))
        # Điểm ưu tiên thấp hơn = tốt hơn
        score = (
            1 if is_tent else 0,
            1 if is_dep else 0,
            1 if is_temp else 0,
            1 if is_dynamic else 0,
            plen,  # ưu tiên prefix rộng hơn (/48, /56, /64 trước /128)
        )
        candidates.append((score, local, int(plen)))

if not candidates:
    print(json.dumps({"error": f"Không tìm thấy địa chỉ IPv6 global trên {iface}"}))
    sys.exit(0)

candidates.sort(key=lambda x: x[0])
_, base_ip, base_plen = candidates[0]

if subnet_override:
    net = ipaddress.IPv6Network(subnet_override, strict=False)
else:
    net = ipaddress.IPv6Network(f"{base_ip}/{base_plen}", strict=False)

print(json.dumps({
    "base_ip": base_ip,
    "base_plen": base_plen,
    "subnet": str(net),
    "prefixlen": net.prefixlen,
    "total_global_addrs": len(candidates),
}))
PY
)

if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if 'error' not in d else 1)" "$ADDR_INFO"; then
  :
else
  ERR_MSG=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['error'])" "$ADDR_INFO")
  echo "❌ $ERR_MSG" >&2
  exit 1
fi

IPV6_BASE=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['base_ip'])" "$ADDR_INFO")
SUBNET=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['subnet'])" "$ADDR_INFO")
PREFIXLEN=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['prefixlen'])" "$ADDR_INFO")
TOTAL_V6=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['total_global_addrs'])" "$ADDR_INFO")

echo "   ipv6_base     : $IPV6_BASE"
echo "   Detected CIDR : $SUBNET (prefix /$PREFIXLEN)"
echo "   Global v6 now : $TOTAL_V6 địa chỉ"

if (( PREFIXLEN >= 124 )); then
  echo "❌ Prefix /$PREFIXLEN quá nhỏ (từ chối /124–/128)." >&2
  echo "   Nếu nhà cung cấp cấp routed /64 hoặc /56 riêng, hãy chạy lại với --subnet <prefix>/<len>." >&2
  exit 1
fi
echo "   ✅ Prefix /$PREFIXLEN hợp lệ để cấp phát pool IPv6."
echo ""

# Sinh 2 IP thử nghiệm ngẫu nhiên trong prefix (tránh base, gw, anycast ::0, RFC5453)
TEST_IPS=$(python3 - "$SUBNET" "$IPV6_BASE" "${GW_V6:-}" <<'PY'
import ipaddress
import secrets
import sys

net = ipaddress.IPv6Network(sys.argv[1], strict=False)
base = ipaddress.IPv6Address(sys.argv[2])
gw = ipaddress.IPv6Address(sys.argv[3]) if sys.argv[3] else None

def gen_one(exclude):
    host_bits = 128 - net.prefixlen
    for _ in range(1000):
        offset = secrets.randbits(host_bits)
        # Tránh IID == 0 (subnet-router anycast) và dải RFC 5453 cuối cùng
        iid = offset & ((1 << 64) - 1)
        if iid == 0 or iid >= 0xFDFFFFFFFFFFFF80:
            continue
        cand = ipaddress.IPv6Address(int(net.network_address) | offset)
        if cand in exclude:
            continue
        return cand
    raise RuntimeError("Không sinh được IPv6 thử nghiệm hợp lệ")

excl = {base}
if gw:
    excl.add(gw)
ip1 = gen_one(excl)
excl.add(ip1)
ip2 = gen_one(excl)
print(f"{ip1} {ip2}")
PY
)
read -r TEST_IP_ONLINK TEST_IP_ROUTED <<< "$TEST_IPS"

# -----------------------------------------------------------------------------
# 2. Kiểm chứng C1 & F2: onlink với preferred_lft 0 valid_lft forever nodad noprefixroute
# -----------------------------------------------------------------------------
echo "2) Kiểm chứng chế độ onlink (C1 & F2: RFC 6724 source selection)"
echo "   Thử thêm IP tạm: ${TEST_IP_ONLINK}/128 (valid_lft forever preferred_lft 0 nodad noprefixroute)"

ONLINK_OK=false
ADDED_ONLINK_CIDR="${TEST_IP_ONLINK}/128"
if ip -6 addr replace "$ADDED_ONLINK_CIDR" dev "$IFACE" valid_lft forever preferred_lft 0 nodad noprefixroute 2>/dev/null; then
  ADDR_LINE=$(ip -6 addr show dev "$IFACE" to "$TEST_IP_ONLINK" || true)
  ROUTE_SRC=$(ip -6 route get "$PROBE_TARGET_V6" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i=="src"){print $(i+1); exit}}' || true)

  echo "   Trạng thái IP : $(tr '\n' ' ' <<< "$ADDR_LINE" | sed 's/  */ /g')"
  echo "   Default src   : ${ROUTE_SRC:-<none>} (kỳ vọng: $IPV6_BASE)"

  IS_DEPRECATED=false
  if grep -q "deprecated" <<< "$ADDR_LINE" || grep -q "preferred_lft 0sec" <<< "$ADDR_LINE"; then
    IS_DEPRECATED=true
  fi

  if [[ "$IS_DEPRECATED" == true && "$ROUTE_SRC" == "$IPV6_BASE" ]]; then
    echo "   ✅ C1/F2 PASS: IP proxy mang cờ deprecated, OS vẫn giữ nguồn mặc định = $IPV6_BASE."
  else
    echo "   ⚠️  C1/F2 CẢNH BÁO: deprecated=$IS_DEPRECATED, route src=$ROUTE_SRC (kỳ vọng $IPV6_BASE)."
  fi

  # Kiểm tra outbound thật bằng IPv6 onlink vừa gán
  echo "   Đang kiểm tra kết nối TCP IPv6 outbound từ ${TEST_IP_ONLINK}..."
  if python3 - "$TEST_IP_ONLINK" "$PROBE_TARGET_V6" <<'PY'
import socket, sys
src_ip, dst_ip = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(5.0)
try:
    s.bind((src_ip, 0))
    s.connect((dst_ip, 443))
    print("OK")
except Exception as e:
    print(f"FAIL: {e}", file=sys.stderr)
    sys.exit(1)
finally:
    s.close()
PY
  then
    ONLINK_OK=true
    echo "   ✅ Outbound IPv6 (onlink) từ $TEST_IP_ONLINK -> [$PROBE_TARGET_V6]:443 THÀNH CÔNG!"
  else
    echo "   ❌ Outbound IPv6 (onlink) thất bại (có thể VPS cần NDP proxy hoặc prefix chưa được route)."
  fi

  ip -6 addr del "$ADDED_ONLINK_CIDR" dev "$IFACE" 2>/dev/null || true
  ADDED_ONLINK_CIDR=""
else
  echo "   ❌ Không thể thêm địa chỉ IPv6 bằng ip -6 addr replace ... nodad noprefixroute."
fi
echo ""

# -----------------------------------------------------------------------------
# 3. Kiểm chứng F3: routed (AnyIP + IPV6_FREEBIND) an toàn với auto-rollback 10s
# -----------------------------------------------------------------------------
echo "3) Kiểm chứng chế độ routed (AnyIP + per-socket IPV6_FREEBIND, F3 safety)"

GW_IN_PREFIX=$(python3 - "$SUBNET" "${GW_V6:-}" <<'PY'
import ipaddress, sys
net = ipaddress.IPv6Network(sys.argv[1], strict=False)
gw_s = sys.argv[2]
if not gw_s:
    print("no")
    sys.exit(0)
gw = ipaddress.IPv6Address(gw_s)
print("yes" if gw in net else "no")
PY
)

ROUTED_OK=false
ROUTED_REASON=""

if [[ "$SKIP_ROUTED" == true ]]; then
  ROUTED_REASON="Bỏ qua theo cờ --skip-routed"
  echo "   ⏭️  $ROUTED_REASON"
elif [[ "$GW_IN_PREFIX" == "yes" ]]; then
  ROUTED_REASON="TỪ CHỐI AN TOÀN (F3): Default gateway ($GW_V6) nằm trong prefix $SUBNET — add local route sẽ biến gateway thành local gây mất mạng IPv6!"
  echo "   🛡️  $ROUTED_REASON"
else
  echo "   Gateway ($GW_V6) nằm ngoài $SUBNET -> đủ điều kiện thử nghiệm transactional (${ROLLBACK_SEC}s auto-rollback)."
  ROLLBACK_MARKER=$(mktemp /tmp/v6node-probe-rollback.XXXXXX)
  # Khởi chạy bộ đếm auto-rollback TRƯỚC khi thêm local route
  (
    sleep "$ROLLBACK_SEC"
    if [[ -f "$ROLLBACK_MARKER" ]]; then
      ip -6 route del local "$SUBNET" dev lo 2>/dev/null || true
      rm -f "$ROLLBACK_MARKER"
    fi
  ) &
  ROLLBACK_PID=$!

  ADDED_LOCAL_ROUTE="$SUBNET"
  if ip -6 route replace local "$SUBNET" dev lo 2>/dev/null; then
    echo "   Đã tạm thêm: ip -6 route replace local $SUBNET dev lo (auto-rollback sau ${ROLLBACK_SEC}s)"
    echo "   Đang thử kết nối TCP IPv6 với IPV6_FREEBIND từ IP chưa gán NIC: $TEST_IP_ROUTED..."

    if python3 - "$TEST_IP_ROUTED" "$PROBE_TARGET_V6" <<'PY'
import socket, sys
src_ip, dst_ip = sys.argv[1], sys.argv[2]
IPV6_FREEBIND = 78  # Linux uapi/linux/in6.h
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(5.0)
try:
    s.setsockopt(socket.IPPROTO_IPV6, IPV6_FREEBIND, 1)
    s.bind((src_ip, 0))
    s.connect((dst_ip, 443))
    print("OK")
except Exception as e:
    print(f"FAIL: {e}", file=sys.stderr)
    sys.exit(1)
finally:
    s.close()
PY
    then
      ROUTED_OK=true
      ROUTED_REASON="AnyIP local route + IPV6_FREEBIND hoạt động 100% (xoay IP thuần userspace, 0 netlink churn)"
      echo "   ✅ Outbound IPv6 (routed + IPV6_FREEBIND) từ $TEST_IP_ROUTED THÀNH CÔNG!"
    else
      ROUTED_REASON="Router upstream gửi NDP trực tiếp (on-link) thay vì route cả subnet về VPS — không dùng được routed"
      echo "   ℹ️  Outbound IPv6 (routed) không nhận phản hồi -> VPS này là mạng on-link."
    fi

    # Rollback ngay sau khi test xong (để hệ thống hoàn toàn sạch sẽ)
    ip -6 route del local "$SUBNET" dev lo 2>/dev/null || true
    ADDED_LOCAL_ROUTE=""
    rm -f "$ROLLBACK_MARKER"
    kill "$ROLLBACK_PID" 2>/dev/null || true
    wait "$ROLLBACK_PID" 2>/dev/null || true
    ROLLBACK_PID=""
    echo "   🧹 Đã gỡ local route thử nghiệm và hủy timer rollback."
  else
    ROUTED_REASON="Không thể thêm local route cho $SUBNET dev lo"
    echo "   ⚠️  $ROUTED_REASON"
  fi
fi
echo ""

# -----------------------------------------------------------------------------
# 4. Kiểm tra môi trường hệ thống (sysctl, ulimit, 3proxy cũ)
# -----------------------------------------------------------------------------
echo "4) Kiểm tra môi trường hệ thống"
RESERVED_PORTS=$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || echo "<unknown>")
NOFILE_LIMIT=$(ulimit -n 2>/dev/null || echo "<unknown>")
echo "   ip_local_reserved_ports : ${RESERVED_PORTS:-<rỗng>}"
echo "   ulimit -n hiện tại      : $NOFILE_LIMIT"
if [[ -f /usr/local/3proxy/conf/3proxy.cfg ]]; then
  echo "   Phát hiện 3proxy cũ     : /usr/local/3proxy/conf/3proxy.cfg (có thể migrate bằng: sudo v6node import-3proxy)"
else
  echo "   Phát hiện 3proxy cũ     : Không"
fi
echo ""

# -----------------------------------------------------------------------------
# 5. Kết luận & Khuyến nghị Driver
# -----------------------------------------------------------------------------
echo "======================================================================"
echo "  KẾT LUẬN PROBE"
echo "======================================================================"
if [[ "$ROUTED_OK" == true ]]; then
  echo "✅ KHUYẾN NGHỊ DRIVER : routed  (AnyIP + IPV6_FREEBIND)"
  echo "   Lý do              : $ROUTED_REASON"
  echo "   Subnet             : $SUBNET (interface $IFACE, base $IPV6_BASE)"
elif [[ "$ONLINK_OK" == true ]]; then
  echo "✅ KHUYẾN NGHỊ DRIVER : onlink  (netlink AddrReplace + preferred_lft 0)"
  echo "   Lý do              : $ROUTED_REASON"
  echo "   Subnet             : $SUBNET (interface $IFACE, base $IPV6_BASE)"
else
  echo "❌ CẢ HAI CHẾ ĐỘ ĐỀU KHÔNG KẾT NỐI ĐƯỢC IPv6 OUTBOUND"
  echo "   Kiểm tra firewall/provider routing hoặc thử chỉ định --subnet <routed_prefix>/<len>."
  exit 2
fi
echo "======================================================================"
