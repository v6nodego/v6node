# Kế hoạch Kiến trúc & Triển khai: NAT Exit Node (Windows / Linux) & Relay Node ("Node hỗ trợ")

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/relaytunnel`, `internal/netmgr`, `internal/proxyengine`, `internal/agent`, `internal/tray`, `internal/model`, `internal/db`, `internal/hub`, `web/`, `scripts/`, `.github/workflows/ci-release.yml`

---

## 1. Tổng quan Kiến trúc (Data Plane tách khỏi Control Plane)

- **Data Plane đi trực tiếp 1 chặng (peer-to-peer mã hóa)** giữa **Relay Node (VPS công cộng)** và **Exit Node (Windows / Linux sau router NAT / CGNAT, 0 port inbound)** — **KHÔNG đi qua `v6node-hub` hay Cloudflare Tunnel**. Khi Hub bảo trì hoặc mất kết nối, toàn bộ proxy qua Relay vẫn chạy bình thường.
- **Central Hub (`v6node-hub`)** chỉ làm **Control Plane**: cấp khóa Ed25519, ghép cặp Relay ↔ Exit, điều phối tạo/xoay/xóa port, hiển thị Web UI & Mirror DB.

### 4 loại dịch vụ (`NodeKind`) trong cùng 1 binary `v6node` (`CGO_ENABLED=0`)

| `NodeKind` | Lệnh / Service | Nơi chạy | Quyền hệ thống | Vai trò |
| --- | --- | --- | --- | --- |
| `ipv6` | `v6node.service` | VPS Linux có IPv6 | `CAP_NET_ADMIN` | Proxy IPv6 trực tiếp |
| `vpn` | `v6node-vpn.service` | VPS Linux (chỉ cần IPv4) | 0 capabilities | VPN Geo-IPv4 (`sing-box` / MicroWARP) |
| `relay` | `v6node-relay.service` (`v6node relay-agent`) | VPS Linux công cộng (chỉ cần IPv4) | **0 capabilities** (chỉ mở port `>= 1024`, mặc định `50000+`) | Mở cổng proxy công cộng, xác thực client, mở cổng tunnel `8443` (UDP QUIC + TCP TLS/yamux) nhận kết nối từ Exit Node |
| `exit` | `v6node-exit` (`v6node exit-agent` + `v6node tray` trên Windows; `v6node-exit.service` trên Linux) | Máy Windows / Linux sau router NAT (**0 port inbound**) | Windows: Service/Admin (multi-IPv6) hoặc User thường (IPv4/Base IPv6). Linux: `CAP_NET_ADMIN` (multi-IPv6) hoặc 0 cap (IPv4) | Mở tunnel outbound tới Relay Node, quản lý địa chỉ IPv6 cục bộ & dial ra Internet |

---

## 2. Giao thức Tunnel Dual-Stack (`QUIC UDP` + `TLS 1.3 Pooled yamux TCP`) & Split-Engine

1. **Dual-Stack Auto-Fallback (`QUIC-first + TCP Fallback`)**:
   - `Relay Node` mở cùng 1 port `:8443` trên cả **UDP (QUIC — `github.com/quic-go/quic-go`, MIT, `CGO_ENABLED=0`)** và **TCP (TLS 1.3 + Pooled `yamux` 2–4 kết nối song song)**.
   - `Exit Node` hỗ trợ `-relay-transport=auto|quic|tcp` (mặc định `auto`): thử QUIC UDP trước (triệt tiêu TCP-over-TCP Head-of-Line blocking trên Wi-Fi/4G/xuyên quốc tế), tự fallback ngay sang TCP TLS+Pooled `yamux` nếu router/firewall chặn UDP.
2. **Xác thực Mutual Ed25519 + TLS 1.3 Channel Binding (`ExportKeyingMaterial`)**:
   - Dùng chung 1 giao thức handshake xác thực hai chiều cho cả QUIC và TCP, gắn chặt chữ ký Ed25519 vào `TLS_EKM` để chống MITM tuyệt đối mà không cần cấp chứng chỉ CA thủ công.
3. **Split-Engine + Slot Indirection**:
   - Relay Node tái sử dụng `proxyengine.Engine` (`BackendRelay`) để xác thực `user:pass`, kiểm tra allowlist & brute-force ngay tại VPS Relay (chặn rác trước khi tốn băng thông nhà), gửi frame `DIAL(slot_id, dst_host, dst_port)` (không phân giải DNS tại Relay → 0 DNS leak, chỉ 1 RTT).
   - Exit Node tra cứu `slot_id` cục bộ → chạy `SSRFGuard` (bảo vệ mạng LAN nhà `192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `fe80::/10`, `127.0.0.0/8`, port 25) → dùng `EgressDialer` phân giải DNS tại ISP nhà và dial từ đúng IPv6/IPv4.
   - Khi router nhà đổi prefix IPv6 `/64` động, Exit tự rebind toàn bộ `exit_slots` cục bộ mà không cần sửa cấu hình trên Relay.

---

## 3. Hỗ trợ Đa IPv6, IPv4 & System Tray trên Windows / Linux

- **`WindowsNetDriver` (`internal/netmgr/windows_iphlpapi_windows.go`)**: Thuần Go (`CGO_ENABLED=0`) gọi Win32 `iphlpapi.dll` (`GetBestRoute2`, `CreateUnicastIpAddressEntry` với `SkipAsSource=1` + `PreferredLifetime=0`, `DeleteUnicastIpAddressEntry`, `NotifyUnicastIpAddressChange`, chờ DAD song song).
- **`IPv4OnlyDriver` (`internal/netmgr/ipv4_only.go`)**: Graceful fallback cho Windows/Linux không có IPv6 hoặc chạy không quyền Admin/`CAP_NET_ADMIN`.
- **`ProbeIPv6Multi` (`internal/netmgr/probe.go`)**: Tự kiểm chứng thực tế router có định tuyến IPv6 phụ trong `/64` hay không.
- **Windows System Tray thuần Go (`internal/tray/tray_windows.go`)**: Win32 `Shell_NotifyIconW` + `CreatePopupMenu`, hỗ trợ cả **Windows Service (`v6node-exit`) + Tray Companion (`v6node.exe tray`)** (vượt Session 0 Isolation) lẫn **Portable Tray (`v6node.exe exit-agent --tray`)**.

---

## 4. Schema, Saga Atomic & Kiểm thử

- **Hub DB**: `relay_attachments`, `exit_pending_cleanups`, cột `relay_exit_node_id` & `relay_exit_slot_id` trên `hub_node_proxies`.
- **Saga Tạo / Xoay / Xóa Proxy**: Tạo slot trên Exit → mở port (`>= 1024`) trên Relay (tự rollback Exit nếu Relay lỗi); xoay IP trực tiếp tại Exit giữ nguyên port & `user:pass` trên Relay; dọn IPv6 mồ côi khi Exit online trở lại.
- **E2E Tests (`internal/hub/relay_e2e_test.go`)**: QUIC + TCP fallback, chặn SSRF mạng LAN, không rò DNS tại Relay, nhiều IPv6 + xoay IP, đổi prefix `/64`, Hub offline data plane vẫn chạy, pending cleanup khi Exit offline.
- **CI & Installers**: `scripts/install-node.sh` (`RELAY_ONLY=1`, `WITH_RELAY=1`, `EXIT_ONLY=1`), `scripts/install-exit.ps1`, và build `v6node-windows-amd64.exe` trong `.github/workflows/ci-release.yml`.
