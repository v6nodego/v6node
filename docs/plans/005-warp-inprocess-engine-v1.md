# Kế hoạch Nâng cấp Cloudflare WARP Native sang Pure-Go In-Process Engine (`0 sing-box`)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/proxyengine/chain_dialer.go`, `internal/vpnbackend/providers/warp/`, `internal/agent/vpn_service.go`, `internal/hub/vpn_e2e_test.go`, `web/src/components/`
- **Liên quan**: Nâng cấp tiếp nối [003-warp-microwarp-integration.md](003-warp-microwarp-integration.md); **giữ nguyên** chế độ `MicroWARP Sidecar`.

---

## 1. Động lực

Ở phiên bản đầu ([003-warp-microwarp-integration.md](003-warp-microwarp-integration.md)), chế độ **Cloudflare WARP (Native)** khởi chạy **1 tiến trình `sing-box 1.14.2` riêng cho mỗi port** (~15–30 MB RAM/port + 1 vòng nhảy loopback SOCKS5).

Mục tiêu nâng cấp lên **Pure-Go In-Process WireGuard Engine**:
1. **0 tiến trình `sing-box`** cho các port `warp` (giảm RAM từ ~20–30 MB/port xuống còn **~1–3 MB/port**).
2. **Không cần cài `sing-box`** vẫn chạy được Cloudflare WARP Native trên bất kỳ VPS nào (kể cả LXC/OpenVZ không có kernel WireGuard).
3. **Giữ nguyên 100% mô hình bảo mật `0 capabilities`** (`v6node-vpn.service`) và **`CGO_ENABLED=0`** (binary tĩnh thuần Go).
4. **Không còn loopback SOCKS5 hop**: `proxyengine.ChainDialer` gọi thẳng `UpstreamTarget.DialContext` vào `gVisor netstack` trong cùng tiến trình Go.
5. **Giữ nguyên toàn bộ bất biến bảo mật**:
   - Chống rò DNS 100% (**C1**): DNS được phân giải trực tiếp **bên trong tunnel WARP** (UDP/TCP tới `1.1.1.1:53` & `1.0.0.1:53` đi qua `netstack` TUN, kèm TTL cache), tuyệt đối không dùng resolver của VPS host.
   - Chống SSRF sau khi phân giải DNS (**C4**): mọi IP nhận từ DNS trong tunnel đều bị kiểm tra qua `SSRFGuard.CheckAddr` (chặn RFC1918, loopback, link-local, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, và IP public của chính VPS host) + chặn mặc định SMTP port 25.
   - Hỗ trợ đầy đủ **3-byte `reserved` header** (`[b0, b1, b2]`) của Cloudflare WARP Free / WARP+ / Manual key.
   - Giữ nguyên Idle Auto-Sleep / Wake-on-Demand & Blue/Green make-before-break khi xoay endpoint.
6. **Giữ nguyên chế độ `MicroWARP Sidecar`** (`provider = microwarp`) cho các VPS muốn dùng Kernel WireGuard (~800 KB RAM) hoặc MASQUE HTTP/3 qua container `ccbkkb/MicroWARP`.

---

## 2. Thiết kế Kỹ thuật

### 2.1. `proxyengine.UpstreamTarget.DialContext` (`internal/proxyengine/chain_dialer.go`)
- Thêm trường tùy chọn `DialContext func(ctx context.Context, host string, port int) (net.Conn, error)` vào `UpstreamTarget`.
- Trong `ChainDialer.DialThrough(ctx, upstream, host, port)`:
  - Luôn thực hiện bước pre-check port 25 và SSRF trên literal IP trước.
  - Nếu `upstream.DialContext != nil`: ủy quyền thẳng cho `upstream.DialContext(ctx, host, port)` (bỏ qua bước dial TCP loopback & bắt tay SOCKS5).
  - Nếu `upstream.DialContext == nil`: giữ nguyên luồng SOCKS5 `ATYP=0x03` như cũ (dùng cho `sing-box` và `MicroWARP Sidecar`).
- Vì cả `proxyengine.Engine` (traffic client) và `vpnbackend.Prober` (kiểm tra Exit IP / connectivity) đều đi qua `ChainDialer.DialThrough`, toàn bộ health check & data plane hoạt động đồng nhất không cần sửa `Engine` hay `Prober`.

### 2.2. Pure-Go In-Process WARP Engine (`internal/vpnbackend/providers/warp/native_tunnel.go`)
- Thư viện thuần Go: `golang.zx2c4.com/wireguard` (`device`, `conn`, `tun/netstack`), tương thích Go 1.24 và `CGO_ENABLED=0`.
- **`warpReservedBind`**: wrapper bọc `conn.NewDefaultBind()` (hỗ trợ cả `conn.Bind` chuẩn):
  - `Send`: ghi đè 3 byte `buf[1..3] = reserved[0..2]` trên mọi gói tin WireGuard đi ra (`type 1..4`) trước khi gửi UDP tới Cloudflare Anycast endpoint.
  - `ReceiveFunc`: xóa sạch 3 byte `buf[1..3] = 0` trên mọi gói tin đi vào trước khi đưa vào `device.Device`.
- **In-Tunnel DNS Resolver (`resolveInTunnel`)**:
  - Gửi truy vấn DNS chuẩn RFC 1035 (A record, fallback AAAA nếu cần) qua `tnet.DialContext(ctx, "udp", "1.1.1.1:53")` / `1.0.0.1:53` (fallback TCP nếu bị truncate `TC=1`), kèm cache TTL (tối đa 5 phút, tối thiểu 15 giây, giới hạn số mục chống phình RAM).
  - Không bao giờ gọi `net.DefaultResolver` của hệ điều hành.
- **Post-DNS SSRF & Extra-Denied Guard**:
  - Kiểm tra từng IP đã phân giải qua `SSRFGuard.CheckAddr(ip, port)` và tập `extraDenied` (gồm IPv4 public của VPS host để chống hairpin/SSRF về chính VPS).
- **Quản lý vòng đời (`NativeTunnel`)**:
  - Triển khai đầy đủ interface `vpnbackend.TunnelProcess` (`PID()=0`, `Wait()`, `Logs()`, `Stop()`), đóng gọn `device.Device` + `netstack` TUN trong `Stop()` (idempotent bằng `sync.Once`, không rò goroutine/UDP socket).

### 2.3. Tích hợp vào `VPNService` (`internal/agent/vpn_service.go`)
- Trong `startAndVerifySlot`:
  - `model.VPNProviderMicroWARP`: giữ nguyên Direct Sidecar (`0 sing-box`).
  - `model.VPNProviderWARP`: gọi `s.startWARPNative(ctx, sec, serverIP, extraDenied)` để mở `NativeTunnel` trong cùng tiến trình (`0 sing-box`, `UpstreamTarget.DialContext = nt.DialContext`).
  - Các provider khác (`hma`, `nordvpn`, `expressvpn`, `zoogvpn`, `surfshark`, `file`): giữ nguyên `sing-box 1.14.2`.
- Bổ sung luôn `case model.VPNProviderWARP` và `case model.VPNProviderMicroWARP` vào `validateServerIPForLease` để hỗ trợ truyền `server_ip` thủ công khi tạo port.

---

## 3. Kế hoạch Kiểm thử

1. **Unit & Real Loopback WireGuard E2E (`internal/vpnbackend/providers/warp/native_tunnel_test.go`)**:
   - Xác minh `warpReservedBind` gắn đúng 3 byte `reserved` khi gửi và xóa sạch về `0,0,0` khi nhận.
   - Dựng cặp peer `NativeTunnel` (client) ↔ `wireguard-go` + `netstack` (server giả lập Cloudflare WARP) chạy thật qua UDP `127.0.0.1`:
     - Truyền HTTP/TCP thật qua tunnel.
     - Kiểm tra phân giải DNS **bên trong tunnel** (mock DNS server chạy bên trong `netstack` server) không gọi DNS host.
     - Kiểm tra chặn SSRF khi DNS trả về IP private (`127.0.0.1`, `10.0.0.1`, `169.254.169.254`) hoặc IP public bị chặn (`extraDenied`), và chặn SMTP port 25.
     - Kiểm tra `Stop()` đóng sạch không deadlock/race (`go test -race`).
2. **Hub + Agent E2E (`TestHubWARPAndMicroWARPE2E` trong `internal/hub/vpn_e2e_test.go`)**:
   - Xác minh **cả `warp` Native lẫn `microwarp` Sidecar đều spawn 0 tiến trình `sing-box`**.
   - Xác minh traffic proxy HTTP thật đi qua `warp` Native (`UpstreamTarget.DialContext`) và `microwarp` Sidecar (`ATYP=0x03`).
3. **Web UI & Cross-compile**:
   - `cd web && npm run build`
   - `go test -race ./...`
   - Cross-compile `CGO_ENABLED=0 GOOS=linux GOARCH=amd64/arm64` cho `v6node` và `v6node-hub`.
