# Kế hoạch Thiết kế & Triển khai: Chuyển đổi Nguồn/Vị trí Nóng & Forward Tạm Thời cho VPN Proxy (Plan 009)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model`, `internal/db`, `internal/proxyengine`, `internal/agent`, `internal/hub`, `web/`
- **Liên quan**: Nâng cấp tiếp nối [002-vpn-backend-integration-v1.md](002-vpn-backend-integration-v1.md), [005-warp-inprocess-engine-v1.md](005-warp-inprocess-engine-v1.md), [007-auto-warp-per-port-v1.md](007-auto-warp-per-port-v1.md), và [008-local-microwarp-per-node-v1.md](008-local-microwarp-per-node-v1.md).

---

## 1. Mục tiêu & Bài toán Thực tế

Cho phép giữ nguyên **100% `host:port`, `username:password`, `protocol` và `Quick Rotate Link`** của một cổng VPN Proxy trên `v6node-vpn.service`, nhưng linh hoạt chuyển đổi đầu ra phía sau theo 3 kịch bản:

1. **Đổi Location nóng (Live Geo Switch)**: Chuyển sang quốc gia/thành phố khác trên cùng Lease VPN (Blue/Green make-before-break khi đủ seat & RAM), thao tác nhanh 1-click ngay trên bảng proxy.
2. **Đổi Nguồn / Provider nóng (Live Source Switch)**: Chuyển nóng từ bất kỳ nguồn nào sang bất kỳ nguồn nào khác trên cùng VPN Node (`NordVPN` / `HMA` / `ExpressVPN` / `ZoogVPN` / `Surfshark` / `File` / `WARP+` Lease ↔ **Cloudflare WARP 1-click cục bộ** ↔ **MicroWARP Sidecar cục bộ**) mà không cần xóa/tạo lại port.
3. **Gắn Forward Tạm Thời tới Proxy khác (Temporary Proxy Forward / Override)**:
   - Chọn trực tiếp 1 proxy bất kỳ từ danh sách **Tất cả Proxy (Fleet Mirror)** — gồm **IPv6 Proxy**, **Relay/NAT Exit Proxy**, hoặc **VPN Proxy** trên cùng VPS / VPS khác — HOẶC nhập tay **Proxy ngoài tùy chỉnh** (`SOCKS5` / `HTTP`).
   - Tạm tắt `sing-box` / WARP của port đó (tiết kiệm 100% RAM & nhả 1 seat VPN), nối thẳng qua `ChainDialer` (hỗ trợ cả `SOCKS5 ATYP=0x03` và `HTTP CONNECT`, **0 DNS leak trên VPS VPN**).
   - Bảo toàn nguyên cấu hình VPN gốc để hoàn nguyên 1-click hoặc tự động hoàn nguyên khi hết hạn **TTL** (hoạt động **100% độc lập kể cả khi Central Hub offline**).

---

## 2. Thiết kế Kỹ thuật Chính

1. **`proxyengine.ChainDialer`**:
   - Mở rộng `UpstreamTarget` với `Scheme` (`"socks5"` | `"http"`) và `EnforceUpstreamSSRF` (`bool`).
   - Bổ sung `httpConnectClientHandshake` (gửi `CONNECT host:port HTTP/1.1` nguyên tên miền + `Proxy-Authorization: Basic` + bảo toàn buffered bytes bằng `bufConn`).
   - Chặn SSRF Pivot bằng `net.Dialer.Control` kiểm tra `SSRFGuard.CheckRawAddr` trên IP thực tế của upstream khi `EnforceUpstreamSSRF == true`.
2. **Lưu trữ & Mã hóa**:
   - `proxies` (Node) và `hub_node_proxies` / `hub_node_proxies_staging` (Hub Mirror): thêm cột `forward_json` chỉ chứa **metadata công khai** (`ProxyForwardInfo`: `kind`, `label`, `target_node_id`, `target_port`, `scheme`, `addr`, `expires_at` — **0 password**).
   - `node.db`: thêm bảng `port_forward_overrides` lưu `creds_enc` mã hóa **AES-256-GCM (`node-master.key`)**.
   - Thêm trạng thái `VPNStateForwarding = "forwarding"`.
3. **VPNService (`internal/agent/vpn_service.go`, `internal/agent/vpn_source_forward.go`)**:
   - `SwitchProxySource(ctx, port, req)`: kiểm tra `seat_budget`, `ensureSingBoxReady`, tạo/dọn local lease `auto-warp:` / `local-microwarp:`, reset `vpn_rotate_pool` khi đổi provider, thực hiện Blue/Green swap hoặc restart supervisor.
   - `SetProxyForward` / `ClearProxyForward`: lưu encrypted override, dừng `sing-box`/WARP cũ (nhả seat & RAM), chạy `forwardSupervisorLoop` đo `ExitIP`/`ExitCountry`/`LatencyMs`, tự hoàn nguyên khi hết `expires_at` trong `runVPNScheduler` (kể cả khi Hub offline).
   - Bỏ qua Idle Auto-Sleep & Auto-Rotate khi port đang Forward; từ chối Rotate thủ công/Quick Rotate (`409 Conflict`) khi đang Forward để tránh xoay nhầm.
4. **Central Hub (`internal/hub/`)**:
   - `POST /api/v1/nodes/{id}/proxies/{port}/source`
   - `PUT /api/v1/nodes/{id}/proxies/{port}/forward` (kiểm tra quyền cả 2 node với `mode="fleet"`, chặn self-loop & cycle `A→B→A`, tự giải mã credentials proxy đích phía Hub không lộ ra response, tự dùng `127.0.0.1` khi cùng VPS `(host_id, ipv4_public)`, chặn SSRF với `mode="custom"`).
   - `DELETE /api/v1/nodes/{id}/proxies/{port}/forward`
5. **Web UI (`web/`)**:
   - Modal hợp nhất 3 tab (`VPNSourceForwardModal.tsx`: `Đổi Nguồn / Vị trí`, `Forward Proxy Fleet`, `Forward Ngoài (Custom)` với bộ dán 1 dòng & hẹn giờ TTL) tích hợp trên cả `NodeDetailView.tsx` và `FleetProxiesView.tsx`.

---

## 3. Kiểm thử

- Unit tests `internal/proxyengine/chain_dialer_test.go`: HTTP CONNECT upstream, 0 DNS leak, bảo toàn early bytes (`bufConn`), `EnforceUpstreamSSRF` chặn loopback/LAN/metadata, chặn port 25.
- Hub + Agent E2E `TestHubVPNLiveSourceSwitchAndTempForwardE2E` trong `internal/hub/vpn_e2e_test.go`: đổi Location/Provider/Auto-WARP nóng giữ nguyên `user:pass` & `port`, Fleet forward HTTP CONNECT (0 `sing-box`), chặn self-loop & cycle `A→B→A`, chặn custom SSRF, chặn API key vượt scope node (`403`), Quick Rotate `409`, gỡ thủ công hoàn nguyên VPN gốc, và Hub-offline + TTL tự hoàn nguyên.
