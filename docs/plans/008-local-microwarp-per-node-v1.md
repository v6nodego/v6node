# Kế hoạch Triển khai: Chuyển `MicroWARP Sidecar` về Cấu hình Cục bộ Trực tiếp Trên VPN Node (0 Cần Tài khoản / Lease trên Hub)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model/types.go`, `internal/agent/vpn_service.go`, `internal/hub/vpn_e2e_test.go`, `web/src/components/NodeDetailView.tsx`, `web/src/components/VPNAccountsView.tsx`, `README.md`
- **Liên quan**: Tiếp nối [003-warp-microwarp-integration.md](003-warp-microwarp-integration.md) và [007-auto-warp-per-port-v1.md](007-auto-warp-per-port-v1.md).

---

## 1. Động lực & Quyết định Thiết kế

`ccbkkb/MicroWARP` là một **container/dịch vụ sidecar chạy cục bộ (`127.0.0.1:1080`) trên từng VPS cụ thể**, không phải tài khoản VPN trả phí dùng chung toàn cụm hay cần kiểm soát `max_concurrent` / `partition` từ Central Hub.

Đưa `MicroWARP Sidecar` vào trực tiếp modal **Tạo VPN Proxy** trên từng VPN Node mang lại:
1. **Đúng bản chất tài nguyên cục bộ:** Chỉ định `127.0.0.1:<port>` (và auth tùy chọn) ngay trên đúng VPS có chạy container MicroWARP, kèm lệnh `docker run` copy 1-click ngay tại chỗ (mặc định `MASQUE HTTP/3`, tự kèm `-e ALLOW_NO_AUTH=1` hoặc `-e SOCKS_USER/SOCKS_PASS`).
2. **Thao tác 1 bước (0 cần tạo Account / cấp Lease trên Hub):** Tương tự `Auto Cloudflare WARP`, lưu local node-owned lease `local-microwarp:<port>` (`owner = 'node'`) mã hóa AES-256-GCM trong `node.db`.
3. **Mục "Tài khoản VPN" trên Hub sạch & đúng nghĩa:** Chỉ quản lý các tài khoản/khóa dùng chung toàn cụm (`HMA`, `NordVPN`, `ExpressVPN`, `ZoogVPN`, `Surfshark`, `Cloudflare WARP+ / Manual`, `File .conf/.ovpn`), đồng thời hướng dẫn rõ rằng `WARP Free (Auto)` và `MicroWARP Sidecar` tạo thẳng tại từng VPN Node.
4. **Tương thích ngược 100%:** Các tài khoản/lease/proxy `microwarp` đã tạo trước đó trên Hub vẫn hiển thị và chạy hoàn toàn bình thường.

---

## 2. Thiết kế Chi tiết

### 2.1. Model (`internal/model/types.go`)
- Thêm hằng số:
  - `LocalMicroWARPLeasePrefix = "local-microwarp:"`
  - `LocalMicroWARPLeaseSentinel = "local-microwarp"`
- Bổ sung vào `CreateVPNProxyRequest`:
  - `LocalMicroWARP bool` (`json:"local_microwarp,omitempty"`)
  - `MicroWARPSocksAddr string` (`json:"microwarp_socks_addr,omitempty"`)
  - `MicroWARPProtocol string` (`json:"microwarp_protocol,omitempty"`)
  - `MicroWARPUsername string` (`json:"microwarp_username,omitempty"`)
  - `MicroWARPPassword string` (`json:"microwarp_password,omitempty"`)

### 2.2. VPN Agent (`internal/agent/vpn_service.go`)
- **`CreateVPNProxies`**:
  - Nhận diện `isLocalMicroWARP := req.LocalMicroWARP || strings.EqualFold(strings.TrimSpace(req.LeaseID), model.LocalMicroWARPLeaseSentinel)`.
  - Kiểm tra nghiêm ngặt bằng `microwarp.Validate(...)`: **chỉ cho phép loopback IPv4 (`127.0.0.0/8` / `localhost`)** nhằm chống SSRF tuyệt đối.
  - Với mỗi port được cấp phát: tạo local lease `local-microwarp:<port>` (`owner = 'node'`, `seat_budget = 2`) qua `UpsertLocalVPNLease` (không bị `SyncHubVPNLeases` ghi đè), nối thẳng `ChainDialer → 127.0.0.1:<port>` với **0 tiến trình `sing-box`**.
- **`DeleteProxies` & `RestoreFromHub`**:
  - Xóa port `local-microwarp:*` → tự xóa luôn lease cục bộ trong `node.db` qua `DeleteLocalVPNLease`.
  - Khôi phục node (`RestoreFromHub`) → tự tái tạo local lease cho port `local-microwarp:*` từ `p.VPNServerIP` (nếu hợp lệ loopback) và khởi chạy lại supervisor.

### 2.3. Web UI (`NodeDetailView.tsx` & `VPNAccountsView.tsx`)
- **`NodeDetailView.tsx`:** Thêm tùy chọn **`🐳 MicroWARP Sidecar (Cục bộ trên Node — 127.0.0.1:1080, 0 sing-box)`** ngay dưới `⚡ Cloudflare WARP Free (Tự khởi tạo)` trong modal Tạo VPN Proxy; tích hợp sẵn form cấu hình địa chỉ loopback, chế độ `MASQUE HTTP/3` / `Kernel WireGuard`, auth tùy chọn và khung lệnh `docker run` copy 1-click.
- **`VPNAccountsView.tsx`:** Gỡ lựa chọn tạo mới `MicroWARP Sidecar` khỏi modal *Thêm Tài khoản VPN mới*, bổ sung ghi chú hướng dẫn tạo `WARP Free (Auto)` và `MicroWARP Sidecar` trực tiếp trên từng VPN Node; giữ nguyên hiển thị/quản lý các tài khoản `microwarp` cũ nếu đã tồn tại.

---

## 3. Kiểm thử

- **`TestHubLocalMicroWARPNoLeaseE2E` (`internal/hub/vpn_e2e_test.go`):**
  - Xác minh từ chối non-loopback `8.8.8.8:1080` (`400` SSRF guard).
  - Tạo proxy `local_microwarp: true` trên VPN Node có **0 tài khoản / 0 Hub lease** → xác minh `0 sing-box`, `online`, tunnel HTTP thật với `ATYP=0x03`, miễn nhiễm với `SyncHubLeases(nil)`, và xóa port tự dọn sạch `local-microwarp:<port>` khỏi `node.db`.
- **`cd web && npm run build`**, `go test ./...`, và cross-compile `CGO_ENABLED=0 GOOS=linux GOARCH=amd64/arm64`.
