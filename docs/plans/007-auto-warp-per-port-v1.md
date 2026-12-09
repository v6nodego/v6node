# Kế hoạch Triển khai: 1-Click Auto Cloudflare WARP (Tự Khởi Tạo & Tự Quản Lý Credential Theo Từng Port, 0 Cần Lease)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model/types.go`, `internal/db/node_repo.go`, `internal/agent/vpn_service.go`, `internal/hub/vpn_e2e_test.go`, `web/src/components/NodeDetailView.tsx`
- **Liên quan**: Kế thừa Pure-Go In-Process WARP Engine ([005-warp-inprocess-engine-v1.md](005-warp-inprocess-engine-v1.md)); giữ nguyên mô hình Tài khoản VPN + Lease cho WARP+ License Key, Manual Key, MicroWARP Sidecar và các VPN trả phí khác.

---

## 1. Động lực & Quyết định Thiết kế

Khác với VPN trả phí (HMA, NordVPN, ExpressVPN, Surfshark, ZoogVPN — giới hạn chặt số thiết bị nên cần Hub quản lý tài khoản và cấp `seat_budget` Lease), **Cloudflare WARP Free** miễn phí và hỗ trợ đăng ký thiết bị hoàn toàn tự động qua API `POST /v0a2158/reg`.

Quyết định kiến trúc: **Mỗi port 1 device WARP riêng (độc lập tuyệt đối), do chính VPN Node tự đăng ký và tự quản lý mã hóa cục bộ trong `node.db`**.

1. **UX 1 bước duy nhất:** Mở modal **Tạo VPN Proxy** trên bất kỳ VPN Node nào (kể cả khi Node chưa có bất kỳ Hub Lease nào), chọn **`⚡ Cloudflare WARP Free (Tự khởi tạo từng port — 0 cần Lease)`**, nhập số lượng port → bấm **Tạo**.
2. **Độc lập tuyệt đối từng port:** Mỗi port có `PrivateKey`, `device_id`, và 3-byte `reserved` (`client_id`) riêng → không bao giờ đụng phiên WireGuard, không ảnh hưởng chéo giữa các port, xóa port là dọn sạch 1-1 không cần reference counting.
3. **Phân tán IP đăng ký & Data Plane độc lập:** Chính VPS Node tự gọi `warp.RegisterDevice` bằng IP của nó (tránh làm IP của Central Hub dính rate-limit `429` khi tạo trên nhiều VPS), và khi Hub mất kết nối/bảo trì thì Node vẫn tự khởi động lại, xoay endpoint hoặc tái đăng ký được.
4. **Chống rate-limit `429` khi tạo bulk:** Tạo hàng loạt (vd 20–30 port) trả về `201 Created` ngay lập tức (không timeout HTTP); bước đăng ký WARP chạy nền lười (`lazy`) trong `portSupervisorLoop` sau `StartQueue`, qua mutex giãn cách (`WARPRegInterval`, mặc định `800ms`) rồi lưu mã hóa AES-256-GCM bằng `node-master.key`.
5. **Tái sử dụng bảng `vpn_leases` (`owner = 'node'`) sẵn có:**
   - Lease cục bộ có ID xác định `auto-warp:<port>` (`owner = 'node'`, `seat_budget = 2` để Blue/Green make-before-break luôn đủ slot).
   - `SyncHubVPNLeases` vốn chỉ ghi đè `owner = 'hub'` nên các port `auto-warp:*` **không bao giờ bị Hub sync xóa hay thu hồi nhầm**.
   - `DeleteProxies` tự động gọi `DeleteLocalVPNLease` để dọn sạch `auto-warp:<port>` khỏi `node.db`.
   - `RestoreFromHub` tự tái tạo lease cục bộ rỗng cho mọi port `auto-warp:*` được khôi phục để VPS mới tự đăng ký lại credential WARP sạch sẽ.

---

## 2. Thiết kế Chi tiết

### 2.1. Model (`internal/model/types.go`)
- Thêm hằng số:
  - `AutoWARPLeasePrefix = "auto-warp:"`
  - `AutoWARPLeaseSentinel = "auto-warp"`
- Bổ sung vào `CreateVPNProxyRequest`:
  - `AutoWARP bool` (`json:"auto_warp,omitempty"`)
  - `WARPEndpoint string` (`json:"warp_endpoint,omitempty"`) — tùy chọn ép endpoint IPv4:PORT riêng cho các port auto-WARP.

### 2.2. Node SQLite Repo (`internal/db/node_repo.go`)
- Thêm `DeleteLocalVPNLease(ctx, leaseID)` (`DELETE FROM vpn_leases WHERE id = ? AND owner = 'node'`).
- Giữ nguyên `UpsertLocalVPNLease` (`owner = 'node'`, mã hóa AES-256-GCM bằng `node-master.key`) và `SyncHubVPNLeases` (`WHERE owner = 'hub'`).

### 2.3. VPN Agent (`internal/agent/vpn_service.go`)
- Thêm vào `VPNConfig`: `WARPAPIBase string` (mặc định dùng `warp.DefaultAPIBase`, overridable trong test) và `WARPRegInterval time.Duration` (mặc định `800ms`).
- **`CreateVPNProxies`**:
  - Nhận diện chế độ Auto-WARP khi `req.AutoWARP || strings.EqualFold(req.LeaseID, model.AutoWARPLeaseSentinel)`.
  - Kiểm tra quota `max_proxies`, chuẩn hóa tùy chọn `req.WARPEndpoint` (hoặc `req.ServerIP`) qua `warp.NormalizeEndpoint`.
  - Cấp phát port trống; với từng port tạo local lease `auto-warp:<port>` (`owner='node'`, `seat_budget=2`, `DerivedSecretJSON=""`, lưu `custom_endpoint` trong `Meta`), gán endpoint ban đầu phân tán từ `warp.DefaultAnycastEndpoints` (hoặc `custom_endpoint`), bind listener kill-switch (`upstream=nil`), lưu batch và chạy `launchPortSupervisor`.
- **`ensureAutoWARPSecret(ctx, lease)`**:
  - Gọi trong `startAndVerifySlot` (trước khi `DecodeWARPSecret`).
  - Nếu là lease `auto-warp:*` chưa có `DerivedSecretJSON`: khóa `s.warpRegMu`, giãn cách theo `WARPRegInterval`, kiểm tra lại DB (double-check), gọi `warp.RegisterDevice`, lưu mã hóa vào `vpn_leases` qua `UpdateVPNLeaseSecret`, và cập nhật `lease.DerivedSecretJSON`.
- **`pickServerForLease`**:
  - Hỗ trợ an toàn khi `auto-warp:*` chưa đăng ký xong (`DerivedSecretJSON == ""`), dùng `Meta["custom_endpoint"]` hoặc `warp.DefaultAnycastEndpoints`.
- **`DeleteProxies` & `RestoreFromHub`**:
  - Xóa port `auto-warp:*` → xóa luôn lease cục bộ khỏi `node.db`.
  - Khôi phục node (`RestoreFromHub`) → tự tái tạo local lease `auto-warp:<port>` và kích hoạt lại `launchPortSupervisor`.

### 2.4. Web UI (`web/src/components/NodeDetailView.tsx`)
- Bỏ màn hình chặn khi `vpnLeases.length === 0` trong modal **Tạo VPN Geo-IPv4 Proxy**.
- Luôn hiển thị lựa chọn **`⚡ Cloudflare WARP Free (Tự khởi tạo từng port — 0 cần Lease)`** (`value="auto-warp"`) trong dropdown nguồn VPN (mặc định chọn sẵn nếu Node chưa có Hub Lease).
- Khi chọn `auto-warp`: ẩn ô chọn vị trí/chiến lược xoay Geo, hiện ghi chú ngắn gọn về Pure-Go in-process (`0 sing-box`) + ô nhập tùy chọn `Custom Endpoint IP:PORT`.
- Khi hiển thị bảng proxy: hiển thị nhãn gọn `WARP (Auto)` cho các port `auto-warp:*`.

---

## 3. Kế hoạch Kiểm thử

1. **Hub + Agent E2E (`TestHubAutoWARPNoLeaseE2E` trong `internal/hub/vpn_e2e_test.go`):**
   - Khởi tạo VPN Node **chưa có bất kỳ Tài khoản VPN hay Hub Lease nào** (`0 accounts`, `0 leases`).
   - Gọi `POST /api/v1/nodes/{id}/vpn/proxies` với `auto_warp: true, count: 2`.
   - Xác minh:
     - Trả `201 Created` tức thì, mỗi port có lease riêng `auto-warp:<port>` và **2 `device_id` / `client_id` khác nhau** (độc lập 1-1).
     - **0 tiến trình `sing-box`** được spawn.
     - Cả 2 port đều đạt `online` và truyền HTTP traffic thật qua `ChainDialer` → `NativeTunnel.DialContext`.
     - Khi Hub đẩy `SyncHubLeases` (rỗng), cả 2 port `auto-warp:*` **không bị ảnh hưởng / không bị thu hồi**.
     - Khi xóa 1 port, local lease `auto-warp:<port>` tương ứng bị xóa sạch khỏi `node.db` trong khi port còn lại vẫn sống bình thường.
2. **Build & Cross-compile:**
   - `cd web && npm run build`
   - `go test ./...`
   - `CGO_ENABLED=0 GOOS=linux GOARCH=amd64/arm64` build kiểm chứng.
