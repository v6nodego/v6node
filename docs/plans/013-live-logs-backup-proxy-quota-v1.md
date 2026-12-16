# Kế hoạch Triển khai (Plan 013): Live Log Viewer, Auto-Backup Định kỳ & Per-Proxy Quota / Speed / IP Whitelist

Kế hoạch này nâng cấp `v6node` theo 2 cụm tính năng lớn:

1. **Vận hành Fleet không cần SSH/Remote**: **Live Log Viewer** trực tiếp trên Web UI (cho cả 4 loại Node & Central Hub) + **Auto-Backup định kỳ** có xoay vòng local, mã hóa AES-256-GCM và tự động gửi Telegram / Cloudflare R2 / S3.
2. **Quản lý Hạn mức & Kiểm soát truy cập theo từng Proxy**: **Hạn sử dụng (`expires_at`)** + **Giới hạn băng thông (`GB`) bền vững qua restart** + **Giới hạn tốc độ (`Mbps`)** + **IP Whitelist Auth (4 chế độ)** — thực thi trực tiếp tại Data Plane của Node (chạy 100% offline-safe kể cả khi mất kết nối Hub).

> **Lưu ý kiến trúc**: Giữ nguyên 100% bất biến `CGO_ENABLED=0`, 0 dependency nặng, 0 quyền root trên `v6node-vpn`/`v6node-relay`, chống SSRF, và không log/lộ plaintext secret.

---

## Phần 1: Live Log Viewer (Xem Log Trực tiếp Trên Web UI)

### 1.1. Kiến trúc Ring Buffer & Che bí mật tự động (`internal/logbuf/`)
Thay vì phụ thuộc `journalctl` (đòi quyền root/systemd, không chạy trên Windows/Docker), mọi daemon (`v6node`, `v6node-vpn`, `v6node-relay`, `v6node-exit`) và `v6node-hub` đều dùng chung một `slog.Handler` bọc (tee):
- **`RedactingRingBuffer` + `TeeHandler`** (`internal/logbuf/ring.go`):
  - Ghi song song ra output gốc (`stdout` / `exit-agent.log`) và vào **Ring Buffer in-memory** an toàn luồng (dung lượng mặc định **1.000 dòng**, ~512 KiB RAM/tiến trình, vòng tròn `O(1)` không bao giờ rò rỉ RAM).
  - **Tự động redact bí mật** trước khi lưu vào ring buffer: mọi attr có key chứa `password`, `secret`, `token`, `private_key`, `cf_token`, `creds`, `authorization`, hoặc giá trị dạng `://user:pass@` đều bị che thành `[REDACTED]`.
  - Mỗi dòng log mang số thứ tự tăng dần `seq` (`uint64`), `ts`, `level` (`DEBUG`/`INFO`/`WARN`/`ERROR`), `msg`, và chuỗi định dạng gọn `line`.
  - Riêng trên **Windows NAT Exit**: lúc khởi động tự đọc nạp tối đa 200 dòng cuối từ `<DataDir>/exit-agent.log` vào ring buffer để xem được cả log trước khi restart/rollback.

### 1.2. API & Luồng truyền qua Tunnel WSS+yamux
- **Agent endpoints** (cài đặt đồng nhất trên cả 4 service: `Service`, `VPNService`, `RelayService`, `ExitService`):
  - `GET /agent/v1/live-logs?since_seq=<n>&limit=<200>&level=<all|info|warn|error>&q=<filter>`
  - Trả về `model.LiveLogsResponse{Entries, NextSeq, Dropped, BufferSize}`.
- **Central Hub endpoints**:
  - `GET /api/v1/nodes/{id}/live-logs` (`ScopeOperator` + kiểm tra quyền truy cập node): chuyển tiếp qua yamux tunnel tới Agent.
  - `GET /api/v1/hub/live-logs` (`ScopeAdmin`): đọc trực tiếp từ ring buffer của Central Hub.

### 1.3. Giao diện Web UI (`web/src/components/LiveLogModal.tsx`)
- Nút **Xem Log trực tiếp** đặt ngay trên thanh tiêu đề của `NodeDetailView` (cho tất cả IPv6 / VPN / Relay / NAT Exit) và trên trang `SettingsView` (cho Central Hub).
- Giao diện terminal nền tối (`font-mono`), tự kéo dòng mới mỗi **2 giây** bằng con trỏ `since_seq` (không gửi lại dòng cũ), có nút **Tạm dừng / Tiếp tục cuộn**, lọc mức độ (`ALL` / `INFO` / `WARN` / `ERROR`), ô tìm kiếm tức thì, nút **Copy** và **Xóa màn hình tạm**.

---

## Phần 2: Auto-Backup Định kỳ (Local Rotation + Telegram + S3/R2)

### 2.1. Quy trình Backup & Mã hóa (`internal/hub/backup.go`, `internal/hub/s3_sigv4.go`)
- **Hot Backup & Nén Gzip**:
  - Dùng `VACUUM INTO` (nhất quán 100%, không khóa ghi SQLite) ra file tạm → nén `gzip` thành `hub-YYYYMMDD-HHMMSS.db.gz` (giảm ~75–85% dung lượng).
  - Xoay vòng bản lưu local trong `<DataDir>/backups/`: tự động giữ đúng `backup_retention_count` bản mới nhất (mặc định `7`, cấu hình `1..90`), xóa bản cũ hơn.
- **Mã hóa đầu-cuối cho bản đẩy ra ngoài (`backup_encrypt_external`, mặc định BẬT)**:
  - Khi gửi lên Telegram hoặc S3/R2, file `.db.gz` được mã hóa bằng **AES-256-GCM** (magic header `V6NBAK01` + nonce 12 byte + ciphertext, dùng `master.key`) thành đuôi `.db.gz.enc`.
  - Bổ sung lệnh giải mã 1 dòng trong binary Hub: `v6node-hub decrypt-backup -in <file.enc> -out <file.db.gz> -master-key <path>`.
- **Gửi lên Telegram (`sendDocument`)**:
  - Dùng `multipart/form-data` gọi thẳng Telegram Bot API `/sendDocument` (giới hạn an toàn 45 MiB), kèm caption thông tin (thời gian UTC, số node, số proxy, dung lượng, SHA-256, trạng thái mã hóa).
- **Đẩy lên Cloudflare R2 / AWS S3 / MinIO (Thuần Go SigV4)**:
  - Cài đặt AWS Signature V4 (`SHA-256` + `HMAC-SHA256`, Go thuần trong `s3_sigv4.go`, **0 dependency SDK nặng**).
  - Hỗ trợ `endpoint`, `bucket`, `region` (mặc định `auto`), `prefix`, `access_key`, `secret_key` (lưu mã hóa AES-256-GCM trong `hub_meta`). Bắt buộc `https://` và kiểm tra chống SSRF.
- **Scheduler chạy nền (`backupLoop`)**:
  - Kiểm tra mỗi 1 phút; khi đến hạn `backup_interval_hours` (mặc định `24h`, hỗ trợ `1..720h`) so với `backup_last_run_at`, tự chạy backup, ghi lại trạng thái (`last_run_at`, `last_status`, `last_file`, `last_size`, `last_error`) và báo cảnh báo Telegram nếu backup thất bại.

### 2.2. API & Web UI (`SettingsView.tsx`)
- Mở rộng `GET/PUT /api/v1/settings` với nhóm cấu hình `backup_*`.
- Thêm API quản lý backup (`ScopeAdmin`):
  - `GET /api/v1/backups`: liệt kê các file backup hiện có trong `<DataDir>/backups/` + trạng thái lịch chạy gần nhất.
  - `POST /api/v1/backups/run`: chạy ngay 1 đợt backup đầy đủ (local + Telegram/S3 nếu bật).
  - `GET /api/v1/backups/{filename}`: tải trực tiếp 1 bản backup cũ (kiểm tra chặt `filepath.Base` chống path traversal).
  - `DELETE /api/v1/backups/{filename}`: xóa 1 bản backup local.
- Trên `SettingsView`: khối cấu hình **Auto-Backup định kỳ** (bật/tắt, chu kỳ giờ, số bản giữ lại, bật gửi Telegram, bật mã hóa `.enc`, cấu hình S3/R2 thu gọn), nút **Backup ngay**, và bảng danh sách các file backup gần đây để tải xuống nhanh.

---

## Phần 3: Per-Proxy Quota, Giới hạn Tốc độ & IP Whitelist

### 3.1. Mô hình Dữ liệu & DB Migration (Tương thích ngược 100%)
Thêm các cột mới (qua `ALTER TABLE ... ADD COLUMN` idempotent) vào cả `proxies` (Node SQLite `node.db`) và `hub_node_proxies` + `hub_node_proxies_staging` (Hub SQLite `hub.db`), giá trị mặc định = không giới hạn:

| Trường (`model.Proxy`) | Cột SQLite | Ý nghĩa |
| --- | --- | --- |
| `ExpiresAt *time.Time` | `expires_at TEXT` | Thời điểm hết hạn UTC (`NULL` = vĩnh viễn) |
| `BandwidthLimitBytes int64` | `bandwidth_limit_bytes INTEGER DEFAULT 0` | Giới hạn tổng dung lượng Download + Upload (`0` = không giới hạn) |
| `BandwidthUsedBytes int64` | `bandwidth_used_bytes INTEGER DEFAULT 0` | Dung lượng đã dùng **bền vững qua restart** (flush định kỳ mỗi 30s & khi tắt daemon) |
| `SpeedLimitKbps int` | `speed_limit_kbps INTEGER DEFAULT 0` | Giới hạn băng thông tối đa theo Kbps (`0` = không giới hạn; UI nhập theo **Mbps**, 1 Mbps = 1000 Kbps) |
| `IPWhitelist []string` | `ip_whitelist_json TEXT DEFAULT '[]'` | Danh sách IPv4 / IPv6 / CIDR được phép (vd `1.2.3.4`, `203.0.113.0/24`) |
| `AuthMode string` | `auth_mode TEXT DEFAULT 'userpass'` | 4 chế độ xác thực (`userpass`, `whitelist_only`, `whitelist_and_pass`, `whitelist_or_pass`) |
| `DisableReason string` | `disable_reason TEXT DEFAULT ''` | Lý do tự ngắt: `""` / `"expired"` / `"quota_exceeded"` |

### 3.2. Chi tiết 4 Chế độ Xác thực (`auth_mode`)
Áp dụng nhất quán trên cả **SOCKS5** (`RFC 1928/1929`) lẫn **HTTP CONNECT / HTTP Forward**:
1. **`userpass`** *(mặc định)*: cho phép mọi IP, bắt buộc đúng `username:password`.
2. **`whitelist_only`**: **chỉ** các IP khớp `ip_whitelist` được kết nối và **không cần `user:pass`** (SOCKS5 chấp nhận `0x00 No Auth` và vẫn chấp nhận `0x02` nếu client gửi kèm; HTTP cho qua không cần `Proxy-Authorization`). IP ngoài bị từ chối ngay.
3. **`whitelist_and_pass`**: bảo mật 2 lớp — **chỉ** IP trong `ip_whitelist` được vào **VÀ** vẫn bắt buộc đúng `user:pass`.
4. **`whitelist_or_pass`** *(Hybrid)*: IP khớp `ip_whitelist` vào thẳng không cần mật khẩu; IP bên ngoài nếu nhập đúng `user:pass` vẫn được phép dùng.

### 3.3. Thực thi tại Data Plane (`internal/proxyengine/`) — Offline-safe 100%
- **Chặn Hết hạn & Hết dung lượng tức thì (0ms trễ)** tại đầu `handleClient` và giữa chừng trong `copyWithLimits`.
- **Giới hạn tốc độ (`SpeedLimitKbps`) bằng Per-Port Shared Token Bucket** (`golang.org/x/time/rate`), chia sẻ giữa mọi kết nối song song trên cùng 1 port; port không giới hạn vẫn chạy đường nhanh nguyên bản (`zeroCopy` splice / buffer pool).
- **Bền vững `BandwidthUsedBytes` & Tự động ngắt / Tự động mở lại**:
  - Flush delta định kỳ 30s & lúc `Close()` bằng 1 SQLite batch TX (`UpdateProxyBandwidthBatch`).
  - Tự động tắt (`enabled=false`, `disable_reason="expired"|"quota_exceeded"`), đóng kết nối đang mở, dừng VPN tunnel để giải phóng RAM/seat, đẩy outbox lên Hub + báo Telegram.
  - Tự động bật lại khi Admin gia hạn hoặc tăng/reset dung lượng GB.
  - Hub cảnh báo Telegram trước 24h cho proxy sắp hết hạn (chống spam lặp).

### 3.4. API & Web UI
- Mở rộng Create/Bulk/VPN/Relay/Edit request + thêm bulk quota endpoint `POST /api/v1/nodes/{id}/proxies/quota`.
- Web UI: thanh tiến độ dung lượng, badge hạn dùng/tốc độ/whitelist trên bảng proxy, Modal **Hạn mức & Whitelist** (1 port hoặc hàng loạt) có nút **Thêm IP hiện tại của tôi**, và khối tùy chọn thu gọn ngay trong modal Tạo Proxy.

---

## Kiểm thử & Xác minh
- Unit tests cho `internal/logbuf`, `internal/proxyengine` (4 `auth_mode`, speed limit, bandwidth quota, expiry), `internal/hub` (backup compress/encrypt/decrypt, rotation, Telegram multipart, S3 SigV4).
- E2E test `internal/hub/plan013_e2e_test.go` cho Live Logs + Quota/Whitelist/Expiry/Auto-Reenable + Backup.
- Full verification: `npm run build` (`web/`), `go vet` (Windows + Linux), cross-compile `CGO_ENABLED=0` (`windows/amd64`, `linux/amd64`, `linux/arm64`), full Windows test suite (`sing-box 1.14.2`) & Docker Linux Go 1.24 `-race`.
