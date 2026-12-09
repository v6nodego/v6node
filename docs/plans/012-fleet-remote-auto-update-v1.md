# Kế hoạch Thiết kế & Triển khai: Hệ thống Cập nhật Từ xa & Tự động cho Windows NAT Exit Node (Plan 012)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model`, `internal/tunnel`, `internal/hub`, `internal/agent`, `internal/tray`, `web/`
- **Liên quan**: Tiếp nối [010-windows-1click-exit-installer-v1.md](010-windows-1click-exit-installer-v1.md) và [011-anti-congestion-batch-queue-v1.md](011-anti-congestion-batch-queue-v1.md).

---

## 1. Quyết định Kiến trúc Cốt lõi & Bảo mật

| Hạng mục | Thiết kế đã chọn | Lý do |
| --- | --- | --- |
| **Kênh tải binary** | Tải trực tiếp từ `<DataDir>/cache/` trên Central Hub **qua chính tunnel `WSS + yamux`** (`GET /_tunnel/exit/binary`) | Không mở thêm endpoint public tải binary; xác thực sẵn bằng phiên Ed25519; không bị nghẽn mạng GitHub tại VN; hoạt động cả sau tường lửa/proxy/air-gapped (`-windows-exit-bin`); Hub stream bằng buffer 32 KiB (~0 RAM). |
| **Phiên bản đích** | Đồng bộ theo `HubVersion` (đã verify `SHA256SUMS.txt` chính thức) | Đảm bảo tương thích giao thức 100% giữa Hub và Exit Node; không bao giờ đẩy bản Exit vượt trước bản Hub. |
| **Xác thực 3 lớp trước khi dừng dịch vụ** | (1) Khớp tuyệt đối **SHA-256** 64 hex ký tự từ Hub, (2) Kiểm tra **PE Header (`MZ` + `PE\0\0`)**, (3) **Smoke Test** chạy thử `v6node.new.exe version` trả exit code `0` & đúng `target_version` | Phát hiện sớm file lỗi hoặc bị Antivirus chặn **trước khi** dừng dịch vụ đang chạy. |
| **Chống khóa file `.exe` & 0 UAC trên Windows** | Cơ chế **2-Stage Detached Helper** (`v6node.new.exe exit-apply-update`) + đổi tên NTFS (`v6node.exe` → `v6node.old.exe`) | Windows cấm ghi đè `.exe` đang chạy nhưng **cho phép đổi tên** ngay cả khi `v6node tray` đang mở file. Service chạy `LocalSystem` và Portable chạy quyền User đều sở hữu thư mục cài nên không bao giờ hiện popup UAC. |
| **Chống "brick" máy từ xa** | **Watchdog Health Check (25s) + Auto-Rollback** | Helper đợi Service/Portable mới mở socket `127.0.0.1:18039` và báo đúng `version == target_version`. Nếu lỗi/crash, tự đổi ngược `v6node.old.exe` → `v6node.exe`, khởi động lại bản cũ và báo lỗi về Hub. |
| **Cập nhật System Tray (Session 0 Isolation)** | **Tray tự reload theo version của Service** | Tray vốn poll `TrayStatus` mỗi 3s. Khi thấy `ts.Version != Version` của chính mình, Tray tự spawn `v6node.exe tray ...` (file mới) rồi thoát tiến trình cũ — không cần hack vượt Session 0 isolation. |
| **VPS Linux (IPv6 / VPN / Relay / Linux Exit)** | Giữ nguyên `ProtectSystem=strict` & user không quyền root; Web UI hiện badge phiên bản mới + nút copy nhanh `sudo v6node update` | Không phá vỡ bất biến bảo mật 0-root / 0-capabilities của các service Linux. |

---

## 2. Chi tiết Triển khai từng Tầng

### Phần A — Model & Semver (`internal/model`)
- Thêm `JobKindExitRollingUpdate = "exit_rolling_update"`, `ExitUpdateInfo`, `ExitUpdateTriggerRequest`, `ExitUpdateTriggerResponse`, `ExitUpdateReport`, `FleetUpdateStatus`.
- Thêm `internal/model/semver.go` (`NormalizeVersion`, `CompareSemver`, `IsOutdatedVersion`).

### Phần B — Tunnel Stream Download (`internal/tunnel/agent_client.go`)
- Thêm `GetHubJSON(ctx, path, respOut)` và `DownloadFromHub(ctx, path, dst, maxBytes)` chạy trên phiên `yamux` hiện có (`Timeout: 0`, kiểm soát bằng `ctx`, tính SHA-256 trên đường truyền bằng buffer 32 KiB).

### Phần C — Hub Binary Cache, Tunnel Endpoints & Rolling Update (`internal/hub/`)
- `windows_binary_cache.go`: `EnsureWindowsExitBinaryInfo(ctx)` trả `{ Path, Version, SHA256, Size }`, cache SHA-256 theo `(path, modtime, size)`.
- `service.go`: bổ sung 3 internal tunnel route trên `tunnelPushHandler()`:
  - `GET /_tunnel/exit/update-info`
  - `GET /_tunnel/exit/binary`
  - `POST /_tunnel/exit/update-report`
- `http.go` & `jobs.go`:
  - Lưu 2 cấu hình `auto_update_windows_exit` (mặc định `false`) và `auto_update_idle_only` (mặc định `true`) trong `hub_meta` qua `GET/PUT /api/v1/settings`.
  - `GET /api/v1/updates/status` (`ScopeReadonly`), `POST /api/v1/nodes/{id}/update` (`ScopeAdmin`), `POST /api/v1/fleet/update-exits` (`ScopeAdmin`).
  - `EnqueueWindowsExitRollingUpdate`: pre-warm cache 1 lần, ưu tiên máy `active_conns == 0`, cuốn chiếu `batch_size` máy/đợt (mặc định 3, tối đa 10), chờ mỗi máy reconnect và báo đúng `target_version`, hỗ trợ hủy giữa các đợt và **Circuit Breaker** tự ngắt khi đợt lỗi >50% (≥ 2 máy).

### Phần D — Windows 2-Stage Updater, Watchdog Rollback, Auto-Update Loop & Tray Reload (`internal/agent/`, `internal/tray/`)
- `exit_updater.go`, `exit_updater_windows.go`, `exit_updater_other.go`:
  - `TriggerSelfUpdate`: chống chạy trùng, kiểm tra OS/semver/boot-loop (`update_failed_version`), tải qua yamux, xác thực 3 lớp (SHA-256 + PE header `MZ`/`PE\0\0` + smoke test `v6node.new.exe version`), spawn detached helper `v6node.new.exe exit-apply-update`.
  - `cmdExitApplyUpdate`: dừng Service/Portable cũ, swap NTFS atomic (`v6node.exe` → `v6node.old.exe` + `MOVEFILE_DELAY_UNTIL_REBOOT` nếu bị khóa), khởi động bản mới, Watchdog 25s poll `TrayStatus`, tự Rollback & ghi `update-rollback.json` nếu thất bại.
  - `ExitService.Start`: tự dọn file `.old`/`.new`/`.broken` cũ và gửi báo cáo rollback (nếu có) về Hub.
  - Auto-update loop kiểm tra định kỳ (5p đầu + mỗi 6h kèm jitter), tôn trọng `auto_update_enabled` và `auto_update_idle_only`.
- `tray.go`, `tray_windows.go`, `cli_relay_exit.go`:
  - Thêm mục menu chuột phải **"Kiểm tra & Cập nhật phiên bản"** trong System Tray.
  - `cmdTray` tự phát hiện `ts.Version != Version` liên tiếp 2 lần → tự spawn `v6node.exe tray ...` (bản mới) và thoát bản cũ.

### Phần E — Web UI (`web/src/`)
- `DashboardView.tsx`: banner + nút **"Cập nhật X máy Windows Exit → vX.Y.Z"** (Rolling Update + `JobProgressBanner`), badge phiên bản lỗi thời trên từng card node.
- `NodeDetailView.tsx`: nút **"Cập nhật lên vX.Y.Z"** cho Windows Exit Node; nút copy nhanh `sudo v6node update` cho VPS Linux lỗi thời.
- `SettingsView.tsx`: mục cấu hình **Tự động cập nhật Windows NAT Exit** (`auto_update_windows_exit`, `auto_update_idle_only`).
- `JobProgressBanner.tsx`: thêm nhãn `exit_rolling_update`.

---

## 3. Kế hoạch Kiểm thử
- `internal/agent/exit_updater_test.go`: unit test semver, xác thực PE/SHA-256, happy-path swap và Watchdog timeout → Auto-Rollback.
- `internal/hub/update_e2e_test.go`: E2E Hub + Mock Release Server + 2 Windows-mock Exit Nodes kiểm tra tunnel binary download, `ScopeAdmin` ACL, single update, Rolling Update, Circuit Breaker và Settings auto-update.
- Build Web UI + static cross-compile `CGO_ENABLED=0` (`windows/amd64`, `linux/amd64`, `linux/arm64`) + full test Windows (`sing-box 1.14.2`) + Docker Linux Go 1.24 `-race`.
