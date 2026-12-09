# Kế hoạch Thiết kế & Triển khai: Bộ cài Windows NAT Exit 1-Click Dùng Nhiều Máy (`.exe`) & Khởi động Ẩn System Tray (Plan 010)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/installer`, `internal/model`, `internal/db`, `internal/hub`, `internal/agent`, `internal/tray`, `scripts/install-exit.ps1`, `web/`
- **Liên quan**: Nâng cấp tiếp nối [004-nat-exit-relay-architecture.md](004-nat-exit-relay-architecture.md) và [006-relay-multi-strategy-v1.md](006-relay-multi-strategy-v1.md).

---

## 1. Mục tiêu

1. **Khởi động ẩn 100% System Tray trên Windows** (commit `4320a55`):
   - Chạy System Tray & Portable Tray qua `C:\Windows\System32\conhost.exe --headless` kết hợp `tray.DetachConsoleIfOwned()` (`GetConsoleWindow` + `GetConsoleProcessList` + `ShowWindow(SW_HIDE)` + `FreeConsole`) để không mở/treo cửa sổ terminal khi bật máy Windows.
   - Hiện icon System Tray tức thì (`<50ms`, xử lý `TaskbarCreated`), chạy `ExitService.Start` & `FetchStatus` dưới nền, ghi log ra `<DataDir>\exit-agent.log`.
2. **Bộ cài Windows `.exe` 1-Click Dùng Nhiều Máy (giống MeshCentral)**:
   - Admin tạo **Reusable Exit Installer Profile** (`exit_installers`) trên Hub: chọn Relay Node, Tags, tiền tố tên, chế độ cài (`auto` / `service` / `portable`), `max_uses` (`0` = không giới hạn), `expires_at` (`NULL` = không hết hạn).
   - Hub tải & cache **1 lần duy nhất** `v6node-windows-amd64.exe` (~17.5 MB, xác thực `SHA256SUMS.txt`) trên đĩa (`<DataDir>/cache/`), và stream + gắn ~250 bytes cấu hình JSON vào cuối file PE (**PE Overlay**: `[base.exe][JSON][uint32 len][SHA-256(JSON)][V6NCFG01]`) với ~0 MB RAM & ~0% CPU.
   - Tất cả máy cài từ cùng 1 bộ cài dùng chung **1 mã SHA-256 duy nhất**; mỗi máy Windows khi click đúp sẽ tự ẩn console, copy bản sạch (0 token!) vào thư mục cài đặt, tự cài Windows Service (hỏi UAC 1 lần; nếu `auto` mà từ chối UAC thì tự chuyển Portable Tray), tự enroll bằng **Hostname Windows** + **Ed25519 key riêng**, và tự nối Relay.
   - Thu hồi (`Revoke`) bộ cài trên Hub chặn mọi máy mới nhưng **không ngắt kết nối các máy đã cài sẵn**.

---

## 2. Thành phần Chính

1. **`internal/installer/overlay.go`**: `EmbeddedExitConfig`, `InspectCleanSize`, `ReadSelfConfig`, `StampStream`, `StampedSize`, `CopyCleanBinary`.
2. **`internal/model/types.go` & `internal/db/hub_repo.go`**:
   - `EnrollRequest.Hostname`, `ExitInstaller`, `CreateExitInstallerRequest`.
   - Bảng `exit_installers` (`token_hash` + `token_enc` mã hóa AES-256-GCM bằng `master.key`), `ConsumeExitInstallerToken`, `PickUniqueNodeName`.
3. **`internal/hub/windows_binary_cache.go`, `internal/hub/service.go`, `internal/hub/http.go`**:
   - Cache & SHA-256 verify cho `v6node-windows-amd64.exe` (hỗ trợ `-windows-exit-bin` / `V6NODE_WINDOWS_EXIT_BIN`).
   - Rate-limit `enrollLimiter` trên `/api/v1/agent/enroll`, fallback sang `ConsumeExitInstallerToken` cho `node_kind="exit"`, ghi Hub Alert + Telegram khi có máy mới gia nhập.
   - API `GET/POST /api/v1/exit-installers`, `POST .../revoke`, `DELETE .../{id}`, `GET .../{id}/download`.
4. **`internal/agent/self_install_windows.go`, `self_install_other.go`, `cli.go`, `windows_service_windows.go`**:
   - Khi `len(args) == 0` trên Windows và file có PE Overlay hợp lệ → chạy tự cài đặt 1-click (Service + `HKLM\...\Run` headless hoặc Portable + `HKCU\...\Run` headless), idempotent khi chạy lại trên máy đã enroll, cập nhật `UninstallWindowsExitAll` dọn cả `HKCU` và `HKLM`.
5. **`web/src/components/ExitInstallersModal.tsx` & `DashboardView.tsx`**:
   - Modal tạo & quản lý Bộ cài Windows 1-Click (.exe), nút tải trực tiếp, số máy đã cài, thu hồi/xóa.

---

## 3. Kiểm thử

- `internal/installer/overlay_test.go`: round-trip, `CopyCleanBinary` không còn token, re-stamp không nhân đôi trailer, phát hiện hỏng SHA-256.
- `internal/hub/exit_installer_e2e_test.go`: tải `.exe` 2 lần ra cùng SHA-256, 2 máy trùng Hostname nhận tên unique & tự gắn Relay, chặn vượt `max_uses`, Revoke chặn máy mới mà máy cũ vẫn online.
