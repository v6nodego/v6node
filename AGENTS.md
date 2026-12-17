# `v6node` — Project Memory & Agent Guide

Tài liệu này là bộ nhớ dài hạn và hướng dẫn làm việc dành cho AI agent trong dự án `v6node` (`github.com/v6nodego/v6node`).

## 1. Tổng quan Dự án

`v6node` là hệ thống quản lý **IPv6 Proxy** và **VPN Geo-IPv4 Proxy** tập trung đa VPS, gồm **2 binary Go tĩnh thuần (`CGO_ENABLED=0`)** sử dụng SQLite pure-Go (`modernc.org/sqlite`, Go 1.24) và Web UI nhúng (React 19 + TypeScript + Tailwind CSS v4 + Vite 6):

1. **`v6node`** (`cmd/v6node`): Node Daemon + Native Go Proxy Engine + CLI (headless, không Web UI, data plane chạy độc lập 100% kể cả khi mất kết nối Hub).
   - Chạy dưới 4 vai trò (`NodeKind`) tách biệt từ cùng 1 binary tĩnh:
     - `v6node.service` (`NodeKindIPv6`, user `v6node`, `CAP_NET_ADMIN`): quản lý IPv6 qua Linux netlink (`vishvananda/netlink`).
     - `v6node-vpn.service` (`NodeKindVPN`, user `v6node-vpn`, 0 capabilities, `MemoryMax` + `OOMPolicy=continue`): VPN Geo-IPv4 userspace dùng `sing-box 1.14.2`, Pure-Go In-Process WireGuard (`warp`, 0 `sing-box`), hoặc `MicroWARP Sidecar` (chạy được cả trên VPS chỉ có IPv4).
     - `v6node-relay.service` (`NodeKindRelay`, user `v6node-relay`, 0 capabilities, bắt buộc `port_start >= 1024`): VPS Relay công cộng mở cổng proxy (`50000+`) và Dual-Stack tunnel `:8443` (**QUIC UDP** + **TLS 1.3 Pooled `yamux` TCP**, Mutual Ed25519 + TLS EKM) trung chuyển P2P tới NAT Exit Node.
     - `v6node-exit` (`NodeKindExit`, Windows Service + System Tray thuần Go hoặc Linux `v6node-exit.service`, **0 port inbound**): chạy trên Windows/Linux sau router NAT, ưu tiên QUIC UDP → tự fallback TCP, tự kiểm chứng & cấp phát nhiều IPv6 (`iphlpapi.dll` `SkipAsSource=1` trên Windows / netlink trên Linux) hoặc chạy mượt IPv4-only.
2. **`v6node-hub`** (`cmd/v6node-hub`): Central Hub (`127.0.0.1:8038`, đứng sau Cloudflare Tunnel) + Embedded Web UI (`internal/webui/dist`).

> Tài liệu kiến trúc chi tiết: xem `docs/plans/README.md` (`001-v6node-core-v2.1.md` và `002-vpn-backend-integration-v1.md`) trước khi thay đổi kiến trúc lớn.

---

## 2. Cấu trúc Thư mục & Package Map

- `cmd/v6node/` — Entrypoint node (`agent`, `vpn-agent`, và các lệnh CLI: `status`, `quota`, `list`, `create`, `bulk`, `rotate`, `edit`, `delete`, `check`, `export`, `import-3proxy`, `creds`, `logs`, `sync`, `enroll`, `update`, ...).
- `cmd/v6node-hub/` — Entrypoint Central Hub (`-listen`, `-data-dir`, `-master-key`, `-admin-user/pass`, `-public-api-url`, `-public-ui-url`, `-secure-cookies`).
- `internal/model/` — Toàn bộ struct, constants dùng chung (proxy, node, outbox, VPN lease/state/rotation scope, tunnel protocol versions `1..2`).
- `internal/agent/` — Node service, CLI, local HTTP/Unix socket control server (`peercred_linux.go`), scheduler, `vpn_service.go`, `relay_service.go`, `exit_service.go`, Windows Service (`windows_service_windows.go`) và CLI Relay/Exit/Tray (`cli_relay_exit.go`).
- `internal/hub/` — Central Hub service, HTTP API (`http.go`), `vpn_service.go`, `relay_service.go` (ghép cặp Relay ↔ Exit & Saga 2 bước), E2E tests (`e2e_test.go`, `vpn_e2e_test.go`, `relay_e2e_test.go`).
- `internal/db/` — SQLite wrapper (`sqlite.go`), `node_repo.go`, `hub_repo.go`, `hub_relay_repo.go`.
- `internal/netmgr/` — Quản lý IPv6 Linux netlink (`linux_netlink_linux.go`), Windows `iphlpapi.dll` (`windows_iphlpapi_windows.go`), `IPv4OnlyDriver` (`ipv4_only.go`), `ProbeIPv6Multi` (`probe.go`), mock driver (`driver.go`), reconciler (`reconciler.go`), IPv6 generator (`ipv6_gen.go`), sysctl, parser/migration `3proxy` (`legacy_3proxy.go`), netns integration tests.
- `internal/proxyengine/` — Native Go proxy engine (SOCKS5 TCP-only, HTTP CONNECT/Forward, `mixed`), `chain_dialer.go` (chuyển tiếp vào loopback VPN `sing-box`/MicroWARP hoặc in-process WARP `DialContext`), `RelayDialer` cho `BackendRelay`, `dnscache.go`, `ssrf.go`, `sockopt_linux.go`.
- `internal/tunnel/` — Kênh outbound `tcp4` WSS + yamux (`agent_client.go`, `hub_broker.go`, `wsconn.go`, `machineid.go`).
- `internal/relaytunnel/` — Kênh P2P Dual-Stack **QUIC UDP (`quic-go`) + TLS 1.3 Pooled `yamux` TCP** xác thực Mutual Ed25519 + TLS EKM (`server.go`, `client.go`, `auth.go`, `mux.go`, `proto.go`).
- `internal/installer/` — PE Overlay engine đóng dấu & trích xuất cấu hình cho bộ cài 1-Click Windows NAT Exit `.exe` (`overlay.go`, `overlay_test.go`).
- `internal/tray/` — Windows System Tray thuần Go (`CGO_ENABLED=0`, Win32 `Shell_NotifyIconW`, `DetachConsoleIfOwned`, MessageBox) cho cả Windows Service + Tray Companion và Portable Tray.
- `internal/vpnbackend/` — Supervisor quản lý tiến trình `sing-box 1.14.2`, renderer cấu hình, kiểm tra invariants, health state machine (`queued`, `connecting`, `verifying`, `online`, `sleeping`, `retrying`, `failed`, `stopped`), loopback allocator.
  - `providers/`: 8 provider — `file` (`.conf`/`.ovpn`), `nordvpn` (NordLynx), `hma` (`se-platform` OpenVPN + dynamic discovery + credential refresh), `expressvpn`, `zoogvpn`, `surfshark`, `warp` (1-click Cloudflare WARP Pure-Go In-Process WireGuard engine, 0 `sing-box`), `microwarp` (`ccbkkb/MicroWARP` Sidecar).
- `internal/auth/` — AES-256-GCM (`master.key`), Ed25519, bcrypt, API key scopes (`admin`, `operator`, `readonly`, `secrets:read`), rate limiter.
- `internal/cloudflare/` — Verified Auto-DDNS (Cloudflare DNS A, Gray Cloud, TTL `60s`, đối chiếu `CF-Connecting-IP`).
- `internal/webui/` — `embed.go` nhúng `internal/webui/dist` (SPA fallback về `index.html`).
- `web/` — Frontend React 19 + Vite 6 + Tailwind v4 (`web/src/components/`: `DashboardView`, `NodeDetailView`, `FleetProxiesView`, `VPNAccountsView`, `DomainsView`, `SettingsView`, `LoginView`, `Toast`).
- `scripts/` — Shell & PowerShell scripts: `install-hub.sh`, `install-node.sh` (IPv6/VPN/Relay/Exit), `install-exit.ps1` (Windows Service + System Tray), `probe-ipv6.sh`, `uninstall.sh`.
- `.github/workflows/ci-release.yml` — CI + Release pipeline (test, race, sing-box check, fuzz, netns integration, cross-compile `linux/amd64`, `linux/arm64` & `windows/amd64`, `SHA256SUMS.txt`).

---

## 3. Quy tắc & Bất biến Bắt buộc (Do Not Break)

1. **Pure-Go Static Binaries (`CGO_ENABLED=0`)**: Không thêm dependency cần CGo. Luôn đảm bảo cross-compile `GOOS=linux GOARCH=amd64/arm64` thành công.
2. **Embedded Web UI Pipeline**:
   - `web/vite.config.ts` build trực tiếp ra `internal/webui/dist/` (được `.gitignore`, chỉ track `.gitkeep`).
   - Bất cứ khi nào sửa code trong `web/`, phải chạy `npm run build` trong `web/` trước khi build `v6node-hub` (hoặc chạy Go test phụ thuộc UI).
3. **Bảo mật & Chống SSRF**:
   - Giữ nguyên kiểm tra SSRF ở `net.Dialer.Control`, `Addr.Unmap()`, chặn IPv4 nhúng trong NAT64 (`64:ff9b::/96`) & 6to4 (`2002::/16`), chặn mặc định SMTP port 25 (cả ở native engine và trong tunnel VPN).
   - HTTP proxy phải strip `Proxy-Authorization`, không chèn `X-Forwarded-For` / `Via`.
   - VPN proxy: chống rò DNS (`ATYP=0x03`), TCP-only, giữ nguyên các invariant trong `internal/vpnbackend/invariants.go`.
   - Bí mật (mật khẩu proxy mirror, VPN credentials) phải mã hóa AES-256-GCM bằng `master.key` (`0600`). Không log plaintext secret/token/private key.
4. **IPv6 NetMgr**:
   - Mọi địa chỉ IPv6 do `v6node` cấp phải đi qua write-ahead table `managed_addrs` (`pending` → `active` → `draining`), dùng `preferred_lft 0`, và tuân thủ Generation-Tracked Grace Drain 10s khi xoay IP.
   - Bảo toàn khả năng tự phục hồi khi NIC reset hoặc ISP đổi `/64` prefix, và giữ cờ `shared_base` cho `base+0`.
   - Khóa `port_start` sau enroll và tránh trùng dải port giữa `v6node.service` (IPv6) và `v6node-vpn.service` (VPN).
5. **VPN Backend & Providers**:
   - `sing-box` được pin ở phiên bản **`1.14.2`** (CI tải đúng binary và verify SHA-256).
   - Rotation strategies theo từng port: `same_location`, `same_country`, `any_geo`, `pool`; hỗ trợ live Geo switch, Blue/Green make-before-break theo `seat_budget` & RAM, async rotate `202 Accepted`.
   - Idle VPN Auto-Sleep / Wake-on-Demand: `IdleDisconnectMin` dùng quy ước `-1` = kế thừa mặc định của node, `0` = tắt (luôn kết nối), `>0` = ngủ sau N phút nhàn rỗi.
   - Asset OpenVPN công khai của ExpressVPN & ZoogVPN nằm trong `internal/vpnbackend/providers/{expressvpn,zoogvpn}/assets/*.key` — `.gitignore` đã có ngoại lệ `!internal/vpnbackend/providers/*/assets/*.key`, không xóa các ngoại lệ này.
6. **Hub ↔ Agent Sync & UI Grouping**:
   - Kênh tunnel: outbound `tcp4` WSS + yamux, xác thực Ed25519 + pin `machine_id`/`boot_id`.
   - Đồng bộ dữ liệu theo `(db_epoch, rev)` outbox + `ack(rev)` + WAL Snapshot Staging Swap.
   - Nhóm VPS trên Web UI phải scope theo `host_id` + `ipv4_public` để tránh gộp nhầm các VPS nhân bản từ cùng OS template.
7. **Shell Scripts**:
   - Mọi chỉnh sửa trong `scripts/*.sh` phải giữ cú pháp POSIX/Bash hợp lệ (`bash -n scripts/*.sh` chạy trên CI) và đảm bảo tính idempotent/atomic khi nâng cấp VPS đang chạy sẵn `v6node`.

---

## 4. Lệnh Build, Test & Phát triển Cục bộ

### Build & Test (Windows PowerShell)
```powershell
# Build Web UI (type-check + bundle vào internal/webui/dist)
cd web; npm run build

# Chạy toàn bộ Go unit & E2E tests
go test -v ./...

# Build binary Windows để chạy thử cục bộ
$env:CGO_ENABLED="0"; go build -trimpath -ldflags="-s -w" -o bin/v6node.exe ./cmd/v6node
$env:CGO_ENABLED="0"; go build -trimpath -ldflags="-s -w" -o bin/v6node-hub.exe ./cmd/v6node-hub
```

### Chạy Demo Cục bộ trên Windows (`-driver mock`)
```powershell
# Hub (:8038)
.\bin\v6node-hub.exe -listen 127.0.0.1:8038 -admin-pass Admin1234! -secure-cookies=false -public-api-url http://127.0.0.1:8038

# Node mock
.\bin\v6node.exe agent -driver mock -listen-host 127.0.0.1 -port-start 60000 -max-proxies 100 -socket tcp://127.0.0.1:18038
```

### Kiểm tra tương đương CI (Linux)
```bash
bash -n scripts/*.sh
cd web && npm ci && npm run build
go test -v -race ./...
go test -fuzz=FuzzParse3ProxyConfig -fuzztime=5s ./internal/netmgr
go test -fuzz=FuzzSOCKS5AndHTTPParsers -fuzztime=5s ./internal/proxyengine
sudo go test -v -tags=integration ./internal/netmgr/...
```
Cross-compile release (kèm version ldflags):
```bash
LDFLAGS="-s -w -X v6node/internal/agent.Version=${VER} -X v6node/internal/hub.HubVersion=${VER}"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="${LDFLAGS}" -o bin/v6node-linux-amd64 ./cmd/v6node
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="${LDFLAGS}" -o bin/v6node-hub-linux-amd64 ./cmd/v6node-hub
```

---

## 5. Quy ước Giao tiếp & Code

- **Ngôn ngữ**:
  - Trao đổi với người dùng, nhãn/thông báo trên Web UI, CLI help/flag descriptions và tài liệu (`README.md`, `docs/plans/`) dùng **tiếng Việt** (giữ nguyên thuật ngữ kỹ thuật tiếng Anh phổ biến như proxy, tunnel, lease, netlink, fallback, rotate).
  - Tên biến, hàm, struct, commit message (Conventional Commits: `feat(...)`, `fix(...)`, `chore(...)`) và comment trong code dùng **tiếng Anh**.
- **Quy trình lưu kế hoạch (`docs/plans/`)**: Mỗi khi chốt một kế hoạch thiết kế/triển khai (plan), **bắt buộc** lưu bản kế hoạch đó vào thư mục `docs/plans/` theo quy ước đánh số tăng dần (`003-<ten-ke-hoach>-v1.md`, tiếp nối các file hiện có) và cập nhật bảng mục lục trong `docs/plans/README.md`.
- **Quy ước Git Commit**: Chủ động commit (Conventional Commits) ngay sau khi hoàn thành và kiểm thử xong một tính năng mới (feature); đối với các bản sửa lỗi nhỏ (small fix), có thể để chưa commit ngay trừ khi người dùng yêu cầu.
- **UI/UX**: Dùng floating toast và inline copy tooltip để tránh giật cuộn trang (`scroll jump`); giữ nhất quán format copy proxy (`web/src/proxyFormat.ts`).
- **Local data**: Không commit các thư mục/file runtime cục bộ (`.v6node-data/`, `.v6node-vpn-data/`, `.v6node-hub-data/`, `.env.hub`, `bin/`, `*.db`, `*.key` trừ public asset VPN đã whitelist).

---

## 6. Ghi chú & Lịch sử Quyết định (Cập nhật dần)

- **v2.1.0 (IPv4-Only Fallback, IPv6 Hot-Upgrade & Anti-Flap Prefix Recovery)**:
  - **IPv4-Only Fallback & Hot-Upgrade không downtime** (`internal/netmgr/swappable.go`, `internal/agent/service.go`, `internal/proxyengine/dialer.go`, `internal/hub/service.go`): khi khởi động trên VPS chưa có IPv6, `v6node.service` dò tối đa 3s rồi tự động chạy tạm ở `driver: "ipv4-only"`, cho phép tạo & chạy ngay proxy `-4` / `-64` / `-46` qua IPv4 (`-64` bỏ qua bước thử `tcp6` không cần thiết); tự quét lại IPv6 mỗi 30s (hoặc bấm **Kiểm tra IPv6 ngay** / **Sync** trên Hub) và swap nóng sang driver IPv6 + tự cấp IPv6 hàng loạt cho các proxy `-64`/`-46` (giữ nguyên `-4`, grace drain 10s), đồng bộ Hub + cảnh báo Telegram.
  - **Chống dẫm chân khi ISP đổi subnet kép** (`internal/netmgr`, `internal/agent/service.go`, `exit_service.go`): thêm Anti-Downgrade Guard (`seenDynamicRA` / `ErrWaitingForDynamicRA` trên Linux & Windows), cửa sổ settle debounce 10s gộp các lần đổi prefix liên tiếp (A→B→C chỉ rebind 1 lần A→C) và batch TX `rebindStaleIPv6Locked`.
  - **Installer Diagnostics** (`scripts/install-node.sh`): bổ sung `wait_for_service_socket` (20s, phát hiện sớm systemd failed/auto-restart, tự in 25 dòng `journalctl` gần nhất + gợi ý lỗi LXC `226/NAMESPACE`) cho cả 4 dịch vụ.
- **v2.0.0 (Plan 013 — Live Log Viewer, Encrypted Auto-Backup & Per-Proxy Quota/Whitelist)**:
  - **Live Log Viewer** (`internal/logbuf`): `RedactingRingBuffer` (1000 dòng/process, tự che mật khẩu/token/cookie/private key) tích hợp qua `slog.Handler` trên cả 4 loại Node (`IPv6`, `VPN`, `Relay`, `Exit` kèm preload 200 dòng cuối `exit-agent.log`) và Central Hub (`GET /api/v1/nodes/{id}/live-logs`, `GET /api/v1/hub/live-logs`, modal `LiveLogModal.tsx` polling `since_seq` mỗi 2s).
  - **Scheduled Encrypted Auto-Backup** (`internal/hub/backup.go`, `s3_sigv4.go`, `cmd/v6node-hub`): Hot SQLite `VACUUM INTO` → `.db.gz` + xoay vòng giữ `N` bản cục bộ, mã hóa `AES-256-GCM` (`V6NBAK01`, giải mã bằng `v6node-hub decrypt-backup`) trước khi đẩy ra Telegram `sendDocument` (≤45 MiB) hoặc S3/Cloudflare R2 thuần Go AWS SigV4 (chặn SSRF + bắt buộc HTTPS), kèm UI quản lý/tải/xóa tại `SettingsView.tsx`.
  - **Per-Proxy Quota, Speed Limit & IP Whitelist** (`internal/proxyengine`, `internal/agent/quota_helper.go`, `ProxyQuotaModal.tsx`): thực thi 100% offline-safe tại Data Plane cho cả IPv6, VPN & Relay — hạn sử dụng (`expires_at` + tự tắt + cảnh báo trước 24h + tự bật lại khi gia hạn), hạn mức dung lượng bền vững qua restart (flush batch SQLite 30s & graceful shutdown, cắt giữa dòng khi vượt), giới hạn băng thông Token Bucket (`speed_limit_kbps`, 0 overhead khi không giới hạn), và 4 chế độ IP Whitelist (`userpass`, `whitelist_only`, `whitelist_and_pass`, `whitelist_or_pass`) thống nhất cho SOCKS5 & HTTP kèm Bulk API `POST /api/v1/nodes/{id}/proxies/quota`.
- **v1.9.0 (Plan 012 — Fleet Remote & Auto-Update cho Windows NAT Exit)**: Cập nhật từ xa 0-UAC & tự động khi rảnh cho Windows NAT Exit (cả Windows Service `LocalSystem` lẫn Portable): Hub cache 1 lần binary đã verify `SHA256SUMS.txt` (`EnsureWindowsExitBinaryInfo`) và stream trực tiếp qua chính tunnel `WSS + yamux` đã xác thực Ed25519 (`/_tunnel/exit/update-info`, `/_tunnel/exit/binary`, `/_tunnel/exit/update-report`), Exit xác thực 3 lớp (SHA-256 + PE header `MZ`/`PE\0\0` + smoke test `v6node.new.exe version`), 2-stage detached helper `v6node exit-apply-update` đổi tên NTFS atomic + Watchdog 25s tự động **Rollback** về bản cũ (`update-rollback.json` + anti-boot-loop `update_failed_version`), System Tray tự reload khi Service đổi phiên bản + menu chuột phải kiểm tra cập nhật, Hub Rolling Update cuốn chiếu (`POST /api/v1/nodes/{id}/update`, `POST /api/v1/fleet/update-exits`, `ScopeAdmin`, ưu tiên máy `active_conns == 0`, Circuit Breaker tự ngắt khi >50% máy trong đợt lỗi), giữ nguyên sandboxing 0-root trên Linux kèm nút copy nhanh `sudo v6node update`.
- **Plan 011 (Chống nghẽn 4 lớp & Hub Async Job Queue)**: Xử lý triệt để nghẽn tạo/xoay/xóa hàng loạt (500+ proxy) trên Windows NAT Exit, IPv6/VPN/Relay Node và Central Hub: `BatchNetDriver` (`WindowsNetDriver` Pipelined DAD chunk 32 IP / Del chunk 64 IP, `LinuxNetlinkDriver` batch 64 IP), smart 0-syscall `ReconcileOnce`, SQLite batch TX (`UpsertManagedAddrsBatch`, `DeleteManagedAddrsBatch`, `DeleteProxiesBatch` + 1 event `proxy.delete_batch`, `RecordRotationsBatch`), `ExitService` lock-free `TrayStatus`/`Status` + 0 OS/DB I/O dưới `slotsMu` + async boot reconcile + singleflight `resolveAutoSlot`, `VPNService` 8-worker parallel delete, Central Hub `HubJobManager` (`hub_jobs`, FIFO per-node cap 16 → `429`, HTTP `202 Accepted` chia đợt 50–100 kèm `POST /api/v1/jobs/{id}/cancel` & partial recovery), event-driven `WaitForAppliedRev` (0 busy-poll), `/_tunnel/notify` coalescer, `OnNodeConnected` pool cap 16, Telegram bounded queue (cap 128, ~1.1s pacing), durable async `exit_pending_cleanups` chunk 100 và Web UI `JobProgressBanner.tsx`.
- **v1.8.0 (Plan 010)**: Khởi động ẩn 100% Windows System Tray (`conhost.exe --headless` + `tray.DetachConsoleIfOwned()` + log file `exit-agent.log`) và **Bộ cài 1-Click Windows NAT Exit `.exe` dùng nhiều máy** (giống MeshCentral): `exit_installers` (AES-256-GCM token + `max_uses` + `expires_at` + `revoked`), Hub tải & verify SHA-256 `v6node-windows-amd64.exe` vào `<DataDir>/cache/` 1 lần (hỗ trợ `-windows-exit-bin`), stream PE Overlay trailer (`V6NCFG01`) với ~32 KiB RAM & cùng 1 mã SHA-256; self-installer tự copy binary sạch 0-token (`CopyCleanBinary`), tự cài Service (`HKLM\Run` + UAC) / tự fallback Portable (`HKCU\Run`), tự enroll theo Hostname + key riêng + tự gắn Relay + Alert.
- **v1.7.0 (Plan 009)**: Nâng cấp VPN Proxy hỗ trợ **đổi nguồn/vị trí nóng** (`POST /api/v1/nodes/{id}/proxies/{port}/source` — Hub Lease ↔ `auto-warp` ↔ `local-microwarp`) và **gắn Forward tạm thời** (`PUT/DELETE .../forward` — Fleet Mirror Proxy hoặc Custom `socks5`/`http` upstream) giữ nguyên `port`, `user:pass`, `protocol`, `Quick Rotate Link`; `ChainDialer` hỗ trợ HTTP CONNECT (0 DNS leak + `bufConn` + `EnforceUpstreamSSRF`), credentials forward mã hóa AES-256-GCM trong `port_forward_overrides`, dừng ngay `sing-box`/WARP để nhả RAM & seat, tự hoàn nguyên khi hết TTL 100% offline-safe, và chặn self-loop / cycle `A→B→A` / cross-node ACL `403`.
- **v1.6.0 (Plan 006)**: Nâng cấp **Relay Proxy Đa Chiến Lược** (`RelayRouter` cục bộ 100% độc lập kể cả khi mất Hub): 6 chiến lược (`pinned`, `failover`, `round_robin`, `least_conns`, `lowest_latency`, `random`), 3 nguồn pool (`explicit`, `all_attached`, `tag`), `auto` (10s debounce) / `sticky` failback, giới hạn `exit_max_conns` 2 lớp + tự động Overflow (`StatusErrOverloaded = 0x06` → HTTP `503`), Dynamic Auto-Slot (`auto:<relay>:<port>:<mode>`) + idle GC 60 phút, xoay chuyển Exit (`ipv6_then_exit`, `switch_exit`, `same_exit_only`) trên UI/Auto-Rotate/Quick Rotate Link, và cho phép `VPNService` khởi động không cần `sing-box` khi chỉ chạy WARP Native / MicroWARP.
- **v1.5.0**: Hoàn thiện **Pure-Go In-Process WARP Engine** (0 `sing-box`, ~1–3 MB RAM/port, giữ nguyên `MicroWARP Sidecar`) và kiến trúc **Relay Node (`v6node-relay`, port `>= 1024`, 0 capabilities) + NAT Exit Node (`v6node-exit` cho Windows Service + System Tray thuần Go & Linux)** với tunnel Dual-Stack QUIC UDP + auto-fallback TLS 1.3/yamux TCP, Windows `iphlpapi.dll` multi-IPv6 (`SkipAsSource=1`), `scripts/install-exit.ps1` và release binary `v6node-windows-amd64.exe`.
- **v1.4.0 (`790de98`)**: Bổ sung Cloudflare WARP (1-click Free/WARP+) và `ccbkkb/MicroWARP` Sidecar (PA3 Hybrid).
- **v1.2.2+ (`fc5b66c`)**: Đã bổ sung per-port VPN rotation strategies (`same_location`, `same_country`, `any_geo`, `pool`), live Geo switch, idle VPN auto-sleep (Wake-on-Demand) và cấu hình mặc định cấp node.
- **HMA VPN**: Expiry trả về từ API ở đơn vị milliseconds — lưu ý khi parse/refresh credentials và auto-repair DB.
- **Re-enroll**: Khi cài lại/đăng ký lại node đã xóa hoặc mất kết nối, `install-node.sh` xử lý re-enroll an toàn và kiểm tra chống chồng lấn dải port IPv6/VPN.
