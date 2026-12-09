# Kế hoạch Thiết kế & Triển khai: Chống Nghẽn, Tối ưu Batch I/O & Kiến trúc Async Job Queue Toàn Hệ Thống (Plan 011)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/netmgr`, `internal/model`, `internal/db`, `internal/tunnel`, `internal/agent`, `internal/hub`, `web/`
- **Liên quan**: Nâng cấp khả năng chịu tải quy mô lớn (100–1.000+ proxy) tiếp nối [004-nat-exit-relay-architecture.md](004-nat-exit-relay-architecture.md), [006-relay-multi-strategy-v1.md](006-relay-multi-strategy-v1.md) và [010-windows-1click-exit-installer-v1.md](010-windows-1click-exit-installer-v1.md).

---

## 1. Bối cảnh & Phân tích Nguyên nhân Gốc

Khi tạo hàng loạt 500 Relay Proxy qua Windows NAT Exit Node, hệ thống gặp chuỗi 5 nút thắt liên hoàn:
1. `WindowsNetDriver.AddIP()` đợi Windows DAD tuần tự ~1 giây/IPv6 → `500 × 1s ≈ 500s`.
2. `ExitService.AllocateSlots` giữ `slotsMu.Lock()` suốt vòng lặp 500 IP + 1.000 SQLite commits lẻ → chặn `TrayStatus()` (timeout 4s → icon System Tray chuyển ĐỎ) và đóng băng traffic proxy đang chạy.
3. `HubBroker.httpClient.Timeout = 30s` cắt RPC đồng bộ sau 30 giây → hủy Bước 2 trên Relay (0 proxy được tạo), Exit rollback (nhả lock → Tray xanh lại).
4. Các hàm `RotateSlots`, `DeleteSlots`, `rebindStaleIPv6`, `reconcileSlotsOnBoot` và `resolveAutoSlot` trên `ExitService`, cùng `ReconcileOnce` (chạy mỗi 30s), `BulkCreate`/`RotateProxies`/`DeleteProxies`/`SetEgressModeBatch`/`RestoreFromHub` trên IPv6 Node, `FleetAllocate`, `VPNService` bulk start/rotate/delete, `OnNodeConnected`/`/_tunnel/notify` và `notifyTelegram` đều tồn tại điểm nghẽn đồng bộ hoặc thiếu giới hạn hàng đợi.

---

## 2. Kiến trúc Giải pháp 4 Lớp (Defense-in-Depth)

### Lớp 1 — OS Networking Batch, SQLite Batch & Xóa bỏ Lock Starvation
- **`BatchNetDriver` (`internal/netmgr`)**: `AddIPBatch(ctx, ips)` & `DelIPBatch(ctx, ips)`.
  - `WindowsNetDriver`: Pipelined DAD theo chunk **32 IPv6** (pacing 50ms giữa các chunk, poll DAD song song chung 1 lượt cho cả chunk → 500 IPv6 còn ~18–22s, mỗi đợt 50 IPv6 chỉ ~2–2.5s); `DelIPBatch` chunk **64 IPv6** (pacing 20ms).
  - `LinuxNetlinkDriver`: `AddIPBatch`/`DelIPBatch` theo chunk 64 IPv6 kiểm tra `ctx.Err()`.
- **Smart `Reconciler`**: `AcquireIPBatch`, `ReleaseIPBatch`, `MarkDrainingBatch`; `ReconcileOnce` gọi `ListGlobalIPv6()` 1 lần để bỏ qua 100% IP đã có trên NIC (0 syscall khi ổn định).
- **SQLite Batch TX (`internal/db/node_repo.go`)**: `UpsertManagedAddrsBatch`, `DeleteManagedAddrsBatch`, `DeleteProxiesBatch` (1 TX + 1 outbox event `proxies_deleted_batch`), `RecordRotationsBatch`.
- **`ExitService` Lock-Free Status & Non-Blocking Boot**:
  - Atomic `slotCount` cho `TrayStatus()` / `Status()` (`< 1ms` mọi lúc).
  - Không bao giờ giữ `slotsMu.Lock()` khi gọi OS `AddIP`/`DelIP` hay SQLite I/O; rollback dùng context độc lập có timeout.
  - `reconcileSlotsOnBoot` chạy bất đồng bộ sau khi mở local socket (Windows SCM boot `< 1s`).
  - `resolveAutoSlot`: per-slot singleflight + nhả `autoSlotsMu` khi gọi `AddIP` + bounded semaphore `8` song song.
- **`Service` (IPv6 Node)**: Debounce `refreshSSRFLocalIPs()` (`500ms`), jitter nhẹ Grace Drain, batch I/O cho `BulkCreate`, `SetEgressModeBatch`, `RotateProxies`, `DeleteProxies`, `RestoreFromHub`.

### Lớp 2 — Hub Async Job Queue (`internal/hub/jobs.go` + bảng `hub_jobs`)
- FIFO queue theo từng `node_id` (cap 16 job đang chờ → `429`), hỗ trợ hủy giữa chừng (`POST /api/v1/jobs/{id}/cancel`) và phục hồi `partial` khi 1 đợt thất bại.
- Ngưỡng tự động trả `HTTP 202 Accepted` (tương thích ngược 100% cho các lệnh nhỏ):
  - `relay_create`: `count > 10` (đợt 50 proxy).
  - `relay_rotate`: `> 20` slot IPv6 trên Exit (đợt 50 slot).
  - `relay_delete` / `ipv6_delete` / `vpn_delete`: `> 50` port (đợt 100 port) + async cleanup worker qua `exit_pending_cleanups` (đợt 100 slot).
  - `ipv6_bulk_create` / `egress_mode_batch` / `fleet_allocate`: `> 50` (đợt 100).
  - `ipv6_rotate`: `> 100` port (đợt 100).
- API: `GET /api/v1/jobs`, `GET /api/v1/jobs/{id}`, `POST /api/v1/jobs/{id}/cancel`.

### Lớp 3 — VPN Node Bounded Worker Pool (`internal/agent/vpn_service.go`)
- `startSem` (cap 4), `rotateSem` (cap 3), `warpRegMu` + 350ms pacing chống `429` Cloudflare WARP, và `DeleteProxies` song song giới hạn 8 worker + `DeleteProxiesBatch`.

### Lớp 4 — Event-Driven Sync, Anti-Thundering-Herd, Telegram Queue & Web UI Progress
- `WaitForAppliedRev` dùng `revConds` (event-driven); `HubBroker` tôn trọng `ctx` deadline + `CallNodeJSONWithTimeout` (30s thường / 60s batch).
- Notify Coalescer cho `/_tunnel/notify` (`syncRunning` + `syncPending`), Bounded Connect Pool (`16`) cho `OnNodeConnected`, và Telegram Notification Queue (`cap 128`, ~1,1s pacing).
- Web UI (`JobProgressBanner.tsx`, `NodeDetailView.tsx`, `FleetProxiesView.tsx`): hiển thị thanh tiến độ `%` real-time + nút Hủy + tự tải dần từng đợt proxy.
