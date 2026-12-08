# Kế hoạch Triển khai Tích hợp `proxy-farm` vào `v6node` — VPN Geo-IPv4 Backend (v1)

> **Bản sao lưu trong repo**: [docs/plans/002-vpn-backend-integration-v1.md](file:///d:/Developer/projects/v6node/docs/plans/002-vpn-backend-integration-v1.md)  
> **Trạng thái**: **Đã triển khai đầy đủ (`v1.1.0` → `v1.2.0`)** — hoàn thành toàn bộ v1 (`file`, `nordvpn`, `v6node-vpn.service`, `ChainDialer`, C1–C4 / H1–H6 / M1–M9) và v1.1 (`hma` `se-platform` + làm mới credentials thủ công, `expressvpn`, `zoogvpn`, `surfshark`, khôi phục VPN node `--restore-from-hub`, nhóm VPS theo `host_id` trên Dashboard). Tất cả 6 provider đều được kiểm chứng bằng `sing-box 1.14.2 check -c stdin` thật.

---

## 1. Mục tiêu & Quyết định Kiến trúc Cốt lõi

Tích hợp khả năng biến **tài khoản VPN / file cấu hình WireGuard & OpenVPN** (từ dự án `proxy-farm`) thành hệ thống **VPN Geo-IPv4 Proxy** quản lý tập trung ngay trên **`v6node-hub`**, chạy trên cùng VPS với `v6node` IPv6 hoặc trên **VPS chỉ có IPv4 / máy PC** mà **không đánh đổi** sự ổn định của 1.000+ port IPv6 hiện có.

### 1.1. Kiến trúc Tổng thể: Chung 1 Binary `v6node` — Tách 2 Systemd Service Độc lập

```mermaid
flowchart LR
    Admin["Web UI / REST API / Quick Rotate Link"]
    CF["Cloudflare Tunnel + Verified Auto-DDNS"]

    subgraph Hub["v6node-hub (Control Plane duy nhất — :8038)"]
        HubDB["SQLite + AES-256-GCM master.key\n• nodes (node_kind: ipv6 | vpn, host_id)\n• vpn_accounts + account_leases (seat budget + server partition)\n• hub_node_proxies (Mirror DB)\n• In-memory Stats + VPN State Machine"]
        Broker["WSS + yamux Broker\n(Ed25519 + Anti-Clone theo (machine_id, node_kind))"]
    end

    subgraph VPS["VPS Linux (hoặc VPS IPv4-only / PC)"]
        subgraph SvcIPv6["v6node.service (user: v6node · CAP_NET_ADMIN · cgroup riêng)"]
            A6["v6node agent (IPv6)\nNative Go Proxy Engine + Netlink Reconciler\nPort 60000..60999 · /var/lib/v6node"]
        end

        subgraph SvcVPN["v6node-vpn.service (user: v6node-vpn · 0 capabilities · MemoryMax riêng)"]
            AV["v6node vpn-agent\nProxy Front (0.0.0.0:61000..61049) + ChainDialer (SOCKS5 ATYP=0x03)\n+ Supervisor (start-queue, backoff, oom_score_adj=+500, GOMEMLIMIT)"]
            SB1["sing-box #1 (127.66.x.y:port · random auth)\nstdin JSON + C4 SSRF/Port-25 rules + final: block"]
            SB2["sing-box #2 (Blue/Green slot khi dư seat)"]
            AV --> SB1
            AV -.-> SB2
        end
    end

    Admin --> CF --> Hub
    Broker == "WSS + yamux (ipv6)" ==> A6
    Broker == "WSS + yamux (vpn)" ==> AV
    SB1 -->|"DoH 1.1.1.1 trong tunnel\nfail-closed"| VPN["VPN Servers (NordVPN / .conf / .ovpn)"]
```

### 1.2. Tại sao tách `v6node-vpn.service` thay vì gộp vào `v6node.service`?
1. **Cách ly sự cố (Blast Radius = 0)**: Restart/nâng cấp VPN hoặc `sing-box` **0ms ảnh hưởng** tới hàng nghìn port IPv6; ngược lại restart `v6node.service` (chỉnh IPv6) không giết các tiến trình `sing-box` (tránh bão reconnect gây ban acc VPN — **H6**).
2. **Sống độc lập khi mất IPv6**: VPS bị rớt IPv6 khi reboot/reset router, hoặc VPS **chỉ có IPv4**, vẫn chạy `v6node-vpn.service` bình thường 100%.
3. **Cách ly đặc quyền Linux tuyệt đối (H2)**: `v6node-vpn.service` chạy bằng user `v6node-vpn` với **`CapabilityBoundingSet=` rỗng hoàn toàn** (không có `CAP_NET_ADMIN`), nên `sing-box` không bao giờ thừa hưởng đặc quyền mạng qua `execve`.
4. **Cách ly OOM bằng cgroup (H2)**: Đặt `MemoryMax`, `TasksMax`, `OOMPolicy=continue` riêng cho `v6node-vpn.service` + `oom_score_adj=+500` + `GOMEMLIMIT` trên từng `sing-box` → nếu tiến trình `sing-box` tràn RAM (thực tế WG+gVisor ăn `25–40 MB`/process — **M4**), kernel tuyệt đối không giết `v6node.service` (IPv6).
5. **Không làm Option 2 (Node.js sidecar)**: Loại bỏ vì `proxy-farm/port-manager.ts` (`95 KB`) dính chặt Electron/store, phải kéo theo Node.js runtime (`60–100 MB` RAM) và 2 nguồn state rời rạc.

---

## 2. Thiết kế Chuyên sâu Khắc phục Toàn bộ Lỗi `C1–C4`, `H1–H6`, `M1–M9`

### 2.1. Proxy Fronting & `ChainDialer` chống rò DNS (`C1`, `M1`, `M2`, `M6`)
- **Vấn đề cũ (`C1`)**: `EgressDialer.DialTarget` trong [dialer.go](file:///d:/Developer/projects/v6node/internal/proxyengine/dialer.go#L56) luôn resolve DNS bằng resolver VPS và `SSRFGuard` chặn `127.0.0.0/8`.
- **Giải pháp**:
  - Mở rộng `portConfig` trong [engine.go](file:///d:/Developer/projects/v6node/internal/proxyengine/engine.go) thêm trường tùy chọn `Upstream *UpstreamTarget` (`Addr`, `Username`, `Password`).
  - Tạo **`ChainDialer`** riêng trong `internal/proxyengine/chain_dialer.go`:
    1. Chặn ngay outbound port `25` (nếu `BlockPort25 == true`).
    2. Nếu `host` là IP literal → chạy `SSRFGuard.CheckAddr(ip, port)` trước khi nối (chặn IP private/metadata/host).
    3. **KHÔNG gọi `DNSCache` / resolver VPS!** Kết nối trực tiếp tới `Upstream.Addr` (địa chỉ loopback nội bộ của `sing-box`, không đi qua `SSRFGuard` của native dialer) rồi thực hiện bắt tay **SOCKS5 RFC 1928/1929 với `ATYP = 0x03` (gửi nguyên tên miền chưa resolve)** + auth bằng cặp `user:pass` random riêng của tiến trình `sing-box` đó (**M2**).
    4. Xử lý đồng nhất cả 3 đường gọi trong [protocols.go](file:///d:/Developer/projects/v6node/internal/proxyengine/protocols.go): SOCKS5 (`:213`), SOCKS4/4a (`:312`), HTTP CONNECT & Forward (`:369`, `:407`).
  - **Cấp địa chỉ loopback không bao giờ va chạm (`M1`)**:
    - Mỗi cặp `(port, slot_color ∈ {blue=0, green=1})` được ánh xạ xác định sang 1 địa chỉ loopback riêng trong dải `127.66.0.0/16` (ví dụ `portOffset = port % 32768`, `slotAddr = 127.66.<(portOffset>>7)>.<((portOffset&0x7F)<<1) | color>`, lắng nghe cổng cố định `19080`), **triệt tiêu hoàn toàn race-condition bind-test**! *(Trên macOS/Windows chỉ có `127.0.0.1` thì fallback sang `127.0.0.1:0` / port allocator cục bộ khi test.)*
  - **Bỏ `clash_api` ở v1 (`M1`)**: Giảm 1 listener mỗi tiến trình; health check probe thẳng qua SOCKS5 inbound (`https://www.gstatic.com/generate_204` + exit-IP fallback).
  - **Giới hạn TCP-only (`M6`)**: Ghi rõ trong README & UI rằng cổng VPN đi qua front `v6node` ở v1 chỉ hỗ trợ TCP (không UDP/QUIC).

### 2.2. Bảo vệ SSRF & Chặn SMTP Port 25 bên trong `sing-box` (`C4`, `M5`)
- **Vấn đề cũ (`C4`)**: `render-config.ts` của `proxy-farm` chỉ có rule `inbound → endpoint`, bỏ lọt hoàn toàn traffic quét mạng nội bộ provider (`10.x`, `100.64.0.0/10`) và SMTP port `25` → dễ bị provider ban cả tài khoản VPN dùng chung.
- **Giải pháp**:
  - Viết `internal/vpnbackend/renderer.go` bằng **struct Go tự định nghĩa** (tuyệt đối **KHÔNG `import` `sagernet/sing-box/option` hay `sagernet/sing`** để giữ sạch giấy phép GPLv3 — **M5**).
  - Cấu hình `route.rules` sinh ra cho mọi tiến trình `sing-box` bắt buộc theo đúng thứ tự:
    ```json
    "route": {
      "rules": [
        { "action": "resolve", "strategy": "ipv4_only" },
        { "ip_is_private": true, "action": "reject" },
        { "port": [25], "action": "reject" },
        { "inbound": ["in"], "outbound": "ep" }
      ],
      "final": "block"
    }
    ```
    *(Lưu ý: với `sing-box 1.14.2`, sẽ viết integration test chạy thật binary `sing-box check -c stdin` để xác nhận 100% cú pháp rule action `resolve`/`reject` hợp lệ trên `1.14.2`!)*
  - Port nguyên bộ kiểm định nghiêm ngặt **`AssertConfigInvariants(rawJSON []byte) error`** từ [invariants.ts](file:///d:/Developer/projects/proxy-farm/app/src/main/engine/invariants.ts) sang `internal/vpnbackend/invariants.go`, đồng thời bổ sung kiểm tra bắt buộc:
    1. Phải có `inbound.users` non-empty (random auth nội bộ — **M2**) và `inbound.listen` thuộc `127.0.0.0/8`.
    2. Phải có rule `resolve` (`ipv4_only`), `ip_is_private: true → reject`, `port: [25] → reject` đứng **trước** rule đẩy ra `ep`.
    3. Cấm tuyệt đối mọi khóa `*_path` (key/cert phải inline qua stdin), cấm `dns.type == "local"`, cấm `cache_file`, cấm `services` / `v2ray_api`, bắt buộc `endpoint.system == false` và `route.final == "block"`.

### 2.3. Quyền sở hữu Tài khoản VPN, Lease, Seat Budget & Server Partition (`C2`, `C3`, `H1`, `M7`, `M8`)
- **Mô hình Account Lease (1 chủ runtime, an toàn tuyệt đối khi Hub tắt ban đêm — `C2`, `C3`)**:
  - **Central Hub (`v6node-hub`)** lưu bản gốc `vpn_accounts` (mã hóa AES-256-GCM bằng `master.key`) và bảng **`vpn_account_leases`**:
    - Mỗi lease gán `(account_id, node_id, seat_budget, partition_index, partition_total, derived_secret_enc, rev)`.
    - **Chỉ đẩy credential dẫn xuất tối thiểu** xuống Node (ví dụ NordVPN đổi `access_token` lấy `private_key` 1 lần ngay tại Hub rồi vứt `access_token`, chỉ đẩy `private_key` xuống Node — **C2/M7**).
    - **Chia seat budget tĩnh (`C3`)**: Ví dụ tài khoản NordVPN có cap `6` tunnel → Hub cấp `seat_budget = 4` cho Node A, `seat_budget = 2` cho Node B. Node tự ép cứng trần `seat_budget` ngay cả khi Hub offline!
    - **Chia server pool không chồng lấn (`H1`)**: Để tránh 2 tunnel cùng WireGuard key (`10.5.0.2/32`) đâm vào cùng 1 server NordVPN gây flapping endpoint, mỗi Node chỉ chọn server thỏa `hash(server_ip) % partition_total == partition_index` trong lease của mình, và kiểm tra unique `(account_id, server_ip)` trên toàn bộ port đang mở của Node (kể cả slot Blue/Green đang chạy song song!).
    - **Refusal / Server Health giữ cục bộ tại Node (`M8`)**: Node theo dõi `(account_id, server_ip)` bị dead/refused (backoff 2h / 7 ngày) trong SQLite local, không dội sang Hub.
    - **Reconcile khi Node reconnect (`M3`)**: Hub đẩy toàn bộ danh sách lease mới nhất xuống Node trong `OnNodeConnected` (`POST /agent/v1/vpn/leases/sync` theo `lease_rev`). Account thêm trực tiếp bằng CLI local khi offline được đánh dấu `owner = "node"` nên không bị Hub ghi đè.

### 2.4. Supervisor, Start-Queue, Async Rotate & Fallback Exit-IP (`H2`, `H3`, `H5`, `H6`, `M4`)
- **Supervisor (`internal/vpnbackend/supervisor.go`)**:
  - Kiểm tra binary `sing-box version` lúc khởi động (khớp major.minor `1.14`, từ chối khởi động VPN backend nếu lệch hoặc không tồn tại — **H2**).
  - Spawn bằng `exec.Command` với config JSON truyền duy nhất qua `stdin`, env `GOMEMLIMIT=32MiB`, ghi `/proc/<pid>/oom_score_adj` = `500` (best-effort trên Linux), PID registry dọn sạch process mồ côi.
  - **Không dùng `Pdeathsig` trong Go**; dựa vào `KillMode=control-group` trong systemd + graceful shutdown handler khi nhận `SIGTERM` (**H2**).
  - **Start-Queue + Backoff (`H6`)**: Port trực tiếp logic `start-queue.ts` & `backoff.ts` của `proxy-farm` → tối đa **3 tunnel khởi động song song**, giãn cách **2–5 giây** giữa các lần start, exponential backoff `30s → 30m` + jitter → loại bỏ hoàn toàn bão reconnect sau khi restart service!
- **Async Rotate & Make-Before-Break có điều kiện (`H3`, `C3`)**:
  - Rotate cổng VPN trả **`202 Accepted`** ngay lập tức (`{ "status": "rotating", "port": ..., "job_id": ... }`) để không bao giờ bị timeout `30s` của [hub_broker.go](file:///d:/Developer/projects/v6node/internal/tunnel/hub_broker.go#L148).
  - Nếu Node còn dư **≥ 1 seat** trong `seat_budget` của lease **và** còn đủ RAM (`MemAvailable >= 96 MB`) → chạy **Blue/Green** (spawn `sing-box` mới vào server khác trên loopback đối diện → verify tunnel up + đúng country + exit IP chưa trùng port khác trên cùng Node → atomic `engine.RotatePort` + Generation Drain 10s → kill `sing-box` cũ).
  - Nếu hết seat dư → fallback **stop-rồi-start** an toàn.
  - Mở rộng `runAutoRotatePass` trong [scheduler.go](file:///d:/Developer/projects/v6node/internal/agent/scheduler.go#L65) hỗ trợ thêm nhánh VPN; Quick Rotate Link cho port VPN áp cooldown tối thiểu **45 giây** (thay vì 15s của IPv6).
- **Exit-IP Fallback khi Hub trên PC Windows tắt (`H5`)**:
  - Chuỗi kiểm tra exit-IP đi xuyên qua chính tunnel VPN: **`Hub /api/v1/echo` (nếu Hub online) → `https://api.ipify.org?format=json` → `https://ifconfig.co/json`** (trả kèm IP + country code). Khi Hub tắt ban đêm, Node vẫn verify & xoay VPN 100% bình thường!
- **Quota & Kiểm tra RAM (`M4`)**:
  - Trong `v6node-vpn.service`, dải port riêng (mặc định `61000..61049`, `max_vpn_ports = 30`) được merge vào `/etc/sysctl.d/90-v6node-vpn.conf` (`ip_local_reserved_ports`).
  - Trước khi start thêm tunnel, đọc `/proc/meminfo` (`MemAvailable`): từ chối nếu dưới ngưỡng an toàn (mặc định `64 MB` + `40 MB` cho tiến trình mới) để không bao giờ kéo sập VPS.
  - Trạng thái state machine (`queued | connecting | verifying | online | retrying | failed`), `exit_ip`, `exit_country`, `latency_ms`, `last_error`, `retry_at` đẩy lên Hub qua **`StatsPushMessage` in-memory** (đã có sẵn, không ghi SQLite mỗi 30s health check!) và đẩy full state ngay khi reconnect.

---

## 3. Phạm vi v1 vs v1.1 (Đúng thứ tự ưu tiên theo `H4` & `M9`)

- **Phạm vi v1 (Gọn, ổn định, chạy offline 100%)**:
  1. **Service độc lập `v6node-vpn.service`** (`v6node vpn-agent`, `node_kind = "vpn"`, `host_id = machine_id`, 0 capabilities, `MemoryMax`, `TasksMax`, `OOMPolicy=continue`, `KillMode=control-group`).
  2. **`ChainDialer` SOCKS5 `ATYP=0x03`** + `127.66.x.y` loopback isolation + per-process random auth.
  3. **`internal/vpnbackend`**: Go config renderer + `AssertConfigInvariants` (kèm rule C4 SSRF/Port-25) + Supervisor (`GOMEMLIMIT`, `oom_score_adj`, start-queue, backoff) + Health state machine + fallback exit-IP probe.
  4. **2 Provider tĩnh ở v1**:
     - **`file`**: Parser `.conf` (WireGuard) & `.ovpn` (OpenVPN inline CA/cert/tls-auth/tls-crypt + user:pass), port từ [ovpn-parser.ts](file:///d:/Developer/projects/proxy-farm/app/src/main/providers/file/ovpn-parser.ts), [wg-parser.ts](file:///d:/Developer/projects/proxy-farm/app/src/main/providers/file/wg-parser.ts) và [endpoint-builder.ts](file:///d:/Developer/projects/proxy-farm/app/src/main/providers/file/endpoint-builder.ts).
     - **`nordvpn`**: Nhập Nord Access Token (đổi 1 lần tại Hub sang NordLynx private key rồi xóa token) hoặc dán thẳng private key tĩnh; tải danh sách server công khai + recommendations (cache 12h), dùng `10.5.0.2/32`.
  5. **Hub + Web UI**: Bảng `vpn_accounts`, `vpn_account_leases`, nâng `TunnelProtocolMax = 2`, Anti-Clone key `(machine_id, node_kind)`, Async Rotate (`202`), tab **"Tài khoản VPN"** + UI tạo/xoay/xem trạng thái cổng VPN ngay trong Node Detail & Fleet Proxies.
  6. **Cài đặt `sing-box` sạch GPLv3 (`M5`)**: `install-node.sh --with-vpn` (hoặc `--vpn-only` cho VPS IPv4-only!) tải binary `sing-box 1.14.2` chính thức từ SagerNet GitHub Releases, verify SHA-256 đã pin, đặt read-only tại `/usr/local/bin/sing-box` (không bundle vào release hay Docker image của `v6node`).

- **Để sang v1.1 (dễ bổ sung, không làm phình v1)**:
  - **ExpressVPN** (OpenVPN manual user/pass + bundled catalog) và **ZoogVPN** (OpenVPN user/pass + free-host credential probe) — cả hai đều là credential tĩnh, port rất nhanh sau khi lõi v1 chạy ổn.
  - **Surfshark account API** (PBES2/AES PFX + rotating `renewalToken`) & **HMA `se-platform`** — tách sau Go build tag `-tags=vpn_experimental` (**M9**), hoặc giữ Surfshark ở chế độ nhập WireGuard private key tĩnh / file `.conf`!
  - UDP ASSOCIATE, cross-node auto-failover.

---

## 4. Thay đổi Mã nguồn Dự kiến

### 4.1. Shared Models & Protocol (`internal/model`, `internal/tunnel`)
- [types.go](file:///d:/Developer/projects/v6node/internal/model/types.go):
  - Nâng `TunnelProtocolMax = 2` (vẫn giữ `TunnelProtocolMin = 1` để node IPv6 cũ tương thích ngược).
  - Thêm `NodeKindIPv6 = "ipv6"`, `NodeKindVPN = "vpn"`, `BackendNative = "native"`, `BackendVPN = "vpn"`.
  - Mở rộng `NodeStatus`, `TunnelAuthRequest`, `EnrollRequest`, `HubNode`: thêm `NodeKind`, `HostID`, `SingBoxVersion`, `MaxVPNPorts`, `MemAvailMB`.
  - Mở rộng `Proxy`, `HubMirrorProxy`: thêm `Backend`, `VPNLeaseID`, `VPNProvider`, `VPNLocation`, `VPNServerIP`.
  - Mở rộng `ProxyStats`: thêm `VPNState`, `ExitIP`, `ExitCountry`, `LatencyMs`, `LastError`, `RetryAt`.
  - Thêm DTO: `VPNAccount`, `VPNAccountLease`, `VPNLocation`, `CreateVPNProxyRequest`, `AsyncRotateResponse`.

### 4.2. Proxy Engine (`internal/proxyengine`)
- Thêm `internal/proxyengine/chain_dialer.go`: `ChainDialer` gửi SOCKS5 `ATYP=0x03` kèm auth tới loopback upstream, chặn port 25 & SSRF IP literal.
- Cập nhật [engine.go](file:///d:/Developer/projects/v6node/internal/proxyengine/engine.go) & [protocols.go](file:///d:/Developer/projects/v6node/internal/proxyengine/protocols.go): nếu `cfg.Upstream != nil` thì gọi `e.chainDialer.DialThrough(ctx, cfg.Upstream, host, port)` thay vì `e.dialer.DialTarget`.

### 4.3. VPN Backend Engine (`internal/vpnbackend/`) *(mới)*
- `types.go`: Endpoint structs tự viết (`WireGuardEndpoint`, `OpenVPNEndpoint`, `SingBoxConfig`) — **0 import GPL**.
- `loopback.go`: Deterministic `127.66.x.y` allocator theo `(port, blue/green)` + fallback non-Linux.
- `renderer.go` + `invariants.go`: Sinh JSON config cho `sing-box 1.14.2` kèm rule C4 (`resolve` → `ip_is_private reject` → `port 25 reject` → `ep`, `final: block`) và `AssertConfigInvariants`.
- `supervisor.go` + `supervisor_linux.go` + `supervisor_other.go`: Quản lý subprocess `sing-box run -c stdin`, kiểm tra `sing-box version`, `GOMEMLIMIT`, `oom_score_adj=+500`, `MemAvailable` guard, `StartQueue` (max 3 đồng thời, giãn cách 2–5s), `Backoff` (`30s → 30m` + jitter).
- `health.go`: Probe qua SOCKS5 inbound (`generate_204` + exit-IP fallback `Hub → ipify → ifconfig.co`), state machine (`queued/connecting/verifying/online/retrying/failed`).
- `providers/file/`: `ovpn_parser.go`, `wg_parser.go`, `builder.go`.
- `providers/nordvpn/`: `credentials.go` (exchange token → private key), `servers.go` (public server list + 12h disk cache + recommendations), `provider.go`.
- `vpnbackend_test.go`: Unit & mock-subprocess tests cho parser, renderer, invariants C4, loopback allocator, start-queue, backoff, server partition H1, seat budget C3.

### 4.4. Node VPN Agent & CLI (`internal/agent`, `internal/db`, `cmd/v6node`)
- [node_repo.go](file:///d:/Developer/projects/v6node/internal/db/node_repo.go): Thêm migration bảng `vpn_leases`, `vpn_server_health` (refusal/dead cục bộ), và các cột `backend`, `vpn_lease_id`, `vpn_provider`, `vpn_location`, `vpn_server_ip` vào bảng `proxies` (idempotent `ALTER TABLE` cho DB cũ).
- Thêm `internal/agent/vpn_service.go`: Chạy độc lập trong subcommand `v6node vpn-agent` (không khởi tạo `netmgr.LinuxNetlinkDriver` nên chạy được trên VPS IPv4-only lẫn Windows!), quản lý `vpnbackend.Supervisor` + `proxyengine.Engine` + `tunnel.AgentClient` (`NodeKind: "vpn"`).
- Cập nhật [cli.go](file:///d:/Developer/projects/v6node/internal/agent/cli.go): Thêm subcommand `v6node vpn-agent` và hỗ trợ `v6node --socket /run/v6node-vpn/agent.sock status|list|rotate|...`.

### 4.5. Central Hub & Web UI (`internal/db`, `internal/hub`, `web/`)
- [hub_repo.go](file:///d:/Developer/projects/v6node/internal/db/hub_repo.go):
  - Thêm bảng `vpn_accounts` (secret mã hóa AES-256-GCM bằng `master.key`) và `vpn_account_leases` (`account_id`, `node_id`, `seat_budget`, `partition_index`, `partition_total`, `rev`).
  - Thêm cột `node_kind`, `host_id`, `singbox_version` vào `nodes` và `backend`, `vpn_provider`, `vpn_location`, `vpn_server_ip` vào `hub_node_proxies` + staging.
- [service.go](file:///d:/Developer/projects/v6node/internal/hub/service.go) & [http.go](file:///d:/Developer/projects/v6node/internal/hub/http.go):
  - Cập nhật Anti-Clone kiểm tra cặp `(machine_id, node_kind)` để 1 VPS chạy song song `ipv6` và `vpn` không dính `409`.
  - Reconcile leases trong `OnNodeConnected`.
  - Endpoints mới: `GET/POST/DELETE /api/v1/vpn/accounts`, `POST/DELETE /api/v1/vpn/accounts/{id}/leases`, `GET /api/v1/vpn/accounts/{id}/locations`, `POST /api/v1/nodes/{id}/vpn/proxies`, hỗ trợ `202 Accepted` cho rotate VPN + cooldown 45s trên Quick Rotate Link cho port VPN.
- `web/src/components/`:
  - Thêm `VPNAccountsView.tsx` (thêm acc NordVPN / upload file `.conf`/`.ovpn`, cấu hình cap & gán lease cho VPN Node).
  - Cập nhật `DashboardView.tsx` (badge `IPv6` / `VPN`, nhóm theo `host_id`, chọn loại Node khi tạo Enroll Token) và `NodeDetailView.tsx` (tạo port VPN theo Location, xem `exit_ip`, cờ quốc gia, độ trễ, state machine realtime, nút Đổi IP async).

### 4.6. Scripts & CI (`scripts/`, `.github/workflows/`)
- [install-node.sh](file:///d:/Developer/projects/v6node/scripts/install-node.sh):
  - Thêm cờ `--with-vpn` (cài song song cả `v6node.service` + `v6node-vpn.service`) và `--vpn-only` (cho VPS không có IPv6).
  - Tải binary `sing-box 1.14.2` chính thức theo `amd64`/`arm64`, kiểm tra SHA-256 đã pin, đặt tại `/usr/local/bin/sing-box` (`0755`, root-owned).
  - Tạo user `v6node-vpn`, `/var/lib/v6node-vpn`, `/etc/sysctl.d/90-v6node-vpn.conf` và unit `/etc/systemd/system/v6node-vpn.service` với `CapabilityBoundingSet=` rỗng, `MemoryMax=512M` (tự tính theo RAM VPS), `TasksMax=512`, `OOMPolicy=continue`, `KillMode=control-group`, `StartLimitIntervalSec=0`.
- [uninstall.sh](file:///d:/Developer/projects/v6node/scripts/uninstall.sh): Hỗ trợ gỡ mục tiêu `vpn`.
- [ci-release.yml](file:///d:/Developer/projects/v6node/.github/workflows/ci-release.yml): Thêm bước tải `sing-box 1.14.2` trong CI job để chạy test thật `sing-box check -c stdin` với mọi fixture config (NordVPN, WireGuard `.conf`, OpenVPN `.ovpn`) nhằm kiểm chứng cú pháp C4 trên binary `sing-box` thật!

---

## 5. Lộ trình Triển khai (5 Giai đoạn)

1. **Giai đoạn 1 — `ChainDialer` & Shared Models**: Mở rộng `model`, viết `ChainDialer` (SOCKS5 `ATYP=0x03` + SSRF literal/port-25) và unit tests chứng minh **0 DNS leak qua VPS resolver** + không phá vỡ SSRF của cổng IPv6 native.
2. **Giai đoạn 2 — `internal/vpnbackend` Core & Providers v1**: Viết Go config renderer, `AssertConfigInvariants` (C4), loopback allocator (`127.66.x.y`), Supervisor (`start-queue`, `backoff`, `GOMEMLIMIT`, `oom_score_adj`), Health probe fallback, và 2 provider `file` (`.conf`/`.ovpn`) + `nordvpn` (exchange token + public servers cache).
3. **Giai đoạn 3 — `v6node vpn-agent` & Migration DB Node**: Tách `VPNAgentService` chạy độc lập (không đụng `netmgr`), async rotate với Blue/Green theo `seat_budget` & unique `(account, server)`, stats push in-memory.
4. **Giai đoạn 4 — Central Hub VPN Leases & Web UI**: Schema `vpn_accounts` + `vpn_account_leases` mã hóa `master.key`, reconcile khi connect, Anti-Clone `(machine_id, node_kind)`, Quick Rotate 45s cooldown, Web UI tab Tài khoản VPN + badge trạng thái.
5. **Giai đoạn 5 — `install-node.sh --with-vpn/--vpn-only`, CI `sing-box check` & Kiểm thử Toàn diện**: Cập nhật scripts, CI, docs và chạy full test suite.

---

## 6. Kế hoạch Kiểm thử (Verification Plan)

1. **Unit Tests & Security Invariants (`go test -v -race ./...`)**:
   - **`ChainDialer` (C1)**: Fake SOCKS5 upstream kiểm chứng domain `example.com` đi nguyên dạng `ATYP=0x03`, `DNSCache` có **0 lần lookup**, port `25` và IP literal `169.254.169.254`/`127.0.0.1` bị chặn; cổng IPv6 native vẫn chặn `127.0.0.1` như cũ.
   - **Renderer & Invariants (C4)**: Fuzz/unit test xác nhận mọi config sinh ra đều chứa `resolve` → `ip_is_private reject` → `port 25 reject` → `ep` + `final: block`, auth random không rỗng, không có bất kỳ key `*_path` nào; test bắt lỗi nếu cố tình chèn `local` DNS hay thiếu rule reject.
   - **Lease / Seat Budget / Partition (C2, C3, H1)**: Kiểm chứng Node chỉ mở tối đa `seat_budget`, Blue/Green chỉ kích hoạt khi còn dư ≥ 1 seat (hết seat tự chuyển stop-rồi-start), và 2 Node khác nhau có `partition_index` khác nhau không bao giờ chọn trùng `(account, server_ip)`.
   - **Supervisor / Start-Queue / Backoff (H6)**: Kiểm chứng tối đa 3 process khởi động song song, backoff tăng dần và dọn sạch child process khi stop.
   - **Hub ↔ Node E2E**: 1 máy chạy song song 1 Node `ipv6` + 1 Node `vpn` cùng `machine_id` kết nối 1 Hub không dính `409`; tạo acc VPN → cấp lease → tạo port VPN → async rotate (`202`) → Hub tắt vẫn chạy & verify qua fallback `ipify` → Hub bật lại tự sync Mirror & stats!
2. **Real `sing-box 1.14.2` Validation trên GitHub Actions CI**:
   - Tải binary `sing-box 1.14.2` (pin sha256) và chạy `sing-box check -c stdin` đối với config render từ NordVPN, WireGuard `.conf` và OpenVPN `.ovpn`.
3. **Frontend & Shell Validation**:
   - `cd web && npm run build` (0 lỗi TS), `bash -n scripts/*.sh`, cross-compile Linux `amd64`/`arm64` (`CGO_ENABLED=0`).
