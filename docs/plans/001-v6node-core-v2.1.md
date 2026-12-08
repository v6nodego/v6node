# Kế hoạch Triển khai Dự án `v6node` (Bản Chốt v2.1 — Đã qua 2 Vòng Review Kiến trúc)

## 1. Mục tiêu & Kiến trúc Tổng thể (Goal Description)

Xây dựng **`v6node`** — hệ thống quản lý IPv6 Proxy tập trung đa VPS viết bằng **Go + SQLite (pure-Go `modernc.org/sqlite`, không cần CGO)**, thay thế hoàn toàn script `install-socks5-general-ipv6.sh` bằng 2 binary tĩnh trong cùng 1 repository:

1. **VPS Node Agent + Native Go Proxy Engine + CLI (`v6node`, Headless — KHÔNG Web UI, KHÔNG mở port quản trị)**:
   - **Data plane độc lập hoàn toàn với Central Hub**: Khi Central Hub bảo trì hoặc mất mạng, toàn bộ proxy trên VPS **vẫn hoạt động 100% bình thường** (Hub chỉ là SPOF của tầng điều khiển, DDNS và Quick Rotate Link).
   - **Native Go Proxy Engine (TCP-only ở v1)**: Hỗ trợ **SOCKS5** (RFC 1928/1929, bỏ UDP ASSOCIATE ở v1), **SOCKS4 / SOCKS4a** (tương thích ngược với `socks` của 3proxy), **HTTP/HTTPS CONNECT + Forward absolute-URI** (`Connection: close` ở v1), và chế độ **`mixed`** (peek byte đầu trong handshake deadline: `0x05` = SOCKS5, `0x04` = SOCKS4/4a, còn lại = HTTP).
   - **Quản trị mạng IPv6 chuẩn Linux (`vishvananda/netlink` + Desired-State Reconciler)**:
     - Hỗ trợ **`routed` (AnyIP + per-socket `IPV6_FREEBIND`)** và **`onlink` (`ValidLft=0xFFFFFFFF, PreferedLft=0` + `nodad` + `noprefixroute` + `AddrReplace`)**, tự động dò an toàn bằng chế độ `auto` (từ chối `routed` nếu default gateway nằm trong prefix, probe có auto-rollback 10s).
     - Ghi nhận intent bền vững trong SQLite (`managed_addrs`) theo thứ tự write-ahead trước khi chạm netlink -> Reconciler chạy lúc boot, định kỳ 30s và khi bắt `RTM_DELADDR`.
   - **Xoay IPv6 Delta cấp độ từng Port (`<5ms`, 0ms ảnh hưởng các port khác)**:
     - Chỉ thao tác đúng IPv6 của các port được chọn, xoay luôn dùng chế độ **Random** (tạo mới ban đầu hỗ trợ Random & Sequential).
     - **Generation-Tracked Grace Drain 10s**: theo dõi kết nối theo `(port, egress_generation)`; xóa IPv6 cũ khi `refcount == 0` HOẶC khi hết 10s (chủ động `Close()` kết nối còn sót trước khi del IP). Cờ `--force` dùng chung cơ chế với deadline = `0`.
   - **Kiểm soát Hạn mức Port (`PORT_START` & `MAX_PROXIES`)**: Khóa phạm vi `[PORT_START .. PORT_START+MAX_PROXIES-1]` (validate `<= 65535`), merge dải port vào `net.ipv4.ip_local_reserved_ports` qua `/etc/sysctl.d/90-v6node.conf` + `ExecStartPre=+`.
   - **Kết nối Outbound `WSS + yamux` về Central Hub & CLI local (`v6node --help`)**:
     - Xác thực Node bằng cặp khóa **Ed25519** sinh tại Node (Hub chỉ lưu public key, challenge-response).
     - Daemon chạy dưới user `v6node` với `AmbientCapabilities=CAP_NET_ADMIN` (systemd hardening, không bật `ProtectKernelTunables`), CLI giao tiếp qua Unix socket `/run/v6node/agent.sock` (`0600`, check `SO_PEERCRED`). Các bước đặc quyền như `import-3proxy` chạy ở CLI quyền root rồi đẩy dữ liệu đã parse vào daemon.

2. **Central Hub (`v6node-hub`, Web UI + Central REST API trên port `8038`)**:
   - **Web App duy nhất (Tiếng Việt ở v1)**: Nhúng React + TypeScript + Tailwind CSS v4 vào binary, lắng nghe `127.0.0.1:8038`, đưa ra ngoài qua **Cloudflare Zero Trust Tunnel** (`cloudflared service install <token>`).
   - **Quản lý Node, Quota & Cloudflare Auto-DDNS an toàn**:
     - Lưu Cloudflare API Token (mã hóa AES-256-GCM) tập trung duy nhất tại Hub.
     - Gán subdomain (DNS A, Gray Cloud, TTL `60s`) cho từng Node; **chống DDNS hijack** bằng cách đối chiếu IP Agent báo với `CF-Connecting-IP` của phiên WSS (đã pin `tcp4`) và ổn định 2 lần liên tiếp. Node không bao giờ tự chọn FQDN.
   - **Hub Proxy Mirror DB chống Split-Brain (`(db_epoch, rev)` + `outbox` + read-your-writes)**:
     - **Node là Source of Truth**; mọi thay đổi (kể cả khởi phát từ Hub) chỉ cập nhật Mirror qua luồng outbox theo cặp `(db_epoch, rev)` kèm `ack(rev)` để prune outbox và atomic staging swap khi snapshot. Mật khẩu proxy trong Hub Mirror mã hóa **AES-256-GCM** bằng `/etc/v6node-hub/master.key` (`0600`).
     - Cung cấp Fleet Search, Fleet Export (theo IPv4 hoặc Subdomain), Telegram Bot, `POST /api/v1/fleet/allocate`, **Quick Rotate Link** (`/api/v1/r/{token}`), và khôi phục Node sau rebuild VPS bằng **`--restore-from-hub <node_id> --restore-token <token>`**.

### Sơ đồ Kiến trúc Tổng thể

```mermaid
flowchart LR
    Admin["Admin Browser"]
    Ext["Hệ thống ngoài / API Client"]
    CFAPI["Cloudflare DNS API"]
    TG["Telegram Bot (duy nhất tại Hub)"]

    subgraph Edge["Cloudflare Edge & Zero Trust (Tắt Pseudo IPv4)"]
        HubUI["hub.domain.com\n(Web UI — bật Cloudflare Access)"]
        HubAPI["api.domain.com (hoặc path bypass)\n(Agent WSS + External API + Rotate Link\n+ Echo-IP + WAF Skip Rule)"]
    end

    subgraph HubVPS["Central Hub Server"]
        CFD["cloudflared"]
        Hub["v6node-hub (127.0.0.1:8038)\nWeb UI + Fleet API + Echo-IP\n+ Verified Auto-DDNS + Encrypted Mirror\n+ yamux Broker (db_epoch/rev sync)"]
    end

    subgraph Node1["VPS Node 1 (Headless, user v6node + CAP_NET_ADMIN)"]
        A1["v6node daemon\nNative Go Proxy (SOCKS5/4/HTTP/Mixed)\n+ SSRF Guard + Netlink Reconciler\n+ Generation Drain 10s + Local SQLite"]
        CLI1["SSH CLI: v6node --help\n(root khi import-3proxy)"]
        Net1["Linux Netlink (vishvananda/netlink)\nrouted (IPV6_FREEBIND) | onlink (ValidLft=0xFFFFFFFF, PreferedLft=0)"]
        Ports1["Listeners 0.0.0.0:60000..60999\n(ip_local_reserved_ports merge)"]
    end

    Admin -->|HTTPS + Login + CSRF| HubUI --> CFD --> Hub
    Ext -->|HTTPS + Scoped API Key / Rotate Link| HubAPI --> CFD

    Hub -->|Verified Auto-DDNS A Record| CFAPI
    Hub -->|Export / IP & Clone Alerts| TG

    A1 == "Outbound tcp4 WSS + yamux\n(Ed25519 Auth, 20s Keepalive, Outbox Sync)" ==> HubAPI

    CLI1 -->|"/run/v6node/agent.sock (0600, SO_PEERCRED)"| A1
    A1 --> Net1
    A1 --- Ports1
```

---

## 2. Thiết kế Chuyên sâu Tầng Mạng, Bảo mật & Đồng bộ (Chuẩn hóa toàn bộ C1–C6, H1–H10, M1–M11, F1–F6)

### 2.1. Tầng Mạng Linux IPv6 (`internal/netmgr`)

1. **Chống lỗi RFC 6724 Source Selection & Bẫy `vishvananda/netlink` (C1, F2)**:
   - Khi add/replace IPv6 proxy ở chế độ `onlink`, bắt buộc truyền **`ValidLft: 0xFFFFFFFF, PreferedLft: 0`** kết hợp **`Flags: IFA_F_NODAD | IFA_F_NOPREFIXROUTE`**.
   - Reconciler dùng **`AddrReplace`** để chuẩn hóa cờ cho toàn bộ IP managed (bao gồm cả IP vừa import từ `3proxy.cfg` cũ vốn đang preferred).
   - Nếu phát hiện IP mồ côi thuộc prefix do script cũ để lại (không có trong cfg) -> báo rõ cho admin, cung cấp cờ `--adopt-orphans` để nhận quản lý và dọn sạch có kiểm soát.
   - Toàn bộ kết nối outbound của chính `v6node` daemon (WSS về Hub, IPv4 watchdog) **pin cứng `tcp4`**.
2. **Hai chiến lược `NetDriver`: `routed | onlink | auto` an toàn (H1, F3, M10)**:
   - **`routed` (AnyIP + per-socket `IPV6_FREEBIND`)**: Thêm route `ip -6 route add local <prefix>/<len> dev lo` và bật cờ socket **`IPV6_FREEBIND`** trên dialer của proxy.
   - **An toàn chống mất mạng khi probe `routed` (F3)**: Tuyệt đối từ chối `routed` nếu default IPv6 gateway nằm trong `<prefix>/<len>`; `probe-ipv6.sh` chạy thử theo kiểu transaction có auto-rollback sau 10s.
   - **`onlink`**: Gán từng IP qua `vishvananda/netlink` chuẩn F2.
3. **Desired-State Reconciler & Thứ tự Write-Ahead `managed_addrs` (C2, F4, M4)**:
   - Bảng `managed_addrs(ip TEXT PRIMARY KEY, port INTEGER, state TEXT, delete_at DATETIME)` (`state` ∈ `pending|active|draining`).
   - Thứ tự write-ahead: thêm IP = INSERT DB TRƯỚC -> netlink `AddrReplace` -> UPDATE `active`; xóa IP = netlink `AddrDel` TRƯỚC -> DELETE DB.
   - Reconciler chạy lúc khởi động, định kỳ `30s`, và khi nhận netlink `RTM_DELADDR`.
4. **Tính Prefix, Sinh IPv6 & Ephemeral Port Reservation (H2, H3, F1)**:
   - Lấy prefix length thật từ netlink (`/48`, `/56`, `/64`; hỗ trợ override `IPV6_SUBNET`; từ chối `/124`–`/128`).
   - Chọn `ipv6_base` ưu tiên `global`, `static`, `!IFA_F_TEMPORARY`, `!IFA_F_DEPRECATED`. So sánh toàn bộ bằng **`netip.Addr`**. Loại trừ subnet-router anycast (IID `0`), RFC 5453 reserved IID, `ipv6_base`, default gateway, và `managed_addrs`.
   - Validate `1024 <= PORT_START` và `PORT_START + MAX_PROXIES - 1 <= 65535`. Ghi `/etc/sysctl.d/90-v6node.conf` bằng cách **merge** dải port vào `net.ipv4.ip_local_reserved_ports`, áp lại khi khởi động bằng **`ExecStartPre=+`**.

---

### 2.2. Native Go Proxy Engine (`internal/proxyengine`)

1. **Chống SSRF toàn diện trên mọi đường Dial & Chặn Port 25 (C3 + Ghi chú #1)**:
   - Áp deny-list trong **`net.Dialer.Control` trên địa chỉ IP thực tế sau khi resolve** (chống DNS rebinding), áp đồng nhất cho **mọi giao thức**.
   - Chạy **`addr.Unmap()`** trước khi kiểm tra; chặn đầy đủ IPv4/IPv6 private/reserved/metadata, IPv4 nhúng trong `::ffff:0:0/96`, `64:ff9b::/96` (NAT64), `2002::/16` (6to4), toàn bộ IP của chính VPS node, và outbound **port 25** (SMTP).
2. **Giao thức TCP-only v1, HTTP Hygiene & DNS Cache (H6, M7, Y1 + Ghi chú #3, #5)**:
   - Hỗ trợ `socks5` (TCP-only), `socks4` (SOCKS4/4a), `http` (`CONNECT` + forward absolute-URI), và `mixed`.
   - **HTTP Forward**: Strip hop-by-hop headers + `Proxy-Authorization`, không thêm `X-Forwarded-For`/`Via`, trả `Connection: close`.
   - **DNS Cache & `-64`**: Resolve `A + AAAA` với in-process DNS cache `65536` entries, TTL `60s` + negative cache `5s`.
3. **Listener, Auth Throttle & Generation Drain (H4, H5, H10, M3)**:
   - Bind `0.0.0.0:<port>`; auth `subtle.ConstantTimeCompare` + bounded LRU auth throttle theo source IP.
   - Generation Drain 10s (`--force` = deadline `0`), `LimitNOFILE=1048576`, `sync.Pool` 16KB hoặc `--zero-copy` splice.

---

### 2.3. Kênh `WSS + yamux`, Sync `(db_epoch, rev)` & Bảo mật Hub

1. **Ed25519 Identity, Pin `machine_id` & Anti-Clone**: Node sinh Ed25519 (`/var/lib/v6node/identity.key`, `0600`), challenge-response, pin `machine_id` + kiểm tra bất thường `boot_id` + `ipv4_public` -> `409` + cảnh báo; single-layer yamux KeepAlive `20s` + backoff jitter.
2. **Đồng bộ chống Split-Brain `(db_epoch, rev)` + Outbox + Read-Your-Writes**: WAL snapshot gzipped 500 bản ghi/trang + atomic staging swap; mọi ghi từ Hub chỉ cập nhật Mirror qua outbox + chờ `last_applied_rev >= returned_rev`; `ack(rev)` prune outbox.
3. **Cloudflare Access/WAF, Verified DDNS & Echo-IP**: Tách `hub.`/`api.` (tùy chọn nâng cao) hoặc 1 domain đơn giản; tắt Pseudo IPv4; Verified Auto-DDNS đối chiếu `CF-Connecting-IP` + 2 lần đồng thuận.
4. **Quick Rotate Link (`/api/v1/r/{token}`), AES-GCM Mirror, Scoped API Keys & Restore Token (`--restore-from-hub`)**.

---

## 3. Lộ trình 6 Giai đoạn (Đã Hoàn thành)

1. GĐ0 — Spike Mạng Linux IPv6 (`scripts/probe-ipv6.sh` & Netns Test Harness).
2. GĐ1 — VPS Node Độc lập (`v6node`: NetMgr + Native Proxy Engine + Local SQLite + CLI + Root Import 3proxy).
3. GĐ2 — Kênh `WSS + yamux`, Ed25519 Auth & `(db_epoch, rev)` Sync.
4. GĐ3 — Central Hub Backend (`v6node-hub`).
5. GĐ4 — Central Hub Web UI (`web/`, Tiếng Việt v1).
6. GĐ5 — Scripts Setup, Docker Compose + `cloudflared`, Docs, CI & Kiểm thử Toàn diện (bổ sung tự phục hồi đổi IPv6 subnet động ISP).
