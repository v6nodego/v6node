# `v6node` — Hệ thống Quản lý IPv6 Proxy Tập trung Đa VPS

Repo chính thức: **https://github.com/v6nodego/v6node**

`v6node` gồm 2 binary Go tĩnh thuần (`CGO_ENABLED=0`, SQLite pure-Go `modernc.org/sqlite`) — hỗ trợ đồng thời **IPv6 Proxy** (`v6node.service`), **VPN Geo-IPv4 Proxy** (`v6node-vpn.service`), **Relay Node** (`v6node-relay.service`) và **NAT Exit Node** (`v6node-exit` trên Windows & Linux sau router NAT không cần port-forward):

1. **`v6node` (VPS Node Daemon + Native Go Proxy Engine + CLI, Headless)**:
   - Không Web UI, không mở port quản trị. Data plane chạy độc lập 100% ngay cả khi Central Hub bảo trì hoặc mất mạng.
   - Hỗ trợ **SOCKS5** (TCP-only v1), **HTTP CONNECT & Forward** (`Connection: close`, strip `Proxy-Authorization`, không thêm `X-Forwarded-For`/`Via`), và chế độ **`mixed`**.
   - **IPv6 Service (`v6node.service`, user `v6node`, `CAP_NET_ADMIN`)**: quản trị IPv6 chuẩn Linux (`vishvananda/netlink` + Desired-State Reconciler + write-ahead `managed_addrs`), tự phục hồi khi NIC reset hoặc ISP đổi IPv6 prefix động, xoay IPv6 `<5ms` với Generation-Tracked Grace Drain 10s.
   - **VPN Geo-IPv4 Service (`v6node-vpn.service`, user `v6node-vpn`, 0 capabilities, `MemoryMax` + `OOMPolicy=continue`)**: chạy hoàn toàn độc lập với IPv6 (chạy được cả trên VPS chỉ có IPv4), hỗ trợ đủ **8 provider**: **HMA VPN (`se-platform` License Key + dynamic discovery + làm mới credentials)**, **NordVPN (NordLynx)**, **ExpressVPN (Manual OpenVPN)**, **ZoogVPN (OpenVPN)**, **Surfshark (WireGuard `.conf`/key + public clusters)**, **Cloudflare WARP (tạo trực tiếp 1-click Free trên từng VPN Node không cần Lease hoặc WARP+ qua Hub, chạy Pure-Go WireGuard in-process với 0 tiến trình `sing-box`, không cần cài `sing-box`, ~1–3MB RAM/port)**, **MicroWARP Sidecar (`ccbkkb/MicroWARP` cấu hình cục bộ trực tiếp trên VPN Node nối `127.0.0.1` với 0 tiến trình `sing-box`, hỗ trợ MASQUE HTTP/3 & Kernel WG ~800KB RAM)** và **File `.conf`/`.ovpn`**. Hỗ trợ chiến lược xoay IP theo từng port (`same_location`/`same_country`/`any_geo`/`pool`), **đổi Location & đổi nguồn/provider VPN nóng** (Hub Lease ↔ WARP ↔ MicroWARP) hoặc **gắn Forward tạm thời** sang bất kỳ proxy nào trong Fleet (IPv6 / Relay / VPN) hoặc Custom SOCKS5/HTTP upstream (giữ nguyên `host:port`, `user:pass`, giải phóng ngay RAM & VPN seat, hẹn giờ TTL tự hoàn nguyên kể cả khi mất Hub), tự ngắt VPN khi rảnh (mặc định 15 phút) + **Wake-on-Demand**, chống rò DNS (`ATYP=0x03` / HTTP CONNECT), chặn SSRF/port 25 cả trước & trong tunnel, Blue/Green make-before-break theo `seat_budget` & RAM, async rotate `202 Accepted`, và khôi phục VPN node (`VPN_ONLY=1 RESTORE_FROM_HUB=...`). *(Lưu ý: VPN proxy hỗ trợ TCP-only).*
   - **Relay Node Service (`v6node-relay.service`, user `v6node-relay`, 0 capabilities, `port_start >= 1024`)**: chạy trên VPS công cộng (chỉ cần IPv4), mở cổng proxy công cộng (`50000+`) xác thực client ngay tại VPS Relay (0 DNS leak) và mở Dual-Stack tunnel `:8443` trên cả **QUIC UDP** và **TLS 1.3 + Pooled `yamux` TCP** xác thực Mutual Ed25519 (`TLS 1.3 ExportKeyingMaterial`) để trung chuyển trực tiếp tới NAT Exit Node mà không đi qua Central Hub. Hỗ trợ **đa chiến lược định tuyến NAT Exit cục bộ** (`pinned`, `failover` với `auto` 10s / `sticky` failback, `round_robin`, `least_conns`, `lowest_latency`, `random`), 3 nguồn pool (`explicit`, `all_attached`, `tag`), **giới hạn kết nối tối đa theo từng Exit (`exit_max_conns` + tự động Overflow 2 lớp)**, **Dynamic Auto-Slot** và xoay IP/chuyển Exit (`ipv6_then_exit`, `switch_exit`, `same_exit_only`) qua cả Web UI, Auto-Rotate và Quick Rotate Link.
   - **NAT Exit Node (`v6node-exit`, Windows Service + System Tray thuần Go & Linux `v6node-exit.service`)**: chạy trên máy Windows/Linux sau router NAT/CGNAT với **0 port inbound**, tự ưu tiên **QUIC UDP** (triệt tiêu TCP-over-TCP HoL blocking) và tự fallback sang **TLS 1.3 + Pooled TCP** nếu mạng chặn UDP. Tự động kiểm chứng & cấp phát **nhiều địa chỉ IPv6** (qua Win32 `iphlpapi.dll` với `SkipAsSource=1` + `PreferredLifetime=0` trên Windows hoặc `netlink` trên Linux), xoay IPv6 độc lập từng port, tự rebind khi router nhà đổi prefix `/64`, hoặc chạy mượt ở chế độ IPv4 mạng nhà nếu chưa có IPv6 — luôn bảo vệ LAN nội bộ (`192.168.x.x`/router) bằng `SSRFGuard`.
   - Bảo vệ SSRF toàn diện (`net.Dialer.Control` + `Addr.Unmap()` + kiểm tra IPv4 nhúng trong NAT64 `64:ff9b::/96` & 6to4 `2002::/16` + chặn mặc định SMTP port 25).
2. **`v6node-hub` (Central Hub, `127.0.0.1:8038` + Embedded React/Tailwind v4 Web UI)**:
   - Kết nối tới các VPS Node qua kênh outbound **`tcp4` WSS + yamux** xác thực **Ed25519** + pin `machine_id`/`boot_id` chống clone VPS.
   - Kho **Tài khoản VPN & Phân bổ Lease** (mã hóa AES-256-GCM bằng `master.key`, tự đổi Nord Access Token 1 lần lấy private key rồi hủy token, tự chia phân vùng server không trùng lặp giữa các VPN Node).
   - Mirror DB mã hóa mật khẩu bằng **AES-256-GCM** (`/etc/v6node-hub/master.key`, `0600`), đồng bộ theo `(db_epoch, rev)` outbox + `ack(rev)` + WAL Snapshot Staging Swap + read-your-writes.
   - **Verified Auto-DDNS** (Cloudflare DNS A, Gray Cloud, TTL `60s`, đối chiếu `CF-Connecting-IP` + ổn định 2 lần liên tiếp).
   - Fleet Search, Fleet Export (IPv4 hoặc Subdomain FQDN), Fleet Allocate, Dual Check, Telegram Bot, **Quick Rotate Link** (`/api/v1/r/{token}` — cooldown 15s IPv6 / 45s VPN), và khôi phục Node sau rebuild VPS (**`--restore-from-hub`**).

> Tài liệu thiết kế & kế hoạch triển khai được lưu tại [docs/plans/README.md](docs/plans/README.md).

---

## 1. Cài đặt Nhanh 1 Dòng (Linux)

> Lưu ý: Sau khi push code lên `v6nodego/v6node`, hãy tạo tag release đầu tiên (vd `git tag v1.0.0 && git push --tags`) để GitHub Actions tự động build và phát hành binary `amd64`/`arm64` lên GitHub Releases.

### Bước 0 — Kiểm chứng mạng IPv6 trên VPS Node (khuyên chạy trước)
```bash
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/probe-ipv6.sh | sudo bash
```

### Bước 1 — Cài Central Hub (`v6node-hub`, 127.0.0.1:8038)
```bash
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-hub.sh | sudo bash
```
*(Script tự tải binary từ GitHub Releases, sinh `/etc/v6node-hub/master.key`, tạo systemd service và cài `cloudflared` nếu bạn nhập Tunnel Token.)*

#### Thiết lập Cloudflare Tunnel (làm 1 lần duy nhất)
- **Cách đơn giản nhất (1 domain duy nhất)**: Tạo 1 Public Hostname (vd `hub.domain.com`) trỏ về `http://127.0.0.1:8038`. Dùng luôn trang đăng nhập sẵn có của `v6node-hub` (bcrypt + HttpOnly cookie + CSRF + rate-limit). *(Mặc định Cloudflare đã đặt **Pseudo IPv4 = Off**, chỉ cần kiểm tra nếu bạn từng tự bật lên.)*
- **Tùy chọn nâng cao (nếu muốn bật thêm Cloudflare Access/OTP trước Web UI)**: Tách 2 Public Hostname cùng trỏ về `http://127.0.0.1:8038`:
  - `hub.domain.com` → Bật Cloudflare Access cho Web UI.
  - `api.domain.com` → Bypass Access + WAF Skip Rule cho `/api/v1/agent/*`, `/api/v1/r/*`, `/api/v1/d/*`, `/api/v1/echo`.

### Bước 2 — Cài VPS Node & Tự động Enroll vào Hub (hỗ trợ chạy chung ngay trên VPS Hub!)
> **Chỉ có 1 VPS?** Bạn hoàn toàn có thể cài `v6node` (Node) **ngay trên chính VPS đang chạy `v6node-hub`** (tổng RAM cả Hub + Node + `cloudflared` chỉ ~40–60 MB, tách biệt user & port nên không xung đột).

Mở Web UI → nhấn **Thêm VPS Node** → chọn loại **IPv6** hoặc **VPN Geo-IPv4** → copy lệnh 1-liner và chạy trên VPS (kể cả chính VPS Hub):
```bash
# Cài IPv6 Node (v6node.service):
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://hub.domain.com ENROLL_TOKEN=<ENROLL_TOKEN> PORT_START=60000 MAX_PROXIES=1000 bash

# Hoặc cài VPN Geo-IPv4 Node độc lập (v6node-vpn.service, chạy được cả trên VPS chỉ có IPv4):
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo VPN_ONLY=1 HUB_URL=https://hub.domain.com VPN_ENROLL_TOKEN=<VPN_TOKEN> VPN_PORT_START=61000 VPN_MAX_PROXIES=30 bash

# Hoặc cài CẢ HAI (v6node.service + v6node-vpn.service tách biệt trên cùng 1 VPS):
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo WITH_VPN=1 HUB_URL=https://hub.domain.com ENROLL_TOKEN=<V6_TOKEN> VPN_ENROLL_TOKEN=<VPN_TOKEN> bash

# Hoặc cài Relay Node (VPS công cộng hỗ trợ trung chuyển NAT Exit Node, mở port >= 1024 + tunnel :8443 QUIC/TCP):
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo RELAY_ONLY=1 HUB_URL=https://hub.domain.com RELAY_ENROLL_TOKEN=<RELAY_TOKEN> RELAY_PORT_START=50000 RELAY_MAX_PROXIES=1000 RELAY_TUNNEL_PORT=8443 bash

# Hoặc cài NAT Exit Node trên Linux sau router NAT (0 port inbound):
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo EXIT_ONLY=1 HUB_URL=https://hub.domain.com EXIT_ENROLL_TOKEN=<EXIT_TOKEN> bash
```

### Bước 2B — Cài NAT Exit Node trên máy Windows (Bộ cài 1-Click `.exe` hoặc PowerShell, không cần mở port router)
- **Cách 1 — Bộ cài 1-Click `.exe` dùng nhiều máy (Khuyên dùng, giống MeshCentral)**:
  Mở Web UI → nhấn **Bộ cài Windows (.exe)** → tạo hồ sơ bộ cài (chọn sẵn Relay Node, Tags, chế độ `Auto` / `Service` / `Portable`, giới hạn lượt dùng hoặc không giới hạn) → bấm **Tải `.exe`** hoặc **Copy link** (`/api/v1/d/<token>`, mở trực tiếp trên trình duyệt máy Windows không cần đăng nhập Hub; có thể tắt/đổi link độc lập, chống bot preview & rate-limit).
  Chép và click đúp file `.exe` đó trên bất kỳ máy Windows nào — tự ẩn cửa sổ terminal hoàn toàn (`conhost --headless`), tự gỡ token trước khi chép `v6node.exe` sạch vào hệ thống, tự đặt tên theo `ComputerName` (tự tránh trùng `-2`, `-3`), tự gắn Relay và chạy ẩn trong System Tray. Thu hồi bộ cài trên Hub chỉ chặn máy mới, không ngắt các máy đã cài.
- **Cách 2 — PowerShell 1-liner (cho từng máy đơn lẻ)**:
  Mở Web UI → nhấn **Thêm VPS Node** → chọn **NAT Exit (Windows / Linux)** → mở **PowerShell (Run as Administrator)** và dán:
```powershell
$env:HUB_URL='https://hub.domain.com'; $env:ENROLL_TOKEN='<EXIT_TOKEN>'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex
```
*(Nếu chạy không có quyền Admin hoặc thêm `$env:PORTABLE='1'`, script tự chạy chế độ Portable Tray không cần cài Windows Service.)*
*(Để nâng cấp `v6node` sau này trên bất kỳ VPS Linux nào mà giữ nguyên 100% port, quota & cấu hình mạng: chỉ cần chạy `sudo v6node update`.)*

### Cách khác — Chạy Hub + `cloudflared` bằng Docker / Kiri (trên máy tính cá nhân hoặc VPS)
```bash
cp .env.hub.example .env.hub
# Điền domain & CF_TUNNEL_TOKEN vào .env.hub, sau đó chạy:
docker compose --env-file .env.hub -f docker-compose.hub.yml up -d --build
```
- `cloudflared` dùng chung network namespace (`network_mode: service:v6node-hub`) nên trên Cloudflare Tunnel bạn vẫn trỏ Public Hostname về **`http://127.0.0.1:8038`**.
- Toàn bộ `hub.db` + `master.key` lưu bền vững trong volume `v6node_hub_data`.

---

## 2. Di trú từ `3proxy` cũ & Khôi phục VPS

### Di trú từ `3proxy` cũ (chạy bằng root qua SSH)
```bash
sudo v6node import-3proxy
# Dọn luôn IPv6 mồ côi do script cũ để lại:
sudo v6node import-3proxy --adopt-orphans
```
Tự động parse `user:pass` (hỗ trợ password chứa `:`/khoảng trắng), `-4`/`-64`/`-e<ipv6>`, đánh dấu `shared_base` cho `base+0`, dừng `3proxy.service` + `3proxy-autorun.service`, chuẩn hóa `preferred_lft 0`, và **tự động rollback bật lại `3proxy`** nếu bind port lỗi.

### Khôi phục Node sau khi Rebuild VPS (`--restore-from-hub`)
Vào trang Chi tiết Node trên Web UI → nhấn **Restore Token**, sau đó chạy 1-liner trên VPS mới:
```bash
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=https://api.domain.com RESTORE_FROM_HUB=<NODE_ID> RESTORE_TOKEN=<RESTORE_TOKEN> bash
```
Nếu VPS mới có `/64` prefix khác, `v6node` giữ nguyên 100% port + `user:pass` và tự sinh lại IPv6 trong prefix mới.

### Gỡ cài đặt an toàn (có tự động backup)
```bash
# Mục tiêu hỗ trợ: node | vpn | relay | exit | hub | all
curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/uninstall.sh | sudo bash -s -- node
```

### Backup Central Hub
- Trong Web UI (**Cài đặt → Backup Hub DB (VACUUM INTO)**) hoặc `POST /api/v1/backup`.
- **Bắt buộc backup kèm** `/etc/v6node-hub/master.key` (`0600`).

---

## 3. Demo Cục bộ trên Windows (`--driver=mock`)

```powershell
# Terminal 1: Central Hub (:8038)
.\bin\v6node-hub.exe -listen 127.0.0.1:8038 -admin-pass Admin1234! -secure-cookies=false -public-api-url http://127.0.0.1:8038

# Terminal 2: VPS Node mock
.\bin\v6node.exe agent -driver mock -listen-host 127.0.0.1 -port-start 60000 -max-proxies 100 -socket tcp://127.0.0.1:18038

# Terminal 3: CLI local
$env:V6NODE_SOCKET="tcp://127.0.0.1:18038"
.\bin\v6node.exe status
.\bin\v6node.exe bulk --count 5 --proto mixed
.\bin\v6node.exe rotate --ports 60000,60001
```

---

## 4. Ví dụ REST API (`curl`)

```bash
# Cấp phát tự động 5 proxy trên các VPS gắn tag "sg"
curl -X POST https://api.domain.com/api/v1/fleet/allocate \
  -H "Authorization: Bearer v6k_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"count":5,"tags":["sg"],"protocol":"mixed","username_prefix":"cust","random_password":true}'

# Xoay IPv6 tức thì (<5ms) cho port 60001, 60002
curl -X POST https://api.domain.com/api/v1/nodes/<NODE_ID>/proxies/rotate \
  -H "Authorization: Bearer v6k_YOUR_KEY" \
  -H "Content-Type: application/json" \
  -d '{"ports":[60001,60002],"force":false}'

# Export theo Subdomain FQDN (API key cần scope secrets:read)
curl -H "Authorization: Bearer v6k_YOUR_KEY" \
  "https://api.domain.com/api/v1/fleet/export?host_mode=fqdn&format=user:pass@host:port"

# Quick Rotate Link (128-bit token, cooldown 15s, chống bot preview)
curl -X POST https://api.domain.com/api/v1/r/<TOKEN>
```
