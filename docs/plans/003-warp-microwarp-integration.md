# Kế hoạch Tích hợp Cloudflare WARP & `ccbkkb/MicroWARP` (Phương án Hybrid PA3)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model`, `internal/vpnbackend/providers/warp`, `internal/vpnbackend/providers/microwarp`, `internal/hub`, `internal/agent`, `web/`
- **Tham chiếu**: `https://github.com/ccbkkb/MicroWARP`

---

## 1. Động lực & Quyết định Kiến trúc (PA3 — Hybrid)

`ccbkkb/MicroWARP` mang lại 2 điểm mạnh bổ trợ cho `v6node`:
1. **Cloudflare WARP / WARP+**: IPv4 sạch từ mạng Cloudflare Anycast (miễn phí hoặc WARP+), không cần mua tài khoản VPN trả phí riêng.
2. **Kiến trúc siêu nhẹ (`~800 KB RAM` Kernel WireGuard hoặc `MASQUE HTTP/3` qua `usque`)**: vượt qua các nhà mạng/VPS chặn UDP WireGuard hoặc chạy mật độ cao trên VPS ít RAM.

Thay vì ép mọi VPS phải cài thêm Docker hoặc thay đổi mô hình bảo mật `0 capabilities` của `v6node-vpn.service`, `v6node` triển khai đồng thời **2 provider bổ trợ nhau (Hybrid)**:

| Tiêu chí | Provider `warp` (Native) | Provider `microwarp` (Sidecar) |
| --- | --- | --- |
| **Cách chạy trên VPS** | Thuần userspace qua `sing-box 1.14.2` | Container/dịch vụ `ccbkkb/MicroWARP` cục bộ trên `127.0.0.1` |
| **Yêu cầu Docker / `CAP_NET_ADMIN`** | **Không** (0 capabilities) | Có (chỉ cho container MicroWARP) |
| **Giao thức tunnel** | Cloudflare WireGuard (`reserved` 3-byte) | Kernel WireGuard (`~800 KB RAM`) hoặc **MASQUE HTTP/3** (`usque`) |
| **Số tiến trình `sing-box` / port** | 1 (tự tắt khi rảnh theo Idle Auto-Sleep) | **0 tiến trình `sing-box`** (`~0 MB RAM` thêm mỗi port) |
| **Idle Auto-Sleep & Wake-on-Demand** | Có (mặc định 15 phút) | Bỏ qua (luôn sẵn sàng vì không tốn `sing-box`) |
| **Đăng ký 1-click & Refresh** | Có (`POST /api/v1/vpn/accounts/{id}/refresh`) | Không cần (sidecar tự quản lý đăng ký WARP) |

---

## 2. Thiết kế Chi tiết

### 2.1. Native Provider `warp` (`internal/vpnbackend/providers/warp`)
- **Tự động đăng ký 1-click (Pure Go)**:
  - Sinh cặp khóa X25519 bằng thư viện chuẩn `crypto/ecdh`.
  - Gọi `POST https://api.cloudflareclient.com/v0a2158/reg` để lấy `client_id` (3-byte `reserved` header), `interface.addresses`, và `peers[0]`.
  - Nếu có `warp_license_key`, gọi tiếp `PUT /v0a2158/reg/{id}/account` để nâng cấp **WARP+**.
  - Hỗ trợ nhập thủ công (`warp_private_key`, `warp_reserved` dạng base64 hoặc `a,b,c`, `warp_address_v4`, `warp_endpoint`).
- **Endpoint Pool**:
  - Cho phép nhập `warp_endpoint` (`IP:PORT`) tùy chỉnh; nếu bỏ trống sẽ dùng pool 12 endpoint IPv4 Cloudflare Anycast chuẩn (`162.159.192/193/195.x` × các port `2408/500/1701/4500`).
- **Tương thích `sing-box 1.14.2` & Invariants**:
  - Render `endpoints[0]` kiểu `wireguard` kèm `peers[0].reserved: [b0, b1, b2]`.
  - Giữ nguyên toàn bộ bất biến bảo mật C4/M1/M2/M5 (`AssertConfigInvariants`, chặn `ip_is_private`, chặn port 25, auth loopback ngẫu nhiên).
  - Đã kiểm chứng trực tiếp bằng `sing-box 1.14.2 check -c stdin`.
- **Làm mới danh tính 1-click**:
  - `POST /api/v1/vpn/accounts/{id}/refresh` đăng ký lại cặp khóa & `client_id` mới (giữ nguyên `custom_endpoint` & `warp_license_key` nếu có) và đồng bộ xuống các VPN Node.

### 2.2. Sidecar Provider `microwarp` (`internal/vpnbackend/providers/microwarp`)
- **Direct Local Upstream (`0 sing-box`)**:
  - `internal/agent/vpn_service.go` dùng `directUpstreamProcess` để nối thẳng `proxyengine.ChainDialer` tới `SocksAddr` cục bộ (vd `127.0.0.1:1080`) mà **không spawn bất kỳ tiến trình `sing-box` nào**.
  - Vẫn giữ nguyên toàn bộ lớp bảo vệ của `v6node`:
    - Xác thực `user:pass` độc lập từng port, thống kê lưu lượng (`bytes_in`/`bytes_out`/`active_conns`), Quick Rotate Link, Mirror Sync.
    - Chống rò DNS (`ATYP=0x03`, không phân giải domain trên host).
    - Chặn SSRF literal IP và chặn SMTP port 25 ở `ChainDialer`.
- **Bảo vệ chống SSRF Pivot**:
  - `microwarp.Validate` **chỉ cho phép địa chỉ loopback IPv4 (`127.0.0.0/8` hoặc `localhost`)**, từ chối mọi IP public/LAN/IPv6 bên ngoài để không biến MicroWARP thành open-relay.
- **Lệnh Docker Sidecar gợi ý (trên VPN Node, bind chặt `127.0.0.1:1080`)**:
  - **Kernel WireGuard (`~800 KB RAM`)**:
    ```bash
    docker run -d --name microwarp --restart unless-stopped \
      --cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 \
      -p 127.0.0.1:1080:1080 -e ALLOW_NO_AUTH=1 -v microwarp-data:/var/lib/microwarp \
      ghcr.io/ccbkkb/microwarp:latest
    ```
  - **MASQUE HTTP/3 (`usque` — vượt chặn UDP, không cần `NET_ADMIN`)**:
    ```bash
    docker run -d --name microwarp --restart unless-stopped \
      -p 127.0.0.1:1080:1080 -e TUNNEL_PROTOCOL=masque -e ALLOW_NO_AUTH=1 \
      -v microwarp-data:/var/lib/microwarp \
      ghcr.io/ccbkkb/microwarp:latest
    ```

---

## 3. Kiểm thử & Bất biến

- **Unit & Real `sing-box` check**: `internal/vpnbackend/providers/warp/warp_test.go` & `internal/vpnbackend/providers/microwarp/microwarp_test.go`.
- **Hub + Agent E2E (`TestHubWARPAndMicroWARPE2E` trong `internal/hub/vpn_e2e_test.go`)**:
  - Đăng ký 1-click `warp` -> cấp lease -> tạo port -> online -> làm mới `client_id`.
  - Tạo `microwarp` -> xác minh từ chối non-loopback (`400`) -> tạo port -> online -> **khẳng định spawn 0 tiến trình `sing-box`** -> tunnel traffic HTTP thật qua loopback SOCKS5 với `ATYP=0x03`.
