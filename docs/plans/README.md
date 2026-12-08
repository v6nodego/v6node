# `docs/plans/` — Lưu trữ Kế hoạch Thiết kế & Triển khai `v6node`

Thư mục này lưu toàn bộ các bản kế hoạch kiến trúc đã chốt trong repo để tiện tra cứu, đối chiếu thiết kế và cộng tác lâu dài.

| # | Tài liệu | Trạng thái | Tóm tắt |
| --- | --- | --- | --- |
| 001 | [001-v6node-core-v2.1.md](001-v6node-core-v2.1.md) | Đã triển khai | Kiến trúc lõi `v6node` (IPv6 NetMgr, Native Go Proxy Engine, Central Hub, WSS+yamux, Web UI, Docker & 1-liner scripts) |
| 002 | [002-vpn-backend-integration-v1.md](002-vpn-backend-integration-v1.md) | Đã triển khai đầy đủ (`v1.2.0`) | Tích hợp `proxy-farm` (VPN Geo-IPv4 via `sing-box 1.14.2` userspace) bằng service độc lập `v6node-vpn.service`, đủ 6 provider (`file`, `nordvpn`, `hma`, `expressvpn`, `zoogvpn`, `surfshark`), Hub VPN Leases, HMA refresh, VPN Restore & nhóm VPS theo `host_id` |
| 003 | [003-warp-microwarp-integration.md](003-warp-microwarp-integration.md) | Đã triển khai | Tích hợp Cloudflare WARP (native 1-click Free/WARP+ trên `sing-box 1.14.2`) và `ccbkkb/MicroWARP` Sidecar (nối thẳng SOCKS5 cục bộ `127.0.0.1`, 0 tiến trình `sing-box`, hỗ trợ Kernel WG ~800KB RAM & MASQUE HTTP/3) theo phương án Hybrid PA3 |
