# `docs/plans/` — Lưu trữ Kế hoạch Thiết kế & Triển khai `v6node`

Thư mục này lưu toàn bộ các bản kế hoạch kiến trúc đã chốt trong repo để tiện tra cứu, đối chiếu thiết kế và cộng tác lâu dài.

| # | Tài liệu | Trạng thái | Tóm tắt |
| --- | --- | --- | --- |
| 001 | [001-v6node-core-v2.1.md](001-v6node-core-v2.1.md) | Đã triển khai | Kiến trúc lõi `v6node` (IPv6 NetMgr, Native Go Proxy Engine, Central Hub, WSS+yamux, Web UI, Docker & 1-liner scripts) |
| 002 | [002-vpn-backend-integration-v1.md](002-vpn-backend-integration-v1.md) | Đã triển khai đầy đủ (`v1.2.0`) | Tích hợp `proxy-farm` (VPN Geo-IPv4 via `sing-box 1.14.2` userspace) bằng service độc lập `v6node-vpn.service`, đủ 6 provider (`file`, `nordvpn`, `hma`, `expressvpn`, `zoogvpn`, `surfshark`), Hub VPN Leases, HMA refresh, VPN Restore & nhóm VPS theo `host_id` |
| 003 | [003-warp-microwarp-integration.md](003-warp-microwarp-integration.md) | Đã triển khai | Tích hợp Cloudflare WARP (native 1-click Free/WARP+ trên `sing-box 1.14.2`) và `ccbkkb/MicroWARP` Sidecar (nối thẳng SOCKS5 cục bộ `127.0.0.1`, 0 tiến trình `sing-box`, hỗ trợ Kernel WG ~800KB RAM & MASQUE HTTP/3) theo phương án Hybrid PA3 |
| 004 | [004-nat-exit-relay-architecture.md](004-nat-exit-relay-architecture.md) | Đã triển khai | Kiến trúc Relay Node (`v6node-relay`, 0 capabilities, port `>=1024`) + NAT Exit Node (`v6node-exit` cho Windows/Linux sau router không port-forward), tunnel Dual-Stack QUIC UDP + auto-fallback TLS 1.3/yamux TCP, Windows `iphlpapi.dll` multi-IPv6 (`SkipAsSource=1`) & System Tray thuần Go |
| 005 | [005-warp-inprocess-engine-v1.md](005-warp-inprocess-engine-v1.md) | Đã triển khai | Nâng cấp chế độ Cloudflare WARP Native sang Pure-Go In-Process WireGuard Engine (`golang.zx2c4.com/wireguard` + `netstack`, 0 tiến trình `sing-box`, ~1–3 MB RAM/port, DNS & SSRF trong tunnel, giữ nguyên `0 capabilities` & chế độ `MicroWARP Sidecar`) |
| 006 | [006-relay-multi-strategy-v1.md](006-relay-multi-strategy-v1.md) | Đã triển khai | Nâng cấp Relay Proxy đa chiến lược (`pinned`, `failover`, `round_robin`, `least_conns`, `lowest_latency`, `random`), giới hạn kết nối tối đa mỗi Exit (`exit_max_conns` + Overflow), nguồn pool (`explicit`/`all_attached`/`tag`), `auto`/`sticky` failback, Dynamic Auto-Slot và xoay IP chuyển Exit |
| 007 | [007-auto-warp-per-port-v1.md](007-auto-warp-per-port-v1.md) | Đã triển khai | Chế độ 1-Click Auto Cloudflare WARP Free (Node tự đăng ký & tự quản lý credential riêng cho từng port `auto-warp:<port>` trong `node.db`, 0 cần tạo tài khoản/Lease trên Hub, 0 `sing-box`, chống `429` khi tạo bulk) |
