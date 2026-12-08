# `docs/plans/` — Lưu trữ Kế hoạch Thiết kế & Triển khai `v6node`

Thư mục này lưu toàn bộ các bản kế hoạch kiến trúc đã chốt trong repo để tiện tra cứu, đối chiếu thiết kế và cộng tác lâu dài.

| # | Tài liệu | Trạng thái | Tóm tắt |
| --- | --- | --- | --- |
| 001 | [001-v6node-core-v2.1.md](001-v6node-core-v2.1.md) | Đã triển khai | Kiến trúc lõi `v6node` (IPv6 NetMgr, Native Go Proxy Engine, Central Hub, WSS+yamux, Web UI, Docker & 1-liner scripts) |
| 002 | [002-vpn-backend-integration-v1.md](002-vpn-backend-integration-v1.md) | Đề xuất chốt v1 (Đã qua phản biện Claude Opus 5.5) | Tích hợp `proxy-farm` (VPN Geo-IPv4 via `sing-box` userspace) bằng service độc lập `v6node-vpn.service` & Hub VPN Account Lease |
