# Đổi cổng proxy từ Hub

## Hành vi

- Đổi một proxy IPv6, VPN hoặc Relay sang cổng TCP trống trong dải hiện tại của Node. Sau khi chuyển thành công, client phải kết nối lại bằng cổng mới. Proxy đang tắt giữ nguyên trạng thái.
- Web UI cung cấp **Đổi cổng** tại chi tiết Node và danh sách Fleet. API `POST /api/v1/nodes/{id}/proxies/{port}/move-port` nhận `new_port` và `proxy_id`, áp dụng quyền Operator và ACL của Node.
- Chặn đổi cổng nếu proxy đang là đích Fleet Forward, kể cả cấu hình còn chờ xác nhận. Hiển thị nguồn Forward theo ACL. Khi kết quả chưa rõ, tải lại proxy theo định danh trước khi gửi lại.

## Triển khai

- Node giữ socket đích trước khi cập nhật SQLite. Một giao dịch chuyển cổng, cấu hình phụ thuộc, quota và sự kiện outbox. Sau commit, kích hoạt listener mới, đóng listener và phiên cũ. Lỗi trước commit giữ proxy cũ phục vụ.
- IPv6 giữ địa chỉ egress và chuyển quyền sở hữu trong `managed_addrs`. VPN giữ upstream, trạng thái ngủ, Forward đi ra và credentials của lease cục bộ. Nếu VPN đang thiết lập kết nối hoặc xoay, báo thử lại. Relay giữ chiến lược định tuyến và slot Exit. Hub đồng bộ lại số cổng của slot với Exit, kể cả khi Exit kết nối lại sau đó.
- Định danh proxy bền vững đi qua outbox, snapshot và restore. Quick Rotate Link và cooldown đi theo định danh. Tác vụ chạy nền và telemetry kiểm tra định danh khi dùng số cổng. Hub triển khai trước Node và chỉ bật thao tác khi Node hỗ trợ và mirror có định danh.

## Kiểm thử

- Kiểm tra ba backend, ngắt phiên cũ, tái sử dụng cổng, restart, quay vòng qua Quick Rotate Link cũ, VPN ngủ và Relay có Exit offline.
- Kiểm tra xung đột dải, proxy hoặc socket, lỗi SQLite, timeout sau commit, thao tác đồng thời, Fleet Forward hiện có và đang chờ đồng bộ.
- Build Web UI, chạy Go test và cross-build hai binary thuần Go cho Linux amd64/arm64 và Windows amd64.
