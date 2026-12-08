# Kế hoạch Thiết kế & Triển khai: Nâng cấp Relay Proxy Đa Chiến Lược (Multi-Exit Failover, Load-Balancing, Max Conns & Rotation)

- **Trạng thái**: Đã triển khai
- **Phạm vi**: `internal/model`, `internal/relaytunnel`, `internal/db`, `internal/proxyengine`, `internal/agent`, `internal/hub`, `web/`
- **Liên quan**: Nâng cấp tiếp nối [004-nat-exit-relay-architecture.md](004-nat-exit-relay-architecture.md).

---

## 1. Mục tiêu

Nâng cấp `BackendRelay` trên `v6node` từ mô hình **1 port ↔ 1 Exit Node cố định** sang mô hình **Đa chiến lược điều phối Exit Node + Giới hạn kết nối tối đa theo từng Exit ngay tại Data Plane của Relay Node**:
- Khi 1 NAT Exit Node offline, rớt đường hầm QUIC/TCP, **hoặc chạm trần kết nối tối đa (`exit_max_conns`)**, port proxy trên Relay **tự động chuyển mượt (`<10ms`)** sang NAT Exit Node dự phòng còn trống — **hoạt động 100% độc lập kể cả khi Central Hub đang offline**.
- Bảo vệ modem/router gia đình và 4G khỏi quá tải bằng giới hạn `exit_max_conns` riêng cho từng Exit Node (2 lớp: tại `RelayRouter` + tại chính `ExitService`).
- Hỗ trợ chỉnh sửa nóng chiến lược & pool dự phòng theo từng port (giữ nguyên `port`, `user:pass` và `Quick Rotate Link`).
- Tương thích ngược **100%** với mọi Relay Proxy hiện có (mặc định `pinned` nếu không chọn pool, `exit_max_conns = 0` = không giới hạn).

---

## 2. Thiết kế Chiến lược (5 Trục Độc Lập)

### 2.1. Chiến lược Định tuyến (`relay_strategy`)
- **`pinned`**: Khóa cứng 1 Exit chính (`relay_exit_node_id`). Offline hoặc đầy `max_conns` → từ chối, không nhảy máy.
- **`failover`**: Chọn máy đầu tiên đang online & chưa đầy `max_conns` theo thứ tự ưu tiên `[Exit chính, Dự phòng 1, ...]`. Lỗi dial do tunnel/quá tải tự thử máy kế tiếp trong cùng request (0 rớt request).
- **`round_robin`**: Xoay vòng lần lượt từng kết nối mới qua các Exit đang online & còn trống trong pool.
- **`least_conns`**: Chọn Exit đang online có tải thấp nhất (theo tỷ lệ `active_conns / max_conns` hoặc `active_conns`).
- **`lowest_latency`**: Chọn Exit đang online & còn trống có `LatencyMs` ping QUIC/TCP thấp nhất (ưu tiên QUIC khi cùng độ trễ).
- **`random`**: Chọn ngẫu nhiên đều 1 Exit đang online & còn trống cho mỗi kết nối mới.

### 2.2. Giới hạn Kết nối Tối đa mỗi Exit (`exit_max_conns`)
- Thiết lập theo từng NAT Exit Node (`0` = không giới hạn, `>0` = giới hạn kết nối đồng thời tối đa).
- Phòng thủ 2 lớp: đếm nguyên tử (`CAS`) trên `RelayRouter` + giới hạn cục bộ trên `ExitService` (trả `StatusErrOverloaded = 6` để Relay tự overflow sang Exit kế tiếp).

### 2.3. Nguồn Pool (`relay_pool_scope`)
- **`explicit`**: Danh sách `relay_exit_pool` theo đúng thứ tự ưu tiên người dùng chọn.
- **`all_attached`**: Tự động lấy mọi Exit đang gắn vào Relay đó.
- **`tag`**: Tự động lọc mọi Exit gắn vào Relay có tag khớp `relay_tag_filter`.

### 2.4. Chính sách Quay lại máy chính (`relay_failback_mode`)
- **`auto`**: Quay lại máy chính khi máy chính online liên tục >= 10s (anti-flap debounce).
- **`sticky`**: Giữ máy dự phòng đang chạy cho tới khi máy đó rớt hoặc người dùng xoay IP.

### 2.5. Chiến lược Xoay IP (`relay_rotate_mode`)
- **`ipv6_then_exit`**: Ưu tiên xoay IPv6 trên Exit đang chạy nếu có Đa IPv6; nếu IPv4-only hoặc offline → tự chuyển sang Exit online kế tiếp trong pool.
- **`switch_exit`**: Chủ động chuyển sang Exit online kế tiếp trong pool khi bấm Xoay / Quick Rotate Link / Auto-Rotate.
- **`same_exit_only`**: Chỉ xoay IPv6 trên Exit hiện tại.

---

## 3. Dynamic Auto-Slot trên Exit Node

- Nếu Exit được chọn trùng với `relay_exit_node_id` chính và có `relay_exit_slot_id` → dùng slot đã cấp trước.
- Nếu là Exit dự phòng/pool động → Relay gửi `auto:<relay_node_id>:<relay_port>:<egress_mode>`:
  - Máy IPv4-only (hoặc mode `-4`) → dial thẳng IPv4 (0 sửa NIC, 0ms).
  - Máy có Đa IPv6 (`ipv6_multi_ready`) & mode dùng IPv6 → lazy-allocate 1 IPv6 riêng (`SkipAsSource=1` trên Windows / netlink trên Linux), tự dọn sau 60 phút nhàn rỗi.

---

## 4. Kiểm thử

- Unit tests `internal/agent/relay_router_test.go` + E2E tests `internal/hub/relay_e2e_test.go`: Failover (kể cả Hub offline), `exit_max_conns` + Overflow + `least_conns`, `auto` vs `sticky` failback, `round_robin` & `lowest_latency`, Dynamic Auto-Slot IPv4/IPv6, `switch_exit` & Quick Rotate Link, `all_attached` & `tag` pool.
