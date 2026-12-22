//go:build linux

package netmgr

import (
	"context"
	"fmt"
	"time"

	"v6node/internal/model"
)

// NewExitNetDriver selects the best available NetDriver for a NAT Exit Node on Linux:
//   - mock mode -> MockNetDriver
//   - Global IPv6 /64 + CAP_NET_ADMIN -> LinuxNetlinkDriver (onlink)
//   - Otherwise -> IPv4OnlyDriver with a clear Vietnamese reason (never crashes!)
func NewExitNetDriver(ctx context.Context, mode, ifaceOverride, subnetOverride string) (NetDriver, bool, string, error) {
	if mode == model.DriverMock {
		d, err := NewMockNetDriver(subnetOverride, "", "127.0.0.1")
		return d, true, "", err
	}
	if mode == "" || mode == model.DriverAuto {
		mode = model.DriverOnlink
	}
	// The Exit scheduler retries when a prefix appears. Keep IPv4-only startup
	// within the same discovery budget as the primary Linux node.
	drv, err := NewLinuxDriverWithTimeout(ctx, mode, ifaceOverride, subnetOverride, 3*time.Second)
	if err != nil {
		reason := fmt.Sprintf("Chưa sẵn sàng đa IPv6 (%v) — đang chạy ở chế độ IPv4", err)
		return NewIPv4OnlyDriver(ifaceOverride, reason), false, reason, nil
	}
	if err := drv.Setup(ctx); err != nil {
		_ = drv.Close()
		reason := fmt.Sprintf("Thiếu quyền CAP_NET_ADMIN hoặc router chưa cấp /64 (%v) — đang chạy ở chế độ IPv4", err)
		return NewIPv4OnlyDriver(ifaceOverride, reason), false, reason, nil
	}
	return drv, true, "", nil
}
