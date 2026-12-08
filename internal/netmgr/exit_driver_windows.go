//go:build windows

package netmgr

import (
	"context"
	"fmt"

	"v6node/internal/model"
)

// NewExitNetDriver selects the best available NetDriver for a NAT Exit Node on Windows:
//   - mock mode -> MockNetDriver
//   - Admin + global IPv6 /64 -> WindowsNetDriver (iphlpapi.dll, multi-IPv6 ready!)
//   - Otherwise -> IPv4OnlyDriver with a clear Vietnamese reason (never crashes!)
func NewExitNetDriver(ctx context.Context, mode, ifaceOverride, subnetOverride string) (NetDriver, bool, string, error) {
	if mode == model.DriverMock {
		d, err := NewMockNetDriver(subnetOverride, "", "127.0.0.1")
		return d, true, "", err
	}
	if !IsWindowsAdmin() {
		reason := "Đang chạy quyền User thường — hãy cài dạng Windows Service (hoặc Run as Administrator) để bật tạo nhiều IPv6"
		return NewIPv4OnlyDriver(ifaceOverride, reason), false, reason, nil
	}
	winDrv, err := NewWindowsDriver(ctx, ifaceOverride, subnetOverride)
	if err != nil {
		reason := fmt.Sprintf("Chưa sẵn sàng đa IPv6 (%v) — đang chạy ở chế độ IPv4", err)
		return NewIPv4OnlyDriver(ifaceOverride, reason), false, reason, nil
	}
	return winDrv, true, "", nil
}
