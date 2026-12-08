//go:build !linux && !windows

package netmgr

import (
	"context"

	"v6node/internal/model"
)

// NewExitNetDriver returns MockNetDriver or IPv4OnlyDriver on non-Linux/non-Windows platforms.
func NewExitNetDriver(ctx context.Context, mode, ifaceOverride, subnetOverride string) (NetDriver, bool, string, error) {
	if mode == model.DriverMock {
		d, err := NewMockNetDriver(subnetOverride, "", "127.0.0.1")
		return d, true, "", err
	}
	reason := "Hệ điều hành này chưa hỗ trợ thêm nhiều IPv6 tự động — đang chạy ở chế độ IPv4"
	return NewIPv4OnlyDriver(ifaceOverride, reason), false, reason, nil
}
