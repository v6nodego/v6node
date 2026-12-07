//go:build !linux

package netmgr

import (
	"context"
	"fmt"
)

// NewLinuxDriver returns an error on non-Linux OSes; use --driver=mock on Windows/macOS.
func NewLinuxDriver(ctx context.Context, mode, ifaceOverride, subnetOverride string) (NetDriver, error) {
	return nil, fmt.Errorf("linux netlink driver (%s) is only supported on Linux; use --driver=mock on this OS", mode)
}
