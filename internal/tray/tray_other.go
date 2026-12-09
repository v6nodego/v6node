//go:build !windows

package tray

import (
	"context"
	"errors"
)

// Run is only supported on Windows desktops.
func Run(ctx context.Context, cb Callbacks) error {
	return errors.New("system tray chỉ hỗ trợ trên Windows")
}

// DetachConsoleIfOwned is a no-op on non-Windows platforms.
func DetachConsoleIfOwned() {}

// ShowInfoBox is a no-op on non-Windows platforms.
func ShowInfoBox(title, body string) {}

// ShowErrorBox is a no-op on non-Windows platforms.
func ShowErrorBox(title, body string) {}
