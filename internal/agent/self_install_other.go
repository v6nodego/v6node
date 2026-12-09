//go:build !windows

package agent

import "errors"

func tryRunEmbeddedExitInstaller() (bool, int) {
	return false, 0
}

func cmdInstallEmbedded(args []string) error {
	return errors.New("bộ cài 1-click Windows (.exe) chỉ hỗ trợ trên hệ điều hành Windows")
}
