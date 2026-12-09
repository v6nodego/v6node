//go:build !windows

package agent

import "errors"

func IsRunningAsWindowsService() bool { return false }

func RunExitAsWindowsService(cfg ExitConfig, socketPath string) error {
	return errors.New("windows service chỉ hỗ trợ trên Windows")
}

func InstallWindowsExitService(exePath, dataDir, socketPath, transport string) error {
	return errors.New("windows service chỉ hỗ trợ trên Windows (Linux dùng systemd v6node-exit.service)")
}

func InstallWindowsExitServiceWithOptions(exePath, dataDir, socketPath, transport string, allowInsecureHub bool) error {
	return errors.New("windows service chỉ hỗ trợ trên Windows (Linux dùng systemd v6node-exit.service)")
}

func UninstallWindowsExitService() error {
	return errors.New("windows service chỉ hỗ trợ trên Windows")
}

func ControlWindowsExitService(start bool) error {
	return errors.New("windows service chỉ hỗ trợ trên Windows")
}

func UninstallWindowsExitAll(dataDir string, requestElevation bool) (bool, error) {
	return false, errors.New("gỡ cài đặt tự động này chỉ hỗ trợ trên Windows (trên Linux dùng: sudo bash uninstall.sh exit)")
}

func EnsureTrayStartupHeadless() {}

func launchHeadlessProcess(_ string, _ ...string) error { return nil }
