//go:build !windows

package agent

import (
	"errors"
	"os/exec"
)

func hideExecCmd(_ *exec.Cmd) {}

func scheduleDeleteOnReboot(_ string) {}

func spawnWindowsExitApplyHelper(_, _, _, _, _, _ string, _ bool, _, _ string) error {
	return errors.New("cập nhật 2 bước Windows chỉ chạy trên hệ điều hành Windows")
}

func cmdExitApplyUpdate(_ []string) error {
	return errors.New("lệnh exit-apply-update chỉ hỗ trợ trên Windows")
}
