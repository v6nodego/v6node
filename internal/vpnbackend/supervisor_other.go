//go:build !linux

package vpnbackend

import "os/exec"

// MemAvailableMB returns a non-blocking sentinel on non-Linux dev hosts.
func MemAvailableMB() int64 {
	return 4096
}

func setOOMScoreAdj(pid int, score int) {}

func configureChildSysProcAttr(cmd *exec.Cmd) {}
