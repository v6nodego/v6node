//go:build linux

package vpnbackend

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// MemAvailableMB reads Linux /proc/meminfo MemAvailable in MiB (M4 RAM guard).
func MemAvailableMB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil {
					return kb / 1024
				}
			}
		}
	}
	return -1
}

// setOOMScoreAdj marks a sing-box child process as preferred OOM-kill victim (+500)
// so the Linux OOM killer targets individual tunnels rather than v6node (H2).
func setOOMScoreAdj(pid int, score int) {
	if pid <= 0 {
		return
	}
	path := fmt.Sprintf("/proc/%d/oom_score_adj", pid)
	_ = os.WriteFile(path, []byte(strconv.Itoa(score)), 0o644)
}

// configureChildSysProcAttr ensures the kernel sends SIGKILL to sing-box children if v6node-vpn exits unexpectedly.
func configureChildSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGKILL,
	}
}
