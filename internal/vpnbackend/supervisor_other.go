//go:build !linux

package vpnbackend

// MemAvailableMB returns a non-blocking sentinel on non-Linux dev hosts.
func MemAvailableMB() int64 {
	return 4096
}

func setOOMScoreAdj(pid int, score int) {}
