package vpnbackend

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
)

const FixedLoopbackPort = 19080

// LoopbackForSlot allocates a collision-free loopback bind address for (proxyPort, greenSlot) (M1).
// On Linux, every IP in 127.0.0.0/8 is routed to loopback, so each (port, blue/green) gets its own
// deterministic 127.66.x.y:19080 address — zero bind-test races ever.
// On Windows/macOS (dev/test), falls back to an ephemeral free TCP port on 127.0.0.1.
func LoopbackForSlot(proxyPort int, green bool) (string, int, error) {
	if runtime.GOOS == "linux" {
		host := LinuxSlotLoopbackIP(proxyPort, green)
		return host, FixedLoopbackPort, nil
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", 0, fmt.Errorf("allocate loopback port: %w", err)
	}
	defer ln.Close()
	_, pStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		return "", 0, err
	}
	return "127.0.0.1", p, nil
}

// LinuxSlotLoopbackIP maps any proxyPort (0..65535) + color (blue=0, green=1) bijectively
// onto 127.66.0.1 .. 127.68.255.254 (never .0 or .255), guaranteeing zero collisions.
func LinuxSlotLoopbackIP(proxyPort int, green bool) string {
	color := 0
	if green {
		color = 1
	}
	idx := (proxyPort&0xFFFF)*2 + color
	octet4 := (idx % 254) + 1
	rem := idx / 254
	octet3 := rem % 256
	octet2 := 66 + (rem / 256)
	return fmt.Sprintf("127.%d.%d.%d", octet2, octet3, octet4)
}
