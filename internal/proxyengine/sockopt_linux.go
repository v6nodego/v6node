//go:build linux

package proxyengine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func applyIPv6Freebind(c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
