//go:build !linux

package proxyengine

import "syscall"

func applyIPv6Freebind(c syscall.RawConn) error {
	return nil
}
