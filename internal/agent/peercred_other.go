//go:build !linux

package agent

import "net"

func verifyUnixPeerCred(conn net.Conn) error {
	return nil
}
