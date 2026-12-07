//go:build linux

package agent

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// verifyUnixPeerCred enforces SO_PEERCRED: only root (UID 0) or the daemon's own UID
// (user v6node) may talk to /run/v6node/agent.sock (F1, M2).
func verifyUnixPeerCred(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var (
		ucred   *unix.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		return sockErr
	}
	myUID := uint32(os.Geteuid())
	if ucred.Uid != 0 && ucred.Uid != myUID {
		return fmt.Errorf("unauthorized unix socket peer uid=%d (expected 0 or %d)", ucred.Uid, myUID)
	}
	return nil
}
