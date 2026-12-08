package proxyengine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestChainDialerRejectsNoAuthDowngrade(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Malicious local listener simulating an attacker squatting on sing-box loopback port:
	// responds with method 0x00 (No Auth) even though client required 0x02 (User/Pass).
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var buf [3]byte
				_, _ = conn.Read(buf[:])
				_, _ = conn.Write([]byte{0x05, 0x00})
			}(c)
		}
	}()

	cd := NewChainDialer(NewSSRFGuard(true))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	conn, err := cd.DialThrough(ctx, &UpstreamTarget{
		Addr:     ln.Addr().String(),
		Username: "randuser",
		Password: "randpassword",
	}, "example.com", 443)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("expected ChainDialer to reject 0x00 no-auth downgrade when credentials are configured")
	}
	if !strings.Contains(err.Error(), "unexpected auth method") {
		t.Fatalf("expected unexpected auth method error, got: %v", err)
	}
}
