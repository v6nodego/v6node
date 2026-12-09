package proxyengine

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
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

func TestChainDialerHTTPConnectNoDNSLeakAndEarlyBytes(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock http proxy: %v", err)
	}
	defer ln.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:p1"))
	var gotMethod, gotTarget, gotAuth string
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		gotMethod = req.Method
		gotTarget = req.Host
		gotAuth = req.Header.Get("Proxy-Authorization")
		// Immediately send 200 + early tunneled banner in the same write to exercise bufConn!
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nEARLY-BANNER:")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = c.Write(buf)
		}
	}()

	d := NewChainDialer(NewSSRFGuard(true))
	up := &UpstreamTarget{
		Scheme:   "http",
		Addr:     ln.Addr().String(),
		Username: "u1",
		Password: "p1",
	}
	// Non-existent domain MUST be forwarded verbatim without host DNS lookup!
	conn, err := d.DialThrough(context.Background(), up, "no-dns-resolve.invalid", 443)
	if err != nil {
		t.Fatalf("DialThrough HTTP CONNECT failed: %v", err)
	}
	defer conn.Close()

	_, _ = io.WriteString(conn, "PING")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	data, err := io.ReadAll(conn)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read tunneled data: %v", err)
	}
	<-done

	if gotMethod != http.MethodConnect {
		t.Fatalf("expected CONNECT method, got %q", gotMethod)
	}
	if gotTarget != "no-dns-resolve.invalid:443" {
		t.Fatalf("expected verbatim domain target no-dns-resolve.invalid:443, got %q", gotTarget)
	}
	if gotAuth != wantAuth {
		t.Fatalf("expected Basic auth %q, got %q", wantAuth, gotAuth)
	}
	if string(data) != "EARLY-BANNER:PING" {
		t.Fatalf("expected EARLY-BANNER:PING (early buffered bytes preserved), got %q", string(data))
	}
}

func TestChainDialerHTTPConnectAuthFailureAnd403(t *testing.T) {
	serveStatus := func(statusLine string) string {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(nc net.Conn) {
					defer nc.Close()
					br := bufio.NewReader(nc)
					_, _ = http.ReadRequest(br)
					_, _ = fmt.Fprintf(nc, "HTTP/1.1 %s\r\nContent-Length: 0\r\n\r\n", statusLine)
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	d := NewChainDialer(NewSSRFGuard(true))

	addr407 := serveStatus("407 Proxy Authentication Required")
	if _, err := d.DialThrough(context.Background(), &UpstreamTarget{Scheme: "http", Addr: addr407}, "example.com", 443); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("expected 407 auth error, got %v", err)
	}

	addr403 := serveStatus("403 Forbidden")
	if _, err := d.DialThrough(context.Background(), &UpstreamTarget{Scheme: "http", Addr: addr403}, "example.com", 443); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on 403, got %v", err)
	}
}

func TestChainDialerEnforceUpstreamSSRFAndPort25(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	d := NewChainDialer(NewSSRFGuard(true))

	// 1. Custom/remote upstream MUST be blocked when resolving to loopback/private/metadata IPs
	for _, blockedAddr := range []string{ln.Addr().String(), "127.0.0.1:1080", "10.0.0.1:1080", "169.254.169.254:80", "[::1]:1080"} {
		_, err := d.DialThrough(context.Background(), &UpstreamTarget{
			Scheme:              "http",
			Addr:                blockedAddr,
			EnforceUpstreamSSRF: true,
		}, "example.com", 443)
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for upstream %s, got %v", blockedAddr, err)
		}
	}

	// 2. Destination port 25 MUST always be blocked regardless of scheme
	for _, scheme := range []string{"socks5", "http"} {
		_, err := d.DialThrough(context.Background(), &UpstreamTarget{
			Scheme: scheme,
			Addr:   ln.Addr().String(),
		}, "smtp.example.com", 25)
		if !errors.Is(err, ErrPort25Blocked) {
			t.Fatalf("expected ErrPort25Blocked for scheme=%s port 25, got %v", scheme, err)
		}
	}
}
