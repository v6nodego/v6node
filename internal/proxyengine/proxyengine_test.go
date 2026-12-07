package proxyengine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/model"
)

func TestSSRFGuardAndPort25(t *testing.T) {
	g := NewSSRFGuard(true)
	g.SetLocalIPs([]netip.Addr{
		netip.MustParseAddr("203.0.113.10"),
		netip.MustParseAddr("2606:4700:1234::5"),
	})

	blocked := []struct {
		ip   string
		port int
	}{
		{"127.0.0.1", 80},
		{"10.0.0.1", 443},
		{"172.16.5.4", 443},
		{"192.168.1.1", 80},
		{"100.64.0.1", 80},
		{"169.254.169.254", 80},         // AWS/GCP/DO cloud metadata
		{"::1", 80},                     // IPv6 loopback
		{"fe80::1", 80},                 // link-local
		{"fc00::1", 80},                 // ULA
		{"2001:db8::1", 443},            // documentation
		{"::ffff:169.254.169.254", 80},  // IPv4-mapped metadata
		{"::ffff:127.0.0.1", 8080},      // IPv4-mapped loopback
		{"64:ff9b::169.254.169.254", 80},// NAT64 embedded metadata
		{"64:ff9b::10.0.0.1", 443},      // NAT64 embedded RFC1918
		{"2002:7f00:0001::1", 80},       // 6to4 embedded 127.0.0.1
		{"2002:a9fe:a9fe::1", 80},       // 6to4 embedded 169.254.169.254
		{"203.0.113.10", 443},           // host own IPv4
		{"2606:4700:1234::5", 443},      // host own IPv6
		{"1.1.1.1", 25},                 // SMTP port 25 blocked
		{"2606:4700:4700::1111", 25},    // SMTP port 25 blocked on v6
	}

	for _, tc := range blocked {
		if err := g.CheckAddr(netip.MustParseAddr(tc.ip), tc.port); err == nil {
			t.Fatalf("expected SSRF/Port25 block for %s:%d", tc.ip, tc.port)
		}
	}

	// Public targets on non-25 ports allowed
	allowed := []struct {
		ip   string
		port int
	}{
		{"1.1.1.1", 443},
		{"8.8.8.8", 80},
		{"2606:4700:4700::1111", 443},
		{"64:ff9b::1.1.1.1", 443},
		{"2002:0101:0101::1", 443},
	}
	for _, tc := range allowed {
		if err := g.CheckAddr(netip.MustParseAddr(tc.ip), tc.port); err != nil {
			t.Fatalf("expected %s:%d to be allowed, got %v", tc.ip, tc.port, err)
		}
	}

	// Unblock port 25 explicitly
	g.SetBlockPort25(false)
	if err := g.CheckAddr(netip.MustParseAddr("1.1.1.1"), 25); err != nil {
		t.Fatalf("expected port 25 allowed after override, got %v", err)
	}
}

func TestDNSCacheTTLAndNegativeCache(t *testing.T) {
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	cache := NewDNSCache(10, 60*time.Second, 5*time.Second)
	cache.SetNowFunc(func() time.Time { return now })

	var calls atomic.Int32
	cache.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		calls.Add(1)
		if host == "fail.example" {
			return nil, errors.New("nxdomain")
		}
		return []netip.Addr{
			netip.MustParseAddr("2606:4700:4700::1111"),
			netip.MustParseAddr("1.1.1.1"),
		}, nil
	})

	// Positive cache hit for 60s
	v6, v4, err := cache.Lookup(context.Background(), "good.example")
	if err != nil || len(v6) != 1 || len(v4) != 1 {
		t.Fatalf("unexpected lookup: %v %v %v", v6, v4, err)
	}
	now = now.Add(30 * time.Second)
	_, _, _ = cache.Lookup(context.Background(), "good.example")
	if calls.Load() != 1 {
		t.Fatalf("expected cached hit, got %d resolver calls", calls.Load())
	}
	now = now.Add(31 * time.Second)
	_, _, _ = cache.Lookup(context.Background(), "good.example")
	if calls.Load() != 2 {
		t.Fatalf("expected cache expiry after 60s, got %d calls", calls.Load())
	}

	// Negative cache hit for 5s
	_, _, err = cache.Lookup(context.Background(), "fail.example")
	if err == nil {
		t.Fatal("expected error for fail.example")
	}
	now = now.Add(3 * time.Second)
	_, _, _ = cache.Lookup(context.Background(), "fail.example")
	if calls.Load() != 3 {
		t.Fatalf("expected negative cache hit, got %d calls", calls.Load())
	}
	now = now.Add(3 * time.Second)
	_, _, _ = cache.Lookup(context.Background(), "fail.example")
	if calls.Load() != 4 {
		t.Fatalf("expected negative cache expiry after 5s, got %d calls", calls.Load())
	}
}

func startEchoServer(t *testing.T) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port, func() { _ = ln.Close() }
}

func findFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return port
}

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	ssrf := NewSSRFGuard(true)
	ssrf.SetAllowLoopbackForTests(true)
	dialer := NewEgressDialer(ssrf, nil, false)
	dialer.MockLocalBypass = true
	return NewEngine(dialer, EngineConfig{
		ListenHost:       "127.0.0.1",
		HandshakeTimeout: 3 * time.Second,
		IdleTimeout:      30 * time.Second,
		GraceDrain:       300 * time.Millisecond,
	})
}

func dialSOCKS5(t *testing.T, proxyAddr, user, pass, dstHost string, dstPort int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	if user != "" {
		_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil || resp[0] != 0x05 {
		t.Fatalf("socks5 method reply failed: %v %v", resp, err)
	}
	if user != "" {
		if resp[1] != 0x02 {
			t.Fatalf("expected user/pass auth 0x02, got 0x%02x", resp[1])
		}
		buf := []byte{0x01, byte(len(user))}
		buf = append(buf, []byte(user)...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, []byte(pass)...)
		_, _ = c.Write(buf)
		var authRep [2]byte
		if _, err := io.ReadFull(c, authRep[:]); err != nil || authRep[1] != 0x00 {
			t.Fatalf("socks5 auth failed: %v %v", authRep, err)
		}
	}

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(dstHost))}
	req = append(req, []byte(dstHost)...)
	req = binary.BigEndian.AppendUint16(req, uint16(dstPort))
	_, _ = c.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("socks5 connect failed: rep=%v err=%v", rep, err)
	}
	return c
}

func TestProtocolsMixedSOCKS5SOCKS4HTTPConnectAndForward(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	// HTTP test upstream to verify Proxy-Authorization stripping & Connection: close
	var gotProxyAuth, gotXFF, gotVia, gotConnHdr string
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotVia = r.Header.Get("Via")
		gotConnHdr = r.Header.Get("Connection")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "hello-forward")
	}))
	defer httpSrv.Close()

	eng := newTestEngine(t)
	defer eng.Close()

	// 1. Mixed proxy WITH auth (tests SOCKS5 + HTTP CONNECT + HTTP Forward)
	portAuth := findFreePort(t)
	if err := eng.UpsertProxy(model.Proxy{
		Port:         portAuth,
		Protocol:     model.ProtoMixed,
		Username:     "u1",
		Password:     "p:1",
		EgressFamily: model.FamilyIPv4,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   1,
	}); err != nil {
		t.Fatal(err)
	}
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", portAuth)

	// 1a. SOCKS5 over mixed
	c := dialSOCKS5(t, proxyAddr, "u1", "p:1", echoHost, echoPort)
	_, _ = c.Write([]byte("ping-socks5"))
	buf := make([]byte, 11)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping-socks5" {
		t.Fatalf("socks5 echo mismatch: %q err=%v", string(buf), err)
	}
	_ = c.Close()

	// 1b. HTTP CONNECT over mixed
	hc, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.StdEncoding.EncodeToString([]byte("u1:p:1"))
	_, _ = fmt.Fprintf(hc, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic %s\r\n\r\n",
		echoHost, echoPort, echoHost, echoPort, authB64)
	br := bufio.NewReader(hc)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("http connect failed: %q err=%v", statusLine, err)
	}
	for {
		line, _ := br.ReadString('\n')
		if line == "\r\n" || line == "" {
			break
		}
	}
	_, _ = hc.Write([]byte("ping-connect"))
	buf2 := make([]byte, 12)
	if _, err := io.ReadFull(br, buf2); err != nil || string(buf2) != "ping-connect" {
		t.Fatalf("http connect echo mismatch: %q err=%v", string(buf2), err)
	}
	_ = hc.Close()

	// 1c. HTTP Forward over mixed (verify Proxy-Authorization stripped, no XFF/Via, Connection: close)
	fc, err := net.DialTimeout("tcp4", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(fc, "GET %s/test HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nProxy-Connection: keep-alive\r\n\r\n",
		httpSrv.URL, strings.TrimPrefix(httpSrv.URL, "http://"), authB64)
	resp, err := http.ReadResponse(bufio.NewReader(fc), nil)
	if err != nil {
		t.Fatalf("http forward read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = fc.Close()
	if string(body) != "hello-forward" {
		t.Fatalf("unexpected forward body: %q", string(body))
	}
	if !resp.Close && !strings.EqualFold(resp.Header.Get("Connection"), "close") {
		t.Fatalf("expected Connection: close on HTTP forward response")
	}
	if gotProxyAuth != "" || gotXFF != "" || gotVia != "" {
		t.Fatalf("header hygiene violated: ProxyAuth=%q XFF=%q Via=%q", gotProxyAuth, gotXFF, gotVia)
	}
	_ = gotConnHdr

	// 2. SOCKS4a over mixed (no-password proxy)
	portS4 := findFreePort(t)
	if err := eng.UpsertProxy(model.Proxy{
		Port:         portS4,
		Protocol:     model.ProtoMixed,
		Username:     "s4user",
		Password:     "",
		EgressFamily: model.FamilyIPv4,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   1,
	}); err != nil {
		t.Fatal(err)
	}
	s4c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", portS4), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// SOCKS4a request with DSTIP 0.0.0.1 + domain "localhost"
	s4req := []byte{0x04, 0x01}
	s4req = binary.BigEndian.AppendUint16(s4req, uint16(echoPort))
	s4req = append(s4req, 0, 0, 0, 1)
	s4req = append(s4req, []byte("s4user")...)
	s4req = append(s4req, 0x00)
	s4req = append(s4req, []byte("127.0.0.1")...)
	s4req = append(s4req, 0x00)
	_, _ = s4c.Write(s4req)
	var s4rep [8]byte
	if _, err := io.ReadFull(s4c, s4rep[:]); err != nil || s4rep[1] != 0x5A {
		t.Fatalf("socks4a failed: rep=%v err=%v", s4rep, err)
	}
	_, _ = s4c.Write([]byte("ping-s4"))
	buf3 := make([]byte, 7)
	if _, err := io.ReadFull(s4c, buf3); err != nil || string(buf3) != "ping-s4" {
		t.Fatalf("socks4a echo mismatch: %q err=%v", string(buf3), err)
	}
	_ = s4c.Close()
}

func TestZeroDowntimeRotationGenerationDrainAndForce(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	eng := newTestEngine(t)
	defer eng.Close()

	p1 := findFreePort(t)
	p2 := findFreePort(t)
	for _, p := range []int{p1, p2} {
		if err := eng.UpsertProxy(model.Proxy{
			Port:         p,
			Protocol:     model.ProtoSOCKS5,
			Username:     "u",
			Password:     "p",
			EgressIP:     "2001:db8::10",
			EgressFamily: model.FamilyIPv6,
			IPv4Fallback: true,
			Enabled:      true,
			Generation:   1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Hold long-lived connections on BOTH ports
	conn1 := dialSOCKS5(t, fmt.Sprintf("127.0.0.1:%d", p1), "u", "p", echoHost, echoPort)
	defer conn1.Close()
	conn2 := dialSOCKS5(t, fmt.Sprintf("127.0.0.1:%d", p2), "u", "p", echoHost, echoPort)
	defer conn2.Close()

	// Rotate ONLY port p2 with 200ms grace drain -> conn2 stays alive briefly, then closed BEFORE onDrained!
	drainedCh := make(chan struct{})
	start := time.Now()
	err := eng.RotatePort(model.Proxy{
		Port:         p2,
		Protocol:     model.ProtoSOCKS5,
		Username:     "u",
		Password:     "p",
		EgressIP:     "2001:db8::20",
		EgressFamily: model.FamilyIPv6,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   2,
	}, 1, 200*time.Millisecond, func() {
		close(drainedCh)
	})
	if err != nil {
		t.Fatal(err)
	}

	// Port p1 connection MUST remain 100% unaffected!
	_, _ = conn1.Write([]byte("still-alive"))
	b1 := make([]byte, 11)
	if _, err := io.ReadFull(conn1, b1); err != nil || string(b1) != "still-alive" {
		t.Fatalf("non-rotated port p1 dropped connection! err=%v", err)
	}

	// Wait for grace drain on p2
	select {
	case <-drainedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for generation drain")
	}
	if time.Since(start) < 150*time.Millisecond {
		t.Fatalf("drain finished too early (%v), expected grace wait", time.Since(start))
	}

	// Old-generation conn2 MUST now be closed
	_ = conn2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	tmp := make([]byte, 1)
	if _, err := conn2.Read(tmp); err == nil {
		t.Fatal("expected old-generation conn2 to be actively closed after grace drain")
	}

	// New connection on p2 works immediately after rotation, then test --force (grace=0)
	conn2New := dialSOCKS5(t, fmt.Sprintf("127.0.0.1:%d", p2), "u", "p", echoHost, echoPort)
	defer conn2New.Close()

	forceDrained := false
	_ = eng.RotatePort(model.Proxy{
		Port:         p2,
		Protocol:     model.ProtoSOCKS5,
		Username:     "u",
		Password:     "p",
		EgressIP:     "2001:db8::30",
		EgressFamily: model.FamilyIPv6,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   3,
	}, 2, 0, func() {
		forceDrained = true
	})
	if !forceDrained {
		t.Fatal("expected immediate drain callback on --force (grace=0)")
	}
	_ = conn2New.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn2New.Read(tmp); err == nil {
		t.Fatal("expected --force to close conn2New immediately")
	}

	// Verify port p1 is STILL alive after both rotations on p2!
	_, _ = conn1.Write([]byte("zero-impact"))
	if _, err := io.ReadFull(conn1, b1); err != nil || string(b1) != "zero-impact" {
		t.Fatalf("port p1 affected by p2 rotations: err=%v", err)
	}
}

func TestRotationSoakNoGoroutineLeak(t *testing.T) {
	eng := newTestEngine(t)
	defer eng.Close()

	port := findFreePort(t)
	if err := eng.UpsertProxy(model.Proxy{
		Port:         port,
		Protocol:     model.ProtoSOCKS5,
		Username:     "u",
		Password:     "p",
		EgressIP:     "2001:db8::1",
		EgressFamily: model.FamilyIPv6,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   1,
	}); err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	for i := 2; i <= 1050; i++ {
		_ = eng.RotatePort(model.Proxy{
			Port:         port,
			Protocol:     model.ProtoSOCKS5,
			Username:     "u",
			Password:     "p",
			EgressIP:     fmt.Sprintf("2001:db8::%x", i),
			EgressFamily: model.FamilyIPv6,
			IPv4Fallback: true,
			Enabled:      true,
			Generation:   int64(i),
		}, int64(i-1), 10*time.Second, nil)
	}

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+20 {
		t.Fatalf("goroutine leak detected after 1050 rotations: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}

func TestBoundedLRUAuthThrottle(t *testing.T) {
	eng := newTestEngine(t)
	defer eng.Close()

	lim := eng.AuthLimiter()
	for i := 0; i < 15000; i++ {
		lim.RecordFailure(fmt.Sprintf("198.51.%d.%d", (i/256)%256, i%256))
	}
	if lim.Len() > 10000 {
		t.Fatalf("auth limiter exceeded max capacity: %d", lim.Len())
	}
}

func FuzzSOCKS5AndHTTPParsers(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 80})
	f.Add([]byte("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte{0x04, 0x01, 0x00, 0x50, 0x00, 0x00, 0x00, 0x01, 'u', 0x00, 'a', '.', 'b', 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		c1, c2 := net.Pipe()
		eng := newTestEngine(t)
		defer eng.Close()

		slot := newPortSlot(60000, nil, &portConfig{
			Port:         60000,
			Protocol:     model.ProtoMixed,
			EgressFamily: model.FamilyIPv4,
			IPv4Fallback: true,
			Enabled:      true,
			Generation:   1,
		})
		eng.handshakeTimeout = 50 * time.Millisecond
		go func() {
			_, _ = c1.Write(data)
			_ = c1.Close()
		}()
		eng.handleClient(context.Background(), slot, c2)
	})
}
