package proxyengine

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"v6node/internal/model"
)

func startTestEngine(t *testing.T) *Engine {
	t.Helper()
	ssrf := NewSSRFGuard(true)
	ssrf.SetAllowLoopbackForTests(true)
	dialer := NewEgressDialer(ssrf, nil, false)
	dialer.MockLocalBypass = true
	eng := NewEngine(dialer, EngineConfig{
		ListenHost:       "127.0.0.1",
		HandshakeTimeout: 5 * time.Second,
		IdleTimeout:      15 * time.Second,
	})
	t.Cleanup(func() { _ = eng.Close() })
	return eng
}

func freeTestPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func httpThroughProxy(t *testing.T, proxyAddr, user, pass, targetURL string) (*http.Response, []byte, error) {
	t.Helper()
	var u *url.URL
	if user != "" || pass != "" {
		u = &url.URL{Scheme: "http", Host: proxyAddr, User: url.UserPassword(user, pass)}
	} else {
		u = &url.URL{Scheme: "http", Host: proxyAddr}
	}
	cli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(u),
		},
	}
	resp, err := cli.Get(targetURL)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, body, nil
}

func socks5Connect(proxyAddr, user, pass, targetHost string, targetPort int, offerNoAuth bool) error {
	conn, err := net.DialTimeout("tcp4", proxyAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if offerNoAuth && user == "" && pass == "" {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return err
	}
	if sel[0] != 0x05 || sel[1] == 0xFF {
		return fmt.Errorf("socks5 auth method rejected: %x", sel[1])
	}
	if sel[1] == 0x02 {
		buf := []byte{0x01, byte(len(user))}
		buf = append(buf, []byte(user)...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, []byte(pass)...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		var ares [2]byte
		if _, err := io.ReadFull(conn, ares[:]); err != nil {
			return err
		}
		if ares[1] != 0x00 {
			return fmt.Errorf("socks5 user/pass rejected")
		}
	}

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(targetHost))}
	req = append(req, []byte(targetHost)...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xFF))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return err
	}
	if rep[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed rep=%d", rep[1])
	}
	return nil
}

func TestProxyEngineFourWhitelistAuthModes(t *testing.T) {
	eng := startTestEngine(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK-TARGET"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	tHost, tPortStr, _ := net.SplitHostPort(tu.Host)
	var tPort int
	_, _ = fmt.Sscanf(tPortStr, "%d", &tPort)

	port := freeTestPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseProxy := model.Proxy{
		Port:         port,
		Backend:      model.BackendNative,
		Protocol:     model.ProtoMixed,
		Username:     "alice",
		Password:     "Pass1234",
		EgressFamily: model.FamilyIPv4,
		Enabled:      true,
		Generation:   1,
	}

	// 1. whitelist_only matching 127.0.0.1 -> works WITHOUT user:pass on BOTH HTTP & SOCKS5!
	p := baseProxy
	p.AuthMode = model.AuthModeWhitelistOnly
	p.IPWhitelist = []string{"127.0.0.0/8"}
	if err := eng.UpsertProxy(p); err != nil {
		t.Fatalf("UpsertProxy whitelist_only: %v", err)
	}
	if resp, body, err := httpThroughProxy(t, addr, "", "", target.URL); err != nil || resp.StatusCode != 200 || string(body) != "OK-TARGET" {
		t.Fatalf("whitelist_only HTTP without auth failed: resp=%v body=%q err=%v", resp, string(body), err)
	}
	if err := socks5Connect(addr, "", "", tHost, tPort, true); err != nil {
		t.Fatalf("whitelist_only SOCKS5 without auth failed: %v", err)
	}

	// 2. whitelist_only NOT matching 127.0.0.1 -> immediately rejected even with valid credentials!
	p.IPWhitelist = []string{"198.51.100.10"}
	_ = eng.UpsertProxy(p)
	if _, _, err := httpThroughProxy(t, addr, "alice", "Pass1234", target.URL); err == nil {
		t.Fatalf("expected non-whitelisted IP to be rejected in whitelist_only mode")
	}
	if err := socks5Connect(addr, "alice", "Pass1234", tHost, tPort, false); err == nil {
		t.Fatalf("expected non-whitelisted IP to be rejected over SOCKS5 in whitelist_only mode")
	}

	// 3. whitelist_and_pass matching 127.0.0.1 -> rejects missing auth, accepts valid auth
	p.AuthMode = model.AuthModeWhitelistAndPass
	p.IPWhitelist = []string{"127.0.0.1"}
	_ = eng.UpsertProxy(p)
	if resp, _, err := httpThroughProxy(t, addr, "", "", target.URL); err == nil && resp.StatusCode == 200 {
		t.Fatalf("expected whitelist_and_pass to reject missing auth")
	}
	if resp, _, err := httpThroughProxy(t, addr, "alice", "Pass1234", target.URL); err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected whitelist_and_pass with valid auth to succeed: resp=%v err=%v", resp, err)
	}

	// 4. whitelist_or_pass (Hybrid): non-whitelisted IP still works with valid user:pass, fails without auth
	p.AuthMode = model.AuthModeWhitelistOrPass
	p.IPWhitelist = []string{"198.51.100.10"}
	_ = eng.UpsertProxy(p)
	if resp, _, err := httpThroughProxy(t, addr, "", "", target.URL); err == nil && resp.StatusCode == 200 {
		t.Fatalf("expected whitelist_or_pass to require auth for non-whitelisted IP")
	}
	if resp, _, err := httpThroughProxy(t, addr, "alice", "Pass1234", target.URL); err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected whitelist_or_pass with valid auth to succeed: resp=%v err=%v", resp, err)
	}
}

func TestProxyEngineExpiryBandwidthQuotaAndSpeedLimit(t *testing.T) {
	eng := startTestEngine(t)
	payload := bytes.Repeat([]byte("A"), 128*1024) // 128 KiB
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer target.Close()

	port := freeTestPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	past := time.Now().UTC().Add(-1 * time.Minute)
	future := time.Now().UTC().Add(1 * time.Hour)

	// 1. Expired proxy rejected immediately
	p := model.Proxy{
		Port:         port,
		Backend:      model.BackendNative,
		Protocol:     model.ProtoMixed,
		Username:     "u1",
		Password:     "Pass1234",
		EgressFamily: model.FamilyIPv4,
		Enabled:      true,
		Generation:   1,
		ExpiresAt:    &past,
	}
	if err := eng.UpsertProxy(p); err != nil {
		t.Fatalf("UpsertProxy expired: %v", err)
	}
	if _, _, err := httpThroughProxy(t, addr, "u1", "Pass1234", target.URL); err == nil {
		t.Fatalf("expected expired proxy to reject connection immediately")
	}

	// 2. Extend expiry + set 200 KiB bandwidth quota -> first 128 KiB request succeeds, second exceeds 200 KiB & cuts off!
	p.ExpiresAt = &future
	p.BandwidthLimitBytes = 200 * 1024
	_ = eng.UpsertProxy(p)
	resp, body, err := httpThroughProxy(t, addr, "u1", "Pass1234", target.URL)
	if err != nil || resp.StatusCode != 200 || len(body) != len(payload) {
		t.Fatalf("first request under quota failed: resp=%v len=%d err=%v", resp, len(body), err)
	}
	dirty := eng.CollectDirtyUsage()
	if dirty[port] < int64(len(payload)) {
		t.Fatalf("expected CollectDirtyUsage >= %d, got %d", len(payload), dirty[port])
	}

	// Second request pushes total > 200 KiB -> truncated / rejected; third request rejected immediately
	_, body2, err2 := httpThroughProxy(t, addr, "u1", "Pass1234", target.URL)
	if err2 == nil && len(body2) == len(payload) {
		// Force one more request which MUST fail immediately because total >= 256 KiB > 200 KiB
		if _, _, err3 := httpThroughProxy(t, addr, "u1", "Pass1234", target.URL); err3 == nil {
			t.Fatalf("expected proxy to reject traffic once bandwidth quota exceeded")
		}
	}
	if _, _, err4 := httpThroughProxy(t, addr, "u1", "Pass1234", target.URL); err4 == nil {
		t.Fatalf("expected subsequent request after quota exceeded to fail immediately")
	}

	// 3. Reset bandwidth usage -> works again! Also test SpeedLimitKbps (1600 Kbps = 200 KB/s -> 128 KiB takes >= ~250ms with burst)
	eng.ResetPortBandwidth(port, 0)
	p.BandwidthLimitBytes = 0
	p.SpeedLimitKbps = 1200 // 150 KB/s, burst 37.5 KB -> 128 KiB should take >= ~400ms!
	_ = eng.UpsertProxy(p)

	start := time.Now()
	// Use CONNECT tunnel so relayBidirectional + copyWithLimits is exercised
	conn, err := net.DialTimeout("tcp4", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	tu, _ := url.Parse(target.URL)
	authHdr := base64.StdEncoding.EncodeToString([]byte("u1:Pass1234"))
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", tu.Host, tu.Host, authHdr)
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	if !bytes.Contains(buf[:n], []byte("200 Connection Established")) {
		t.Fatalf("CONNECT failed: %q", string(buf[:n]))
	}
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tu.Host)
	all, _ := io.ReadAll(conn)
	elapsed := time.Since(start)
	if !bytes.Contains(all, payload) {
		t.Fatalf("expected full 128KiB payload over CONNECT, got %d bytes", len(all))
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("expected speed limiter (1200 Kbps) to throttle 128 KiB to >=300ms, took only %v", elapsed)
	}
}
