package proxyengine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/model"
)

type recordedUpstreamReq struct {
	User string
	Pass string
	ATYP byte
	Host string
	Port int
}

// startFakeSingBoxSOCKS5 starts a fake loopback SOCKS5 server (simulating sing-box)
// that authenticates user:pass, records every incoming CONNECT ATYP+host+port, and echoes "tag:<host>:<port>" or streams echo.
func startFakeSingBoxSOCKS5(t *testing.T, expectUser, expectPass, banner string) (string, *[]recordedUpstreamReq, *sync.Mutex, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var recorded []recordedUpstreamReq

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var g [2]byte
				if _, err := io.ReadFull(br, g[:]); err != nil || g[0] != 0x05 {
					return
				}
				methods := make([]byte, g[1])
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				var gotUser, gotPass string
				if expectUser != "" {
					_, _ = conn.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(br, ah[:]); err != nil {
						return
					}
					ub := make([]byte, ah[1])
					_, _ = io.ReadFull(br, ub)
					pl, _ := br.ReadByte()
					pb := make([]byte, pl)
					_, _ = io.ReadFull(br, pb)
					gotUser, gotPass = string(ub), string(pb)
					if gotUser != expectUser || gotPass != expectPass {
						_, _ = conn.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}

				var req [4]byte
				if _, err := io.ReadFull(br, req[:]); err != nil {
					return
				}
				host, port, err := readSOCKS5Target(br, req[3])
				if err != nil {
					return
				}
				mu.Lock()
				recorded = append(recorded, recordedUpstreamReq{
					User: gotUser, Pass: gotPass, ATYP: req[3], Host: host, Port: port,
				})
				mu.Unlock()

				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				if banner != "" {
					if port == 80 {
						httpReq, err := http.ReadRequest(br)
						if err == nil {
							_ = httpReq.Body.Close()
							body := fmt.Sprintf("%s|%s|%d", banner, host, port)
							_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
							return
						}
					}
					_, _ = conn.Write([]byte(banner))
				}
				_, _ = io.Copy(conn, br)
			}(c)
		}
	}()

	return ln.Addr().String(), &recorded, &mu, func() { _ = ln.Close() }
}

func TestChainDialerZeroDNSLeakSSRFAndBlueGreenSwap(t *testing.T) {
	// Strict SSRF guard (AllowLoopbackForTests is FALSE!)
	ssrf := NewSSRFGuard(true)
	var dnsCalls atomic.Int32
	dnsCache := NewDNSCache(100, time.Minute, 5*time.Second)
	dnsCache.SetLookupFunc(func(ctx context.Context, host string) ([]netip.Addr, error) {
		dnsCalls.Add(1)
		return nil, fmt.Errorf("DNS MUST NOT BE CALLED FOR VPN CHAIN PORT (host=%s)", host)
	})
	dialer := NewEgressDialer(ssrf, dnsCache, false)
	eng := NewEngine(dialer, EngineConfig{
		ListenHost:       "127.0.0.1",
		HandshakeTimeout: 3 * time.Second,
		IdleTimeout:      15 * time.Second,
		GraceDrain:       250 * time.Millisecond,
	})
	defer eng.Close()

	// Start Blue & Green fake sing-box upstreams on loopback with random auth (M2)
	blueAddr, blueRecs, blueMu, stopBlue := startFakeSingBoxSOCKS5(t, "sb-blue", "pass-blue", "BLUE:")
	defer stopBlue()
	greenAddr, greenRecs, greenMu, stopGreen := startFakeSingBoxSOCKS5(t, "sb-green", "pass-green", "GREEN:")
	defer stopGreen()

	vpnPort := findFreePort(t)
	if err := eng.UpsertProxyWithUpstream(model.Proxy{
		Port:       vpnPort,
		Backend:    model.BackendVPN,
		Protocol:   model.ProtoMixed,
		Username:   "client",
		Password:   "secret",
		Enabled:    true,
		Generation: 1,
	}, &UpstreamTarget{
		Addr:     blueAddr,
		Username: "sb-blue",
		Password: "pass-blue",
	}); err != nil {
		t.Fatalf("UpsertProxyWithUpstream: %v", err)
	}
	vpnProxyAddr := fmt.Sprintf("127.0.0.1:%d", vpnPort)

	// 1. SOCKS5 domain target -> MUST forward ATYP=0x03 verbatim with ZERO VPS DNS calls!
	c1 := dialSOCKS5(t, vpnProxyAddr, "client", "secret", "geo.example.internal", 443)
	b1 := make([]byte, 5)
	if _, err := io.ReadFull(c1, b1); err != nil || string(b1) != "BLUE:" {
		t.Fatalf("expected BLUE: banner, got %q err=%v", string(b1), err)
	}
	if dnsCalls.Load() != 0 {
		t.Fatalf("DNS leak detected! VPS DNSCache was called %d times", dnsCalls.Load())
	}

	// 2. HTTP Forward domain target -> MUST forward ATYP=0x03 with ZERO DNS calls!
	fc, err := net.DialTimeout("tcp4", vpnProxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	authB64 := base64.StdEncoding.EncodeToString([]byte("client:secret"))
	_, _ = fmt.Fprintf(fc, "GET http://check.example.org/ip HTTP/1.1\r\nHost: check.example.org\r\nProxy-Authorization: Basic %s\r\n\r\n", authB64)
	resp, err := http.ReadResponse(bufio.NewReader(fc), nil)
	if err != nil {
		t.Fatalf("http forward through chain failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = fc.Close()
	if string(body) != "BLUE:|check.example.org|80" {
		t.Fatalf("unexpected chained HTTP forward body: %q", string(body))
	}
	if dnsCalls.Load() != 0 {
		t.Fatalf("DNS leak on HTTP forward! calls=%d", dnsCalls.Load())
	}

	blueMu.Lock()
	if len(*blueRecs) != 2 || (*blueRecs)[0].ATYP != 0x03 || (*blueRecs)[0].Host != "geo.example.internal" || (*blueRecs)[1].ATYP != 0x03 {
		blueMu.Unlock()
		t.Fatalf("unexpected blue upstream records: %+v", *blueRecs)
	}
	blueMu.Unlock()

	// 3. Literal SSRF (169.254.169.254, 127.0.0.1) & Port 25 MUST be rejected BEFORE reaching upstream!
	cd := NewChainDialer(ssrf)
	for _, tc := range []struct {
		host string
		port int
	}{
		{"169.254.169.254", 80},
		{"127.0.0.1", 8038},
		{"10.0.0.1", 443},
		{"mail.example.com", 25},
	} {
		if _, err := cd.DialThrough(context.Background(), &UpstreamTarget{Addr: blueAddr, Username: "sb-blue", Password: "pass-blue"}, tc.host, tc.port); err == nil {
			t.Fatalf("expected ChainDialer to block %s:%d", tc.host, tc.port)
		}
	}

	// 4. Native IPv6 port on the SAME Engine MUST STILL block 127.0.0.1 (no SSRF bypass!)
	nativePort := findFreePort(t)
	if err := eng.UpsertProxy(model.Proxy{
		Port:         nativePort,
		Backend:      model.BackendNative,
		Protocol:     model.ProtoSOCKS5,
		Username:     "u",
		Password:     "p",
		EgressFamily: model.FamilyIPv4,
		IPv4Fallback: true,
		Enabled:      true,
		Generation:   1,
	}); err != nil {
		t.Fatal(err)
	}
	nc, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", nativePort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	_, _ = nc.Write([]byte{0x05, 0x01, 0x02})
	var mr [2]byte
	_, _ = io.ReadFull(nc, mr[:])
	_, _ = nc.Write([]byte{0x01, 1, 'u', 1, 'p'})
	_, _ = io.ReadFull(nc, mr[:])
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1}
	req = binary.BigEndian.AppendUint16(req, 8038)
	_, _ = nc.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(nc, rep[:]); err != nil || rep[1] != 0x02 {
		t.Fatalf("native port must block 127.0.0.1 with REP=0x02, got rep=%v err=%v", rep, err)
	}

	// 5. Blue/Green atomic upstream swap with Generation Drain while c1 is still open on Blue!
	drained := make(chan struct{})
	if err := eng.RotatePortWithUpstream(model.Proxy{
		Port:       vpnPort,
		Backend:    model.BackendVPN,
		Protocol:   model.ProtoMixed,
		Username:   "client",
		Password:   "secret",
		Enabled:    true,
		Generation: 2,
	}, &UpstreamTarget{
		Addr:     greenAddr,
		Username: "sb-green",
		Password: "pass-green",
	}, 1, 200*time.Millisecond, func() {
		close(drained)
	}); err != nil {
		t.Fatalf("RotatePortWithUpstream: %v", err)
	}

	// New connection immediately routes to GREEN!
	c2 := dialSOCKS5(t, vpnProxyAddr, "client", "secret", "after-swap.example.com", 443)
	defer c2.Close()
	b2 := make([]byte, 6)
	if _, err := io.ReadFull(c2, b2); err != nil || string(b2) != "GREEN:" {
		t.Fatalf("expected GREEN: after swap, got %q err=%v", string(b2), err)
	}
	greenMu.Lock()
	if len(*greenRecs) != 1 || (*greenRecs)[0].Host != "after-swap.example.com" || (*greenRecs)[0].ATYP != 0x03 {
		greenMu.Unlock()
		t.Fatalf("unexpected green upstream records: %+v", *greenRecs)
	}
	greenMu.Unlock()

	// Wait for Blue generation drain -> c1 gets closed before onDrained fires!
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Blue generation drain")
	}
	_ = c1.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	one := make([]byte, 1)
	if _, err := c1.Read(one); err == nil {
		t.Fatal("expected old Blue connection c1 to be closed after drain")
	}
	_ = c1.Close()

	// Verify c2 on Green stays alive!
	_, _ = c2.Write([]byte("still-green"))
	echoBuf := make([]byte, 11)
	if _, err := io.ReadFull(c2, echoBuf); err != nil || !strings.EqualFold(string(echoBuf), "still-green") {
		t.Fatalf("expected Green connection c2 unaffected, got %q err=%v", string(echoBuf), err)
	}
}
