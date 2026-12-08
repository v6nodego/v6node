package warp

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"v6node/internal/proxyengine"
)

type recordingBind struct {
	sent     [][]byte
	recvPkts [][]byte
}

func (r *recordingBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	fn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n := 0
		for i, p := range r.recvPkts {
			if i >= len(packets) {
				break
			}
			copy(packets[i], p)
			sizes[i] = len(p)
			n++
		}
		return n, nil
	}
	return []conn.ReceiveFunc{fn}, 12345, nil
}
func (r *recordingBind) Close() error                               { return nil }
func (r *recordingBind) SetMark(uint32) error                       { return nil }
func (r *recordingBind) ParseEndpoint(string) (conn.Endpoint, error) { return nil, nil }
func (r *recordingBind) BatchSize() int                             { return 8 }
func (r *recordingBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	for _, b := range bufs {
		cp := make([]byte, len(b))
		copy(cp, b)
		r.sent = append(r.sent, cp)
	}
	return nil
}

func TestWARPReservedBindStampsAndClearsHeader(t *testing.T) {
	res := [3]byte{234, 17, 242}
	rec := &recordingBind{
		recvPkts: [][]byte{
			{1, 234, 17, 242, 0xAA, 0xBB}, // WireGuard initiation with reserved bytes
			{4, 11, 22, 33, 0xCC, 0xDD},   // WireGuard data with reserved bytes
			{9, 99, 88, 77, 0xEE},         // Non-WireGuard packet (type 9) untouched
		},
	}
	wb := newWARPReservedBind(rec, res)

	// Verify Send stamps reserved bytes onto WG types 1..4 and leaves type 9 untouched.
	out := [][]byte{
		{1, 0, 0, 0, 0x11},
		{4, 0, 0, 0, 0x22},
		{9, 5, 6, 7, 0x33},
	}
	if err := wb.Send(out, nil); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if rec.sent[0][1] != 234 || rec.sent[0][2] != 17 || rec.sent[0][3] != 242 {
		t.Fatalf("expected type-1 packet reserved [234 17 242], got %v", rec.sent[0][:4])
	}
	if rec.sent[1][1] != 234 || rec.sent[1][2] != 17 || rec.sent[1][3] != 242 {
		t.Fatalf("expected type-4 packet reserved [234 17 242], got %v", rec.sent[1][:4])
	}
	if rec.sent[2][1] != 5 || rec.sent[2][2] != 6 || rec.sent[2][3] != 7 {
		t.Fatalf("expected non-WG packet untouched, got %v", rec.sent[2][:4])
	}

	// Verify Receive zeroes reserved bytes on WG types 1..4 before WireGuard MAC/decrypt validation.
	fns, _, err := wb.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	bufs := [][]byte{make([]byte, 32), make([]byte, 32), make([]byte, 32)}
	sizes := make([]int, 3)
	eps := make([]conn.Endpoint, 3)
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 3 {
		t.Fatalf("recv got n=%d err=%v", n, err)
	}
	if bufs[0][1] != 0 || bufs[0][2] != 0 || bufs[0][3] != 0 {
		t.Fatalf("expected incoming type-1 reserved cleared, got %v", bufs[0][:4])
	}
	if bufs[1][1] != 0 || bufs[1][2] != 0 || bufs[1][3] != 0 {
		t.Fatalf("expected incoming type-4 reserved cleared, got %v", bufs[1][:4])
	}
	if bufs[2][1] != 99 || bufs[2][2] != 88 || bufs[2][3] != 77 {
		t.Fatalf("expected incoming non-WG untouched, got %v", bufs[2][:4])
	}
}

// validatingServerBind simulates Cloudflare WARP's UDP ingress: it asserts incoming WireGuard packets
// carry the expected 3-byte client_id reserved header and zeroes them before passing to wireguard-go.
type validatingServerBind struct {
	inner    conn.Bind
	want     [3]byte
	matched  atomic.Int64
	mismatch atomic.Int64
	port     atomic.Uint32
}

func (b *validatingServerBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	b.port.Store(uint32(actualPort))
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		out[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rerr := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && packets[j][0] >= 1 && packets[j][0] <= 4 {
					if packets[j][1] == b.want[0] && packets[j][2] == b.want[1] && packets[j][3] == b.want[2] {
						b.matched.Add(1)
					} else {
						b.mismatch.Add(1)
					}
					packets[j][1] = 0
					packets[j][2] = 0
					packets[j][3] = 0
				}
			}
			return n, rerr
		}
	}
	return out, actualPort, nil
}
func (b *validatingServerBind) Close() error                               { return b.inner.Close() }
func (b *validatingServerBind) SetMark(m uint32) error                     { return b.inner.SetMark(m) }
func (b *validatingServerBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *validatingServerBind) BatchSize() int                             { return b.inner.BatchSize() }
func (b *validatingServerBind) Send(bufs [][]byte, ep conn.Endpoint) error { return b.inner.Send(bufs, ep) }

func mustB64ToHex(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("decode b64 key: %v", err)
	}
	return hex.EncodeToString(raw)
}

func TestNativeTunnelRealWireGuardEndToEnd(t *testing.T) {
	clientPriv, clientPub, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("gen client key: %v", err)
	}
	serverPriv, serverPub, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}

	// 1. Boot a real in-process WireGuard server on 127.0.0.1:<ephemeral UDP>
	// hosting both an HTTP server (198.51.100.10:80) and a DNS server (198.51.100.53:53) INSIDE the WG tunnel!
	serverHTTPAddr := netip.MustParseAddr("198.51.100.10")
	serverDNSAddr := netip.MustParseAddr("198.51.100.53")
	srvTun, srvNet, err := netstack.CreateNetTUN([]netip.Addr{serverHTTPAddr, serverDNSAddr}, nil, DefaultMTU)
	if err != nil {
		t.Fatalf("create server netstack: %v", err)
	}

	srvBind := &validatingServerBind{
		inner: conn.NewDefaultBind(),
		want:  [3]byte{234, 17, 242},
	}
	srvDev := device.NewDevice(srvTun, srvBind, device.NewLogger(device.LogLevelSilent, ""))
	defer srvDev.Close()

	srvUAPI := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		mustB64ToHex(t, serverPriv), mustB64ToHex(t, clientPub),
	)
	if err := srvDev.IpcSet(srvUAPI); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := srvDev.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}
	if srvBind.port.Load() == 0 {
		t.Fatalf("expected non-zero server UDP port")
	}

	// In-tunnel HTTP server on 198.51.100.10:80
	httpLn, err := srvNet.ListenTCPAddrPort(netip.AddrPortFrom(serverHTTPAddr, 80))
	if err != nil {
		t.Fatalf("listen in-tunnel HTTP: %v", err)
	}
	defer httpLn.Close()
	httpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "warp-in-process-ok host=%s", r.Host)
		}),
	}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer httpSrv.Close()

	// In-tunnel UDP DNS server on 198.51.100.53:53
	dnsConn, err := srvNet.ListenUDPAddrPort(netip.AddrPortFrom(serverDNSAddr, 53))
	if err != nil {
		t.Fatalf("listen in-tunnel DNS: %v", err)
	}
	defer dnsConn.Close()

	var dnsHits atomic.Int32
	records := map[string][4]byte{
		"warp-demo.test.":    {198, 51, 100, 10},
		"ssrf-local.test.":   {127, 0, 0, 1},
		"ssrf-private.test.": {10, 0, 0, 5},
		"ssrf-host.test.":    {203, 0, 113, 99},
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, raddr, rerr := dnsConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var msg dnsmessage.Message
			if uerr := msg.Unpack(buf[:n]); uerr != nil || len(msg.Questions) == 0 {
				continue
			}
			q := msg.Questions[0]
			if q.Name.String() == "warp-demo.test." {
				dnsHits.Add(1)
			}
			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 msg.ID,
					Response:           true,
					RecursionAvailable: true,
				},
				Questions: msg.Questions,
			}
			if ip4, ok := records[strings.ToLower(q.Name.String())]; ok && q.Type == dnsmessage.TypeA {
				resp.Answers = []dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  q.Name,
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
							TTL:   60,
						},
						Body: &dnsmessage.AResource{A: ip4},
					},
				}
			} else {
				resp.Header.RCode = dnsmessage.RCodeNameError
			}
			if packed, perr := resp.Pack(); perr == nil {
				_, _ = dnsConn.WriteTo(packed, raddr)
			}
		}
	}()

	// 2. Boot NativeTunnel pointing at our local mock WARP WireGuard server with strict production SSRFGuard!
	sec := &WARPSecret{
		PrivateKey:    clientPriv,
		PeerPublicKey: serverPub,
		AddressV4:     "172.16.0.2/32",
		Reserved:      []int{234, 17, 242},
	}
	endpoint := fmt.Sprintf("127.0.0.1:%d", srvBind.port.Load())
	nt, err := StartNativeTunnel(NativeTunnelConfig{
		Secret:         sec,
		ServerAddr:     endpoint,
		SSRF:           proxyengine.NewSSRFGuard(true), // Strict production SSRF + port 25 block!
		ExtraDenied:    []string{"203.0.113.99"},       // Simulated VPS host public IPv4
		DNSServers:     []netip.Addr{serverDNSAddr},    // Strictly inside WireGuard TUN
		ConnectTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartNativeTunnel: %v", err)
	}
	defer nt.Stop()

	if nt.PID() != 0 {
		t.Fatalf("expected PID() == 0 for in-process tunnel, got %d", nt.PID())
	}

	// 3. Dial domain through ChainDialer -> UpstreamTarget.DialContext -> NativeTunnel!
	cd := proxyengine.NewChainDialer(proxyengine.NewSSRFGuard(true))
	up := &proxyengine.UpstreamTarget{DialContext: nt.DialContext}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c, err := cd.DialThrough(ctx, up, "warp-demo.test", 80)
	if err != nil {
		t.Fatalf("DialThrough warp-demo.test:80: %v (matched=%d mismatch=%d logs=%v)", err, srvBind.matched.Load(), srvBind.mismatch.Load(), nt.Logs())
	}
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: warp-demo.test\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		_ = c.Close()
		t.Fatalf("ReadResponse: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = c.Close()
	if !strings.Contains(string(body), "warp-in-process-ok host=warp-demo.test") {
		t.Fatalf("unexpected tunneled HTTP response: %q", string(body))
	}

	// Verify WireGuard server observed our 3-byte Cloudflare reserved header on the wire!
	if srvBind.matched.Load() == 0 || srvBind.mismatch.Load() != 0 {
		t.Fatalf("expected all WireGuard packets to carry reserved [234 17 242], matched=%d mismatch=%d",
			srvBind.matched.Load(), srvBind.mismatch.Load())
	}

	// Verify in-tunnel DNS cache works on second dial (dnsHits should stay 1)
	if dnsHits.Load() != 1 {
		t.Fatalf("expected 1 in-tunnel DNS query, got %d", dnsHits.Load())
	}
	c2, err := cd.DialThrough(ctx, up, "warp-demo.test", 80)
	if err != nil {
		t.Fatalf("second DialThrough failed: %v", err)
	}
	_ = c2.Close()
	if dnsHits.Load() != 1 {
		t.Fatalf("expected cached DNS entry (hits=1), got %d", dnsHits.Load())
	}

	// 4. Verify post-DNS SSRF blocking (C4): loopback, RFC1918 private, and host extraDenied IP MUST all fail!
	for _, badHost := range []string{"ssrf-local.test", "ssrf-private.test", "ssrf-host.test"} {
		badConn, berr := cd.DialThrough(ctx, up, badHost, 80)
		if berr == nil {
			_ = badConn.Close()
			t.Fatalf("expected SSRF block for %s, but dial succeeded!", badHost)
		}
		if !errors.Is(berr, proxyengine.ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %s, got: %v", badHost, berr)
		}
	}

	// 5. Verify SMTP port 25 blocking
	if p25Conn, perr := cd.DialThrough(ctx, up, "warp-demo.test", 25); perr == nil {
		_ = p25Conn.Close()
		t.Fatalf("expected port 25 to be blocked")
	} else if !errors.Is(perr, proxyengine.ErrPort25Blocked) {
		t.Fatalf("expected ErrPort25Blocked, got: %v", perr)
	}

	// 6. Verify Stop() is idempotent, unblocks Wait(), and rejects future dials
	if err := nt.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := nt.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}
	select {
	case <-nt.Wait():
	case <-time.After(2 * time.Second):
		t.Fatalf("Wait() did not unblock after Stop()")
	}
	if _, derr := nt.DialContext(ctx, "warp-demo.test", 80); derr == nil {
		t.Fatalf("expected error dialing closed tunnel")
	}
}

func TestLiveCloudflareWARP(t *testing.T) {
	if os.Getenv("V6NODE_TEST_LIVE_WARP") != "1" {
		t.Skip("set V6NODE_TEST_LIVE_WARP=1 to run live Cloudflare WARP connectivity test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	sec, err := RegisterDevice(ctx, nil, "", "", "")
	if err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	t.Logf("Registered device=%s client_id=%s reserved=%v addr=%s endpoints=%v",
		sec.DeviceID, sec.ClientID, sec.Reserved, sec.AddressV4, sec.Endpoints[:min(3, len(sec.Endpoints))])

	nt, err := StartNativeTunnel(NativeTunnelConfig{
		Secret:         sec,
		ServerAddr:     sec.Endpoints[0],
		SSRF:           proxyengine.NewSSRFGuard(true),
		ConnectTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("StartNativeTunnel: %v", err)
	}
	defer nt.Stop()

	cli := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				h, pStr, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var port int
				_, _ = fmt.Sscanf(pStr, "%d", &port)
				return nt.DialContext(dctx, h, port)
			},
			DisableKeepAlives: true,
		},
	}
	for _, testURL := range []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://api.ipify.org?format=json",
		"https://ifconfig.co/json",
	} {
		t0 := time.Now()
		resp, err := cli.Get(testURL)
		if err != nil {
			t.Logf("LIVE %s FAILED in %v: %v", testURL, time.Since(t0), err)
			if strings.Contains(testURL, "cloudflare.com") {
				t.Fatalf("live WARP GET %s failed: %v (logs=%v)", testURL, err, nt.Logs())
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		t.Logf("LIVE %s HTTP %d in %v: %s", testURL, resp.StatusCode, time.Since(t0), strings.TrimSpace(string(body)))
		if strings.Contains(testURL, "cloudflare.com") && !strings.Contains(string(body), "warp=on") && !strings.Contains(string(body), "warp=plus") {
			t.Fatalf("expected warp=on/plus in trace, got:\n%s", string(body))
		}
	}
}
