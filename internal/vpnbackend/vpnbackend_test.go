package vpnbackend_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/proxyengine"
	"v6node/internal/vpnbackend"
	fileprovider "v6node/internal/vpnbackend/providers/file"
	"v6node/internal/vpnbackend/providers/nordvpn"
)

const sampleWGConf = `
[Interface]
PrivateKey = cGFzc3dvcmQtd2ctMDEyMzQ1Njc4OTAxMjM0NTY3ODk=
Address = 10.14.0.2/16
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = cHVibGljLWtleS0wMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.10:51820
PersistentKeepalive = 25
`

const sampleOvpn = `
client
dev tun
proto udp
remote 198.51.100.20 1194
remote 198.51.100.21 1194
cipher AES-256-GCM
auth SHA256
auth-user-pass
key-direction 1
verify-x509-name "openvpn.example.com" name
<ca>
-----BEGIN CERTIFICATE-----
MIIBfakeCA==
-----END CERTIFICATE-----
</ca>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
00112233445566778899aabbccddeeff
-----END OpenVPN Static key V1-----
</tls-auth>
`

func TestRenderConfigAndInvariantsC4(t *testing.T) {
	secWG, err := fileprovider.ParseConfigAuto(sampleWGConf, "", "", "SG", "Singapore")
	if err != nil {
		t.Fatalf("ParseConfigAuto WG: %v", err)
	}
	epWG, err := secWG.BuildEndpoint("")
	if err != nil {
		t.Fatalf("BuildEndpoint WG: %v", err)
	}
	raw, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost:       "127.66.0.1",
		ListenPort:       19080,
		AuthUser:         "sb_u1",
		AuthPass:         "sb_p1",
		Endpoint:         epWG,
		ExtraDeniedCIDRs: []string{"198.51.100.5"},
	})
	if err != nil {
		t.Fatalf("RenderSingBoxConfig WG: %v", err)
	}
	if err := vpnbackend.AssertConfigInvariants(raw); err != nil {
		t.Fatalf("AssertConfigInvariants WG failed: %v", err)
	}
	if !strings.Contains(string(raw), `"198.51.100.5/32"`) || !strings.Contains(string(raw), `"100.64.0.0/10"`) {
		t.Fatalf("expected host public IP and CGNAT CIDR in rendered sing-box route rules: %s", string(raw))
	}

	// OpenVPN multi-remote
	secOVPN, err := fileprovider.ParseConfigAuto(sampleOvpn, "ovpn_u", "ovpn_p", "JP", "Tokyo")
	if err != nil {
		t.Fatalf("ParseConfigAuto OVPN: %v", err)
	}
	if len(secOVPN.OVPN.Servers) != 2 {
		t.Fatalf("expected 2 OVPN pool servers, got %v", secOVPN.OVPN.Servers)
	}
	epOVPN, err := secOVPN.BuildEndpoint("198.51.100.21")
	if err != nil {
		t.Fatalf("BuildEndpoint OVPN: %v", err)
	}
	rawOVPN, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.2",
		ListenPort: 19080,
		AuthUser:   "sb_u2",
		AuthPass:   "sb_p2",
		Endpoint:   epOVPN,
	})
	if err != nil {
		t.Fatalf("RenderSingBoxConfig OVPN: %v", err)
	}
	if err := vpnbackend.AssertConfigInvariants(rawOVPN); err != nil {
		t.Fatalf("AssertConfigInvariants OVPN failed: %v", err)
	}

	// Negative invariant tests: missing ip_is_private, missing port 25, local DNS, *_path key, no auth, clash_api
	var base map[string]any
	_ = json.Unmarshal(raw, &base)

	mutateAndExpectFail := func(name string, mutate func(m map[string]any)) {
		t.Helper()
		var cp map[string]any
		_ = json.Unmarshal(raw, &cp)
		mutate(cp)
		b, _ := json.Marshal(cp)
		if err := vpnbackend.AssertConfigInvariants(b); err == nil {
			t.Fatalf("expected AssertConfigInvariants to reject %s", name)
		}
	}

	mutateAndExpectFail("missing ip_is_private reject (C4)", func(m map[string]any) {
		r := m["route"].(map[string]any)
		r["rules"] = []any{
			map[string]any{"action": "resolve", "strategy": "ipv4_only"},
			map[string]any{"port": []int{25}, "action": "reject"},
			map[string]any{"inbound": []string{"in"}, "outbound": "ep"},
		}
	})
	mutateAndExpectFail("missing ip_cidr extended SSRF reject (M8)", func(m map[string]any) {
		r := m["route"].(map[string]any)
		r["rules"] = []any{
			map[string]any{"action": "resolve", "strategy": "ipv4_only"},
			map[string]any{"ip_is_private": true, "action": "reject"},
			map[string]any{"port": []int{25}, "action": "reject"},
			map[string]any{"inbound": []string{"in"}, "outbound": "ep"},
		}
	})
	mutateAndExpectFail("ip_cidr SSRF reject missing CGNAT 100.64.0.0/10 (M8)", func(m map[string]any) {
		r := m["route"].(map[string]any)
		r["rules"] = []any{
			map[string]any{"action": "resolve", "strategy": "ipv4_only"},
			map[string]any{"ip_is_private": true, "action": "reject"},
			map[string]any{"ip_cidr": []string{"10.0.0.0/8"}, "action": "reject"},
			map[string]any{"port": []int{25}, "action": "reject"},
			map[string]any{"inbound": []string{"in"}, "outbound": "ep"},
		}
	})
	mutateAndExpectFail("missing port 25 reject (C4)", func(m map[string]any) {
		r := m["route"].(map[string]any)
		r["rules"] = []any{
			map[string]any{"action": "resolve", "strategy": "ipv4_only"},
			map[string]any{"ip_is_private": true, "action": "reject"},
			map[string]any{"inbound": []string{"in"}, "outbound": "ep"},
		}
	})
	mutateAndExpectFail("local DNS server", func(m map[string]any) {
		d := m["dns"].(map[string]any)
		d["servers"] = []any{map[string]any{"type": "local", "tag": "dns-ep", "detour": "ep"}}
	})
	mutateAndExpectFail("external *_path key", func(m map[string]any) {
		ep := m["endpoints"].([]any)[0].(map[string]any)
		ep["key_path"] = "/etc/secret.key"
	})
	mutateAndExpectFail("missing loopback auth (M2)", func(m map[string]any) {
		inb := m["inbounds"].([]any)[0].(map[string]any)
		inb["users"] = []any{}
	})
	mutateAndExpectFail("non-loopback inbound", func(m map[string]any) {
		inb := m["inbounds"].([]any)[0].(map[string]any)
		inb["listen"] = "0.0.0.0"
	})
	mutateAndExpectFail("clash_api enabled (M1)", func(m map[string]any) {
		m["experimental"] = map[string]any{"clash_api": map[string]any{"external_controller": "127.0.0.1:9090", "secret": "x"}}
	})
}

func TestFileParsersRejectUnsafeDirectives(t *testing.T) {
	badWG := strings.Replace(sampleWGConf, "MTU = 1280", "PostUp = rm -rf /", 1)
	if _, err := fileprovider.ParseWireGuardConf(badWG); err == nil {
		t.Fatal("expected WireGuard parser to reject PostUp shell hook")
	}
	badOVPN := sampleOvpn + "\nup /bin/sh\n"
	if _, err := fileprovider.ParseOvpn(badOVPN); err == nil {
		t.Fatal("expected OpenVPN parser to reject up shell hook")
	}
	extAuthOVPN := strings.Replace(sampleOvpn, "auth-user-pass", "auth-user-pass /etc/creds.txt", 1)
	if _, err := fileprovider.ParseOvpn(extAuthOVPN); err == nil {
		t.Fatal("expected OpenVPN parser to reject external auth-user-pass file path")
	}
	// Reject weak/none cipher & auth
	if _, err := fileprovider.ParseOvpn(strings.Replace(sampleOvpn, "cipher AES-256-GCM", "cipher none", 1)); err == nil {
		t.Fatal("expected OpenVPN parser to reject cipher none")
	}
	if _, err := fileprovider.ParseOvpn(strings.Replace(sampleOvpn, "cipher AES-256-GCM", "cipher BF-CBC", 1)); err == nil {
		t.Fatal("expected OpenVPN parser to reject cipher BF-CBC")
	}
	if _, err := fileprovider.ParseOvpn(strings.Replace(sampleOvpn, "auth SHA256", "auth none", 1)); err == nil {
		t.Fatal("expected OpenVPN parser to reject auth none")
	}
	// Malformed WG line must never echo PrivateKey secret into error message
	if _, err := fileprovider.ParseWireGuardConf("[Interface]\nPrivateKey SUPER_SECRET_KEY_VALUE_12345\n"); err == nil {
		t.Fatal("expected WireGuard parser to fail on missing '='")
	} else if strings.Contains(err.Error(), "SUPER_SECRET_KEY_VALUE_12345") {
		t.Fatalf("WireGuard parser leaked secret in error message: %v", err)
	}
	// File provider must reject SSRF private/loopback/metadata endpoints
	ssrfWG := strings.ReplaceAll(sampleWGConf, "198.51.100.10:51820", "169.254.169.254:51820")
	if _, err := fileprovider.ParseConfigAuto(ssrfWG, "", "", "US", "Test"); err == nil {
		t.Fatal("expected ParseConfigAuto to reject metadata IP endpoint")
	}
	ssrfOVPN := strings.ReplaceAll(sampleOvpn, "198.51.100.20", "127.0.0.1")
	if _, err := fileprovider.ParseConfigAuto(ssrfOVPN, "u", "p", "US", "Test"); err == nil {
		t.Fatal("expected ParseConfigAuto to reject loopback OVPN endpoint")
	}
}

func TestLinuxLoopbackAllocationAndServerPartitionH1(t *testing.T) {
	seen := make(map[string]bool)
	for p := 60000; p < 61000; p++ {
		b := vpnbackend.LinuxSlotLoopbackIP(p, false)
		g := vpnbackend.LinuxSlotLoopbackIP(p, true)
		if !vpnbackend.IsLoopbackIPv4(b) || !vpnbackend.IsLoopbackIPv4(g) {
			t.Fatalf("non-loopback generated: %s %s", b, g)
		}
		if b == g || seen[b] || seen[g] {
			t.Fatalf("loopback collision on port %d: blue=%s green=%s", p, b, g)
		}
		seen[b] = true
		seen[g] = true
	}

	// Disjoint server partition across 3 nodes (H1)
	servers := []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8"}
	for _, srv := range servers {
		matches := 0
		for idx := 0; idx < 3; idx++ {
			if vpnbackend.ServerPartitionMatch(srv, idx, 3) {
				matches++
			}
		}
		if matches != 1 {
			t.Fatalf("server %s matched %d partitions (expected exactly 1 for disjoint H1)", srv, matches)
		}
	}
}

func TestStartQueueConcurrencyAndBackoff(t *testing.T) {
	q := vpnbackend.NewStartQueue(3, 5*time.Millisecond, 10*time.Millisecond)
	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 9; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := q.Acquire(context.Background())
			if err != nil {
				t.Errorf("Acquire: %v", err)
				return
			}
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			cur.Add(-1)
			rel()
		}()
	}
	wg.Wait()
	if peak.Load() > 3 {
		t.Fatalf("StartQueue exceeded max concurrent 3: peak=%d", peak.Load())
	}
	if d := vpnbackend.BackoffDuration(1); d < 20*time.Second || d > 40*time.Second {
		t.Fatalf("unexpected backoff(1): %v", d)
	}
}

func TestNordVPNTokenExchangeAndCatalog(t *testing.T) {
	const fakeKey = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	const fakePub = "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI="
	const fakeTok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	expired := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/creds":
			_ = json.NewEncoder(w).Encode(map[string]string{"nordlynx_private_key": fakeKey})
		case "/services":
			exp := time.Now().UTC().Add(30 * 24 * time.Hour).Format("2006-01-02 15:04:05")
			if expired {
				exp = "2020-01-01 00:00:00"
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"expires_at": exp, "service": map[string]string{"identifier": "vpn"}},
			})
		case "/servers":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"hostname": "sg100.nordvpn.com",
					"station":  "198.51.100.50",
					"load":     15,
					"status":   "online",
					"groups":   []map[string]int{{"id": 11}},
					"locations": []map[string]any{
						{"country": map[string]any{"id": 195, "code": "SG", "name": "Singapore", "city": map[string]any{"id": 1, "name": "Singapore"}}},
					},
					"technologies": []map[string]any{
						{"identifier": "wireguard_udp", "pivot": map[string]string{"status": "online"}, "metadata": []map[string]string{{"name": "public_key", "value": fakePub}}},
					},
				},
			})
		}
	}))
	defer srv.Close()

	key, err := nordvpn.ResolvePrivateKey(context.Background(), srv.Client(), fakeTok, srv.URL+"/creds", srv.URL+"/services")
	if err != nil || key != fakeKey {
		t.Fatalf("ResolvePrivateKey failed: key=%q err=%v", key, err)
	}
	expired = true
	if _, err := nordvpn.ResolvePrivateKey(context.Background(), srv.Client(), fakeTok, srv.URL+"/creds", srv.URL+"/services"); err == nil {
		t.Fatal("expected expired NordVPN subscription to be rejected")
	}

	cat := nordvpn.NewCatalog(filepath.Join(t.TempDir(), "nord.json"), srv.Client())
	cat.SetServersURL(srv.URL + "/servers")
	locs, err := cat.ModelLocations(context.Background())
	if err != nil || len(locs) != 1 || locs[0].Key != "nordvpn:SG-SINGAPORE" {
		t.Fatalf("unexpected Nord locations: %+v err=%v", locs, err)
	}
	ep, err := cat.BuildEndpoint(context.Background(), fakeKey, "198.51.100.50")
	if err != nil {
		t.Fatalf("BuildEndpoint nord: %v", err)
	}
	raw, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.10",
		ListenPort: 19080,
		AuthUser:   "nord_u",
		AuthPass:   "nord_p",
		Endpoint:   ep,
	})
	if err != nil {
		t.Fatalf("RenderSingBoxConfig nord: %v", err)
	}
	if err := vpnbackend.AssertConfigInvariants(raw); err != nil {
		t.Fatalf("Nord config invariants failed: %v", err)
	}
}

// TestRealSingBoxCheck validates our rendered C4 configs against a real sing-box 1.14.2 binary
// when SINGBOX_BIN is set (executed in GitHub Actions CI!).
func TestRealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("SINGBOX_BIN")
	if bin == "" {
		t.Skip("set SINGBOX_BIN=/path/to/sing-box to run real sing-box check -c stdin validation")
	}
	ver, err := vpnbackend.VerifySingBoxVersion(context.Background(), bin)
	if err != nil {
		t.Fatalf("VerifySingBoxVersion: %v", err)
	}
	t.Logf("Validating rendered configs with real sing-box %s", ver)

	secWG, err := fileprovider.ParseConfigAuto(sampleWGConf, "", "", "SG", "Singapore")
	if err != nil {
		t.Fatal(err)
	}
	epWG, _ := secWG.BuildEndpoint("")
	cfgWG, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.0.0.1",
		ListenPort: 19080,
		AuthUser:   "u",
		AuthPass:   "p",
		Endpoint:   epWG,
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "check", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(cfgWG)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("real sing-box check failed for WireGuard C4 config: %v\noutput: %s\nconfig: %s", err, string(out), string(cfgWG))
	}
}

func TestProbeExitIPPerURLTimeoutAndCloudflareTrace(t *testing.T) {
	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Timeout = 500 * time.Millisecond // tight per-URL timeout in test
	prober.FallbackEchos = []string{
		"http://trace.example.com/cdn-cgi/trace",
	}

	up := &proxyengine.UpstreamTarget{
		DialContext: func(ctx context.Context, host string, _ int) (net.Conn, error) {
			if host == "slow-hub.example.com" {
				// Simulate stalled Hub echo URL that would previously starve all fallbacks!
				<-ctx.Done()
				return nil, ctx.Err()
			}
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				buf := make([]byte, 512)
				_, _ = c2.Read(buf)
				body := "fl=123\nh=www.cloudflare.com\nip=104.28.205.71\nloc=VN\nwarp=on\n"
				_, _ = io.WriteString(c2, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"+body)
			}()
			return c1, nil
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res := prober.ProbeExitIP(ctx, up, "http://slow-hub.example.com/api/v1/echo")
	if !res.OK || res.ExitIP != "104.28.205.71" || res.Country != "VN" {
		t.Fatalf("expected fallback Cloudflare trace to succeed with 104.28.205.71/VN despite slow hub echo, got: %+v", res)
	}
}
