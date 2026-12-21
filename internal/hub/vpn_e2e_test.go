package hub_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/proxyengine"
	"v6node/internal/vpnbackend"
	"v6node/internal/vpnbackend/providers/expressvpn"
	"v6node/internal/vpnbackend/providers/hma"
	"v6node/internal/vpnbackend/providers/nordvpn"
	"v6node/internal/vpnbackend/providers/surfshark"
	"v6node/internal/vpnbackend/providers/warp"
	"v6node/internal/vpnbackend/providers/zoogvpn"
)

// fakeSingBoxRunner simulates unmodified sing-box 1.14.2 child processes in-process
// with real loopback SOCKS5 listeners enforcing per-process random auth (M2) and C4 invariants.
type fakeSingBoxRunner struct {
	mu             sync.Mutex
	serverToExitIP map[string]string
	active         int
	peakActive     int
	totalStarted   int
}

type fakeSingBoxProc struct {
	ln       net.Listener
	doneCh   chan error
	stopOnce sync.Once
	onStop   func()
}

func (p *fakeSingBoxProc) PID() int           { return 4242 }
func (p *fakeSingBoxProc) Wait() <-chan error { return p.doneCh }
func (p *fakeSingBoxProc) Logs() []string     { return []string{"sing-box mock started"} }
func (p *fakeSingBoxProc) Stop() error {
	p.stopOnce.Do(func() {
		_ = p.ln.Close()
		if p.onStop != nil {
			p.onStop()
		}
		close(p.doneCh)
	})
	return nil
}

func (r *fakeSingBoxRunner) Start(ctx context.Context, configJSON []byte) (vpnbackend.TunnelProcess, error) {
	// Strictly validate C4/M1/M2/M5 invariants on every generated config
	if err := vpnbackend.AssertConfigInvariants(configJSON); err != nil {
		return nil, fmt.Errorf("config invariants failed: %w", err)
	}

	var parsed struct {
		Inbounds []struct {
			Listen     string `json:"listen"`
			ListenPort int    `json:"listen_port"`
			Users      []struct {
				Username string `json:"username"`
				Password string `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
		Endpoints []struct {
			Peers []struct {
				Address string `json:"address"`
			} `json:"peers"`
			Server string `json:"server"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(configJSON, &parsed); err != nil {
		return nil, err
	}
	inb := parsed.Inbounds[0]
	wantUser := inb.Users[0].Username
	wantPass := inb.Users[0].Password

	srvIP := ""
	if len(parsed.Endpoints) > 0 {
		if len(parsed.Endpoints[0].Peers) > 0 {
			srvIP = parsed.Endpoints[0].Peers[0].Address
		} else {
			srvIP = parsed.Endpoints[0].Server
		}
	}

	r.mu.Lock()
	exitIP := r.serverToExitIP[srvIP]
	if exitIP == "" {
		exitIP = "203.0.113.99"
	}
	r.active++
	r.totalStarted++
	if r.active > r.peakActive {
		r.peakActive = r.active
	}
	r.mu.Unlock()

	ln, err := net.Listen("tcp4", net.JoinHostPort(inb.Listen, strconv.Itoa(inb.ListenPort)))
	if err != nil {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
		return nil, err
	}

	proc := &fakeSingBoxProc{
		ln:     ln,
		doneCh: make(chan error, 1),
		onStop: func() {
			r.mu.Lock()
			r.active--
			r.mu.Unlock()
		},
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSingBoxSOCKS5(c, wantUser, wantPass, exitIP)
		}
	}()
	return proc, nil
}

func (r *fakeSingBoxRunner) Stats() (active, peak, started int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active, r.peakActive, r.totalStarted
}

func (r *fakeSingBoxRunner) ResetPeak() {
	r.mu.Lock()
	r.peakActive = r.active
	r.mu.Unlock()
}

func serveFakeSingBoxSOCKS5(c net.Conn, wantUser, wantPass, exitIP string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if wantUser == "" && wantPass == "" {
		_, _ = c.Write([]byte{0x05, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x02})

		// RFC 1929 auth
		var authHdr [2]byte
		if _, err := io.ReadFull(c, authHdr[:]); err != nil || authHdr[0] != 0x01 {
			return
		}
		uBytes := make([]byte, authHdr[1])
		if _, err := io.ReadFull(c, uBytes); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		pBytes := make([]byte, pLen[0])
		if _, err := io.ReadFull(c, pBytes); err != nil {
			return
		}
		if string(uBytes) != wantUser || string(pBytes) != wantPass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	}

	// SOCKS5 CONNECT request
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 0x01 {
		return
	}
	var targetHost string
	switch req[3] {
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		hb := make([]byte, lb[0])
		if _, err := io.ReadFull(c, hb); err != nil {
			return
		}
		targetHost = string(hb)
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return
		}
		targetHost = net.IP(ip[:]).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return
	}

	// Succeed CONNECT
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})

	// Serve mock HTTP response inside the tunnel (echo IP or generate_204 or target payload)
	br := bufio.NewReader(c)
	httpReq, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if strings.Contains(httpReq.URL.Path, "generate_204") {
		_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	body := fmt.Sprintf(`{"ip":"%s","country_iso":"US","host":"%s"}`, exitIP, targetHost)
	_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func TestHubVPNNodeE2ELifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock NordVPN APIs (credentials token exchange + server list)
	nordPrivKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	srvPub1 := base64.StdEncoding.EncodeToString([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	srvPub2 := base64.StdEncoding.EncodeToString([]byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
	srvPub3 := base64.StdEncoding.EncodeToString([]byte("cccccccccccccccccccccccccccccccc"))

	var tokenExchangeCalls atomic.Int32
	nordMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/credentials":
			tokenExchangeCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"nordlynx_private_key":"%s"}`, nordPrivKey)
		case "/services":
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().UTC().Add(365 * 24 * time.Hour).Format("2006-01-02 15:04:05")
			_, _ = fmt.Fprintf(w, `[{"expires_at":"%s","service":{"identifier":"vpn"}}]`, exp)
		case "/servers":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `[
				{"hostname":"us101.nordvpn.com","station":"198.51.100.11","load":10,"status":"online","groups":[{"id":11}],
				 "locations":[{"country":{"id":228,"code":"US","name":"United States","city":{"id":1,"name":"New York"}}}],
				 "technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":"%s"}]}]},
				{"hostname":"us102.nordvpn.com","station":"198.51.100.12","load":15,"status":"online","groups":[{"id":11}],
				 "locations":[{"country":{"id":228,"code":"US","name":"United States","city":{"id":1,"name":"New York"}}}],
				 "technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":"%s"}]}]},
				{"hostname":"us103.nordvpn.com","station":"198.51.100.13","load":20,"status":"online","groups":[{"id":11}],
				 "locations":[{"country":{"id":228,"code":"US","name":"United States","city":{"id":1,"name":"New York"}}}],
				 "technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":"%s"}]}]}
			]`, srvPub1, srvPub2, srvPub3)
		default:
			http.NotFound(w, r)
		}
	}))
	defer nordMock.Close()

	// 2. Start Central Hub
	hubDir := t.TempDir()
	hubNordCat := nordvpn.NewCatalog(filepath.Join(hubDir, "nord-cache.json"), nordMock.Client())
	hubNordCat.SetServersURL(nordMock.URL + "/servers")

	hubSvc, err := hub.NewService(hub.Config{
		DataDir:          hubDir,
		MasterKeyPath:    filepath.Join(hubDir, "master.key"),
		AdminUser:        "admin",
		AdminPass:        "AdminVPN123!",
		QuickRotateCD:    15 * time.Second,
		VPNQuickRotateCD: 45 * time.Second,
		NordCatalog:      hubNordCat,
		NordCredURL:      nordMock.URL + "/credentials",
		NordSvcURL:       nordMock.URL + "/services",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	// Admin login
	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin",
		"password": "AdminVPN123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", resp.StatusCode, string(raw))
	}
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	// 3. Create BOTH an IPv6 node and a VPN node sharing the EXACT SAME machine_id (same VPS!)
	sharedMachineID := "shared-vps-machine-id-001"
	ipv6Dir := t.TempDir()
	vpnDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(ipv6Dir, "machine-id"), []byte(sharedMachineID), 0o600)
	_ = os.WriteFile(filepath.Join(vpnDir, "machine-id"), []byte(sharedMachineID), 0o600)

	// Issue IPv6 enroll token + VPN enroll token
	_, rawV6Tok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "vps-dual-ipv6",
		"node_kind":   "ipv6",
		"port_start":  60500,
		"max_proxies": 20,
	})
	var v6TokResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawV6Tok, &v6TokResp)

	respVPNTok, rawVPNTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "vps-dual-vpn",
		"node_kind":   "vpn",
		"port_start":  61500,
		"max_proxies": 10,
	})
	if respVPNTok.StatusCode != http.StatusCreated {
		t.Fatalf("vpn enroll token failed: %d %s", respVPNTok.StatusCode, string(rawVPNTok))
	}
	var vpnTokResp struct {
		Token    string `json:"token"`
		OneLiner string `json:"one_liner"`
	}
	_ = json.Unmarshal(rawVPNTok, &vpnTokResp)
	if !strings.Contains(vpnTokResp.OneLiner, "VPN_ONLY=1") {
		t.Fatalf("expected VPN_ONLY=1 in vpn one-liner, got %s", vpnTokResp.OneLiner)
	}

	// Start IPv6 Node
	v6Agent, err := agent.NewService(ctx, agent.Config{
		DataDir:    ipv6Dir,
		DriverMode: model.DriverMock,
		IPv6Subnet: "2001:db8:42::/64",
		ListenHost: "127.0.0.1",
		PortStart:  60500,
		MaxProxies: 20,
	})
	if err != nil {
		t.Fatalf("NewService ipv6: %v", err)
	}
	defer v6Agent.Close()
	if err := v6Agent.Start(ctx); err != nil {
		t.Fatalf("start ipv6: %v", err)
	}
	v6Enr, err := v6Agent.Enroll(ctx, ts.URL, v6TokResp.Token)
	if err != nil {
		t.Fatalf("enroll ipv6: %v", err)
	}

	// Start VPN Node with fake sing-box runner + offline-resilient Prober
	fakeRunner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{
			"198.51.100.11": "203.0.113.11",
			"198.51.100.12": "203.0.113.12",
			"198.51.100.13": "203.0.113.13",
		},
	}
	nodeSSRF := proxyengine.NewSSRFGuard(true)
	prober := vpnbackend.NewProber(nodeSSRF)
	// Simulate H5 offline fallback: HTTP plain to example domain handled inside fake sing-box tunnel
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	nodeNordCat := nordvpn.NewCatalog(filepath.Join(vpnDir, "nord-cache.json"), nordMock.Client())
	nodeNordCat.SetServersURL(nordMock.URL + "/servers")

	vpnAgent, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:          vpnDir,
		ListenHost:       "127.0.0.1",
		PortStart:        61500,
		MaxProxies:       10,
		GraceDrainSec:    1,
		ProcessRunner:    fakeRunner,
		Prober:           prober,
		NordCatalog:      nodeNordCat,
		StartQueue:       vpnbackend.NewStartQueue(3, 0, 0),
		HealthInterval:   5 * time.Second,
		StartupTimeout:   5 * time.Second,
		MemAvailFn:       func() int64 { return 512 },
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnAgent.Close()
	if err := vpnAgent.Start(ctx); err != nil {
		t.Fatalf("start vpn agent: %v", err)
	}
	vpnEnr, err := vpnAgent.Enroll(ctx, ts.URL, vpnTokResp.Token)
	if err != nil {
		t.Fatalf("enroll vpn: %v", err)
	}

	// Wait until BOTH nodes are online simultaneously with the same machine_id!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hubSvc.Broker().IsOnline(v6Enr.NodeID) && hubSvc.Broker().IsOnline(vpnEnr.NodeID) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hubSvc.Broker().IsOnline(v6Enr.NodeID) || !hubSvc.Broker().IsOnline(vpnEnr.NodeID) {
		t.Fatalf("expected BOTH ipv6 and vpn nodes online on same machine_id (v6=%v, vpn=%v)",
			hubSvc.Broker().IsOnline(v6Enr.NodeID), hubSvc.Broker().IsOnline(vpnEnr.NodeID))
	}

	// 4. Create NordVPN account via 64-hex access token (exchanged ONCE at Hub & discarded — C2/M7)
	token64 := strings.Repeat("a1", 32)
	respAcc, rawAcc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":            "nord-prod-1",
		"provider":        "nordvpn",
		"label":           "Team Nord",
		"max_concurrent":  2,
		"nord_credential": token64,
	})
	if respAcc.StatusCode != http.StatusCreated {
		t.Fatalf("create nordvpn account failed: %d %s", respAcc.StatusCode, string(rawAcc))
	}
	var nordAcc model.VPNAccount
	_ = json.Unmarshal(rawAcc, &nordAcc)
	if tokenExchangeCalls.Load() != 1 {
		t.Fatalf("expected 1 Nord token exchange call, got %d", tokenExchangeCalls.Load())
	}

	// Also verify file (.conf) account creation works
	wgConf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 198.51.100.55:51820\nAllowedIPs = 0.0.0.0/0\n",
		nordPrivKey, srvPub1)
	respFileAcc, rawFileAcc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":           "custom-wg-1",
		"provider":       "file",
		"max_concurrent": 1,
		"config_content": wgConf,
		"country":        "SG",
		"city":           "Singapore",
	})
	if respFileAcc.StatusCode != http.StatusCreated {
		t.Fatalf("create file account failed: %d %s", respFileAcc.StatusCode, string(rawFileAcc))
	}

	// 5. Lease validation: assigning VPN lease to IPv6 node MUST fail; exceeding max_concurrent MUST fail
	respBadNode, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+nordAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id":     v6Enr.NodeID,
		"seat_budget": 1,
	})
	if respBadNode.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 assigning VPN lease to IPv6 node, got %d", respBadNode.StatusCode)
	}
	respOverSeat, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+nordAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id":     vpnEnr.NodeID,
		"seat_budget": 3, // exceeds max_concurrent=2
	})
	if respOverSeat.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 exceeding max_concurrent, got %d", respOverSeat.StatusCode)
	}

	// Assign valid lease (seat_budget=2) -> synced over yamux immediately to VPN node
	respLease, rawLease := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+nordAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id":     vpnEnr.NodeID,
		"seat_budget": 2,
	})
	if respLease.StatusCode != http.StatusCreated {
		t.Fatalf("assign lease failed: %d %s", respLease.StatusCode, string(rawLease))
	}
	var lease model.VPNAccountLease
	_ = json.Unmarshal(rawLease, &lease)

	// Verify locations endpoint returns US New York with 3 servers
	respLocs, rawLocs := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts/"+nordAcc.ID+"/locations", "", sessCookie, "", nil)
	if respLocs.StatusCode != http.StatusOK {
		t.Fatalf("get locations failed: %d %s", respLocs.StatusCode, string(rawLocs))
	}
	var locs []model.VPNLocation
	_ = json.Unmarshal(rawLocs, &locs)
	if len(locs) != 1 || locs[0].Key != "nordvpn:US-NEW-YORK" || locs[0].ServerCount != 3 {
		t.Fatalf("unexpected locations: %+v", locs)
	}

	// 6. Create 1 VPN Proxy on port 61500
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:        61500,
		Protocol:    model.ProtoMixed,
		Username:    "client1",
		Password:    "Pass1234",
		LeaseID:     lease.ID,
		LocationKey: locs[0].Key,
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create vpn proxy failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	// Wait until Hub sees vpn_state == "online" and exit_ip populated via stats push + mirror sync
	var p1 model.HubMirrorProxy
	waitOnline := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitOnline) {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		if len(list) == 1 && list[0].VPNState == model.VPNStateOnline && list[0].ExitIP != "" {
			p1 = list[0]
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if p1.VPNState != model.VPNStateOnline || p1.ExitIP == "" {
		t.Fatalf("VPN proxy did not reach online state at Hub: %+v", p1)
	}
	if p1.ExitCountry != "US" || p1.Backend != model.BackendVPN {
		t.Fatalf("unexpected VPN proxy metadata: %+v", p1)
	}

	// 7. End-to-end data plane test: connect as a real HTTP proxy client to 127.0.0.1:61500 -> flows via ChainDialer -> fake sing-box!
	proxyConn, err := net.DialTimeout("tcp4", "127.0.0.1:61500", 3*time.Second)
	if err != nil {
		t.Fatalf("dial vpn proxy port 61500: %v", err)
	}
	authB64 := base64.StdEncoding.EncodeToString([]byte("client1:Pass1234"))
	_, _ = fmt.Fprintf(proxyConn, "GET http://target.example.com/check HTTP/1.1\r\nHost: target.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", authB64)
	_ = proxyConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	proxyResp, _ := io.ReadAll(proxyConn)
	_ = proxyConn.Close()
	if !strings.Contains(string(proxyResp), p1.ExitIP) || !strings.Contains(string(proxyResp), `"host":"target.example.com"`) {
		t.Fatalf("expected tunneled response with exit IP %s and unresolved ATYP=0x03 host, got: %s", p1.ExitIP, string(proxyResp))
	}

	// 8. Async Rotate (HTTP 202 Accepted — H3) with spare seat = 1 -> Blue/Green make-before-break!
	fakeRunner.ResetPeak()
	oldExitIP := p1.ExitIP
	respRot, rawRot := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61500},
	})
	if respRot.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for VPN rotate, got %d: %s", respRot.StatusCode, string(rawRot))
	}
	var asyncRot model.AsyncRotateResponse
	_ = json.Unmarshal(rawRot, &asyncRot)
	if !asyncRot.Accepted || asyncRot.Status != "rotating" {
		t.Fatalf("unexpected async rotate payload: %+v", asyncRot)
	}

	// Wait for rotation to finish & switch exit IP
	var p1After model.HubMirrorProxy
	waitRot := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitRot) {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		if len(list) == 1 && list[0].Generation >= 2 && list[0].ExitIP != "" && list[0].ExitIP != oldExitIP {
			p1After = list[0]
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if p1After.Generation < 2 || p1After.ExitIP == oldExitIP {
		t.Fatalf("VPN rotation did not swap exit IP (old=%s, after=%+v)", oldExitIP, p1After)
	}
	_, peakBG, _ := fakeRunner.Stats()
	if peakBG < 2 {
		t.Fatalf("expected Blue/Green overlap (peak >= 2) when spare seat >= 1, got peak=%d", peakBG)
	}

	// Wait briefly for grace drain (1s) to stop old blue slot cleanly
	time.Sleep(1200 * time.Millisecond)
	activeAfterDrain, _, _ := fakeRunner.Stats()
	if activeAfterDrain != 1 {
		t.Fatalf("expected 1 active sing-box process after Blue/Green drain, got %d", activeAfterDrain)
	}

	// 9. Fill 2nd seat (2/2) -> verify 3rd creation blocked -> verify Stop-Then-Start rotate stays <= 2 seats!
	respCr2, rawCr2 := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:        61501,
		Protocol:    model.ProtoSOCKS5,
		LeaseID:     lease.ID,
		LocationKey: locs[0].Key,
	})
	if respCr2.StatusCode != http.StatusCreated {
		t.Fatalf("create 2nd vpn proxy failed: %d %s", respCr2.StatusCode, string(rawCr2))
	}
	respCr3, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:        61502,
		Protocol:    model.ProtoSOCKS5,
		LeaseID:     lease.ID,
		LocationKey: locs[0].Key,
	})
	if respCr3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 enforcing seat_budget=2 on 3rd VPN proxy, got %d", respCr3.StatusCode)
	}

	// Wait for port 61501 to come online, then reset peak and rotate -> MUST NOT exceed 2 concurrent seats!
	waitP2 := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitP2) {
		a, _, _ := fakeRunner.Stats()
		if a == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	fakeRunner.ResetPeak()
	respRot2, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61501},
	})
	if respRot2.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on stop-then-start rotate, got %d", respRot2.StatusCode)
	}
	waitRot2 := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitRot2) {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		done := false
		for _, p := range list {
			if p.Port == 61501 && p.Generation >= 2 && p.VPNState == model.VPNStateOnline {
				done = true
			}
		}
		if done {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	_, peakSTS, _ := fakeRunner.Stats()
	if peakSTS > 2 {
		t.Fatalf("seat_budget=2 violated during stop-then-start rotation: peakConcurrent=%d", peakSTS)
	}

	// 10. Quick Rotate Link on VPN port -> 202 Accepted + 45s cooldown (H3)
	respQL, rawQL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+vpnEnr.NodeID+"/proxies/61500/rotate-link", "", sessCookie, csrf, nil)
	if respQL.StatusCode != http.StatusCreated {
		t.Fatalf("issue rotate link failed: %d %s", respQL.StatusCode, string(rawQL))
	}
	var ql struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawQL, &ql)

	rQR1, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/r/"+ql.Token, "", nil, "", nil)
	if rQR1.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted from VPN Quick Rotate link, got %d", rQR1.StatusCode)
	}
	rQR2, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/r/"+ql.Token, "", nil, "", nil)
	if rQR2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 cooldown on immediate 2nd VPN Quick Rotate, got %d", rQR2.StatusCode)
	}
	retryAfter, _ := strconv.Atoi(rQR2.Header.Get("Retry-After"))
	if retryAfter < 40 {
		t.Fatalf("expected ~45s VPN Quick Rotate cooldown, got Retry-After=%d", retryAfter)
	}

	// 11. Revoke lease -> VPN node automatically stops all sing-box children for that lease!
	respDelLease, _ := doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/vpn/leases/"+lease.ID, "", sessCookie, csrf, nil)
	if respDelLease.StatusCode != http.StatusOK {
		t.Fatalf("delete lease failed: %d", respDelLease.StatusCode)
	}
	waitStop := time.Now().Add(4 * time.Second)
	for time.Now().Before(waitStop) {
		a, _, _ := fakeRunner.Stats()
		if a == 0 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	activeAfterRevoke, _, _ := fakeRunner.Stats()
	if activeAfterRevoke != 0 {
		t.Fatalf("expected 0 active sing-box processes after lease revocation, got %d", activeAfterRevoke)
	}
}

func TestHubHMAVPNE2ELifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tenant := hma.DefaultHMATenantID
	udid := "U1." + tenant + ".hma101." + strings.Repeat("ef", 32)
	devPass := strings.Repeat("12", 32)
	sampleCA := "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n-----END CERTIFICATE-----"
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"%s","exp":%d}`, udid, time.Now().Add(6*time.Hour).Unix())))
	validJWT := hdr + "." + pay + ".sig"

	var discoverRound atomic.Int32
	hmaMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/query/get-exact-application-licenses":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"aaaa-bbbb-cccc","walletKeys":["HMA-LIC-9999"],"expires":1893456000,"mode":"PAID"}]`))
		case r.URL.Path == "/aladdin/v1/authorization/associate-license":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"device_udid":"%s","access_token":"%s","refresh_token":"hma-ref-1"}`, udid, validJWT)
		case strings.HasPrefix(r.URL.Path, "/passage/v6/devices/"):
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": map[string]any{"code": 0},
				"data": map[string]any{
					"credentials": map[string]any{
						"device_udid":            udid,
						"device_password":        devPass,
						"openvpn_ca_certificate": sampleCA,
					},
				},
			})
		case r.URL.Path == "/elysium/v1/renew":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"%s","refresh_token":"hma-ref-2"}`, validJWT)
		case r.URL.Path == "/discovery/v12/geos":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"code":0},"data":{"geos":[
				{"location_key":"SG","country_code":"SG","country":"Singapore","state":"active","cities":[
					{"location_key":"SG-SG-SGP","location_city":"Singapore","state":"active"}
				]}
			]}}`))
		case r.URL.Path == "/discovery/v9/discover":
			round := discoverRound.Add(1)
			w.Header().Set("Content-Type", "application/json")
			ip := "198.51.100.81"
			if round >= 2 {
				ip = "198.51.100.82"
			}
			_, _ = fmt.Fprintf(w, `{"status":{"code":0},"data":{"current_time":1700000000,"expires_at":1700000120,"ips":[
				{"ip":"%s","protocol":"openvpn","udp_ports":[1194],"geo":{"country_code":"SG","location_key":"SG-SG-SGP","city":"Singapore"}}
			]}}`, ip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer hmaMock.Close()

	hubDir := t.TempDir()
	hmaEps := hma.Endpoints{SEHost: hmaMock.URL, AvastLicenseHost: hmaMock.URL}
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminHMA123!",
		HMACatalog:    hma.NewCatalog(filepath.Join(hubDir, "hma.json"), hma.NewClient(hmaMock.Client(), hmaEps)),
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminHMA123!",
	})
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "vps-hma-01", "node_kind": "vpn", "port_start": 61600, "max_proxies": 10,
	})
	var tokResp struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawTok, &tokResp)

	fakeRunner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{
			"198.51.100.81": "203.0.113.81",
			"198.51.100.82": "203.0.113.82",
		},
	}
	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	vpnDir := t.TempDir()
	vpnAgent, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:          vpnDir,
		ListenHost:       "127.0.0.1",
		PortStart:        61600,
		MaxProxies:       10,
		GraceDrainSec:    1,
		ProcessRunner:    fakeRunner,
		Prober:           prober,
		// Point node's direct HMA client to an invalid URL to prove M1: node delegates discovery/refresh to Hub and never holds/uses license keys!
		HMACatalog:       hma.NewCatalog(filepath.Join(vpnDir, "hma.json"), hma.NewClient(hmaMock.Client(), hma.Endpoints{SEHost: "http://127.0.0.1:1", AvastLicenseHost: "http://127.0.0.1:1"})),
		StartQueue:       vpnbackend.NewStartQueue(3, 0, 0),
		HealthInterval:   5 * time.Second,
		StartupTimeout:   5 * time.Second,
		MemAvailFn:       func() int64 { return 512 },
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnAgent.Close()
	if err := vpnAgent.Start(ctx); err != nil {
		t.Fatalf("start vpn: %v", err)
	}
	enr, err := vpnAgent.Enroll(ctx, ts.URL, tokResp.Token)
	if err != nil {
		t.Fatalf("enroll vpn: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl) && !hubSvc.Broker().IsOnline(enr.NodeID); {
		time.Sleep(40 * time.Millisecond)
	}

	// Add HMA account via license key
	respAcc, rawAcc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":            "hma-team-1",
		"provider":        "hma",
		"hma_license_key": "HMA-LIC-9999",
		"max_concurrent":  5,
	})
	if respAcc.StatusCode != http.StatusCreated {
		t.Fatalf("create hma account failed: %d %s", respAcc.StatusCode, string(rawAcc))
	}
	var acc model.VPNAccount
	_ = json.Unmarshal(rawAcc, &acc)

	// Lease to VPN node
	respL, rawL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": enr.NodeID, "seat_budget": 2,
	})
	if respL.StatusCode != http.StatusCreated {
		t.Fatalf("lease hma failed: %d %s", respL.StatusCode, string(rawL))
	}
	var lease model.VPNAccountLease
	_ = json.Unmarshal(rawL, &lease)

	// Fetch geos locations (dynamic: server_count=0 before first discover)
	_, rawLocs := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/locations", "", sessCookie, "", nil)
	var locs []model.VPNLocation
	_ = json.Unmarshal(rawLocs, &locs)
	if len(locs) != 1 || locs[0].Key != "hma:SG-SG-SGP" {
		t.Fatalf("unexpected HMA geos locations: %+v", locs)
	}

	// Create HMA proxy -> triggers dynamic discover -> online with exit IP 203.0.113.81
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:        61600,
		Protocol:    model.ProtoMixed,
		LeaseID:     lease.ID,
		LocationKey: locs[0].Key,
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create hma proxy failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	var p1 model.HubMirrorProxy
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		if len(list) == 1 && list[0].VPNState == model.VPNStateOnline && list[0].ExitIP == "203.0.113.81" {
			p1 = list[0]
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if p1.ExitIP != "203.0.113.81" {
		t.Fatalf("HMA proxy did not reach online with exit IP 203.0.113.81: %+v", p1)
	}

	// Rotate HMA proxy -> discovers fresh gateway 198.51.100.82 -> Blue/Green swaps to 203.0.113.82!
	respRot, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61600},
	})
	if respRot.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for HMA rotate, got %d", respRot.StatusCode)
	}
	var pAfter model.HubMirrorProxy
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		if len(list) == 1 && list[0].Generation >= 2 && list[0].ExitIP == "203.0.113.82" {
			pAfter = list[0]
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if pAfter.ExitIP != "203.0.113.82" {
		t.Fatalf("HMA rotation did not swap to newly discovered IP 203.0.113.82: %+v", pAfter)
	}

	// Manual HMA credential refresh at Hub -> updates metadata + bumps lease rev + syncs node
	respRef, rawRef := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/refresh", "", sessCookie, csrf, nil)
	if respRef.StatusCode != http.StatusOK {
		t.Fatalf("HMA manual refresh failed: %d %s", respRef.StatusCode, string(rawRef))
	}
	var refreshedAcc model.VPNAccount
	_ = json.Unmarshal(rawRef, &refreshedAcc)
	if refreshedAcc.Meta["refreshed_at"] == "" {
		t.Fatalf("expected refreshed_at metadata on refreshed HMA account, got %+v", refreshedAcc.Meta)
	}
}

func TestHubMultiProviderAndVPNRestoreE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const samplePriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const samplePub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

	ssAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"type":"generic","countryCode":"JP","country":"Japan","location":"Tokyo","connectionName":"jp-tok.prod.surfshark.com","pubKey":"` + samplePub + `"}
		]`))
	}))
	defer ssAPI.Close()

	hubDir := t.TempDir()
	expCatHub := expressvpn.NewCatalog()
	zoogCatHub := zoogvpn.NewCatalog()
	ssCatHub := surfshark.NewCatalog(filepath.Join(hubDir, "surfshark.json"), ssAPI.Client())
	ssCatHub.SetClustersURL(ssAPI.URL)

	hubSvc, err := hub.NewService(hub.Config{
		DataDir:          hubDir,
		MasterKeyPath:    filepath.Join(hubDir, "master.key"),
		AdminUser:        "admin",
		AdminPass:        "testpass123",
		ExpressCatalog:   expCatHub,
		ZoogCatalog:      zoogCatHub,
		SurfsharkCatalog: ssCatHub,
	})
	if err != nil {
		t.Fatalf("hub NewService: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	respLogin, rawLogin := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "testpass123",
	})
	if respLogin.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", respLogin.StatusCode, string(rawLogin))
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rawLogin, &loginBody)
	csrf := loginBody.CSRFToken
	var sessCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}

	makeVPNAgent := func(dataDir string) (*agent.VPNService, *fakeSingBoxRunner) {
		runner := &fakeSingBoxRunner{
			serverToExitIP: map[string]string{
				"198.51.100.21": "203.0.113.21",
				"198.51.100.22": "203.0.113.22",
				"198.51.100.23": "203.0.113.23",
			},
		}
		expCat := expressvpn.NewCatalog()
		expCat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
			return []string{"198.51.100.21"}, nil
		})
		zoogCat := zoogvpn.NewCatalog()
		zoogCat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
			return []string{"198.51.100.22"}, nil
		})
		ssCat := surfshark.NewCatalog(filepath.Join(dataDir, "surfshark.json"), ssAPI.Client())
		ssCat.SetClustersURL(ssAPI.URL)
		ssCat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
			return []string{"198.51.100.23"}, nil
		})

		prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
		prober.Connectivity = "http://connectivity.example.com/generate_204"
		prober.FallbackEchos = []string{"http://ipify.example.com/json"}

		svc, err := agent.NewVPNService(ctx, agent.VPNConfig{
			DataDir:          dataDir,
			ListenHost:       "127.0.0.1",
			PortStart:        61700,
			MaxProxies:       10,
			ProcessRunner:    runner,
			Prober:           prober,
			ExpressCatalog:   expCat,
			ZoogCatalog:      zoogCat,
			SurfsharkCatalog: ssCat,
			StartQueue:       vpnbackend.NewStartQueue(4, 1*time.Millisecond, 2*time.Millisecond),
			HealthInterval:   500 * time.Millisecond,
			StartupTimeout:   5 * time.Second,
			SkipVersionCheck: true,
		})
		if err != nil {
			t.Fatalf("NewVPNService: %v", err)
		}
		return svc, runner
	}

	vpnDir1 := t.TempDir()
	vpnSvc1, _ := makeVPNAgent(vpnDir1)
	closed1 := false
	defer func() {
		if !closed1 {
			vpnSvc1.Close()
		}
	}()
	if err := vpnSvc1.Start(ctx); err != nil {
		t.Fatalf("vpnSvc1 Start: %v", err)
	}

	respTok, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "multi-vpn-01", "node_kind": "vpn", "port_start": 61700, "max_proxies": 10,
	})
	if respTok.StatusCode != http.StatusCreated {
		t.Fatalf("enroll-token failed: %d %s", respTok.StatusCode, string(rawTok))
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawTok, &tok)
	enr, err := vpnSvc1.Enroll(ctx, ts.URL, tok.Token)
	if err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
		if vpnSvc1.Status(ctx).HubConnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	// Create ExpressVPN, ZoogVPN, and Surfshark accounts + leases + 1 proxy each
	cases := []struct {
		port    int
		wantIP  string
		accReq  hub.CreateVPNAccountRequest
	}{
		{
			port:   61700,
			wantIP: "203.0.113.21",
			accReq: hub.CreateVPNAccountRequest{
				Name: "exp-1", Provider: model.VPNProviderExpressVPN,
				Username: "abcdefgh1234567890abcdef", Password: "exp-manual-password",
			},
		},
		{
			port:   61701,
			wantIP: "203.0.113.22",
			accReq: hub.CreateVPNAccountRequest{
				Name: "zoog-1", Provider: model.VPNProviderZoogVPN,
				Username: "zoog@example.com", Password: "zoog-password",
			},
		},
		{
			port:   61702,
			wantIP: "203.0.113.23",
			accReq: hub.CreateVPNAccountRequest{
				Name: "ss-1", Provider: model.VPNProviderSurfshark,
				SurfsharkCredential: samplePriv, SurfsharkAddress: "10.64.1.2/16",
			},
		},
	}

	for _, tc := range cases {
		respA, rawA := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, tc.accReq)
		if respA.StatusCode != http.StatusCreated {
			t.Fatalf("create %s account failed: %d %s", tc.accReq.Provider, respA.StatusCode, string(rawA))
		}
		var acc model.VPNAccount
		_ = json.Unmarshal(rawA, &acc)

		respL, rawL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/leases", "", sessCookie, csrf, map[string]any{
			"node_id": enr.NodeID, "seat_budget": 2,
		})
		if respL.StatusCode != http.StatusCreated {
			t.Fatalf("lease %s failed: %d %s", tc.accReq.Provider, respL.StatusCode, string(rawL))
		}
		var lease model.VPNAccountLease
		_ = json.Unmarshal(rawL, &lease)

		_, rawLocs := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/locations", "", sessCookie, "", nil)
		var locs []model.VPNLocation
		_ = json.Unmarshal(rawLocs, &locs)
		if len(locs) == 0 {
			t.Fatalf("expected locations for %s", tc.accReq.Provider)
		}

		respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
			Port:        tc.port,
			Protocol:    model.ProtoMixed,
			Username:    "u" + strconv.Itoa(tc.port),
			Password:    "PassA" + strconv.Itoa(tc.port),
			LeaseID:     lease.ID,
			LocationKey: locs[0].Key,
		})
		if respCr.StatusCode != http.StatusCreated {
			t.Fatalf("create %s proxy failed: %d %s", tc.accReq.Provider, respCr.StatusCode, string(rawCr))
		}
	}

	// Wait until all 3 providers reach online with expected exit IPs
	beforeOnline := false
	for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		okCnt := 0
		for _, p := range list {
			if p.VPNState == model.VPNStateOnline && strings.HasPrefix(p.ExitIP, "203.0.113.2") {
				okCnt++
			}
		}
		if okCnt == 3 {
			beforeOnline = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !beforeOnline {
		t.Fatalf("expected all 3 providers (expressvpn/zoogvpn/surfshark) to reach online before restore: %+v", vpnSvc1.CollectVPNStats(true))
	}
	_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
	var beforeRestore []model.HubMirrorProxy
	_ = json.Unmarshal(prRaw, &beforeRestore)
	if len(beforeRestore) != 3 {
		t.Fatalf("expected 3 online proxies before restore, got %d", len(beforeRestore))
	}

	// Simulate VPS loss: stop vpnSvc1, issue a single-use Restore Token, and restore onto a brand-new vpnSvc2!
	vpnSvc1.Close()
	closed1 = true

	respRT, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/restore-token", "", sessCookie, csrf, nil)
	if respRT.StatusCode != http.StatusCreated {
		t.Fatalf("restore-token failed: %d %s", respRT.StatusCode, string(rawRT))
	}
	var rtResp struct {
		RestoreToken string `json:"restore_token"`
		Command      string `json:"command"`
	}
	_ = json.Unmarshal(rawRT, &rtResp)
	if !strings.Contains(rtResp.Command, "VPN_ONLY=1") {
		t.Fatalf("expected VPN_ONLY=1 in VPN restore command, got: %s", rtResp.Command)
	}

	vpnSvc2, _ := makeVPNAgent(t.TempDir())
	defer vpnSvc2.Close()
	if err := vpnSvc2.Start(ctx); err != nil {
		t.Fatalf("vpnSvc2 Start: %v", err)
	}
	restored, err := vpnSvc2.RestoreFromHub(ctx, ts.URL, enr.NodeID, rtResp.RestoreToken)
	if err != nil {
		t.Fatalf("vpnSvc2 RestoreFromHub failed: %v", err)
	}
	if len(restored.Proxies) != 3 {
		t.Fatalf("expected 3 restored VPN proxies, got %d", len(restored.Proxies))
	}

	// Wait until Hub pushes leases to vpnSvc2 and all 3 restored tunnels come back online!
	allOnline := false
	for dl := time.Now().Add(8 * time.Second); time.Now().Before(dl); {
		stats := vpnSvc2.CollectVPNStats(true)
		okCnt := 0
		for _, st := range stats {
			if st.VPNState == model.VPNStateOnline && strings.HasPrefix(st.ExitIP, "203.0.113.2") {
				okCnt++
			}
		}
		if okCnt == 3 {
			allOnline = true
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !allOnline {
		t.Fatalf("restored VPN node did not bring all 3 proxies back online: %+v", vpnSvc2.CollectVPNStats(true))
	}
}

func TestHubVPNPortGeoSwitchAndRotateStrategiesE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	const samplePriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const samplePub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

	ssAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"type":"generic","countryCode":"US","country":"United States","location":"New York","connectionName":"us-nyc.prod.surfshark.com","pubKey":"` + samplePub + `"},
			{"type":"generic","countryCode":"US","country":"United States","location":"Miami","connectionName":"us-mia.prod.surfshark.com","pubKey":"` + samplePub + `"},
			{"type":"generic","countryCode":"JP","country":"Japan","location":"Tokyo","connectionName":"jp-tok.prod.surfshark.com","pubKey":"` + samplePub + `"}
		]`))
	}))
	defer ssAPI.Close()

	hubDir := t.TempDir()
	ssCatHub := surfshark.NewCatalog(filepath.Join(hubDir, "surfshark.json"), ssAPI.Client())
	ssCatHub.SetClustersURL(ssAPI.URL)

	hubSvc, err := hub.NewService(hub.Config{
		DataDir:          hubDir,
		MasterKeyPath:    filepath.Join(hubDir, "master.key"),
		AdminUser:        "admin",
		AdminPass:        "testpass123",
		SurfsharkCatalog: ssCatHub,
	})
	if err != nil {
		t.Fatalf("hub NewService: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	respLogin, rawLogin := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "testpass123",
	})
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rawLogin, &loginBody)
	csrf := loginBody.CSRFToken
	var sessCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}

	vpnDir := t.TempDir()
	runner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{
			"198.51.100.31": "203.0.113.31", // us-nyc
			"198.51.100.32": "203.0.113.32", // us-mia
			"198.51.100.33": "203.0.113.33", // jp-tok
		},
	}
	ssCatNode := surfshark.NewCatalog(filepath.Join(vpnDir, "surfshark.json"), ssAPI.Client())
	ssCatNode.SetClustersURL(ssAPI.URL)
	ssCatNode.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
		switch host {
		case "us-nyc.prod.surfshark.com":
			return []string{"198.51.100.31"}, nil
		case "us-mia.prod.surfshark.com":
			return []string{"198.51.100.32"}, nil
		case "jp-tok.prod.surfshark.com":
			return []string{"198.51.100.33"}, nil
		default:
			return nil, fmt.Errorf("unknown host %s", host)
		}
	})
	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	vpnSvc, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:           vpnDir,
		ListenHost:        "127.0.0.1",
		PortStart:         61800,
		MaxProxies:        10,
		GraceDrainSec:     1,
		ProcessRunner:     runner,
		Prober:            prober,
		SurfsharkCatalog:  ssCatNode,
		StartQueue:        vpnbackend.NewStartQueue(4, 1*time.Millisecond, 2*time.Millisecond),
		HealthInterval:    500 * time.Millisecond,
		IdleCheckInterval: 80 * time.Millisecond,
		IdleMinuteUnit:    300 * time.Millisecond,
		StartupTimeout:    5 * time.Second,
		MemAvailFn:        func() int64 { return 512 },
		SkipVersionCheck:  true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnSvc.Close()
	if err := vpnSvc.Start(ctx); err != nil {
		t.Fatalf("vpnSvc Start: %v", err)
	}

	_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "geo-vpn-01", "node_kind": "vpn", "port_start": 61800, "max_proxies": 10,
	})
	var tok struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawTok, &tok)
	enr, err := vpnSvc.Enroll(ctx, ts.URL, tok.Token)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); {
		if vpnSvc.Status(ctx).HubConnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	_, rawAcc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, hub.CreateVPNAccountRequest{
		Name: "ss-geo", Provider: model.VPNProviderSurfshark, SurfsharkCredential: samplePriv,
	})
	var acc model.VPNAccount
	_ = json.Unmarshal(rawAcc, &acc)

	_, rawLease := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": enr.NodeID, "seat_budget": 3,
	})
	var lease model.VPNAccountLease
	_ = json.Unmarshal(rawLease, &lease)

	// 0. Verify out-of-the-box VPN node defaults enable 15-minute Idle Auto-Sleep (Wake-on-Demand)
	respDef0, rawDef0 := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/defaults", "", sessCookie, "", nil)
	if respDef0.StatusCode != http.StatusOK {
		t.Fatalf("GET defaults failed: %d %s", respDef0.StatusCode, string(rawDef0))
	}
	var def0 model.NodeDefaults
	_ = json.Unmarshal(rawDef0, &def0)
	if def0.DefaultIdleDisconnectMin != agent.DefaultVPNIdleDisconnectMin {
		t.Fatalf("expected default_idle_disconnect_min=%d out of the box, got %+v", agent.DefaultVPNIdleDisconnectMin, def0)
	}

	// 1. Create port 61800 on surfshark:us-nyc with same_country strategy
	rot15 := 15
	idleOff := 0
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:              61800,
		Protocol:          model.ProtoMixed,
		Username:          "geouser",
		Password:          "GeoPass1",
		LeaseID:           lease.ID,
		LocationKey:       "surfshark:us-nyc",
		AutoRotateMin:     &rot15,
		IdleDisconnectMin: &idleOff,
		VPNRotateScope:    model.VPNRotateSameCountry,
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	waitProxy := func(check func(p model.HubMirrorProxy) bool) model.HubMirrorProxy {
		var last model.HubMirrorProxy
		for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
			_, raw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
			var list []model.HubMirrorProxy
			_ = json.Unmarshal(raw, &list)
			if len(list) == 1 {
				last = list[0]
				if check(last) {
					return last
				}
			}
			time.Sleep(60 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for proxy condition, last=%+v", last)
		return last
	}

	p0 := waitProxy(func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.31"
	})
	if p0.VPNRotateScope != model.VPNRotateSameCountry || p0.AutoRotateMin != 15 {
		t.Fatalf("expected same_country + 15m persisted, got %+v", p0)
	}

	// 2. Rotate with same_country -> MUST move from us-nyc to us-mia (still US)!
	respR1, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61800},
	})
	if respR1.StatusCode != http.StatusAccepted {
		t.Fatalf("rotate same_country failed: %d", respR1.StatusCode)
	}
	p1 := waitProxy(func(p model.HubMirrorProxy) bool {
		return p.Generation >= 2 && p.VPNLocation == "surfshark:us-mia" && p.ExitIP == "203.0.113.32"
	})
	if p1.ExitCountry != "US" {
		t.Fatalf("expected US after same_country rotate, got %+v", p1)
	}

	// 3. Direct Geo switch via PATCH -> switch straight to surfshark:jp-tok + set pool [us-nyc, jp-tok] + auto_rotate_min=30!
	respPatch, rawPatch := doJSON(t, cli, http.MethodPatch, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/61800", "", sessCookie, csrf, map[string]any{
		"vpn_location":     "surfshark:jp-tok",
		"vpn_rotate_scope": model.VPNRotatePool,
		"vpn_rotate_pool":  []string{"surfshark:us-nyc", "surfshark:jp-tok"},
		"auto_rotate_min":  30,
	})
	if respPatch.StatusCode != http.StatusOK {
		t.Fatalf("PATCH geo switch failed: %d %s", respPatch.StatusCode, string(rawPatch))
	}
	p2 := waitProxy(func(p model.HubMirrorProxy) bool {
		return p.VPNLocation == "surfshark:jp-tok" && p.ExitIP == "203.0.113.33" && p.VPNRotateScope == model.VPNRotatePool
	})
	if p2.AutoRotateMin != 30 || len(p2.VPNRotatePool) != 2 {
		t.Fatalf("expected pool(2) + 30m after PATCH, got %+v", p2)
	}

	// 4. Rotate with pool [us-nyc, jp-tok] from jp-tok -> MUST move to us-nyc!
	respR2, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61800},
	})
	if respR2.StatusCode != http.StatusAccepted {
		t.Fatalf("rotate pool failed: %d", respR2.StatusCode)
	}
	_ = waitProxy(func(p model.HubMirrorProxy) bool {
		return p.VPNLocation == "surfshark:us-nyc" && p.ExitIP == "203.0.113.31" && p.Generation > p2.Generation
	})

	// 5. Node Defaults + Idle Auto-Sleep (freeing sing-box process) + Seamless Wake-on-Demand!
	respDef, rawDef := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/defaults", "", sessCookie, csrf, model.NodeDefaults{
		DefaultAutoRotateMin:     20,
		DefaultVPNRotateScope:    model.VPNRotateAnyGeo,
		DefaultIdleDisconnectMin: 1, // 1 * 300ms = 300ms in test
		ApplyToExisting:          true,
	})
	if respDef.StatusCode != http.StatusOK {
		t.Fatalf("PUT defaults failed: %d %s", respDef.StatusCode, string(rawDef))
	}

	// Wait until idle scheduler puts port 61800 to sleep and frees the sing-box process!
	waitProxy(func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateSleeping
	})
	// Wait briefly for any draining blue slot to finish stopping
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); {
		a, _, _ := runner.Stats()
		if a == 0 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if active, _, _ := runner.Stats(); active != 0 {
		t.Fatalf("expected 0 active sing-box processes while port is sleeping, got %d", active)
	}

	// Send a real HTTP proxy request to sleeping port 61800 -> Wake-on-Demand MUST wake sing-box & serve it seamlessly!
	proxyConn, err := net.DialTimeout("tcp4", "127.0.0.1:61800", 3*time.Second)
	if err != nil {
		t.Fatalf("dial sleeping port 61800: %v", err)
	}
	authB64 := base64.StdEncoding.EncodeToString([]byte("geouser:GeoPass1"))
	_, _ = fmt.Fprintf(proxyConn, "GET http://wake.example.com/ok HTTP/1.1\r\nHost: wake.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", authB64)
	_ = proxyConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	wakeResp, _ := io.ReadAll(proxyConn)
	_ = proxyConn.Close()
	if !strings.Contains(string(wakeResp), "203.0.113.31") {
		t.Fatalf("Wake-on-Demand did not serve expected exit IP 203.0.113.31, got: %s", string(wakeResp))
	}
}

func TestHubWARPAndMicroWARPE2E(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock Cloudflare WARP registration API (returns distinct client_id on initial reg vs refresh)
	var warpRegCalls atomic.Int32
	warpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/reg" {
			n := warpRegCalls.Add(1)
			clientID := base64.StdEncoding.EncodeToString([]byte{1, 2, byte(n)})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    fmt.Sprintf("dev-%d", n),
				"token": fmt.Sprintf("tok-%d", n),
				"account": map[string]any{
					"id":           fmt.Sprintf("acc-%d", n),
					"account_type": "free",
				},
				"config": map[string]any{
					"client_id": clientID,
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.2",
							"v6": "2606:4700:110:8a36:df92:102a:9602:fa18",
						},
					},
					"peers": []map[string]any{
						{
							"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint":   map[string]any{"v4": "162.159.192.1:2408"},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer warpMock.Close()

	// 2. Start a real in-process loopback SOCKS5 server simulating ccbkkb/MicroWARP sidecar (no-auth, exit IP 104.28.200.77)
	mwLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock microwarp: %v", err)
	}
	defer mwLn.Close()
	go func() {
		for {
			c, err := mwLn.Accept()
			if err != nil {
				return
			}
			go serveFakeSingBoxSOCKS5(c, "", "", "104.28.200.77")
		}
	}()

	// 3. Boot Hub + VPN Agent
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminWARP123!",
		WARPAPIBase:   warpMock.URL,
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminWARP123!",
	})
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "vps-warp-01", "node_kind": "vpn", "port_start": 61900, "max_proxies": 10,
	})
	var tokResp struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawTok, &tokResp)

	runner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{},
	}
	var warpNativeStarts atomic.Int32
	warpNativeStarter := func(_ context.Context, cfg warp.NativeTunnelConfig) (vpnbackend.TunnelProcess, *proxyengine.UpstreamTarget, error) {
		if cfg.Secret == nil || len(cfg.Secret.Reserved) != 3 {
			return nil, nil, fmt.Errorf("invalid warp secret passed to native starter")
		}
		if cfg.SSRF == nil {
			return nil, nil, fmt.Errorf("missing SSRFGuard on native warp starter")
		}
		warpNativeStarts.Add(1)
		doneCh := make(chan error, 1)
		var stopOnce sync.Once
		proc := &fakeDirectProc{done: doneCh, stopOnce: &stopOnce}
		up := &proxyengine.UpstreamTarget{
			DialContext: func(_ context.Context, host string, _ int) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					req, rerr := http.ReadRequest(bufio.NewReader(c2))
					if rerr != nil {
						return
					}
					_ = req.Body.Close()
					if strings.Contains(req.URL.Path, "generate_204") {
						_, _ = io.WriteString(c2, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
						return
					}
					body := fmt.Sprintf(`{"ip":"104.28.100.11","country_iso":"CF","host":%q}`, host)
					_, _ = fmt.Fprintf(c2, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				}()
				return c1, nil
			},
		}
		return proc, up, nil
	}
	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	vpnDir := t.TempDir()
	vpnAgent, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:           vpnDir,
		ListenHost:        "127.0.0.1",
		PortStart:         61900,
		MaxProxies:        10,
		GraceDrainSec:     1,
		ProcessRunner:     runner,
		WARPNativeStarter: warpNativeStarter,
		Prober:            prober,
		StartQueue:        vpnbackend.NewStartQueue(4, 0, 0),
		HealthInterval:    5 * time.Second,
		StartupTimeout:    5 * time.Second,
		MemAvailFn:        func() int64 { return 512 },
		SkipVersionCheck:  true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnAgent.Close()
	if err := vpnAgent.Start(ctx); err != nil {
		t.Fatalf("start vpn: %v", err)
	}
	enr, err := vpnAgent.Enroll(ctx, ts.URL, tokResp.Token)
	if err != nil {
		t.Fatalf("enroll vpn: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl) && !hubSvc.Broker().IsOnline(enr.NodeID); {
		time.Sleep(40 * time.Millisecond)
	}

	// 4. Create 1-click Cloudflare WARP account (Free) with custom endpoint 162.159.192.1:2408
	respWarp, rawWarp := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":           "cf-warp-1",
		"provider":       "warp",
		"max_concurrent": 5,
		"warp_endpoint":  "162.159.192.1:2408",
	})
	if respWarp.StatusCode != http.StatusCreated {
		t.Fatalf("create warp account failed: %d %s", respWarp.StatusCode, string(rawWarp))
	}
	var warpAcc model.VPNAccount
	_ = json.Unmarshal(rawWarp, &warpAcc)
	if warpAcc.Meta["client_id"] == "" || warpAcc.Meta["account_type"] != "free" {
		t.Fatalf("unexpected warp meta: %+v", warpAcc.Meta)
	}

	// Assign WARP lease & create port 61900
	respWL, rawWL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+warpAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": enr.NodeID, "seat_budget": 2,
	})
	if respWL.StatusCode != http.StatusCreated {
		t.Fatalf("lease warp failed: %d %s", respWL.StatusCode, string(rawWL))
	}
	var warpLease model.VPNAccountLease
	_ = json.Unmarshal(rawWL, &warpLease)

	respWCr, rawWCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:     61900,
		Protocol: model.ProtoMixed,
		Username: "warpuser",
		Password: "WarpPass1",
		LeaseID:  warpLease.ID,
		ServerIP: "162.159.192.1:2408", // also exercises validateServerIPForLease for warp!
	})
	if respWCr.StatusCode != http.StatusCreated {
		t.Fatalf("create warp proxy failed: %d %s", respWCr.StatusCode, string(rawWCr))
	}

	// Wait for WARP port 61900 online
	var warpProxy model.HubMirrorProxy
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		for _, p := range list {
			if p.Port == 61900 && p.VPNState == model.VPNStateOnline && p.ExitIP == "104.28.100.11" {
				warpProxy = p
			}
		}
		if warpProxy.Port == 61900 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if warpProxy.Port != 61900 || warpProxy.VPNProvider != model.VPNProviderWARP {
		t.Fatalf("WARP proxy did not reach online with exit IP 104.28.100.11: %+v", warpProxy)
	}

	// CRITICAL INVARIANT: Native Cloudflare WARP MUST run in-process with 0 sing-box child processes!
	if _, _, startedAfterWarp := runner.Stats(); startedAfterWarp != 0 {
		t.Fatalf("expected 0 sing-box processes spawned for native warp, got %d", startedAfterWarp)
	}
	if warpNativeStarts.Load() == 0 {
		t.Fatalf("expected in-process WARP native starter to be invoked")
	}

	// Verify real HTTP proxy client traffic tunnels through port 61900 -> ChainDialer -> in-process WARP DialContext!
	wConn, err := net.DialTimeout("tcp4", "127.0.0.1:61900", 3*time.Second)
	if err != nil {
		t.Fatalf("dial native warp proxy port 61900: %v", err)
	}
	wAuth := base64.StdEncoding.EncodeToString([]byte("warpuser:WarpPass1"))
	_, _ = fmt.Fprintf(wConn, "GET http://warp-native.example.com/ok HTTP/1.1\r\nHost: warp-native.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", wAuth)
	_ = wConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	wResp, _ := io.ReadAll(wConn)
	_ = wConn.Close()
	if !strings.Contains(string(wResp), "104.28.100.11") || !strings.Contains(string(wResp), `"host":"warp-native.example.com"`) {
		t.Fatalf("expected tunneled native WARP response with exit IP 104.28.100.11, got: %s", string(wResp))
	}

	// Verify 1-click WARP identity refresh updates client_id!
	oldClientID := warpAcc.Meta["client_id"]
	respRef, rawRef := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+warpAcc.ID+"/refresh", "", sessCookie, csrf, nil)
	if respRef.StatusCode != http.StatusOK {
		t.Fatalf("refresh warp credentials failed: %d %s", respRef.StatusCode, string(rawRef))
	}
	var refreshedAcc model.VPNAccount
	_ = json.Unmarshal(rawRef, &refreshedAcc)
	if refreshedAcc.Meta["client_id"] == "" || refreshedAcc.Meta["client_id"] == oldClientID {
		t.Fatalf("expected refreshed WARP client_id to change (old=%s, new=%s)", oldClientID, refreshedAcc.Meta["client_id"])
	}

	// 5. MicroWARP Sidecar validation: reject non-loopback address (SSRF guard)
	respBadMW, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":                 "bad-mw",
		"provider":             "microwarp",
		"microwarp_socks_addr": "8.8.8.8:1080",
	})
	if respBadMW.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting non-loopback microwarp_socks_addr, got %d", respBadMW.StatusCode)
	}

	// Create valid MicroWARP Sidecar account pointing to our local loopback mock SOCKS5
	respMW, rawMW := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":                 "mw-local-1",
		"provider":             "microwarp",
		"max_concurrent":       50,
		"microwarp_socks_addr": mwLn.Addr().String(),
		"microwarp_protocol":   "masque",
	})
	if respMW.StatusCode != http.StatusCreated {
		t.Fatalf("create microwarp account failed: %d %s", respMW.StatusCode, string(rawMW))
	}
	var mwAcc model.VPNAccount
	_ = json.Unmarshal(rawMW, &mwAcc)

	respMWL, rawMWL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+mwAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": enr.NodeID, "seat_budget": 10,
	})
	if respMWL.StatusCode != http.StatusCreated {
		t.Fatalf("lease microwarp failed: %d %s", respMWL.StatusCode, string(rawMWL))
	}
	var mwLease model.VPNAccountLease
	_ = json.Unmarshal(rawMWL, &mwLease)

	// Record sing-box process starts BEFORE creating MicroWARP port 61901!
	_, _, startedBeforeMW := runner.Stats()

	respMWCr, rawMWCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:     61901,
		Protocol: model.ProtoMixed,
		Username: "mwuser",
		Password: "MwPass123",
		LeaseID:  mwLease.ID,
	})
	if respMWCr.StatusCode != http.StatusCreated {
		t.Fatalf("create microwarp proxy failed: %d %s", respMWCr.StatusCode, string(rawMWCr))
	}

	// Wait for MicroWARP port 61901 online with exit IP 104.28.200.77
	var mwProxy model.HubMirrorProxy
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		for _, p := range list {
			if p.Port == 61901 && p.VPNState == model.VPNStateOnline && p.ExitIP == "104.28.200.77" {
				mwProxy = p
			}
		}
		if mwProxy.Port == 61901 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if mwProxy.Port != 61901 || mwProxy.VPNProvider != model.VPNProviderMicroWARP {
		t.Fatalf("MicroWARP proxy did not reach online with exit IP 104.28.200.77: %+v", mwProxy)
	}

	// CRITICAL INVARIANT: MicroWARP MUST spawn 0 sing-box processes!
	_, _, startedAfterMW := runner.Stats()
	if startedAfterMW != startedBeforeMW {
		t.Fatalf("expected 0 sing-box processes spawned for microwarp, got +%d", startedAfterMW-startedBeforeMW)
	}

	// Verify real HTTP proxy client traffic tunnels through port 61901 -> ChainDialer -> local MicroWARP SOCKS5 (ATYP=0x03)!
	mwConn, err := net.DialTimeout("tcp4", "127.0.0.1:61901", 3*time.Second)
	if err != nil {
		t.Fatalf("dial microwarp proxy port 61901: %v", err)
	}
	mwAuth := base64.StdEncoding.EncodeToString([]byte("mwuser:MwPass123"))
	_, _ = fmt.Fprintf(mwConn, "GET http://microwarp-check.example.com/ok HTTP/1.1\r\nHost: microwarp-check.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", mwAuth)
	_ = mwConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	mwResp, _ := io.ReadAll(mwConn)
	_ = mwConn.Close()
	if !strings.Contains(string(mwResp), "104.28.200.77") || !strings.Contains(string(mwResp), `"host":"microwarp-check.example.com"`) {
		t.Fatalf("expected tunneled MicroWARP response with exit IP 104.28.200.77 and ATYP=0x03 host, got: %s", string(mwResp))
	}
}

type fakeDirectProc struct {
	done     chan error
	stopOnce *sync.Once
}

func (p *fakeDirectProc) PID() int           { return 0 }
func (p *fakeDirectProc) Wait() <-chan error { return p.done }
func (p *fakeDirectProc) Logs() []string     { return nil }
func (p *fakeDirectProc) Stop() error {
	p.stopOnce.Do(func() { close(p.done) })
	return nil
}

// TestHubAutoWARPNoLeaseE2E verifies 1-click Auto Cloudflare WARP Free (Plan 007):
//   - Zero Hub VPN accounts and zero Hub leases required.
//   - Bulk creating 2 ports allocates 2 independent per-port node-owned leases ("auto-warp:<port>")
//     with distinct Cloudflare WARP device_id/client_id credentials and 0 sing-box child processes.
//   - Hub lease sync (empty snapshot) preserves node-owned auto-warp leases.
//   - Deleting one port cleans up its local auto-warp lease without affecting the sibling port.
func TestHubAutoWARPNoLeaseE2E(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock Cloudflare WARP registration API (each device registration gets a distinct client_id)
	var warpRegCalls atomic.Int32
	warpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/reg" {
			n := warpRegCalls.Add(1)
			clientID := base64.StdEncoding.EncodeToString([]byte{9, 8, byte(n)})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":    fmt.Sprintf("auto-dev-%d", n),
				"token": fmt.Sprintf("auto-tok-%d", n),
				"account": map[string]any{
					"id":           fmt.Sprintf("auto-acc-%d", n),
					"account_type": "free",
				},
				"config": map[string]any{
					"client_id": clientID,
					"interface": map[string]any{
						"addresses": map[string]any{
							"v4": "172.16.0.2",
						},
					},
					"peers": []map[string]any{
						{
							"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
							"endpoint":   map[string]any{"v4": "162.159.192.1:2408"},
						},
					},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer warpMock.Close()

	// 2. Boot Hub + VPN Agent (NO VPN accounts, NO Hub leases!)
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminAutoWARP123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminAutoWARP123!",
	})
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "vps-autowarp-01", "node_kind": "vpn", "port_start": 61920, "max_proxies": 10,
	})
	var tokResp struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawTok, &tokResp)

	runner := &fakeSingBoxRunner{serverToExitIP: map[string]string{}}
	var (
		seenMu        sync.Mutex
		seenClientIDs = make(map[string]bool)
		exitCounter   atomic.Int32
	)
	warpStarter := func(_ context.Context, cfg warp.NativeTunnelConfig) (vpnbackend.TunnelProcess, *proxyengine.UpstreamTarget, error) {
		if cfg.Secret == nil || cfg.Secret.ClientID == "" || len(cfg.Secret.Reserved) != 3 {
			return nil, nil, fmt.Errorf("missing auto-registered WARP secret")
		}
		seenMu.Lock()
		seenClientIDs[cfg.Secret.ClientID] = true
		seenMu.Unlock()

		n := exitCounter.Add(1)
		exitIP := fmt.Sprintf("104.28.150.%d", 19+n)
		doneCh := make(chan error, 1)
		var stopOnce sync.Once
		proc := &fakeDirectProc{done: doneCh, stopOnce: &stopOnce}
		up := &proxyengine.UpstreamTarget{
			DialContext: func(_ context.Context, host string, _ int) (net.Conn, error) {
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					req, rerr := http.ReadRequest(bufio.NewReader(c2))
					if rerr != nil {
						return
					}
					_ = req.Body.Close()
					if strings.Contains(req.URL.Path, "generate_204") {
						_, _ = io.WriteString(c2, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
						return
					}
					body := fmt.Sprintf(`{"ip":%q,"country_iso":"CF","host":%q,"cid":%q}`, exitIP, host, cfg.Secret.ClientID)
					_, _ = fmt.Fprintf(c2, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
				}()
				return c1, nil
			},
		}
		return proc, up, nil
	}

	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	vpnDir := t.TempDir()
	vpnAgent, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:           vpnDir,
		ListenHost:        "127.0.0.1",
		PortStart:         61920,
		MaxProxies:        10,
		GraceDrainSec:     1,
		ProcessRunner:     runner,
		WARPNativeStarter: warpStarter,
		WARPAPIBase:       warpMock.URL,
		WARPRegInterval:   -1, // disable pacing sleep in test
		Prober:            prober,
		StartQueue:        vpnbackend.NewStartQueue(4, 0, 0),
		HealthInterval:    5 * time.Second,
		StartupTimeout:    5 * time.Second,
		MemAvailFn:        func() int64 { return 512 },
		SkipVersionCheck:  true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnAgent.Close()
	if err := vpnAgent.Start(ctx); err != nil {
		t.Fatalf("start vpn: %v", err)
	}
	enr, err := vpnAgent.Enroll(ctx, ts.URL, tokResp.Token)
	if err != nil {
		t.Fatalf("enroll vpn: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl) && !hubSvc.Broker().IsOnline(enr.NodeID); {
		time.Sleep(40 * time.Millisecond)
	}

	// 3. Create 2 Auto-WARP proxies directly with ZERO Hub VPN accounts / leases!
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		AutoWARP: true,
		Count:    2,
		Protocol: model.ProtoMixed,
		Username: "aw",
		Password: "AwPass123",
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create auto-warp proxies failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	// 4. Wait for BOTH ports 61920 and 61921 to auto-register and come online
	var found map[int]model.HubMirrorProxy
	for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		found = make(map[int]model.HubMirrorProxy)
		for _, p := range list {
			if p.VPNState == model.VPNStateOnline && strings.HasPrefix(p.ExitIP, "104.28.150.") {
				found[p.Port] = p
			}
		}
		if len(found) == 2 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if len(found) != 2 {
		t.Fatalf("expected both auto-warp ports (61920, 61921) online, got: %+v", found)
	}
	if found[61920].VPNLeaseID != "auto-warp:61920" || found[61921].VPNLeaseID != "auto-warp:61921" {
		t.Fatalf("unexpected auto-warp lease IDs: %s, %s", found[61920].VPNLeaseID, found[61921].VPNLeaseID)
	}

	// Verify 2 distinct WARP devices were registered (1 independent device per port) & 0 sing-box processes spawned!
	if warpRegCalls.Load() != 2 {
		t.Fatalf("expected 2 independent WARP registrations (1 per port), got %d", warpRegCalls.Load())
	}
	seenMu.Lock()
	distinctCIDs := len(seenClientIDs)
	seenMu.Unlock()
	if distinctCIDs != 2 {
		t.Fatalf("expected 2 distinct WARP client_ids across 2 ports, got %d", distinctCIDs)
	}
	if _, _, sbStarts := runner.Stats(); sbStarts != 0 {
		t.Fatalf("expected 0 sing-box processes for auto-warp, got %d", sbStarts)
	}

	// 5. Verify Hub lease sync with empty Hub leases NEVER revokes node-owned auto-warp ports!
	if err := vpnAgent.SyncHubLeases(ctx, nil); err != nil {
		t.Fatalf("SyncHubLeases(nil): %v", err)
	}

	// Verify real HTTP traffic still flows through port 61921 after empty Hub lease sync!
	c, err := net.DialTimeout("tcp4", "127.0.0.1:61921", 3*time.Second)
	if err != nil {
		t.Fatalf("dial auto-warp port 61921: %v", err)
	}
	authHdr := base64.StdEncoding.EncodeToString([]byte("aw61921:AwPass123"))
	_, _ = fmt.Fprintf(c, "GET http://autowarp-check.example.com/ok HTTP/1.1\r\nHost: autowarp-check.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", authHdr)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBytes, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.Contains(string(respBytes), "104.28.150.") || !strings.Contains(string(respBytes), `"host":"autowarp-check.example.com"`) {
		t.Fatalf("expected tunneled auto-warp response on port 61921, got: %s", string(respBytes))
	}

	// 6. Delete port 61920 -> verify auto-warp:61920 local lease is cleaned up while auto-warp:61921 remains!
	respDel, rawDel := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": []int{61920},
		"force": true,
	})
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("delete auto-warp port 61920 failed: %d %s", respDel.StatusCode, string(rawDel))
	}
	var leasesAfter []model.VPNAccountLease
	if _, err := hubSvc.CallNodeJSON(ctx, enr.NodeID, http.MethodGet, "/agent/v1/vpn/leases", nil, &leasesAfter); err != nil {
		t.Fatalf("GET /agent/v1/vpn/leases: %v", err)
	}
	has61920, has61921 := false, false
	for _, l := range leasesAfter {
		if l.ID == "auto-warp:61920" {
			has61920 = true
		}
		if l.ID == "auto-warp:61921" {
			has61921 = true
		}
	}
	if has61920 || !has61921 {
		t.Fatalf("expected auto-warp:61920 deleted and auto-warp:61921 retained, got leases=%+v", leasesAfter)
	}
}

// TestHubLocalMicroWARPNoLeaseE2E verifies per-node Local MicroWARP Sidecar (Plan 008):
//   - Zero Hub VPN accounts and zero Hub leases required.
//   - Rejects non-loopback microwarp_socks_addr (SSRF guard).
//   - Creates local node-owned lease "local-microwarp:<port>" with 0 sing-box child processes.
//   - Preserves lease across empty Hub lease sync and cleans up local lease on port delete.
func TestHubLocalMicroWARPNoLeaseE2E(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. In-process loopback SOCKS5 server simulating local ccbkkb/MicroWARP sidecar (exit IP 104.28.200.88)
	mwLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock local microwarp: %v", err)
	}
	defer mwLn.Close()
	go func() {
		for {
			c, err := mwLn.Accept()
			if err != nil {
				return
			}
			go serveFakeSingBoxSOCKS5(c, "", "", "104.28.200.88")
		}
	}()

	// 2. Boot Hub + VPN Agent (NO Hub VPN accounts, NO Hub leases!)
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminLocalMW123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminLocalMW123!",
	})
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "vps-localmw-01", "node_kind": "vpn", "port_start": 61930, "max_proxies": 10,
	})
	var tokResp struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawTok, &tokResp)

	runner := &fakeSingBoxRunner{serverToExitIP: map[string]string{}}
	prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
	prober.Connectivity = "http://connectivity.example.com/generate_204"
	prober.FallbackEchos = []string{"http://ipify.example.com/json"}

	vpnDir := t.TempDir()
	vpnAgent, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:          vpnDir,
		ListenHost:       "127.0.0.1",
		PortStart:        61930,
		MaxProxies:       10,
		GraceDrainSec:    1,
		ProcessRunner:    runner,
		Prober:           prober,
		StartQueue:       vpnbackend.NewStartQueue(4, 0, 0),
		HealthInterval:   5 * time.Second,
		StartupTimeout:   5 * time.Second,
		MemAvailFn:       func() int64 { return 512 },
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer vpnAgent.Close()
	if err := vpnAgent.Start(ctx); err != nil {
		t.Fatalf("start vpn: %v", err)
	}
	enr, err := vpnAgent.Enroll(ctx, ts.URL, tokResp.Token)
	if err != nil {
		t.Fatalf("enroll vpn: %v", err)
	}
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl) && !hubSvc.Broker().IsOnline(enr.NodeID); {
		time.Sleep(40 * time.Millisecond)
	}

	// 3. Reject non-loopback microwarp_socks_addr (SSRF guard)
	respBad, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		LocalMicroWARP:     true,
		MicroWARPSocksAddr: "8.8.8.8:1080",
	})
	if respBad.StatusCode < 400 {
		t.Fatalf("expected 4xx rejecting non-loopback local microwarp_socks_addr, got %d", respBad.StatusCode)
	}

	// 4. Create valid Local MicroWARP proxy directly on Node with 0 Hub accounts / 0 leases!
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		LocalMicroWARP:     true,
		MicroWARPSocksAddr: mwLn.Addr().String(),
		MicroWARPProtocol:  "masque",
		Count:              1,
		Protocol:           model.ProtoMixed,
		Username:           "lmw",
		Password:           "LmwPass1",
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create local microwarp proxy failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	var mwProxy model.HubMirrorProxy
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		for _, p := range list {
			if p.Port == 61930 && p.VPNState == model.VPNStateOnline && p.ExitIP == "104.28.200.88" {
				mwProxy = p
			}
		}
		if mwProxy.Port == 61930 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if mwProxy.Port != 61930 || mwProxy.VPNLeaseID != "local-microwarp:61930" || mwProxy.VPNProvider != model.VPNProviderMicroWARP {
		t.Fatalf("local microwarp proxy did not reach online cleanly: %+v", mwProxy)
	}

	// Verify 0 sing-box processes spawned!
	if _, _, sbStarts := runner.Stats(); sbStarts != 0 {
		t.Fatalf("expected 0 sing-box processes for local microwarp, got %d", sbStarts)
	}

	// Verify Hub empty lease sync NEVER revokes node-owned local-microwarp lease!
	if err := vpnAgent.SyncHubLeases(ctx, nil); err != nil {
		t.Fatalf("SyncHubLeases(nil): %v", err)
	}

	// Verify real HTTP traffic through port 61930 -> ChainDialer -> local MicroWARP (ATYP=0x03)!
	c, err := net.DialTimeout("tcp4", "127.0.0.1:61930", 3*time.Second)
	if err != nil {
		t.Fatalf("dial local microwarp port 61930: %v", err)
	}
	authHdr := base64.StdEncoding.EncodeToString([]byte("lmw:LmwPass1"))
	_, _ = fmt.Fprintf(c, "GET http://local-mw.example.com/ok HTTP/1.1\r\nHost: local-mw.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", authHdr)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBytes, _ := io.ReadAll(c)
	_ = c.Close()
	if !strings.Contains(string(respBytes), "104.28.200.88") || !strings.Contains(string(respBytes), `"host":"local-mw.example.com"`) {
		t.Fatalf("expected tunneled local microwarp response, got: %s", string(respBytes))
	}

	// Move the live public listener while retaining the verified upstream.
	moveResp, moveRaw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/61930/move-port",
		"", sessCookie, csrf, model.MoveProxyPortRequest{ProxyID: mwProxy.ProxyID, NewPort: 61931})
	if moveResp.StatusCode != http.StatusOK {
		t.Fatalf("move VPN proxy: %d %s", moveResp.StatusCode, moveRaw)
	}
	moved, err := vpnAgent.Repo().GetProxy(ctx, 61931)
	if err != nil || moved == nil || moved.ID != mwProxy.ProxyID || moved.VPNLeaseID != "local-microwarp:61931" {
		t.Fatalf("VPN move lost identity or lease: %v", err)
	}
	c, err = net.DialTimeout("tcp4", "127.0.0.1:61931", time.Second)
	if err != nil {
		t.Fatalf("dial moved VPN port: %v", err)
	}
	_, _ = fmt.Fprintf(c, "GET http://local-mw.example.com/moved HTTP/1.1\r\nHost: local-mw.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", authHdr)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	respBytes, _ = io.ReadAll(c)
	_ = c.Close()
	if !strings.Contains(string(respBytes), "104.28.200.88") {
		t.Fatalf("moved VPN lost live upstream: %s", respBytes)
	}

	if err := vpnAgent.SleepPort(ctx, 61931, "test"); err != nil {
		t.Fatal(err)
	}
	moveResp, moveRaw = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/61931/move-port",
		"", sessCookie, csrf, model.MoveProxyPortRequest{ProxyID: mwProxy.ProxyID, NewPort: 61932})
	if moveResp.StatusCode != http.StatusOK {
		t.Fatalf("move sleeping VPN proxy: %d %s", moveResp.StatusCode, moveRaw)
	}
	for _, st := range vpnAgent.CollectVPNStats(true) {
		if st.Port == 61932 && (st.ProxyID != mwProxy.ProxyID || st.VPNState != model.VPNStateSleeping) {
			t.Fatalf("move woke a sleeping VPN proxy: %#v", st)
		}
	}

	// 5. Delete the moved proxy and verify the rekeyed local lease is removed.
	respDel, rawDel := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": []int{61932},
		"force": true,
	})
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("delete local microwarp port 61932 failed: %d %s", respDel.StatusCode, string(rawDel))
	}
	var leasesAfter []model.VPNAccountLease
	if _, err := hubSvc.CallNodeJSON(ctx, enr.NodeID, http.MethodGet, "/agent/v1/vpn/leases", nil, &leasesAfter); err != nil {
		t.Fatalf("GET /agent/v1/vpn/leases: %v", err)
	}
	for _, l := range leasesAfter {
		if l.ID == "local-microwarp:61930" || l.ID == "local-microwarp:61931" || l.ID == "local-microwarp:61932" {
			t.Fatalf("expected local-microwarp:61930 lease to be cleaned up after delete")
		}
	}
}

func TestHubVPNLiveSourceSwitchAndTempForwardE2E(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// 1. Mock NordVPN API with 2 distinct locations (US New York & SG Singapore)
	nordPrivKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	srvPubUS := base64.StdEncoding.EncodeToString([]byte("11111111111111111111111111111111"))
	srvPubSG := base64.StdEncoding.EncodeToString([]byte("22222222222222222222222222222222"))

	nordMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/credentials":
			_, _ = fmt.Fprintf(w, `{"nordlynx_private_key":"%s"}`, nordPrivKey)
		case "/services":
			exp := time.Now().UTC().Add(365 * 24 * time.Hour).Format("2006-01-02 15:04:05")
			_, _ = fmt.Fprintf(w, `[{"expires_at":"%s","service":{"identifier":"vpn"}}]`, exp)
		case "/servers":
			_, _ = fmt.Fprintf(w, `[
				{"hostname":"us201.nordvpn.com","station":"198.51.100.201","load":10,"status":"online","groups":[{"id":11}],
				 "locations":[{"country":{"id":228,"code":"US","name":"United States","city":{"id":1,"name":"New York"}}}],
				 "technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":"%s"}]}]},
				{"hostname":"sg202.nordvpn.com","station":"198.51.100.202","load":12,"status":"online","groups":[{"id":11}],
				 "locations":[{"country":{"id":195,"code":"SG","name":"Singapore","city":{"id":2,"name":"Singapore"}}}],
				 "technologies":[{"identifier":"wireguard_udp","pivot":{"status":"online"},"metadata":[{"name":"public_key","value":"%s"}]}]}
			]`, srvPubUS, srvPubSG)
		default:
			http.NotFound(w, r)
		}
	}))
	defer nordMock.Close()

	// 2. Mock WARP registration API for 1-click Auto-WARP switch
	warpAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"sf-warp-dev",
			"token":"sf-warp-tok",
			"config":{
				"client_id":"AQID",
				"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"host":"162.159.192.1:2408"}}],
				"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}}
			}
		}`))
	}))
	defer warpAPI.Close()

	// 3. Start Central Hub
	hubDir := t.TempDir()
	hubNordCat := nordvpn.NewCatalog(filepath.Join(hubDir, "nord-cache.json"), nordMock.Client())
	hubNordCat.SetServersURL(nordMock.URL + "/servers")

	hubSvc, err := hub.NewService(hub.Config{
		DataDir:          hubDir,
		MasterKeyPath:    filepath.Join(hubDir, "master.key"),
		AdminUser:        "admin",
		AdminPass:        "AdminSF123!",
		QuickRotateCD:    5 * time.Second,
		VPNQuickRotateCD: 5 * time.Second,
		NordCatalog:      hubNordCat,
		NordCredURL:      nordMock.URL + "/credentials",
		NordSvcURL:       nordMock.URL + "/services",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	respLogin, rawLogin := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminSF123!",
	})
	if respLogin.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", respLogin.StatusCode, string(rawLogin))
	}
	var sessCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rawLogin, &loginBody)
	csrf := loginBody.CSRFToken

	// 4. Enroll 2 VPN Nodes: primary node (vps-vpn-sf) & restricted node (vps-vpn-restricted) for dual-node ACL test
	enrollVPN := func(name string, portStart int, fakeRunner *fakeSingBoxRunner, warpExitIP string) (*agent.VPNService, string) {
		_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
			"name": name, "node_kind": "vpn", "port_start": portStart, "max_proxies": 10,
		})
		var tokResp struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawTok, &tokResp)

		vpnDir := t.TempDir()
		nodeNordCat := nordvpn.NewCatalog(filepath.Join(vpnDir, "nord-cache.json"), nordMock.Client())
		nodeNordCat.SetServersURL(nordMock.URL + "/servers")

		prober := vpnbackend.NewProber(proxyengine.NewSSRFGuard(true))
		prober.Connectivity = "http://connectivity.example.com/generate_204"
		prober.FallbackEchos = []string{"http://ipify.example.com/json"}

		svc, err := agent.NewVPNService(ctx, agent.VPNConfig{
			DataDir:           vpnDir,
			ListenHost:        "127.0.0.1",
			IPv4Public:        "127.0.0.1",
			PortStart:         portStart,
			MaxProxies:        10,
			GraceDrainSec:     1,
			AllowInsecureHub:  true,
			ProcessRunner:     fakeRunner,
			WARPAPIBase:       warpAPI.URL,
			WARPRegInterval:   -1,
			WARPNativeStarter: func(ctx context.Context, cfg warp.NativeTunnelConfig) (vpnbackend.TunnelProcess, *proxyengine.UpstreamTarget, error) {
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					return nil, nil, err
				}
				proc := &fakeSingBoxProc{ln: ln, doneCh: make(chan error, 1)}
				go func() {
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						go serveFakeSingBoxSOCKS5(c, "", "", warpExitIP)
					}
				}()
				return proc, &proxyengine.UpstreamTarget{Addr: ln.Addr().String()}, nil
			},
			Prober:            prober,
			NordCatalog:       nodeNordCat,
			StartQueue:        vpnbackend.NewStartQueue(4, 0, 0),
			HealthInterval:    200 * time.Millisecond,
			IdleCheckInterval: 100 * time.Millisecond,
			StartupTimeout:    5 * time.Second,
			MemAvailFn:        func() int64 { return 512 },
			SkipVersionCheck:  true,
		})
		if err != nil {
			t.Fatalf("NewVPNService %s: %v", name, err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("start vpn %s: %v", name, err)
		}
		enr, err := svc.Enroll(ctx, ts.URL, tokResp.Token)
		if err != nil {
			t.Fatalf("enroll vpn %s: %v", name, err)
		}
		for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl) && !hubSvc.Broker().IsOnline(enr.NodeID); {
			time.Sleep(40 * time.Millisecond)
		}
		return svc, enr.NodeID
	}

	fakeRunner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{
			"198.51.100.201": "203.0.113.101", // NordVPN US
			"198.51.100.202": "203.0.113.102", // NordVPN SG
			"198.51.100.203": "203.0.113.103", // File WG
		},
	}
	vpnAgent, nodeID := enrollVPN("vps-vpn-sf", 61950, fakeRunner, "104.28.99.55")
	defer vpnAgent.Close()

	restrictedRunner := &fakeSingBoxRunner{
		serverToExitIP: map[string]string{"198.51.100.203": "203.0.113.204"},
	}
	restrictedAgent, restrictedNodeID := enrollVPN("vps-vpn-restricted", 61960, restrictedRunner, "104.28.99.66")
	defer restrictedAgent.Close()

	// 5. Add 2 VPN accounts at Hub: NordVPN + WireGuard File, and lease both to primary VPN Node
	respNord, rawNord := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name": "nord-sf", "provider": "nordvpn", "nord_credential": strings.Repeat("b2", 32), "max_concurrent": 4,
	})
	if respNord.StatusCode != http.StatusCreated {
		t.Fatalf("create nord account: %d %s", respNord.StatusCode, string(rawNord))
	}
	var nordAcc model.VPNAccount
	_ = json.Unmarshal(rawNord, &nordAcc)

	wgConf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.66.0.2/32
DNS = 1.1.1.1

[Peer]
PublicKey = %s
Endpoint = 198.51.100.203:51820
AllowedIPs = 0.0.0.0/0
`, nordPrivKey, srvPubUS)
	respFile, rawFile := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name": "wg-file-sf", "provider": "file", "config_content": wgConf, "country": "DE", "city": "Frankfurt", "max_concurrent": 4,
	})
	if respFile.StatusCode != http.StatusCreated {
		t.Fatalf("create file account: %d %s", respFile.StatusCode, string(rawFile))
	}
	var fileAcc model.VPNAccount
	_ = json.Unmarshal(rawFile, &fileAcc)

	_, rawNordL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+nordAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": nodeID, "seat_budget": 2,
	})
	var nordLease model.VPNAccountLease
	_ = json.Unmarshal(rawNordL, &nordLease)

	_, rawFileL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+fileAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": nodeID, "seat_budget": 2,
	})
	var fileLease model.VPNAccountLease
	_ = json.Unmarshal(rawFileL, &fileLease)

	_, rawRestL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+fileAcc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": restrictedNodeID, "seat_budget": 1,
	})
	var restLease model.VPNAccountLease
	_ = json.Unmarshal(rawRestL, &restLease)

	// Helper to fetch mirrored proxy on nodeID
	waitProxy := func(targetNodeID string, port int, pred func(model.HubMirrorProxy) bool) model.HubMirrorProxy {
		t.Helper()
		var last model.HubMirrorProxy
		for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
			_, raw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+targetNodeID+"/proxies", "", sessCookie, "", nil)
			var list []model.HubMirrorProxy
			_ = json.Unmarshal(raw, &list)
			for _, p := range list {
				if p.Port == port {
					last = p
					if pred(p) {
						return p
					}
				}
			}
			time.Sleep(60 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for proxy %s:%d condition; last=%+v", targetNodeID, port, last)
		return last
	}

	// Helper to dial HTTP proxy with fixed user:pass and read tunneled mock JSON body
	probeProxyHTTP := func(port int, user, pass, targetURL string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial 127.0.0.1:%d: %v", port, err)
		}
		defer c.Close()
		authHdr := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: check.example.com\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", targetURL, authHdr)
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}

	// 6. Create Port 61950 on NordVPN US (fixed credentials keepme:KeepPass1)
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:        61950,
		Protocol:    model.ProtoMixed,
		Username:    "keepme",
		Password:    "KeepPass1",
		LeaseID:     nordLease.ID,
		LocationKey: "nordvpn:US-NEW-YORK",
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create port 61950 failed: %d %s", respCr.StatusCode, string(rawCr))
	}
	waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.101"
	})
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://check.example.com/1"); !strings.Contains(body, "203.0.113.101") {
		t.Fatalf("expected initial NordVPN US IP 203.0.113.101, got: %s", body)
	}

	// 7. Live Location Switch via POST .../source (NordVPN US -> NordVPN SG) keeping same port & user:pass!
	respSwLoc, rawSwLoc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/source", "", sessCookie, csrf, model.SwitchVPNSourceRequest{
		LeaseID:     nordLease.ID,
		LocationKey: "nordvpn:SG-SINGAPORE",
	})
	if respSwLoc.StatusCode != http.StatusOK {
		t.Fatalf("switch location failed: %d %s", respSwLoc.StatusCode, string(rawSwLoc))
	}
	waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.102" && p.VPNLocation == "nordvpn:SG-SINGAPORE"
	})
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://check.example.com/2"); !strings.Contains(body, "203.0.113.102") {
		t.Fatalf("expected NordVPN SG IP 203.0.113.102 after live location switch, got: %s", body)
	}

	// 8. Live Provider Switch via POST .../source (NordVPN -> File WG lease) keeping keepme:KeepPass1!
	respSwFile, rawSwFile := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/source", "", sessCookie, csrf, model.SwitchVPNSourceRequest{
		LeaseID: fileLease.ID,
	})
	if respSwFile.StatusCode != http.StatusOK {
		t.Fatalf("switch provider to file failed: %d %s", respSwFile.StatusCode, string(rawSwFile))
	}
	waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.103" && p.VPNProvider == model.VPNProviderFile
	})
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://check.example.com/3"); !strings.Contains(body, "203.0.113.103") {
		t.Fatalf("expected File WG IP 203.0.113.103 after live provider switch, got: %s", body)
	}

	// 9. Live Provider Switch to Auto-WARP (0 sing-box!) -> then switch back to NordVPN SG & verify auto-warp lease cleaned!
	respSwWarp, rawSwWarp := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/source", "", sessCookie, csrf, model.SwitchVPNSourceRequest{
		AutoWARP: true,
	})
	if respSwWarp.StatusCode != http.StatusOK {
		t.Fatalf("switch provider to auto-warp failed: %d %s", respSwWarp.StatusCode, string(rawSwWarp))
	}
	waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "104.28.99.55" && p.VPNProvider == model.VPNProviderWARP
	})
	// Wait briefly for 1s grace drain of old sing-box slot to drop active sing-box count to 0
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); {
		if active, _, _ := fakeRunner.Stats(); active == 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if active, _, _ := fakeRunner.Stats(); active != 0 {
		t.Fatalf("expected 0 active sing-box processes after switching to Pure-Go WARP, got %d", active)
	}

	respSwBack, rawSwBack := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/source", "", sessCookie, csrf, model.SwitchVPNSourceRequest{
		LeaseID:     nordLease.ID,
		LocationKey: "nordvpn:SG-SINGAPORE",
	})
	if respSwBack.StatusCode != http.StatusOK {
		t.Fatalf("switch back to NordVPN SG failed: %d %s", respSwBack.StatusCode, string(rawSwBack))
	}
	waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.102" && p.VPNProvider == model.VPNProviderNordVPN
	})
	var nodeLeases []model.VPNAccountLease
	_, _ = hubSvc.CallNodeJSON(ctx, nodeID, http.MethodGet, "/agent/v1/vpn/leases", nil, &nodeLeases)
	for _, l := range nodeLeases {
		if l.ID == "auto-warp:61950" {
			t.Fatalf("expected auto-warp:61950 local lease to be cleaned up after switching back to Hub lease")
		}
	}

	// 10. Create HTTP-only target proxy 61951 (File WG -> 203.0.113.103) AND proxy 61960 on restrictedNodeID
	respCr2, rawCr2 := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:     61951,
		Protocol: model.ProtoHTTP,
		Username: "targethttp",
		Password: "TargetSecret1",
		LeaseID:  fileLease.ID,
	})
	if respCr2.StatusCode != http.StatusCreated {
		t.Fatalf("create HTTP target port 61951 failed: %d %s", respCr2.StatusCode, string(rawCr2))
	}
	waitProxy(nodeID, 61951, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.103"
	})

	respCrR, rawCrR := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+restrictedNodeID+"/vpn/proxies", "", sessCookie, csrf, model.CreateVPNProxyRequest{
		Port:     61960,
		Protocol: model.ProtoMixed,
		LeaseID:  restLease.ID,
	})
	if respCrR.StatusCode != http.StatusCreated {
		t.Fatalf("create restricted port 61960 failed: %d %s", respCrR.StatusCode, string(rawCrR))
	}
	waitProxy(restrictedNodeID, 61960, func(p model.HubMirrorProxy) bool {
		return p.VPNState == model.VPNStateOnline
	})

	// Issue a Quick Rotate Link on 61950 before enabling forward
	_, rawQR := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/rotate-link", "", sessCookie, csrf, nil)
	var qrResp struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal(rawQR, &qrResp)
	if qrResp.URL == "" {
		t.Fatalf("failed to issue quick rotate link: %s", string(rawQR))
	}

	// 11. Fleet Forward 61950 -> 61951 (HTTP CONNECT upstream, same-VPS 127.0.0.1 fast-path!)
	respFwd, rawFwd := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/forward", "", sessCookie, csrf, model.SetProxyForwardRequest{
		Mode:         "fleet",
		TargetNodeID: nodeID,
		TargetPort:   61951,
	})
	if respFwd.StatusCode != http.StatusOK {
		t.Fatalf("set fleet forward 61950->61951 failed: %d %s", respFwd.StatusCode, string(rawFwd))
	}
	// Verify TargetSecret1 NEVER leaks in API response!
	if strings.Contains(string(rawFwd), "TargetSecret1") || strings.Contains(string(rawFwd), "targethttp") {
		t.Fatalf("target forward credentials leaked in HTTP response: %s", string(rawFwd))
	}

	fwdProxy := waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.ForwardTarget != nil && p.VPNState == model.VPNStateForwarding && p.ExitIP == "203.0.113.103"
	})
	if fwdProxy.ForwardTarget.Scheme != "http" || fwdProxy.ForwardTarget.Kind != "fleet" {
		t.Fatalf("expected fleet HTTP forward target, got %+v", fwdProxy.ForwardTarget)
	}
	forwardTarget := waitProxy(nodeID, 61951, func(p model.HubMirrorProxy) bool { return p.ProxyID != "" })
	rejectedMove, moveRaw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61951/move-port",
		"", sessCookie, csrf, model.MoveProxyPortRequest{ProxyID: forwardTarget.ProxyID, NewPort: 61955})
	if rejectedMove.StatusCode != http.StatusConflict || !strings.Contains(string(moveRaw), ":61950") {
		t.Fatalf("Fleet Forward did not block the target move: %d %s", rejectedMove.StatusCode, moveRaw)
	}
	// Verify 61950's own sing-box process stopped (only 61951's sing-box remains active on primary node!)
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); {
		if active, _, _ := fakeRunner.Stats(); active == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if active, _, _ := fakeRunner.Stats(); active != 1 {
		t.Fatalf("expected exactly 1 active sing-box process (61951 only; 61950 freed!), got %d", active)
	}
	// Traffic through 61950 with ORIGINAL keepme:KeepPass1 now exits via 61951 (HTTP CONNECT -> 203.0.113.103)!
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://forwarded.example.com/ok"); !strings.Contains(body, "203.0.113.103") || !strings.Contains(body, `"host":"forwarded.example.com"`) {
		t.Fatalf("expected forwarded traffic via HTTP CONNECT upstream 203.0.113.103, got: %s", body)
	}

	// 12. Security & Guardrails while Forwarding
	// 12a. Self-loop 61950 -> 61950 rejected (400)
	respSelf, _ := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/forward", "", sessCookie, csrf, model.SetProxyForwardRequest{
		Mode: "fleet", TargetNodeID: nodeID, TargetPort: 61950,
	})
	if respSelf.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on self-loop forward, got %d", respSelf.StatusCode)
	}

	// 12b. Cycle 61951 -> 61950 while 61950 -> 61951 rejected (400)
	respCycle, _ := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61951/forward", "", sessCookie, csrf, model.SetProxyForwardRequest{
		Mode: "fleet", TargetNodeID: nodeID, TargetPort: 61950,
	})
	if respCycle.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on A->B->A forward cycle, got %d", respCycle.StatusCode)
	}

	// 12c. Custom SSRF (loopback & metadata) rejected (400)
	for _, badCustom := range []string{"127.0.0.1:61951", "169.254.169.254:80", "10.0.0.5:1080"} {
		respSSRF, _ := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/forward", "", sessCookie, csrf, model.SetProxyForwardRequest{
			Mode: "custom", Scheme: "socks5", Addr: badCustom,
		})
		if respSSRF.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 SSRF block for custom addr %s, got %d", badCustom, respSSRF.StatusCode)
		}
	}

	// 12d. Dual-node ACL: API key scoped ONLY to nodeID MUST get 403 when forwarding to restrictedNodeID!
	_, rawKey := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, csrf, map[string]any{
		"name": "scoped-op", "scopes": []string{model.ScopeOperator}, "node_ids": []string{nodeID},
	})
	var keyResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rawKey, &keyResp)
	respACL, _ := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/forward", keyResp.Secret, nil, "", model.SetProxyForwardRequest{
		Mode: "fleet", TargetNodeID: restrictedNodeID, TargetPort: 61960,
	})
	if respACL.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-node fleet forward with node-scoped API key, got %d", respACL.StatusCode)
	}

	// 12e. Quick Rotate Link while forwarding rejected with 409 Conflict!
	qrURL := ts.URL + strings.TrimPrefix(qrResp.URL, "http://127.0.0.1:8038")
	if strings.HasPrefix(qrResp.URL, "http") {
		if idx := strings.Index(qrResp.URL, "/api/"); idx >= 0 {
			qrURL = ts.URL + qrResp.URL[idx:]
		}
	}
	respQR, _ := cli.Post(qrURL, "application/json", nil)
	if respQR != nil {
		_ = respQR.Body.Close()
		if respQR.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 Conflict for Quick Rotate Link while forwarding, got %d", respQR.StatusCode)
		}
	}

	// 12f. Manual rotate while forwarding rejected (400)!
	respRot, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{61950},
	})
	if respRot.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting manual rotate while forwarding, got %d", respRot.StatusCode)
	}

	// 13. Manual Revert (DELETE .../forward) -> restores original NordVPN SG tunnel (203.0.113.102)!
	respClr, rawClr := doJSON(t, cli, http.MethodDelete, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/61950/forward", "", sessCookie, csrf, nil)
	if respClr.StatusCode != http.StatusOK {
		t.Fatalf("clear forward failed: %d %s", respClr.StatusCode, string(rawClr))
	}
	reverted := waitProxy(nodeID, 61950, func(p model.HubMirrorProxy) bool {
		return p.ForwardTarget == nil && p.VPNState == model.VPNStateOnline && p.ExitIP == "203.0.113.102"
	})
	if reverted.VPNProvider != model.VPNProviderNordVPN || reverted.VPNLocation != "nordvpn:SG-SINGAPORE" {
		t.Fatalf("expected revert to NordVPN SG, got %+v", reverted)
	}
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://reverted.example.com/ok"); !strings.Contains(body, "203.0.113.102") {
		t.Fatalf("expected restored NordVPN SG IP 203.0.113.102 after manual revert, got: %s", body)
	}

	// 14. Offline-safe TTL Auto-Revert: set 400ms expiry directly on VPN Node, shut down Central Hub,
	// verify VPN Node autonomously reverts back to original NordVPN SG with Hub offline!
	shortExp := time.Now().UTC().Add(400 * time.Millisecond)
	if _, err := vpnAgent.SetProxyForward(ctx, 61950, model.AgentSetForwardRequest{
		Kind:          "fleet",
		Label:         "short-ttl-test",
		TargetNodeID:  nodeID,
		TargetPort:    61951,
		Scheme:        "http",
		Addr:          "127.0.0.1:61951",
		Username:      "targethttp",
		Password:      "TargetSecret1",
		AllowLoopback: true,
		ExpiresAt:     &shortExp,
	}); err != nil {
		t.Fatalf("SetProxyForward short TTL: %v", err)
	}
	// Cut Hub completely offline!
	ts.Close()

	// Wait for local scheduler's runForwardExpiryPass to auto-revert 61950 back to NordVPN SG
	revertedOffline := false
	for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
		pLocal, _ := vpnAgent.Repo().GetProxy(ctx, 61950)
		if pLocal != nil && pLocal.ForwardTarget == nil {
			for _, st := range vpnAgent.CollectVPNStats(true) {
				if st.Port == 61950 && st.VPNState == model.VPNStateOnline && st.ExitIP == "203.0.113.102" {
					revertedOffline = true
					break
				}
			}
		}
		if revertedOffline {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !revertedOffline {
		t.Fatalf("expected VPN Node to auto-revert expired forward back to NordVPN SG while Hub is offline")
	}
	if body := probeProxyHTTP(61950, "keepme", "KeepPass1", "http://offline-reverted.example.com/ok"); !strings.Contains(body, "203.0.113.102") {
		t.Fatalf("expected traffic via restored NordVPN SG 203.0.113.102 after offline TTL revert, got: %s", body)
	}
}
