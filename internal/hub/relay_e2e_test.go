package hub_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/relaytunnel"
)

func TestHubRelayAndNATExitE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Target web server simulating the public internet reached from NAT Exit PC
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"path":%q,"via":"nat-exit"}`, r.URL.Path)
	}))
	defer targetSrv.Close()

	// 1. Start Central Hub
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminRelay123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	// Login to Hub
	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminRelay123!",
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

	// Verify RelayService strictly rejects low ports < 1024
	if _, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:   t.TempDir(),
		PortStart: 500,
	}); err == nil {
		t.Fatalf("expected NewRelayService to reject port_start=500 (< 1024)")
	}

	// 2. Enroll & boot Relay Node (Dual-Stack QUIC UDP + TLS/yamux TCP)
	respRT, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-sg-01",
		"node_kind":   "relay",
		"port_start":  52000,
		"max_proxies": 20,
	})
	if respRT.StatusCode != http.StatusCreated {
		t.Fatalf("create relay enroll token failed: %d %s", respRT.StatusCode, string(rawRT))
	}
	var relayTok struct {
		Token    string `json:"token"`
		OneLiner string `json:"one_liner"`
	}
	_ = json.Unmarshal(rawRT, &relayTok)
	if !strings.Contains(relayTok.OneLiner, "RELAY_ONLY=1") {
		t.Fatalf("expected RELAY_ONLY=1 in relay one-liner, got: %s", relayTok.OneLiner)
	}

	relayAgent, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        52000,
		MaxProxies:       20,
		RelayListenAddr:  "127.0.0.1:0",
		IPv4Public:       "127.0.0.1",
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewRelayService: %v", err)
	}
	defer relayAgent.Close()
	if err := relayAgent.Start(ctx); err != nil {
		t.Fatalf("relayAgent.Start: %v", err)
	}
	relayEnr, err := relayAgent.Enroll(ctx, ts.URL, relayTok.Token)
	if err != nil {
		t.Fatalf("relayAgent.Enroll: %v", err)
	}

	waitCond := func(desc string, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	waitCond("relay node online at Hub", func() bool {
		return hubSvc.Broker().IsOnline(relayEnr.NodeID)
	})

	// 3. Enroll & boot NAT Exit Node (Windows/Linux mock behind NAT router with /64 IPv6!) pre-attached to relay-sg-01
	respET, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":          "windows-home-1",
		"node_kind":     "exit",
		"relay_node_id": relayEnr.NodeID,
	})
	if respET.StatusCode != http.StatusCreated {
		t.Fatalf("create exit enroll token failed: %d %s", respET.StatusCode, string(rawET))
	}
	var exitTok struct {
		Token           string `json:"token"`
		OneLiner        string `json:"one_liner"`
		WindowsOneLiner string `json:"windows_one_liner"`
	}
	_ = json.Unmarshal(rawET, &exitTok)
	if !strings.Contains(exitTok.OneLiner, "EXIT_ONLY=1") || !strings.Contains(exitTok.WindowsOneLiner, "install-exit.ps1") {
		t.Fatalf("unexpected exit one-liners: bash=%q win=%q", exitTok.OneLiner, exitTok.WindowsOneLiner)
	}

	exitAgent, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:cafe::/64",
		TransportMode:    relaytunnel.TransportAuto,
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewExitService: %v", err)
	}
	defer exitAgent.Close()
	if err := exitAgent.Start(ctx); err != nil {
		t.Fatalf("exitAgent.Start: %v", err)
	}
	exitEnr, err := exitAgent.Enroll(ctx, ts.URL, exitTok.Token)
	if err != nil {
		t.Fatalf("exitAgent.Enroll: %v", err)
	}

	// Wait until Exit Node connects to BOTH Hub AND Relay over QUIC (UDP)!
	waitCond("exit node online at Hub and connected to Relay via QUIC", func() bool {
		if !hubSvc.Broker().IsOnline(exitEnr.NodeID) {
			return false
		}
		st := relayAgent.RelayServer().ExitStatus(exitEnr.NodeID)
		return st.Connected && st.Transport == relaytunnel.TransportQUIC
	})

	// Verify Hub reports attachment + QUIC transport + IPv6MultiReady
	_, rawAtts := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/relays/attachments?relay_id="+relayEnr.NodeID, "", sessCookie, "", nil)
	var atts []model.RelayAttachment
	_ = json.Unmarshal(rawAtts, &atts)
	if len(atts) != 1 || !atts[0].Connected || atts[0].Transport != relaytunnel.TransportQUIC {
		t.Fatalf("unexpected relay attachments: %+v", atts)
	}

	// Verify Hub rejects creating a low port (< 1024) on Relay Node
	respLowPort, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		ExitNodeID: exitEnr.NodeID,
		Port:       500,
	})
	if respLowPort.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting port 500 on Relay Node, got %d", respLowPort.StatusCode)
	}

	// 4. Bulk create 3 multi-IPv6 proxies from the Exit Node endpoint (allocates 3 unique IPv6s on Exit + ports 52000..52002 on Relay!)
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+exitEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		RelayNodeID:    relayEnr.NodeID,
		Count:          3,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "winu",
		SamePassword:   "WinPass123",
		EgressMode:     "64",
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create relay proxies failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	// Query proxies from Exit Node view -> MUST list all 3 proxies pointing to Relay Node's host & ports!
	_, rawExitProxies := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+exitEnr.NodeID+"/proxies", "", sessCookie, "", nil)
	var exitProxies []model.HubMirrorProxy
	_ = json.Unmarshal(rawExitProxies, &exitProxies)
	if len(exitProxies) != 3 {
		t.Fatalf("expected 3 proxies on exit node view, got %d (%s)", len(exitProxies), string(rawExitProxies))
	}

	mockDrv := exitAgent.Driver().(*netmgr.MockNetDriver)
	seenIPs := map[string]bool{}
	for _, p := range exitProxies {
		if p.NodeID != relayEnr.NodeID || p.RelayExitNodeID != exitEnr.NodeID || p.Backend != model.BackendRelay {
			t.Fatalf("unexpected relay proxy metadata: %+v", p)
		}
		if !strings.HasPrefix(p.EgressIP, "2001:db8:cafe:") {
			t.Fatalf("expected IPv6 in 2001:db8:cafe::/64, got %s", p.EgressIP)
		}
		if seenIPs[p.EgressIP] {
			t.Fatalf("duplicate IPv6 allocated: %s", p.EgressIP)
		}
		seenIPs[p.EgressIP] = true
		if !mockDrv.HasIP(netip.MustParseAddr(p.EgressIP)) {
			t.Fatalf("expected Exit NIC to hold IPv6 %s", p.EgressIP)
		}
	}

	// 5. End-to-End Proxy Data Plane Test: Client -> Relay:52000 -> QUIC -> Exit -> Target HTTP Server!
	dialRelayHTTP := func(port int, user, pass, rawURL string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatalf("dial relay port %d: %v", port, err)
		}
		defer conn.Close()
		authB64 := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: target.local\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", rawURL, authB64)
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		b, _ := io.ReadAll(conn)
		return string(b)
	}

	p0 := exitProxies[0]
	okResp := dialRelayHTTP(p0.Port, p0.Username, "WinPass123", targetSrv.URL+"/hello-from-windows")
	if !strings.Contains(okResp, "200 OK") || !strings.Contains(okResp, `"path":"/hello-from-windows"`) {
		t.Fatalf("expected 200 OK via Relay->QUIC->Exit, got: %s", okResp)
	}

	// Wrong credentials MUST be rejected right at the Relay VPS (407)
	badAuthResp := dialRelayHTTP(p0.Port, p0.Username, "wrongpass", targetSrv.URL+"/secret")
	if !strings.Contains(badAuthResp, "407 Proxy Authentication Required") {
		t.Fatalf("expected 407 on wrong creds, got: %s", badAuthResp)
	}

	// CRITICAL SECURITY: Home LAN target (192.168.1.1 router admin) & SMTP port 25 MUST be blocked (403 Forbidden)!
	lanResp := dialRelayHTTP(p0.Port, p0.Username, "WinPass123", "http://192.168.1.1/admin")
	if !strings.Contains(lanResp, "403 Forbidden") {
		t.Fatalf("expected 403 blocking home LAN SSRF 192.168.1.1, got: %s", lanResp)
	}
	smtpResp := dialRelayHTTP(p0.Port, p0.Username, "WinPass123", "http://1.1.1.1:25/")
	if !strings.Contains(smtpResp, "403 Forbidden") {
		t.Fatalf("expected 403 blocking SMTP port 25, got: %s", smtpResp)
	}

	// 6. Rotate IPv6 on Relay port 52000 -> Exit rotates IPv6 while Relay port & creds stay identical!
	oldIP := p0.EgressIP
	respRot, rawRot := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{p0.Port},
		Force: true,
	})
	if respRot.StatusCode != http.StatusOK {
		t.Fatalf("rotate relay port failed: %d %s", respRot.StatusCode, string(rawRot))
	}
	var rotRes model.RotateResponse
	_ = json.Unmarshal(rawRot, &rotRes)
	if len(rotRes.Results) != 1 || rotRes.Results[0].Error != "" || rotRes.Results[0].NewIP == oldIP {
		t.Fatalf("unexpected relay rotate result: %+v", rotRes)
	}

	// Quick Rotate Link on Relay port 52001 -> rotates IPv6 on Exit cleanly!
	p1 := exitProxies[1]
	respQL, rawQL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/"+fmt.Sprint(p1.Port)+"/rotate-link", "", sessCookie, csrf, nil)
	if respQL.StatusCode != http.StatusCreated {
		t.Fatalf("issue quick rotate link failed: %d %s", respQL.StatusCode, string(rawQL))
	}
	var ql struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawQL, &ql)
	respQR, rawQR := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/r/"+ql.Token, "", nil, "", nil)
	if respQR.StatusCode != http.StatusOK || !strings.Contains(string(rawQR), `"ok":true`) {
		t.Fatalf("quick rotate on relay port failed: %d %s", respQR.StatusCode, string(rawQR))
	}

	// 7. Dynamic Home ISP Router /64 Prefix Change -> Exit auto-rebinds all IPv6 slots without touching Relay!
	if err := mockDrv.SimulateSubnetChange("2001:db8:beef::/64", ""); err != nil {
		t.Fatalf("SimulateSubnetChange: %v", err)
	}
	if _, err := hubSvc.CallNodeJSON(ctx, exitEnr.NodeID, http.MethodPost, "/agent/v1/exit/rebind", nil, nil); err != nil {
		t.Fatalf("exit rebind failed: %v", err)
	}
	waitCond("all 3 relay proxies reflect new ISP prefix 2001:db8:beef::/64 at Hub", func() bool {
		_, prRaw := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+exitEnr.NodeID+"/proxies", "", sessCookie, "", nil)
		var list []model.HubMirrorProxy
		_ = json.Unmarshal(prRaw, &list)
		if len(list) != 3 {
			return false
		}
		for _, item := range list {
			if !strings.HasPrefix(item.EgressIP, "2001:db8:beef:") {
				return false
			}
		}
		return true
	})

	// 8. Delete port 52002 while Exit is online -> cleans up Relay listener AND removes IPv6 from Exit NIC!
	p2 := exitProxies[2]
	_, prBeforeDel := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+exitEnr.NodeID+"/proxies", "", sessCookie, "", nil)
	var freshList []model.HubMirrorProxy
	_ = json.Unmarshal(prBeforeDel, &freshList)
	var p2FreshIP string
	for _, item := range freshList {
		if item.Port == p2.Port {
			p2FreshIP = item.EgressIP
		}
	}
	respDel, rawDel := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": []int{p2.Port},
	})
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("delete relay port failed: %d %s", respDel.StatusCode, string(rawDel))
	}
	if p2FreshIP != "" && mockDrv.HasIP(netip.MustParseAddr(p2FreshIP)) {
		t.Fatalf("expected deleted port IPv6 %s to be removed from Exit NIC", p2FreshIP)
	}

	// Move the listener while keeping Exit routing and credentials.
	newPort := 52010
	moveResp, moveRaw := doJSON(t, cli, http.MethodPost, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d/move-port",
		ts.URL, relayEnr.NodeID, p0.Port), "", sessCookie, csrf,
		model.MoveProxyPortRequest{ProxyID: p0.ProxyID, NewPort: newPort})
	if moveResp.StatusCode != http.StatusOK {
		t.Fatalf("move relay proxy: %d %s", moveResp.StatusCode, moveRaw)
	}
	waitCond("moved port is bound to the same Exit slot", func() bool {
		var slots []model.ExitSlot
		if _, err := hubSvc.CallNodeJSON(ctx, exitEnr.NodeID, http.MethodGet, "/agent/v1/exit/slots", nil, &slots); err != nil {
			return false
		}
		for _, slot := range slots {
			if slot.SlotID == p0.RelayExitSlotID {
				return slot.RelayPort == newPort
			}
		}
		return false
	})

	// Simulate a queued delete built from a mirror that still shows the old port.
	const setMirrorPort = `UPDATE hub_node_proxies SET port = ? WHERE node_id = ? AND proxy_id = ?`
	if _, err := hubSvc.Repo().DB().ExecContext(ctx, setMirrorPort, p0.Port, relayEnr.NodeID, p0.ProxyID); err != nil {
		t.Fatal(err)
	}
	deleteJob, code, err := hubSvc.EnqueueRelayDelete(ctx, relayEnr.NodeID, []int{p0.Port})
	if err != nil || code != http.StatusAccepted || deleteJob == nil {
		t.Fatalf("enqueue old-port delete: status=%d err=%v", code, err)
	}
	waitCond("old-port delete completed", func() bool {
		job, err := hubSvc.Repo().GetHubJob(ctx, deleteJob.ID)
		if err != nil || job == nil || job.FinishedAt == nil {
			return false
		}
		if job.Succeeded != 0 || job.Failed != 1 {
			t.Fatalf("old-port delete was counted as successful: %+v", job)
		}
		return true
	})
	if pending, err := hubSvc.Repo().ListPendingExitCleanups(ctx, exitEnr.NodeID); err != nil || len(pending) != 0 {
		t.Fatalf("old-port delete queued cleanup for a live Exit slot: %v %v", pending, err)
	}
	if _, err := hubSvc.Repo().DB().ExecContext(ctx, setMirrorPort, newPort, relayEnr.NodeID, p0.ProxyID); err != nil {
		t.Fatal(err)
	}
	p0.Port = newPort

	// 9. Hub Offline Data-Plane Independence: shut down Central Hub completely -> Client -> Relay -> QUIC -> Exit STILL WORKS!
	ts.Close()
	_ = hubSvc.Close()
	time.Sleep(150 * time.Millisecond)

	offlineResp := dialRelayHTTP(p0.Port, p0.Username, "WinPass123", targetSrv.URL+"/hub-is-offline")
	if !strings.Contains(offlineResp, "200 OK") || !strings.Contains(offlineResp, `"path":"/hub-is-offline"`) {
		t.Fatalf("data plane broke when Central Hub went offline: %s", offlineResp)
	}
}

func TestHubRelayMultiStrategyFailoverAndMaxConnsE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Fast target & slow target (used to hold an active connection while testing per-Exit max_conns overflow!)
	releaseSlow := make(chan struct{})
	slowEntered := make(chan struct{}, 4)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/slow") {
			select {
			case slowEntered <- struct{}{}:
			default:
			}
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"path":%q}`, r.URL.Path)
	}))
	defer targetSrv.Close()
	defer func() {
		select {
		case <-releaseSlow:
		default:
			close(releaseSlow)
		}
	}()

	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminRelay123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminRelay123!",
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

	waitCond := func(desc string, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(8 * time.Second); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	// 1. Enroll Relay Node
	_, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-multi-01",
		"node_kind":   "relay",
		"port_start":  53000,
		"max_proxies": 30,
	})
	var relayTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawRT, &relayTok)

	relayAgent, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        53000,
		MaxProxies:       30,
		RelayListenAddr:  "127.0.0.1:0",
		IPv4Public:       "127.0.0.1",
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewRelayService: %v", err)
	}
	defer relayAgent.Close()
	if err := relayAgent.Start(ctx); err != nil {
		t.Fatalf("relayAgent.Start: %v", err)
	}
	relayEnr, err := relayAgent.Enroll(ctx, ts.URL, relayTok.Token)
	if err != nil {
		t.Fatalf("relayAgent.Enroll: %v", err)
	}
	waitCond("relay online", func() bool { return hubSvc.Broker().IsOnline(relayEnr.NodeID) })

	// 2. Enroll 2 NAT Exit Nodes (exit1: IPv4-only tagged ["vn","fpt"]; exit2: multi-IPv6 tagged ["vn","vnpt"])
	enrollExit := func(name string, tags []string, subnet string) (*agent.ExitService, string) {
		_, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
			"name":          name,
			"node_kind":     "exit",
			"relay_node_id": relayEnr.NodeID,
			"tags":          tags,
		})
		var et struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawET, &et)
		svc, err := agent.NewExitService(ctx, agent.ExitConfig{
			DataDir:          t.TempDir(),
			DriverMode:       model.DriverMock,
			IPv6Subnet:       subnet,
			TransportMode:    relaytunnel.TransportAuto,
			BlockPort25:      true,
			AllowInsecureHub: true,
		})
		if err != nil {
			t.Fatalf("NewExitService %s: %v", name, err)
		}
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("exit.Start %s: %v", name, err)
		}
		enr, err := svc.Enroll(ctx, ts.URL, et.Token)
		if err != nil {
			t.Fatalf("exit.Enroll %s: %v", name, err)
		}
		waitCond("exit "+name+" connected to Hub & Relay", func() bool {
			return hubSvc.Broker().IsOnline(enr.NodeID) && relayAgent.RelayServer().ExitStatus(enr.NodeID).Connected
		})
		return svc, enr.NodeID
	}

	exit1, exit1ID := enrollExit("win-fpt-1", []string{"vn", "fpt"}, "2001:db8:1111::/64")
	defer exit1.Close()
	exit2, exit2ID := enrollExit("win-vnpt-2", []string{"vn", "vnpt"}, "2001:db8:2222::/64")
	defer exit2.Close()

	dialRelayHTTP := func(port int, user, pass, rawURL string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 4*time.Second)
		if err != nil {
			t.Fatalf("dial relay port %d: %v", port, err)
		}
		defer conn.Close()
		authB64 := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		_, _ = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: target.local\r\nProxy-Authorization: Basic %s\r\nConnection: close\r\n\r\n", rawURL, authB64)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(conn)
		return string(b)
	}

	// 3. Configure per-Exit max_conns = 1 on exit1 via Hub API -> synced to BOTH Exit1 & Relay!
	respLim, rawLim := doJSON(t, cli, http.MethodPatch, ts.URL+"/api/v1/nodes/"+exit1ID, "", sessCookie, csrf, map[string]any{
		"exit_max_conns": 1,
	})
	if respLim.StatusCode != http.StatusOK {
		t.Fatalf("set exit_max_conns=1 failed: %d %s", respLim.StatusCode, string(rawLim))
	}
	if exit1.MaxConns() != 1 {
		t.Fatalf("expected exit1 local maxConns=1, got %d", exit1.MaxConns())
	}

	// 4. Create 2 Relay ports:
	//    - Port A (failover + sticky, pool [exit1, exit2], rotate=switch_exit)
	//    - Port B (pinned to exit1 -> must return 503 when exit1 reaches max_conns=1!)
	respA, rawA := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		ExitNodeID:        exit1ID,
		Count:             1,
		Protocol:          model.ProtoMixed,
		UsernamePrefix:    "failu",
		SamePassword:      "Pass1234",
		EgressMode:        "64",
		RelayStrategy:     model.RelayStrategyFailover,
		RelayPoolScope:    model.RelayPoolExplicit,
		RelayExitPool:     []string{exit1ID, exit2ID},
		RelayFailbackMode: model.RelayFailbackSticky,
		RelayRotateMode:   model.RelayRotateSwitchExit,
	})
	if respA.StatusCode != http.StatusCreated {
		t.Fatalf("create failover relay port failed: %d %s", respA.StatusCode, string(rawA))
	}
	var mutA model.MutationResponse
	_ = json.Unmarshal(rawA, &mutA)
	portFailover := mutA.Proxies[0].Port

	respB, rawB := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		ExitNodeID:     exit1ID,
		Count:          1,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "pinu",
		SamePassword:   "Pass1234",
		EgressMode:     "4",
		RelayStrategy:  model.RelayStrategyPinned,
	})
	if respB.StatusCode != http.StatusCreated {
		t.Fatalf("create pinned relay port failed: %d %s", respB.StatusCode, string(rawB))
	}
	var mutB model.MutationResponse
	_ = json.Unmarshal(rawB, &mutB)
	portPinned := mutB.Proxies[0].Port

	// 5. Hold 1 slow connection on exit1 via portFailover -> reaches exit1's max_conns=1!
	slowDone := make(chan string, 1)
	go func() {
		slowDone <- dialRelayHTTP(portFailover, mutA.Proxies[0].Username, "Pass1234", targetSrv.URL+"/slow-exit1")
	}()
	select {
	case <-slowEntered:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for slow request to enter target via exit1")
	}

	// While exit1 is at 1/1:
	// - portPinned (pinned to exit1) MUST receive HTTP 503 Service Unavailable!
	pinnedBusyResp := dialRelayHTTP(portPinned, mutB.Proxies[0].Username, "Pass1234", targetSrv.URL+"/pinned-overloaded")
	if !strings.Contains(pinnedBusyResp, "503 Service Unavailable") {
		t.Fatalf("expected 503 Service Unavailable on pinned port when exit1 max_conns=1, got: %s", pinnedBusyResp)
	}

	// - portFailover (pool [exit1, exit2]) MUST overflow seamlessly to exit2 via Dynamic Auto-Slot and succeed 200 OK!
	overflowResp := dialRelayHTTP(portFailover, mutA.Proxies[0].Username, "Pass1234", targetSrv.URL+"/overflow-to-exit2")
	if !strings.Contains(overflowResp, "200 OK") || !strings.Contains(overflowResp, `"path":"/overflow-to-exit2"`) {
		t.Fatalf("expected 200 OK via overflow to exit2, got: %s", overflowResp)
	}

	// Release the slow connection on exit1
	close(releaseSlow)
	if sr := <-slowDone; !strings.Contains(sr, "200 OK") {
		t.Fatalf("expected slow request to complete 200 OK, got: %s", sr)
	}

	// 6. Test Switch-Exit Rotation via Hub API & Quick Rotate Link!
	respRot, rawRot := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/rotate", "", sessCookie, csrf, model.RotateRequest{
		Ports: []int{portFailover},
	})
	if respRot.StatusCode != http.StatusOK {
		t.Fatalf("switch_exit rotate failed: %d %s", respRot.StatusCode, string(rawRot))
	}
	var rotRes model.RotateResponse
	_ = json.Unmarshal(rawRot, &rotRes)
	if len(rotRes.Results) != 1 || rotRes.Results[0].Error != "" || !strings.Contains(rotRes.Results[0].NewIP, "win-vnpt-2") {
		t.Fatalf("expected rotate to switch to exit:win-vnpt-2, got: %+v", rotRes)
	}
	if rtInfo := relayAgent.Router().PortRuntimeStatus(portFailover); rtInfo.ActiveExitNodeID != exit2ID {
		t.Fatalf("expected active exit to be exit2 (%s), got %+v", exit2ID, rtInfo)
	}

	// Quick Rotate Link on switch_exit port cycles back from exit2 -> exit1 without requiring Hub auth!
	respQL, rawQL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/"+fmt.Sprint(portFailover)+"/rotate-link", "", sessCookie, csrf, nil)
	if respQL.StatusCode != http.StatusCreated {
		t.Fatalf("issue quick rotate link on switch_exit port failed: %d %s", respQL.StatusCode, string(rawQL))
	}
	var ql struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawQL, &ql)
	respQR, rawQR := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/r/"+ql.Token, "", nil, "", nil)
	if respQR.StatusCode != http.StatusOK || !strings.Contains(string(rawQR), `"ok":true`) || !strings.Contains(string(rawQR), "win-fpt-1") {
		t.Fatalf("expected quick rotate link to switch back to exit:win-fpt-1, got %d %s", respQR.StatusCode, string(rawQR))
	}
	if rtInfo := relayAgent.Router().PortRuntimeStatus(portFailover); rtInfo.ActiveExitNodeID != exit1ID {
		t.Fatalf("expected active exit to cycle back to exit1 (%s), got %+v", exit1ID, rtInfo)
	}

	// 7. Create a pure Dynamic Tag-Pool Port (no fixed exit_node_id, round_robin over tag "vn")
	respTag, rawTag := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		Count:          1,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "tagu",
		SamePassword:   "Pass1234",
		EgressMode:     "4",
		RelayStrategy:  model.RelayStrategyRoundRobin,
		RelayPoolScope: model.RelayPoolTag,
		RelayTagFilter: []string{"vn"},
	})
	if respTag.StatusCode != http.StatusCreated {
		t.Fatalf("create dynamic tag-pool port failed: %d %s", respTag.StatusCode, string(rawTag))
	}
	var mutTag model.MutationResponse
	_ = json.Unmarshal(rawTag, &mutTag)
	portTag := mutTag.Proxies[0].Port
	if r := dialRelayHTTP(portTag, mutTag.Proxies[0].Username, "Pass1234", targetSrv.URL+"/tag-rr"); !strings.Contains(r, "200 OK") {
		t.Fatalf("expected 200 OK on dynamic tag-pool port, got: %s", r)
	}

	// Verify Exit2 detail view lists BOTH explicit backup port (portFailover) AND tag-matched pool port (portTag),
	// while NOT listing portPinned (which is pinned solely to exit1)!
	_, rawExit2Proxies := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+exit2ID+"/proxies", "", sessCookie, "", nil)
	var exit2Proxies []model.HubMirrorProxy
	_ = json.Unmarshal(rawExit2Proxies, &exit2Proxies)
	exit2PortSet := map[int]bool{}
	for _, p := range exit2Proxies {
		exit2PortSet[p.Port] = true
	}
	if !exit2PortSet[portFailover] || !exit2PortSet[portTag] || exit2PortSet[portPinned] {
		t.Fatalf("unexpected Exit2 proxy listing (want portFailover=%d & portTag=%d, not portPinned=%d): %+v",
			portFailover, portTag, portPinned, exit2PortSet)
	}

	// 8. Live PATCH strategy on portPinned -> upgrade to failover [exit1, exit2], then KILL BOTH exit1 AND Hub!
	//    Verify portPinned STILL works 100% locally via exit2 (Dynamic Auto-Slot) with Hub & exit1 BOTH DOWN!
	newStrat := model.RelayStrategyFailover
	newPool := []string{exit1ID, exit2ID}
	respPatch, rawPatch := doJSON(t, cli, http.MethodPatch, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/"+fmt.Sprint(portPinned), "", sessCookie, csrf, model.EditProxyRequest{
		RelayStrategy: &newStrat,
		RelayExitPool: &newPool,
	})
	if respPatch.StatusCode != http.StatusOK {
		t.Fatalf("live patch strategy failed: %d %s", respPatch.StatusCode, string(rawPatch))
	}

	// Shut down exit1 AND shut down Central Hub completely!
	_ = exit1.Close()
	ts.Close()
	_ = hubSvc.Close()

	waitCond("relay sees exit1 offline", func() bool {
		return !relayAgent.RelayServer().ExitStatus(exit1ID).Connected
	})

	// Traffic through portPinned MUST fail over seamlessly to exit2 even with Hub offline!
	failoverOfflineHubResp := dialRelayHTTP(portPinned, mutB.Proxies[0].Username, "Pass1234", targetSrv.URL+"/exit1-dead-hub-dead")
	if !strings.Contains(failoverOfflineHubResp, "200 OK") || !strings.Contains(failoverOfflineHubResp, `"path":"/exit1-dead-hub-dead"`) {
		t.Fatalf("expected seamless local failover to exit2 with exit1+Hub offline, got: %s", failoverOfflineHubResp)
	}
	if rtInfo := relayAgent.Router().PortRuntimeStatus(portPinned); rtInfo.RelayState != model.RelayStateFailover || rtInfo.ActiveExitNodeID != exit2ID {
		t.Fatalf("expected portPinned in failover state on exit2, got %+v", rtInfo)
	}
}

func TestHubRelayPendingCleanupOnOfflineExitE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminRelay123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminRelay123!",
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

	waitCond := func(desc string, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(8 * time.Second); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	// 1. Start Relay + Exit (using persistent exitDataDir so we can stop & reboot Exit cleanly)
	_, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-cleanup-01",
		"node_kind":   "relay",
		"port_start":  54000,
		"max_proxies": 10,
	})
	var relayTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawRT, &relayTok)

	relayAgent, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        54000,
		MaxProxies:       10,
		RelayListenAddr:  "127.0.0.1:0",
		IPv4Public:       "127.0.0.1",
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewRelayService: %v", err)
	}
	defer relayAgent.Close()
	if err := relayAgent.Start(ctx); err != nil {
		t.Fatalf("relayAgent.Start: %v", err)
	}
	relayEnr, err := relayAgent.Enroll(ctx, ts.URL, relayTok.Token)
	if err != nil {
		t.Fatalf("relayAgent.Enroll: %v", err)
	}
	waitCond("relay online", func() bool { return hubSvc.Broker().IsOnline(relayEnr.NodeID) })

	_, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":          "exit-cleanup-01",
		"node_kind":     "exit",
		"relay_node_id": relayEnr.NodeID,
	})
	var exitTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawET, &exitTok)

	exitDataDir := t.TempDir()
	exitAgent, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          exitDataDir,
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:dead::/64",
		TransportMode:    relaytunnel.TransportAuto,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewExitService: %v", err)
	}
	if err := exitAgent.Start(ctx); err != nil {
		t.Fatalf("exitAgent.Start: %v", err)
	}
	exitEnr, err := exitAgent.Enroll(ctx, ts.URL, exitTok.Token)
	if err != nil {
		t.Fatalf("exitAgent.Enroll: %v", err)
	}
	waitCond("exit online at Hub & Relay", func() bool {
		return hubSvc.Broker().IsOnline(exitEnr.NodeID) && relayAgent.RelayServer().ExitStatus(exitEnr.NodeID).Connected
	})

	// 2. Create 1 IPv6 Relay proxy -> allocates unique IPv6 slot on Exit
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, model.CreateRelayProxyRequest{
		ExitNodeID:     exitEnr.NodeID,
		Count:          1,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "cln",
		SamePassword:   "Pass1234",
		EgressMode:     "64",
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create relay proxy failed: %d %s", respCr.StatusCode, string(rawCr))
	}
	var mut model.MutationResponse
	_ = json.Unmarshal(rawCr, &mut)
	createdPort := mut.Proxies[0].Port
	allocatedIP := netip.MustParseAddr(mut.Proxies[0].EgressIP)

	// 3. Shut down Exit Node so it is offline when the Relay port is deleted
	_ = exitAgent.Close()
	waitCond("exit offline at Hub", func() bool { return !hubSvc.Broker().IsOnline(exitEnr.NodeID) })

	// 4. Delete the Relay port while Exit is offline -> Hub queues exit_pending_cleanups!
	respDel, rawDel := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": []int{createdPort},
	})
	if respDel.StatusCode != http.StatusOK {
		t.Fatalf("delete relay port while exit offline failed: %d %s", respDel.StatusCode, string(rawDel))
	}

	// 5. Reboot Exit Node from the same exitDataDir -> boot reconciles persisted slot onto NIC, then Hub flushes pending cleanup!
	exitRebooted, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          exitDataDir,
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:dead::/64",
		TransportMode:    relaytunnel.TransportAuto,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewExitService reboot: %v", err)
	}
	defer exitRebooted.Close()
	if err := exitRebooted.Start(ctx); err != nil {
		t.Fatalf("exitRebooted.Start: %v", err)
	}

	mockDrvReboot := exitRebooted.Driver().(*netmgr.MockNetDriver)
	waitCond("pending cleanup removes stale slot & IPv6 on rebooted Exit", func() bool {
		if !hubSvc.Broker().IsOnline(exitEnr.NodeID) {
			return false
		}
		var slots []model.ExitSlot
		if _, err := hubSvc.CallNodeJSON(ctx, exitEnr.NodeID, http.MethodGet, "/agent/v1/exit/slots", nil, &slots); err != nil {
			return false
		}
		return len(slots) == 0 && !mockDrvReboot.HasIP(allocatedIP)
	})
}
