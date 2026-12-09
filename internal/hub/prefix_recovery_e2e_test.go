package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/relaytunnel"
)

func TestDynamicIPv6PrefixRecoveryOnExitAndIPv6NodesE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start Central Hub
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminPrefix123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminPrefix123!",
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

	waitCond := func(desc string, timeout time.Duration, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(timeout); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	// 2. Enroll Relay Node + NAT Exit Node (initial prefix: 2001:db8:a001::/64)
	respRT, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-prefix-test",
		"node_kind":   "relay",
		"port_start":  53000,
		"max_proxies": 30,
	})
	if respRT.StatusCode != http.StatusCreated {
		t.Fatalf("create relay enroll token: %d %s", respRT.StatusCode, string(rawRT))
	}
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
	waitCond("relay online", 6*time.Second, func() bool {
		return hubSvc.Broker().IsOnline(relayEnr.NodeID)
	})

	respET, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":          "exit-prefix-test",
		"node_kind":     "exit",
		"relay_node_id": relayEnr.NodeID,
	})
	if respET.StatusCode != http.StatusCreated {
		t.Fatalf("create exit enroll token: %d %s", respET.StatusCode, string(rawET))
	}
	var exitTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawET, &exitTok)

	exitAgent, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:a001::/64",
		TransportMode:    relaytunnel.TransportAuto,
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
	waitCond("exit online", 6*time.Second, func() bool {
		return hubSvc.Broker().IsOnline(exitEnr.NodeID)
	})

	// Create 5 IPv6 Relay proxies backed by this NAT Exit Node
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, map[string]any{
		"exit_node_id": exitEnr.NodeID,
		"count":        5,
		"egress_mode":  "64",
		"protocol":     model.ProtoMixed,
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("create relay proxies failed: %d %s", respCr.StatusCode, string(rawCr))
	}

	oldSubnet := netip.MustParsePrefix("2001:db8:a001::/64")
	newSubnet1 := netip.MustParsePrefix("2001:db8:b001::/64")
	newSubnet2 := netip.MustParsePrefix("2001:db8:b002::/64")

	// Verify initial 5 proxies are all in 2001:db8:a001::/64
	checkRelayProxiesInSubnet := func(want netip.Prefix) bool {
		respP, rawP := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies", "", sessCookie, csrf, nil)
		if respP.StatusCode != http.StatusOK {
			return false
		}
		var list []model.HubMirrorProxy
		if err := json.Unmarshal(rawP, &list); err != nil || len(list) != 5 {
			return false
		}
		for _, p := range list {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !want.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	}
	if !checkRelayProxiesInSubnet(oldSubnet) {
		t.Fatalf("expected all 5 initial relay proxies in %s", oldSubnet)
	}

	// --- Scenario A: ISP changes Exit router IPv6 prefix while online -> Probe refreshes Hub subnet + rebinds all 5 slots! ---
	exitMockDrv := exitAgent.Driver().(*netmgr.MockNetDriver)
	if err := exitMockDrv.SimulateSubnetChange("2001:db8:b001::/64", "2001:db8:b001::1"); err != nil {
		t.Fatalf("SimulateSubnetChange #1: %v", err)
	}

	respProbe, rawProbe := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+exitEnr.NodeID+"/exit/probe", "", sessCookie, csrf, nil)
	if respProbe.StatusCode != http.StatusOK {
		t.Fatalf("POST /exit/probe failed: %d %s", respProbe.StatusCode, string(rawProbe))
	}

	waitCond("Hub exit node ipv6_subnet updated to 2001:db8:b001::/64", 6*time.Second, func() bool {
		n, err := hubSvc.Repo().GetNode(ctx, exitEnr.NodeID)
		return err == nil && n != nil && n.IPv6Subnet == "2001:db8:b001::/64" && n.IPv6Base == "2001:db8:b001::1"
	})
	waitCond("Hub mirror & Relay proxies updated to 2001:db8:b001::/64", 6*time.Second, func() bool {
		if !checkRelayProxiesInSubnet(newSubnet1) {
			return false
		}
		var rList []model.Proxy
		if _, err := hubSvc.CallNodeJSON(ctx, relayEnr.NodeID, http.MethodGet, "/agent/v1/proxies", nil, &rList); err != nil || len(rList) != 5 {
			return false
		}
		for _, p := range rList {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !newSubnet1.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	})

	// Verify old dead IPv6 addresses were purged from Exit NIC!
	curNICIPs, _ := exitMockDrv.ListGlobalIPv6()
	for _, cip := range curNICIPs {
		if oldSubnet.Contains(cip.Unmap()) {
			t.Fatalf("stale old-prefix IP %s still present on Exit NIC after rebind", cip)
		}
	}

	// --- Scenario B: Power outage! Prefix changes & Exit rebounds while disconnected from Hub -> reconnect auto-syncs Hub + Relay! ---
	hubSvc.Broker().Disconnect(exitEnr.NodeID)
	waitCond("exit disconnected", 4*time.Second, func() bool {
		return !hubSvc.Broker().IsOnline(exitEnr.NodeID)
	})
	if err := exitMockDrv.SimulateSubnetChange("2001:db8:b002::/64", "2001:db8:b002::1"); err != nil {
		t.Fatalf("SimulateSubnetChange #2: %v", err)
	}
	// Run probe/rebind while Exit has no Hub connection (mirrors boot after router+PC power outage)
	_ = exitAgent.ProbeCapabilities(ctx)

	// Wait for automatic WSS reconnect -> OnConnected pushes subnet + all slots to Hub + Relay!
	waitCond("exit reconnected & Hub subnet updated to 2001:db8:b002::/64", 10*time.Second, func() bool {
		if !hubSvc.Broker().IsOnline(exitEnr.NodeID) {
			return false
		}
		n, err := hubSvc.Repo().GetNode(ctx, exitEnr.NodeID)
		return err == nil && n != nil && n.IPv6Subnet == "2001:db8:b002::/64" && n.IPv6Base == "2001:db8:b002::1"
	})
	waitCond("Hub mirror & Relay proxies updated to 2001:db8:b002::/64 after reconnect", 10*time.Second, func() bool {
		if !checkRelayProxiesInSubnet(newSubnet2) {
			return false
		}
		var rList []model.Proxy
		if _, err := hubSvc.CallNodeJSON(ctx, relayEnr.NodeID, http.MethodGet, "/agent/v1/proxies", nil, &rList); err != nil || len(rList) != 5 {
			return false
		}
		for _, p := range rList {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !newSubnet2.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	})

	// --- Scenario C: IPv6 Node (NodeKindIPv6) prefix changes while disconnected -> reconnect auto-syncs Hub subnet & proxies! ---
	respVT, rawVT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "ipv6-prefix-test",
		"node_kind":   "ipv6",
		"port_start":  54000,
		"max_proxies": 20,
	})
	if respVT.StatusCode != http.StatusCreated {
		t.Fatalf("create ipv6 enroll token: %d %s", respVT.StatusCode, string(rawVT))
	}
	var v6Tok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawVT, &v6Tok)

	v6Agent, err := agent.NewService(ctx, agent.Config{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:c001::/64",
		ListenHost:       "127.0.0.1",
		PortStart:        54000,
		MaxProxies:       20,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewService ipv6: %v", err)
	}
	defer v6Agent.Close()
	if err := v6Agent.Start(ctx); err != nil {
		t.Fatalf("v6Agent.Start: %v", err)
	}
	v6Enr, err := v6Agent.Enroll(ctx, ts.URL, v6Tok.Token)
	if err != nil {
		t.Fatalf("v6Agent.Enroll: %v", err)
	}
	waitCond("ipv6 node online", 6*time.Second, func() bool {
		return hubSvc.Broker().IsOnline(v6Enr.NodeID)
	})

	respB, rawB := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies/bulk", "", sessCookie, csrf, map[string]any{
		"count":     3,
		"protocol":  model.ProtoMixed,
		"ipv6_mode": "random",
	})
	if respB.StatusCode != http.StatusCreated {
		t.Fatalf("bulk create ipv6 proxies failed: %d %s", respB.StatusCode, string(rawB))
	}

	// Disconnect IPv6 node from Hub, change subnet & rebind while offline
	hubSvc.Broker().Disconnect(v6Enr.NodeID)
	waitCond("ipv6 node disconnected", 4*time.Second, func() bool {
		return !hubSvc.Broker().IsOnline(v6Enr.NodeID)
	})
	v6MockDrv := v6Agent.Driver().(*netmgr.MockNetDriver)
	if err := v6MockDrv.SimulateSubnetChange("2001:db8:c002::/64", "2001:db8:c002::1"); err != nil {
		t.Fatalf("v6 SimulateSubnetChange: %v", err)
	}
	rebound, err := v6Agent.CheckAndRebindSubnet(ctx)
	if err != nil || rebound != 3 {
		t.Fatalf("expected 3 ipv6 proxies rebound offline, got rebound=%d err=%v", rebound, err)
	}

	v6NewSub := netip.MustParsePrefix("2001:db8:c002::/64")
	waitCond("ipv6 node reconnected & Hub subnet updated to 2001:db8:c002::/64", 10*time.Second, func() bool {
		if !hubSvc.Broker().IsOnline(v6Enr.NodeID) {
			return false
		}
		n, err := hubSvc.Repo().GetNode(ctx, v6Enr.NodeID)
		return err == nil && n != nil && n.IPv6Subnet == "2001:db8:c002::/64" && n.IPv6Base == "2001:db8:c002::1"
	})
	waitCond("Hub mirror ipv6 proxies updated to 2001:db8:c002::/64", 10*time.Second, func() bool {
		respP, rawP := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies", "", sessCookie, csrf, nil)
		if respP.StatusCode != http.StatusOK {
			return false
		}
		var list []model.HubMirrorProxy
		if err := json.Unmarshal(rawP, &list); err != nil || len(list) != 3 {
			return false
		}
		for _, p := range list {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !v6NewSub.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	})

	// --- Scenario D: Manual Hub "Sync" button on IPv6 Node immediately detects new prefix & rebinds all proxies! ---
	if err := v6MockDrv.SimulateSubnetChange("2001:db8:c003::/64", "2001:db8:c003::1"); err != nil {
		t.Fatalf("v6 SimulateSubnetChange #2: %v", err)
	}
	respSync, rawSync := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/sync", "", sessCookie, csrf, nil)
	if respSync.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/nodes/{id}/sync failed: %d %s", respSync.StatusCode, string(rawSync))
	}
	v6NewSub3 := netip.MustParsePrefix("2001:db8:c003::/64")
	waitCond("Hub ipv6_subnet updated to 2001:db8:c003::/64 after manual Sync", 6*time.Second, func() bool {
		n, err := hubSvc.Repo().GetNode(ctx, v6Enr.NodeID)
		return err == nil && n != nil && n.IPv6Subnet == "2001:db8:c003::/64" && n.IPv6Base == "2001:db8:c003::1"
	})
	waitCond("Hub mirror ipv6 proxies updated to 2001:db8:c003::/64 after manual Sync", 6*time.Second, func() bool {
		respP, rawP := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies", "", sessCookie, csrf, nil)
		if respP.StatusCode != http.StatusOK {
			return false
		}
		var list []model.HubMirrorProxy
		if err := json.Unmarshal(rawP, &list); err != nil || len(list) != 3 {
			return false
		}
		for _, p := range list {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !v6NewSub3.Contains(ip.Unmap()) {
				return false
			}
		}
		return true
	})
}
