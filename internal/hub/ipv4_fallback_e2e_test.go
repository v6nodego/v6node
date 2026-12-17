package hub_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/netmgr"
)

func TestIPv4OnlyFallbackToIPv6HotUpgradeE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminV4Fallback123!",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminV4Fallback123!",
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

	// Create enroll token for IPv6 node
	respTok, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "vps-ipv4-first",
		"node_kind":   "ipv6",
		"port_start":  62800,
		"max_proxies": 30,
	})
	if respTok.StatusCode != http.StatusCreated {
		t.Fatalf("enroll-token failed: %d %s", respTok.StatusCode, string(rawTok))
	}
	var tokOut struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawTok, &tokOut)

	// Start IPv6 node booted in ipv4-only fallback mode
	var ipv6Ready atomic.Bool
	nodeSvc, err := agent.NewService(ctx, agent.Config{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverAuto,
		InitialDriver:    netmgr.NewIPv4OnlyDriver("eth0", "no ipv6 yet"),
		ListenHost:       "127.0.0.1",
		PortStart:        62800,
		MaxProxies:       30,
		IPv4Public:       "127.0.0.1",
		AllowInsecureHub: true,
		PrefixSettleWait: 10 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		UpgradeDriverFn: func(_ context.Context) (netmgr.NetDriver, error) {
			if !ipv6Ready.Load() {
				return nil, errors.New("no ipv6 yet")
			}
			return netmgr.NewMockNetDriver("2001:db8:f123::/64", "2001:db8:f123::1", "127.0.0.1")
		},
	})
	if err != nil {
		t.Fatalf("NewService node: %v", err)
	}
	defer nodeSvc.Close()
	if err := nodeSvc.Start(ctx); err != nil {
		t.Fatalf("nodeSvc.Start: %v", err)
	}
	enr, err := nodeSvc.Enroll(ctx, ts.URL, tokOut.Token)
	if err != nil {
		t.Fatalf("nodeSvc.Enroll: %v", err)
	}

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
	waitCond("node online", 6*time.Second, func() bool {
		return hubSvc.Broker().IsOnline(enr.NodeID)
	})

	// Hub should reflect ipv4-only driver & empty subnet (never "invalid Prefix")
	n, err := hubSvc.Repo().GetNode(ctx, enr.NodeID)
	if err != nil || n == nil {
		t.Fatalf("GetNode: %v", err)
	}
	if n.Driver != model.DriverIPv4Only || n.IPv6Subnet != "" {
		t.Fatalf("expected hub node driver=ipv4-only subnet='', got driver=%q subnet=%q", n.Driver, n.IPv6Subnet)
	}

	// Provision 3 -64 proxies via Hub API while node is ipv4-only
	respBulk, rawBulk := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/proxies/bulk", "", sessCookie, csrf, map[string]any{
		"count":           3,
		"protocol":        model.ProtoMixed,
		"username_prefix": "u",
		"same_password":   "PassV4Fallback1",
		"egress_mode":     "64",
	})
	if respBulk.StatusCode != http.StatusCreated {
		t.Fatalf("bulk create -64 via Hub failed: %d %s", respBulk.StatusCode, string(rawBulk))
	}

	// Simulate IPv6 becoming available on the VPS and click Hub "Sync / Kiểm tra IPv6 ngay"
	ipv6Ready.Store(true)
	respSync, rawSync := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enr.NodeID+"/sync", "", sessCookie, csrf, nil)
	if respSync.StatusCode != http.StatusOK {
		t.Fatalf("Hub sync failed: %d %s", respSync.StatusCode, string(rawSync))
	}

	wantPfx := netip.MustParsePrefix("2001:db8:f123::/64")
	waitCond("Hub reflects upgraded IPv6 driver & subnet", 6*time.Second, func() bool {
		cur, gerr := hubSvc.Repo().GetNode(ctx, enr.NodeID)
		return gerr == nil && cur != nil && cur.Driver == model.DriverMock && cur.IPv6Subnet == "2001:db8:f123::/64"
	})

	waitCond("Hub mirror proxies received real IPv6 addresses", 6*time.Second, func() bool {
		mProxies, perr := hubSvc.Repo().GetNodeProxiesDecrypted(ctx, enr.NodeID)
		if perr != nil || len(mProxies) != 3 {
			return false
		}
		for _, p := range mProxies {
			ip, err := netip.ParseAddr(p.EgressIP)
			if err != nil || !wantPfx.Contains(ip) {
				return false
			}
		}
		return true
	})

	// Also verify Hub recorded an info alert announcing the automatic upgrade from IPv4-only
	alerts, err := hubSvc.Repo().ListAlerts(ctx, 20)
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	foundUpgradeAlert := false
	for _, a := range alerts {
		if a.NodeID == enr.NodeID && a.Severity == "info" && strings.Contains(a.Message, "IPv4-only") {
			foundUpgradeAlert = true
			break
		}
	}
	if !foundUpgradeAlert {
		t.Fatalf("expected info alert about IPv4-only -> IPv6 upgrade, got alerts: %+v", alerts)
	}
}
