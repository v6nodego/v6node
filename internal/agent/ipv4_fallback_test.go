package agent_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/model"
	"v6node/internal/netmgr"
)

func TestIPv4OnlyFallbackAndAutoIPv6HotUpgrade(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ipv6Ready atomic.Bool
	svc, err := agent.NewService(ctx, agent.Config{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverAuto,
		InitialDriver:    netmgr.NewIPv4OnlyDriver("eth0", "no default IPv6 route found"),
		ListenHost:       "127.0.0.1",
		PortStart:        62700,
		MaxProxies:       50,
		PrefixSettleWait: 10 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		UpgradeDriverFn: func(_ context.Context) (netmgr.NetDriver, error) {
			if !ipv6Ready.Load() {
				return nil, errors.New("no default IPv6 route found")
			}
			return netmgr.NewMockNetDriver("2001:db8:f00d::/64", "2001:db8:f00d::1", "127.0.0.1")
		},
	})
	if err != nil {
		t.Fatalf("NewService ipv4-only fallback: %v", err)
	}
	defer svc.Close()

	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	svc.SSRF().SetAllowLoopbackForTests(true)

	st := svc.Status(ctx)
	if st.Driver != model.DriverIPv4Only {
		t.Fatalf("expected driver=%q, got %q", model.DriverIPv4Only, st.Driver)
	}
	if st.IPv6Subnet != "" || st.IPv6Base != "" {
		t.Fatalf("expected empty IPv6Subnet/IPv6Base in ipv4-only mode, got subnet=%q base=%q", st.IPv6Subnet, st.IPv6Base)
	}

	// Strict -6 must be rejected while VPS lacks IPv6
	if _, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          1,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "strict6",
		SamePassword:   "TestPass123",
		EgressMode:     "6",
	}); err == nil {
		t.Fatalf("expected strict -6 creation to fail in ipv4-only mode")
	}

	// Create 3 proxies in -64 mode (temporarily runs on IPv4, auto-upgrades when IPv6 arrives)
	res64, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          3,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "dual",
		SamePassword:   "TestPass123",
		EgressMode:     "64",
	})
	if err != nil {
		t.Fatalf("BulkCreate -64 in ipv4-only mode: %v", err)
	}
	if len(res64.Proxies) != 3 {
		t.Fatalf("expected 3 -64 proxies, got %d", len(res64.Proxies))
	}
	for _, p := range res64.Proxies {
		if p.EgressFamily != model.FamilyIPv6 || !p.IPv4Fallback || p.EgressIP != "" {
			t.Fatalf("unexpected -64 proxy state in ipv4-only mode: %+v", p)
		}
	}

	// Create 2 pure -4 proxies
	res4, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          2,
		Protocol:       model.ProtoHTTP,
		UsernamePrefix: "v4only",
		SamePassword:   "TestPass123",
		EgressMode:     "4",
	})
	if err != nil {
		t.Fatalf("BulkCreate -4 in ipv4-only mode: %v", err)
	}
	if len(res4.Proxies) != 2 {
		t.Fatalf("expected 2 -4 proxies, got %d", len(res4.Proxies))
	}

	// Create 1 -46 proxy
	res46, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          1,
		Protocol:       model.ProtoMixed,
		UsernamePrefix: "v46",
		SamePassword:   "TestPass123",
		EgressMode:     "46",
	})
	if err != nil {
		t.Fatalf("BulkCreate -46 in ipv4-only mode: %v", err)
	}
	if len(res46.Proxies) != 1 {
		t.Fatalf("expected 1 -46 proxy, got %d", len(res46.Proxies))
	}

	// Verify real HTTP proxy request succeeds immediately through a -64 proxy over IPv4 fallback!
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ipv4-fallback-ok"))
	}))
	defer targetSrv.Close()

	p64 := res64.Proxies[0]
	proxyURL, err := url.Parse(fmt.Sprintf("http://%s:%s@127.0.0.1:%d", p64.Username, p64.Password, p64.Port))
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	httpCli := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := httpCli.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("HTTP GET through -64 proxy in ipv4-only mode failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ipv4-fallback-ok" {
		t.Fatalf("unexpected proxy response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Periodic check while IPv6 is still unavailable must be a silent no-op
	if rebound, err := svc.CheckAndRebindSubnet(ctx); err != nil || rebound != 0 {
		t.Fatalf("expected silent no-op while IPv6 unavailable, got rebound=%d err=%v", rebound, err)
	}
	if svc.Status(ctx).Driver != model.DriverIPv4Only {
		t.Fatalf("expected driver to stay ipv4-only")
	}

	// Now ISP / VPS provider enables IPv6 /64 -> hot-upgrade automatically!
	ipv6Ready.Store(true)
	rebound, err := svc.CheckAndRebindSubnet(ctx)
	if err != nil {
		t.Fatalf("CheckAndRebindSubnet hot-upgrade failed: %v", err)
	}
	// 3 (-64) + 1 (-46) = 4 proxies should automatically receive real IPv6 addresses
	if rebound != 4 {
		t.Fatalf("expected 4 proxies auto-upgraded to IPv6, got %d", rebound)
	}

	stAfter := svc.Status(ctx)
	if stAfter.Driver != model.DriverMock {
		t.Fatalf("expected upgraded driver=%q, got %q", model.DriverMock, stAfter.Driver)
	}
	if stAfter.IPv6Subnet != "2001:db8:f00d::/64" {
		t.Fatalf("expected upgraded subnet 2001:db8:f00d::/64, got %q", stAfter.IPv6Subnet)
	}

	wantPfx := netip.MustParsePrefix("2001:db8:f00d::/64")
	allProxies, err := svc.Repo().ListProxies(ctx)
	if err != nil {
		t.Fatalf("ListProxies: %v", err)
	}
	v6Assigned := 0
	v4Preserved := 0
	for _, p := range allProxies {
		if p.EgressFamily == model.FamilyIPv4 && !p.IPv4Fallback {
			// Pure -4 proxy MUST remain IPv4!
			if ip, perr := netip.ParseAddr(p.EgressIP); perr == nil && ip.Is6() {
				t.Fatalf("pure -4 proxy on port %d unexpectedly received IPv6 %q", p.Port, p.EgressIP)
			}
			v4Preserved++
		} else {
			ip, perr := netip.ParseAddr(p.EgressIP)
			if perr != nil || !wantPfx.Contains(ip) {
				t.Fatalf("proxy on port %d (%s, fallback=%v) expected IPv6 in %s, got %q",
					p.Port, p.EgressFamily, p.IPv4Fallback, wantPfx, p.EgressIP)
			}
			v6Assigned++
		}
	}
	if v6Assigned != 4 || v4Preserved != 2 {
		t.Fatalf("expected 4 IPv6-upgraded and 2 IPv4-preserved proxies, got v6=%d v4=%d", v6Assigned, v4Preserved)
	}

	// Strict -6 creation must now succeed!
	if _, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          1,
		Protocol:       model.ProtoSOCKS5,
		UsernamePrefix: "strict6now",
		SamePassword:   "TestPass123",
		EgressMode:     "6",
	}); err != nil {
		t.Fatalf("strict -6 creation should succeed after IPv6 hot-upgrade: %v", err)
	}
}
