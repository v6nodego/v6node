package agent_test

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/model"
	"v6node/internal/netmgr"
)

func TestIPv6ServicePrefixFlapDebounceAndBatchRebind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc, err := agent.NewService(ctx, agent.Config{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:a000::/64",
		ListenHost:       "127.0.0.1",
		PortStart:        43100,
		MaxProxies:       100,
		PrefixSettleWait: 300 * time.Millisecond,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Provision 50 IPv6 proxies on initial prefix A (2001:db8:a000::/64)
	if _, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          50,
		Protocol:       model.ProtoSOCKS5,
		UsernamePrefix: "flap",
		SamePassword:   "FlapPass123",
	}); err != nil {
		t.Fatalf("BulkCreate: %v", err)
	}

	mockDrv, ok := svc.Driver().(*netmgr.MockNetDriver)
	if !ok {
		t.Fatalf("expected MockNetDriver")
	}

	// Simulate rapid double prefix change: A -> B, then 45ms later (during 120ms settle window) B -> C!
	if err := mockDrv.SimulateSubnetChange("2001:db8:b000::/64", "2001:db8:b000::1"); err != nil {
		t.Fatalf("SimulateSubnetChange B: %v", err)
	}
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = mockDrv.SimulateSubnetChange("2001:db8:c000::/64", "2001:db8:c000::1")
	}()

	rebound, err := svc.CheckAndRebindSubnet(ctx)
	if err != nil {
		t.Fatalf("CheckAndRebindSubnet: %v", err)
	}
	if rebound != 50 {
		t.Fatalf("expected 50 rebound proxies, got %d", rebound)
	}

	pfxC := netip.MustParsePrefix("2001:db8:c000::/64")
	proxies, err := svc.Repo().ListProxies(ctx)
	if err != nil {
		t.Fatalf("ListProxies: %v", err)
	}
	for _, p := range proxies {
		ip, perr := netip.ParseAddr(p.EgressIP)
		if perr != nil || !pfxC.Contains(ip) {
			t.Fatalf("port %d egress %q not in final prefix C", p.Port, p.EgressIP)
		}
		// Generation MUST be 2 (1 initial + 1 single batch rebind directly A -> C, NEVER touched B!)
		if p.Generation != 2 {
			t.Fatalf("port %d expected generation=2 (single coalesced rebind), got %d", p.Port, p.Generation)
		}
	}

	// Verify rotation logs never recorded intermediate prefix B!
	rotLogs, err := svc.Repo().ListRotationLogs(ctx, 0, 200)
	if err != nil {
		t.Fatalf("ListRotationLogs: %v", err)
	}
	if len(rotLogs) != 50 {
		t.Fatalf("expected exactly 50 rotation log entries, got %d", len(rotLogs))
	}
	for _, rl := range rotLogs {
		if strings.HasPrefix(rl.NewIP, "2001:db8:b000:") || strings.HasPrefix(rl.OldIP, "2001:db8:b000:") {
			t.Fatalf("intermediate prefix B leaked into rotation logs: %+v", rl)
		}
	}

	// Verify zero stale managed_addrs remain outside prefix C
	managed, err := svc.Repo().ListManagedAddrs(ctx)
	if err != nil {
		t.Fatalf("ListManagedAddrs: %v", err)
	}
	for _, ma := range managed {
		ip, perr := netip.ParseAddr(ma.IP)
		if perr != nil || !pfxC.Contains(ip) {
			t.Fatalf("stale managed_addr left behind outside C: %+v", ma)
		}
	}

	// Now simulate transient flap C -> D -> C within settle window -> MUST skip rebind completely!
	if err := mockDrv.SimulateSubnetChange("2001:db8:d000::/64", "2001:db8:d000::1"); err != nil {
		t.Fatalf("SimulateSubnetChange D: %v", err)
	}
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = mockDrv.SimulateSubnetChange("2001:db8:c000::/64", "2001:db8:c000::1")
	}()

	rebound2, err := svc.CheckAndRebindSubnet(ctx)
	if err != nil {
		t.Fatalf("CheckAndRebindSubnet revert: %v", err)
	}
	if rebound2 != 0 {
		t.Fatalf("expected 0 rebound proxies when prefix flapped C -> D -> C within settle window, got %d", rebound2)
	}
	proxies2, _ := svc.Repo().ListProxies(ctx)
	for _, p := range proxies2 {
		if p.Generation != 2 {
			t.Fatalf("port %d should stay untouched at generation=2 after C->D->C revert, got %d", p.Port, p.Generation)
		}
	}
}
