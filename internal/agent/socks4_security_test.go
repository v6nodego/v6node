package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/model"
	"v6node/internal/vpnbackend"
	fileprovider "v6node/internal/vpnbackend/providers/file"
)

func TestSOCKS4GeneratesRandomUsernameOnIPv6CreateAndBulk(t *testing.T) {
	ctx := context.Background()
	svc, err := agent.NewService(ctx, agent.Config{
		DataDir:    t.TempDir(),
		DriverMode: "mock",
		ListenHost: "127.0.0.1",
		PortStart:  55000,
		MaxProxies: 10,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer svc.Close()

	// Single create without username must generate >=16 char random username and empty password
	res, err := svc.CreateProxy(ctx, model.CreateProxyRequest{
		Protocol: model.ProtoSOCKS4,
	})
	if err != nil {
		t.Fatalf("CreateProxy socks4: %v", err)
	}
	p := res.Proxy
	if len(p.Username) < 16 {
		t.Fatalf("expected random username len >= 16 for socks4, got %q", p.Username)
	}
	if p.Username == fmt.Sprintf("u%d", p.Port) {
		t.Fatalf("socks4 username must not be predictable %q", p.Username)
	}
	if p.Password != "" {
		t.Fatalf("expected empty password for socks4, got %q", p.Password)
	}

	// Bulk create without username prefix must generate distinct random >=16 char usernames and empty password
	bulkRes, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:          2,
		Protocol:       model.ProtoSOCKS4,
		RandomPassword: true,
	})
	if err != nil {
		t.Fatalf("BulkCreate socks4: %v", err)
	}
	if len(bulkRes.Proxies) != 2 {
		t.Fatalf("expected 2 bulk proxies, got %d", len(bulkRes.Proxies))
	}
	if len(bulkRes.Proxies[0].Username) < 16 || len(bulkRes.Proxies[1].Username) < 16 {
		t.Fatalf("expected random usernames >=16 chars, got %q, %q", bulkRes.Proxies[0].Username, bulkRes.Proxies[1].Username)
	}
	if bulkRes.Proxies[0].Username == bulkRes.Proxies[1].Username {
		t.Fatalf("expected distinct random usernames, both got %q", bulkRes.Proxies[0].Username)
	}
	if bulkRes.Proxies[0].Password != "" || bulkRes.Proxies[1].Password != "" {
		t.Fatalf("expected empty password for socks4 bulk proxies, got %q, %q", bulkRes.Proxies[0].Password, bulkRes.Proxies[1].Password)
	}

	// Explicit username must still be honored
	explicitRes, err := svc.CreateProxy(ctx, model.CreateProxyRequest{
		Protocol: model.ProtoSOCKS4,
		Username: "customsocks4user",
	})
	if err != nil {
		t.Fatalf("CreateProxy socks4 explicit: %v", err)
	}
	if explicitRes.Proxy.Username != "customsocks4user" {
		t.Fatalf("expected explicit username, got %q", explicitRes.Proxy.Username)
	}
}

type noopTunnelRunner struct{}

func (noopTunnelRunner) Start(ctx context.Context, configJSON []byte) (vpnbackend.TunnelProcess, error) {
	return nil, context.Canceled
}

func TestSOCKS4GeneratesRandomUsernameOnVPNCreate(t *testing.T) {
	ctx := context.Background()
	svc, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        56000,
		MaxProxies:       10,
		ProcessRunner:    noopTunnelRunner{},
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer svc.Close()

	wgConf := `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.5.0.2/32
MTU = 1280

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0
`
	fsec, err := fileprovider.ParseConfigAuto(wgConf, "", "", "US", "New York")
	if err != nil {
		t.Fatalf("ParseConfigAuto: %v", err)
	}
	secBytes, _ := json.Marshal(fsec)
	lease := model.VPNAccountLease{
		ID:                "lease-socks4-test",
		AccountID:         "acc-1",
		AccountName:       "file-test",
		Provider:          model.VPNProviderFile,
		SeatBudget:        2,
		PartitionIndex:    0,
		PartitionTotal:    1,
		Rev:               1,
		Owner:             "hub",
		DerivedSecretJSON: string(secBytes),
		UpdatedAt:         time.Now().UTC(),
	}
	if err := svc.SyncHubLeases(ctx, []model.VPNAccountLease{lease}); err != nil {
		t.Fatalf("SyncHubLeases: %v", err)
	}

	res, err := svc.CreateVPNProxies(ctx, model.CreateVPNProxyRequest{
		Protocol:    model.ProtoSOCKS4,
		LeaseID:     lease.ID,
		LocationKey: fsec.Location(lease.AccountID, lease.AccountName).Key,
	})
	if err != nil {
		t.Fatalf("VPN CreateProxy socks4: %v", err)
	}
	p := res.Proxy
	if len(p.Username) < 16 {
		t.Fatalf("expected random username len >= 16 for VPN socks4, got %q", p.Username)
	}
	if strings.HasPrefix(p.Username, "vpn") && p.Username == fmt.Sprintf("vpn%d", p.Port) {
		t.Fatalf("VPN socks4 username must not be predictable %q", p.Username)
	}
	if p.Password != "" {
		t.Fatalf("expected empty password for VPN socks4, got %q", p.Password)
	}
}
