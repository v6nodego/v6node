package agent_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/model"
	"v6node/internal/vpnbackend"
	fileprovider "v6node/internal/vpnbackend/providers/file"
)

func TestSOCKS4RejectedOnIPv6CreateAndBulk(t *testing.T) {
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

	if _, err := svc.CreateProxy(ctx, model.CreateProxyRequest{
		Protocol: "socks4",
	}); err == nil {
		t.Fatal("expected CreateProxy to reject socks4")
	}

	if _, err := svc.BulkCreate(ctx, model.BulkCreateRequest{
		Count:    2,
		Protocol: "socks4",
	}); err == nil {
		t.Fatal("expected BulkCreate to reject socks4")
	}
}

type noopTunnelRunner struct{}

func (noopTunnelRunner) Start(ctx context.Context, configJSON []byte) (vpnbackend.TunnelProcess, error) {
	return nil, context.Canceled
}

func TestSOCKS4RejectedOnVPNCreate(t *testing.T) {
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

	if _, err := svc.CreateVPNProxies(ctx, model.CreateVPNProxyRequest{
		Protocol:    "socks4",
		LeaseID:     lease.ID,
		LocationKey: fsec.Location(lease.AccountID, lease.AccountName).Key,
	}); err == nil {
		t.Fatal("expected CreateVPNProxies to reject socks4")
	}
}
