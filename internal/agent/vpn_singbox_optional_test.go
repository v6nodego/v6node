package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"v6node/internal/model"
)

func TestVPNServiceBootsWithoutSingBoxForWARPAndRejectsSingBoxProviders(t *testing.T) {
	ctx := context.Background()
	svc, err := NewVPNService(ctx, VPNConfig{
		DataDir:          t.TempDir(),
		SingBoxBin:       filepath.Join(t.TempDir(), "nonexistent-sing-box"),
		ListenHost:       "127.0.0.1",
		PortStart:        62100,
		MaxProxies:       5,
		SkipVersionCheck: false, // explicitly verify non-fatal boot without sing-box
	})
	if err != nil {
		t.Fatalf("expected VPNService to boot without sing-box for WARP/MicroWARP, got error: %v", err)
	}
	defer svc.Close()

	if st := svc.Status(ctx); st.SingBoxVersion != "in-process-only" {
		t.Fatalf("expected singbox_version='in-process-only', got %q", st.SingBoxVersion)
	}

	// Sync a NordVPN lease and verify CreateVPNProxies rejects with clear sing-box error
	nordSec, _ := json.Marshal(map[string]string{"private_key": "dGVzdA=="})
	if err := svc.SyncHubLeases(ctx, []model.VPNAccountLease{{
		ID:                "lease-nord-nosb",
		AccountID:         "acc-nord-nosb",
		AccountName:       "Nord Test",
		Provider:          model.VPNProviderNordVPN,
		SeatBudget:        2,
		PartitionTotal:    1,
		DerivedSecretJSON: string(nordSec),
	}}); err != nil {
		t.Fatalf("SyncHubLeases: %v", err)
	}
	if _, err := svc.CreateVPNProxies(ctx, model.CreateVPNProxyRequest{
		LeaseID:     "lease-nord-nosb",
		LocationKey: "SG:Singapore",
		Count:       1,
		Protocol:    model.ProtoMixed,
	}); err == nil || !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("expected sing-box error for NordVPN without sing-box installed, got: %v", err)
	}
}
