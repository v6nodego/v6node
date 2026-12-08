package zoogvpn

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"

	"v6node/internal/vpnbackend"
)

func TestZoogVPNValidateAndCatalog(t *testing.T) {
	if _, err := ValidateCredentials("", "pass"); err == nil {
		t.Fatal("expected empty username error")
	}
	sec, err := ValidateCredentials("zooguser@example.com", "zoogpass123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cat := NewCatalog()
	locs := cat.ModelLocations()
	if len(locs) < 30 {
		t.Fatalf("expected >=30 bundled ZoogVPN locations, got %d", len(locs))
	}

	cat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
		return []string{"203.0.113.20"}, nil
	})
	ips, err := cat.ResolveServerIPs(context.Background(), locs[0].Key)
	if err != nil || len(ips) != 1 || ips[0] != "203.0.113.20" {
		t.Fatalf("unexpected resolved IPs: %v err=%v", ips, err)
	}

	ep, err := sec.BuildEndpoint("203.0.113.20")
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	cfg, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.11",
		ListenPort: 19081,
		AuthUser:   "u1234567",
		AuthPass:   "p1234567",
		Endpoint:   ep,
	})
	if err != nil {
		t.Fatalf("RenderSingBoxConfig: %v", err)
	}

	if sb := os.Getenv("SINGBOX_BIN"); sb != "" {
		cmd := exec.Command(sb, "check", "-c", "stdin")
		cmd.Stdin = bytes.NewReader(cfg)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real sing-box check failed for ZoogVPN config: %v\n%s", err, string(out))
		}
	}
}
