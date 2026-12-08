package expressvpn

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"testing"

	"v6node/internal/vpnbackend"
)

func TestExpressVPNValidateAndCatalog(t *testing.T) {
	if _, _, err := ValidateCredentials("user@example.com", "secret123"); err == nil {
		t.Fatal("expected email username to be rejected")
	}
	sec, hint, err := ValidateCredentials("abcdefgh1234567890abcdef", "myopenpass123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hint != "user …cdef" {
		t.Fatalf("unexpected hint: %s", hint)
	}
	if _, shortHint, err := ValidateCredentials("short", "myopenpass123"); err != nil || shortHint != "user ••••" {
		t.Fatalf("expected short username to be masked, got hint=%q err=%v", shortHint, err)
	}

	cat := NewCatalog()
	locs := cat.ModelLocations()
	if len(locs) < 50 {
		t.Fatalf("expected >=50 bundled ExpressVPN locations, got %d", len(locs))
	}

	cat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
		return []string{"198.51.100.10", "198.51.100.11"}, nil
	})
	ips, err := cat.ResolveServerIPs(context.Background(), locs[0].Key)
	if err != nil || len(ips) != 2 {
		t.Fatalf("expected 2 resolved IPs, got %v err=%v", ips, err)
	}

	ep, err := sec.BuildEndpoint("198.51.100.10")
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	cfg, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.10",
		ListenPort: 19080,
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
			t.Fatalf("real sing-box check failed for ExpressVPN config: %v\n%s", err, string(out))
		}
	}
}
