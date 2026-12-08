package warp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"v6node/internal/vpnbackend"
)

func TestWARPRegisterAndRealSingBoxCheck(t *testing.T) {
	licCalled := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/reg":
			_, _ = w.Write([]byte(`{
				"id":"dev-test-001",
				"token":"tok-secret-123",
				"account":{"account_type":"free"},
				"config":{
					"client_id":"6hHy",
					"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
					"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.1:2408"}}]
				}
			}`))
		case r.Method == http.MethodPut && r.URL.Path == "/reg/dev-test-001/account":
			licCalled = true
			_, _ = w.Write([]byte(`{"account_type":"unlimited"}`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer ts.Close()

	sec, err := RegisterDevice(context.Background(), ts.Client(), ts.URL, "WARP-PLUS-KEY-1234", "")
	if err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if !licCalled || sec.AccountType != "unlimited" {
		t.Fatalf("expected WARP+ license applied, got licCalled=%v type=%s", licCalled, sec.AccountType)
	}
	if len(sec.Reserved) != 3 || sec.Reserved[0] != 234 || sec.Reserved[1] != 17 || sec.Reserved[2] != 242 {
		t.Fatalf("unexpected reserved bytes: %v", sec.Reserved)
	}
	if !IsWGKey(sec.PrivateKey) {
		t.Fatalf("generated private key invalid: %q", sec.PrivateKey)
	}

	ep, err := sec.BuildEndpoint("162.159.192.1:2408")
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	cfg, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.15",
		ListenPort: 19085,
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
			t.Fatalf("real sing-box check failed for Cloudflare WARP config: %v\n%s", err, string(out))
		}
	}
}

func TestWARPManualParse(t *testing.T) {
	priv, _, err := GenerateWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sec, err := ParseManual(priv, "12, 34, 56", "172.16.0.2", "162.159.193.2:4500")
	if err != nil {
		t.Fatalf("ParseManual: %v", err)
	}
	if sec.Reserved[0] != 12 || sec.Reserved[1] != 34 || sec.Reserved[2] != 56 {
		t.Fatalf("unexpected reserved: %v", sec.Reserved)
	}
	if sec.CustomEndpoint != "162.159.193.2:4500" {
		t.Fatalf("unexpected endpoint: %s", sec.CustomEndpoint)
	}
}
