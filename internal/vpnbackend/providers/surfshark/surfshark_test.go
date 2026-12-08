package surfshark

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"v6node/internal/vpnbackend"
)

func TestSurfsharkParseAndSingBoxCheck(t *testing.T) {
	const samplePriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const samplePub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

	conf := `
[Interface]
PrivateKey = ` + samplePriv + `
Address = 10.64.12.34/16, fd00::1/64
DNS = 162.252.172.57

[Peer]
PublicKey = ` + samplePub + `
Endpoint = jp-tok.prod.surfshark.com:51820
`
	sec, hint, err := ParseCredential(conf, "")
	if err != nil {
		t.Fatalf("ParseCredential conf: %v", err)
	}
	if sec.PrivateKey != samplePriv || sec.Address != "10.64.12.34/16" {
		t.Fatalf("unexpected secret: %+v", sec)
	}
	if hint == "" {
		t.Fatal("expected non-empty hint")
	}
	if strings.Contains(hint, sec.PrivateKey[len(sec.PrivateKey)-6:]) {
		t.Fatalf("key_hint must derive from public key, not expose private key suffix: hint=%q", hint)
	}

	sec2, _, err := ParseCredential(samplePriv, "")
	if err != nil || sec2.Address != DefaultAddress {
		t.Fatalf("expected default address %s, got %+v err=%v", DefaultAddress, sec2, err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"type":"generic","countryCode":"JP","country":"Japan","location":"Tokyo","connectionName":"jp-tok.prod.surfshark.com","pubKey":"` + samplePub + `","tags":[]},
			{"type":"obfuscated","countryCode":"US","country":"United States","location":"NYC","connectionName":"us-nyc.prod.surfshark.com","pubKey":"` + samplePub + `"}
		]`))
	}))
	defer ts.Close()

	cat := NewCatalog(filepath.Join(t.TempDir(), "surfshark-clusters.json"), ts.Client())
	cat.SetClustersURL(ts.URL)
	cat.SetLookupFunc(func(ctx context.Context, host string) ([]string, error) {
		return []string{"198.51.100.77"}, nil
	})

	locs, err := cat.ModelLocations(context.Background())
	if err != nil || len(locs) != 1 || locs[0].Key != "surfshark:jp-tok" {
		t.Fatalf("unexpected locations: %+v err=%v", locs, err)
	}

	ep, err := cat.BuildEndpoint(context.Background(), sec, "surfshark:jp-tok", "198.51.100.77")
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	cfg, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.12",
		ListenPort: 19082,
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
			t.Fatalf("real sing-box check failed for Surfshark config: %v\n%s", err, string(out))
		}
	}
}
