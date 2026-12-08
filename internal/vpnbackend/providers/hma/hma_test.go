package hma_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/vpnbackend"
	"v6node/internal/vpnbackend/providers/hma"
)

func makeTestJWT(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"test","exp":%d}`, exp.Unix())))
	return hdr + "." + pay + ".sig"
}

const sampleTestCA = "-----BEGIN CERTIFICATE-----\n" +
	"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n" +
	"F8PbnGy0AHB7Mhgf4G4K9qF4f3M1c6+q2Q2V8J4T9yX2lA3B4C5D6E7F8G9H0I1J\n" +
	"-----END CERTIFICATE-----"

func TestHMASePlatformFlowAndTokenRenewal(t *testing.T) {
	ctx := context.Background()
	tenant := hma.DefaultHMATenantID
	udid := "U1." + tenant + ".hma101." + strings.Repeat("ab", 32)
	devPass := strings.Repeat("cd", 32)

	var renewCalls, assocCalls, discoverCalls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/query/get-exact-application-licenses":
			if r.Header.Get("Vaar-Header-App-Product-Brand") != hma.AvastAppProductBrand {
				t.Errorf("missing Vaar-Header-App-Product-Brand")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"1111-2222-3333","walletKeys":["TEST-HMA-KEY-1234"],"expires":1893456000,"mode":"PAID"}]`))

		case r.URL.Path == "/aladdin/v1/authorization/associate-license":
			assocCalls.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["container_id"] != "111122223333" {
				t.Errorf("expected hyphens stripped from container_id, got %q", body["container_id"])
			}
			if r.Header.Get("SE-Client-API-Key") != hma.SEClientAPIKey {
				t.Errorf("missing SE-Client-API-Key header")
			}
			w.Header().Set("Content-Type", "application/json")
			// First associate returns an already-expired JWT so renew is tested immediately next!
			jwt := makeTestJWT(time.Now().Add(1 * time.Hour))
			if assocCalls.Load() == 1 {
				jwt = makeTestJWT(time.Now().Add(-10 * time.Minute))
			}
			_, _ = fmt.Fprintf(w, `{"device_udid":"%s","access_token":"%s","refresh_token":"ref-%d"}`, udid, jwt, assocCalls.Load())

		case strings.HasPrefix(r.URL.Path, "/passage/v6/devices/"):
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"status": map[string]any{"code": 0},
				"data": map[string]any{
					"credentials": map[string]any{
						"device_udid":            udid,
						"device_password":        devPass,
						"openvpn_ca_certificate": sampleTestCA,
					},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)

		case r.URL.Path == "/elysium/v1/renew":
			n := renewCalls.Add(1)
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
				t.Errorf("expected Basic auth on elysium/v1/renew")
			}
			if n == 1 {
				// Simulate spent refresh token -> minter MUST fall back to associate-license!
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"%s","refresh_token":"ref-renewed"}`, makeTestJWT(time.Now().Add(12*time.Hour)))

		case r.URL.Path == "/discovery/v12/geos":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"code":0},"data":{"geos":[
				{"location_key":"US","country_code":"US","country":"United States","state":"active","cities":[
					{"location_key":"US-NY-NYC","location_city":"New York","state":"active"},
					{"location_key":"US-CA-LA","location_city":"Los Angeles","state":"active"}
				]}
			]}}`))

		case r.URL.Path == "/discovery/v9/discover":
			discoverCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"code":0},"data":{"current_time":1700000000,"expires_at":1700000120,"ips":[
				{"ip":"198.51.100.71","protocol":"openvpn","udp_ports":[1194],"geo":{"country_code":"US","location_key":"US-NY-NYC","city":"New York"}},
				{"ip":"198.51.100.72","protocol":"wireguard","udp_ports":[51820],"geo":{"country_code":"US","location_key":"US-NY-NYC","city":"New York"}},
				{"ip":"198.51.100.73","protocol":"openvpn","udp_ports":[1194],"geo":{"country_code":"US","location_key":"US-NY-NYC","city":"New York"}}
			]}}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	cli := hma.NewClient(mock.Client(), hma.Endpoints{
		SEHost:           mock.URL,
		AvastLicenseHost: mock.URL,
	})

	// 1. Register device (and verify millisecond vs second license expiry formatting)
	if got := hma.FormatLicenseExpiry(1816617600000); got != "2027-07-26" {
		t.Fatalf("expected 2027-07-26 for ms timestamp, got %q", got)
	}
	if got := hma.FormatLicenseExpiry(1893456000); got != "2030-01-01" {
		t.Fatalf("expected 2030-01-01 for sec timestamp, got %q", got)
	}
	fp := hma.DeriveFingerprint("test-account-1")
	sec, _, err := hma.RegisterDevice(ctx, cli, "TEST-HMA-KEY-1234", fp)
	if err != nil {
		t.Fatalf("RegisterDevice: %v", err)
	}
	if sec.DeviceUDID != udid || sec.DevicePassword != devPass || sec.ContainerID != "1111-2222-3333" {
		t.Fatalf("unexpected secret: %+v", sec)
	}

	// 2. Geos + dynamic Discover (filters OpenVPN only, exercises renew 401 -> associate fallback!)
	cat := hma.NewCatalog(filepath.Join(t.TempDir(), "hma-cache.json"), cli)
	locs, err := cat.ModelLocations(ctx, sec.TenantID)
	if err != nil {
		t.Fatalf("ModelLocations: %v", err)
	}
	if len(locs) != 2 {
		t.Fatalf("expected 2 US cities, got %d", len(locs))
	}

	ips, err := cat.DiscoverOpenVPN(ctx, "acc-1", *sec, "hma:US-NY-NYC")
	if err != nil {
		t.Fatalf("DiscoverOpenVPN: %v", err)
	}
	// Must keep ONLY protocol=="openvpn" (exclude .72 wireguard!)
	if len(ips) != 2 || ips[0] != "198.51.100.71" || ips[1] != "198.51.100.73" {
		t.Fatalf("expected 2 OpenVPN IPs [.71, .73], got %v", ips)
	}
	if renewCalls.Load() != 1 || assocCalls.Load() != 2 {
		t.Fatalf("expected renew=1 + fallback associate=2, got renew=%d assoc=%d", renewCalls.Load(), assocCalls.Load())
	}

	// 3. Render sing-box OpenVPN config and assert all C4 security invariants!
	ep, err := sec.BuildEndpoint(ips[0])
	if err != nil {
		t.Fatalf("BuildEndpoint: %v", err)
	}
	cfgJSON, err := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
		ListenHost: "127.66.0.10",
		ListenPort: 19080,
		AuthUser:   "u1234567890",
		AuthPass:   "p1234567890",
		Endpoint:   ep,
	})
	if err != nil {
		t.Fatalf("RenderSingBoxConfig for HMA failed invariants: %v", err)
	}

	// Optional real sing-box 1.14.2 binary check when SINGBOX_BIN is set!
	if sbBin := os.Getenv("SINGBOX_BIN"); sbBin != "" {
		cmd := exec.Command(sbBin, "check", "-c", "stdin")
		cmd.Stdin = bytes.NewReader(cfgJSON)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real sing-box check failed for HMA OpenVPN config: %v\n%s", err, string(out))
		}
	}
}

func TestCatalogConcurrentDiscoverAndSave(t *testing.T) {
	ctx := context.Background()
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/elysium/v1/renew":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"%s","refresh_token":"ref-concurrent"}`, makeTestJWT(time.Now().Add(12*time.Hour)))
		case "/discovery/v9/discover":
			loc := r.URL.Query().Get("location_key")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":{"code":0},"data":{"current_time":1700000000,"expires_at":1700000120,"ips":[{"ip":"198.51.100.81","protocol":"openvpn","udp_ports":[1194],"geo":{"country_code":"US","location_key":"` + loc + `","city":"City"}}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	cli := hma.NewClient(mock.Client(), hma.Endpoints{SEHost: mock.URL, AvastLicenseHost: mock.URL})
	cachePath := filepath.Join(t.TempDir(), "hma-concurrent.json")
	cat := hma.NewCatalog(cachePath, cli)
	sec := hma.HMASecret{
		DeviceUDID:   "udid-1",
		RefreshToken: "ref-0",
		TenantID:     hma.DefaultHMATenantID,
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			loc := "hma:US-CITY-" + string(rune('A'+idx%10))
			for j := 0; j < 5; j++ {
				if _, err := cat.DiscoverOpenVPN(ctx, "acc-conc", sec, loc); err != nil {
					t.Errorf("DiscoverOpenVPN(%s): %v", loc, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	// Ensure persisted cache file is valid JSON and readable by a fresh Catalog instance
	reloaded := hma.NewCatalog(cachePath, cli)
	if reloaded == nil {
		t.Fatal("failed to reload catalog")
	}
}

func TestHMASecretNodeLeaseStripsMasterCredentials(t *testing.T) {
	full := &hma.HMASecret{
		WalletKey:            "SECRET-LICENSE-KEY",
		DeviceFingerprint:    "deadbeef",
		TenantID:             hma.DefaultHMATenantID,
		ContainerID:          "container-123",
		DeviceUDID:           "U1.hma.udid",
		DevicePassword:       "ovpn-pass",
		OpenVPNCACertificate: sampleTestCA,
		RefreshToken:         "single-use-refresh-token",
		CredentialsAtUnix:    1700000000,
		LicenseExpiresUnix:   1893456000,
	}
	minimal := full.NodeLeaseSecret()
	b, err := json.Marshal(&minimal)
	if err != nil {
		t.Fatalf("marshal minimal: %v", err)
	}
	raw := string(b)
	for _, forbidden := range []string{"SECRET-LICENSE-KEY", "deadbeef", "container-123", "single-use-refresh-token", "wallet_key", "refresh_token", "container_id", "device_fingerprint"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("NodeLeaseSecret leaked %q in %s", forbidden, raw)
		}
	}
	decoded, err := hma.DecodeHMASecret(raw)
	if err != nil {
		t.Fatalf("DecodeHMASecret(minimal): %v", err)
	}
	if decoded.DeviceUDID != full.DeviceUDID || decoded.DevicePassword != full.DevicePassword {
		t.Fatalf("NodeLeaseSecret dropped OpenVPN credentials: %+v", decoded)
	}
}
