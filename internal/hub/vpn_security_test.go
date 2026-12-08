package hub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
)

func TestVPNAPI_ScopedAPIKeyIDOR(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminIDOR123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminIDOR123!",
	})
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct{ CSRFToken string `json:"csrf_token"` }
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	// Enroll 2 VPN nodes (nodeA and nodeB)
	enrollVPN := func(name string, portStart int) string {
		_, rawTok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
			"name": name, "node_kind": "vpn", "port_start": portStart, "max_proxies": 5,
		})
		var tokResp struct{ Token string `json:"token"` }
		_ = json.Unmarshal(rawTok, &tokResp)

		vSvc, err := agent.NewVPNService(ctx, agent.VPNConfig{
			DataDir:          t.TempDir(),
			ListenHost:       "127.0.0.1",
			PortStart:        portStart,
			MaxProxies:       5,
			ProcessRunner:    &fakeSingBoxRunner{},
			SkipVersionCheck: true,
		})
		if err != nil {
			t.Fatalf("NewVPNService %s: %v", name, err)
		}
		t.Cleanup(func() { _ = vSvc.Close() })
		if err := vSvc.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		enr, err := vSvc.Enroll(ctx, ts.URL, tokResp.Token)
		if err != nil {
			t.Fatalf("enroll %s: %v", name, err)
		}
		return enr.NodeID
	}

	nodeA := enrollVPN("vps-vpn-a", 62100)
	nodeB := enrollVPN("vps-vpn-b", 62200)

	// Create 1 VPN account (file provider) and assign leases to both nodeA and nodeB
	wgConf := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.5.0.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 198.51.100.10:51820\nAllowedIPs = 0.0.0.0/0\n"
	respAcc, rawAcc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts", "", sessCookie, csrf, map[string]any{
		"name":           "wg-shared",
		"provider":       "file",
		"config_content": wgConf,
		"max_concurrent": 4,
	})
	if respAcc.StatusCode != http.StatusCreated {
		t.Fatalf("create vpn account: %d %s", respAcc.StatusCode, string(rawAcc))
	}
	var acc model.VPNAccount
	_ = json.Unmarshal(rawAcc, &acc)

	for _, nid := range []string{nodeA, nodeB} {
		respL, rawL := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/leases", "", sessCookie, csrf, map[string]any{
			"node_id": nid, "seat_budget": 2,
		})
		if respL.StatusCode != http.StatusCreated {
			t.Fatalf("lease %s: %d %s", nid, respL.StatusCode, string(rawL))
		}
	}

	// Create a readonly API key scoped ONLY to nodeA
	respKey, rawKey := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, csrf, map[string]any{
		"name":     "scoped-ro-a",
		"scopes":   []string{model.ScopeReadonly},
		"node_ids": []string{nodeA},
	})
	if respKey.StatusCode != http.StatusCreated {
		t.Fatalf("create scoped key: %d %s", respKey.StatusCode, string(rawKey))
	}
	var keyResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rawKey, &keyResp)
	if keyResp.Secret == "" {
		t.Fatalf("empty secret: %s", string(rawKey))
	}

	// 1. Scoped key MUST get 403 on fleet-wide /vpn/accounts and /vpn/accounts/{id}/locations
	r1, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts", keyResp.Secret, nil, "", nil)
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/v1/vpn/accounts for scoped key, got %d", r1.StatusCode)
	}
	r2, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/locations", keyResp.Secret, nil, "", nil)
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/v1/vpn/accounts/{id}/locations for scoped key, got %d", r2.StatusCode)
	}

	// 2. Scoped key MUST get 403 when querying nodeB's leases explicitly
	r3, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/leases?node_id="+nodeB, keyResp.Secret, nil, "", nil)
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /api/v1/vpn/leases?node_id=nodeB for nodeA-scoped key, got %d", r3.StatusCode)
	}

	// 3. Scoped key querying /api/v1/vpn/leases without filter MUST only see nodeA's leases
	r4, rawLeases := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/leases", keyResp.Secret, nil, "", nil)
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/vpn/leases, got %d: %s", r4.StatusCode, string(rawLeases))
	}
	var leases []model.VPNAccountLease
	_ = json.Unmarshal(rawLeases, &leases)
	if len(leases) != 1 || leases[0].NodeID != nodeA {
		t.Fatalf("expected only nodeA lease, got %+v", leases)
	}

	// 4. Scoped key querying nodeA explicitly MUST succeed
	r5, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/leases?node_id="+nodeA, keyResp.Secret, nil, "", nil)
	if r5.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /api/v1/vpn/leases?node_id=nodeA, got %d", r5.StatusCode)
	}

	// 5. Unrestricted readonly key still sees accounts and all leases
	respUnr, rawUnr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, csrf, map[string]any{
		"name":   "unrestricted-ro",
		"scopes": []string{model.ScopeReadonly},
	})
	if respUnr.StatusCode != http.StatusCreated {
		t.Fatalf("create unrestricted key: %d", respUnr.StatusCode)
	}
	var unrResp struct{ Secret string `json:"secret"` }
	_ = json.Unmarshal(rawUnr, &unrResp)

	r6, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/accounts", unrResp.Secret, nil, "", nil)
	if r6.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for unrestricted readonly key on /vpn/accounts, got %d", r6.StatusCode)
	}
	r7, rawAll := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/vpn/leases", unrResp.Secret, nil, "", nil)
	if r7.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for unrestricted readonly key on /vpn/leases, got %d", r7.StatusCode)
	}
	var allLeases []model.VPNAccountLease
	_ = json.Unmarshal(rawAll, &allLeases)
	if len(allLeases) != 2 {
		t.Fatalf("expected 2 leases for unrestricted key, got %d", len(allLeases))
	}

	// 6. seat_budget integer overflow must be rejected cleanly
	respOv, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/vpn/accounts/"+acc.ID+"/leases", "", sessCookie, csrf, map[string]any{
		"node_id": nodeA, "seat_budget": int(^uint(0) >> 1), // MaxInt
	})
	if respOv.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on seat_budget overflow, got %d", respOv.StatusCode)
	}

	// 7. public_api_url with shell injection payload must be rejected
	respInj, _ := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/settings", "", sessCookie, csrf, map[string]any{
		"public_api_url": "https://api.example.com;id",
	})
	if respInj.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malicious public_api_url, got %d", respInj.StatusCode)
	}

	// 8. Enroll token must NOT be consumed when submitted with wrong node_kind
	_, rawV6Tok := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name": "vps-kind-check", "node_kind": "ipv6", "port_start": 60500, "max_proxies": 10,
	})
	var v6Tok struct{ Token string `json:"token"` }
	_ = json.Unmarshal(rawV6Tok, &v6Tok)

	// Wrong kind (vpn) -> rejected
	rWrong, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/agent/enroll", "", nil, "", model.EnrollRequest{
		Token:        v6Tok.Token,
		NodeKind:     model.NodeKindVPN,
		PublicKeyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if rWrong.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on mismatched enroll kind, got %d", rWrong.StatusCode)
	}
	// Right kind (ipv6) with SAME token -> must still succeed (not wasted!)
	rRight, rawRight := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/agent/enroll", "", nil, "", model.EnrollRequest{
		Token:        v6Tok.Token,
		NodeKind:     model.NodeKindIPv6,
		PublicKeyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	})
	if rRight.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when retrying unconsumed token with correct kind, got %d: %s", rRight.StatusCode, string(rawRight))
	}
}
