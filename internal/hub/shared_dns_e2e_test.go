package hub_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"v6node/internal/auth"
	"v6node/internal/hub"
	"v6node/internal/model"
)

type trackingCFDNS struct {
	mu      sync.Mutex
	upserts []struct{ ZoneID, FQDN, IPv4, ExistingID string }
	deletes []struct{ ZoneID, RecordID string }
	nextID  int
}

func (m *trackingCFDNS) UpsertARecord(ctx context.Context, apiToken, zoneID, fqdn, ipv4, existingRecordID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upserts = append(m.upserts, struct{ ZoneID, FQDN, IPv4, ExistingID string }{zoneID, fqdn, ipv4, existingRecordID})
	if existingRecordID != "" {
		return existingRecordID, nil
	}
	m.nextID++
	return "cf_rec_" + string(rune('0'+m.nextID)), nil
}

func (m *trackingCFDNS) DeleteRecord(ctx context.Context, apiToken, zoneID, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deletes = append(m.deletes, struct{ ZoneID, RecordID string }{zoneID, recordID})
	return nil
}

func TestSharedVPSDomainAcrossRelayVPNAndIPv6E2E(t *testing.T) {
	ctx := context.Background()
	cf := &trackingCFDNS{}

	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminDNS123!",
		DNSClient:     cf,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminDNS123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", resp.StatusCode, string(raw))
	}
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(raw, &loginBody)
	csrf := loginBody.CSRFToken

	// Create Cloudflare domain zone
	respD, rawD := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/domains", "", sessCookie, csrf, map[string]any{
		"zone_name": "proxy.example.com",
		"zone_id":   "zone_sg_01",
		"cf_token":  "cf_test_token",
		"auto_ddns": true,
	})
	if respD.StatusCode != http.StatusCreated {
		t.Fatalf("create domain: %d %s", respD.StatusCode, string(rawD))
	}
	var dom model.HubDomain
	_ = json.Unmarshal(rawD, &dom)

	enroll := func(name, kind, machineID, ipv4 string, portStart int) string {
		t.Helper()
		respT, rawT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
			"name":        name,
			"node_kind":   kind,
			"port_start":  portStart,
			"max_proxies": 100,
		})
		if respT.StatusCode != http.StatusCreated {
			t.Fatalf("enroll-token %s: %d %s", name, respT.StatusCode, string(rawT))
		}
		var tok struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawT, &tok)
		pub, _, _ := auth.GenerateEd25519Key()
		enr, err := hubSvc.EnrollNode(ctx, model.EnrollRequest{
			Token:        tok.Token,
			NodeKind:     kind,
			PublicKeyB64: base64.StdEncoding.EncodeToString(ed25519.PublicKey(pub)),
			MachineID:    machineID,
			BootID:       "boot-1",
			IPv4Public:   ipv4,
			Driver:       "mock",
		}, ipv4)
		if err != nil {
			t.Fatalf("EnrollNode %s: %v", name, err)
		}
		return enr.NodeID
	}

	// 1. Enroll Relay + VPN on the SAME VPS (machine-sg1 @ 203.0.113.10)
	relayID := enroll("sg1-relay", model.NodeKindRelay, "machine-sg1", "203.0.113.10", 50000)
	vpnID := enroll("sg1-vpn", model.NodeKindVPN, "machine-sg1", "203.0.113.10", 61000)

	// 2. Assign subdomain on Relay -> must automatically sync to VPN with ONLY 1 Cloudflare UpsertARecord call!
	respDNS, rawDNS := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+relayID+"/dns", "", sessCookie, csrf, map[string]string{
		"domain_id": dom.ID,
		"subdomain": "sg01",
	})
	if respDNS.StatusCode != http.StatusOK {
		t.Fatalf("PUT /dns on relay failed: %d %s", respDNS.StatusCode, string(rawDNS))
	}
	if len(cf.upserts) != 1 {
		t.Fatalf("expected exactly 1 Cloudflare UpsertARecord call for shared VPS, got %d", len(cf.upserts))
	}

	relayNode, _ := hubSvc.Repo().GetNode(ctx, relayID)
	vpnNode, _ := hubSvc.Repo().GetNode(ctx, vpnID)
	if relayNode.FQDN != "sg01.proxy.example.com" || vpnNode.FQDN != "sg01.proxy.example.com" {
		t.Fatalf("expected both relay and vpn to share sg01.proxy.example.com, got relay=%q vpn=%q", relayNode.FQDN, vpnNode.FQDN)
	}
	if relayNode.CFRecordID == "" || relayNode.CFRecordID != vpnNode.CFRecordID {
		t.Fatalf("expected shared CFRecordID, got relay=%q vpn=%q", relayNode.CFRecordID, vpnNode.CFRecordID)
	}

	// 3. Enroll a 3rd sibling (IPv6) on the SAME VPS -> must auto-inherit sg01.proxy.example.com without calling Cloudflare again!
	v6ID := enroll("sg1-ipv6", model.NodeKindIPv6, "machine-sg1", "203.0.113.10", 60000)
	v6Node, _ := hubSvc.Repo().GetNode(ctx, v6ID)
	if v6Node.FQDN != "sg01.proxy.example.com" || v6Node.CFRecordID != relayNode.CFRecordID {
		t.Fatalf("expected newly enrolled IPv6 sibling to auto-inherit VPS domain, got fqdn=%q rec=%q", v6Node.FQDN, v6Node.CFRecordID)
	}
	if len(cf.upserts) != 1 {
		t.Fatalf("expected no extra Cloudflare upsert on sibling auto-inherit, got %d", len(cf.upserts))
	}

	// 4. NAT Exit Node on same host/IP must NOT inherit inbound VPS domain
	exitID := enroll("sg1-exit", model.NodeKindExit, "machine-sg1", "203.0.113.10", 0)
	exitNode, _ := hubSvc.Repo().GetNode(ctx, exitID)
	if exitNode.FQDN != "" {
		t.Fatalf("expected NAT Exit node NOT to inherit VPS domain, got %q", exitNode.FQDN)
	}

	// 5. Cloned VPS template (same machine_id, DIFFERENT public IPv4) must NOT inherit and must be rejected on collision!
	otherVPSID := enroll("sg2-vpn", model.NodeKindVPN, "machine-sg1", "203.0.113.99", 61000)
	otherNode, _ := hubSvc.Repo().GetNode(ctx, otherVPSID)
	if otherNode.FQDN != "" {
		t.Fatalf("cloned VPS with different IPv4 must NOT inherit domain, got %q", otherNode.FQDN)
	}
	respCol, rawCol := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+otherVPSID+"/dns", "", sessCookie, csrf, map[string]string{
		"domain_id": dom.ID,
		"subdomain": "sg01",
	})
	if respCol.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 collision rejection for different VPS, got %d %s", respCol.StatusCode, string(rawCol))
	}

	// 6. Unassign DNS from VPN Node -> clears ALL 3 siblings on VPS and deletes Cloudflare record ONCE!
	respClr, rawClr := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+vpnID+"/dns", "", sessCookie, csrf, map[string]string{
		"domain_id": "",
		"subdomain": "",
	})
	if respClr.StatusCode != http.StatusOK {
		t.Fatalf("unassign DNS failed: %d %s", respClr.StatusCode, string(rawClr))
	}
	if len(cf.deletes) != 1 {
		t.Fatalf("expected exactly 1 Cloudflare DeleteRecord call, got %d", len(cf.deletes))
	}
	for _, id := range []string{relayID, vpnID, v6ID} {
		n, _ := hubSvc.Repo().GetNode(ctx, id)
		if n.FQDN != "" || n.DomainID != "" || n.CFRecordID != "" {
			t.Fatalf("expected cleared DNS on sibling %s, got fqdn=%q dom=%q rec=%q", id, n.FQDN, n.DomainID, n.CFRecordID)
		}
	}
}
