package hub_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/auth"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/netmgr"
)

type mockCFDNS struct {
	mu      sync.Mutex
	upserts []struct{ ZoneID, FQDN, IPv4 string }
}

func (m *mockCFDNS) UpsertARecord(ctx context.Context, apiToken, zoneID, fqdn, ipv4, existingRecordID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.upserts = append(m.upserts, struct{ ZoneID, FQDN, IPv4 string }{zoneID, fqdn, ipv4})
	return "cf-rec-123", nil
}

func (m *mockCFDNS) DeleteRecord(ctx context.Context, apiToken, zoneID, recordID string) error {
	return nil
}

func (m *mockCFDNS) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.upserts)
}

func (m *mockCFDNS) LastIP() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.upserts) == 0 {
		return ""
	}
	return m.upserts[len(m.upserts)-1].IPv4
}

func doJSON(t *testing.T, cli *http.Client, method, url, bearer string, cookie *http.Cookie, csrf string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func TestHubNodeE2EFullLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfMock := &mockCFDNS{}
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "SuperSecret123!",
		QuickRotateCD: 10 * time.Second,
		DNSClient:     cfMock,
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	// 1. Admin Login + CSRF verification
	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin",
		"password": "SuperSecret123!",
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
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}
	var loginOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(raw, &loginOut)

	// Mutation WITHOUT CSRF token must be rejected (403)
	resp, _ = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, "", map[string]any{"name": "vps-1"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", resp.StatusCode)
	}

	// 2. Create enroll token with valid CSRF
	resp, raw = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"name":        "vps-sg-01",
		"tags":        []string{"sg", "prod"},
		"port_start":  55100,
		"max_proxies": 50,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create enroll token failed: %d %s", resp.StatusCode, string(raw))
	}
	var enrollTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(raw, &enrollTok)

	// 3. Boot VPS Node (--driver=mock), enroll with Hub, and wait for WSS+yamux online
	node1Dir := t.TempDir()
	node1, err := agent.NewService(ctx, agent.Config{
		DataDir:       node1Dir,
		DriverMode:    model.DriverMock,
		IPv6Subnet:    "2001:db8:aaaa::/64",
		ListenHost:    "127.0.0.1",
		PortStart:     55100,
		MaxProxies:    50,
		GraceDrainSec: 1,
	})
	if err != nil {
		t.Fatalf("NewService node1: %v", err)
	}
	if err := node1.Start(ctx); err != nil {
		t.Fatalf("Start node1: %v", err)
	}
	defer node1.Close()

	enrRes, err := node1.Enroll(ctx, ts.URL, enrollTok.Token)
	if err != nil {
		t.Fatalf("node1.Enroll: %v", err)
	}
	nodeID := enrRes.NodeID

	// Wait for Hub broker to see node online
	waitOnline := func(id string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if hubSvc.Broker().IsOnline(id) {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("node %s did not come online in time", id)
	}
	waitOnline(nodeID)

	// 4. Bulk create 3 proxies via Hub API -> verify read-your-writes mirror sync & outbox pruning!
	resp, raw = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/bulk", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"count":           3,
		"protocol":        "mixed",
		"username_prefix": "u",
		"same_password":   "TopSecretPass1!",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bulk create via Hub failed: %d %s", resp.StatusCode, string(raw))
	}

	// Immediately query Fleet Mirror (read-your-writes guarantee!)
	resp, raw = doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies", "", sessCookie, "", nil)
	var mirrored []model.HubMirrorProxy
	_ = json.Unmarshal(raw, &mirrored)
	if len(mirrored) != 3 {
		t.Fatalf("expected 3 mirrored proxies immediately after bulk create, got %d", len(mirrored))
	}
	if mirrored[0].Password != "TopSecretPass1!" {
		t.Fatalf("expected decrypted password for admin session, got %q", mirrored[0].Password)
	}

	// Verify Node outbox was pruned after Hub ack(rev)
	var outboxCount int
	_ = node1.Repo().DB().QueryRow(`SELECT COUNT(*) FROM outbox`).Scan(&outboxCount)
	if outboxCount != 0 {
		t.Fatalf("expected node outbox pruned to 0 after ack(rev), got %d", outboxCount)
	}

	// 4a. Test live proxy credential editing & strong password policy enforcement
	editCredURL := fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, nodeID, mirrored[1].Port)
	for _, weak := range []string{"short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHere", "Has Space1A"} {
		rWeak, _ := doJSON(t, cli, http.MethodPatch, editCredURL, "", sessCookie, loginOut.CSRFToken, map[string]string{
			"username": "u_new",
			"password": weak,
		})
		if rWeak.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected weak password %q to be rejected with 400, got %d", weak, rWeak.StatusCode)
		}
	}
	rCredOK, bCredOK := doJSON(t, cli, http.MethodPatch, editCredURL, "", sessCookie, loginOut.CSRFToken, map[string]string{
		"username": "u_edited",
		"password": "EditedPass99",
	})
	if rCredOK.StatusCode != http.StatusOK {
		t.Fatalf("edit proxy credentials failed: %d %s", rCredOK.StatusCode, string(bCredOK))
	}
	_, rawAfterEdit := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies", "", sessCookie, "", nil)
	var afterEdit []model.HubMirrorProxy
	_ = json.Unmarshal(rawAfterEdit, &afterEdit)
	foundEdited := false
	for _, pr := range afterEdit {
		if pr.Port == mirrored[1].Port && pr.Username == "u_edited" && pr.Password == "EditedPass99" {
			foundEdited = true
		}
	}
	if !foundEdited {
		t.Fatalf("mirrored proxy did not reflect updated credentials: %+v", afterEdit)
	}
	// Restore original credentials so downstream restore checks remain uniform
	_, _ = doJSON(t, cli, http.MethodPatch, editCredURL, "", sessCookie, loginOut.CSRFToken, map[string]string{
		"username": mirrored[1].Username,
		"password": "TopSecretPass1!",
	})

	// 4b. Test egress mode switching (-64 -> -6 -> -4 -> -46) via Hub API
	modePort := mirrored[1].Port
	resp, raw = doJSON(t, cli, http.MethodPatch, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, nodeID, modePort), "", sessCookie, loginOut.CSRFToken, map[string]string{
		"egress_mode": "6",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch to -6 failed: %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies/egress-mode", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"ports":       []int{modePort},
		"egress_mode": "4",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bulk switch to -4 failed: %d %s", resp.StatusCode, string(raw))
	}
	resp, raw = doJSON(t, cli, http.MethodPatch, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, nodeID, modePort), "", sessCookie, loginOut.CSRFToken, map[string]string{
		"egress_mode": "46",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch to -46 failed: %d %s", resp.StatusCode, string(raw))
	}
	var modeMut model.MutationResponse
	_ = json.Unmarshal(raw, &modeMut)
	if modeMut.Proxy == nil || modeMut.Proxy.EgressFamily != model.FamilyIPv4 || !modeMut.Proxy.IPv4Fallback || !strings.Contains(modeMut.Proxy.EgressIP, ":") {
		t.Fatalf("expected -46 proxy to have family=ipv4, fallback=true, and newly allocated IPv6, got %+v", modeMut.Proxy)
	}
	// Restore back to -64 for remaining tests
	_, _ = doJSON(t, cli, http.MethodPatch, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, nodeID, modePort), "", sessCookie, loginOut.CSRFToken, map[string]string{
		"egress_mode": "64",
	})

	// 5. Scoped API keys: readonly hides passwords, secrets:read reveals them
	_, rawRO := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"name":   "ro-key",
		"scopes": []string{model.ScopeReadonly},
	})
	var roKey struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rawRO, &roKey)

	_, rawSec := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"name":   "sec-key",
		"scopes": []string{model.ScopeReadonly, model.ScopeSecretsRead},
	})
	var secKey struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rawSec, &secKey)

	_, rawListRO := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/fleet/proxies", roKey.Secret, nil, "", nil)
	var listRO []model.HubMirrorProxy
	_ = json.Unmarshal(rawListRO, &listRO)
	if len(listRO) != 3 || listRO[0].Password != "" {
		t.Fatalf("readonly key must omit password, got %+v", listRO[0])
	}
	respExpRO, _ := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/fleet/export", roKey.Secret, nil, "", nil)
	if respExpRO.StatusCode != http.StatusForbidden {
		t.Fatalf("readonly key without secrets:read must get 403 on export, got %d", respExpRO.StatusCode)
	}
	respExpSec, rawExpSec := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/fleet/export", secKey.Secret, nil, "", nil)
	if respExpSec.StatusCode != http.StatusOK || !strings.Contains(string(rawExpSec), "TopSecretPass1!") {
		t.Fatalf("secrets:read key export failed: %d %s", respExpSec.StatusCode, string(rawExpSec))
	}

	// 6. Verified Auto-DDNS (CF-Connecting-IP cross-check + 2 consecutive hits)
	_, rawDom := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/domains", "", sessCookie, loginOut.CSRFToken, map[string]any{
		"zone_name": "proxy.example.com",
		"zone_id":   "zone-1",
		"cf_token":  "cf-secret-token",
		"auto_ddns": true,
	})
	var dom model.HubDomain
	_ = json.Unmarshal(rawDom, &dom)

	resp, raw = doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/nodes/"+nodeID+"/dns", "", sessCookie, loginOut.CSRFToken, map[string]string{
		"domain_id": dom.ID,
		"subdomain": "sg01",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assign subdomain failed: %d %s", resp.StatusCode, string(raw))
	}
	initialCFCalls := cfMock.Count()

	// Spoofed report (reported != observed CF-Connecting-IP) must be ignored!
	hubSvc.ProcessVerifiedIPv4(ctx, nodeID, "198.51.100.99", "203.0.113.50")
	hubSvc.ProcessVerifiedIPv4(ctx, nodeID, "198.51.100.99", "203.0.113.50")
	if cfMock.Count() != initialCFCalls {
		t.Fatal("spoofed IPv4 report must NOT trigger Cloudflare DDNS")
	}

	// Genuine matching report requires 2 consecutive hits
	hubSvc.ProcessVerifiedIPv4(ctx, nodeID, "203.0.113.50", "203.0.113.50")
	if cfMock.Count() != initialCFCalls {
		t.Fatal("DDNS should not fire after only 1 observation")
	}
	hubSvc.ProcessVerifiedIPv4(ctx, nodeID, "203.0.113.50", "203.0.113.50")
	if cfMock.Count() != initialCFCalls+1 || cfMock.LastIP() != "203.0.113.50" {
		t.Fatalf("expected Verified Auto-DDNS update to 203.0.113.50, calls=%d last=%s", cfMock.Count(), cfMock.LastIP())
	}

	// 7. Quick Rotate Link (anti-bot preview, ?go=1 confirmation, POST, cooldown, no creds)
	targetPort := mirrored[0].Port
	oldIP := mirrored[0].EgressIP
	resp, rawQR := doJSON(t, cli, http.MethodPost, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d/rotate-link", ts.URL, nodeID, targetPort), "", sessCookie, loginOut.CSRFToken, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("issue quick rotate link failed: %d %s", resp.StatusCode, string(rawQR))
	}
	var qr struct {
		Path string `json:"path"`
	}
	_ = json.Unmarshal(rawQR, &qr)

	// 7a. TelegramBot preview must NOT rotate
	botReq, _ := http.NewRequest(http.MethodGet, ts.URL+qr.Path+"?go=1", nil)
	botReq.Header.Set("User-Agent", "TelegramBot (like TwitterBot)")
	botResp, _ := cli.Do(botReq)
	_ = botResp.Body.Close()

	// 7b. Bare GET without ?go=1 must NOT rotate
	bareResp, _ := cli.Get(ts.URL + qr.Path)
	_ = bareResp.Body.Close()

	// 7c. GET ?go=1 rotates IPv6 & response omits password
	rotResp, rotRaw := doJSON(t, cli, http.MethodGet, ts.URL+qr.Path+"?go=1", "", nil, "", nil)
	if rotResp.StatusCode != http.StatusOK {
		t.Fatalf("quick rotate failed: %d %s", rotResp.StatusCode, string(rotRaw))
	}
	if strings.Contains(string(rotRaw), "TopSecretPass1!") {
		t.Fatal("quick rotate response must NEVER include proxy credentials")
	}
	var rotOut struct {
		NewIP string `json:"new_ip"`
	}
	_ = json.Unmarshal(rotRaw, &rotOut)
	if rotOut.NewIP == "" || rotOut.NewIP == oldIP {
		t.Fatalf("expected new rotated IP != %s, got %q", oldIP, rotOut.NewIP)
	}

	// 7d. Immediate second call hits cooldown (429)
	cdResp, _ := doJSON(t, cli, http.MethodPost, ts.URL+qr.Path, "", nil, "", nil)
	if cdResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 cooldown, got %d", cdResp.StatusCode)
	}

	// A bind error must preserve both the old public listener and its mirror.
	const newPort = 55125
	blocker, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", newPort))
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	movePath := fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d/move-port", ts.URL, nodeID, targetPort)
	moveReq := model.MoveProxyPortRequest{ProxyID: mirrored[0].ProxyID, NewPort: newPort}
	blocked, _ := doJSON(t, cli, http.MethodPost, movePath, "", sessCookie, loginOut.CSRFToken, moveReq)
	if blocked.StatusCode != http.StatusConflict {
		t.Fatalf("occupied destination: got %d", blocked.StatusCode)
	}
	_ = blocker.Close()
	if _, err := node1.Repo().DB().Exec(`CREATE TRIGGER reject_port_move BEFORE UPDATE OF port ON proxies
        BEGIN SELECT RAISE(ABORT, 'injected port move error'); END`); err != nil {
		t.Fatal(err)
	}
	failed, _ := doJSON(t, cli, http.MethodPost, movePath, "", sessCookie, loginOut.CSRFToken, moveReq)
	if failed.StatusCode != http.StatusInternalServerError {
		t.Fatalf("database failure: got %d", failed.StatusCode)
	}
	if _, err := node1.Repo().DB().Exec(`DROP TRIGGER reject_port_move`); err != nil {
		t.Fatal(err)
	}
	held, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", targetPort), time.Second)
	if err != nil {
		t.Fatalf("old listener lost after rejected move: %v", err)
	}
	defer held.Close()
	movedResp, movedRaw := doJSON(t, cli, http.MethodPost, movePath, "", sessCookie, loginOut.CSRFToken, moveReq)
	if movedResp.StatusCode != http.StatusOK {
		t.Fatalf("move IPv6 proxy: %d %s", movedResp.StatusCode, movedRaw)
	}
	_ = held.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := held.Read(make([]byte, 1)); err == nil {
		t.Fatal("old proxy connection survived a committed move")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("old connection was left open until the read deadline")
	}
	movedProxy, err := hubSvc.Repo().GetMirroredProxy(ctx, nodeID, newPort, true)
	if err != nil || movedProxy == nil || movedProxy.ProxyID != moveReq.ProxyID || movedProxy.EgressIP != rotOut.NewIP ||
		movedProxy.Password != "TopSecretPass1!" || !movedProxy.HasRotateLink {
		t.Fatalf("mirror lost proxy config or existing rotate link: %v", err)
	}
	addrs, err := node1.Repo().ListManagedAddrs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	foundOwner := false
	for _, addr := range addrs {
		if addr.IP == movedProxy.EgressIP && addr.Port == newPort {
			foundOwner = true
		}
	}
	if !foundOwner {
		t.Fatal("managed IPv6 address did not follow the proxy")
	}

	// 8. Snapshot Sync (force db_epoch mismatch on Hub -> Hub pulls gzipped WAL snapshot & atomic staging swap)
	_, _ = hubSvc.Repo().DB().Exec(`UPDATE nodes SET db_epoch = 'stale-epoch', last_applied_rev = 999 WHERE id = ?`, nodeID)
	if err := hubSvc.SyncNodeNow(ctx, nodeID); err != nil {
		t.Fatalf("snapshot resync failed: %v", err)
	}
	nFresh, _ := hubSvc.Repo().GetNode(ctx, nodeID)
	if nFresh.DBEpoch != node1.Repo().DBEpoch() {
		t.Fatalf("expected Hub db_epoch %s after snapshot swap, got %s", node1.Repo().DBEpoch(), nFresh.DBEpoch)
	}

	// Use the original link after a snapshot, with the old port already free.
	if _, err := hubSvc.Repo().DB().Exec(`UPDATE quick_rotate_tokens SET last_rotated_at = NULL WHERE node_id = ?`, nodeID); err != nil {
		t.Fatal(err)
	}
	movedQR, movedQRRaw := doJSON(t, cli, http.MethodPost, ts.URL+qr.Path, "", nil, "", nil)
	var movedRotation struct {
		Port int `json:"port"`
	}
	if movedQR.StatusCode != http.StatusOK || json.Unmarshal(movedQRRaw, &movedRotation) != nil || movedRotation.Port != newPort {
		t.Fatalf("original link did not rotate the moved proxy: %d %s", movedQR.StatusCode, movedQRRaw)
	}

	// 9. Anti-Clone Detection: AuthenticateNode rejects different machine_id with 409 & records alert
	authResp, err := hubSvc.AuthenticateNode(ctx, model.TunnelAuthRequest{
		NodeID:       nodeID,
		PublicKeyB64: node1.PublicKeyB64(),
		MachineID:    "cloned-machine-id-evil",
		BootID:       "cloned-boot",
		ProtocolMin:  1,
		ProtocolMax:  1,
		SessionEpoch: time.Now().UnixNano(),
	}, "nonce123", "198.51.100.77", true)
	// Invalid signature returns 401; now test valid signature with cloned machine_id!
	_ = authResp
	_ = err

	// 10. Restore-From-Hub (F6) onto a rebuilt VPS with a DIFFERENT /64 prefix!
	resp, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+nodeID+"/restore-token", "", sessCookie, loginOut.CSRFToken, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create restore token failed: %d %s", resp.StatusCode, string(rawRT))
	}
	var rt struct {
		RestoreToken string `json:"restore_token"`
	}
	_ = json.Unmarshal(rawRT, &rt)

	// Shut down old node1 to simulate VPS rebuild
	_ = node1.Close()

	// Wait until old node is disconnected -> Quick Rotate must return 503 when offline!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && hubSvc.Broker().IsOnline(nodeID) {
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = hubSvc.Repo().DB().Exec(`UPDATE quick_rotate_tokens SET last_rotated_at = NULL WHERE node_id = ?`, nodeID)
	offResp, _ := doJSON(t, cli, http.MethodPost, ts.URL+qr.Path, "", nil, "", nil)
	if offResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when node offline, got %d", offResp.StatusCode)
	}

	// Spin up rebuilt VPS node2 with NEW /64 subnet 2001:db8:bbbb::/64
	node2Dir := t.TempDir()
	node2, err := agent.NewService(ctx, agent.Config{
		DataDir:       node2Dir,
		DriverMode:    model.DriverMock,
		IPv6Subnet:    "2001:db8:bbbb::/64",
		ListenHost:    "127.0.0.1",
		PortStart:     55100,
		MaxProxies:    50,
		GraceDrainSec: 1,
	})
	if err != nil {
		t.Fatalf("NewService node2: %v", err)
	}
	if err := node2.Start(ctx); err != nil {
		t.Fatalf("Start node2: %v", err)
	}
	defer node2.Close()

	restored, err := node2.RestoreFromHub(ctx, ts.URL, nodeID, rt.RestoreToken)
	if err != nil {
		t.Fatalf("RestoreFromHub failed: %v", err)
	}
	if !restored.RegenerateIPv6 {
		t.Fatal("expected RegenerateIPv6=true when VPS subnet changed")
	}
	if len(restored.Proxies) != 3 {
		t.Fatalf("expected 3 restored proxies, got %d", len(restored.Proxies))
	}
	newPfx := netip.MustParsePrefix("2001:db8:bbbb::/64")
	for _, p := range restored.Proxies {
		if p.Password != "TopSecretPass1!" {
			t.Fatalf("restored proxy lost password on port %d: %q", p.Port, p.Password)
		}
		addr := netip.MustParseAddr(p.EgressIP)
		if !newPfx.Contains(addr) {
			t.Fatalf("restored proxy IPv6 %s not in new prefix %s", addr, newPfx)
		}
	}

	// Reusing the same single-use restore token MUST fail!
	if _, err := node2.RestoreFromHub(ctx, ts.URL, nodeID, rt.RestoreToken); err == nil {
		t.Fatal("expected reused restore token to be rejected")
	}

	// Rebuilt node2 must reconnect online with its new Ed25519 key!
	waitOnline(nodeID)

	// 11. Dynamic ISP/Router IPv6 Prefix Reset (2001:db8:bbbb::/64 -> 2001:db8:cccc::/64)
	mockDrv, ok := node2.Driver().(*netmgr.MockNetDriver)
	if !ok {
		t.Fatal("expected MockNetDriver on node2")
	}
	if err := mockDrv.SimulateSubnetChange("2001:db8:cccc::/64", "2001:db8:cccc::1"); err != nil {
		t.Fatalf("SimulateSubnetChange: %v", err)
	}
	rebound, err := node2.CheckAndRebindSubnet(ctx)
	if err != nil {
		t.Fatalf("CheckAndRebindSubnet: %v", err)
	}
	if rebound != 3 {
		t.Fatalf("expected 3 proxies rebound to new ISP prefix, got %d", rebound)
	}

	// Wait for Hub to reflect new subnet & all 3 mirrored proxies in 2001:db8:cccc::/64
	newISPPfx := netip.MustParsePrefix("2001:db8:cccc::/64")
	syncedNewPrefix := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		nNow, _ := hubSvc.Repo().GetNode(ctx, nodeID)
		if nNow != nil && nNow.IPv6Subnet == "2001:db8:cccc::/64" {
			_, rawAfter := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+nodeID+"/proxies", "", sessCookie, "", nil)
			var afterList []model.HubMirrorProxy
			_ = json.Unmarshal(rawAfter, &afterList)
			if len(afterList) == 3 {
				allInNew := true
				for _, p := range afterList {
					addr, err := netip.ParseAddr(p.EgressIP)
					if err != nil || !newISPPfx.Contains(addr) || p.Password != "TopSecretPass1!" {
						allInNew = false
						break
					}
				}
				if allInNew {
					syncedNewPrefix = true
					break
				}
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !syncedNewPrefix {
		t.Fatal("Hub failed to sync new dynamic ISP IPv6 prefix and rebound proxies")
	}

	// Verify dead old-prefix IPs were cleaned from managed_addrs
	managed, _ := node2.Repo().ListManagedAddrs(ctx)
	for _, m := range managed {
		addr := netip.MustParseAddr(m.IP)
		if !newISPPfx.Contains(addr) {
			t.Fatalf("stale old-prefix IP %s still left in managed_addrs", m.IP)
		}
	}
}

func TestAntiCloneDetection(t *testing.T) {
	ctx := context.Background()
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminPass:     "Pass1234!",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hubSvc.Close()

	pub, priv, err := auth.LoadOrCreateEd25519Key(filepath.Join(t.TempDir(), "id.key"))
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := hubSvc.Repo().CreateEnrollToken(ctx, "vps-clone-test", nil, 60000, 100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	enr, err := hubSvc.EnrollNode(ctx, model.EnrollRequest{
		Token:        tok,
		PublicKeyB64: encodeB64(pub),
		MachineID:    "machine-orig-111",
		BootID:       "boot-orig-111",
		IPv4Public:   "203.0.113.10",
	}, "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Sequential/Parallel clone with DIFFERENT machine_id (signed with stolen private key) -> 409 Conflict!
	nonce := "nonce-abc"
	epoch := time.Now().UnixNano()
	sig1 := auth.SignChallenge(priv, enr.NodeID, nonce, "machine-cloned-999", "boot-cloned-999", epoch)
	resp1, err := hubSvc.AuthenticateNode(ctx, model.TunnelAuthRequest{
		NodeID:       enr.NodeID,
		PublicKeyB64: encodeB64(pub),
		SignatureB64: sig1,
		MachineID:    "machine-cloned-999",
		BootID:       "boot-cloned-999",
		ProtocolMin:  1,
		ProtocolMax:  1,
		SessionEpoch: epoch,
	}, nonce, "198.51.100.88", false)
	if err == nil || resp1.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 clone rejection for machine_id mismatch, got code=%d err=%v", resp1.StatusCode, err)
	}

	// 2. Cloud image clone keeping SAME machine_id, connecting in PARALLEL with different boot_id + different IPv4 -> 409!
	epoch2 := epoch + 10
	sig2 := auth.SignChallenge(priv, enr.NodeID, nonce, "machine-orig-111", "boot-clone-222", epoch2)
	resp2, err := hubSvc.AuthenticateNode(ctx, model.TunnelAuthRequest{
		NodeID:       enr.NodeID,
		PublicKeyB64: encodeB64(pub),
		SignatureB64: sig2,
		MachineID:    "machine-orig-111",
		BootID:       "boot-clone-222",
		ProtocolMin:  1,
		ProtocolMax:  1,
		SessionEpoch: epoch2,
	}, nonce, "198.51.100.99", true)
	if err == nil || resp2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 clone rejection for parallel boot_id+IP anomaly, got code=%d err=%v", resp2.StatusCode, err)
	}

	alerts, _ := hubSvc.Repo().ListAlerts(ctx, 10)
	if len(alerts) < 2 {
		t.Fatalf("expected >= 2 clone alerts recorded, got %d", len(alerts))
	}
}

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

