package hub_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/installer"
	"v6node/internal/model"
)

func TestHubReusableWindowsExitInstallerE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Mock GitHub Releases server serving a fake PE binary + SHA256SUMS.txt
	fakeBasePE := append([]byte("MZ\x90\x00\x03\x00\x00\x00"), bytes.Repeat([]byte("V6NODE-WIN-BASE-BINARY-"), 200)...)
	baseSum := sha256.Sum256(fakeBasePE)
	baseSumHex := hex.EncodeToString(baseSum[:])

	var releaseHits int
	releaseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  v6node-windows-amd64.exe\n", baseSumHex)
		case "/v6node-windows-amd64.exe":
			releaseHits++
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(fakeBasePE)
		default:
			http.NotFound(w, r)
		}
	}))
	defer releaseSrv.Close()

	// 1. Start Central Hub configured to fetch base binary from mock release server
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:        hubDir,
		MasterKeyPath:  filepath.Join(hubDir, "master.key"),
		AdminUser:      "admin",
		AdminPass:      "AdminInstaller123!",
		ReleaseBaseURL: releaseSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	// Login
	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminInstaller123!",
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

	// 2. Enroll 1 Relay Node so we can test auto-attachment on 1-click Exit enrollment
	respRT, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-win-test",
		"node_kind":   "relay",
		"port_start":  53000,
		"max_proxies": 10,
	})
	if respRT.StatusCode != http.StatusCreated {
		t.Fatalf("create relay enroll token failed: %d %s", respRT.StatusCode, string(rawRT))
	}
	var relayTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawRT, &relayTok)

	relayAgent, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        53000,
		MaxProxies:       10,
		RelayListenAddr:  "127.0.0.1:0",
		IPv4Public:       "127.0.0.1",
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewRelayService: %v", err)
	}
	defer relayAgent.Close()
	if err := relayAgent.Start(ctx); err != nil {
		t.Fatalf("relayAgent.Start: %v", err)
	}
	relayEnr, err := relayAgent.Enroll(ctx, ts.URL, relayTok.Token)
	if err != nil {
		t.Fatalf("relayAgent.Enroll: %v", err)
	}

	waitCond := func(desc string, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(6 * time.Second); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}
	waitCond("relay node online", func() bool { return hubSvc.Broker().IsOnline(relayEnr.NodeID) })

	// 3. Create Reusable Exit Installer (max_uses=2, pre-attached to relay-win-test)
	respC, rawC := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/exit-installers", "", sessCookie, csrf, map[string]any{
		"name":            "Van phong HN",
		"name_prefix":     "vp",
		"relay_node_id":   relayEnr.NodeID,
		"tags":            []string{"win", "office"},
		"install_mode":    "auto",
		"relay_transport": "auto",
		"max_uses":        2,
		"expires_hours":   0,
	})
	if respC.StatusCode != http.StatusCreated {
		t.Fatalf("create exit installer failed: %d %s", respC.StatusCode, string(rawC))
	}
	var inst model.ExitInstaller
	if err := json.Unmarshal(rawC, &inst); err != nil {
		t.Fatalf("decode installer: %v", err)
	}
	if inst.ID == "" || inst.RelayNodeID != relayEnr.NodeID || inst.MaxUses != 2 {
		t.Fatalf("unexpected created installer: %+v", inst)
	}
	if !inst.PublicDownload || !strings.HasPrefix(inst.DownloadURL, ts.URL+"/api/v1/d/") {
		t.Fatalf("expected public download URL on created installer, got: public=%v url=%q", inst.PublicDownload, inst.DownloadURL)
	}

	// Ensure GET /api/v1/exit-installers lists it without exposing raw token fields
	respL, rawL := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/exit-installers", "", sessCookie, "", nil)
	if respL.StatusCode != http.StatusOK {
		t.Fatalf("list exit installers failed: %d %s", respL.StatusCode, string(rawL))
	}
	if strings.Contains(string(rawL), "token_enc") || strings.Contains(string(rawL), "enroll_token") {
		t.Fatalf("list exit installers must never leak tokens: %s", string(rawL))
	}

	// 4. Download the .exe twice -> verify deterministic identical SHA-256 and disk cache reuse
	downloadExe := func(id string) ([]byte, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/exit-installers/"+id+"/download", nil)
		req.AddCookie(sessCookie)
		r, err := cli.Do(req)
		if err != nil {
			t.Fatalf("download installer: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("download status %d: %s", r.StatusCode, string(b))
		}
		return b, r.Header
	}

	exe1, hdr1 := downloadExe(inst.ID)
	// Shut down mock GitHub server to prove 2nd download uses cached base binary from disk!
	releaseSrv.Close()
	exe2, _ := downloadExe(inst.ID)

	if releaseHits != 1 {
		t.Fatalf("expected base binary to be downloaded exactly once (cached on disk), got %d", releaseHits)
	}
	if !bytes.Equal(exe1, exe2) {
		t.Fatalf("re-downloading same installer profile produced different bytes (non-deterministic SHA-256)")
	}

	// Verify unauthenticated public share link downloads exact same SHA-256 .exe,
	// HEAD returns Content-Length with empty body, and chat preview bots get lightweight HTML instead of binary.
	pubResp, err := cli.Get(inst.DownloadURL)
	if err != nil {
		t.Fatalf("public share download failed: %v", err)
	}
	pubBytes, _ := io.ReadAll(pubResp.Body)
	_ = pubResp.Body.Close()
	if pubResp.StatusCode != http.StatusOK || !bytes.Equal(pubBytes, exe1) {
		t.Fatalf("public share download mismatch: status=%d len=%d wantLen=%d", pubResp.StatusCode, len(pubBytes), len(exe1))
	}

	headReq, _ := http.NewRequest(http.MethodHead, inst.DownloadURL, nil)
	headResp, err := cli.Do(headReq)
	if err != nil {
		t.Fatalf("HEAD public share link: %v", err)
	}
	headBody, _ := io.ReadAll(headResp.Body)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 || headResp.Header.Get("Content-Length") != fmt.Sprintf("%d", len(exe1)) {
		t.Fatalf("unexpected HEAD response: status=%d bodyLen=%d cl=%s", headResp.StatusCode, len(headBody), headResp.Header.Get("Content-Length"))
	}

	botReq, _ := http.NewRequest(http.MethodGet, inst.DownloadURL, nil)
	botReq.Header.Set("User-Agent", "TelegramBot (like TwitterBot)")
	botResp, err := cli.Do(botReq)
	if err != nil {
		t.Fatalf("bot preview request: %v", err)
	}
	botBody, _ := io.ReadAll(botResp.Body)
	_ = botResp.Body.Close()
	if botResp.StatusCode != http.StatusOK || !strings.Contains(botResp.Header.Get("Content-Type"), "text/html") || len(botBody) > 2048 {
		t.Fatalf("expected lightweight HTML preview for chat bot, got status=%d ct=%s len=%d", botResp.StatusCode, botResp.Header.Get("Content-Type"), len(botBody))
	}

	// Toggle public download OFF -> must reject 403; then re-enable + rotate token -> old URL 404, new URL 200!
	oldShareURL := inst.DownloadURL
	respOff, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/exit-installers/"+inst.ID+"/share", "", sessCookie, csrf, map[string]any{
		"public_download": false,
	})
	if respOff.StatusCode != http.StatusOK {
		t.Fatalf("disable public share failed: %d", respOff.StatusCode)
	}
	respBlockedOff, _ := cli.Get(oldShareURL)
	_ = respBlockedOff.Body.Close()
	if respBlockedOff.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when public_download=false, got %d", respBlockedOff.StatusCode)
	}

	respRot, rawRot := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/exit-installers/"+inst.ID+"/share", "", sessCookie, csrf, map[string]any{
		"public_download": true,
		"rotate_token":    true,
	})
	if respRot.StatusCode != http.StatusOK {
		t.Fatalf("rotate share token failed: %d %s", respRot.StatusCode, string(rawRot))
	}
	var instRot model.ExitInstaller
	_ = json.Unmarshal(rawRot, &instRot)
	if instRot.DownloadURL == "" || instRot.DownloadURL == oldShareURL {
		t.Fatalf("expected rotated download URL, old=%q new=%q", oldShareURL, instRot.DownloadURL)
	}
	respOld404, _ := cli.Get(oldShareURL)
	_ = respOld404.Body.Close()
	if respOld404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for rotated-out share URL, got %d", respOld404.StatusCode)
	}
	respNew200, _ := cli.Get(instRot.DownloadURL)
	newBytes, _ := io.ReadAll(respNew200.Body)
	_ = respNew200.Body.Close()
	if respNew200.StatusCode != http.StatusOK || !bytes.Equal(newBytes, exe1) {
		t.Fatalf("expected rotated share URL to stream identical .exe, status=%d len=%d", respNew200.StatusCode, len(newBytes))
	}
	inst.DownloadURL = instRot.DownloadURL
	if !strings.Contains(hdr1.Get("Content-Disposition"), "v6node-exit-van-phong-hn.exe") {
		t.Fatalf("unexpected Content-Disposition: %s", hdr1.Get("Content-Disposition"))
	}
	if hdr1.Get("Content-Length") != fmt.Sprintf("%d", len(exe1)) {
		t.Fatalf("Content-Length mismatch: header=%s actual=%d", hdr1.Get("Content-Length"), len(exe1))
	}

	// Extract embedded config & verify CopyCleanBinary strips token completely
	tmpStamped := filepath.Join(t.TempDir(), "v6node-exit-van-phong-hn.exe")
	if err := os.WriteFile(tmpStamped, exe1, 0o600); err != nil {
		t.Fatal(err)
	}
	embCfg, cleanSize, err := installer.ReadSelfConfig(tmpStamped)
	if err != nil || embCfg == nil {
		t.Fatalf("ReadSelfConfig failed: cfg=%+v err=%v", embCfg, err)
	}
	if embCfg.HubURL != ts.URL || embCfg.InstallMode != "auto" || embCfg.RelayTransport != "auto" || embCfg.EnrollToken == "" {
		t.Fatalf("unexpected embedded config: %+v", embCfg)
	}
	cleanOut := filepath.Join(t.TempDir(), "v6node.exe")
	if err := installer.CopyCleanBinary(tmpStamped, cleanOut, cleanSize); err != nil {
		t.Fatalf("CopyCleanBinary: %v", err)
	}
	cleanBytes, _ := os.ReadFile(cleanOut)
	if !bytes.Equal(cleanBytes, fakeBasePE) {
		t.Fatalf("clean installed binary does not match original base PE byte-for-byte")
	}
	if cfgAfter, _, err := installer.ReadSelfConfig(cleanOut); err != nil || cfgAfter != nil {
		t.Fatalf("installed clean binary must have zero embedded config, got cfg=%+v err=%v", cfgAfter, err)
	}

	// 5. Enroll 2 distinct Windows PCs sharing the SAME Hostname "DESKTOP-PC" using the extracted token
	enrollFakePC := func(machineID, hostname, token string) (*http.Response, []byte) {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/agent/enroll", "", nil, "", model.EnrollRequest{
			Token:        token,
			NodeKind:     model.NodeKindExit,
			Hostname:     hostname,
			PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
			MachineID:    machineID,
			BootID:       "boot-" + machineID,
			Driver:       model.DriverMock,
			OSType:       "windows",
			Arch:         "amd64",
			IPv4Ready:    true,
		})
	}

	r1, b1 := enrollFakePC("win-machine-001", "DESKTOP-PC", embCfg.EnrollToken)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("PC #1 enroll failed: %d %s", r1.StatusCode, string(b1))
	}
	var enr1 model.EnrollResponse
	_ = json.Unmarshal(b1, &enr1)
	if enr1.Name != "vp-DESKTOP-PC" {
		t.Fatalf("expected PC #1 name 'vp-DESKTOP-PC', got %q", enr1.Name)
	}

	r2, b2 := enrollFakePC("win-machine-002", "DESKTOP-PC", embCfg.EnrollToken)
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("PC #2 enroll failed: %d %s", r2.StatusCode, string(b2))
	}
	var enr2 model.EnrollResponse
	_ = json.Unmarshal(b2, &enr2)
	if enr2.Name != "vp-DESKTOP-PC-2" {
		t.Fatalf("expected collision-free PC #2 name 'vp-DESKTOP-PC-2', got %q", enr2.Name)
	}

	// PC #3 must be rejected because max_uses == 2, and public download link must now return 410 Gone
	r3, b3 := enrollFakePC("win-machine-003", "DESKTOP-PC", embCfg.EnrollToken)
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected PC #3 to fail with 400 (max_uses reached), got %d: %s", r3.StatusCode, string(b3))
	}
	respExhausted, _ := cli.Get(inst.DownloadURL)
	_ = respExhausted.Body.Close()
	if respExhausted.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on exhausted public share link, got %d", respExhausted.StatusCode)
	}

	// Verify both enrolled nodes have tags + auto-attached to relay-win-test, and Hub recorded enroll alerts
	respAtt, rawAtt := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/relays/attachments?relay_id="+relayEnr.NodeID, "", sessCookie, "", nil)
	if respAtt.StatusCode != http.StatusOK {
		t.Fatalf("list relay attachments: %d %s", respAtt.StatusCode, string(rawAtt))
	}
	var atts []model.RelayAttachment
	_ = json.Unmarshal(rawAtt, &atts)
	if len(atts) != 2 {
		t.Fatalf("expected 2 auto-attached Exit nodes on Relay, got %d (%+v)", len(atts), atts)
	}

	respOv, rawOv := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/overview", "", sessCookie, "", nil)
	if respOv.StatusCode != http.StatusOK {
		t.Fatalf("overview: %d %s", respOv.StatusCode, string(rawOv))
	}
	if !strings.Contains(string(rawOv), "vp-DESKTOP-PC") {
		t.Fatalf("expected enroll alert mentioning vp-DESKTOP-PC in overview alerts, got: %s", string(rawOv))
	}

	// 6. Unlimited installer + real ExitService online + Revoke isolation
	respU, rawU := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/exit-installers", "", sessCookie, csrf, map[string]any{
		"name":          "Unlimited Team",
		"name_prefix":   "team",
		"relay_node_id": relayEnr.NodeID,
		"install_mode":  "portable",
		"max_uses":      0,
	})
	if respU.StatusCode != http.StatusCreated {
		t.Fatalf("create unlimited installer: %d %s", respU.StatusCode, string(rawU))
	}
	var instU model.ExitInstaller
	_ = json.Unmarshal(rawU, &instU)

	exeU, _ := downloadExe(instU.ID)
	tmpU := filepath.Join(t.TempDir(), "unlimited.exe")
	_ = os.WriteFile(tmpU, exeU, 0o600)
	cfgU, _, err := installer.ReadSelfConfig(tmpU)
	if err != nil || cfgU == nil {
		t.Fatalf("ReadSelfConfig unlimited: %v", err)
	}

	// Enroll a live ExitService using the reusable token and verify it connects online
	exitAgent, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:           t.TempDir(),
		DriverMode:        model.DriverMock,
		TransportMode:     "auto",
		BlockPort25:       true,
		AllowInsecureHub:  true,
		CleanupIPv6OnExit: true,
	})
	if err != nil {
		t.Fatalf("NewExitService: %v", err)
	}
	defer exitAgent.Close()
	if err := exitAgent.Start(ctx); err != nil {
		t.Fatalf("exitAgent.Start: %v", err)
	}
	liveEnr, err := exitAgent.Enroll(ctx, cfgU.HubURL, cfgU.EnrollToken)
	if err != nil {
		t.Fatalf("exitAgent.Enroll via reusable installer token: %v", err)
	}
	waitCond("live exit node online at Hub", func() bool {
		return hubSvc.Broker().IsOnline(liveEnr.NodeID)
	})

	// Revoke unlimited installer -> blocks new downloads & new PCs, keeps liveExitNode ONLINE!
	respRev, rawRev := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/exit-installers/"+instU.ID+"/revoke", "", sessCookie, csrf, nil)
	if respRev.StatusCode != http.StatusOK {
		t.Fatalf("revoke failed: %d %s", respRev.StatusCode, string(rawRev))
	}

	reqDL, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/exit-installers/"+instU.ID+"/download", nil)
	reqDL.AddCookie(sessCookie)
	respRevDL, _ := cli.Do(reqDL)
	_ = respRevDL.Body.Close()
	if respRevDL.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected revoked installer download to return 400, got %d", respRevDL.StatusCode)
	}
	respRevPub, _ := cli.Get(instU.DownloadURL)
	_ = respRevPub.Body.Close()
	if respRevPub.StatusCode != http.StatusGone {
		t.Fatalf("expected revoked public download URL to return 410 Gone, got %d", respRevPub.StatusCode)
	}

	rBlocked, _ := enrollFakePC("win-machine-revoked", "LATE-PC", cfgU.EnrollToken)
	if rBlocked.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected revoked installer token enroll to return 400, got %d", rBlocked.StatusCode)
	}

	if !hubSvc.Broker().IsOnline(liveEnr.NodeID) {
		t.Fatalf("revoking installer profile must NOT disconnect already-enrolled Exit Node %s", liveEnr.NodeID)
	}
}
