package hub_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
)

func TestPlan013LiveLogsAndPerProxyQuotaE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local TCP echo target for proxy data-plane tests
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().String()

	// 1. Start Central Hub
	hubDir := t.TempDir()
	hubLogger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "Plan013Admin123!",
		Logger:        hubLogger,
	})
	if err != nil {
		t.Fatalf("hub.NewService: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	respLogin, rawLogin := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "Plan013Admin123!",
	})
	if respLogin.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", respLogin.StatusCode, string(rawLogin))
	}
	var sessCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == "v6node_session" {
			sessCookie = c
		}
	}
	var lb struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rawLogin, &lb)
	csrf := lb.CSRFToken

	// 2. Enroll & start a mock IPv6 Node
	portStart := findFreePortBlock(t, 20, 44200, 44300, 44400)
	respTok1, rawTok1 := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "ipv6-plan013",
		"node_kind":   model.NodeKindIPv6,
		"port_start":  portStart,
		"max_proxies": 20,
	})
	if respTok1.StatusCode != http.StatusCreated {
		t.Fatalf("enroll token ipv6: %d %s", respTok1.StatusCode, string(rawTok1))
	}
	var tok1 struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawTok1, &tok1)

	nodeDir := t.TempDir()
	nodeSvc, err := agent.NewService(ctx, agent.Config{
		DataDir:          nodeDir,
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:13::/64",
		ListenHost:       "127.0.0.1",
		PortStart:        portStart,
		MaxProxies:       20,
		HubURL:           ts.URL,
		AllowInsecureHub: true,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("agent.NewService: %v", err)
	}
	defer nodeSvc.Close()
	if err := nodeSvc.Start(ctx); err != nil {
		t.Fatalf("nodeSvc.Start: %v", err)
	}
	enrIPv6, err := nodeSvc.Enroll(ctx, ts.URL, tok1.Token)
	if err != nil {
		t.Fatalf("nodeSvc.Enroll: %v", err)
	}

	// 3. Enroll & start a mock NAT Exit Node with preloaded exit-agent.log
	respTok2, rawTok2 := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "exit-plan013",
		"node_kind":   model.NodeKindExit,
		"max_proxies": 50,
	})
	if respTok2.StatusCode != http.StatusCreated {
		t.Fatalf("enroll token exit: %d %s", respTok2.StatusCode, string(rawTok2))
	}
	var tok2 struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawTok2, &tok2)

	exitDir := t.TempDir()
	preloadLog := "time=2026-12-16T10:00:00Z level=INFO msg=\"exit boot history\" password=SuperSecretBoot99!\n"
	if err := os.WriteFile(filepath.Join(exitDir, "exit-agent.log"), []byte(preloadLog), 0o600); err != nil {
		t.Fatal(err)
	}
	exitSvc, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          exitDir,
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:14::/64",
		HubURL:           ts.URL,
		AllowInsecureHub: true,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("agent.NewExitService: %v", err)
	}
	defer exitSvc.Close()
	if err := exitSvc.Start(ctx); err != nil {
		t.Fatalf("exitSvc.Start: %v", err)
	}
	enrExit, err := exitSvc.Enroll(ctx, ts.URL, tok2.Token)
	if err != nil {
		t.Fatalf("exitSvc.Enroll: %v", err)
	}

	// Wait until both nodes appear online on Hub
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if hubSvc.Broker().IsOnline(enrIPv6.NodeID) && hubSvc.Broker().IsOnline(enrExit.NodeID) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !hubSvc.Broker().IsOnline(enrIPv6.NodeID) || !hubSvc.Broker().IsOnline(enrExit.NodeID) {
		t.Fatalf("expected both ipv6 and exit nodes online")
	}

	// --- PART A: Live Log Viewer + Secret Redaction E2E ---
	hubSvc.LogBuffer().Append(time.Now().UTC(), "INFO", "hub smoke check", "hub smoke check token=v6k_TopSecretKey123456")
	nodeSvc.LogBuffer().Append(time.Now().UTC(), "WARN", "ipv6 node warning", "ipv6 node warning password=MyRawPassword99")

	// A1. Hub live logs
	respHL, rawHL := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/hub/live-logs?q=smoke", "", sessCookie, csrf, nil)
	if respHL.StatusCode != http.StatusOK {
		t.Fatalf("GET /hub/live-logs failed: %d %s", respHL.StatusCode, string(rawHL))
	}
	var hl model.LiveLogsResponse
	_ = json.Unmarshal(rawHL, &hl)
	if len(hl.Entries) == 0 {
		t.Fatalf("expected hub live log entry matching 'smoke'")
	}
	if strings.Contains(string(rawHL), "v6k_TopSecretKey123456") || !strings.Contains(string(rawHL), "[REDACTED]") {
		t.Fatalf("hub live logs failed redaction check: %s", string(rawHL))
	}

	// A2. IPv6 node live logs via yamux tunnel + incremental since_seq
	respNL, rawNL := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enrIPv6.NodeID+"/live-logs?level=WARN", "", sessCookie, csrf, nil)
	if respNL.StatusCode != http.StatusOK {
		t.Fatalf("GET node live-logs failed: %d %s", respNL.StatusCode, string(rawNL))
	}
	var nl model.LiveLogsResponse
	_ = json.Unmarshal(rawNL, &nl)
	if len(nl.Entries) == 0 {
		t.Fatalf("expected WARN log from IPv6 node")
	}
	if strings.Contains(string(rawNL), "MyRawPassword99") {
		t.Fatalf("node live logs leaked plaintext password: %s", string(rawNL))
	}
	// Query again with since_seq = nl.NextSeq -> must return 0 new entries
	respNL2, rawNL2 := doJSON(t, cli, http.MethodGet, fmt.Sprintf("%s/api/v1/nodes/%s/live-logs?level=WARN&since_seq=%d", ts.URL, enrIPv6.NodeID, nl.NextSeq), "", sessCookie, csrf, nil)
	if respNL2.StatusCode != http.StatusOK {
		t.Fatalf("incremental node live-logs failed: %d", respNL2.StatusCode)
	}
	var nl2 model.LiveLogsResponse
	_ = json.Unmarshal(rawNL2, &nl2)
	if len(nl2.Entries) != 0 {
		t.Fatalf("expected 0 entries after since_seq=%d, got %d", nl.NextSeq, len(nl2.Entries))
	}

	// A3. NAT Exit live logs including preloaded exit-agent.log (redacted)
	respEL, rawEL := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enrExit.NodeID+"/live-logs?q=boot+history", "", sessCookie, csrf, nil)
	if respEL.StatusCode != http.StatusOK {
		t.Fatalf("GET exit live-logs failed: %d %s", respEL.StatusCode, string(rawEL))
	}
	if !strings.Contains(string(rawEL), "exit boot history") || strings.Contains(string(rawEL), "SuperSecretBoot99!") {
		t.Fatalf("exit preloaded log missing or unredacted: %s", string(rawEL))
	}

	// --- PART B: Per-Proxy Quota, Expiry, Speed Limit & IP Whitelist E2E ---
	futureExp := time.Now().UTC().Add(24 * time.Hour)
	respCr, rawCr := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enrIPv6.NodeID+"/proxies/bulk", "", sessCookie, csrf, map[string]any{
		"count":                 2,
		"protocol":              "http",
		"username_prefix":       "qtest",
		"same_password":         "PassQuota123",
		"random_password":       false,
		"expires_at":            futureExp,
		"bandwidth_limit_bytes": int64(100_000),
		"speed_limit_kbps":      4000,
		"auth_mode":             model.AuthModeWhitelistOnly,
		"ip_whitelist":          []string{"127.0.0.1"},
	})
	if respCr.StatusCode != http.StatusCreated {
		t.Fatalf("bulk create with quota/whitelist failed: %d %s", respCr.StatusCode, string(rawCr))
	}
	var mutCr model.MutationResponse
	_ = json.Unmarshal(rawCr, &mutCr)
	if len(mutCr.Proxies) != 2 {
		t.Fatalf("expected 2 created proxies, got %d", len(mutCr.Proxies))
	}
	port1 := mutCr.Proxies[0].Port
	port2 := mutCr.Proxies[1].Port

	// Verify mirrored fields on Hub
	respList, rawList := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+enrIPv6.NodeID+"/proxies", "", sessCookie, csrf, nil)
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("list proxies: %d %s", respList.StatusCode, string(rawList))
	}
	var mirrored []model.HubMirrorProxy
	_ = json.Unmarshal(rawList, &mirrored)
	if len(mirrored) != 2 || mirrored[0].AuthMode != model.AuthModeWhitelistOnly || mirrored[0].BandwidthLimitBytes != 100_000 || mirrored[0].SpeedLimitKbps != 4000 || len(mirrored[0].IPWhitelist) != 1 {
		t.Fatalf("mirrored proxy quota/whitelist mismatch: %+v", mirrored)
	}

	// Helper: HTTP CONNECT roundtrip test
	tryConnect := func(port int, authHdr string) error {
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", echoAddr, echoAddr)
		if authHdr != "" {
			reqStr += "Proxy-Authorization: Basic " + authHdr + "\r\n"
		}
		reqStr += "\r\n"
		if _, err := io.WriteString(conn, reqStr); err != nil {
			return err
		}
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.Contains(statusLine, "200") {
			return fmt.Errorf("proxy rejected: %s", strings.TrimSpace(statusLine))
		}
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil || line == "\r\n" {
				break
			}
		}
		payload := "hello-plan013"
		if _, err := io.WriteString(conn, payload); err != nil {
			return err
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(br, buf); err != nil {
			return err
		}
		if string(buf) != payload {
			return fmt.Errorf("echo mismatch: %q", string(buf))
		}
		return nil
	}

	// B1. whitelist_only from 127.0.0.1 succeeds WITHOUT Proxy-Authorization!
	if err := tryConnect(port1, ""); err != nil {
		t.Fatalf("whitelist_only proxy should allow 127.0.0.1 without password: %v", err)
	}

	// B2. Bulk quota update via POST /api/v1/nodes/{id}/proxies/quota -> switch both ports to whitelist_and_pass & reset bandwidth
	respBulkQ, rawBulkQ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+enrIPv6.NodeID+"/proxies/quota", "", sessCookie, csrf, map[string]any{
		"ports":                 []int{port1, port2},
		"auth_mode":             model.AuthModeWhitelistAndPass,
		"ip_whitelist":          []string{"127.0.0.1/32"},
		"reset_bandwidth_used":  true,
		"bandwidth_limit_bytes": int64(500_000),
		"speed_limit_kbps":      0,
	})
	if respBulkQ.StatusCode != http.StatusOK {
		t.Fatalf("POST /proxies/quota failed: %d %s", respBulkQ.StatusCode, string(rawBulkQ))
	}

	// Now without password -> MUST fail!
	if err := tryConnect(port1, ""); err == nil {
		t.Fatalf("whitelist_and_pass must reject connection without password")
	}
	// With correct password + whitelisted IP -> MUST succeed!
	goodAuth := base64.StdEncoding.EncodeToString([]byte("qtest:PassQuota123"))
	if err := tryConnect(port1, goodAuth); err != nil {
		t.Fatalf("whitelist_and_pass should allow whitelisted IP + valid password: %v", err)
	}

	// B3. Set past expiry on port2 -> immediate rejection at data plane, then extend -> works again!
	pastExp := time.Now().UTC().Add(-2 * time.Minute)
	respExp, rawExp := doJSON(t, cli, http.MethodPatch, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, enrIPv6.NodeID, port2), "", sessCookie, csrf, map[string]any{
		"expires_at": pastExp,
	})
	if respExp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH past expiry failed: %d %s", respExp.StatusCode, string(rawExp))
	}
	if err := tryConnect(port2, goodAuth); err == nil {
		t.Fatalf("expired proxy port2 should reject connection immediately")
	}

	// Clear expiry -> works immediately again!
	respClear, rawClear := doJSON(t, cli, http.MethodPatch, fmt.Sprintf("%s/api/v1/nodes/%s/proxies/%d", ts.URL, enrIPv6.NodeID, port2), "", sessCookie, csrf, map[string]any{
		"clear_expires_at": true,
	})
	if respClear.StatusCode != http.StatusOK {
		t.Fatalf("PATCH clear_expires_at failed: %d %s", respClear.StatusCode, string(rawClear))
	}
	if err := tryConnect(port2, goodAuth); err != nil {
		t.Fatalf("proxy port2 should work after clearing expiry: %v", err)
	}
}
