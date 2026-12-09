package hub_test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/relaytunnel"
)

func makeFakeWindowsPE(size int) []byte {
	if size < 512 {
		size = 512
	}
	b := make([]byte, size)
	b[0] = 'M'
	b[1] = 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:0x40], 0x80)
	copy(b[0x80:0x84], []byte{'P', 'E', 0, 0})
	copy(b[0x100:], []byte("v6node-fake-windows-exit-update-payload"))
	return b
}

// TestHubWindowsExitRemoteUpdateAndRollingE2E verifies Plan 012 end-to-end:
//   - Hub caches verified Windows Exit binary from Release server (SHA256SUMS.txt)
//   - GET /api/v1/updates/status & GET/PUT /api/v1/settings (auto_update_windows_exit, auto_update_idle_only)
//   - ScopeAdmin ACL check (operator API key gets 403)
//   - Authenticated yamux download (GET /_tunnel/exit/binary) + SHA-256 + PE header verification
//   - Tampered SHA-256 rejection
//   - Single Windows Exit update (POST /api/v1/nodes/{id}/update -> 202 Job -> reconnect -> completed)
//   - Fleet Rolling Update (POST /api/v1/fleet/update-exits, batch_size=2) -> completed
//   - Circuit Breaker halting Wave 2 when Wave 1 fails >50% (2/2)!
func TestHubWindowsExitRemoteUpdateAndRollingE2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Mock GitHub Release server serving a valid PE binary + SHA256SUMS.txt
	fakePE := makeFakeWindowsPE(4096)
	sumBytes := sha256.Sum256(fakePE)
	expectedSHA := hex.EncodeToString(sumBytes[:])

	var releaseHits atomic.Int32
	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  v6node-windows-amd64.exe\n", expectedSHA)
		case "/v6node-windows-amd64.exe":
			releaseHits.Add(1)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(fakePE)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	// 2. Start Central Hub
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:             hubDir,
		MasterKeyPath:       filepath.Join(hubDir, "master.key"),
		AdminUser:           "admin",
		AdminPass:           "AdminUpdate123!",
		ReleaseBaseURL:      relSrv.URL,
		UpdateVerifyTimeout: 8 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminUpdate123!",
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

	waitCond := func(desc string, timeout time.Duration, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(timeout); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	pollJobDone := func(jobID string, timeout time.Duration) model.HubJob {
		t.Helper()
		var last model.HubJob
		for dl := time.Now().Add(timeout); time.Now().Before(dl); {
			r, b := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/jobs/"+jobID, "", sessCookie, csrf, nil)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/jobs/%s failed: %d %s", jobID, r.StatusCode, string(b))
			}
			_ = json.Unmarshal(b, &last)
			switch last.Status {
			case model.JobStatusCompleted, model.JobStatusPartial, model.JobStatusFailed, model.JobStatusCancelled:
				return last
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for job %s (last=%+v)", jobID, last)
		return last
	}

	// Helper to enroll & boot a simulated outdated Windows NAT Exit Node (v1.0.0 < HubVersion)
	spawnWinExit := func(name string, failUpdate bool, triggered *atomic.Int32) (string, *agent.ExitService) {
		respET, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
			"name":      name,
			"node_kind": "exit",
		})
		if respET.StatusCode != http.StatusCreated {
			t.Fatalf("enroll-token %s: %d %s", name, respET.StatusCode, string(rawET))
		}
		var tok struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rawET, &tok)

		var svcRef *agent.ExitService
		var nodeIDRef string
		svc, err := agent.NewExitService(ctx, agent.ExitConfig{
			DataDir:          t.TempDir(),
			DriverMode:       model.DriverMock,
			IPv6Subnet:       "2001:db8:abcd::/64",
			TransportMode:    relaytunnel.TransportAuto,
			BlockPort25:      true,
			AllowInsecureHub: true,
			OSTypeOverride:   "windows",
			VersionOverride:  "1.0.0",
			ApplyUpdateHook: func(_ context.Context, _ string, targetVer, gotSHA string) error {
				if triggered != nil {
					triggered.Add(1)
				}
				if gotSHA != expectedSHA {
					return fmt.Errorf("sha256 mismatch in hook: %s vs %s", gotSHA, expectedSHA)
				}
				if failUpdate {
					return errors.New("simulated AV block on smoke test")
				}
				// Simulate clean restart with new version -> disconnect triggers instant reconnect with new SessionEpoch + Version!
				go func() {
					time.Sleep(150 * time.Millisecond)
					svcRef.SetVersionForTest(targetVer)
					hubSvc.Broker().Disconnect(nodeIDRef)
				}()
				return nil
			},
		})
		if err != nil {
			t.Fatalf("NewExitService %s: %v", name, err)
		}
		svcRef = svc
		t.Cleanup(func() { _ = svc.Close() })
		if err := svc.Start(ctx); err != nil {
			t.Fatalf("Start %s: %v", name, err)
		}
		enr, err := svc.Enroll(ctx, ts.URL, tok.Token)
		if err != nil {
			t.Fatalf("Enroll %s: %v", name, err)
		}
		nodeIDRef = enr.NodeID
		waitCond(name+" online", 6*time.Second, func() bool { return hubSvc.Broker().IsOnline(enr.NodeID) })
		return enr.NodeID, svc
	}

	exit1ID, _ := spawnWinExit("win-pc-1", false, nil)
	exit2ID, _ := spawnWinExit("win-pc-2", false, nil)
	exit3ID, _ := spawnWinExit("win-pc-3", false, nil)

	// 3. Verify GET /api/v1/updates/status reports 3 outdated Windows Exit nodes
	respSt, rawSt := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/updates/status", "", sessCookie, csrf, nil)
	if respSt.StatusCode != http.StatusOK {
		t.Fatalf("GET /updates/status: %d %s", respSt.StatusCode, string(rawSt))
	}
	var upSt model.FleetUpdateStatus
	_ = json.Unmarshal(rawSt, &upSt)
	if upSt.OutdatedWindowsExits != 3 || upSt.AutoUpdateWindowsExit || !upSt.AutoUpdateIdleOnly {
		t.Fatalf("unexpected initial FleetUpdateStatus: %+v", upSt)
	}

	// 4. Verify Auto-Update settings persist via PUT /api/v1/settings
	respSet, rawSet := doJSON(t, cli, http.MethodPut, ts.URL+"/api/v1/settings", "", sessCookie, csrf, map[string]any{
		"auto_update_windows_exit": true,
		"auto_update_idle_only":    false,
	})
	if respSet.StatusCode != http.StatusOK {
		t.Fatalf("PUT /settings: %d %s", respSet.StatusCode, string(rawSet))
	}
	_, rawSt2 := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/updates/status", "", sessCookie, csrf, nil)
	var upSt2 model.FleetUpdateStatus
	_ = json.Unmarshal(rawSt2, &upSt2)
	if !upSt2.AutoUpdateWindowsExit || upSt2.AutoUpdateIdleOnly {
		t.Fatalf("expected updated auto-update settings, got: %+v", upSt2)
	}

	// 5. Verify ScopeAdmin ACL: operator API key MUST be rejected with 403 Forbidden!
	respKey, rawKey := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/api-keys", "", sessCookie, csrf, map[string]any{
		"name":   "op-only",
		"scopes": []string{model.ScopeOperator},
	})
	if respKey.StatusCode != http.StatusCreated {
		t.Fatalf("create operator api key: %d %s", respKey.StatusCode, string(rawKey))
	}
	var opKey struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rawKey, &opKey)
	respForb, _ := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+exit1ID+"/update", opKey.Secret, nil, "", map[string]any{})
	if respForb.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for operator API key calling /update, got %d", respForb.StatusCode)
	}

	// 6. Verify tampered SHA-256 is rejected directly by Exit Node
	badCode, badErr := hubSvc.CallNodeJSON(ctx, exit1ID, http.MethodPost, "/agent/v1/exit/update", model.ExitUpdateTriggerRequest{
		TargetVersion:  model.NormalizeVersion(hub.HubVersion),
		ExpectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
	}, nil)
	if badErr == nil || badCode < 400 {
		t.Fatalf("expected SHA-256 mismatch error, got code=%d err=%v", badCode, badErr)
	}

	// 7. Single-node update on win-pc-1 (POST /api/v1/nodes/{id}/update -> 202 -> completed!)
	respUp1, rawUp1 := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+exit1ID+"/update", "", sessCookie, csrf, map[string]any{})
	if respUp1.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for single exit update, got %d %s", respUp1.StatusCode, string(rawUp1))
	}
	var async1 model.AsyncJobResponse
	_ = json.Unmarshal(rawUp1, &async1)
	job1 := pollJobDone(async1.JobID, 15*time.Second)
	if job1.Status != model.JobStatusCompleted || job1.Succeeded != 1 || job1.Failed != 0 {
		t.Fatalf("single exit update job failed: %+v", job1)
	}

	// 8. Rolling update on remaining 2 Windows Exit nodes (win-pc-2, win-pc-3) via POST /api/v1/fleet/update-exits
	respRoll, rawRoll := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/fleet/update-exits", "", sessCookie, csrf, map[string]any{
		"batch_size": 2,
	})
	if respRoll.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for fleet rolling update, got %d %s", respRoll.StatusCode, string(rawRoll))
	}
	var asyncRoll model.AsyncJobResponse
	_ = json.Unmarshal(rawRoll, &asyncRoll)
	if asyncRoll.Total != 2 {
		t.Fatalf("expected rolling update total=2 (win-pc-2 & win-pc-3), got %+v", asyncRoll)
	}
	jobRoll := pollJobDone(asyncRoll.JobID, 15*time.Second)
	if jobRoll.Status != model.JobStatusCompleted || jobRoll.Succeeded != 2 || jobRoll.Failed != 0 {
		t.Fatalf("fleet rolling update job failed: %+v", jobRoll)
	}
	// Verify Release server was hit only ONCE (Hub cached binary on disk for all 3 exits!)
	if hits := releaseHits.Load(); hits != 1 {
		t.Fatalf("expected Hub to download Windows Exit binary from Release server exactly once, got %d", hits)
	}
	// Verify all 3 nodes are now up-to-date!
	_, rawSt3 := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/updates/status", "", sessCookie, csrf, nil)
	var upSt3 model.FleetUpdateStatus
	_ = json.Unmarshal(rawSt3, &upSt3)
	if upSt3.OutdatedWindowsExits != 0 {
		t.Fatalf("expected 0 outdated Windows Exits after rolling update, got %d", upSt3.OutdatedWindowsExits)
	}
	_ = exit2ID
	_ = exit3ID

	// 9. Circuit Breaker test: 3 more outdated nodes; Wave 1 (2 nodes) both fail -> Wave 2 (node 3) is NEVER triggered!
	var wave2Hits atomic.Int32
	spawnWinExit("win-cb-a", true, nil)
	spawnWinExit("win-cb-b", true, nil)
	spawnWinExit("win-cb-z", false, &wave2Hits)

	respCB, rawCB := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/fleet/update-exits", "", sessCookie, csrf, map[string]any{
		"batch_size": 2,
	})
	if respCB.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for circuit breaker test, got %d %s", respCB.StatusCode, string(rawCB))
	}
	var asyncCB model.AsyncJobResponse
	_ = json.Unmarshal(rawCB, &asyncCB)
	jobCB := pollJobDone(asyncCB.JobID, 15*time.Second)
	if jobCB.Status != model.JobStatusFailed || jobCB.Failed != 3 || jobCB.Succeeded != 0 {
		t.Fatalf("expected circuit breaker job failed 3/3, got %+v", jobCB)
	}
	if wave2Hits.Load() != 0 {
		t.Fatalf("expected Circuit Breaker to prevent Wave 2 node from being triggered, got %d hits", wave2Hits.Load())
	}
}
