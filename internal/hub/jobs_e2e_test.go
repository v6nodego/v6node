package hub_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"v6node/internal/agent"
	"v6node/internal/hub"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/relaytunnel"
)

type controllableBatchDriver struct {
	*netmgr.MockNetDriver
	mu             sync.Mutex
	addBatchDelay  time.Duration
	onAddBatchDone func(callIdx int)
	addBatchCount  int
}

func (d *controllableBatchDriver) setHook(delay time.Duration, fn func(callIdx int)) {
	d.mu.Lock()
	d.addBatchDelay = delay
	d.onAddBatchDone = fn
	d.addBatchCount = 0
	d.mu.Unlock()
}

func (d *controllableBatchDriver) AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	d.mu.Lock()
	delay := d.addBatchDelay
	fn := d.onAddBatchDone
	d.addBatchCount++
	idx := d.addBatchCount
	d.mu.Unlock()

	if delay > 0 {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}

	added := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := d.MockNetDriver.AddIP(ip); err != nil {
			return added, err
		}
		added = append(added, ip)
	}
	if fn != nil {
		fn(idx)
	}
	return added, nil
}

func (d *controllableBatchDriver) DelIPBatch(_ context.Context, ips []netip.Addr) error {
	for _, ip := range ips {
		if err := d.MockNetDriver.DelIP(ip); err != nil {
			return err
		}
	}
	return nil
}

// findFreePortBlock finds a contiguous TCP port block on 127.0.0.1 that avoids Windows Hyper-V excluded
// port ranges and OS ephemeral collisions.
func findFreePortBlock(t *testing.T, count int, candidates ...int) int {
	t.Helper()
	for _, start := range candidates {
		ok := true
		for p := start; p < start+count; p++ {
			ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", p))
			if err != nil {
				ok = false
				break
			}
			_ = ln.Close()
		}
		if ok {
			return start
		}
	}
	t.Fatalf("could not find a free contiguous block of %d ports", count)
	return 0
}

// TestHubAsyncQueueBulkRelayAndIPv6E2E verifies Plan 011 end-to-end:
//   - 120 Relay Proxies bulk create via HTTP 202 Async Queue (50/chunk) with sequential usernames rx1..rx120
//   - 60 Relay Proxies rotate via HTTP 202 Async Queue
//   - 120 Relay Proxies delete via HTTP 202 Async Queue + durable async Exit pending cleanup
//   - 80 IPv6 Proxies bulk create + 80 egress-mode batch + 80 delete via HTTP 202 Async Queue
//   - Mid-flight job cancellation (POST /api/v1/jobs/{id}/cancel)
//   - Partial failure recovery when Exit Node disconnects between chunks
func TestHubAsyncQueueBulkRelayAndIPv6E2E(t *testing.T) {
	t.Setenv("V6NODE_ALLOW_LOOPBACK_TEST", "1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Boot Central Hub
	hubDir := t.TempDir()
	hubSvc, err := hub.NewService(hub.Config{
		DataDir:       hubDir,
		MasterKeyPath: filepath.Join(hubDir, "master.key"),
		AdminUser:     "admin",
		AdminPass:     "AdminQueue123!",
	})
	if err != nil {
		t.Fatalf("NewService hub: %v", err)
	}
	defer hubSvc.Close()

	ts := httptest.NewServer(hubSvc.Handler())
	defer ts.Close()
	cli := ts.Client()

	resp, raw := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/auth/login", "", nil, "", map[string]string{
		"username": "admin", "password": "AdminQueue123!",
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

	// 2. Enroll & boot Relay Node (quota 600, verified contiguous free port block)
	relayPortStart := findFreePortBlock(t, 350, 42000, 43000, 44000, 45000, 46000, 47000, 48000, 34000, 35000, 36000, 37000, 38000, 56000, 57000, 58000)
	respRT, rawRT := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "relay-bulk-01",
		"node_kind":   "relay",
		"port_start":  relayPortStart,
		"max_proxies": 600,
	})
	if respRT.StatusCode != http.StatusCreated {
		t.Fatalf("relay enroll-token: %d %s", respRT.StatusCode, string(rawRT))
	}
	var relayTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawRT, &relayTok)

	relayAgent, err := agent.NewRelayService(ctx, agent.RelayConfig{
		DataDir:          t.TempDir(),
		ListenHost:       "127.0.0.1",
		PortStart:        relayPortStart,
		MaxProxies:       600,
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
	waitCond("relay online", 6*time.Second, func() bool { return hubSvc.Broker().IsOnline(relayEnr.NodeID) })

	// 3. Enroll & boot NAT Exit Node with controllable batch driver (multi-IPv6 /64)
	respET, rawET := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":          "exit-bulk-win",
		"node_kind":     "exit",
		"relay_node_id": relayEnr.NodeID,
	})
	if respET.StatusCode != http.StatusCreated {
		t.Fatalf("exit enroll-token: %d %s", respET.StatusCode, string(rawET))
	}
	var exitTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawET, &exitTok)

	baseExitDrv, err := netmgr.NewMockNetDriver("2001:db8:beef::/64", "2001:db8:beef::1", "127.0.0.1")
	if err != nil {
		t.Fatalf("NewMockNetDriver: %v", err)
	}
	exitDrv := &controllableBatchDriver{
		MockNetDriver: baseExitDrv,
	}
	exitAgent, err := agent.NewExitService(ctx, agent.ExitConfig{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		Driver:           exitDrv,
		IPv6Subnet:       "2001:db8:beef::/64",
		TransportMode:    relaytunnel.TransportAuto,
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewExitService: %v", err)
	}
	defer exitAgent.Close()
	if err := exitAgent.Start(ctx); err != nil {
		t.Fatalf("exitAgent.Start: %v", err)
	}
	exitEnr, err := exitAgent.Enroll(ctx, ts.URL, exitTok.Token)
	if err != nil {
		t.Fatalf("exitAgent.Enroll: %v", err)
	}
	waitCond("exit online", 6*time.Second, func() bool { return hubSvc.Broker().IsOnline(exitEnr.NodeID) })

	// 4. Case A: Create 120 Relay Proxies -> HTTP 202 Accepted (3 chunks: 50 + 50 + 20)
	respCreate, rawCreate := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, map[string]any{
		"exit_node_id":    exitEnr.NodeID,
		"count":           120,
		"protocol":        "mixed",
		"username_prefix": "rx",
		"same_password":   "StrongPass123",
		"egress_mode":     "64",
		"ipv6_mode":       "random",
	})
	if respCreate.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 120 Relay proxies, got %d %s", respCreate.StatusCode, string(rawCreate))
	}
	var createAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawCreate, &createAsync)
	if !createAsync.Accepted || createAsync.JobID == "" || createAsync.Total != 120 {
		t.Fatalf("unexpected AsyncJobResponse: %+v", createAsync)
	}

	jobA := pollJobDone(createAsync.JobID, 20*time.Second)
	if jobA.Status != model.JobStatusCompleted || jobA.Succeeded != 120 || jobA.Failed != 0 {
		t.Fatalf("relay_create job failed: %+v", jobA)
	}

	// Verify all 120 Relay proxies exist in mirror with sequential usernames rx1..rx120
	respList, rawList := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies", "", sessCookie, csrf, nil)
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("list relay proxies: %d %s", respList.StatusCode, string(rawList))
	}
	var relayProxies []model.HubMirrorProxy
	_ = json.Unmarshal(rawList, &relayProxies)
	if len(relayProxies) != 120 {
		t.Fatalf("expected 120 relay proxies in mirror, got %d", len(relayProxies))
	}
	userSeen := make(map[string]bool, 120)
	origIPByPort := make(map[int]string, 120)
	allPorts := make([]int, 0, 120)
	for _, p := range relayProxies {
		userSeen[p.Username] = true
		origIPByPort[p.Port] = p.EgressIP
		allPorts = append(allPorts, p.Port)
	}
	for i := 1; i <= 120; i++ {
		wantUser := fmt.Sprintf("rx%d", i)
		if !userSeen[wantUser] {
			t.Fatalf("missing sequential username %q across chunked relay_create", wantUser)
		}
	}
	if got := exitAgent.TrayStatus(ctx).SlotCount; got != 120 {
		t.Fatalf("expected Exit SlotCount=120, got %d", got)
	}

	// 5. Case B: Rotate 60 Relay Proxies -> HTTP 202 Accepted (2 chunks: 50 + 10)
	rotPorts := allPorts[:60]
	respRot, rawRot := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/rotate", "", sessCookie, csrf, map[string]any{
		"ports":  rotPorts,
		"reason": "e2e-bulk-rotate",
	})
	if respRot.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 60 Relay rotate, got %d %s", respRot.StatusCode, string(rawRot))
	}
	var rotAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawRot, &rotAsync)
	jobB := pollJobDone(rotAsync.JobID, 20*time.Second)
	if jobB.Status != model.JobStatusCompleted || jobB.Succeeded != 60 || jobB.Failed != 0 {
		t.Fatalf("relay_rotate job failed: %+v", jobB)
	}

	_, rawList2 := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies", "", sessCookie, csrf, nil)
	var afterRot []model.HubMirrorProxy
	_ = json.Unmarshal(rawList2, &afterRot)
	rotatedChanged := 0
	for _, p := range afterRot {
		if old, ok := origIPByPort[p.Port]; ok && p.EgressIP != old {
			rotatedChanged++
		}
	}
	if rotatedChanged != 60 {
		t.Fatalf("expected 60 rotated Relay proxies to have new IPv6, got %d", rotatedChanged)
	}

	// 6. Case C: Delete all 120 Relay Proxies -> HTTP 202 Accepted + Async Exit Pending Cleanup
	respDel, rawDel := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": allPorts,
		"force": true,
	})
	if respDel.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 120 Relay delete, got %d %s", respDel.StatusCode, string(rawDel))
	}
	var delAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawDel, &delAsync)
	jobC := pollJobDone(delAsync.JobID, 20*time.Second)
	if jobC.Status != model.JobStatusCompleted || jobC.Succeeded != 120 || jobC.Failed != 0 {
		t.Fatalf("relay_delete job failed: %+v", jobC)
	}
	// Wait for background exit_pending_cleanups worker to finish cleaning all 120 slots on Exit
	waitCond("Exit slots cleaned to 0 via async pending cleanup", 8*time.Second, func() bool {
		return exitAgent.TrayStatus(ctx).SlotCount == 0
	})
	if pend, _ := hubSvc.Repo().ListPendingExitCleanups(ctx, exitEnr.NodeID); len(pend) != 0 {
		t.Fatalf("expected 0 pending exit cleanups remaining, got %d", len(pend))
	}

	// 7. Case D: IPv6 Node 80 Bulk Create + 80 Egress-Mode + 80 Delete via Async Queue
	v6PortStart := findFreePortBlock(t, 120, 41000, 41500, 40000, 40500, 39000, 39500, 59000, 59500)
	respV6T, rawV6T := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/enroll-token", "", sessCookie, csrf, map[string]any{
		"name":        "ipv6-bulk-01",
		"node_kind":   "ipv6",
		"port_start":  v6PortStart,
		"max_proxies": 200,
	})
	if respV6T.StatusCode != http.StatusCreated {
		t.Fatalf("ipv6 enroll-token: %d %s", respV6T.StatusCode, string(rawV6T))
	}
	var v6Tok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rawV6T, &v6Tok)

	v6Agent, err := agent.NewService(ctx, agent.Config{
		DataDir:          t.TempDir(),
		DriverMode:       model.DriverMock,
		IPv6Subnet:       "2001:db8:aaaa::/64",
		ListenHost:       "127.0.0.1",
		PortStart:        v6PortStart,
		MaxProxies:       200,
		BlockPort25:      true,
		AllowInsecureHub: true,
	})
	if err != nil {
		t.Fatalf("NewService ipv6: %v", err)
	}
	defer v6Agent.Close()
	if err := v6Agent.Start(ctx); err != nil {
		t.Fatalf("v6Agent.Start: %v", err)
	}
	v6Enr, err := v6Agent.Enroll(ctx, ts.URL, v6Tok.Token)
	if err != nil {
		t.Fatalf("v6Agent.Enroll: %v", err)
	}
	waitCond("ipv6 node online", 6*time.Second, func() bool { return hubSvc.Broker().IsOnline(v6Enr.NodeID) })

	respV6Bulk, rawV6Bulk := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies/bulk", "", sessCookie, csrf, map[string]any{
		"count":           80,
		"protocol":        "mixed",
		"username_prefix": "v6u",
		"same_password":   "StrongPass123",
		"egress_mode":     "64",
	})
	if respV6Bulk.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 80 IPv6 bulk create, got %d %s", respV6Bulk.StatusCode, string(rawV6Bulk))
	}
	var v6CreateAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawV6Bulk, &v6CreateAsync)
	jobD1 := pollJobDone(v6CreateAsync.JobID, 20*time.Second)
	if jobD1.Status != model.JobStatusCompleted || jobD1.Succeeded != 80 {
		t.Fatalf("ipv6_bulk_create job failed: %+v", jobD1)
	}

	v6Ports := make([]int, 0, 80)
	for i := 0; i < 80; i++ {
		v6Ports = append(v6Ports, v6PortStart+i)
	}
	respMode, rawMode := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies/egress-mode", "", sessCookie, csrf, map[string]any{
		"ports":       v6Ports,
		"egress_mode": "6",
	})
	if respMode.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 80 egress-mode switch, got %d %s", respMode.StatusCode, string(rawMode))
	}
	var modeAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawMode, &modeAsync)
	jobD2 := pollJobDone(modeAsync.JobID, 20*time.Second)
	if jobD2.Status != model.JobStatusCompleted || jobD2.Succeeded != 80 {
		t.Fatalf("egress_mode_batch job failed: %+v", jobD2)
	}

	respV6Del, rawV6Del := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+v6Enr.NodeID+"/proxies/delete", "", sessCookie, csrf, map[string]any{
		"ports": v6Ports,
		"force": true,
	})
	if respV6Del.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for 80 IPv6 delete, got %d %s", respV6Del.StatusCode, string(rawV6Del))
	}
	var v6DelAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawV6Del, &v6DelAsync)
	jobD3 := pollJobDone(v6DelAsync.JobID, 20*time.Second)
	if jobD3.Status != model.JobStatusCompleted || jobD3.Succeeded != 80 {
		t.Fatalf("ipv6_delete job failed: %+v", jobD3)
	}

	// 8. Case E: Job Cancellation mid-flight (200 Relay Proxies with 180ms/chunk delay -> cancel after chunk 1)
	chunk1Done := make(chan struct{}, 1)
	exitDrv.setHook(180*time.Millisecond, func(callIdx int) {
		if callIdx == 1 {
			select {
			case chunk1Done <- struct{}{}:
			default:
			}
		}
	})

	respCancStart, rawCancStart := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, map[string]any{
		"exit_node_id":    exitEnr.NodeID,
		"count":           200,
		"protocol":        "mixed",
		"username_prefix": "cn",
		"same_password":   "StrongPass123",
		"egress_mode":     "64",
	})
	if respCancStart.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for cancel test, got %d %s", respCancStart.StatusCode, string(rawCancStart))
	}
	var cancAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawCancStart, &cancAsync)

	select {
	case <-chunk1Done:
	case <-time.After(6 * time.Second):
		t.Fatal("timed out waiting for chunk 1 of cancelable job")
	}
	respCanc, rawCanc := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/jobs/"+cancAsync.JobID+"/cancel", "", sessCookie, csrf, nil)
	if respCanc.StatusCode != http.StatusOK {
		t.Fatalf("POST /cancel failed: %d %s", respCanc.StatusCode, string(rawCanc))
	}
	jobE := pollJobDone(cancAsync.JobID, 10*time.Second)
	if jobE.Status != model.JobStatusCancelled {
		t.Fatalf("expected cancelled job status, got %+v", jobE)
	}
	if jobE.Done >= 200 {
		t.Fatalf("expected cancelled job to stop early (<200), got %+v", jobE)
	}

	// Verify GET /api/v1/jobs lists our jobs
	respJobs, rawJobs := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/jobs?node_id="+relayEnr.NodeID, "", sessCookie, csrf, nil)
	if respJobs.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/jobs failed: %d %s", respJobs.StatusCode, string(rawJobs))
	}
	var jobsList []model.HubJob
	_ = json.Unmarshal(rawJobs, &jobsList)
	if len(jobsList) < 4 {
		t.Fatalf("expected at least 4 jobs listed for relay node, got %d", len(jobsList))
	}

	// 9. Case F: Partial Failure Recovery (close Exit Node deterministically after chunk 1 succeeds -> chunk 2 fails cleanly)
	exitDrv.setHook(120*time.Millisecond, nil)
	respPart, rawPart := doJSON(t, cli, http.MethodPost, ts.URL+"/api/v1/nodes/"+relayEnr.NodeID+"/relay/proxies", "", sessCookie, csrf, map[string]any{
		"exit_node_id":    exitEnr.NodeID,
		"count":           150,
		"protocol":        "mixed",
		"username_prefix": "pt",
		"same_password":   "StrongPass123",
		"egress_mode":     "64",
	})
	if respPart.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for partial failure test, got %d %s", respPart.StatusCode, string(rawPart))
	}
	var partAsync model.AsyncJobResponse
	_ = json.Unmarshal(rawPart, &partAsync)

	// Wait until chunk 1 (50 proxies) is fully committed, then shut down Exit Node so chunk 2 fails deterministically!
	waitCond("partial test chunk 1 committed", 10*time.Second, func() bool {
		_, b := doJSON(t, cli, http.MethodGet, ts.URL+"/api/v1/jobs/"+partAsync.JobID, "", sessCookie, csrf, nil)
		var cur model.HubJob
		_ = json.Unmarshal(b, &cur)
		return cur.Succeeded >= 50
	})
	_ = exitAgent.Close()
	hubSvc.Broker().Disconnect(exitEnr.NodeID)

	jobF := pollJobDone(partAsync.JobID, 15*time.Second)
	if jobF.Status != model.JobStatusPartial {
		t.Fatalf("expected partial status when Exit closed mid-job, got %+v", jobF)
	}
	if jobF.Succeeded < 50 || jobF.Failed <= 0 || jobF.LastError == "" {
		t.Fatalf("unexpected partial job metrics: %+v", jobF)
	}
	exitDrv.setHook(0, nil)
}
