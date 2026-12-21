package hub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/model"
)

const (
	// Async auto-enqueue thresholds (keep small interactive requests synchronous for backward compatibility).
	RelayCreateSyncLimit   = 10
	RelayRotateSyncLimit   = 20
	DeleteSyncLimit        = 50
	IPv6CreateSyncLimit    = 50
	IPv6RotateSyncLimit    = 100
	EgressModeSyncLimit    = 50
	FleetAllocateSyncLimit = 50

	// Per-chunk batch sizes executed by HubJobManager workers.
	RelayCreateChunkSize   = 50
	RelayRotateChunkSize   = 50
	DeleteChunkSize        = 100
	IPv6CreateChunkSize    = 100
	IPv6RotateChunkSize    = 100
	EgressModeChunkSize    = 100
	FleetAllocateChunkSize = 100

	nodeJobQueueCap = 16
	fleetQueueKey   = "__fleet__"
)

// ErrJobQueueFull is returned with HTTP 429 when a node's FIFO job queue already holds nodeJobQueueCap pending jobs.
var ErrJobQueueFull = errors.New("hàng đợi tác vụ của node đang đầy (tối đa 16 tác vụ), vui lòng thử lại sau")

type queuedHubJob struct {
	job    model.HubJob
	ctx    context.Context
	cancel context.CancelFunc
	run    func(ctx context.Context, job *model.HubJob, save func())
}

type nodeJobQueue struct {
	ch chan *queuedHubJob
}

// HubJobManager manages per-node FIFO async queues for large bulk operations (Plan 011).
type HubJobManager struct {
	svc     *Service
	baseCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu      sync.Mutex
	queues  map[string]*nodeJobQueue
	cancels map[string]context.CancelFunc
	stopped bool
}

func newHubJobManager(svc *Service) *HubJobManager {
	ctx, cancel := context.WithCancel(svc.ctx)
	m := &HubJobManager{
		svc:     svc,
		baseCtx: ctx,
		cancel:  cancel,
		queues:  make(map[string]*nodeJobQueue),
		cancels: make(map[string]context.CancelFunc),
	}
	_ = svc.repo.MarkInterruptedHubJobsFailed(context.Background())

	m.wg.Add(1)
	go m.pruneLoop()
	return m
}

func (m *HubJobManager) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	m.cancel()
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *HubJobManager) pruneLoop() {
	defer m.wg.Done()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-m.baseCtx.Done():
			return
		case <-t.C:
			_ = m.svc.repo.PruneOldHubJobs(m.baseCtx, 24*time.Hour)
		}
	}
}

func isTerminalJobStatus(st string) bool {
	switch st {
	case model.JobStatusCompleted, model.JobStatusPartial, model.JobStatusFailed, model.JobStatusCancelled:
		return true
	default:
		return false
	}
}

func (m *HubJobManager) enqueue(queueKey string, job model.HubJob, run func(ctx context.Context, j *model.HubJob, save func())) (*model.HubJob, int, error) {
	now := time.Now().UTC()
	if job.ID == "" {
		job.ID = "job-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	}
	job.Status = model.JobStatusQueued
	job.CreatedAt = now
	job.UpdatedAt = now
	if job.Message == "" {
		job.Message = fmt.Sprintf("Đang xếp hàng đợi xử lý %d mục...", job.Total)
	}

	if err := m.svc.repo.CreateHubJob(context.Background(), job); err != nil {
		return nil, http.StatusInternalServerError, err
	}

	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		fin := time.Now().UTC()
		job.Status = model.JobStatusFailed
		job.LastError = "Central Hub đang tắt"
		job.FinishedAt = &fin
		_ = m.svc.repo.UpdateHubJob(context.Background(), job)
		return nil, http.StatusServiceUnavailable, errors.New("Central Hub đang tắt")
	}

	q := m.queues[queueKey]
	if q == nil {
		q = &nodeJobQueue{ch: make(chan *queuedHubJob, nodeJobQueueCap)}
		m.queues[queueKey] = q
		m.wg.Add(1)
		go m.workerLoop(q)
	}

	jobCtx, jobCancel := context.WithCancel(m.baseCtx)
	qj := &queuedHubJob{
		job:    job,
		ctx:    jobCtx,
		cancel: jobCancel,
		run:    run,
	}

	select {
	case q.ch <- qj:
		m.cancels[job.ID] = jobCancel
		m.mu.Unlock()
		cp := job
		return &cp, http.StatusAccepted, nil
	default:
		m.mu.Unlock()
		jobCancel()
		fin := time.Now().UTC()
		job.Status = model.JobStatusFailed
		job.LastError = ErrJobQueueFull.Error()
		job.Message = ErrJobQueueFull.Error()
		job.FinishedAt = &fin
		_ = m.svc.repo.UpdateHubJob(context.Background(), job)
		return nil, http.StatusTooManyRequests, ErrJobQueueFull
	}
}

func (m *HubJobManager) workerLoop(q *nodeJobQueue) {
	defer m.wg.Done()
	for {
		select {
		case <-m.baseCtx.Done():
			return
		case qj := <-q.ch:
			if qj == nil {
				continue
			}
			m.executeJob(qj)
		}
	}
}

func (m *HubJobManager) executeJob(qj *queuedHubJob) {
	defer func() {
		qj.cancel()
		m.mu.Lock()
		delete(m.cancels, qj.job.ID)
		m.mu.Unlock()
	}()

	job := &qj.job
	save := func() {
		job.UpdatedAt = time.Now().UTC()
		_ = m.svc.repo.UpdateHubJob(context.Background(), *job)
	}

	if qj.ctx.Err() != nil {
		fin := time.Now().UTC()
		job.Status = model.JobStatusCancelled
		if job.Message == "" || strings.HasPrefix(job.Message, "Đang xếp hàng") {
			job.Message = "Đã hủy trong hàng đợi"
		}
		job.FinishedAt = &fin
		save()
		return
	}

	job.Status = model.JobStatusRunning
	save()

	qj.run(qj.ctx, job, save)

	// Finalize terminal status if runner didn't explicitly set one
	if !isTerminalJobStatus(job.Status) {
		switch {
		case qj.ctx.Err() != nil && m.baseCtx.Err() == nil:
			job.Status = model.JobStatusCancelled
		case m.baseCtx.Err() != nil:
			job.Status = model.JobStatusFailed
			if job.LastError == "" {
				job.LastError = "Central Hub đã dừng khi tác vụ đang chạy"
			}
		case job.Failed == 0:
			job.Status = model.JobStatusCompleted
		case job.Succeeded > 0:
			job.Status = model.JobStatusPartial
		default:
			job.Status = model.JobStatusFailed
		}
	}
	fin := time.Now().UTC()
	job.FinishedAt = &fin
	save()
}

// CancelJob cancels a queued or running job safely (between chunks, without corrupting already-completed work).
func (m *HubJobManager) CancelJob(ctx context.Context, id string) (*model.HubJob, int, error) {
	j, err := m.svc.repo.GetHubJob(ctx, id)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if j == nil {
		return nil, http.StatusNotFound, errors.New("không tìm thấy tác vụ")
	}
	if isTerminalJobStatus(j.Status) {
		return j, http.StatusOK, nil
	}

	m.mu.Lock()
	cancelFn := m.cancels[id]
	m.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}

	now := time.Now().UTC()
	if j.Status == model.JobStatusQueued {
		j.Status = model.JobStatusCancelled
		j.Message = "Đã hủy trong hàng đợi"
		j.FinishedAt = &now
		j.UpdatedAt = now
		_ = m.svc.repo.UpdateHubJob(context.Background(), *j)
	} else {
		j.Message = "Đang dừng tác vụ sau đợt hiện tại..."
		j.UpdatedAt = now
		_ = m.svc.repo.UpdateHubJob(context.Background(), *j)
	}
	return j, http.StatusOK, nil
}

func dedupePositivePorts(ports []int) []int {
	seen := make(map[int]bool, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// --- Enqueue helpers for all 8 Hub Async Job flows ---

// EnqueueRelayCreate validates a bulk Relay Proxy creation request upfront and enqueues chunked execution (50/chunk).
func (s *Service) EnqueueRelayCreate(ctx context.Context, relayNodeID, exitNodeID string, req model.CreateRelayProxyRequest) (*model.HubJob, int, error) {
	v, code, err := s.validateRelayCreateRequest(ctx, relayNodeID, exitNodeID, req)
	if err != nil {
		return nil, code, err
	}
	job := model.HubJob{
		Kind:         model.JobKindRelayCreate,
		NodeID:       v.relayNode.ID,
		TargetNodeID: v.exitNodeID,
		Total:        v.totalCount,
		Message:      fmt.Sprintf("Đang xếp hàng tạo %d Relay Proxy trên %s...", v.totalCount, v.relayNode.Name),
	}
	return s.jobs.enqueue(v.relayNode.ID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for offset := 0; offset < v.totalCount; offset += RelayCreateChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi tạo xong %d/%d Relay Proxy", j.Succeeded, v.totalCount)
				return
			}
			chunkCount := min(RelayCreateChunkSize, v.totalCount-offset)
			j.Message = fmt.Sprintf("Đang tạo đợt %d–%d / %d Relay Proxy...", offset+1, offset+chunkCount, v.totalCount)
			save()

			mut, _, err := s.createRelayProxiesChunk(jobCtx, v, chunkCount, offset)
			if err != nil {
				if jobCtx.Err() != nil {
					j.Message = fmt.Sprintf("Đã hủy sau khi tạo xong %d/%d Relay Proxy", j.Succeeded, v.totalCount)
					return
				}
				rem := v.totalCount - j.Succeeded
				if rem < 0 {
					rem = 0
				}
				j.Failed = rem
				j.Done = j.Succeeded + j.Failed
				j.LastError = err.Error()
				if j.Succeeded > 0 {
					j.Message = fmt.Sprintf("Hoàn tất một phần: %d/%d thành công, %d lỗi", j.Succeeded, v.totalCount, j.Failed)
				} else {
					j.Message = fmt.Sprintf("Tạo Relay Proxy thất bại: %s", err.Error())
				}
				save()
				return
			}
			created := len(mut.Proxies)
			if created == 0 {
				created = chunkCount
			}
			j.Succeeded += created
			j.Done = j.Succeeded + j.Failed
			save()
		}
		j.Message = fmt.Sprintf("Đã tạo xong %d/%d Relay Proxy", j.Succeeded, v.totalCount)
	})
}

// EnqueueRelayRotate executes bulk Relay Proxy rotation in chunks (50 IPv6 slots / 100 Exit switches per chunk).
func (s *Service) EnqueueRelayRotate(ctx context.Context, relayNodeID string, req model.RotateRequest, plan *relayRotationPlan) (*model.HubJob, int, error) {
	if plan == nil {
		var err error
		plan, err = s.planRelayRotation(ctx, relayNodeID, req)
		if err != nil {
			return nil, http.StatusInternalServerError, err
		}
	}
	if plan.totalTargets == 0 {
		return nil, http.StatusBadRequest, errors.New("không có Relay Proxy nào phù hợp để xoay")
	}

	targetExit := ""
	if len(plan.byExitIPv6) == 1 {
		for eid := range plan.byExitIPv6 {
			targetExit = eid
		}
	}

	job := model.HubJob{
		Kind:         model.JobKindRelayRotate,
		NodeID:       relayNodeID,
		TargetNodeID: targetExit,
		Total:        plan.totalTargets,
		Message:      fmt.Sprintf("Đang xếp hàng xoay %d Relay Proxy...", plan.totalTargets),
	}
	return s.jobs.enqueue(relayNodeID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		switchExitPorts := append([]int(nil), plan.switchExitPorts...)

		// 1. Rotate IPv6 slots per Exit Node in chunks of RelayRotateChunkSize (50)
		exitIDs := make([]string, 0, len(plan.byExitIPv6))
		for eid := range plan.byExitIPv6 {
			exitIDs = append(exitIDs, eid)
		}
		sort.Strings(exitIDs)

		for _, exitID := range exitIDs {
			items := plan.byExitIPv6[exitID]
			for start := 0; start < len(items); start += RelayRotateChunkSize {
				if jobCtx.Err() != nil {
					j.Message = fmt.Sprintf("Đã hủy sau khi xoay %d/%d Relay Proxy", j.Done, j.Total)
					return
				}
				end := min(start+RelayRotateChunkSize, len(items))
				chunk := items[start:end]

				j.Message = fmt.Sprintf("Đang xoay IPv6 (%d/%d)...", j.Done+len(chunk), j.Total)
				save()

				slotToItem := make(map[string]model.HubMirrorProxy, len(chunk))
				slotIDs := make([]string, 0, len(chunk))
				for _, it := range chunk {
					slotIDs = append(slotIDs, it.RelayExitSlotID)
					slotToItem[it.RelayExitSlotID] = it
				}

				var resp struct {
					Results []model.ExitSlotRotateResult `json:"results"`
				}
				_, callErr := s.CallNodeJSONWithTimeout(jobCtx, exitID, http.MethodPost, "/agent/v1/exit/slots/rotate", model.ExitSlotRotateRequest{
					SlotIDs: slotIDs,
					Force:   req.Force,
					Reason:  req.Reason,
				}, &resp, 60*time.Second)

				if callErr != nil {
					if jobCtx.Err() != nil {
						j.Message = fmt.Sprintf("Đã hủy sau khi xoay %d/%d Relay Proxy", j.Done, j.Total)
						return
					}
					for _, it := range chunk {
						if normalizeHubRelayStrategy(it.RelayStrategy) != model.RelayStrategyPinned &&
							normalizeHubRelayRotateMode(it.RelayRotateMode) == model.RelayRotateIPv6ThenExit {
							switchExitPorts = append(switchExitPorts, it.Port)
							continue
						}
						j.Failed++
						j.Done++
						j.LastError = fmt.Sprintf("Exit Node offline hoặc lỗi xoay: %v", callErr)
					}
					save()
					continue
				}

				var syncItems []model.RelayExitSlotSync
				for _, r := range resp.Results {
					it := slotToItem[r.SlotID]
					if r.Error != "" && normalizeHubRelayStrategy(it.RelayStrategy) != model.RelayStrategyPinned &&
						normalizeHubRelayRotateMode(it.RelayRotateMode) == model.RelayRotateIPv6ThenExit {
						switchExitPorts = append(switchExitPorts, it.Port)
						continue
					}
					if r.Error != "" {
						j.Failed++
						j.Done++
						j.LastError = r.Error
					} else {
						j.Succeeded++
						j.Done++
						if r.NewIP != "" {
							syncItems = append(syncItems, model.RelayExitSlotSync{
								SlotID:      r.SlotID,
								RelayNodeID: relayNodeID,
								RelayPort:   it.Port,
								EgressIP:    r.NewIP,
								Generation:  r.Generation,
							})
						}
					}
				}

				// Immediately sync rotated chunk to Hub Mirror + Relay so UI updates live
				if len(syncItems) > 0 {
					_ = s.repo.UpdateMirrorSlotEgress(context.Background(), syncItems)
					var syncResp struct {
						Rev int64 `json:"rev"`
					}
					if _, serr := s.CallNodeJSONWithTimeout(jobCtx, relayNodeID, http.MethodPost, "/agent/v1/relay/slots/sync", syncItems, &syncResp, 60*time.Second); serr == nil && syncResp.Rev > 0 {
						_ = s.WaitForAppliedRev(jobCtx, relayNodeID, syncResp.Rev)
					}
				}
				save()
			}
		}

		// 2. Process switch-exit ports in chunks of 100
		for start := 0; start < len(switchExitPorts); start += DeleteChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi xoay %d/%d Relay Proxy", j.Done, j.Total)
				return
			}
			end := min(start+DeleteChunkSize, len(switchExitPorts))
			chunk := switchExitPorts[start:end]
			j.Message = fmt.Sprintf("Đang chuyển Exit Node (%d/%d)...", min(j.Done+len(chunk), j.Total), j.Total)
			save()

			var swResp struct {
				Results []model.RelaySwitchExitResult `json:"results"`
			}
			_, swErr := s.CallNodeJSONWithTimeout(jobCtx, relayNodeID, http.MethodPost, "/agent/v1/relay/proxies/switch-exit", map[string]any{
				"ports": chunk,
				"proxy_ids": expectedProxyIDs(chunk, plan.proxyIDs),
			}, &swResp, 60*time.Second)
			if swErr != nil {
				if jobCtx.Err() != nil {
					return
				}
				j.Failed += len(chunk)
				j.Done += len(chunk)
				j.LastError = swErr.Error()
			} else {
				for _, sr := range swResp.Results {
					if sr.Error != "" {
						j.Failed++
						j.LastError = sr.Error
					} else {
						j.Succeeded++
					}
					j.Done++
				}
			}
			save()
		}

		if j.Failed == 0 {
			j.Message = fmt.Sprintf("Đã xoay xong %d/%d Relay Proxy", j.Succeeded, j.Total)
		} else {
			j.Message = fmt.Sprintf("Xoay Relay Proxy: %d thành công, %d lỗi", j.Succeeded, j.Failed)
		}
	})
}

// EnqueueRelayDelete deletes Relay listener ports in chunks of 100 and queues async Exit slot cleanup.
func (s *Service) EnqueueRelayDelete(ctx context.Context, relayNodeID string, rawPorts []int) (*model.HubJob, int, error) {
	ports := dedupePositivePorts(rawPorts)
	if len(ports) == 0 {
		return nil, http.StatusBadRequest, errors.New("cần chọn ít nhất 1 port để xóa")
	}
	if !s.broker.IsOnline(relayNodeID) {
		return nil, http.StatusServiceUnavailable, errors.New("Relay Node đang offline")
	}

	// Snapshot mirror port -> exit slot mapping upfront so Exit slots are never missed
	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{relayNodeID}})
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	ids := proxyIdentities(list)
	portToSlot := make(map[int]struct{ exitID, slotID string }, len(list))
	for _, m := range list {
		if m.RelayExitNodeID != "" && m.RelayExitSlotID != "" {
			portToSlot[m.Port] = struct{ exitID, slotID string }{m.RelayExitNodeID, m.RelayExitSlotID}
		}
	}

	job := model.HubJob{
		Kind:    model.JobKindRelayDelete,
		NodeID:  relayNodeID,
		Total:   len(ports),
		Message: fmt.Sprintf("Đang xếp hàng xóa %d Relay Proxy...", len(ports)),
	}
	return s.jobs.enqueue(relayNodeID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for start := 0; start < len(ports); start += DeleteChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi xóa %d/%d Relay Proxy", j.Succeeded, len(ports))
				return
			}
			end := min(start+DeleteChunkSize, len(ports))
			chunk := ports[start:end]
			j.Message = fmt.Sprintf("Đang xóa đợt %d–%d / %d Relay Proxy...", start+1, end, len(ports))
			save()

			var mut model.MutationResponse
			_, err := s.CallNodeJSONWithTimeout(jobCtx, relayNodeID, http.MethodPost, "/agent/v1/proxies/delete-batch", map[string]any{"ports": chunk, "proxy_ids": expectedProxyIDs(chunk, ids)}, &mut, 60*time.Second)
			if err != nil {
				if jobCtx.Err() != nil {
					j.Message = fmt.Sprintf("Đã hủy sau khi xóa %d/%d Relay Proxy", j.Succeeded, len(ports))
					return
				}
				rem := len(ports) - j.Succeeded
				j.Failed = rem
				j.Done = j.Succeeded + j.Failed
				j.LastError = err.Error()
				j.Message = fmt.Sprintf("Xóa Relay Proxy dừng giữa chừng: %d/%d đã xóa", j.Succeeded, len(ports))
				save()
				return
			}
			if mut.Rev > 0 {
				_ = s.WaitForAppliedRev(jobCtx, relayNodeID, mut.Rev)
			}

			// Queue Exit slot cleanup durably and kick async worker per Exit Node
			slotsByExit := make(map[string][]string)
			for _, port := range mut.Deleted {
				if info, ok := portToSlot[port]; ok {
					slotsByExit[info.exitID] = append(slotsByExit[info.exitID], info.slotID)
				}
			}
			for exitID, slotIDs := range slotsByExit {
				_ = s.repo.AddPendingExitCleanups(context.Background(), exitID, slotIDs)
				s.triggerExitPendingCleanup(exitID)
			}

			j.Succeeded += len(mut.Deleted)
			if missed := len(chunk) - len(mut.Deleted); missed > 0 {
				j.Failed += missed
				j.LastError = "Một số proxy đã đổi cổng hoặc đã bị xóa"
			}
			j.Done = j.Succeeded + j.Failed
			save()
		}
		j.Message = fmt.Sprintf("Đã xóa xong %d/%d Relay Proxy (Exit Node tự dọn IP nền)", j.Succeeded, len(ports))
	})
}

// EnqueueIPv6BulkCreate executes large IPv6 bulk creation in chunks of 100.
func (s *Service) EnqueueIPv6BulkCreate(ctx context.Context, node *model.HubNode, req model.BulkCreateRequest) (*model.HubJob, int, error) {
	if req.Count <= 0 {
		return nil, http.StatusBadRequest, errors.New("count phải > 0")
	}
	if !s.broker.IsOnline(node.ID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Node %q đang offline", node.Name)
	}
	if node.MaxProxies > 0 && node.ProxyCount+req.Count > node.MaxProxies {
		avail := node.MaxProxies - node.ProxyCount
		if avail < 0 {
			avail = 0
		}
		return nil, http.StatusBadRequest, fmt.Errorf("Node %q chỉ còn %d/%d slot trống trong quota, không đủ tạo %d proxy",
			node.Name, avail, node.MaxProxies, req.Count)
	}

	total := req.Count
	job := model.HubJob{
		Kind:    model.JobKindIPv6BulkCreate,
		NodeID:  node.ID,
		Total:   total,
		Message: fmt.Sprintf("Đang xếp hàng tạo hàng loạt %d IPv6 Proxy trên %s...", total, node.Name),
	}
	return s.jobs.enqueue(node.ID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for offset := 0; offset < total; offset += IPv6CreateChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi tạo %d/%d proxy", j.Succeeded, total)
				return
			}
			chunkCount := min(IPv6CreateChunkSize, total-offset)
			j.Message = fmt.Sprintf("Đang tạo đợt %d–%d / %d proxy...", offset+1, offset+chunkCount, total)
			save()

			chunkReq := req
			chunkReq.Count = chunkCount
			chunkReq.Async = false
			// Only include the shared IPv4 proxy on the very first chunk!
			if offset > 0 {
				chunkReq.IncludeIPv4 = false
			}

			var mut model.MutationResponse
			_, err := s.CallNodeJSONWithTimeout(jobCtx, node.ID, http.MethodPost, "/agent/v1/proxies/bulk", chunkReq, &mut, 60*time.Second)
			if err != nil {
				if jobCtx.Err() != nil {
					j.Message = fmt.Sprintf("Đã hủy sau khi tạo %d/%d proxy", j.Succeeded, total)
					return
				}
				rem := total - j.Succeeded
				j.Failed = rem
				j.Done = j.Succeeded + j.Failed
				j.LastError = err.Error()
				j.Message = fmt.Sprintf("Tạo hàng loạt dừng giữa chừng: %d/%d thành công", j.Succeeded, total)
				save()
				return
			}
			if mut.Rev > 0 {
				_ = s.WaitForAppliedRev(jobCtx, node.ID, mut.Rev)
			}
			created := len(mut.Proxies)
			if created == 0 {
				created = chunkCount
			}
			j.Succeeded += created
			j.Done = j.Succeeded + j.Failed
			save()
		}
		j.Message = fmt.Sprintf("Đã tạo xong %d/%d proxy", j.Succeeded, total)
	})
}

// EnqueueIPv6Rotate rotates large sets of IPv6 ports in chunks of 100.
func (s *Service) EnqueueIPv6Rotate(ctx context.Context, node *model.HubNode, req model.RotateRequest, ports []int) (*model.HubJob, int, error) {
	ports = dedupePositivePorts(ports)
	if len(ports) == 0 {
		return nil, http.StatusBadRequest, errors.New("không có proxy nào để xoay")
	}
	if !s.broker.IsOnline(node.ID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Node %q đang offline", node.Name)
	}

	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{node.ID}})
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	ids := proxyIdentities(list)

	job := model.HubJob{
		Kind:    model.JobKindIPv6Rotate,
		NodeID:  node.ID,
		Total:   len(ports),
		Message: fmt.Sprintf("Đang xếp hàng xoay %d IPv6 Proxy trên %s...", len(ports), node.Name),
	}
	return s.jobs.enqueue(node.ID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for start := 0; start < len(ports); start += IPv6RotateChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi xoay %d/%d proxy", j.Done, len(ports))
				return
			}
			end := min(start+IPv6RotateChunkSize, len(ports))
			chunk := ports[start:end]
			j.Message = fmt.Sprintf("Đang xoay đợt %d–%d / %d proxy...", start+1, end, len(ports))
			save()

			var res model.RotateResponse
			_, err := s.CallNodeJSONWithTimeout(jobCtx, node.ID, http.MethodPost, "/agent/v1/proxies/rotate", model.RotateRequest{
				Ports:  chunk,
				ProxyIDs: expectedProxyIDs(chunk, ids),
				Force:  req.Force,
				Reason: req.Reason,
			}, &res, 60*time.Second)
			if err != nil {
				if jobCtx.Err() != nil {
					return
				}
				rem := len(ports) - j.Done
				j.Failed += rem
				j.Done = len(ports)
				j.LastError = err.Error()
				j.Message = fmt.Sprintf("Xoay IPv6 dừng giữa chừng: %d thành công, %d lỗi", j.Succeeded, j.Failed)
				save()
				return
			}
			if res.Rev > 0 {
				_ = s.WaitForAppliedRev(jobCtx, node.ID, res.Rev)
			}
			if len(res.Results) > 0 {
				for _, r := range res.Results {
					if r.Error != "" {
						j.Failed++
						j.LastError = r.Error
					} else {
						j.Succeeded++
					}
					j.Done++
				}
			} else {
				j.Succeeded += len(chunk)
				j.Done += len(chunk)
			}
			save()
		}
		if j.Failed == 0 {
			j.Message = fmt.Sprintf("Đã xoay xong %d/%d IPv6 Proxy", j.Succeeded, len(ports))
		} else {
			j.Message = fmt.Sprintf("Xoay IPv6: %d thành công, %d lỗi", j.Succeeded, j.Failed)
		}
	})
}

// EnqueueNodeDelete deletes IPv6 or VPN proxies in chunks of 100.
func (s *Service) EnqueueNodeDelete(ctx context.Context, node *model.HubNode, rawPorts []int, force bool) (*model.HubJob, int, error) {
	ports := dedupePositivePorts(rawPorts)
	if len(ports) == 0 {
		return nil, http.StatusBadRequest, errors.New("cần chọn ít nhất 1 port để xóa")
	}
	if !s.broker.IsOnline(node.ID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Node %q đang offline", node.Name)
	}
	kind := model.JobKindIPv6Delete
	if node.NodeKind == model.NodeKindVPN {
		kind = model.JobKindVPNDelete
	}
	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{node.ID}})
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	ids := proxyIdentities(list)

	job := model.HubJob{
		Kind:    kind,
		NodeID:  node.ID,
		Total:   len(ports),
		Message: fmt.Sprintf("Đang xếp hàng xóa %d proxy trên %s...", len(ports), node.Name),
	}
	return s.jobs.enqueue(node.ID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for start := 0; start < len(ports); start += DeleteChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi xóa %d/%d proxy", j.Succeeded, len(ports))
				return
			}
			end := min(start+DeleteChunkSize, len(ports))
			chunk := ports[start:end]
			j.Message = fmt.Sprintf("Đang xóa đợt %d–%d / %d proxy...", start+1, end, len(ports))
			save()

			var mut model.MutationResponse
			_, err := s.CallNodeJSONWithTimeout(jobCtx, node.ID, http.MethodPost, "/agent/v1/proxies/delete", map[string]any{
				"ports": chunk,
				"proxy_ids": expectedProxyIDs(chunk, ids),
				"force": force,
			}, &mut, 60*time.Second)
			if err != nil {
				if jobCtx.Err() != nil {
					return
				}
				rem := len(ports) - j.Succeeded
				j.Failed = rem
				j.Done = j.Succeeded + j.Failed
				j.LastError = err.Error()
				j.Message = fmt.Sprintf("Xóa proxy dừng giữa chừng: %d/%d đã xóa", j.Succeeded, len(ports))
				save()
				return
			}
			if mut.Rev > 0 {
				_ = s.WaitForAppliedRev(jobCtx, node.ID, mut.Rev)
			}
			j.Succeeded += len(mut.Deleted)
			if missed := len(chunk) - len(mut.Deleted); missed > 0 {
				j.Failed += missed
				j.LastError = "Một số proxy đã đổi cổng hoặc đã bị xóa"
			}
			j.Done = j.Succeeded + j.Failed
			save()
		}
		j.Message = fmt.Sprintf("Đã xóa xong %d/%d proxy", j.Succeeded, len(ports))
	})
}

// EnqueueEgressModeBatch switches egress mode (4/6/64/46) for large batches in chunks of 100.
func (s *Service) EnqueueEgressModeBatch(ctx context.Context, node *model.HubNode, req model.BulkEgressModeRequest) (*model.HubJob, int, error) {
	ports := dedupePositivePorts(req.Ports)
	if len(ports) == 0 {
		return nil, http.StatusBadRequest, errors.New("cần chọn ít nhất 1 port")
	}
	if !s.broker.IsOnline(node.ID) {
		return nil, http.StatusServiceUnavailable, fmt.Errorf("Node %q đang offline", node.Name)
	}
	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{node.ID}})
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	ids := proxyIdentities(list)

	job := model.HubJob{
		Kind:    model.JobKindEgressModeBatch,
		NodeID:  node.ID,
		Total:   len(ports),
		Message: fmt.Sprintf("Đang xếp hàng đổi chế độ IP cho %d proxy trên %s...", len(ports), node.Name),
	}
	return s.jobs.enqueue(node.ID, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		for start := 0; start < len(ports); start += EgressModeChunkSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi đổi %d/%d proxy", j.Succeeded, len(ports))
				return
			}
			end := min(start+EgressModeChunkSize, len(ports))
			chunk := ports[start:end]
			j.Message = fmt.Sprintf("Đang đổi chế độ IP đợt %d–%d / %d...", start+1, end, len(ports))
			save()

			var mut model.MutationResponse
			_, err := s.CallNodeJSONWithTimeout(jobCtx, node.ID, http.MethodPost, "/agent/v1/proxies/egress-mode", model.BulkEgressModeRequest{
				Ports:      chunk,
				ProxyIDs:   expectedProxyIDs(chunk, ids),
				EgressMode: req.EgressMode,
			}, &mut, 60*time.Second)
			if err != nil {
				if jobCtx.Err() != nil {
					return
				}
				rem := len(ports) - j.Succeeded
				j.Failed = rem
				j.Done = j.Succeeded + j.Failed
				j.LastError = err.Error()
				j.Message = fmt.Sprintf("Đổi chế độ IP dừng giữa chừng: %d/%d thành công", j.Succeeded, len(ports))
				save()
				return
			}
			if mut.Rev > 0 {
				_ = s.WaitForAppliedRev(jobCtx, node.ID, mut.Rev)
			}
			j.Succeeded += len(chunk)
			j.Done = j.Succeeded + j.Failed
			save()
		}
		j.Message = fmt.Sprintf("Đã đổi chế độ IP cho %d/%d proxy", j.Succeeded, len(ports))
	})
}

// EnqueueFleetAllocate allocates large numbers of proxies across eligible online IPv6 VPS nodes in chunks of 100.
func (s *Service) EnqueueFleetAllocate(ctx context.Context, req model.FleetAllocateRequest, allowedNodeIDs map[string]bool) (*model.HubJob, int, error) {
	if req.Count <= 0 {
		return nil, http.StatusBadRequest, errors.New("count must be > 0")
	}
	if u := strings.TrimSpace(req.UsernamePrefix); u != "" {
		if err := auth.ValidateProxyUsername(u); err != nil {
			return nil, http.StatusBadRequest, err
		}
		req.UsernamePrefix = u
	}
	if !req.RandomPassword && req.SamePassword != "" {
		if err := auth.ValidateProxyPassword(req.SamePassword); err != nil {
			return nil, http.StatusBadRequest, err
		}
	}

	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	var candidates []model.HubNode
	for _, n := range nodes {
		if n.Revoked || (n.NodeKind != "" && n.NodeKind != model.NodeKindIPv6) || !s.broker.IsOnline(n.ID) {
			continue
		}
		if allowedNodeIDs != nil && !allowedNodeIDs[n.ID] {
			continue
		}
		if len(req.NodeIDs) > 0 && !containsStr(req.NodeIDs, n.ID) {
			continue
		}
		if len(req.Tags) > 0 && !hasAnyTag(n.Tags, req.Tags) {
			continue
		}
		if n.MaxProxies-n.ProxyCount > 0 {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		return nil, http.StatusBadRequest, errors.New("no online nodes with available quota match filters")
	}
	sort.Slice(candidates, func(i, j int) bool {
		return (candidates[i].MaxProxies - candidates[i].ProxyCount) > (candidates[j].MaxProxies - candidates[j].ProxyCount)
	})

	job := model.HubJob{
		Kind:    model.JobKindFleetAllocate,
		Total:   req.Count,
		Message: fmt.Sprintf("Đang xếp hàng cấp phát %d proxy trên %d VPS...", req.Count, len(candidates)),
	}
	return s.jobs.enqueue(fleetQueueKey, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		remaining := req.Count
		for _, n := range candidates {
			if remaining <= 0 {
				break
			}
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi cấp phát %d/%d proxy", j.Succeeded, req.Count)
				return
			}
			for remaining > 0 {
				if jobCtx.Err() != nil {
					j.Message = fmt.Sprintf("Đã hủy sau khi cấp phát %d/%d proxy", j.Succeeded, req.Count)
					return
				}
				mu := s.getNodeMutex(n.ID)
				mu.Lock()
				fresh, _ := s.repo.GetNode(jobCtx, n.ID)
				if fresh == nil || !s.broker.IsOnline(n.ID) {
					mu.Unlock()
					break
				}
				spare := fresh.MaxProxies - fresh.ProxyCount
				if spare <= 0 {
					mu.Unlock()
					break
				}
				take := min(remaining, min(spare, FleetAllocateChunkSize))
				j.Message = fmt.Sprintf("Đang cấp phát %d proxy trên %s (%d/%d)...", take, fresh.Name, j.Succeeded, req.Count)
				save()

				var mut model.MutationResponse
				_, err := s.CallNodeJSONWithTimeout(jobCtx, n.ID, http.MethodPost, "/agent/v1/proxies/bulk", model.BulkCreateRequest{
					Count:          take,
					Protocol:       req.Protocol,
					UsernamePrefix: req.UsernamePrefix,
					SamePassword:   req.SamePassword,
					RandomPassword: req.RandomPassword,
					IPv6Mode:       req.IPv6Mode,
					IPv4Fallback:   req.IPv4Fallback,
					AutoRotateMin:  req.AutoRotateMin,
				}, &mut, 60*time.Second)
				if err != nil {
					mu.Unlock()
					if jobCtx.Err() != nil {
						return
					}
					j.LastError = fmt.Sprintf("%s: %v", fresh.Name, err)
					save()
					break
				}
				if mut.Rev > 0 {
					_ = s.WaitForAppliedRev(jobCtx, n.ID, mut.Rev)
				}
				mu.Unlock()

				got := len(mut.Proxies)
				if got == 0 {
					got = take
				}
				j.Succeeded += got
				j.Done = j.Succeeded + j.Failed
				remaining -= got
				save()
			}
		}
		if remaining > 0 {
			j.Failed = remaining
			j.Done = j.Succeeded + j.Failed
			if j.LastError == "" {
				j.LastError = fmt.Sprintf("chỉ cấp phát được %d/%d proxy do hết quota khả dụng", j.Succeeded, req.Count)
			}
			j.Message = fmt.Sprintf("Cấp phát Fleet hoàn tất một phần: %d/%d proxy", j.Succeeded, req.Count)
		} else {
			j.Message = fmt.Sprintf("Đã cấp phát xong %d/%d proxy trên Fleet", j.Succeeded, req.Count)
		}
	})
}

const exitUpdateQueueKey = "__exit_update__"

// EnqueueWindowsExitRollingUpdate validates targets, pre-warms Hub's verified Windows Exit binary cache,
// and enqueues a rolling wave update job (default 3 machines/wave, idle nodes first, with circuit breaker).
func (s *Service) EnqueueWindowsExitRollingUpdate(ctx context.Context, nodeIDs []string, batchSize int, force bool, allowedNodeIDs map[string]bool) (*model.HubJob, int, error) {
	if batchSize <= 0 {
		batchSize = 3
	}
	if batchSize > 10 {
		batchSize = 10
	}

	binInfo, err := s.EnsureWindowsExitBinaryInfo(ctx)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}

	allNodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	allNodes = s.EnrichNodes(allNodes)
	byID := make(map[string]model.HubNode, len(allNodes))
	for _, n := range allNodes {
		byID[n.ID] = n
	}

	var targets []model.HubNode
	if len(nodeIDs) > 0 {
		seen := make(map[string]bool, len(nodeIDs))
		for _, id := range nodeIDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			if allowedNodeIDs != nil && !allowedNodeIDs[id] {
				return nil, http.StatusForbidden, errors.New("API key không có quyền truy cập node này")
			}
			n, ok := byID[id]
			if !ok {
				if len(nodeIDs) == 1 {
					return nil, http.StatusNotFound, errors.New("không tìm thấy node")
				}
				continue
			}
			if n.Revoked {
				if len(nodeIDs) == 1 {
					return nil, http.StatusBadRequest, errors.New("node đã bị thu hồi")
				}
				continue
			}
			if n.NodeKind != model.NodeKindExit || !strings.EqualFold(n.OSType, "windows") {
				if len(nodeIDs) == 1 {
					return nil, http.StatusBadRequest, errors.New("Node Linux sử dụng chế độ sandboxing an toàn (không cấp quyền root cho agent). Hãy SSH chạy: sudo v6node update")
				}
				continue
			}
			if !s.broker.IsOnline(n.ID) {
				if len(nodeIDs) == 1 {
					return nil, http.StatusServiceUnavailable, fmt.Errorf("Windows Exit Node %q đang offline", n.Name)
				}
				continue
			}
			if !force && !model.IsOutdatedVersion(n.Version, binInfo.Version) {
				if len(nodeIDs) == 1 {
					return nil, http.StatusBadRequest, fmt.Errorf("Windows Exit Node %q đã ở phiên bản mới nhất (v%s)", n.Name, model.NormalizeVersion(n.Version))
				}
				continue
			}
			targets = append(targets, n)
		}
	} else {
		for _, n := range allNodes {
			if n.Revoked || !s.broker.IsOnline(n.ID) {
				continue
			}
			if allowedNodeIDs != nil && !allowedNodeIDs[n.ID] {
				continue
			}
			if n.NodeKind != model.NodeKindExit || !strings.EqualFold(n.OSType, "windows") {
				continue
			}
			if !force && !model.IsOutdatedVersion(n.Version, binInfo.Version) {
				continue
			}
			targets = append(targets, n)
		}
	}

	if len(targets) == 0 {
		return nil, http.StatusBadRequest, fmt.Errorf("không có Windows NAT Exit Node online nào cần cập nhật lên v%s", binInfo.Version)
	}

	// Prioritize idle machines (active_conns == 0) first so active proxy traffic is disrupted last.
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].ActiveConns != targets[j].ActiveConns {
			return targets[i].ActiveConns < targets[j].ActiveConns
		}
		return targets[i].Name < targets[j].Name
	})

	queueKey := exitUpdateQueueKey
	jobNodeID := ""
	if len(targets) == 1 {
		queueKey = targets[0].ID
		jobNodeID = targets[0].ID
	}

	verifyTimeout := s.cfg.UpdateVerifyTimeout
	if verifyTimeout <= 0 {
		verifyTimeout = 75 * time.Second
	}

	job := model.HubJob{
		Kind:    model.JobKindExitRollingUpdate,
		NodeID:  jobNodeID,
		Total:   len(targets),
		Message: fmt.Sprintf("Đang xếp hàng cập nhật %d Windows Exit Node lên v%s...", len(targets), binInfo.Version),
	}

	return s.jobs.enqueue(queueKey, job, func(jobCtx context.Context, j *model.HubJob, save func()) {
		total := len(targets)
		for start := 0; start < total; start += batchSize {
			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi cập nhật %d/%d Windows Exit Node", j.Succeeded, total)
				return
			}
			end := min(start+batchSize, total)
			wave := targets[start:end]
			j.Message = fmt.Sprintf("Đang cập nhật đợt %d–%d / %d Windows Exit Node lên v%s...", start+1, end, total, binInfo.Version)
			save()

			type waveOutcome struct {
				nodeName string
				ok       bool
				errMsg   string
			}
			outcomes := make([]waveOutcome, len(wave))
			var wg sync.WaitGroup
			for idx, targetNode := range wave {
				wg.Add(1)
				go func(i int, tn model.HubNode) {
					defer wg.Done()
					oldEpoch := tn.SessionEpoch
					if fresh, ferr := s.repo.GetNode(jobCtx, tn.ID); ferr == nil && fresh != nil {
						oldEpoch = fresh.SessionEpoch
					}

					var trigResp model.ExitUpdateTriggerResponse
					_, callErr := s.CallNodeJSONWithTimeout(jobCtx, tn.ID, http.MethodPost, "/agent/v1/exit/update", model.ExitUpdateTriggerRequest{
						TargetVersion:  binInfo.Version,
						ExpectedSHA256: binInfo.SHA256,
						Force:          force,
					}, &trigResp, 3*time.Minute)
					if callErr != nil {
						outcomes[i] = waveOutcome{nodeName: tn.Name, ok: false, errMsg: fmt.Sprintf("%s: %v", tn.Name, callErr)}
						return
					}
					if trigResp.AlreadyLatest {
						outcomes[i] = waveOutcome{nodeName: tn.Name, ok: true}
						return
					}
					if !trigResp.Accepted {
						msg := trigResp.Message
						if msg == "" {
							msg = "agent từ chối lệnh cập nhật"
						}
						outcomes[i] = waveOutcome{nodeName: tn.Name, ok: false, errMsg: fmt.Sprintf("%s: %s", tn.Name, msg)}
						return
					}

					// Wait for the Exit Node to restart, reconnect with a newer session_epoch, and report target version.
					deadline := time.Now().Add(verifyTimeout)
					ticker := time.NewTicker(400 * time.Millisecond)
					defer ticker.Stop()
					var rollbackSeenAt time.Time
					for {
						select {
						case <-jobCtx.Done():
							outcomes[i] = waveOutcome{nodeName: tn.Name, ok: false, errMsg: "đã hủy"}
							return
						case <-ticker.C:
							fresh, _ := s.repo.GetNode(jobCtx, tn.ID)
							if fresh != nil && s.broker.IsOnline(tn.ID) && fresh.SessionEpoch > oldEpoch {
								if force || model.CompareSemver(fresh.Version, binInfo.Version) >= 0 {
									outcomes[i] = waveOutcome{nodeName: tn.Name, ok: true}
									return
								}
								// Node restarted and reconnected still on older version -> likely auto-rolled back!
								if rollbackSeenAt.IsZero() {
									rollbackSeenAt = time.Now()
								} else if time.Since(rollbackSeenAt) >= 1500*time.Millisecond {
									outcomes[i] = waveOutcome{
										nodeName: tn.Name,
										ok:       false,
										errMsg:   fmt.Sprintf("%s: đã khởi động lại nhưng vẫn ở v%s (đã tự rollback)", tn.Name, model.NormalizeVersion(fresh.Version)),
									}
									return
								}
							}
							if time.Now().After(deadline) {
								outcomes[i] = waveOutcome{
									nodeName: tn.Name,
									ok:       false,
									errMsg:   fmt.Sprintf("%s: quá thời gian chờ kết nối lại với bản v%s", tn.Name, binInfo.Version),
								}
								return
							}
						}
					}
				}(idx, targetNode)
			}
			wg.Wait()

			if jobCtx.Err() != nil {
				j.Message = fmt.Sprintf("Đã hủy sau khi cập nhật %d/%d Windows Exit Node", j.Succeeded, total)
				return
			}

			waveFailed := 0
			for _, o := range outcomes {
				if o.ok {
					j.Succeeded++
				} else {
					j.Failed++
					waveFailed++
					if o.errMsg != "" {
						j.LastError = o.errMsg
					}
				}
				j.Done = j.Succeeded + j.Failed
			}
			save()

			// Circuit Breaker: halt remaining waves if >50% (and at least 2 nodes) of this wave failed!
			remaining := total - end
			if remaining > 0 && waveFailed >= 2 && waveFailed*2 > len(wave) {
				j.Failed += remaining
				j.Done = total
				j.LastError = fmt.Sprintf("Circuit Breaker: dừng cập nhật cuốn chiếu vì %d/%d máy ở đợt trước thất bại (%s)", waveFailed, len(wave), j.LastError)
				j.Message = fmt.Sprintf("Tự động dừng để bảo vệ Fleet: %d thành công, %d lỗi/chưa chạy", j.Succeeded, j.Failed)
				save()
				return
			}
		}

		if j.Failed == 0 {
			j.Message = fmt.Sprintf("Đã cập nhật thành công %d/%d Windows Exit Node lên v%s", j.Succeeded, total, binInfo.Version)
		} else if j.Succeeded > 0 {
			j.Message = fmt.Sprintf("Cập nhật hoàn tất một phần: %d thành công, %d lỗi", j.Succeeded, j.Failed)
		} else {
			j.Message = fmt.Sprintf("Cập nhật thất bại (%d máy lỗi)", j.Failed)
		}
	})
}
