package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"v6node/internal/db"
	"v6node/internal/model"
)

func (s *Service) registerProxyPortMove(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/move-port", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, caller *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, caller, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		var req model.MoveProxyPortRequest
		if err != nil || port < 1 || port > 65535 || json.NewDecoder(r.Body).Decode(&req) != nil ||
			req.ProxyID == "" || req.NewPort == port || req.NewPort < 1024 || req.NewPort > 65535 {
			writeErr(w, http.StatusBadRequest, "cần định danh proxy và cổng đích hợp lệ khác cổng hiện tại")
			return
		}
		if node.NodeKind == model.NodeKindExit {
			writeErr(w, http.StatusBadRequest, "chọn proxy trên Node đang mở cổng")
			return
		}
		ctx := r.Context()
		s.proxyTopologyMu.Lock()
		defer s.proxyTopologyMu.Unlock()
		unlock := s.lockProxyPortMoves(node.ID)
		defer unlock()
		current, err := s.repo.GetMirroredProxy(ctx, node.ID, port, false)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "không thể đọc proxy trên Hub")
			return
		}
		if current == nil || current.ProxyID != req.ProxyID {
			writeErr(w, http.StatusConflict, "proxy tại cổng nguồn đã thay đổi hoặc Node chưa hỗ trợ đổi cổng")
			return
		}
		sources, err := s.repo.InboundFleetForwards(ctx, node.ID, port)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "không thể kiểm tra phụ thuộc Forward")
			return
		}
		if len(sources) != 0 {
			visible := make([]string, 0, len(sources))
			for _, src := range sources {
				if owner, err := s.repo.GetNode(ctx, src.NodeID); err == nil && owner != nil && caller.canAccessNode(owner) {
					visible = append(visible, fmt.Sprintf("%s:%d", owner.Name, src.Port))
				}
			}
			message := "Proxy đang là đích Fleet Forward"
			if len(visible) > 0 {
				message += " của " + strings.Join(visible, ", ")
			}
			writeErr(w, http.StatusConflict, message+". Hãy gỡ Forward trước khi đổi cổng.")
			return
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(ctx, node.ID, http.MethodPost, fmt.Sprintf("/agent/v1/proxies/%d/move-port", port), req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		syncErr := s.WaitForAppliedRev(ctx, node.ID, mut.Rev)
		mirrored, readErr := s.repo.GetMirroredProxy(ctx, node.ID, req.NewPort, false)
		if syncErr != nil || readErr != nil || mirrored == nil || mirrored.ProxyID != req.ProxyID {
			writeJSON(w, http.StatusAccepted, struct {
				model.MutationResponse
				SyncPending bool `json:"sync_pending"`
			}{mut, true})
			return
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}/proxy-identities/{proxyID}", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, caller *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, caller, r.PathValue("id"))
		if !ok {
			return
		}
		port, code, err := s.lookupLiveProxyPort(r.Context(), node.ID, r.PathValue("proxyID"))
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		s.scheduleNodeSync(node.ID)
		rows, err := s.repo.QueryFleetProxies(r.Context(), db.ProxyQueryFilter{NodeIDs: []string{node.ID}, ProxyID: r.PathValue("proxyID")})
		synced := err == nil && len(rows) == 1 && rows[0].Port == port
		writeJSON(w, http.StatusOK, map[string]any{"port": port, "sync_pending": !synced})
	}))
}

func (s *Service) lookupLiveProxyPort(ctx context.Context, nodeID, proxyID string) (int, int, error) {
	var result struct {
		Port int `json:"port"`
	}
	code, err := s.CallNodeJSON(ctx, nodeID, http.MethodGet, "/agent/v1/proxy-identities/"+url.PathEscape(proxyID), nil, &result)
	return result.Port, code, err
}

func (s *Service) lockProxyPortMoves(nodeID string) func() {
	entry, _ := s.proxyMoveLocks.LoadOrStore(nodeID, &sync.Mutex{})
	mu := entry.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func (s *Service) recordFleetForwardResult(ctx context.Context, nodeID string, port int, mut model.MutationResponse) {
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	proxyID := ""
	if mut.Proxy != nil {
		proxyID = mut.Proxy.ID
	}
	if err := s.repo.RecordFleetForwardResult(dbCtx, nodeID, port, proxyID, mut.DBEpoch, mut.Rev); err != nil {
		s.logger.Warn("record forward reservation revision", "node_id", nodeID, "port", port, "err", err)
	}
	_ = s.WaitForAppliedRev(ctx, nodeID, mut.Rev)
}

func proxyIdentities(proxies []model.HubMirrorProxy) map[int]string {
	ids := make(map[int]string, len(proxies))
	for _, p := range proxies {
		ids[p.Port] = p.ProxyID
	}
	return ids
}

func expectedProxyIDs(ports []int, known map[int]string) map[int]string {
	ids := make(map[int]string, len(ports))
	for _, port := range ports {
		id, exists := known[port]
		if !exists {
			// An unallocated port at enqueue time must not target a new proxy.
			id = "unallocated"
		}
		ids[port] = id
	}
	return ids
}
