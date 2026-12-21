package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"

	"v6node/internal/db"
	"v6node/internal/model"
	"v6node/internal/proxyengine"
)

var errInvalidProxyPort = errors.New("cổng đích không hợp lệ")
var errVPNPortBusy = errors.New("VPN đang thiết lập kết nối hoặc xoay, hãy thử lại khi trạng thái ổn định")

func loadProxyToMove(ctx context.Context, repo *db.NodeRepo, quota model.QuotaConfig, port int, req model.MoveProxyPortRequest) (*model.Proxy, error) {
	if req.NewPort == port || req.NewPort < max(1024, quota.PortStart) || req.NewPort > min(65535, quota.PortStart+quota.MaxProxies-1) {
		return nil, fmt.Errorf("%w: chọn cổng khác trong dải %d–%d", errInvalidProxyPort, quota.PortStart, quota.PortStart+quota.MaxProxies-1)
	}
	p, err := repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil || req.ProxyID == "" || p.ID != req.ProxyID {
		return nil, db.ErrProxyPortChanged
	}
	target, err := repo.GetProxy(ctx, req.NewPort)
	if err != nil {
		return nil, err
	}
	if target != nil {
		return nil, proxyengine.ErrProxyPortInUse
	}
	p.Port = req.NewPort
	return p, nil
}

func moveProxyListener(ctx context.Context, repo *db.NodeRepo, engine *proxyengine.Engine, port int, p *model.Proxy, activate func()) (*model.MutationResponse, error) {
	var rev int64
	err := engine.MoveProxyPort(port, p, func() error {
		var err error
		rev, err = repo.MoveProxyPort(ctx, port, p)
		return err
	}, activate)
	if err != nil {
		return nil, err
	}
	return &model.MutationResponse{Rev: rev, DBEpoch: repo.DBEpoch(), Proxy: p, Deleted: []int{port}}, nil
}

func (s *Service) MoveProxyPort(ctx context.Context, port int, req model.MoveProxyPortRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	start, count := s.getQuota(ctx)
	p, err := loadProxyToMove(ctx, s.repo, model.QuotaConfig{PortStart: start, MaxProxies: count}, port, req)
	if err != nil {
		return nil, err
	}
	out, err := moveProxyListener(ctx, s.repo, s.engine, port, p, nil)
	if err == nil {
		s.notifyHubOutbox()
	}
	return out, err
}

func (s *RelayService) MoveProxyPort(ctx context.Context, port int, req model.MoveProxyPortRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	p, err := loadProxyToMove(ctx, s.repo, s.getQuota(ctx), port, req)
	if err != nil {
		return nil, err
	}
	out, err := moveProxyListener(ctx, s.repo, s.engine, port, p, func() {
		s.router.MovePort(port, *p)
	})
	if err == nil {
		s.notifyHubOutbox()
		go s.pushStatsOnce(s.ctx)
	}
	return out, err
}

func (s *VPNService) MoveProxyPort(ctx context.Context, port int, req model.MoveProxyPortRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	start, count := s.getQuota(ctx)
	p, err := loadProxyToMove(ctx, s.repo, model.QuotaConfig{PortStart: start, MaxProxies: count}, port, req)
	if err != nil {
		return nil, err
	}

	s.rtMu.Lock()
	rt := s.runtimes[port]
	if rt != nil && (rt.rotating || rt.state == model.VPNStateQueued || rt.state == model.VPNStateConnecting ||
		rt.state == model.VPNStateVerifying || rt.state == model.VPNStateRetrying || (rt.state == model.VPNStateOnline && rt.slot == nil)) {
		s.rtMu.Unlock()
		return nil, errVPNPortBusy
	}
	var monitorCtx context.Context
	out, err := moveProxyListener(ctx, s.repo, s.engine, port, p, func() {
		if rt == nil {
			return
		}
		if rt.cancel != nil {
			rt.cancel()
			rt.cancel = nil
		}
		delete(s.runtimes, port)
		rt.port = p.Port
		rt.proxyID = p.ID
		if rt.slot != nil {
			rt.slot.port = p.Port
			monitorCtx, rt.cancel = context.WithCancel(s.ctx)
		}
		s.runtimes[p.Port] = rt
	})
	s.rtMu.Unlock()
	if err != nil {
		return nil, err
	}
	if monitorCtx != nil {
		slot := rt.slot
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if p.ForwardTarget != nil {
				s.forwardSupervisorLoop(monitorCtx, p.Port, slot)
				return
			}
			lease, err := s.repo.GetVPNLease(monitorCtx, p.VPNLeaseID)
			if err != nil || lease == nil {
				return
			}
			if s.monitorSlotUntilUnhealthy(monitorCtx, p.Port, slot, *lease) && s.detachSlotIfCurrent(p.Port, slot, *p) {
				s.portSupervisorLoop(monitorCtx, p.Port)
			}
		}()
	}
	s.notifyHubOutbox()
	go s.pushVPNStats(s.ctx, true)
	return out, nil
}

type proxyPortMover func(context.Context, int, model.MoveProxyPortRequest) (*model.MutationResponse, error)

func registerProxyPortMove(mux *http.ServeMux, move proxyPortMover, repo *db.NodeRepo, applyMu *sync.Mutex) {
	mux.HandleFunc("GET /agent/v1/proxy-identities/{proxyID}", func(w http.ResponseWriter, r *http.Request) {
		applyMu.Lock()
		defer applyMu.Unlock()
		var port int
		err := repo.DB().QueryRowContext(r.Context(), `SELECT port FROM proxies WHERE proxy_id = ?`, r.PathValue("proxyID")).Scan(&port)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, map[string]int{"port": port})
		case errors.Is(err, sql.ErrNoRows):
			writeErr(w, http.StatusNotFound, "không tìm thấy proxy")
		default:
			writeErr(w, http.StatusInternalServerError, "không thể đọc cổng proxy")
		}
	})
	mux.HandleFunc("POST /agent/v1/proxies/{port}/move-port", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		var req model.MoveProxyPortRequest
		if err != nil || port < 1 || port > 65535 || json.NewDecoder(r.Body).Decode(&req) != nil || req.ProxyID == "" {
			writeErr(w, http.StatusBadRequest, "cần cổng nguồn, cổng đích và định danh proxy")
			return
		}
		out, err := move(r.Context(), port, req)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, out)
		case errors.Is(err, errInvalidProxyPort):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, db.ErrProxyPortChanged), errors.Is(err, proxyengine.ErrProxyPortInUse), errors.Is(err, errVPNPortBusy):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, "không thể lưu thay đổi cổng trên Node")
		}
	})
}
