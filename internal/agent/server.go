package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"v6node/internal/model"
)

// HubRPCHandler wraps the agent API marking requests as originating from the Central Hub yamux tunnel.
func (s *Service) HubRPCHandler() http.Handler {
	mux := s.buildMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-V6Node-Source", "hub")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

// LocalCLIHandler wraps the agent API marking requests as originating from the local Unix socket CLI.
func (s *Service) LocalCLIHandler() http.Handler {
	mux := s.buildMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-V6Node-Source")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func validateLoopbackTCPControlAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("địa chỉ tcp control socket không hợp lệ %q: %w", addr, err)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("tcp control socket chỉ được phép bind loopback (127.0.0.1/localhost), từ chối %q", addr)
	}
	return nil
}

// ServeLocalSocket starts the local CLI control server on a Unix socket (0600 + SO_PEERCRED on Linux)
// or loopback tcp://127.0.0.1:port if explicitly configured.
func (s *Service) ServeLocalSocket(ctx context.Context, socketPath string) (net.Listener, error) {
	if socketPath == "" {
		socketPath = DefaultSocketPath(s.cfg.DataDir)
	}
	var (
		ln  net.Listener
		err error
	)
	if strings.HasPrefix(socketPath, "tcp://") {
		addr := strings.TrimPrefix(socketPath, "tcp://")
		if err := validateLoopbackTCPControlAddr(addr); err != nil {
			return nil, err
		}
		ln, err = net.Listen("tcp4", addr)
	} else {
		if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
			return nil, fmt.Errorf("create socket dir: %w", err)
		}
		_ = os.Remove(socketPath)
		ln, err = net.Listen("unix", socketPath)
		if err == nil {
			_ = os.Chmod(socketPath, 0o600)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("listen local socket %s: %w", socketPath, err)
	}

	wrappedLn := &peerCredListener{Listener: ln}
	srv := &http.Server{
		Handler:           s.LocalCLIHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		if !strings.HasPrefix(socketPath, "tcp://") {
			_ = os.Remove(socketPath)
		}
	}()
	go func() {
		if err := srv.Serve(wrappedLn); err != nil && err != http.ErrServerClosed {
			s.logger.Warn("local socket server stopped", "err", err)
		}
	}()
	return wrappedLn, nil
}

type peerCredListener struct {
	net.Listener
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := verifyUnixPeerCred(c); err != nil {
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func (s *Service) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	registerProxyPortMove(mux, s.MoveProxyPort, s.repo, &s.applyMu)

	mux.HandleFunc("GET /agent/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status(r.Context()))
	})

	mux.HandleFunc("GET /agent/v1/live-logs", func(w http.ResponseWriter, r *http.Request) {
		writeLiveLogsResponse(w, r, s.logBuf)
	})

	mux.HandleFunc("GET /agent/v1/quota", func(w http.ResponseWriter, r *http.Request) {
		ps, mp := s.getQuota(r.Context())
		writeJSON(w, http.StatusOK, model.QuotaConfig{PortStart: ps, MaxProxies: mp})
	})

	mux.HandleFunc("PUT /agent/v1/quota", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PortStart  int  `json:"port_start"`
			MaxProxies int  `json:"max_proxies"`
			ForceLocal bool `json:"force_local"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		fromHub := r.Header.Get("X-V6Node-Source") == "hub"
		if err := s.UpdateQuota(r.Context(), body.PortStart, body.MaxProxies, fromHub, body.ForceLocal); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, model.QuotaConfig{PortStart: body.PortStart, MaxProxies: body.MaxProxies})
	})

	mux.HandleFunc("GET /agent/v1/defaults", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.GetDefaults(r.Context()))
	})

	mux.HandleFunc("PUT /agent/v1/defaults", func(w http.ResponseWriter, r *http.Request) {
		var req model.NodeDefaults
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		defs, rev, err := s.UpdateDefaults(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"defaults": defs,
			"rev":      rev,
		})
	})

	mux.HandleFunc("GET /agent/v1/proxies", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.repo.ListProxies(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.Proxy{}
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("POST /agent/v1/proxies", func(w http.ResponseWriter, r *http.Request) {
		var req model.CreateProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.CreateProxy(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/bulk", func(w http.ResponseWriter, r *http.Request) {
		var req model.BulkCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.BulkCreate(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/rotate", func(w http.ResponseWriter, r *http.Request) {
		var req model.RotateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.RotateProxies(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ProxyIDs map[int]string `json:"proxy_ids,omitempty"`
			Ports []int `json:"ports"`
			Force bool  `json:"force"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.deleteProxies(r.Context(), req.Ports, req.Force, req.ProxyIDs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/egress-mode", func(w http.ResponseWriter, r *http.Request) {
		var req model.BulkEgressModeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.SetEgressModeBatch(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/quota", func(w http.ResponseWriter, r *http.Request) {
		var req model.BulkProxyQuotaRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.BulkUpdateProxyQuota(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("PATCH /agent/v1/proxies/{port}", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var req model.EditProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.EditProxy(r.Context(), port, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /agent/v1/proxies/{port}/check", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var req struct {
			EchoURL string `json:"echo_url"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		res, err := s.CheckProxy(r.Context(), port, req.EchoURL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /agent/v1/export", func(w http.ResponseWriter, r *http.Request) {
		format := r.URL.Query().Get("format")
		host := r.URL.Query().Get("host")
		out, err := s.ExportProxies(r.Context(), format, host)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if format == "json" {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(out))
	})

	// Local-only endpoint: NEVER exposed remotely over Hub yamux (Section 2.4).
	mux.HandleFunc("POST /agent/v1/import-3proxy", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-V6Node-Source") == "hub" {
			writeErr(w, http.StatusForbidden, "import-3proxy is only permitted from local SSH root CLI")
			return
		}
		var req model.Import3ProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.Import3Proxy(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("GET /agent/v1/creds", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.repo.ListCredentialHistory(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.CredentialHistory{}
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("GET /agent/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		port, _ := strconv.Atoi(r.URL.Query().Get("port"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		list, err := s.repo.ListRotationLogs(r.Context(), port, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.RotationLog{}
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("GET /agent/v1/sync/outbox", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh_prefix") == "1" {
			_, _ = s.CheckAndRebindSubnetImmediate(r.Context())
		}
		sinceRev, _ := strconv.ParseInt(r.URL.Query().Get("since_rev"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		events, needSnap, err := s.repo.FetchOutboxSince(r.Context(), sinceRev, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		curRev, _ := s.repo.CurrentRev(r.Context())
		st := s.Status(r.Context())
		writeJSON(w, http.StatusOK, model.SyncOutboxResponse{
			DBEpoch:      s.repo.DBEpoch(),
			CurrentRev:   curRev,
			NeedSnapshot: needSnap,
			Events:       events,
			Node:         &st,
		})
	})

	mux.HandleFunc("GET /agent/v1/sync/snapshot", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_ = s.WriteSnapshotGzip(r.Context(), w)
	})

	mux.HandleFunc("POST /agent/v1/sync/ack", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Rev int64 `json:"rev"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.repo.PruneOutbox(r.Context(), body.Rev); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acked_rev": body.Rev})
	})

	mux.HandleFunc("POST /agent/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-V6Node-Source") == "hub" {
			writeErr(w, http.StatusForbidden, "enroll is local only")
			return
		}
		var body struct {
			HubURL string `json:"hub_url"`
			Token  string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.Enroll(r.Context(), body.HubURL, body.Token)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /agent/v1/restore", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-V6Node-Source") == "hub" {
			writeErr(w, http.StatusForbidden, "restore is local only")
			return
		}
		var body struct {
			HubURL       string `json:"hub_url"`
			NodeID       string `json:"node_id"`
			RestoreToken string `json:"restore_token"`
			Token        string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		tok := body.RestoreToken
		if tok == "" {
			tok = body.Token
		}
		res, err := s.RestoreFromHub(r.Context(), body.HubURL, body.NodeID, tok)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
