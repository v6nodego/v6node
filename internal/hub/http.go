package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/model"
	"v6node/internal/tunnel"
	"v6node/internal/webui"
)

type callerPrincipal struct {
	IsSession      bool
	UserID         string
	Username       string
	CSRFToken      string
	APIKey         *model.HubAPIKey
	Scopes         map[string]bool
	AllowedNodeIDs map[string]bool // nil = all nodes
	AllowedTags    []string
}

func (p *callerPrincipal) hasScope(sc string) bool {
	if p.IsSession || p.Scopes[model.ScopeAdmin] {
		return true
	}
	if p.Scopes[sc] {
		return true
	}
	// operator implies readonly
	if sc == model.ScopeReadonly && p.Scopes[model.ScopeOperator] {
		return true
	}
	return false
}

func (p *callerPrincipal) canReadSecrets() bool {
	return p.IsSession || p.Scopes[model.ScopeAdmin] || p.Scopes[model.ScopeSecretsRead]
}

func (p *callerPrincipal) isNodeScoped() bool {
	return !p.IsSession && (len(p.AllowedNodeIDs) > 0 || len(p.AllowedTags) > 0)
}

func (p *callerPrincipal) canAccessNode(n *model.HubNode) bool {
	if p.IsSession || (len(p.AllowedNodeIDs) == 0 && len(p.AllowedTags) == 0) {
		return true
	}
	if len(p.AllowedNodeIDs) > 0 && p.AllowedNodeIDs[n.ID] {
		return true
	}
	if len(p.AllowedTags) > 0 && hasAnyTag(n.Tags, p.AllowedTags) {
		return true
	}
	return false
}

// Handler builds the complete HTTP router for v6node-hub (API + Agent WSS + Quick Rotate + Echo + Embedded Web UI).
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()

	// --- Public / Agent / Edge Endpoints (no cookie/API-key auth) ---

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": HubVersion})
	})

	// Echo-IP endpoint (C4, M8, M9 + Note #2): prioritizes CF-Connecting-IPv6 / CF-Connecting-IP, rate-limited.
	mux.HandleFunc("GET /api/v1/echo", func(w http.ResponseWriter, r *http.Request) {
		ip := tunnel.ExtractClientIP(r)
		if !s.echoLimiter.Allow(ip) {
			writeErr(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ip":        ip,
			"timestamp": time.Now().UTC().Format(time.RFC3339),
		})
	})

	// Agent WSS Tunnel & Onboarding
	mux.HandleFunc("GET /api/v1/agent/ws", s.broker.HandleAgentWS)

	mux.HandleFunc("POST /api/v1/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		clientIP := tunnel.ExtractClientIP(r)
		if !s.enrollLimiter.Allow(clientIP) {
			writeErr(w, http.StatusTooManyRequests, "quá nhiều yêu cầu ghi danh từ IP này, vui lòng thử lại sau")
			return
		}
		var req model.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.EnrollNode(r.Context(), req, clientIP)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("POST /api/v1/agent/restore", func(w http.ResponseWriter, r *http.Request) {
		var req model.RestoreNodeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.RestoreNode(r.Context(), req, tunnel.ExtractClientIP(r))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// Quick Rotate Link (H9): 128-bit token, anti-bot preview, GET requires ?go=1, POST rotates immediately, 15s cooldown, no creds.
	mux.HandleFunc("/api/v1/r/{token}", s.handleQuickRotate)

	// Shareable 1-Click Windows Exit Installer Download Link: 192-bit token, rate-limited, anti-bot preview, enforces revoked/expired/max_uses.
	mux.HandleFunc("GET /api/v1/d/{token}", func(w http.ResponseWriter, r *http.Request) {
		s.ServePublicExitInstaller(w, r, r.PathValue("token"))
	})

	// --- Session Auth Endpoints ---

	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		clientIP := tunnel.ExtractClientIP(r)
		if s.loginLimiter.IsBlocked(clientIP) {
			writeErr(w, http.StatusTooManyRequests, "quá nhiều lần đăng nhập sai, vui lòng thử lại sau")
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		uid, ok, err := s.repo.VerifyUser(r.Context(), body.Username, body.Password)
		if err != nil || !ok {
			s.loginLimiter.RecordFailure(clientIP)
			writeErr(w, http.StatusUnauthorized, "sai tên đăng nhập hoặc mật khẩu")
			return
		}
		sess, err := s.repo.CreateSession(r.Context(), uid, 24*time.Hour)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "v6node_session",
			Value:    sess.ID,
			Path:     "/",
			HttpOnly: true,
			Secure:   s.cfg.SecureCookies,
			SameSite: http.SameSiteStrictMode,
			Expires:  sess.ExpiresAt,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"username":   body.Username,
			"csrf_token": sess.CSRFToken,
			"expires_at": sess.ExpiresAt,
		})
	})

	mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if c, err := r.Cookie("v6node_session"); err == nil {
			_ = s.repo.DeleteSession(r.Context(), c.Value)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "v6node_session",
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   s.cfg.SecureCookies,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   -1,
		})
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		writeJSON(w, http.StatusOK, map[string]any{
			"username":   p.Username,
			"is_session": p.IsSession,
			"csrf_token": p.CSRFToken,
			"version":    HubVersion,
		})
	}))

	mux.HandleFunc("POST /api/v1/auth/password", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if !p.IsSession {
			writeErr(w, http.StatusForbidden, "chỉ đổi mật khẩu qua phiên đăng nhập Web")
			return
		}
		var body struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.NewPassword) < 8 {
			writeErr(w, http.StatusBadRequest, "mật khẩu mới tối thiểu 8 ký tự")
			return
		}
		_, ok, _ := s.repo.VerifyUser(r.Context(), p.Username, body.CurrentPassword)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "mật khẩu hiện tại không đúng")
			return
		}
		if err := s.repo.UpdateUserPassword(r.Context(), p.UserID, body.NewPassword); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	// --- Dashboard Overview & Alerts ---

	mux.HandleFunc("GET /api/v1/overview", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		nodes, err := s.listAccessibleNodes(r.Context(), p)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		var onlineCount, totalProxies, totalQuota int
		var activeConns int64
		for _, n := range nodes {
			if n.Online {
				onlineCount++
			}
			totalProxies += n.ProxyCount
			totalQuota += n.MaxProxies
			activeConns += n.ActiveConns
		}
		alerts, _ := s.repo.ListAlerts(r.Context(), 20)
		if alerts == nil {
			alerts = []model.HubAlert{}
		}
		apiURL, _ := s.repo.GetMeta(r.Context(), "public_api_url")
		writeJSON(w, http.StatusOK, map[string]any{
			"total_nodes":    len(nodes),
			"online_nodes":   onlineCount,
			"total_proxies":  totalProxies,
			"total_quota":    totalQuota,
			"active_conns":   activeConns,
			"public_api_url": apiURL,
			"alerts":         alerts,
			"version":        HubVersion,
		})
	}))

	// --- Nodes Management ---

	mux.HandleFunc("GET /api/v1/nodes", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		nodes, err := s.listAccessibleNodes(r.Context(), p)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, nodes)
	}))

	mux.HandleFunc("POST /api/v1/nodes/enroll-token", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			Name        string   `json:"name"`
			NodeKind    string   `json:"node_kind"`
			RelayNodeID string   `json:"relay_node_id"`
			Tags        []string `json:"tags"`
			PortStart   int      `json:"port_start"`
			MaxProxies  int      `json:"max_proxies"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
			writeErr(w, http.StatusBadRequest, "tên node không được để trống")
			return
		}
		nodeKind := strings.ToLower(strings.TrimSpace(body.NodeKind))
		switch nodeKind {
		case model.NodeKindVPN, model.NodeKindRelay, model.NodeKindExit:
		default:
			nodeKind = model.NodeKindIPv6
		}
		ps := body.PortStart
		mp := body.MaxProxies
		if nodeKind == model.NodeKindExit {
			ps = 0
			if mp < 1 {
				mp = 500
			}
		} else {
			if ps < 1024 {
				switch nodeKind {
				case model.NodeKindVPN:
					ps = 61000
				case model.NodeKindRelay:
					ps = 50000
				default:
					ps = 60000
				}
			}
			if mp < 1 {
				if nodeKind == model.NodeKindVPN {
					mp = 30
				} else {
					mp = 1000
				}
			}
		}
		tok, exp, err := s.repo.CreateEnrollTokenFull(r.Context(), strings.TrimSpace(body.Name), nodeKind, strings.TrimSpace(body.RelayNodeID), body.Tags, ps, mp, time.Hour)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		apiURL, _ := s.repo.GetMeta(r.Context(), "public_api_url")
		if apiURL == "" {
			apiURL = "https://api.domain.com"
		} else if clean, verr := validatePublicHubURL(apiURL); verr == nil {
			apiURL = clean
		} else {
			apiURL = "https://api.domain.com"
		}
		var oneLiner, winOneLiner string
		switch nodeKind {
		case model.NodeKindVPN:
			oneLiner = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo VPN_ONLY=1 HUB_URL=%s VPN_ENROLL_TOKEN=%s VPN_PORT_START=%d VPN_MAX_PROXIES=%d bash",
				shellSingleQuote(apiURL), shellSingleQuote(tok), ps, mp)
		case model.NodeKindRelay:
			oneLiner = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo RELAY_ONLY=1 HUB_URL=%s RELAY_ENROLL_TOKEN=%s RELAY_PORT_START=%d RELAY_MAX_PROXIES=%d RELAY_TUNNEL_PORT=8443 bash",
				shellSingleQuote(apiURL), shellSingleQuote(tok), ps, mp)
		case model.NodeKindExit:
			oneLiner = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo EXIT_ONLY=1 HUB_URL=%s EXIT_ENROLL_TOKEN=%s bash",
				shellSingleQuote(apiURL), shellSingleQuote(tok))
			winOneLiner = fmt.Sprintf("$env:HUB_URL='%s'; $env:ENROLL_TOKEN='%s'; irm https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-exit.ps1 | iex",
				strings.ReplaceAll(apiURL, "'", "''"), strings.ReplaceAll(tok, "'", "''"))
		default:
			oneLiner = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=%s ENROLL_TOKEN=%s PORT_START=%d MAX_PROXIES=%d bash",
				shellSingleQuote(apiURL), shellSingleQuote(tok), ps, mp)
		}
		resp := map[string]any{
			"token":      tok,
			"node_kind":  nodeKind,
			"expires_at": exp,
			"one_liner":  oneLiner,
		}
		if winOneLiner != "" {
			resp["windows_one_liner"] = winOneLiner
		}
		writeJSON(w, http.StatusCreated, resp)
	}))

	// --- Reusable MeshCentral-Style 1-Click Windows Exit Installers ---

	mux.HandleFunc("GET /api/v1/exit-installers", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		list, err := s.repo.ListExitInstallers(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.ExitInstaller{}
		}
		for i := range list {
			s.attachInstallerDownloadURL(r, &list[i])
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/exit-installers", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var req model.CreateExitInstallerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		inst, err := s.repo.CreateExitInstaller(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.attachInstallerDownloadURL(r, inst)
		writeJSON(w, http.StatusCreated, inst)
	}))

	mux.HandleFunc("POST /api/v1/exit-installers/{id}/share", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			PublicDownload *bool `json:"public_download"`
			RotateToken    bool  `json:"rotate_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		inst, err := s.repo.UpdateExitInstallerShare(r.Context(), r.PathValue("id"), body.PublicDownload, body.RotateToken)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.attachInstallerDownloadURL(r, inst)
		writeJSON(w, http.StatusOK, inst)
	}))

	mux.HandleFunc("POST /api/v1/exit-installers/{id}/revoke", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if err := s.repo.RevokeExitInstaller(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
	}))

	mux.HandleFunc("DELETE /api/v1/exit-installers/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if err := s.repo.DeleteExitInstaller(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	mux.HandleFunc("GET /api/v1/exit-installers/{id}/download", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		s.ServeStampedExitInstaller(w, r, r.PathValue("id"))
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, s.EnrichNodes([]model.HubNode{*node})[0])
	}))

	mux.HandleFunc("PATCH /api/v1/nodes/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var body struct {
			Name         string   `json:"name"`
			Tags         []string `json:"tags"`
			PortStart    int      `json:"port_start"`
			MaxProxies   int      `json:"max_proxies"`
			ExitMaxConns *int     `json:"exit_max_conns"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		ps := body.PortStart
		if ps == 0 {
			ps = node.PortStart
		}
		mp := body.MaxProxies
		if mp == 0 {
			mp = node.MaxProxies
		}
		updated, code, err := s.UpdateNodeQuota(r.Context(), node.ID, body.Name, body.Tags, ps, mp)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if body.ExitMaxConns != nil {
			updated, code, err = s.UpdateExitMaxConns(r.Context(), node.ID, *body.ExitMaxConns)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
		}
		writeJSON(w, http.StatusOK, s.EnrichNodes([]model.HubNode{*updated})[0])
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}/defaults", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var defs model.NodeDefaults
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodGet, "/agent/v1/defaults", nil, &defs)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, defs)
	}))

	mux.HandleFunc("PUT /api/v1/nodes/{id}/defaults", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.NodeDefaults
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var out struct {
			Defaults model.NodeDefaults `json:"defaults"`
			Rev      int64              `json:"rev"`
		}
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPut, "/agent/v1/defaults", req, &out)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if out.Rev > 0 {
			_ = s.WaitForAppliedRev(r.Context(), node.ID, out.Rev)
		}
		writeJSON(w, http.StatusOK, out.Defaults)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/wake", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var out map[string]any
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, fmt.Sprintf("/agent/v1/proxies/%d/wake", port), nil, &out)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, out)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/sleep", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var out map[string]any
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, fmt.Sprintf("/agent/v1/proxies/%d/sleep", port), nil, &out)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	}))

	mux.HandleFunc("PUT /api/v1/nodes/{id}/dns", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var body struct {
			DomainID  string `json:"domain_id"`
			Subdomain string `json:"subdomain"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		updated, err := s.AssignNodeSubdomain(r.Context(), node.ID, body.DomainID, body.Subdomain)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, s.EnrichNodes([]model.HubNode{*updated})[0])
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/revoke", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		if err := s.repo.SetNodeRevoked(r.Context(), node.ID, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.broker.Disconnect(node.ID)
		writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/restore-token", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		tok, exp, err := s.repo.CreateRestoreToken(r.Context(), node.ID, time.Hour)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		apiURL, _ := s.repo.GetMeta(r.Context(), "public_api_url")
		if apiURL == "" {
			apiURL = "https://api.domain.com"
		} else if clean, verr := validatePublicHubURL(apiURL); verr == nil {
			apiURL = clean
		} else {
			apiURL = "https://api.domain.com"
		}
		var cmd string
		if node.NodeKind == model.NodeKindVPN {
			cmd = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo VPN_ONLY=1 HUB_URL=%s RESTORE_FROM_HUB=%s RESTORE_TOKEN=%s bash",
				shellSingleQuote(apiURL), shellSingleQuote(node.ID), shellSingleQuote(tok))
		} else {
			cmd = fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/v6nodego/v6node/main/scripts/install-node.sh | sudo HUB_URL=%s RESTORE_FROM_HUB=%s RESTORE_TOKEN=%s bash",
				shellSingleQuote(apiURL), shellSingleQuote(node.ID), shellSingleQuote(tok))
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"node_id":       node.ID,
			"restore_token": tok,
			"expires_at":    exp,
			"command":       cmd,
		})
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/sync", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		if err := s.SyncNodeNowWithRefresh(r.Context(), node.ID); err != nil {
			code := http.StatusBadGateway
			if errors.Is(err, tunnel.ErrNodeOffline) {
				code = http.StatusServiceUnavailable
			}
			writeErr(w, code, err.Error())
			return
		}
		fresh, _ := s.repo.GetNode(r.Context(), node.ID)
		writeJSON(w, http.StatusOK, s.EnrichNodes([]model.HubNode{*fresh})[0])
	}))

	mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var affectedRelays, affectedExits []string
		if node.NodeKind == model.NodeKindExit {
			if atts, err := s.repo.ListRelayAttachments(r.Context(), "", node.ID); err == nil {
				for _, a := range atts {
					affectedRelays = append(affectedRelays, a.RelayNodeID)
				}
			}
		} else if node.NodeKind == model.NodeKindRelay {
			if atts, err := s.repo.ListRelayAttachments(r.Context(), node.ID, ""); err == nil {
				for _, a := range atts {
					affectedExits = append(affectedExits, a.ExitNodeID)
				}
			}
		}
		s.broker.Disconnect(node.ID)
		if err := s.repo.DeleteNode(r.Context(), node.ID); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, rid := range affectedRelays {
			go func(id string) { _ = s.SyncRelayPeers(context.Background(), id) }(rid)
		}
		for _, eid := range affectedExits {
			go func(id string) { _ = s.SyncExitRelays(context.Background(), id) }(eid)
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	// --- Per-Node Proxy Operations (Read from Mirror; Writes via Node RPC + Read-Your-Writes Outbox Sync) ---

	mux.HandleFunc("GET /api/v1/nodes/{id}/proxies", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		qf := db.ProxyQueryFilter{
			Protocol:       r.URL.Query().Get("protocol"),
			Family:         r.URL.Query().Get("family"),
			Search:         r.URL.Query().Get("q"),
			IncludeSecrets: p.canReadSecrets(),
		}
		var (
			list []model.HubMirrorProxy
			err  error
		)
		if node.NodeKind == model.NodeKindExit {
			list, err = s.ListProxiesForExitNode(r.Context(), node, qf)
		} else {
			qf.NodeIDs = []string{node.ID}
			list, err = s.repo.QueryFleetProxies(r.Context(), qf)
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.HubMirrorProxy{}
		}
		writeJSON(w, http.StatusOK, s.EnrichProxies(list))
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.CreateProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if u := strings.TrimSpace(req.Username); u != "" {
			if err := auth.ValidateProxyUsername(u); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			req.Username = u
		}
		if req.Password != "" {
			if err := auth.ValidateProxyPassword(req.Password); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() && mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		writeJSON(w, http.StatusCreated, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/bulk", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.BulkCreateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if u := strings.TrimSpace(req.UsernamePrefix); u != "" {
			if err := auth.ValidateProxyUsername(u); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			req.UsernamePrefix = u
		}
		if !req.RandomPassword && req.SamePassword != "" {
			if err := auth.ValidateProxyPassword(req.SamePassword); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if req.Count > IPv6CreateSyncLimit || req.Async {
			job, code, err := s.EnqueueIPv6BulkCreate(r.Context(), node, req)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeAsyncJob(w, job)
			return
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/bulk", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() {
			for _, pr := range mut.Proxies {
				pr.Password = ""
			}
		}
		writeJSON(w, http.StatusCreated, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/rotate", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.RotateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Reason == "" {
			req.Reason = "hub"
		}
		if node.NodeKind == model.NodeKindRelay {
			plan, perr := s.planRelayRotation(r.Context(), node.ID, req)
			if perr != nil {
				writeErr(w, http.StatusInternalServerError, perr.Error())
				return
			}
			if plan.totalTargets > 0 && (req.Async || plan.ipv6SlotCount > RelayRotateSyncLimit || plan.totalTargets > IPv6RotateSyncLimit) {
				job, code, err := s.EnqueueRelayRotate(r.Context(), node.ID, req, plan)
				if err != nil {
					writeErr(w, code, err.Error())
					return
				}
				writeAsyncJob(w, job)
				return
			}
			res, code, err := s.RotateRelayPorts(r.Context(), node.ID, req)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, res)
			return
		}
		// H3: VPN nodes rotate asynchronously and return HTTP 202 Accepted immediately!
		if node.NodeKind == model.NodeKindVPN {
			var asyncRes model.AsyncRotateResponse
			code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/rotate", req, &asyncRes)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeJSON(w, http.StatusAccepted, asyncRes)
			return
		}
		if req.Async || req.All || len(req.Ports) > IPv6RotateSyncLimit {
			var targetPorts []int
			if req.All {
				if list, lerr := s.repo.QueryFleetProxies(r.Context(), db.ProxyQueryFilter{NodeIDs: []string{node.ID}}); lerr == nil {
					targetPorts = make([]int, 0, len(list))
					for _, mp := range list {
						targetPorts = append(targetPorts, mp.Port)
					}
				}
			} else {
				targetPorts = dedupePositivePorts(req.Ports)
			}
			if len(targetPorts) > 0 && (req.Async || len(targetPorts) > IPv6RotateSyncLimit) {
				job, code, err := s.EnqueueIPv6Rotate(r.Context(), node, req, targetPorts)
				if err != nil {
					writeErr(w, code, err.Error())
					return
				}
				writeAsyncJob(w, job)
				return
			}
		}
		var res model.RotateResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/rotate", req, &res)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, res.Rev)
		writeJSON(w, http.StatusOK, res)
	}))

	// --- VPN Accounts, Leases & VPN Proxy Provisioning ---

	mux.HandleFunc("GET /api/v1/vpn/accounts", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền xem tài khoản VPN toàn fleet")
			return
		}
		list, err := s.repo.ListVPNAccounts(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.VPNAccount{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/vpn/accounts", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền quản lý tài khoản VPN toàn fleet")
			return
		}
		var req CreateVPNAccountRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		acc, err := s.CreateVPNAccount(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, acc)
	}))

	mux.HandleFunc("DELETE /api/v1/vpn/accounts/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền quản lý tài khoản VPN toàn fleet")
			return
		}
		if err := s.DeleteVPNAccount(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	mux.HandleFunc("POST /api/v1/vpn/accounts/{id}/refresh", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền quản lý tài khoản VPN toàn fleet")
			return
		}
		acc, err := s.RefreshVPNAccountCredentials(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, acc)
	}))

	mux.HandleFunc("GET /api/v1/vpn/accounts/{id}/locations", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền xem tài khoản VPN toàn fleet")
			return
		}
		locs, err := s.ListVPNAccountLocations(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if locs == nil {
			locs = []model.VPNLocation{}
		}
		writeJSON(w, http.StatusOK, locs)
	}))

	mux.HandleFunc("GET /api/v1/vpn/leases", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		reqNodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		allowed := s.accessibleNodeSet(r.Context(), p)
		if allowed != nil && reqNodeID != "" && !allowed[reqNodeID] {
			writeErr(w, http.StatusForbidden, "API key không có quyền truy cập node này")
			return
		}
		list, err := s.repo.ListVPNLeases(r.Context(), r.URL.Query().Get("account_id"), reqNodeID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if allowed != nil {
			filtered := make([]model.VPNAccountLease, 0, len(list))
			for _, l := range list {
				if allowed[l.NodeID] {
					filtered = append(filtered, l)
				}
			}
			list = filtered
		}
		if list == nil {
			list = []model.VPNAccountLease{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/vpn/accounts/{id}/leases", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền gán lease VPN")
			return
		}
		var body struct {
			NodeID     string `json:"node_id"`
			SeatBudget int    `json:"seat_budget"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.NodeID == "" {
			writeErr(w, http.StatusBadRequest, "node_id và seat_budget là bắt buộc")
			return
		}
		lease, err := s.UpsertVPNLease(r.Context(), r.PathValue("id"), body.NodeID, body.SeatBudget)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, lease)
	}))

	mux.HandleFunc("DELETE /api/v1/vpn/leases/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if p.isNodeScoped() {
			writeErr(w, http.StatusForbidden, "API key bị giới hạn theo node không có quyền thu hồi lease VPN")
			return
		}
		if err := s.DeleteVPNLease(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}/vpn/leases", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		list, err := s.repo.ListVPNLeases(r.Context(), "", node.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.VPNAccountLease{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/vpn/proxies", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		if node.NodeKind != model.NodeKindVPN {
			writeErr(w, http.StatusBadRequest, "node này là IPv6 node, không hỗ trợ tạo VPN proxy")
			return
		}
		var req model.CreateVPNProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if u := strings.TrimSpace(req.Username); u != "" {
			if err := auth.ValidateProxyUsername(u); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			req.Username = u
		}
		if req.Password != "" {
			if err := auth.ValidateProxyPassword(req.Password); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/vpn/proxies", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() {
			if mut.Proxy != nil {
				mut.Proxy.Password = ""
			}
			for _, pr := range mut.Proxies {
				pr.Password = ""
			}
		}
		writeJSON(w, http.StatusCreated, mut)
	}))

	// --- Relay Node <-> NAT Exit Node Management & Proxy Provisioning ---

	mux.HandleFunc("GET /api/v1/relays/attachments", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		list, err := s.ListRelayAttachmentsEnriched(r.Context(), r.URL.Query().Get("relay_id"), r.URL.Query().Get("exit_id"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/relays/{id}/exits", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		relayNode, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var body struct {
			ExitNodeID string `json:"exit_node_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.ExitNodeID) == "" {
			writeErr(w, http.StatusBadRequest, "exit_node_id là bắt buộc")
			return
		}
		att, err := s.AttachExitToRelay(r.Context(), relayNode.ID, strings.TrimSpace(body.ExitNodeID))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, att)
	}))

	mux.HandleFunc("DELETE /api/v1/relays/{id}/exits/{exit_id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		relayNode, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		if err := s.DetachExitFromRelay(r.Context(), relayNode.ID, r.PathValue("exit_id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"detached": true})
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/relay/proxies", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.CreateRelayProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		relayID := req.RelayNodeID
		exitID := req.ExitNodeID
		if node.NodeKind == model.NodeKindRelay {
			relayID = node.ID
		} else if node.NodeKind == model.NodeKindExit {
			exitID = node.ID
		} else {
			writeErr(w, http.StatusBadRequest, "chỉ Relay Node hoặc NAT Exit Node mới hỗ trợ tạo Relay Proxy")
			return
		}
		if req.Count > RelayCreateSyncLimit || req.Async {
			job, code, err := s.EnqueueRelayCreate(r.Context(), relayID, exitID, req)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeAsyncJob(w, job)
			return
		}
		mut, code, err := s.CreateRelayProxies(r.Context(), relayID, exitID, req)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if !p.canReadSecrets() {
			if mut.Proxy != nil {
				mut.Proxy.Password = ""
			}
			for _, pr := range mut.Proxies {
				pr.Password = ""
			}
		}
		writeJSON(w, http.StatusCreated, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/exit/probe", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		caps, code, err := s.ProbeExitCapabilities(r.Context(), node.ID)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, caps)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/delete", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req struct {
			Ports []int `json:"ports"`
			Force bool  `json:"force"`
			Async bool  `json:"async"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		uniquePorts := dedupePositivePorts(req.Ports)
		if len(uniquePorts) > DeleteSyncLimit || (req.Async && len(uniquePorts) > 0) {
			var (
				job  *model.HubJob
				code int
				err  error
			)
			if node.NodeKind == model.NodeKindRelay {
				job, code, err = s.EnqueueRelayDelete(r.Context(), node.ID, uniquePorts)
			} else {
				job, code, err = s.EnqueueNodeDelete(r.Context(), node, uniquePorts, req.Force)
			}
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeAsyncJob(w, job)
			return
		}
		if node.NodeKind == model.NodeKindRelay {
			mut, code, err := s.DeleteRelayPorts(r.Context(), node.ID, req.Ports)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, mut)
			return
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/delete", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/egress-mode", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.BulkEgressModeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		uniquePorts := dedupePositivePorts(req.Ports)
		if len(uniquePorts) > EgressModeSyncLimit || (req.Async && len(uniquePorts) > 0) {
			job, code, err := s.EnqueueEgressModeBatch(r.Context(), node, req)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeAsyncJob(w, job)
			return
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/egress-mode", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() {
			for _, pr := range mut.Proxies {
				pr.Password = ""
			}
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/quota", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var req model.BulkProxyQuotaRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPost, "/agent/v1/proxies/quota", req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if req.ResetBandwidthUsed {
			s.ClearCachedPortBandwidth(node.ID, req.Ports)
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() {
			for _, pr := range mut.Proxies {
				if pr != nil {
					pr.Password = ""
				}
			}
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}/live-logs", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		path := "/agent/v1/live-logs"
		if rawQ := r.URL.RawQuery; rawQ != "" {
			path += "?" + rawQ
		}
		var resp model.LiveLogsResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodGet, path, nil, &resp)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	mux.HandleFunc("GET /api/v1/hub/live-logs", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		q := r.URL.Query()
		var sinceSeq uint64
		if raw := strings.TrimSpace(q.Get("since_seq")); raw != "" {
			if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
				sinceSeq = v
			}
		}
		limit := 200
		if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v > 0 {
				limit = v
			}
		}
		writeJSON(w, http.StatusOK, s.QueryHubLiveLogs(sinceSeq, limit, strings.TrimSpace(q.Get("level")), strings.TrimSpace(q.Get("q"))))
	}))

	s.registerProxyPortMove(mux)

	mux.HandleFunc("PATCH /api/v1/nodes/{id}/proxies/{port}", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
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
		if req.Username != nil {
			u := strings.TrimSpace(*req.Username)
			if err := auth.ValidateProxyUsername(u); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			req.Username = &u
		}
		if req.Password != nil {
			if err := auth.ValidateProxyPassword(*req.Password); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		// Auto-attach any newly referenced Exit Nodes when editing a Relay port's pool or primary Exit
		if node.NodeKind == model.NodeKindRelay {
			wantExits := map[string]bool{}
			if req.RelayExitNodeID != nil && strings.TrimSpace(*req.RelayExitNodeID) != "" {
				wantExits[strings.TrimSpace(*req.RelayExitNodeID)] = true
			}
			if req.RelayExitPool != nil {
				for _, eid := range *req.RelayExitPool {
					if eid = strings.TrimSpace(eid); eid != "" {
						wantExits[eid] = true
					}
				}
			}
			for eid := range wantExits {
				existingAtts, _ := s.repo.ListRelayAttachments(r.Context(), node.ID, eid)
				if len(existingAtts) == 0 {
					if _, aerr := s.AttachExitToRelay(r.Context(), node.ID, eid); aerr != nil {
						writeErr(w, http.StatusBadRequest, aerr.Error())
						return
					}
				}
			}
		}
		var mut model.MutationResponse
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodPatch, fmt.Sprintf("/agent/v1/proxies/%d", port), req, &mut)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if req.ResetBandwidthUsed {
			s.ClearCachedPortBandwidth(node.ID, []int{port})
		}
		_ = s.WaitForAppliedRev(r.Context(), node.ID, mut.Rev)
		if !p.canReadSecrets() && mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/source", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var req model.SwitchVPNSourceRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		mut, code, err := s.SwitchVPNProxySource(r.Context(), node, port, req)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if !p.canReadSecrets() && mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("PUT /api/v1/nodes/{id}/proxies/{port}/forward", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var req model.SetProxyForwardRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		mut, code, err := s.SetVPNProxyForward(r.Context(), node, port, req, p.canAccessNode)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if !p.canReadSecrets() && mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("DELETE /api/v1/nodes/{id}/proxies/{port}/forward", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		mut, code, err := s.ClearVPNProxyForward(r.Context(), node, port)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if !p.canReadSecrets() && mut.Proxy != nil {
			mut.Proxy.Password = ""
		}
		writeJSON(w, http.StatusOK, mut)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/check", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if !s.checkLimiter.Allow(tunnel.ExtractClientIP(r)) {
			writeErr(w, http.StatusTooManyRequests, "check rate limit exceeded")
			return
		}
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		res, code, err := s.DualCheckProxy(r.Context(), node.ID, port)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/proxies/{port}/rotate-link", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		unlock := s.lockProxyPortMoves(node.ID)
		defer unlock()
		existing, err := s.repo.GetMirroredProxy(r.Context(), node.ID, port, false)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "không thể đọc proxy trên Hub")
			return
		}
		if existing == nil {
			writeErr(w, http.StatusNotFound, "không tìm thấy proxy")
			return
		}
		if existing.ProxyID != "" && s.broker.IsOnline(node.ID) {
			livePort, code, err := s.lookupLiveProxyPort(r.Context(), node.ID, existing.ProxyID)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			if livePort != port {
				writeErr(w, http.StatusConflict, "proxy đã đổi cổng, hãy tải lại danh sách")
				return
			}
		}
		rawTok, err := s.repo.IssueQuickRotateToken(r.Context(), node.ID, port)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		apiURL, _ := s.repo.GetMeta(r.Context(), "public_api_url")
		if apiURL == "" {
			apiURL = ""
		}
		path := "/api/v1/r/" + rawTok
		writeJSON(w, http.StatusCreated, map[string]string{
			"token":    rawTok,
			"path":     path,
			"url":      apiURL + path + "?go=1",
			"post_url": apiURL + path,
		})
	}))

	mux.HandleFunc("DELETE /api/v1/nodes/{id}/proxies/{port}/rotate-link", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		port, _ := strconv.Atoi(r.PathValue("port"))
		unlock := s.lockProxyPortMoves(node.ID)
		defer unlock()
		_ = s.repo.RevokeQuickRotateToken(r.Context(), node.ID, port)
		writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
	}))

	mux.HandleFunc("GET /api/v1/nodes/{id}/logs", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var logs []model.RotationLog
		code, err := s.CallNodeJSON(r.Context(), node.ID, http.MethodGet,
			"/agent/v1/logs?"+r.URL.RawQuery, nil, &logs)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, logs)
	}))

	// --- Fleet Search, Allocate, Rotate & Export ---

	mux.HandleFunc("GET /api/v1/fleet/proxies", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		nodeIDs, ok := s.resolveAccessibleNodeFilter(r.Context(), p, splitCSV(r.URL.Query().Get("node_id")), splitCSV(r.URL.Query().Get("tag")))
		if !ok {
			writeJSON(w, http.StatusOK, []model.HubMirrorProxy{})
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		if limit <= 0 || limit > 5000 {
			limit = 500
		}
		list, err := s.repo.QueryFleetProxies(r.Context(), db.ProxyQueryFilter{
			NodeIDs:        nodeIDs,
			Protocol:       r.URL.Query().Get("protocol"),
			Family:         r.URL.Query().Get("family"),
			Search:         r.URL.Query().Get("q"),
			IncludeSecrets: p.canReadSecrets(),
			Limit:          limit,
			Offset:         offset,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.HubMirrorProxy{}
		}
		writeJSON(w, http.StatusOK, s.EnrichProxies(list))
	}))

	mux.HandleFunc("POST /api/v1/fleet/allocate", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var req model.FleetAllocateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		allowed := s.accessibleNodeSet(r.Context(), p)
		if req.Count > FleetAllocateSyncLimit || req.Async {
			job, code, err := s.EnqueueFleetAllocate(r.Context(), req, allowed)
			if err != nil {
				writeErr(w, code, err.Error())
				return
			}
			writeAsyncJob(w, job)
			return
		}
		list, err := s.FleetAllocate(r.Context(), req, allowed)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !p.canReadSecrets() {
			for i := range list {
				list[i].Password = ""
			}
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"allocated": len(list),
			"proxies":   list,
		})
	}))

	// --- Hub Async Jobs (Plan 011) ---

	mux.HandleFunc("GET /api/v1/jobs", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		reqNodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 100 {
			limit = 20
		}
		allowed := s.accessibleNodeSet(r.Context(), p)
		if allowed != nil && reqNodeID != "" && !allowed[reqNodeID] {
			writeErr(w, http.StatusForbidden, "API key không có quyền truy cập node này")
			return
		}
		list, err := s.repo.ListHubJobs(r.Context(), reqNodeID, limit)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if allowed != nil {
			filtered := make([]model.HubJob, 0, len(list))
			for _, j := range list {
				if (j.NodeID != "" && allowed[j.NodeID]) || (j.TargetNodeID != "" && allowed[j.TargetNodeID]) {
					filtered = append(filtered, j)
				}
			}
			list = filtered
		}
		if list == nil {
			list = []model.HubJob{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("GET /api/v1/jobs/{id}", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		j, err := s.repo.GetHubJob(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if j == nil {
			writeErr(w, http.StatusNotFound, "không tìm thấy tác vụ")
			return
		}
		if allowed := s.accessibleNodeSet(r.Context(), p); allowed != nil {
			if !((j.NodeID != "" && allowed[j.NodeID]) || (j.TargetNodeID != "" && allowed[j.TargetNodeID])) {
				writeErr(w, http.StatusForbidden, "API key không có quyền xem tác vụ này")
				return
			}
		}
		writeJSON(w, http.StatusOK, j)
	}))

	mux.HandleFunc("POST /api/v1/jobs/{id}/cancel", s.requireAuth(model.ScopeOperator, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		existing, err := s.repo.GetHubJob(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if existing == nil {
			writeErr(w, http.StatusNotFound, "không tìm thấy tác vụ")
			return
		}
		if allowed := s.accessibleNodeSet(r.Context(), p); allowed != nil {
			if !((existing.NodeID != "" && allowed[existing.NodeID]) || (existing.TargetNodeID != "" && allowed[existing.TargetNodeID])) {
				writeErr(w, http.StatusForbidden, "API key không có quyền hủy tác vụ này")
				return
			}
		}
		j, code, err := s.jobs.CancelJob(r.Context(), existing.ID)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, j)
	}))

	// --- Fleet Remote & Auto-Update (Plan 012) ---

	mux.HandleFunc("GET /api/v1/updates/status", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		allowed := s.accessibleNodeSet(r.Context(), p)
		st, err := s.GetFleetUpdateStatus(r.Context(), allowed)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	mux.HandleFunc("POST /api/v1/nodes/{id}/update", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		node, ok := s.getAccessibleNode(w, r, p, r.PathValue("id"))
		if !ok {
			return
		}
		var body struct {
			Force bool `json:"force"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		allowed := s.accessibleNodeSet(r.Context(), p)
		job, code, err := s.EnqueueWindowsExitRollingUpdate(r.Context(), []string{node.ID}, 1, body.Force, allowed)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeAsyncJob(w, job)
	}))

	mux.HandleFunc("POST /api/v1/fleet/update-exits", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			NodeIDs   []string `json:"node_ids"`
			BatchSize int      `json:"batch_size"`
			Force     bool     `json:"force"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		allowed := s.accessibleNodeSet(r.Context(), p)
		job, code, err := s.EnqueueWindowsExitRollingUpdate(r.Context(), body.NodeIDs, body.BatchSize, body.Force, allowed)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeAsyncJob(w, job)
	}))

	mux.HandleFunc("GET /api/v1/fleet/export", s.requireAuth(model.ScopeReadonly, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if !p.canReadSecrets() {
			writeErr(w, http.StatusForbidden, "export yêu cầu quyền secrets:read")
			return
		}
		nodeIDs, ok := s.resolveAccessibleNodeFilter(r.Context(), p, splitCSV(r.URL.Query().Get("node_id")), splitCSV(r.URL.Query().Get("tag")))
		if !ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			return
		}
		list, err := s.repo.QueryFleetProxies(r.Context(), db.ProxyQueryFilter{
			NodeIDs:        nodeIDs,
			Protocol:       r.URL.Query().Get("protocol"),
			Family:         r.URL.Query().Get("family"),
			Search:         r.URL.Query().Get("q"),
			IncludeSecrets: true,
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		format := r.URL.Query().Get("format")
		hostMode := r.URL.Query().Get("host_mode") // ipv4 (default) | fqdn
		out := formatFleetExport(list, format, hostMode)
		if r.URL.Query().Get("send_telegram") == "1" {
			if err := s.SendTelegramExport(r.Context(), fmt.Sprintf("v6node Fleet Export (%d proxies)", len(list)), out); err != nil {
				writeErr(w, http.StatusBadGateway, err.Error())
				return
			}
		}
		if format == "json" {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(out))
	}))

	// --- Domains (Cloudflare Zones) ---

	mux.HandleFunc("GET /api/v1/domains", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		list, err := s.repo.ListDomains(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.HubDomain{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/domains", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			ZoneName string `json:"zone_name"`
			ZoneID   string `json:"zone_id"`
			CFToken  string `json:"cf_token"`
			AutoDDNS bool   `json:"auto_ddns"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ZoneName == "" || body.ZoneID == "" {
			writeErr(w, http.StatusBadRequest, "zone_name và zone_id là bắt buộc")
			return
		}
		d, err := s.repo.UpsertDomain(r.Context(), body.ZoneName, body.ZoneID, body.CFToken, body.AutoDDNS)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, d)
	}))

	mux.HandleFunc("DELETE /api/v1/domains/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if err := s.repo.DeleteDomain(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	// --- API Keys ---

	mux.HandleFunc("GET /api/v1/api-keys", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		list, err := s.repo.ListAPIKeys(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.HubAPIKey{}
		}
		writeJSON(w, http.StatusOK, list)
	}))

	mux.HandleFunc("POST /api/v1/api-keys", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			Name    string   `json:"name"`
			Scopes  []string `json:"scopes"`
			NodeIDs []string `json:"node_ids"`
			Tags    []string `json:"tags"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
			writeErr(w, http.StatusBadRequest, "tên API key là bắt buộc")
			return
		}
		k, raw, err := s.repo.CreateAPIKey(r.Context(), strings.TrimSpace(body.Name), body.Scopes, body.NodeIDs, body.Tags)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"api_key": k,
			"secret":  raw,
		})
	}))

	mux.HandleFunc("DELETE /api/v1/api-keys/{id}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if err := s.repo.DeleteAPIKey(r.Context(), r.PathValue("id")); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	// --- Settings & Hot Backup (VACUUM INTO) ---

	mux.HandleFunc("GET /api/v1/settings", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		apiURL, _ := s.repo.GetMeta(r.Context(), "public_api_url")
		uiURL, _ := s.repo.GetMeta(r.Context(), "public_ui_url")
		tgChat, _ := s.repo.GetMeta(r.Context(), "telegram_chat_id")
		tgTok, _ := s.repo.GetMeta(r.Context(), "telegram_bot_token")
		autoUpd, idleOnly := s.GetAutoUpdateSettings(r.Context())
		bak := s.GetBackupSettings(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"public_api_url":           apiURL,
			"public_ui_url":            uiURL,
			"telegram_chat_id":         tgChat,
			"telegram_has_token":       tgTok != "",
			"auto_update_windows_exit": autoUpd,
			"auto_update_idle_only":    idleOnly,
			"hub_version":              model.NormalizeVersion(HubVersion),
			"backup_enabled":           bak.Enabled,
			"backup_interval_hours":    bak.IntervalHours,
			"backup_retention_count":   bak.RetentionCount,
			"backup_send_telegram":     bak.SendTelegram,
			"backup_encrypt_external":  bak.EncryptExternal,
			"backup_s3_enabled":        bak.S3Enabled,
			"backup_s3_endpoint":       bak.S3Endpoint,
			"backup_s3_bucket":         bak.S3Bucket,
			"backup_s3_region":         bak.S3Region,
			"backup_s3_prefix":         bak.S3Prefix,
			"backup_s3_has_access_key": bak.S3HasAccessKey,
			"backup_s3_has_secret_key": bak.S3HasSecretKey,
		})
	}))

	mux.HandleFunc("PUT /api/v1/settings", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		var body struct {
			PublicAPIURL          *string `json:"public_api_url"`
			PublicUIURL           *string `json:"public_ui_url"`
			TelegramBotToken      *string `json:"telegram_bot_token"`
			TelegramChatID        *string `json:"telegram_chat_id"`
			AutoUpdateWindowsExit *bool   `json:"auto_update_windows_exit"`
			AutoUpdateIdleOnly    *bool   `json:"auto_update_idle_only"`
			BackupSettingsUpdateRequest
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.PublicAPIURL != nil {
			clean, err := validatePublicHubURL(*body.PublicAPIURL)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "public_api_url không hợp lệ: "+err.Error())
				return
			}
			_ = s.repo.SetMeta(r.Context(), "public_api_url", clean)
		}
		if body.PublicUIURL != nil {
			clean, err := validatePublicHubURL(*body.PublicUIURL)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "public_ui_url không hợp lệ: "+err.Error())
				return
			}
			_ = s.repo.SetMeta(r.Context(), "public_ui_url", clean)
		}
		if body.TelegramBotToken != nil && *body.TelegramBotToken != "" {
			_ = s.repo.SetSecretMeta(r.Context(), "telegram_bot_token", strings.TrimSpace(*body.TelegramBotToken))
		}
		if body.TelegramChatID != nil {
			_ = s.repo.SetMeta(r.Context(), "telegram_chat_id", strings.TrimSpace(*body.TelegramChatID))
		}
		if body.AutoUpdateWindowsExit != nil {
			val := "0"
			if *body.AutoUpdateWindowsExit {
				val = "1"
			}
			_ = s.repo.SetMeta(r.Context(), "auto_update_windows_exit", val)
		}
		if body.AutoUpdateIdleOnly != nil {
			val := "0"
			if *body.AutoUpdateIdleOnly {
				val = "1"
			}
			_ = s.repo.SetMeta(r.Context(), "auto_update_idle_only", val)
		}
		if err := s.SaveBackupSettings(r.Context(), body.BackupSettingsUpdateRequest); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("GET /api/v1/backups", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		writeJSON(w, http.StatusOK, s.BackupStatus(r.Context()))
	}))

	mux.HandleFunc("POST /api/v1/backups/run", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		status, err := s.RunBackupNow(r.Context(), "manual")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, status)
	}))

	mux.HandleFunc("GET /api/v1/backups/{filename}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		full, err := s.ResolveBackupFilePath(r.PathValue("filename"))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeErr(w, http.StatusNotFound, "không tìm thấy file backup")
			} else {
				writeErr(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		f, err := os.Open(full)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(full)))
		_, _ = io.Copy(w, f)
	}))

	mux.HandleFunc("DELETE /api/v1/backups/{filename}", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		if err := s.DeleteBackupFile(r.PathValue("filename")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeErr(w, http.StatusNotFound, "không tìm thấy file backup")
			} else {
				writeErr(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	}))

	mux.HandleFunc("POST /api/v1/backup", s.requireAuth(model.ScopeAdmin, func(w http.ResponseWriter, r *http.Request, p *callerPrincipal) {
		backupDir := filepath.Join(s.cfg.DataDir, "backups")
		dest := filepath.Join(backupDir, fmt.Sprintf("hub-%s.db", time.Now().UTC().Format("20060102-150405")))
		if err := db.VacuumInto(r.Context(), s.repo.DB(), dest); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if r.URL.Query().Get("download") == "1" {
			f, err := os.Open(dest)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			defer f.Close()
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(dest)))
			_, _ = io.Copy(w, f)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"backup_path": dest,
			"note":        "Hãy backup kèm file /etc/v6node-hub/master.key (0600) để giải mã mật khẩu proxy & Cloudflare token.",
		})
	}))

	// --- Embedded React Web UI (SPA fallback for all non-/api paths) ---
	uiHandler := webui.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "endpoint not found")
			return
		}
		uiHandler.ServeHTTP(w, r)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func writeAsyncJob(w http.ResponseWriter, job *model.HubJob) {
	writeJSON(w, http.StatusAccepted, model.AsyncJobResponse{
		Accepted: true,
		JobID:    job.ID,
		Status:   job.Status,
		Total:    job.Total,
		Message:  job.Message,
		Job:      job,
	})
}

func validatePublicHubURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, " \t\r\n'\"`$;&|<>()\\") {
		return "", errors.New("chứa ký tự không hợp lệ")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", errors.New("định dạng URL không hợp lệ")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("chỉ hỗ trợ scheme https hoặc http")
	}
	return s, nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// handleQuickRotate serves GET/POST /api/v1/r/{token} (H9).
func (s *Service) handleQuickRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "only GET and POST supported")
		return
	}

	// Anti-bot preview protection: never trigger rotation for chat link unfurlers!
	ua := strings.ToLower(r.UserAgent())
	for _, bot := range []string{"telegrambot", "slackbot", "discordbot", "whatsapp", "facebookexternalhit", "twitterbot", "linkedinbot", "skypeuripreview", "viber", "zalo"} {
		if strings.Contains(ua, bot) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "<!doctype html><html><head><title>v6node Quick Rotate</title></head><body>Quick Rotate Link (preview ignored)</body></html>")
			return
		}
	}

	clientIP := tunnel.ExtractClientIP(r)
	if !s.rotateLimiter.Allow(clientIP) {
		writeErr(w, http.StatusTooManyRequests, "quá nhiều yêu cầu từ IP của bạn")
		return
	}

	token := r.PathValue("token")
	rec, err := s.repo.LookupQuickRotateToken(r.Context(), token)
	if err != nil || rec == nil {
		writeErr(w, http.StatusNotFound, "invalid or revoked rotate link")
		return
	}

	// Bare GET without ?go=1 returns a safe confirmation payload/page (prevents accidental browser prefetch!)
	if r.Method == http.MethodGet && r.URL.Query().Get("go") != "1" {
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeJSON(w, http.StatusOK, map[string]any{
				"confirm_required": true,
				"port":             rec.Port,
				"hint":             "Gọi POST hoặc GET với ?go=1 để thực hiện xoay IPv6",
			})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>Xoay IPv6 Port %d</title></head><body style="font-family:sans-serif;max-width:480px;margin:60px auto;text-align:center"><h2>Xoay IPv6 cho Port %d</h2><form method="POST"><button type="submit" style="padding:12px 24px;font-size:16px;cursor:pointer">Xác nhận xoay IP ngay</button></form></body></html>`, rec.Port, rec.Port)
		return
	}

	unlock := s.lockProxyPortMoves(rec.NodeID)
	defer unlock()
	rec, err = s.repo.LookupQuickRotateToken(r.Context(), token)
	if err != nil || rec == nil {
		writeErr(w, http.StatusNotFound, "invalid or revoked rotate link")
		return
	}
	if rec.ProxyID != "" {
		livePort, code, err := s.lookupLiveProxyPort(r.Context(), rec.NodeID, rec.ProxyID)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if livePort != rec.Port {
			if err := s.SyncNodeNow(r.Context(), rec.NodeID); err != nil {
				writeErr(w, http.StatusServiceUnavailable, "Hub đang đồng bộ cổng mới của proxy")
				return
			}
			rec, err = s.repo.LookupQuickRotateToken(r.Context(), token)
			if err != nil || rec == nil || rec.Port != livePort {
				writeErr(w, http.StatusServiceUnavailable, "Hub đang đồng bộ cổng mới của proxy")
				return
			}
		}
	}
	expected := map[int]string{rec.Port: rec.ProxyID}
	node, _ := s.repo.GetNode(r.Context(), rec.NodeID)
	isVPN := node != nil && node.NodeKind == model.NodeKindVPN

	if isVPN {
		if mp, _ := s.repo.GetMirroredProxy(r.Context(), rec.NodeID, rec.Port, false); mp != nil && mp.ForwardTarget != nil {
			label := mp.ForwardTarget.Label
			if label == "" {
				label = mp.ForwardTarget.Addr
			}
			writeErr(w, http.StatusConflict, fmt.Sprintf("port %d đang bật Forward tạm thời sang %s — hãy gỡ Forward trước khi xoay IP VPN", rec.Port, label))
			return
		}
	}

	// Atomically check & claim cooldown per port: 15s for IPv6, 45s for VPN (H3)
	cooldown := s.cfg.QuickRotateCD
	if isVPN {
		cooldown = s.cfg.VPNQuickRotateCD
	}
	retryAfter, err := s.repo.ClaimQuickRotateCooldown(r.Context(), rec.NodeID, rec.Port, cooldown)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("cooldown active, retry in %ds", retryAfter))
		return
	}

	if isVPN {
		var asyncRes model.AsyncRotateResponse
		code, err := s.CallNodeJSON(r.Context(), rec.NodeID, http.MethodPost, "/agent/v1/proxies/rotate", model.RotateRequest{
			Ports:  []int{rec.Port},
			ProxyIDs: expected,
			Reason: "quick-rotate-link",
		}, &asyncRes)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":         true,
			"accepted":   true,
			"status":     asyncRes.Status,
			"job_id":     asyncRes.JobID,
			"port":       rec.Port,
			"rotated_at": time.Now().UTC().Format(time.RFC3339),
		})
		return
	}

	var rotRes model.RotateResponse
	if node != nil && node.NodeKind == model.NodeKindRelay {
		rRes, code, err := s.RotateRelayPorts(r.Context(), rec.NodeID, model.RotateRequest{
			Ports:  []int{rec.Port},
			ProxyIDs: expected,
			Reason: "quick-rotate-link",
		})
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		rotRes = *rRes
	} else {
		code, err := s.CallNodeJSON(r.Context(), rec.NodeID, http.MethodPost, "/agent/v1/proxies/rotate", model.RotateRequest{
			Ports:  []int{rec.Port},
			ProxyIDs: expected,
			Reason: "quick-rotate-link",
		}, &rotRes)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		_ = s.WaitForAppliedRev(r.Context(), rec.NodeID, rotRes.Rev)
	}

	// Response intentionally omits username/password credentials!
	var newIP string
	if len(rotRes.Results) > 0 {
		newIP = rotRes.Results[0].NewIP
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"port":       rec.Port,
		"new_ip":     newIP,
		"rotated_at": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Service) requireAuth(minScope string, next func(http.ResponseWriter, *http.Request, *callerPrincipal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticateRequest(r)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, err.Error())
			return
		}
		// Enforce CSRF token header on state-changing cookie-authenticated requests
		if p.IsSession && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get("X-CSRF-Token") != p.CSRFToken {
				writeErr(w, http.StatusForbidden, "invalid or missing CSRF token")
				return
			}
		}
		if !p.hasScope(minScope) {
			writeErr(w, http.StatusForbidden, "insufficient scope: requires "+minScope)
			return
		}
		next(w, r, p)
	}
}

func (s *Service) authenticateRequest(r *http.Request) (*callerPrincipal, error) {
	// 1. Bearer API Key
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(authHdr, "Bearer ") {
		rawKey := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		k, err := s.repo.LookupAPIKey(r.Context(), rawKey)
		if err != nil || k == nil {
			return nil, errors.New("invalid API key")
		}
		scopes := make(map[string]bool, len(k.Scopes))
		for _, sc := range k.Scopes {
			scopes[sc] = true
		}
		var allowedNodes map[string]bool
		if len(k.NodeIDs) > 0 {
			allowedNodes = make(map[string]bool, len(k.NodeIDs))
			for _, id := range k.NodeIDs {
				allowedNodes[id] = true
			}
		}
		return &callerPrincipal{
			IsSession:      false,
			Username:       "apikey:" + k.Name,
			APIKey:         k,
			Scopes:         scopes,
			AllowedNodeIDs: allowedNodes,
			AllowedTags:    k.Tags,
		}, nil
	}

	// 2. Session Cookie
	if c, err := r.Cookie("v6node_session"); err == nil && c.Value != "" {
		sess, err := s.repo.GetSession(r.Context(), c.Value)
		if err == nil && sess != nil {
			return &callerPrincipal{
				IsSession: true,
				UserID:    sess.UserID,
				Username:  sess.Username,
				CSRFToken: sess.CSRFToken,
				Scopes:    map[string]bool{model.ScopeAdmin: true, model.ScopeSecretsRead: true},
			}, nil
		}
	}
	return nil, errors.New("authentication required")
}

func (s *Service) listAccessibleNodes(ctx context.Context, p *callerPrincipal) ([]model.HubNode, error) {
	all, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	all = s.EnrichNodes(all)
	out := make([]model.HubNode, 0, len(all))
	for i := range all {
		if p.canAccessNode(&all[i]) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

func (s *Service) accessibleNodeSet(ctx context.Context, p *callerPrincipal) map[string]bool {
	if p.IsSession || (len(p.AllowedNodeIDs) == 0 && len(p.AllowedTags) == 0) {
		return nil
	}
	nodes, _ := s.listAccessibleNodes(ctx, p)
	set := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		set[n.ID] = true
	}
	return set
}

func (s *Service) getAccessibleNode(w http.ResponseWriter, r *http.Request, p *callerPrincipal, nodeID string) (*model.HubNode, bool) {
	node, err := s.repo.GetNode(r.Context(), nodeID)
	if err != nil || node == nil {
		writeErr(w, http.StatusNotFound, "node not found")
		return nil, false
	}
	if !p.canAccessNode(node) {
		writeErr(w, http.StatusForbidden, "API key không có quyền truy cập node này")
		return nil, false
	}
	return node, true
}

func (s *Service) resolveAccessibleNodeFilter(ctx context.Context, p *callerPrincipal, reqNodeIDs, reqTags []string) ([]string, bool) {
	nodes, err := s.listAccessibleNodes(ctx, p)
	if err != nil || len(nodes) == 0 {
		return nil, false
	}
	var ids []string
	for _, n := range nodes {
		if len(reqNodeIDs) > 0 && !containsStr(reqNodeIDs, n.ID) {
			continue
		}
		if len(reqTags) > 0 && !hasAnyTag(n.Tags, reqTags) {
			continue
		}
		ids = append(ids, n.ID)
	}
	if len(ids) == 0 {
		return nil, false
	}
	return ids, true
}

func formatFleetExport(list []model.HubMirrorProxy, format, hostMode string) string {
	if format == "json" {
		b, _ := json.MarshalIndent(list, "", "  ")
		return string(b)
	}
	var sb strings.Builder
	for _, p := range list {
		if !p.Enabled {
			continue
		}
		host := p.NodeIPv4
		if hostMode == "fqdn" && p.NodeFQDN != "" {
			host = p.NodeFQDN
		}
		if host == "" {
			host = p.NodeFQDN
		}
		scheme := "socks5"
		if p.Protocol == model.ProtoHTTP {
			scheme = "http"
		}
		switch format {
		case "host:port:user:pass":
			fmt.Fprintf(&sb, "%s:%d:%s:%s\n", host, p.Port, p.Username, p.Password)
		case "url":
			fmt.Fprintf(&sb, "%s://%s:%s@%s:%d\n", scheme, p.Username, p.Password, host, p.Port)
		default:
			fmt.Fprintf(&sb, "%s:%s@%s:%d\n", p.Username, p.Password, host, p.Port)
		}
	}
	return sb.String()
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
