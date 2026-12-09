package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"v6node/internal/auth"
	"v6node/internal/model"
)

// ErrNodeOffline is returned when a Node has no active yamux session (Hub maps to HTTP 503).
var ErrNodeOffline = errors.New("node is offline")

// NodeAuthenticator is implemented by the Hub service to verify Ed25519 handshakes,
// enforce anti-clone (machine_id/boot_id), and handle session lifecycle callbacks.
type NodeAuthenticator interface {
	AuthenticateNode(ctx context.Context, req model.TunnelAuthRequest, nonce, observedIP string, alreadyOnline bool) (model.TunnelAuthResponse, error)
	OnNodeConnected(ctx context.Context, nodeID string, req model.TunnelAuthRequest, observedIP string)
	OnNodeDisconnected(nodeID string, sessionEpoch int64)
}

type activeSession struct {
	nodeID       string
	sessionEpoch int64
	observedIP   string
	sess         *yamux.Session
	httpClient   *http.Client
	connectedAt  time.Time
}

// HubBroker manages incoming WSS+yamux sessions from VPS Nodes on the Central Hub.
type HubBroker struct {
	authenticator NodeAuthenticator
	pushHandler   http.Handler // Handles Node -> Hub push HTTP requests (/_tunnel/notify, /_tunnel/stats, etc.)
	logger        *slog.Logger
	upgrader      websocket.Upgrader

	mu       sync.RWMutex
	sessions map[string]*activeSession
}

// NewHubBroker creates a HubBroker.
func NewHubBroker(authenticator NodeAuthenticator, pushHandler http.Handler, logger *slog.Logger) *HubBroker {
	if logger == nil {
		logger = slog.Default()
	}
	return &HubBroker{
		authenticator: authenticator,
		pushHandler:   pushHandler,
		logger:        logger,
		upgrader: websocket.Upgrader{
			HandshakeTimeout: 15 * time.Second,
			CheckOrigin:      func(r *http.Request) bool { return true },
		},
		sessions: make(map[string]*activeSession),
	}
}

// ExtractClientIP reads CF-Connecting-IPv6 / CF-Connecting-IP (when behind cloudflared) or RemoteAddr.
func ExtractClientIP(r *http.Request) string {
	for _, hdr := range []string{"CF-Connecting-IPv6", "CF-Connecting-IP", "X-Real-IP"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// HandleAgentWS handles GET /api/v1/agent/ws from a VPS Node.
func (b *HubBroker) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	observedIP := ExtractClientIP(r)
	ws, err := b.upgrader.Upgrade(w, r, nil)
	if err != nil {
		b.logger.Warn("ws upgrade failed", "err", err, "remote", observedIP)
		return
	}
	defer ws.Close()

	// Step 1: Send random challenge nonce
	nonce, err := auth.RandomTokenURL(24)
	if err != nil {
		return
	}
	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if err := ws.WriteJSON(model.TunnelChallenge{
		Nonce:       nonce,
		ProtocolMin: model.TunnelProtocolMin,
		ProtocolMax: model.TunnelProtocolMax,
	}); err != nil {
		return
	}

	// Step 2: Receive signed auth request
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	var authReq model.TunnelAuthRequest
	if err := ws.ReadJSON(&authReq); err != nil {
		return
	}

	b.mu.RLock()
	_, alreadyOnline := b.sessions[authReq.NodeID]
	b.mu.RUnlock()

	authResp, err := b.authenticator.AuthenticateNode(r.Context(), authReq, nonce, observedIP, alreadyOnline)
	if err != nil {
		authResp.OK = false
		if authResp.StatusCode == 0 {
			authResp.StatusCode = http.StatusUnauthorized
		}
		if authResp.Error == "" {
			authResp.Error = err.Error()
		}
	}

	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if writeErr := ws.WriteJSON(authResp); writeErr != nil || !authResp.OK {
		return
	}

	_ = ws.SetReadDeadline(time.Time{})
	_ = ws.SetWriteDeadline(time.Time{})

	// Step 3: Establish yamux.Client over the authenticated WebSocket
	sess, err := yamux.Client(NewWSNetConn(ws), DefaultYamuxConfig())
	if err != nil {
		b.logger.Warn("yamux client init failed", "node_id", authReq.NodeID, "err", err)
		return
	}

	hc := &http.Client{
		// Per-request deadlines are controlled via request ctx (e.g. 30s normal RPC, 60s batch RPC)
		// so large batch chunks are never truncated by a fixed client-wide timeout.
		Timeout: 0,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return sess.Open()
			},
			MaxIdleConns:    8,
			IdleConnTimeout: 60 * time.Second,
		},
	}

	as := &activeSession{
		nodeID:       authReq.NodeID,
		sessionEpoch: authResp.SessionEpoch,
		observedIP:   observedIP,
		sess:         sess,
		httpClient:   hc,
		connectedAt:  time.Now().UTC(),
	}

	// Atomically register session; supersede and close any older session_epoch for this node
	b.mu.Lock()
	old := b.sessions[authReq.NodeID]
	if old != nil && old.sessionEpoch > as.sessionEpoch {
		b.mu.Unlock()
		_ = sess.Close()
		return
	}
	b.sessions[authReq.NodeID] = as
	b.mu.Unlock()

	if old != nil {
		b.logger.Info("superseding previous node session", "node_id", authReq.NodeID, "old_epoch", old.sessionEpoch, "new_epoch", as.sessionEpoch)
		_ = old.sess.Close()
	}

	// Trigger initial outbox/snapshot sync asynchronously
	go b.authenticator.OnNodeConnected(context.Background(), authReq.NodeID, authReq, observedIP)

	// Serve reverse HTTP push streams initiated by Node (e.g. /_tunnel/notify, /_tunnel/stats)
	if b.pushHandler != nil {
		srv := &http.Server{
			Handler: http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				req.Header.Set("X-V6Node-ID", authReq.NodeID)
				req.Header.Set("X-V6Node-Observed-IP", observedIP)
				b.pushHandler.ServeHTTP(rw, req)
			}),
			ReadHeaderTimeout: 15 * time.Second,
		}
		_ = srv.Serve(sess)
	} else {
		<-sess.CloseChan()
	}

	// Clean up ONLY if this session is still the registered one for nodeID
	b.mu.Lock()
	if cur := b.sessions[authReq.NodeID]; cur == as {
		delete(b.sessions, authReq.NodeID)
	}
	b.mu.Unlock()
	_ = sess.Close()
	b.authenticator.OnNodeDisconnected(authReq.NodeID, as.sessionEpoch)
}

// IsOnline reports whether nodeID has an active yamux session.
func (b *HubBroker) IsOnline(nodeID string) bool {
	b.mu.RLock()
	as := b.sessions[nodeID]
	b.mu.RUnlock()
	return as != nil && !as.sess.IsClosed()
}

// ObservedIP returns the CF-Connecting-IP / RemoteAddr of the node's active WSS session.
func (b *HubBroker) ObservedIP(nodeID string) string {
	b.mu.RLock()
	as := b.sessions[nodeID]
	b.mu.RUnlock()
	if as == nil {
		return ""
	}
	return as.observedIP
}

// Disconnect forcefully terminates an active node session (used on revoke/rekey).
func (b *HubBroker) Disconnect(nodeID string) {
	b.mu.Lock()
	as := b.sessions[nodeID]
	delete(b.sessions, nodeID)
	b.mu.Unlock()
	if as != nil {
		_ = as.sess.Close()
	}
}

// DoNodeRequest sends an HTTP RPC over a yamux stream to nodeID.
// Returns ErrNodeOffline immediately if the node is not connected (no queuing).
func (b *HubBroker) DoNodeRequest(ctx context.Context, nodeID string, req *http.Request) (*http.Response, error) {
	b.mu.RLock()
	as := b.sessions[nodeID]
	b.mu.RUnlock()
	if as == nil || as.sess.IsClosed() {
		return nil, ErrNodeOffline
	}
	r2 := req.Clone(ctx)
	r2.URL.Scheme = "http"
	r2.URL.Host = "node.internal"
	resp, err := as.httpClient.Do(r2)
	if err != nil {
		if as.sess.IsClosed() {
			return nil, fmt.Errorf("%w: %v", ErrNodeOffline, err)
		}
		return nil, err
	}
	return resp, nil
}
