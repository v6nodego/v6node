package tunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"v6node/internal/auth"
	"v6node/internal/model"
)

// AgentClientConfig configures the outbound WSS+yamux client on a VPS Node.
type AgentClientConfig struct {
	HubURL             string
	NodeID             string
	PubKey             ed25519.PublicKey
	PrivKey            ed25519.PrivateKey
	MachineID          string
	BootID             string
	InsecureSkipVerify bool
	AllowInsecureHub   bool
	StatusProvider     func(ctx context.Context) model.NodeStatus
	RPCHandler         http.Handler // Serves Hub -> Node RPC requests over yamux streams
	OnConnected        func(ctx context.Context)
	Logger             *slog.Logger
}

// AgentClient maintains the persistent outbound tcp4 WSS+yamux session to the Central Hub.
type AgentClient struct {
	cfg       AgentClientConfig
	logger    *slog.Logger
	connected atomic.Bool
	epoch     atomic.Int64

	mu       sync.RWMutex
	session  *yamux.Session
	client   *http.Client
	obsIP    string
	notifyCh chan struct{}
}

// NewAgentClient constructs an outbound tunnel client.
func NewAgentClient(cfg AgentClientConfig) *AgentClient {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &AgentClient{
		cfg:      cfg,
		logger:   logger,
		notifyCh: make(chan struct{}, 1),
	}
}

func (c *AgentClient) IsConnected() bool { return c.connected.Load() }

func (c *AgentClient) ObservedIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.obsIP
}

// NotifyOutboxReady triggers an immediate lightweight push to the Hub so it pulls outbox deltas.
func (c *AgentClient) NotifyOutboxReady() {
	select {
	case c.notifyCh <- struct{}{}:
	default:
	}
}

// PushToHub sends a JSON POST over a yamux stream back to the Hub's internal tunnel handler.
func (c *AgentClient) PushToHub(ctx context.Context, path string, body any) error {
	c.mu.RLock()
	hc := c.client
	c.mu.RUnlock()
	if hc == nil {
		return errors.New("hub tunnel not connected")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hub.internal"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("hub tunnel push %s returned %d", path, resp.StatusCode)
	}
	return nil
}

// CallHubJSON sends a JSON POST over a yamux stream to the Hub and decodes the JSON response.
func (c *AgentClient) CallHubJSON(ctx context.Context, path string, reqBody, respOut any) error {
	c.mu.RLock()
	hc := c.client
	c.mu.RUnlock()
	if hc == nil {
		return errors.New("hub tunnel not connected")
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hub.internal"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("%s", errObj.Error)
		}
		return fmt.Errorf("hub tunnel rpc %s returned %d", path, resp.StatusCode)
	}
	if respOut != nil && len(raw) > 0 {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}

// GetHubJSON sends an authenticated GET request over the active yamux tunnel and decodes JSON into respOut.
func (c *AgentClient) GetHubJSON(ctx context.Context, path string, respOut any) error {
	c.mu.RLock()
	hc := c.client
	c.mu.RUnlock()
	if hc == nil {
		return errors.New("hub tunnel not connected")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://hub.internal"+path, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return fmt.Errorf("%s", errObj.Error)
		}
		return fmt.Errorf("hub tunnel get %s returned %d", path, resp.StatusCode)
	}
	if respOut != nil && len(raw) > 0 {
		return json.Unmarshal(raw, respOut)
	}
	return nil
}

// DownloadFromHub streams a binary asset from the Hub over the authenticated yamux tunnel into dst,
// computing SHA-256 on the fly with a bounded 32 KiB buffer and enforcing maxBytes.
func (c *AgentClient) DownloadFromHub(ctx context.Context, path string, dst io.Writer, maxBytes int64) (string, int64, http.Header, error) {
	c.mu.RLock()
	hc := c.client
	c.mu.RUnlock()
	if hc == nil || hc.Transport == nil {
		return "", 0, nil, errors.New("hub tunnel not connected")
	}
	if maxBytes <= 0 {
		maxBytes = 128 << 20 // 128 MiB safety cap
	}
	dlCli := &http.Client{
		Transport: hc.Transport,
		Timeout:   0, // controlled strictly by ctx
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://hub.internal"+path, nil)
	if err != nil {
		return "", 0, nil, err
	}
	resp, err := dlCli.Do(req)
	if err != nil {
		return "", 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return "", 0, resp.Header, fmt.Errorf("%s", errObj.Error)
		}
		return "", 0, resp.Header, fmt.Errorf("tải binary qua tunnel %s thất bại (HTTP %d)", path, resp.StatusCode)
	}

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	n, err := io.CopyBuffer(io.MultiWriter(dst, hasher), io.LimitReader(resp.Body, maxBytes+1), buf)
	if err != nil {
		return "", n, resp.Header, err
	}
	if n > maxBytes {
		return "", n, resp.Header, fmt.Errorf("kích thước file vượt giới hạn an toàn (%d bytes)", maxBytes)
	}
	return hex.EncodeToString(hasher.Sum(nil)), n, resp.Header, nil
}

// Run loops forever with exponential backoff + random jitter until ctx is cancelled.
func (c *AgentClient) Run(ctx context.Context) {
	backoff := 1 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		err := c.connectAndServe(ctx)
		c.setSession(nil, "")
		c.connected.Store(false)

		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			backoff = 1 * time.Second
		}
		// Random jitter (0.7x - 1.3x) to avoid thundering herd on Hub restarts (M5)
		jitter := time.Duration(float64(backoff) * (0.7 + rand.Float64()*0.6))
		c.logger.Warn("hub tunnel disconnected; reconnecting", "err", err, "retry_in", jitter.Round(time.Millisecond))

		select {
		case <-ctx.Done():
			return
		case <-time.After(jitter):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *AgentClient) setSession(sess *yamux.Session, obsIP string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != nil && c.session != sess {
		_ = c.session.Close()
	}
	c.session = sess
	if obsIP != "" {
		c.obsIP = obsIP
	}
	if sess == nil {
		c.client = nil
		return
	}
	c.client = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return sess.Open()
			},
			MaxIdleConns:    4,
			IdleConnTimeout: 30 * time.Second,
		},
	}
}

func (c *AgentClient) connectAndServe(ctx context.Context) error {
	wsURL, err := buildAgentWSURL(c.cfg.HubURL, c.cfg.AllowInsecureHub)
	if err != nil {
		return err
	}

	dialer := NewTCP4WSDialer(c.cfg.InsecureSkipVerify)
	ws, resp, err := dialer.DialContext(ctx, wsURL, http.Header{
		"User-Agent": []string{"v6node-agent/1"},
	})
	if err != nil {
		if resp != nil {
			return fmt.Errorf("ws dial %s (http %d): %w", wsURL, resp.StatusCode, err)
		}
		return fmt.Errorf("ws dial %s: %w", wsURL, err)
	}
	defer ws.Close()

	// Step 1: Read challenge from Hub
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	var challenge model.TunnelChallenge
	if err := ws.ReadJSON(&challenge); err != nil {
		return fmt.Errorf("read challenge: %w", err)
	}

	// Step 2: Sign challenge with Ed25519 private key and send TunnelAuthRequest
	epoch := time.Now().UnixNano()
	if prev := c.epoch.Load(); epoch <= prev {
		epoch = prev + 1
	}
	c.epoch.Store(epoch)

	st := c.cfg.StatusProvider(ctx)
	pubB64 := base64.StdEncoding.EncodeToString(c.cfg.PubKey)
	sigB64 := auth.SignChallenge(c.cfg.PrivKey, c.cfg.NodeID, challenge.Nonce, c.cfg.MachineID, c.cfg.BootID, epoch)

	authReq := model.TunnelAuthRequest{
		NodeID:         c.cfg.NodeID,
		NodeKind:       st.NodeKind,
		PublicKeyB64:   pubB64,
		SignatureB64:   sigB64,
		MachineID:       c.cfg.MachineID,
		BootID:          c.cfg.BootID,
		Hostname:        st.Hostname,
		IPv4Public:      st.IPv4Public,
		ProtocolMin:    model.TunnelProtocolMin,
		ProtocolMax:    model.TunnelProtocolMax,
		SessionEpoch:   epoch,
		DBEpoch:        st.DBEpoch,
		Rev:            st.Rev,
		Driver:         st.Driver,
		SingBoxVersion: st.SingBoxVersion,
		IPv6Subnet:     st.IPv6Subnet,
		IPv6Base:       st.IPv6Base,
		PortStart:       st.PortStart,
		MaxProxies:      st.MaxProxies,
		Version:         st.Version,
		RelayPublicAddr: st.RelayPublicAddr,
		OSType:          st.OSType,
		Arch:            st.Arch,
		IPv4Ready:       st.IPv4Ready,
		IPv6BaseReady:   st.IPv6BaseReady,
		IPv6MultiReady:  st.IPv6MultiReady,
		IPv6MultiReason: st.IPv6MultiReason,
	}
	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if err := ws.WriteJSON(authReq); err != nil {
		return fmt.Errorf("write auth request: %w", err)
	}

	// Step 3: Read auth response
	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	var authResp model.TunnelAuthResponse
	if err := ws.ReadJSON(&authResp); err != nil {
		return fmt.Errorf("read auth response: %w", err)
	}
	if !authResp.OK {
		return fmt.Errorf("hub rejected auth (status=%d): %s", authResp.StatusCode, authResp.Error)
	}
	// Clear WebSocket deadlines — yamux handles single-layer 20s keepalive from here on (M5).
	_ = ws.SetReadDeadline(time.Time{})
	_ = ws.SetWriteDeadline(time.Time{})

	// Step 4: Upgrade connection to yamux.Server (accepts Hub RPC streams + opens push streams)
	sess, err := yamux.Server(NewWSNetConn(ws), DefaultYamuxConfig())
	if err != nil {
		return fmt.Errorf("yamux server: %w", err)
	}
	defer sess.Close()

	c.setSession(sess, authResp.ObservedIP)
	c.connected.Store(true)
	c.logger.Info("connected to central hub", "hub", wsURL, "node_id", c.cfg.NodeID, "observed_ip", authResp.ObservedIP)

	// Serve incoming HTTP RPC requests from Hub over yamux streams
	srv := &http.Server{
		Handler:           c.cfg.RPCHandler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	if c.cfg.OnConnected != nil {
		go c.cfg.OnConnected(sessCtx)
	}

	// Forward outbox notifications to Hub whenever Node writes locally
	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-c.notifyCh:
				cur := c.cfg.StatusProvider(sessCtx)
				_ = c.PushToHub(sessCtx, "/_tunnel/notify", map[string]any{
					"node_id":  c.cfg.NodeID,
					"db_epoch": cur.DBEpoch,
					"rev":      cur.Rev,
				})
			}
		}
	}()

	// Close session when parent context is cancelled
	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	err = srv.Serve(sess)
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// ValidateHubURL enforces HTTPS/WSS for remote Hub URLs to prevent MITM credential/lease interception (M10).
// Plaintext http:// or ws:// is permitted only for loopback hosts (local dev/demo) or when allowInsecure is true.
func ValidateHubURL(hubURL string, allowInsecure bool) error {
	u, err := url.Parse(strings.TrimSpace(hubURL))
	if err != nil {
		return fmt.Errorf("hub_url không hợp lệ %q: %w", hubURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("hub_url thiếu host: %q", hubURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return nil
	case "http", "ws":
		host := u.Hostname()
		if allowInsecure || strings.EqualFold(host, "localhost") {
			return nil
		}
		if ip, perr := netip.ParseAddr(host); perr == nil && ip.Unmap().IsLoopback() {
			return nil
		}
		return fmt.Errorf("hub_url không dùng HTTPS/WSS (%q) bị từ chối để chống MITM (chỉ cho phép http/ws với localhost hoặc khi bật --allow-insecure-hub)", hubURL)
	default:
		return fmt.Errorf("scheme hub_url không được hỗ trợ: %q", u.Scheme)
	}
}

func buildAgentWSURL(hubURL string, allowInsecure bool) (string, error) {
	if err := ValidateHubURL(hubURL, allowInsecure); err != nil {
		return "", err
	}
	u, err := url.Parse(strings.TrimRight(hubURL, "/"))
	if err != nil {
		return "", fmt.Errorf("invalid hub url %q: %w", hubURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return "", fmt.Errorf("unsupported hub url scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/agent/ws"
	return u.String(), nil
}
