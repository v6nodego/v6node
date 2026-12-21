package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/logbuf"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/proxyengine"
	"v6node/internal/relaytunnel"
	"v6node/internal/tunnel"
)

// RelayConfig configures the standalone Relay Node daemon (`v6node relay-agent`).
// Runs with 0 Linux capabilities and enforces port_start >= 1024 (no privileged ports).
type RelayConfig struct {
	DataDir            string
	SocketPath         string
	ListenHost         string // Public proxy listener host (default "0.0.0.0")
	PortStart          int    // Must be >= 1024 (default 50000)
	MaxProxies         int    // Default 1000
	RelayListenAddr    string // Dual-stack QUIC UDP + TLS/yamux TCP listener (default "0.0.0.0:8443")
	RelayPublicAddr    string // Advertised host:port for Exit Nodes (e.g. "103.1.2.3:8443"); auto-derived if empty
	EnableQUIC         *bool  // Optional override (default true)
	EnableTCP          *bool  // Optional override (default true)
	IPv4Public         string
	HubURL             string
	InsecureSkipVerify bool
	AllowInsecureHub   bool
	ZeroCopy           bool
	BlockPort25        bool
	IdleTimeoutSec     int
	GraceDrainSec      int
	MaxConnsGlobal     int
	MaxConnsPerPort    int
	ClientAllowlist    []string
	Logger             *slog.Logger
}

// RelayService coordinates the public Relay Node: Dual-Stack QUIC/TCP tunnel server + RelayRouter + ProxyEngine + Hub WSS tunnel.
type RelayService struct {
	cfg      RelayConfig
	logger   *slog.Logger
	logBuf   *logbuf.RingBuffer
	repo     *db.NodeRepo
	ssrf     *proxyengine.SSRFGuard
	engine   *proxyengine.Engine
	relaySrv *relaytunnel.Server
	router   *RelayRouter

	keyMu     sync.RWMutex
	pubKey    ed25519.PublicKey
	privKey   ed25519.PrivateKey
	machineID string
	bootID    string
	startedAt time.Time

	applyMu    sync.Mutex
	ipv4Mu     sync.RWMutex
	ipv4LAN    string
	ipv4Public string

	tunnelMu     sync.RWMutex
	tunnelCli    *tunnel.AgentClient
	tunnelCancel context.CancelFunc

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewRelayService initializes a Relay Node daemon.
func NewRelayService(ctx context.Context, cfg RelayConfig) (*RelayService, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/v6node-relay"
	}
	if cfg.ListenHost == "" {
		cfg.ListenHost = "0.0.0.0"
	}
	if cfg.PortStart <= 0 {
		cfg.PortStart = 50000
	}
	if cfg.PortStart < 1024 {
		return nil, fmt.Errorf("relay node yêu cầu port_start >= 1024 (không dùng port thấp <1024, nhận %d)", cfg.PortStart)
	}
	if cfg.MaxProxies <= 0 {
		cfg.MaxProxies = 1000
	}
	if err := netmgr.ValidatePortRange(cfg.PortStart, cfg.MaxProxies); err != nil {
		return nil, err
	}
	if cfg.RelayListenAddr == "" {
		cfg.RelayListenAddr = "0.0.0.0:8443"
	}
	if cfg.IdleTimeoutSec <= 0 {
		cfg.IdleTimeoutSec = 300
	}
	if cfg.GraceDrainSec <= 0 {
		cfg.GraceDrainSec = 10
	}
	if cfg.MaxConnsGlobal <= 0 {
		cfg.MaxConnsGlobal = 10000
	}
	if cfg.MaxConnsPerPort <= 0 {
		cfg.MaxConnsPerPort = 1000
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	wrappedLogger, logBuf := logbuf.WrapLogger(cfg.Logger, logbuf.DefaultCapacity)
	cfg.Logger = wrappedLogger
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create relay data dir: %w", err)
	}

	repo, err := db.OpenNodeRepo(filepath.Join(cfg.DataDir, "relay.db"))
	if err != nil {
		return nil, err
	}
	pub, priv, err := auth.LoadOrCreateEd25519Key(filepath.Join(cfg.DataDir, "identity.key"))
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("relay identity key: %w", err)
	}

	if v, _ := repo.GetMeta(ctx, "port_start"); v == "" {
		_ = repo.SetMeta(ctx, "port_start", strconv.Itoa(cfg.PortStart))
		_ = repo.SetMeta(ctx, "max_proxies", strconv.Itoa(cfg.MaxProxies))
	}
	if cfg.HubURL != "" {
		_ = repo.SetMeta(ctx, "hub_url", strings.TrimRight(cfg.HubURL, "/"))
	}
	nodeID, _ := repo.GetMeta(ctx, "node_id")

	ssrf := proxyengine.NewSSRFGuard(cfg.BlockPort25)
	if os.Getenv("V6NODE_ALLOW_LOOPBACK_TEST") == "1" {
		ssrf.SetAllowLoopbackForTests(true)
	}

	runCtx, runCancel := context.WithCancel(context.Background())

	s := &RelayService{
		cfg:       cfg,
		logger:    cfg.Logger,
		logBuf:    logBuf,
		repo:      repo,
		ssrf:      ssrf,
		pubKey:    pub,
		privKey:   priv,
		machineID: tunnel.ReadMachineID(cfg.DataDir),
		bootID:    tunnel.ReadBootID(),
		startedAt: time.Now(),
		ipv4LAN:   detectLocalIPv4(),
		ctx:       runCtx,
		cancel:    runCancel,
	}

	relaySrv, err := relaytunnel.NewServer(relaytunnel.ServerConfig{
		ListenAddr:  cfg.RelayListenAddr,
		RelayNodeID: nodeID,
		PrivKey:     priv,
		EnableQUIC:  cfg.EnableQUIC,
		EnableTCP:   cfg.EnableTCP,
		Logger:      cfg.Logger,
		OnChange: func(exitNodeID string, connected bool) {
			if s.router != nil {
				s.router.OnExitChanged(exitNodeID, connected)
			}
			go s.pushStatsOnce(s.ctx)
		},
	})
	if err != nil {
		runCancel()
		_ = repo.Close()
		return nil, fmt.Errorf("init relay tunnel server: %w", err)
	}
	s.relaySrv = relaySrv
	s.router = NewRelayRouter(relaySrv, nodeID)

	eng := proxyengine.NewEngine(nil, proxyengine.EngineConfig{
		ListenHost:       cfg.ListenHost,
		HandshakeTimeout: 10 * time.Second,
		IdleTimeout:      time.Duration(cfg.IdleTimeoutSec) * time.Second,
		GraceDrain:       time.Duration(cfg.GraceDrainSec) * time.Second,
		MaxConnsGlobal:   cfg.MaxConnsGlobal,
		MaxConnsPerPort:  cfg.MaxConnsPerPort,
		ZeroCopy:         cfg.ZeroCopy,
		ClientAllowlist:  cfg.ClientAllowlist,
		SSRF:             ssrf,
		RelayDialer:      s.router,
	})
	s.engine = eng

	pubV4 := cfg.IPv4Public
	if pubV4 == "" {
		pubV4, _ = repo.GetMeta(ctx, "ipv4_public")
	}
	if pubV4 == "" && s.ipv4LAN != "" && s.ipv4LAN != "127.0.0.1" {
		pubV4 = s.ipv4LAN
	}
	if cfg.IPv4Public == "" && pubV4 == "127.0.0.1" {
		pubV4 = ""
	}
	s.ipv4Public = pubV4

	return s, nil
}

// RelayServer returns the underlying Dual-Stack QUIC/TCP relay server (useful for diagnostics & tests).
func (s *RelayService) RelayServer() *relaytunnel.Server { return s.relaySrv }

// Router returns the local multi-exit RelayRouter (useful for diagnostics & tests).
func (s *RelayService) Router() *RelayRouter { return s.router }

// LogBuffer returns the in-memory redacted live log buffer.
func (s *RelayService) LogBuffer() *logbuf.RingBuffer { return s.logBuf }

// Start boots the Dual-Stack QUIC/TCP tunnel listener, restores persisted authorized exits & proxy ports,
// and connects outbound to the Central Hub if enrolled.
func (s *RelayService) Start(ctx context.Context) error {
	// Load persisted Exit allowlist BEFORE opening the listener so Exit Nodes reconnect even if Hub is offline!
	peers, err := s.repo.ListAuthorizedExits(ctx)
	if err != nil {
		return fmt.Errorf("load authorized exits: %w", err)
	}
	s.applyAuthorizedExits(peers)

	if err := s.relaySrv.Start(s.ctx); err != nil {
		return err
	}
	s.enforceProxyQuotas(ctx)

	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return fmt.Errorf("load relay proxies: %w", err)
	}
	for _, p := range proxies {
		s.router.UpsertPort(p)
		if !p.Enabled {
			continue
		}
		if err := s.engine.UpsertProxy(p); err != nil {
			s.logger.Error("failed to bind relay proxy on boot", "port", p.Port, "err", err)
		}
	}

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.statsLoop(s.ctx)
	}()
	go func() {
		defer s.wg.Done()
		s.autoRotateLoop(s.ctx)
	}()

	if err := s.StartTunnelIfEnrolled(ctx); err != nil {
		s.logger.Warn("relay hub tunnel start skipped", "err", err)
	}
	return nil
}

// Close shuts down the Relay tunnel server, ProxyEngine, Hub tunnel, and SQLite DB cleanly.
func (s *RelayService) Close() error {
	s.cancel()
	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	s.tunnelMu.Unlock()
	if s.relaySrv != nil {
		_ = s.relaySrv.Close()
	}
	if s.engine != nil && s.repo != nil {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
		flushDirtyBandwidth(flushCtx, s.engine, s.repo, s.logger)
		flushCancel()
	}
	if s.engine != nil {
		s.engine.Close()
	}
	s.wg.Wait()
	if s.repo != nil {
		return s.repo.Close()
	}
	return nil
}

func (s *RelayService) applyAuthorizedExits(peers []model.RelayPeerSyncItem) {
	list := make([]relaytunnel.AuthorizedExit, 0, len(peers))
	for _, p := range peers {
		pk, err := base64.StdEncoding.DecodeString(p.PublicKeyB64)
		if err != nil || len(pk) != ed25519.PublicKeySize {
			continue
		}
		list = append(list, relaytunnel.AuthorizedExit{
			ExitNodeID: p.ExitNodeID,
			PubKey:     ed25519.PublicKey(pk),
			Name:       p.Name,
		})
	}
	s.relaySrv.SetAuthorizedExits(list)
	if s.router != nil {
		s.router.SetPeers(peers)
	}
}

func (s *RelayService) effectiveRelayPublicAddr() string {
	if strings.TrimSpace(s.cfg.RelayPublicAddr) != "" {
		return strings.TrimSpace(s.cfg.RelayPublicAddr)
	}
	bound := s.relaySrv.Addr()
	if bound == "" {
		bound = s.cfg.RelayListenAddr
	}
	_, port, err := net.SplitHostPort(bound)
	if err != nil || port == "" {
		port = "8443"
	}
	s.ipv4Mu.RLock()
	ip := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if ip == "" || ip == "0.0.0.0" || (ip == "127.0.0.1" && s.cfg.IPv4Public == "") {
		return net.JoinHostPort("0.0.0.0", port)
	}
	return net.JoinHostPort(ip, port)
}

func (s *RelayService) getQuota(ctx context.Context) model.QuotaConfig {
	psStr, _ := s.repo.GetMeta(ctx, "port_start")
	mpStr, _ := s.repo.GetMeta(ctx, "max_proxies")
	ps, _ := strconv.Atoi(psStr)
	mp, _ := strconv.Atoi(mpStr)
	if ps < 1024 {
		ps = s.cfg.PortStart
	}
	if mp <= 0 {
		mp = s.cfg.MaxProxies
	}
	return model.QuotaConfig{PortStart: ps, MaxProxies: mp}
}

func (s *RelayService) getDefaults(ctx context.Context) model.NodeDefaults {
	rotStr, _ := s.repo.GetMeta(ctx, "default_auto_rotate_min")
	rot, _ := strconv.Atoi(rotStr)
	return model.NodeDefaults{DefaultAutoRotateMin: rot}
}

// Status returns live Relay Node metadata for Hub and CLI.
func (s *RelayService) Status(ctx context.Context) model.NodeStatus {
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	name, _ := s.repo.GetMeta(ctx, "node_name")
	rev, _ := s.repo.CurrentRev(ctx)
	quota := s.getQuota(ctx)
	proxies, _ := s.repo.ListProxies(ctx)
	active := 0
	for _, p := range proxies {
		if p.Enabled {
			active++
		}
	}
	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	s.tunnelMu.RLock()
	hubConn := s.tunnelCli != nil && s.tunnelCli.IsConnected()
	s.tunnelMu.RUnlock()
	return model.NodeStatus{
		NodeID:             nodeID,
		NodeKind:           model.NodeKindRelay,
		HostID:             s.machineID,
		Name:               name,
		Driver:             "relay-dualstack",
		IPv4LAN:            s.ipv4LAN,
		IPv4Public:         ipv4Pub,
		PortStart:          quota.PortStart,
		MaxProxies:         quota.MaxProxies,
		ActiveProxies:      active,
		TotalProxies:       len(proxies),
		DBEpoch:            s.repo.DBEpoch(),
		Rev:                rev,
		MachineID:          s.machineID,
		BootID:             s.bootID,
		Version:            Version,
		UptimeSec:          int64(time.Since(s.startedAt).Seconds()),
		HubConnected:       hubConn,
		Enrolled:           nodeID != "",
		BlockPort25:        s.cfg.BlockPort25,
		ClientAllowlist:    s.cfg.ClientAllowlist,
		IdleTimeoutSec:     s.cfg.IdleTimeoutSec,
		MaxConnsGlobal:     s.cfg.MaxConnsGlobal,
		MaxConnsPerPort:    s.cfg.MaxConnsPerPort,
		ZeroCopy:           s.cfg.ZeroCopy,
		ActiveConns:        s.engine.GlobalActiveConns(),
		RelayListenAddr:    s.relaySrv.Addr(),
		RelayPublicAddr:    s.effectiveRelayPublicAddr(),
		ConnectedExitCount: s.relaySrv.ConnectedExitCount(),
	}
}

// Enroll exchanges a one-time Relay enroll token with the Central Hub and starts the Hub WSS tunnel.
func (s *RelayService) Enroll(ctx context.Context, hubURL, token string) (*model.EnrollResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || token == "" {
		return nil, errors.New("hub_url và token là bắt buộc")
	}
	st := s.Status(ctx)
	reqBody := model.EnrollRequest{
		Token:           token,
		NodeKind:        model.NodeKindRelay,
		PublicKeyB64:    base64.StdEncoding.EncodeToString(s.pubKey),
		MachineID:       s.machineID,
		BootID:          s.bootID,
		IPv4Public:      st.IPv4Public,
		IPv4LAN:         st.IPv4LAN,
		Driver:          "relay-dualstack",
		PortStart:       st.PortStart,
		MaxProxies:      st.MaxProxies,
		Version:         Version,
		RelayPublicAddr: s.effectiveRelayPublicAddr(),
	}
	b, _ := json.Marshal(reqBody)
	httpCli := tunnel.NewTCP4HTTPClient(15*time.Second, s.cfg.InsecureSkipVerify)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/api/v1/agent/enroll", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("enroll request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("enroll rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var enr model.EnrollResponse
	if err := json.Unmarshal(raw, &enr); err != nil {
		return nil, fmt.Errorf("decode enroll response: %w", err)
	}
	if enr.PortStart >= 1024 {
		_ = s.repo.SetMeta(ctx, "port_start", strconv.Itoa(enr.PortStart))
	}
	if enr.MaxProxies > 0 {
		_ = s.repo.SetMeta(ctx, "max_proxies", strconv.Itoa(enr.MaxProxies))
	}
	_ = s.repo.SetMeta(ctx, "node_id", enr.NodeID)
	_ = s.repo.SetMeta(ctx, "node_name", enr.Name)
	_ = s.repo.SetMeta(ctx, "hub_url", hubURL)
	s.relaySrv.SetRelayNodeID(enr.NodeID)
	s.router.SetRelayNodeID(enr.NodeID)

	if err := s.StartTunnelIfEnrolled(context.Background()); err != nil {
		return nil, err
	}
	return &enr, nil
}

// StartTunnelIfEnrolled connects outbound to the Central Hub WSS if enrolled.
func (s *RelayService) StartTunnelIfEnrolled(ctx context.Context) error {
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if nodeID == "" || hubURL == "" {
		return nil
	}
	s.relaySrv.SetRelayNodeID(nodeID)
	s.router.SetRelayNodeID(nodeID)

	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	tCtx, tCancel := context.WithCancel(s.ctx)
	cli := tunnel.NewAgentClient(tunnel.AgentClientConfig{
		HubURL:             hubURL,
		NodeID:             nodeID,
		PubKey:             s.pubKey,
		PrivKey:            s.privKey,
		MachineID:          s.machineID,
		BootID:             s.bootID,
		InsecureSkipVerify: s.cfg.InsecureSkipVerify,
		AllowInsecureHub:   s.cfg.AllowInsecureHub,
		StatusProvider:     s.Status,
		RPCHandler:         s.HubRPCHandler(),
		OnConnected: func(cctx context.Context) {
			if obs := s.tunnelObservedIP(); obs != "" && s.cfg.IPv4Public == "" {
				s.ipv4Mu.Lock()
				s.ipv4Public = obs
				s.ipv4Mu.Unlock()
				_ = s.repo.SetMeta(cctx, "ipv4_public", obs)
			}
			s.pushStatsOnce(cctx)
		},
		Logger: s.logger,
	})
	s.tunnelCli = cli
	s.tunnelCancel = tCancel
	s.tunnelMu.Unlock()

	go cli.Run(tCtx)
	return nil
}

func (s *RelayService) tunnelObservedIP() string {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil {
		return ""
	}
	return cli.ObservedIP()
}

func (s *RelayService) notifyHubOutbox() {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli != nil {
		cli.NotifyOutboxReady()
	}
}

func (s *RelayService) statsLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pushStatsOnce(ctx)
		}
	}
}

func (s *RelayService) pushStatsOnce(ctx context.Context) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	proxies, _ := s.repo.ListProxies(ctx)
	engineStats := s.engine.CollectStats(true)
	statByPort := make(map[int]model.ProxyStats, len(engineStats))
	for _, st := range engineStats {
		statByPort[st.Port] = st
	}

	out := make([]model.ProxyStats, 0, len(proxies))
	now := time.Now().UTC()
	for _, p := range proxies {
		ps := statByPort[p.Port]
		if ps.ProxyID != p.ID {
			ps = model.ProxyStats{}
		}
		ps.ProxyID = p.ID
		ps.Port = p.Port
		ps.UpdatedAt = now
		info := s.router.PortRuntimeStatus(p.Port)
		ps.ActiveExitNodeID = info.ActiveExitNodeID
		ps.RelayState = info.RelayState
		ps.RelayTransport = info.RelayTransport
		ps.LatencyMs = info.LatencyMs
		ps.OnlineExitCount = info.OnlineExitCount
		ps.TotalExitCount = info.TotalExitCount
		out = append(out, ps)
	}
	s.ipv4Mu.RLock()
	v4 := s.ipv4Public
	s.ipv4Mu.RUnlock()
	_ = cli.PushToHub(ctx, "/_tunnel/stats", model.StatsPushMessage{
		NodeID:      nodeID,
		ActiveConns: s.engine.GlobalActiveConns(),
		IPv4Public:  v4,
		Stats:       out,
	})
}

// BindRelayProxiesBulk allocates ports (>= 1024) on this Relay Node and binds each to an Exit Node slot.
func (s *RelayService) BindRelayProxiesBulk(ctx context.Context, specs []model.RelayProxyBindSpec) (*model.MutationResponse, error) {
	if len(specs) == 0 {
		return nil, errors.New("danh sách relay proxy trống")
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	quota := s.getQuota(ctx)
	existing, err := s.repo.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	usedPorts := make(map[int]bool, len(existing))
	for _, p := range existing {
		usedPorts[p.Port] = true
	}
	if len(existing)+len(specs) > quota.MaxProxies {
		return nil, fmt.Errorf("vượt quá hạn mức port của Relay Node (%d + %d > %d)", len(existing), len(specs), quota.MaxProxies)
	}

	minPort := quota.PortStart
	if minPort < 1024 {
		minPort = 1024
	}
	maxPort := quota.PortStart + quota.MaxProxies - 1
	if maxPort > 65535 {
		maxPort = 65535
	}

	nextFree := minPort
	allocPort := func(want int) (int, error) {
		if want > 0 {
			if want < 1024 || want < minPort || want > maxPort {
				return 0, fmt.Errorf("port %d nằm ngoài dải cho phép [%d..%d] (phải >= 1024)", want, minPort, maxPort)
			}
			if usedPorts[want] {
				return 0, fmt.Errorf("port %d đã được sử dụng trên Relay Node", want)
			}
			usedPorts[want] = true
			return want, nil
		}
		for nextFree <= maxPort {
			p := nextFree
			nextFree++
			if !usedPorts[p] {
				usedPorts[p] = true
				return p, nil
			}
		}
		return 0, errors.New("hết port trống trong quota của Relay Node")
	}

	toCreate := make([]model.Proxy, 0, len(specs))
	for _, sp := range specs {
		if !isValidRelayStrategy(sp.RelayStrategy) {
			return nil, fmt.Errorf("chiến lược định tuyến không hợp lệ %q", sp.RelayStrategy)
		}
		if !isValidRelayPoolScope(sp.RelayPoolScope) {
			return nil, fmt.Errorf("phạm vi pool không hợp lệ %q", sp.RelayPoolScope)
		}
		if !isValidRelayFailback(sp.RelayFailbackMode) {
			return nil, fmt.Errorf("chế độ failback không hợp lệ %q", sp.RelayFailbackMode)
		}
		if !isValidRelayRotateMode(sp.RelayRotateMode) {
			return nil, fmt.Errorf("chế độ xoay không hợp lệ %q", sp.RelayRotateMode)
		}
		strategy := normalizeRelayStrategy(sp.RelayStrategy)
		poolScope := normalizeRelayPoolScope(sp.RelayPoolScope)
		failback := normalizeRelayFailback(sp.RelayFailbackMode)
		rotateMode := normalizeRelayRotateMode(sp.RelayRotateMode)

		if strategy == model.RelayStrategyPinned {
			if sp.RelayExitNodeID == "" || sp.RelayExitSlotID == "" {
				return nil, errors.New("relay_exit_node_id và relay_exit_slot_id là bắt buộc với chiến lược pinned")
			}
		} else {
			if poolScope == model.RelayPoolExplicit && sp.RelayExitNodeID == "" && len(sp.RelayExitPool) == 0 {
				return nil, errors.New("chiến lược đa Exit với phạm vi explicit cần ít nhất 1 Exit Node")
			}
			if poolScope == model.RelayPoolTag && len(sp.RelayTagFilter) == 0 {
				return nil, errors.New("phạm vi tag cần ít nhất 1 tag lọc Exit Node")
			}
		}
		port, err := allocPort(sp.Port)
		if err != nil {
			return nil, err
		}
		proto := sp.Protocol
		if proto == "" {
			proto = model.ProtoMixed
		}
		if proto != model.ProtoMixed && proto != model.ProtoSOCKS5 && proto != model.ProtoHTTP {
			return nil, fmt.Errorf("giao thức không hợp lệ %q", proto)
		}
		user := strings.TrimSpace(sp.Username)
		pass := sp.Password
		if user == "" {
			user = fmt.Sprintf("r%d", port)
		} else if verr := auth.ValidateProxyUsername(user); verr != nil {
			return nil, verr
		}
		if pass == "" {
			var rerr error
			pass, rerr = auth.RandomStrongPassword(14)
			if rerr != nil {
				return nil, rerr
			}
		} else if verr := auth.ValidateProxyPassword(pass); verr != nil {
			return nil, verr
		}
		fam := sp.EgressFamily
		if fam == "" {
			fam = model.FamilyIPv4
		}
		gen := sp.Generation
		if gen <= 0 {
			gen = 1
		}
		p := model.Proxy{
			ID:                uuid.NewString(),
			Port:              port,
			Backend:           model.BackendRelay,
			Protocol:          proto,
			Username:          user,
			Password:          pass,
			EgressIP:          sp.EgressIP,
			EgressFamily:      fam,
			IPv4Fallback:      sp.IPv4Fallback,
			SharedBase:        sp.SharedBase,
			Enabled:           true,
			AutoRotateMin:     sp.AutoRotateMin,
			Generation:        gen,
			Note:              sp.Note,
			RelayExitNodeID:   sp.RelayExitNodeID,
			RelayExitSlotID:   sp.RelayExitSlotID,
			RelayStrategy:     strategy,
			RelayPoolScope:    poolScope,
			RelayExitPool:     sp.RelayExitPool,
			RelayTagFilter:    sp.RelayTagFilter,
			RelayFailbackMode: failback,
			RelayRotateMode:   rotateMode,
		}
		if err := applyProxyQuotaCreate(&p, sp.ExpiresAt, sp.BandwidthLimitBytes, sp.SpeedLimitKbps, sp.IPWhitelist, sp.AuthMode); err != nil {
			return nil, err
		}
		toCreate = append(toCreate, p)
	}

	// Register in RelayRouter and start listeners first; rollback on any bind error
	var started []int
	for _, p := range toCreate {
		s.router.UpsertPort(p)
		if err := s.engine.UpsertProxy(p); err != nil {
			s.router.RemovePort(p.Port)
			for _, sp := range started {
				s.engine.RemoveProxy(sp, true)
				s.router.RemovePort(sp)
			}
			return nil, fmt.Errorf("không mở được port %d trên Relay Node: %w", p.Port, err)
		}
		started = append(started, p.Port)
	}

	rev, err := s.repo.UpsertProxiesBatch(ctx, toCreate)
	if err != nil {
		for _, sp := range started {
			s.engine.RemoveProxy(sp, true)
			s.router.RemovePort(sp)
		}
		return nil, err
	}
	s.notifyHubOutbox()
	go s.pushStatsOnce(s.ctx)

	ptrs := make([]*model.Proxy, len(toCreate))
	for i := range toCreate {
		p := toCreate[i]
		ptrs[i] = &p
	}
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxies: ptrs,
	}, nil
}

// SyncSlotUpdates updates mirrored egress_ip / generation metadata on Relay ports after Exit rotates or rebinds prefix.
func (s *RelayService) SyncSlotUpdates(ctx context.Context, updates []model.RelayExitSlotSync) (int64, error) {
	if len(updates) == 0 {
		return s.repo.CurrentRev(ctx)
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	bySlot := make(map[string]model.RelayExitSlotSync, len(updates))
	for _, u := range updates {
		bySlot[u.SlotID] = u
	}
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return 0, err
	}
	var changed []model.Proxy
	now := time.Now().UTC()
	for _, p := range proxies {
		u, ok := bySlot[p.RelayExitSlotID]
		if !ok {
			continue
		}
		fam := p.EgressFamily
		if u.EgressFamily != "" {
			fam = u.EgressFamily
		}
		if p.EgressIP == u.EgressIP && p.EgressFamily == fam && p.IPv4Fallback == u.IPv4Fallback && u.Generation <= p.Generation {
			continue
		}
		p.EgressIP = u.EgressIP
		p.EgressFamily = fam
		p.IPv4Fallback = u.IPv4Fallback
		if u.Generation > p.Generation {
			p.Generation = u.Generation
		}
		p.LastRotatedAt = &now
		changed = append(changed, p)
		s.router.UpsertPort(p)
		_ = s.engine.UpsertProxy(p)
	}
	if len(changed) == 0 {
		return s.repo.CurrentRev(ctx)
	}
	rev, err := s.repo.UpsertProxiesBatch(ctx, changed)
	if err != nil {
		return 0, err
	}
	s.notifyHubOutbox()
	return rev, nil
}

// EditProxy updates mutable listener fields (protocol, credentials, enabled, note, auto_rotate_min) on a Relay port.
func (s *RelayService) EditProxy(ctx context.Context, port int, req model.EditProxyRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil || p == nil {
		return nil, fmt.Errorf("không tìm thấy port %d trên Relay Node", port)
	}
	if req.Protocol != nil && *req.Protocol != "" {
		if *req.Protocol != model.ProtoMixed && *req.Protocol != model.ProtoSOCKS5 && *req.Protocol != model.ProtoHTTP {
			return nil, fmt.Errorf("giao thức không hợp lệ %q", *req.Protocol)
		}
		p.Protocol = *req.Protocol
	}
	if req.Username != nil {
		u := strings.TrimSpace(*req.Username)
		if err := auth.ValidateProxyUsername(u); err != nil {
			return nil, err
		}
		p.Username = u
	}
	if req.Password != nil {
		if err := auth.ValidateProxyPassword(*req.Password); err != nil {
			return nil, err
		}
		p.Password = *req.Password
	}
	if req.AutoRotateMin != nil {
		p.AutoRotateMin = *req.AutoRotateMin
	}
	if req.Note != nil {
		p.Note = *req.Note
	}
	if req.RelayExitNodeID != nil {
		newPrimary := strings.TrimSpace(*req.RelayExitNodeID)
		if newPrimary != p.RelayExitNodeID {
			p.RelayExitNodeID = newPrimary
			// Clear old primary slot binding when switching primary exit; dynamic auto-slot takes over smoothly.
			p.RelayExitSlotID = ""
		}
	}
	if req.RelayStrategy != nil {
		if !isValidRelayStrategy(*req.RelayStrategy) {
			return nil, fmt.Errorf("chiến lược định tuyến không hợp lệ %q", *req.RelayStrategy)
		}
		p.RelayStrategy = normalizeRelayStrategy(*req.RelayStrategy)
	}
	if req.RelayPoolScope != nil {
		if !isValidRelayPoolScope(*req.RelayPoolScope) {
			return nil, fmt.Errorf("phạm vi pool không hợp lệ %q", *req.RelayPoolScope)
		}
		p.RelayPoolScope = normalizeRelayPoolScope(*req.RelayPoolScope)
	}
	if req.RelayExitPool != nil {
		p.RelayExitPool = append([]string(nil), (*req.RelayExitPool)...)
	}
	if req.RelayTagFilter != nil {
		p.RelayTagFilter = append([]string(nil), (*req.RelayTagFilter)...)
	}
	if req.RelayFailbackMode != nil {
		if !isValidRelayFailback(*req.RelayFailbackMode) {
			return nil, fmt.Errorf("chế độ failback không hợp lệ %q", *req.RelayFailbackMode)
		}
		p.RelayFailbackMode = normalizeRelayFailback(*req.RelayFailbackMode)
	}
	if req.RelayRotateMode != nil {
		if !isValidRelayRotateMode(*req.RelayRotateMode) {
			return nil, fmt.Errorf("chế độ xoay không hợp lệ %q", *req.RelayRotateMode)
		}
		p.RelayRotateMode = normalizeRelayRotateMode(*req.RelayRotateMode)
	}
	bwReset, _, err := applyProxyQuotaEdit(p, req, s.engine.PortTotalUsedBytes(port))
	if err != nil {
		return nil, err
	}

	s.router.UpsertPort(*p)
	if p.Enabled {
		if err := s.engine.UpsertProxy(*p); err != nil {
			return nil, err
		}
		if bwReset {
			s.engine.ResetPortBandwidth(p.Port, 0)
		}
	} else {
		s.engine.RemoveProxy(p.Port, true)
	}
	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}
	s.notifyHubOutbox()
	go s.pushStatsOnce(s.ctx)
	return &model.MutationResponse{Rev: rev, DBEpoch: s.repo.DBEpoch(), Proxy: p}, nil
}

// BulkUpdateProxyQuota updates expiry, bandwidth quota, speed limit, and/or IP whitelist across multiple Relay ports.
func (s *RelayService) BulkUpdateProxyQuota(ctx context.Context, req model.BulkProxyQuotaRequest) (*model.MutationResponse, error) {
	if len(req.Ports) == 0 {
		return nil, errors.New("ports must not be empty")
	}
	editReq := bulkQuotaToEditReq(req)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	var (
		updated []model.Proxy
		resets  []int
	)
	for _, port := range req.Ports {
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		bwReset, _, err := applyProxyQuotaEdit(p, editReq, s.engine.PortTotalUsedBytes(port))
		if err != nil {
			return nil, fmt.Errorf("port %d: %w", port, err)
		}
		updated = append(updated, *p)
		if bwReset {
			resets = append(resets, p.Port)
		}
	}
	if len(updated) == 0 {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.MutationResponse{Rev: curRev, DBEpoch: s.repo.DBEpoch()}, nil
	}
	for _, p := range updated {
		s.router.UpsertPort(p)
		if p.Enabled {
			if err := s.engine.UpsertProxy(p); err != nil {
				return nil, fmt.Errorf("port %d: %w", p.Port, err)
			}
		} else {
			s.engine.RemoveProxy(p.Port, true)
		}
	}
	for _, port := range resets {
		s.engine.ResetPortBandwidth(port, 0)
	}
	rev, err := s.repo.UpsertProxiesBatch(ctx, updated)
	if err != nil {
		return nil, err
	}
	s.notifyHubOutbox()
	go s.pushStatsOnce(s.ctx)
	ptrs := make([]*model.Proxy, len(updated))
	for i := range updated {
		cp := updated[i]
		ptrs[i] = &cp
	}
	return &model.MutationResponse{Rev: rev, DBEpoch: s.repo.DBEpoch(), Proxies: ptrs}, nil
}

func (s *RelayService) enforceProxyQuotas(ctx context.Context) {
	flushDirtyBandwidth(ctx, s.engine, s.repo, s.logger)

	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	var candidates []model.Proxy
	for _, p := range proxies {
		if !p.Enabled {
			continue
		}
		if reason, _ := evaluateProxyQuotaViolation(p, now, s.engine.PortTotalUsedBytes(p.Port)); reason != "" {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return
	}

	s.applyMu.Lock()
	var disabled []model.Proxy
	for _, candidate := range candidates {
		port := candidate.Port
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil || p == nil || p.ID != candidate.ID || !p.Enabled {
			continue
		}
		reason, usedBytes := evaluateProxyQuotaViolation(*p, now, s.engine.PortTotalUsedBytes(port))
		if reason == "" {
			continue
		}
		p.Enabled = false
		p.DisableReason = reason
		p.BandwidthUsedBytes = usedBytes
		s.router.UpsertPort(*p)
		s.engine.RemoveProxy(p.Port, true)
		disabled = append(disabled, *p)
		s.logger.Warn("relay proxy auto-disabled by policy", "port", p.Port, "reason", reason, "used_bytes", usedBytes, "limit_bytes", p.BandwidthLimitBytes)
	}
	if len(disabled) > 0 {
		if _, err := s.repo.UpsertProxiesBatch(ctx, disabled); err != nil {
			s.logger.Error("persist auto-disabled relay proxies failed", "err", err)
		}
	}
	s.applyMu.Unlock()

	if len(disabled) > 0 {
		s.notifyHubOutbox()
		go s.pushStatsOnce(s.ctx)
	}
}

// SwitchPortsExit rotates one or more Relay ports onto the next online Exit Node in their pool.
func (s *RelayService) SwitchPortsExit(ctx context.Context, ports []int, all bool) ([]model.RelaySwitchExitResult, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.switchPortsExitLocked(ctx, ports, all, nil)
}

func (s *RelayService) switchPortsExitLocked(ctx context.Context, ports []int, all bool, expected map[int]string) ([]model.RelaySwitchExitResult, error) {

	allProxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	byPort := make(map[int]model.Proxy, len(allProxies))
	for _, p := range allProxies {
		byPort[p.Port] = p
	}
	var targets []model.Proxy
	if all {
		targets = allProxies
	} else {
		for _, port := range ports {
			if p, ok := byPort[port]; ok && (expected[port] == "" || expected[port] == p.ID) {
				targets = append(targets, p)
			}
		}
	}

	now := time.Now().UTC()
	var results []model.RelaySwitchExitResult
	var changed []model.Proxy
	for _, p := range targets {
		oldID, newID, err := s.router.SwitchNextExit(p.Port)
		if err != nil {
			results = append(results, model.RelaySwitchExitResult{
				Port:          p.Port,
				OldExitNodeID: oldID,
				NewExitNodeID: newID,
				Error:         err.Error(),
			})
			continue
		}
		p.Generation++
		p.LastRotatedAt = &now
		s.router.UpsertPort(p)
		if p.Enabled {
			_ = s.engine.UpsertProxy(p)
		}
		changed = append(changed, p)
		newName := ""
		newIP := ""
		if peer, ok := s.router.PeerMeta(newID); ok {
			newName = peer.Name
			newIP = peer.IPv4Public
		}
		results = append(results, model.RelaySwitchExitResult{
			Port:          p.Port,
			OldExitNodeID: oldID,
			NewExitNodeID: newID,
			NewExitName:   newName,
			NewIP:         newIP,
			Generation:    p.Generation,
		})
	}
	if len(changed) > 0 {
		if _, err := s.repo.UpsertProxiesBatch(ctx, changed); err != nil {
			return results, err
		}
		s.notifyHubOutbox()
		go s.pushStatsOnce(s.ctx)
	}
	return results, nil
}

func (s *RelayService) autoRotateLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.enforceProxyQuotas(ctx)
			s.runDueExitAutoRotations(ctx)
		}
	}
}

func (s *RelayService) runDueExitAutoRotations(ctx context.Context) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil || len(proxies) == 0 {
		return
	}
	now := time.Now().UTC()
	var due []int
	for _, p := range proxies {
		if !p.Enabled || p.AutoRotateMin <= 0 {
			continue
		}
		if normalizeRelayStrategy(p.RelayStrategy) == model.RelayStrategyPinned {
			continue
		}
		rotMode := normalizeRelayRotateMode(p.RelayRotateMode)
		if rotMode == model.RelayRotateSameExitOnly {
			continue
		}
		if rotMode == model.RelayRotateIPv6ThenExit {
			info := s.router.PortRuntimeStatus(p.Port)
			if peer, ok := s.router.PeerMeta(info.ActiveExitNodeID); ok && peer.IPv6MultiReady && p.EgressFamily == model.FamilyIPv6 && !p.SharedBase && p.RelayExitSlotID != "" && info.ActiveExitNodeID == p.RelayExitNodeID {
				// Primary Exit handles its own IPv6 slot auto-rotation.
				continue
			}
		}
		ref := p.UpdatedAt
		if p.LastRotatedAt != nil {
			ref = *p.LastRotatedAt
		}
		if !ref.IsZero() && now.Sub(ref) >= time.Duration(p.AutoRotateMin)*time.Minute {
			due = append(due, p.Port)
		}
	}
	if len(due) > 0 {
		_, _ = s.switchPortsExitLocked(ctx, due, false, nil)
	}
}

// DeleteProxies closes listeners and removes ports from the Relay Node DB in a single batch TX.
func (s *RelayService) DeleteProxies(ctx context.Context, ports []int) (*model.MutationResponse, error) {
	return s.deleteProxies(ctx, ports, nil)
}

func (s *RelayService) deleteProxies(ctx context.Context, ports []int, expected map[int]string) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if len(expected) != 0 {
		matches := make([]int, 0, len(ports))
		for _, port := range ports {
			p, err := s.repo.GetProxy(ctx, port)
			if err != nil {
				return nil, err
			}
			if p != nil && (expected[port] == "" || expected[port] == p.ID) {
				matches = append(matches, port)
			}
		}
		ports = matches
	}
	for _, port := range ports {
		if port <= 0 {
			continue
		}
		s.engine.RemoveProxy(port, true)
		s.router.RemovePort(port)
	}
	rev, deleted, err := s.repo.DeleteProxiesBatch(ctx, ports)
	if err != nil {
		return nil, err
	}
	if len(deleted) > 0 {
		s.notifyHubOutbox()
		go s.pushStatsOnce(s.ctx)
	}
	return &model.MutationResponse{Rev: rev, DBEpoch: s.repo.DBEpoch(), Deleted: deleted}, nil
}

// HubRPCHandler builds the HTTP handler exposed over the Hub <-> Relay yamux tunnel.
func (s *RelayService) HubRPCHandler() http.Handler {
	mux := http.NewServeMux()
	registerProxyPortMove(mux, s.MoveProxyPort, s.repo, &s.applyMu)

	mux.HandleFunc("GET /agent/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status(r.Context()))
	})
	mux.HandleFunc("GET /agent/v1/live-logs", func(w http.ResponseWriter, r *http.Request) {
		writeLiveLogsResponse(w, r, s.logBuf)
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
	mux.HandleFunc("GET /agent/v1/relay/peers", func(w http.ResponseWriter, r *http.Request) {
		list := s.relaySrv.AllExitStatuses()
		for i := range list {
			list[i].ActiveConns = s.router.ExitActiveConns(list[i].ExitNodeID)
		}
		writeJSON(w, http.StatusOK, list)
	})
	mux.HandleFunc("POST /agent/v1/relay/proxies/switch-exit", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProxyIDs map[int]string `json:"proxy_ids,omitempty"`
			Ports []int `json:"ports"`
			All   bool  `json:"all"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.applyMu.Lock()
		results, err := s.switchPortsExitLocked(r.Context(), body.Ports, body.All, body.ProxyIDs)
		s.applyMu.Unlock()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	})
	mux.HandleFunc("POST /agent/v1/relay/peers", func(w http.ResponseWriter, r *http.Request) {
		var peers []model.RelayPeerSyncItem
		if err := json.NewDecoder(r.Body).Decode(&peers); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.repo.ReplaceAuthorizedExits(r.Context(), peers); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.applyAuthorizedExits(peers)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(peers)})
	})
	mux.HandleFunc("POST /agent/v1/relay/proxies/bulk", func(w http.ResponseWriter, r *http.Request) {
		var specs []model.RelayProxyBindSpec
		if err := json.NewDecoder(r.Body).Decode(&specs); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.BindRelayProxiesBulk(r.Context(), specs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, res)
	})
	mux.HandleFunc("POST /agent/v1/relay/slots/sync", func(w http.ResponseWriter, r *http.Request) {
		var updates []model.RelayExitSlotSync
		if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		rev, err := s.SyncSlotUpdates(r.Context(), updates)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rev": rev})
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
	mux.HandleFunc("DELETE /agent/v1/proxies/{port}", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		res, err := s.DeleteProxies(r.Context(), []int{port})
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /agent/v1/proxies/delete-batch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ProxyIDs map[int]string `json:"proxy_ids,omitempty"`
			Ports []int `json:"ports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.deleteProxies(r.Context(), body.Ports, body.ProxyIDs)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("PUT /agent/v1/quota", func(w http.ResponseWriter, r *http.Request) {
		var req model.QuotaConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cur := s.getQuota(r.Context())
		if req.MaxProxies <= 0 {
			writeErr(w, http.StatusBadRequest, "max_proxies phải > 0")
			return
		}
		if err := netmgr.ValidatePortRange(cur.PortStart, req.MaxProxies); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.repo.SetMeta(r.Context(), "max_proxies", strconv.Itoa(req.MaxProxies))
		writeJSON(w, http.StatusOK, s.getQuota(r.Context()))
	})
	mux.HandleFunc("GET /agent/v1/defaults", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.getDefaults(r.Context()))
	})
	mux.HandleFunc("PUT /agent/v1/defaults", func(w http.ResponseWriter, r *http.Request) {
		var req model.NodeDefaults
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.DefaultAutoRotateMin < 0 {
			req.DefaultAutoRotateMin = 0
		}
		_ = s.repo.SetMeta(r.Context(), "default_auto_rotate_min", strconv.Itoa(req.DefaultAutoRotateMin))
		writeJSON(w, http.StatusOK, s.getDefaults(r.Context()))
	})
	mux.HandleFunc("GET /agent/v1/sync/outbox", func(w http.ResponseWriter, r *http.Request) {
		sinceRev, _ := strconv.ParseInt(r.URL.Query().Get("since_rev"), 10, 64)
		clientEpoch := r.URL.Query().Get("db_epoch")
		curRev, _ := s.repo.CurrentRev(r.Context())
		needSnap := clientEpoch != "" && clientEpoch != s.repo.DBEpoch()
		var events []model.OutboxEvent
		if !needSnap {
			var err error
			events, needSnap, err = s.repo.FetchOutboxSince(r.Context(), sinceRev, 500)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
		st := s.Status(r.Context())
		writeJSON(w, http.StatusOK, model.SyncOutboxResponse{
			DBEpoch:      s.repo.DBEpoch(),
			CurrentRev:   curRev,
			NeedSnapshot: needSnap,
			Events:       events,
			Node:         &st,
		})
	})
	mux.HandleFunc("POST /agent/v1/sync/ack", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DBEpoch string `json:"db_epoch"`
			Rev     int64  `json:"rev"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.DBEpoch == s.repo.DBEpoch() && body.Rev > 0 {
			_ = s.repo.PruneOutbox(r.Context(), body.Rev)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /agent/v1/sync/snapshot", func(w http.ResponseWriter, r *http.Request) {
		epoch, rev, proxies, err := s.repo.SnapshotAllProxies(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if proxies == nil {
			proxies = []model.Proxy{}
		}
		writeJSON(w, http.StatusOK, model.SnapshotPage{
			DBEpoch:    epoch,
			Rev:        rev,
			Page:       1,
			TotalPages: 1,
			Node:       s.Status(r.Context()),
			Proxies:    proxies,
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-V6Node-Source", "hub")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

// ServeLocalSocket starts a local loopback/unix control socket for CLI status/commands on the Relay VPS.
func (s *RelayService) ServeLocalSocket(ctx context.Context, socketPath string) (net.Listener, error) {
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
			return nil, err
		}
		_ = os.Remove(socketPath)
		ln, err = net.Listen("unix", socketPath)
		if err == nil {
			_ = os.Chmod(socketPath, 0o600)
		}
	}
	if err != nil {
		return nil, err
	}
	localBase := s.HubRPCHandler()
	localMux := http.NewServeMux()
	localMux.HandleFunc("POST /agent/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			HubURL string `json:"hub_url"`
			Token  string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.HubURL) == "" || strings.TrimSpace(body.Token) == "" {
			writeErr(w, http.StatusBadRequest, "hub_url và token là bắt buộc")
			return
		}
		res, err := s.Enroll(r.Context(), strings.TrimSpace(body.HubURL), strings.TrimSpace(body.Token))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	localMux.Handle("/", localBase)
	wrapped := &peerCredListener{Listener: ln}
	srv := &http.Server{Handler: localMux, ReadHeaderTimeout: 15 * time.Second}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
		if !strings.HasPrefix(socketPath, "tcp://") {
			_ = os.Remove(socketPath)
		}
	}()
	go func() { _ = srv.Serve(wrapped) }()
	return wrapped, nil
}
