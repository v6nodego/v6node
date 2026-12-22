package hub

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/cloudflare"
	"v6node/internal/db"
	"v6node/internal/logbuf"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/tunnel"
	"v6node/internal/vpnbackend/providers/expressvpn"
	"v6node/internal/vpnbackend/providers/hma"
	"v6node/internal/vpnbackend/providers/nordvpn"
	"v6node/internal/vpnbackend/providers/surfshark"
	"v6node/internal/vpnbackend/providers/zoogvpn"
)

// HubVersion is stamped at build time via -ldflags "-X v6node/internal/hub.HubVersion=v1.x.y".
var HubVersion = "2.2.1"

// Config configures the Central Hub server.
type Config struct {
	ListenAddr       string // Default "127.0.0.1:8038"
	DataDir          string // Default "/var/lib/v6node-hub"
	MasterKeyPath    string // Default "/etc/v6node-hub/master.key"
	AdminUser        string // Default "admin"
	AdminPass        string // Initial password if no user exists yet
	PublicAPIURL     string // Optional default API URL shown in enroll snippets
	PublicUIURL      string
	SecureCookies    bool
	QuickRotateCD    time.Duration // Default 15s (IPv6)
	VPNQuickRotateCD time.Duration // Default 45s (VPN — H3)
	DNSClient        cloudflare.DNSClient
	NordCatalog      *nordvpn.Catalog
	NordCredURL      string
	NordSvcURL       string
	HMACatalog       *hma.Catalog
	HMAEndpoints     hma.Endpoints
	ExpressCatalog   *expressvpn.Catalog
	ZoogCatalog      *zoogvpn.Catalog
	SurfsharkCatalog *surfshark.Catalog
	WARPAPIBase      string
	WindowsExitBin           string        // optional local path to clean v6node-windows-amd64.exe (air-gapped / tests)
	ReleaseBaseURL           string        // optional override for GitHub release download base URL (tests)
	UpdateVerifyTimeout      time.Duration // optional override for rolling-update reconnect verify wait (default 75s)
	TelegramAPIBase          string        // optional override for Telegram Bot API base URL (tests)
	AllowInsecureBackupTests bool          // ONLY for unit tests targeting local httptest S3/mock endpoints
	Logger                   *slog.Logger
}

type nodeStatsBucket struct {
	activeConns int64
	byPort      map[int]model.ProxyStats
}

// Service implements all Central Hub business logic, sync orchestration, Verified Auto-DDNS, and Fleet ops.
type Service struct {
	cfg     Config
	logger  *slog.Logger
	logBuf  *logbuf.RingBuffer
	repo    *db.HubRepo
	cipher      *auth.CipherBox
	dnsCli      cloudflare.DNSClient
	broker           *tunnel.HubBroker
	nordCatalog      *nordvpn.Catalog
	hmaCatalog       *hma.Catalog
	expressCatalog   *expressvpn.Catalog
	zoogCatalog      *zoogvpn.Catalog
	surfsharkCatalog *surfshark.Catalog

	// In-memory runtime stats cache (M6: never churn SQLite for connection/byte counters)
	statsMu sync.RWMutex
	stats   map[string]*nodeStatsBucket

	proxyTopologyMu sync.Mutex
	proxyMoveLocks  sync.Map
	exitPortWake    chan struct{}

	// Lifecycle context for Hub background workers (Telegram queue, async jobs, coalesced sync)
	ctx    context.Context
	cancel context.CancelFunc
	bgWG   sync.WaitGroup

	// Per-node serialization mutexes (for FleetAllocate, Mirror sync, and Exit pending cleanup)
	nodeMuMap    sync.Map // nodeID -> *sync.Mutex
	syncMuMap    sync.Map // nodeID -> *sync.Mutex
	cleanupMuMap sync.Map // exitNodeID -> *sync.Mutex

	// Coalesced outbox sync state per node (prevents /_tunnel/notify goroutine storms)
	syncStateMu sync.Mutex
	syncRunning map[string]bool
	syncPending map[string]bool

	// Bounded concurrency pool for OnNodeConnected (anti-thundering-herd on Hub restart)
	connectSem chan struct{}

	// Bounded Telegram notification queue with ~1.1s pacing (anti-429 & bounded goroutines)
	tgCh chan string

	// Hub-side Async Job Queue for large bulk mutations (Plan 011)
	jobs *HubJobManager

	// Read-your-writes sync waiters (F5): event-driven channel wakeup whenever last_applied_rev advances
	revWaitMu  sync.Mutex
	revWaiters map[string]map[chan struct{}]struct{}
	revLatest  map[string]int64

	// Rate limiters
	loginLimiter    *auth.BoundedLimiter
	echoLimiter     *auth.BoundedLimiter
	rotateLimiter   *auth.BoundedLimiter
	checkLimiter    *auth.BoundedLimiter
	enrollLimiter   *auth.BoundedLimiter
	downloadLimiter *auth.BoundedLimiter

	winBinMu       sync.Mutex
	winBinHashPath string
	winBinHashSize int64
	winBinHashMod  time.Time
	winBinHashHex  string

	backupMu     sync.Mutex
	expiryWarnMu sync.Mutex
	expiryWarned map[string]string

	httpClient *http.Client
}

// NewService creates and initializes the Central Hub Service.
func NewService(cfg Config) (*Service, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8038"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/v6node-hub"
	}
	if cfg.AdminUser == "" {
		cfg.AdminUser = "admin"
	}
	if cfg.QuickRotateCD <= 0 {
		cfg.QuickRotateCD = 15 * time.Second
	}
	if cfg.VPNQuickRotateCD <= 0 {
		cfg.VPNQuickRotateCD = 45 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	wrappedLogger, logBuf := logbuf.WrapLogger(cfg.Logger, logbuf.DefaultCapacity)
	cfg.Logger = wrappedLogger
	if cfg.DNSClient == nil {
		cfg.DNSClient = cloudflare.NewClient()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create hub data dir: %w", err)
	}

	cipher, err := auth.LoadOrCreateMasterKey(cfg.MasterKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load master key: %w", err)
	}
	repo, err := db.OpenHubRepo(filepath.Join(cfg.DataDir, "hub.db"), cipher)
	if err != nil {
		return nil, err
	}

	// Bootstrap initial admin user if DB is empty
	initPass := cfg.AdminPass
	if initPass == "" {
		initPass, _ = auth.RandomAlnum(16)
	}
	if created, err := repo.EnsureAdminUser(context.Background(), cfg.AdminUser, initPass); err != nil {
		_ = repo.Close()
		return nil, err
	} else if created {
		cfg.Logger.Info("created initial Hub admin account", "username", cfg.AdminUser, "password", initPass)
	}

	if cfg.PublicAPIURL != "" {
		_ = repo.SetMeta(context.Background(), "public_api_url", strings.TrimRight(cfg.PublicAPIURL, "/"))
	}
	if cfg.PublicUIURL != "" {
		_ = repo.SetMeta(context.Background(), "public_ui_url", strings.TrimRight(cfg.PublicUIURL, "/"))
	}

	nordCat := cfg.NordCatalog
	if nordCat == nil {
		nordCat = nordvpn.NewCatalog(filepath.Join(cfg.DataDir, "nordvpn-servers.json"), nil)
	}
	hmaCat := cfg.HMACatalog
	if hmaCat == nil {
		hmaCat = hma.NewCatalog(filepath.Join(cfg.DataDir, "hma-catalog.json"), hma.NewClient(nil, cfg.HMAEndpoints))
	}
	expressCat := cfg.ExpressCatalog
	if expressCat == nil {
		expressCat = expressvpn.NewCatalog()
	}
	zoogCat := cfg.ZoogCatalog
	if zoogCat == nil {
		zoogCat = zoogvpn.NewCatalog()
	}
	surfCat := cfg.SurfsharkCatalog
	if surfCat == nil {
		surfCat = surfshark.NewCatalog(filepath.Join(cfg.DataDir, "surfshark-clusters.json"), nil)
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())

	s := &Service{
		cfg:              cfg,
		logger:           cfg.Logger,
		logBuf:           logBuf,
		repo:             repo,
		cipher:           cipher,
		dnsCli:           cfg.DNSClient,
		nordCatalog:      nordCat,
		hmaCatalog:       hmaCat,
		expressCatalog:   expressCat,
		zoogCatalog:      zoogCat,
		surfsharkCatalog: surfCat,
		ctx:              baseCtx,
		cancel:           baseCancel,
		stats:            make(map[string]*nodeStatsBucket),
		syncRunning:      make(map[string]bool),
		syncPending:      make(map[string]bool),
		exitPortWake:     make(chan struct{}, 1),
		connectSem:       make(chan struct{}, 16),
		tgCh:             make(chan string, 128),
		revWaiters:       make(map[string]map[chan struct{}]struct{}),
		revLatest:        make(map[string]int64),
		loginLimiter:     auth.NewBoundedLimiter(10000, 10, time.Minute, 5*time.Minute),
		echoLimiter:      auth.NewBoundedLimiter(20000, 120, time.Minute, time.Minute),
		rotateLimiter:    auth.NewBoundedLimiter(20000, 30, time.Minute, 2*time.Minute),
		checkLimiter:     auth.NewBoundedLimiter(5000, 30, time.Minute, time.Minute),
		enrollLimiter:    auth.NewBoundedLimiter(10000, 15, time.Minute, 5*time.Minute),
		downloadLimiter:  auth.NewBoundedLimiter(10000, 10, time.Minute, 5*time.Minute),
		expiryWarned:     make(map[string]string),
		httpClient:       &http.Client{Timeout: 10 * time.Second},
	}

	s.jobs = newHubJobManager(s)
	s.bgWG.Add(4)
	go s.telegramWorker()
	go s.backupLoop()
	go s.expiryWarningLoop()
	go func() {
		defer s.bgWG.Done()
		s.exitPortBindingLoop()
	}()

	s.broker = tunnel.NewHubBroker(s, s.tunnelPushHandler(), cfg.Logger)
	return s, nil
}

// LogBuffer returns the Hub's in-memory redacted live log buffer.
func (s *Service) LogBuffer() *logbuf.RingBuffer { return s.logBuf }

// QueryHubLiveLogs queries the Hub's in-memory live log ring buffer.
func (s *Service) QueryHubLiveLogs(sinceSeq uint64, limit int, level, q string) model.LiveLogsResponse {
	if s.logBuf == nil {
		return model.LiveLogsResponse{Entries: []model.LiveLogEntry{}}
	}
	return s.logBuf.Query(sinceSeq, limit, level, q)
}

// ClearCachedPortBandwidth zeroes cached in-memory BandwidthUsedBytes for the specified ports
// after an explicit admin quota reset so UI reflects 0 immediately before the next 15-20s stats push.
func (s *Service) ClearCachedPortBandwidth(nodeID string, ports []int) {
	if nodeID == "" || len(ports) == 0 {
		return
	}
	s.statsMu.Lock()
	if b := s.stats[nodeID]; b != nil {
		for _, port := range ports {
			if st, ok := b.byPort[port]; ok {
				st.BandwidthUsedBytes = 0
				b.byPort[port] = st
			}
		}
	}
	s.statsMu.Unlock()
}

func (s *Service) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	if s.jobs != nil {
		s.jobs.Stop()
	}
	s.bgWG.Wait()
	return s.repo.Close()
}
func (s *Service) Repo() *db.HubRepo         { return s.repo }
func (s *Service) Broker() *tunnel.HubBroker { return s.broker }
func (s *Service) Jobs() *HubJobManager      { return s.jobs }

func (s *Service) getNodeMutex(nodeID string) *sync.Mutex {
	v, _ := s.nodeMuMap.LoadOrStore(nodeID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (s *Service) getSyncMutex(nodeID string) *sync.Mutex {
	v, _ := s.syncMuMap.LoadOrStore(nodeID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (s *Service) getCleanupMutex(exitNodeID string) *sync.Mutex {
	v, _ := s.cleanupMuMap.LoadOrStore(exitNodeID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// scheduleNodeSync coalesces bursty outbox notifications for a node so at most 1 sync
// goroutine runs at a time plus 1 follow-up pass if more notifications arrived mid-sync.
func (s *Service) scheduleNodeSync(nodeID string) {
	if nodeID == "" || s.ctx.Err() != nil {
		return
	}
	s.syncStateMu.Lock()
	if s.syncRunning[nodeID] {
		s.syncPending[nodeID] = true
		s.syncStateMu.Unlock()
		return
	}
	s.syncRunning[nodeID] = true
	s.syncPending[nodeID] = false
	s.syncStateMu.Unlock()

	go func() {
		for {
			if s.ctx.Err() != nil {
				s.syncStateMu.Lock()
				delete(s.syncRunning, nodeID)
				delete(s.syncPending, nodeID)
				s.syncStateMu.Unlock()
				return
			}
			syncCtx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
			_ = s.SyncNodeNow(syncCtx, nodeID)
			cancel()

			s.syncStateMu.Lock()
			if s.syncPending[nodeID] && s.ctx.Err() == nil {
				s.syncPending[nodeID] = false
				s.syncStateMu.Unlock()
				continue
			}
			delete(s.syncRunning, nodeID)
			delete(s.syncPending, nodeID)
			s.syncStateMu.Unlock()
			return
		}
	}()
}

func (s *Service) broadcastAppliedRev(nodeID string, rev int64) {
	s.revWaitMu.Lock()
	if rev > s.revLatest[nodeID] {
		s.revLatest[nodeID] = rev
	}
	for ch := range s.revWaiters[nodeID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.revWaitMu.Unlock()
}

// WaitForAppliedRev enforces F5 read-your-writes using event-driven channel wakeup
// (zero 25ms SQLite busy-polling) until the Mirror DB has applied events up to targetRev.
func (s *Service) WaitForAppliedRev(ctx context.Context, nodeID string, targetRev int64) error {
	if targetRev <= 0 {
		return nil
	}
	if n, err := s.repo.GetNode(ctx, nodeID); err == nil && n != nil && n.LastAppliedRev >= targetRev {
		return nil
	}

	ch := make(chan struct{}, 1)
	s.revWaitMu.Lock()
	if s.revWaiters[nodeID] == nil {
		s.revWaiters[nodeID] = make(map[chan struct{}]struct{})
	}
	s.revWaiters[nodeID][ch] = struct{}{}
	s.revWaitMu.Unlock()
	defer func() {
		s.revWaitMu.Lock()
		delete(s.revWaiters[nodeID], ch)
		if len(s.revWaiters[nodeID]) == 0 {
			delete(s.revWaiters, nodeID)
		}
		s.revWaitMu.Unlock()
	}()

	// Kick an immediate coalesced outbox pull so read-your-writes completes in milliseconds.
	s.scheduleNodeSync(nodeID)

	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	fallback := time.NewTicker(250 * time.Millisecond)
	defer fallback.Stop()

	for {
		n, err := s.repo.GetNode(ctx, nodeID)
		if err != nil {
			return err
		}
		if n != nil && n.LastAppliedRev >= targetRev {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("timed out waiting for mirror sync on node %s (target rev=%d)", nodeID, targetRev)
		case <-ch:
			// Woken immediately by broadcastAppliedRev after SyncNodeNow committed
		case <-fallback.C:
			// Safety net in case an earlier sync pull transiently failed
			s.scheduleNodeSync(nodeID)
		}
	}
}

// --- tunnel.NodeAuthenticator Implementation (Ed25519 + Anti-Clone + session_epoch) ---

func (s *Service) AuthenticateNode(ctx context.Context, req model.TunnelAuthRequest, nonce, observedIP string, alreadyOnline bool) (model.TunnelAuthResponse, error) {
	if req.ProtocolMax < model.TunnelProtocolMin || req.ProtocolMin > model.TunnelProtocolMax {
		return model.TunnelAuthResponse{StatusCode: http.StatusUpgradeRequired, Error: "incompatible tunnel protocol version"}, errors.New("protocol mismatch")
	}

	node, err := s.repo.GetNode(ctx, req.NodeID)
	if err != nil || node == nil {
		return model.TunnelAuthResponse{StatusCode: http.StatusUnauthorized, Error: "unknown node_id"}, errors.New("unknown node")
	}
	if node.Revoked {
		return model.TunnelAuthResponse{StatusCode: http.StatusForbidden, Error: "node is revoked"}, errors.New("revoked")
	}
	if !auth.VerifyChallenge(node.PublicKeyB64, req.SignatureB64, req.NodeID, nonce, req.MachineID, req.BootID, req.SessionEpoch) {
		return model.TunnelAuthResponse{StatusCode: http.StatusUnauthorized, Error: "invalid ed25519 signature"}, errors.New("invalid signature")
	}

	// Anti-Clone Check #1 (M1, H8): Pinned machine_id mismatch (catches BOTH parallel & sequential clones!)
	if node.MachineID != "" && req.MachineID != "" && node.MachineID != req.MachineID {
		msg := fmt.Sprintf("Phát hiện clone VPS trên node %s (%s): machine_id thay đổi (%s -> %s, IP=%s)",
			node.Name, node.ID, node.MachineID, req.MachineID, observedIP)
		_ = s.repo.RecordAlert(ctx, "critical", "clone", node.ID, msg)
		s.notifyTelegram(ctx, "🚨 "+msg)
		return model.TunnelAuthResponse{StatusCode: http.StatusConflict, Error: "clone detected: machine_id mismatch"}, errors.New("clone detected")
	}

	// Anti-Clone Check #2 (Note #4): Cloud image clone keeping identical machine_id
	// Detected when an active session is online AND another host connects concurrently with different boot_id + different IPv4.
	if alreadyOnline && node.BootID != "" && req.BootID != "" && node.BootID != req.BootID &&
		node.IPv4Public != "" && observedIP != "" && observedIP != node.IPv4Public {
		msg := fmt.Sprintf("Phát hiện nghi vấn clone VPS giữ nguyên machine_id trên node %s (%s): song song boot_id khác (%s vs %s) & IP khác (%s vs %s)",
			node.Name, node.ID, node.BootID, req.BootID, node.IPv4Public, observedIP)
		_ = s.repo.RecordAlert(ctx, "critical", "clone", node.ID, msg)
		s.notifyTelegram(ctx, "🚨 "+msg)
		return model.TunnelAuthResponse{StatusCode: http.StatusConflict, Error: "clone detected: concurrent boot_id + IP anomaly"}, errors.New("clone detected")
	}

	epoch := req.SessionEpoch
	if epoch <= node.SessionEpoch {
		epoch = node.SessionEpoch + 1
	}
	_ = s.repo.UpdateNodeSessionInfo(ctx, node.ID, req.BootID, req.Driver, req.IPv6Subnet, req.IPv6Base, req.Version, epoch)
	if req.SingBoxVersion != "" {
		_ = s.repo.UpdateNodeSingBoxVersion(ctx, node.ID, req.SingBoxVersion)
	}
	if node.NodeKind == model.NodeKindRelay {
		if norm := normalizeRelayPublicAddr(req.RelayPublicAddr, observedIP, node.IPv4Public, node.FQDN); norm != "" {
			_ = s.repo.UpdateNodeRelayMeta(ctx, node.ID, norm)
		}
	}
	if node.NodeKind == model.NodeKindExit {
		_ = s.repo.UpdateNodeExitCapabilities(ctx, node.ID, req.OSType, req.Arch, req.IPv6Subnet, req.IPv6Base,
			req.IPv4Ready, req.IPv6BaseReady, req.IPv6MultiReady, req.IPv6MultiReason)
	}

	return model.TunnelAuthResponse{
		OK:              true,
		ProtocolVersion: model.TunnelProtocolMax,
		SessionEpoch:    epoch,
		ObservedIP:      observedIP,
		HubAppliedEpoch: node.DBEpoch,
		HubAppliedRev:   node.LastAppliedRev,
	}, nil
}

func (s *Service) OnNodeConnected(ctx context.Context, nodeID string, req model.TunnelAuthRequest, observedIP string) {
	// Bounded concurrency pool (cap 16) prevents Hub SQLite & RPC thundering herd when many nodes reconnect at once.
	select {
	case s.connectSem <- struct{}{}:
		defer func() { <-s.connectSem }()
	case <-ctx.Done():
		return
	case <-s.ctx.Done():
		return
	}
	connCtx, cancel := context.WithTimeout(s.ctx, 60*time.Second)
	defer cancel()

	s.logger.Info("node connected", "node_id", nodeID, "observed_ip", observedIP, "node_rev", req.Rev)
	if req.IPv4Public != "" {
		s.ProcessVerifiedIPv4(connCtx, nodeID, req.IPv4Public, observedIP)
	}
	if err := s.SyncNodeNow(connCtx, nodeID); err != nil {
		s.logger.Warn("initial node sync failed", "node_id", nodeID, "err", err)
	}
	if node, err := s.repo.GetNode(connCtx, nodeID); err == nil && node != nil {
		switch node.NodeKind {
		case model.NodeKindVPN:
			if err := s.SyncNodeVPNLeases(connCtx, nodeID); err != nil {
				s.logger.Warn("initial vpn lease sync failed", "node_id", nodeID, "err", err)
			}
		case model.NodeKindRelay:
			if err := s.SyncRelayPeers(connCtx, nodeID); err != nil {
				s.logger.Warn("initial relay peers sync failed", "node_id", nodeID, "err", err)
			}
			// Also refresh attached Exit Nodes in case Relay's public IPv4/relay_public_addr changed
			if atts, aerr := s.repo.ListRelayAttachments(connCtx, nodeID, ""); aerr == nil && len(atts) > 0 {
				go func(list []model.RelayAttachment) {
					for _, att := range list {
						if s.ctx.Err() != nil {
							return
						}
						eCtx, eCancel := context.WithTimeout(s.ctx, 15*time.Second)
						_ = s.SyncExitRelays(eCtx, att.ExitNodeID)
						eCancel()
					}
				}(atts)
			}
		case model.NodeKindExit:
			if err := s.SyncExitRelays(connCtx, nodeID); err != nil {
				s.logger.Warn("initial exit relays sync failed", "node_id", nodeID, "err", err)
			}
			if err := s.SyncExitLimits(connCtx, nodeID, node.ExitMaxConns); err != nil {
				s.logger.Warn("initial exit limits sync failed", "node_id", nodeID, "err", err)
			}
			if err := s.flushExitPortBindings(connCtx, nodeID); err != nil {
				s.logger.Warn("initial exit port binding sync failed", "node_id", nodeID, "err", err)
			}
			if err := s.FlushPendingExitCleanups(connCtx, nodeID); err != nil {
				s.logger.Warn("flush pending exit cleanups failed", "node_id", nodeID, "err", err)
			}
			go func(eid string) {
				rCtx, rCancel := context.WithTimeout(s.ctx, 30*time.Second)
				defer rCancel()
				s.SyncRelaysForExit(rCtx, eid)
			}(nodeID)
		}
	}
}

func (s *Service) OnNodeDisconnected(nodeID string, sessionEpoch int64) {
	s.logger.Info("node disconnected", "node_id", nodeID, "epoch", sessionEpoch)
}

// tunnelPushHandler handles reverse Node -> Hub HTTP pushes over yamux streams.
func (s *Service) tunnelPushHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_tunnel/notify", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		if nodeID != "" {
			s.scheduleNodeSync(nodeID)
		}
		w.WriteHeader(http.StatusAccepted)
	})

	mux.HandleFunc("POST /_tunnel/stats", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		obsIP := r.Header.Get("X-V6Node-Observed-IP")
		var msg model.StatsPushMessage
		if err := json.NewDecoder(r.Body).Decode(&msg); err == nil && nodeID != "" {
			s.updateInMemoryStats(nodeID, msg)
			if msg.IPv4Public != "" {
				s.ProcessVerifiedIPv4(r.Context(), nodeID, msg.IPv4Public, obsIP)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /_tunnel/ipv4", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		obsIP := r.Header.Get("X-V6Node-Observed-IP")
		var msg struct {
			IPv4Public string `json:"ipv4_public"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err == nil && nodeID != "" {
			s.ProcessVerifiedIPv4(r.Context(), nodeID, msg.IPv4Public, obsIP)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /_tunnel/meta", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		var msg struct {
			Driver          string `json:"driver"`
			Iface           string `json:"iface"`
			OldSubnet       string `json:"old_subnet"`
			IPv6Subnet      string `json:"ipv6_subnet"`
			IPv6Base        string `json:"ipv6_base"`
			PrefixLen        int    `json:"prefix_len"`
			ReboundProxies   int    `json:"rebound_proxies"`
			UpgradedFromIPv4 bool   `json:"upgraded_from_ipv4"`
			HasCaps          bool   `json:"has_caps"`
			OSType          string `json:"os_type"`
			Arch            string `json:"arch"`
			IPv4Ready       bool   `json:"ipv4_ready"`
			IPv6BaseReady   bool   `json:"ipv6_base_ready"`
			IPv6MultiReady  bool   `json:"ipv6_multi_ready"`
			IPv6MultiReason string `json:"ipv6_multi_reason"`
		}
		if err := json.NewDecoder(r.Body).Decode(&msg); err == nil && nodeID != "" && (msg.IPv6Subnet != "" || msg.HasCaps) {
			if node, err := s.repo.GetNode(r.Context(), nodeID); err == nil && node != nil {
				prevSubnet := node.IPv6Subnet
				if msg.IPv6Subnet != "" || msg.Driver != "" {
					_ = s.repo.UpdateNodeSessionInfo(r.Context(), nodeID, "", msg.Driver, msg.IPv6Subnet, msg.IPv6Base, "", node.SessionEpoch)
				}
				if node.NodeKind == model.NodeKindExit && msg.HasCaps {
					_ = s.repo.UpdateNodeExitCapabilities(r.Context(), nodeID, msg.OSType, msg.Arch, msg.IPv6Subnet, msg.IPv6Base,
						msg.IPv4Ready, msg.IPv6BaseReady, msg.IPv6MultiReady, msg.IPv6MultiReason)
					if node.IPv6Subnet != msg.IPv6Subnet || node.IPv6MultiReady != msg.IPv6MultiReady || node.IPv6BaseReady != msg.IPv6BaseReady {
						go func(eid string) {
							rCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
							defer cancel()
							s.SyncRelaysForExit(rCtx, eid)
						}(nodeID)
					}
				}
				effectiveOld := msg.OldSubnet
				if effectiveOld == "" && prevSubnet != "" && msg.IPv6Subnet != "" && prevSubnet != msg.IPv6Subnet {
					effectiveOld = prevSubnet
				}
				if msg.UpgradedFromIPv4 || (node.NodeKind == model.NodeKindIPv6 && node.Driver == model.DriverIPv4Only && msg.IPv6Subnet != "") {
					drv := msg.Driver
					if drv == "" {
						drv = "ipv6"
					}
					alertMsg := fmt.Sprintf("Node %s đã phát hiện IPv6 khả dụng (%s) và tự động nâng cấp từ IPv4-only sang %s (đã cấp IPv6 cho %d proxy)",
						node.Name, msg.IPv6Subnet, drv, msg.ReboundProxies)
					_ = s.repo.RecordAlert(r.Context(), "info", "prefix", nodeID, alertMsg)
					s.notifyTelegram(r.Context(), "🌐 "+alertMsg)
				} else if (effectiveOld != "" && msg.IPv6Subnet != "" && effectiveOld != msg.IPv6Subnet) || msg.ReboundProxies > 0 {
					alertMsg := fmt.Sprintf("Node %s tự phục hồi sau khi ISP đổi IPv6 prefix: %s -> %s (đã tái cấp phát %d proxy, giữ nguyên port & user:pass)",
						node.Name, effectiveOld, msg.IPv6Subnet, msg.ReboundProxies)
					_ = s.repo.RecordAlert(r.Context(), "warning", "prefix", nodeID, alertMsg)
					s.notifyTelegram(r.Context(), "🔄 "+alertMsg)
				}
				if node.NodeKind != model.NodeKindExit {
					s.scheduleNodeSync(nodeID)
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /_tunnel/exit-slots-sync", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		var updates []model.RelayExitSlotSync
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&updates); err == nil && nodeID != "" && len(updates) > 0 {
			s.HandleExitSlotSyncPush(r.Context(), nodeID, updates)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// Authenticated tunnel endpoints for Windows NAT Exit remote/auto-update (Plan 012)
	mux.HandleFunc("GET /_tunnel/exit/update-info", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		node, err := s.repo.GetNode(r.Context(), nodeID)
		if err != nil || node == nil || node.Revoked || node.NodeKind != model.NodeKindExit {
			writeErr(w, http.StatusForbidden, "chỉ NAT Exit Node đã xác thực mới được phép kiểm tra cập nhật")
			return
		}
		autoEn, idleOnly := s.GetAutoUpdateSettings(r.Context())
		binInfo, err := s.EnsureWindowsExitBinaryInfo(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, model.ExitUpdateInfo{
			TargetVersion:      binInfo.Version,
			SHA256:             binInfo.SHA256,
			Size:               binInfo.Size,
			AutoUpdateEnabled:  autoEn,
			AutoUpdateIdleOnly: idleOnly,
		})
	})

	mux.HandleFunc("GET /_tunnel/exit/binary", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		node, err := s.repo.GetNode(r.Context(), nodeID)
		if err != nil || node == nil || node.Revoked || node.NodeKind != model.NodeKindExit {
			writeErr(w, http.StatusForbidden, "chỉ NAT Exit Node đã xác thực mới được tải binary cập nhật")
			return
		}
		binInfo, err := s.EnsureWindowsExitBinaryInfo(r.Context())
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		f, err := os.Open(binInfo.Path)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "không mở được file cache binary: "+err.Error())
			return
		}
		defer f.Close()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(binInfo.Size, 10))
		w.Header().Set("X-V6Node-Version", binInfo.Version)
		w.Header().Set("X-V6Node-SHA256", binInfo.SHA256)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		buf := make([]byte, 32*1024)
		_, _ = io.CopyBuffer(w, f, buf)
	})

	mux.HandleFunc("POST /_tunnel/exit/update-report", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		var rep model.ExitUpdateReport
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&rep); err == nil && nodeID != "" {
			nodeName := nodeID
			if n, nerr := s.repo.GetNode(r.Context(), nodeID); nerr == nil && n != nil {
				nodeName = n.Name
			}
			switch rep.Status {
			case "rolled_back":
				msg := fmt.Sprintf("Windows Exit Node %s đã tự ROLLBACK về bản cũ v%s khi cập nhật lên v%s thất bại: %s",
					nodeName, model.NormalizeVersion(rep.FromVersion), model.NormalizeVersion(rep.TargetVersion), rep.Error)
				_ = s.repo.RecordAlert(r.Context(), "critical", "update", nodeID, msg)
				s.notifyTelegram(r.Context(), "⚠️ "+msg)
			case "failed":
				msg := fmt.Sprintf("Windows Exit Node %s cập nhật v%s -> v%s thất bại: %s",
					nodeName, model.NormalizeVersion(rep.FromVersion), model.NormalizeVersion(rep.TargetVersion), rep.Error)
				_ = s.repo.RecordAlert(r.Context(), "warning", "update", nodeID, msg)
				s.notifyTelegram(r.Context(), "⚠️ "+msg)
			case "succeeded":
				msg := fmt.Sprintf("Windows Exit Node %s đã cập nhật thành công v%s -> v%s",
					nodeName, model.NormalizeVersion(rep.FromVersion), model.NormalizeVersion(rep.TargetVersion))
				_ = s.repo.RecordAlert(r.Context(), "info", "update", nodeID, msg)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /_tunnel/vpn/hma/discover", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		var req struct {
			LeaseID     string `json:"lease_id"`
			LocationKey string `json:"location_key"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		ips, err := s.DiscoverHMAGatewaysForNode(r.Context(), nodeID, req.LeaseID, req.LocationKey)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ips": ips})
	})

	mux.HandleFunc("POST /_tunnel/vpn/hma/refresh", func(w http.ResponseWriter, r *http.Request) {
		nodeID := r.Header.Get("X-V6Node-ID")
		var req struct {
			LeaseID string `json:"lease_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		derived, err := s.RefreshHMALeaseForNode(r.Context(), nodeID, req.LeaseID)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"derived_secret_json": derived})
	})
	return mux
}

func (s *Service) updateInMemoryStats(nodeID string, msg model.StatsPushMessage) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	b := s.stats[nodeID]
	if b == nil {
		b = &nodeStatsBucket{byPort: make(map[int]model.ProxyStats)}
		s.stats[nodeID] = b
	}
	b.activeConns = msg.ActiveConns
	for _, st := range msg.Stats {
		if prev, ok := b.byPort[st.Port]; !ok || !st.UpdatedAt.Before(prev.UpdatedAt) {
			b.byPort[st.Port] = st
		}
	}
}

// --- Verified Auto-DDNS (C5, M9 + Note #6) ---

// ProcessVerifiedIPv4 cross-checks Agent-reported IPv4 against CF-Connecting-IP (observedIP)
// of the tcp4 WSS session. Updates IPv4 + Cloudflare A record ONLY when both match and stabilize
// for 2 consecutive observations. Prevents DDNS hijack even if a Node is compromised.
func (s *Service) ProcessVerifiedIPv4(ctx context.Context, nodeID, reportedIP, observedIP string) {
	rep, err1 := netip.ParseAddr(strings.TrimSpace(reportedIP))
	obs, err2 := netip.ParseAddr(strings.TrimSpace(observedIP))
	if err1 != nil || err2 != nil {
		return
	}
	rep, obs = rep.Unmap(), obs.Unmap()
	if !rep.Is4() || !obs.Is4() {
		return
	}
	// Anti-hijack cross-check: Agent's claim MUST match Hub's observed WSS tcp4 source IP!
	if rep != obs {
		s.logger.Warn("ignoring unverified IPv4 report (mismatch with WSS CF-Connecting-IP)",
			"node_id", nodeID, "reported", rep.String(), "observed", obs.String())
		return
	}

	mu := s.getNodeMutex(nodeID)
	mu.Lock()
	defer mu.Unlock()

	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil || node == nil {
		return
	}
	cand := rep.String()
	if cand == node.IPv4Public {
		if node.PendingIPv4 != "" || node.PendingIPv4Hits != 0 {
			_ = s.repo.UpdateNodeIPv4State(ctx, nodeID, node.IPv4Public, "", 0)
		}
		return
	}

	hits := 1
	if node.PendingIPv4 == cand {
		hits = node.PendingIPv4Hits + 1
	}
	if hits < 2 {
		_ = s.repo.UpdateNodeIPv4State(ctx, nodeID, node.IPv4Public, cand, hits)
		return
	}

	// Stabilized 2 consecutive matching reports -> commit IPv4 change & update Cloudflare A record
	oldIP := node.IPv4Public
	if err := s.repo.UpdateNodeIPv4State(ctx, nodeID, cand, "", 0); err != nil {
		return
	}
	msg := fmt.Sprintf("Node %s đổi IPv4 public đã xác thực: %s -> %s", node.Name, oldIP, cand)
	_ = s.repo.RecordAlert(ctx, "info", "ddns", node.ID, msg)
	s.notifyTelegram(ctx, "🌐 "+msg)

	if node.DomainID != "" && node.FQDN != "" {
		dom, cfToken, err := s.repo.GetDomain(ctx, node.DomainID)
		if err == nil && dom != nil && dom.AutoDDNS && cfToken != "" {
			recID, err := s.dnsCli.UpsertARecord(ctx, cfToken, dom.ZoneID, node.FQDN, cand, node.CFRecordID)
			if err != nil {
				s.logger.Error("verified auto-DDNS Cloudflare update failed", "node_id", nodeID, "fqdn", node.FQDN, "err", err)
				_ = s.repo.RecordAlert(ctx, "warning", "ddns", node.ID, fmt.Sprintf("Cập nhật DNS %s thất bại: %v", node.FQDN, err))
			} else {
				_ = s.repo.UpdateNodeDNS(ctx, nodeID, node.DomainID, node.Subdomain, node.FQDN, recID)
				// Keep CFRecordID synchronized across sibling public roles (IPv6 / VPN / Relay) sharing this FQDN on the same host
				if allNodes, lerr := s.repo.ListNodes(ctx); lerr == nil {
					for _, other := range allNodes {
						if other.ID != nodeID && other.DomainID == node.DomainID && other.FQDN == node.FQDN && other.CFRecordID != recID {
							_ = s.repo.UpdateNodeDNS(ctx, other.ID, other.DomainID, other.Subdomain, other.FQDN, recID)
						}
					}
				}
				s.logger.Info("verified auto-DDNS updated", "node_id", nodeID, "fqdn", node.FQDN, "ipv4", cand)
			}
		}
	}
}

// --- Mirror Sync: (db_epoch, rev) Outbox + Gzipped Staging-Swap Snapshot + Ack ---

// SyncNodeNow pulls outbox deltas from nodeID (or full gzipped snapshot if epoch/rev diverged)
// and sends ack(rev) back to Node so Node prunes its outbox.
func (s *Service) SyncNodeNow(ctx context.Context, nodeID string) error {
	return s.syncNodeNow(ctx, nodeID, false)
}

// SyncNodeNowWithRefresh forces the node to re-probe its OS IPv6 prefix and rebind any stale proxies
// before pulling the outbox & node status (used by manual "Sync" button on Web UI / API).
func (s *Service) SyncNodeNowWithRefresh(ctx context.Context, nodeID string) error {
	return s.syncNodeNow(ctx, nodeID, true)
}

func (s *Service) syncNodeNow(ctx context.Context, nodeID string, refreshPrefix bool) error {
	mu := s.getSyncMutex(nodeID)
	mu.Lock()
	defer mu.Unlock()

	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil || node == nil {
		return errors.New("node not found")
	}

	outboxTimeout := 30 * time.Second
	outboxURL := fmt.Sprintf("/agent/v1/sync/outbox?since_rev=%d&limit=500", node.LastAppliedRev)
	if refreshPrefix {
		outboxTimeout = 60 * time.Second
		outboxURL += "&refresh_prefix=1"
	}
	outboxCtx, outboxCancel := context.WithTimeout(ctx, outboxTimeout)
	req, _ := http.NewRequestWithContext(outboxCtx, http.MethodGet, outboxURL, nil)
	resp, err := s.broker.DoNodeRequest(outboxCtx, nodeID, req)
	if err != nil {
		outboxCancel()
		return err
	}
	var out model.SyncOutboxResponse
	decErr := json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	outboxCancel()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("sync outbox status %d", resp.StatusCode)
	}
	if decErr != nil {
		return decErr
	}

	// Keep node driver / IPv6 subnet / base / Exit capabilities fresh on every sync (including manual Sync button!)
	if out.Node != nil {
		if (out.Node.IPv6Subnet != "" && (out.Node.IPv6Subnet != node.IPv6Subnet || out.Node.IPv6Base != node.IPv6Base)) ||
			(out.Node.Driver != "" && out.Node.Driver != node.Driver) {
			_ = s.repo.UpdateNodeSessionInfo(ctx, nodeID, "", out.Node.Driver, out.Node.IPv6Subnet, out.Node.IPv6Base, out.Node.Version, node.SessionEpoch)
		}
		if node.NodeKind == model.NodeKindExit &&
			(out.Node.IPv6Subnet != node.IPv6Subnet || out.Node.IPv6Base != node.IPv6Base ||
				out.Node.IPv4Ready != node.IPv4Ready || out.Node.IPv6BaseReady != node.IPv6BaseReady ||
				out.Node.IPv6MultiReady != node.IPv6MultiReady || out.Node.IPv6MultiReason != node.IPv6MultiReason) {
			_ = s.repo.UpdateNodeExitCapabilities(ctx, nodeID, out.Node.OSType, out.Node.Arch, out.Node.IPv6Subnet, out.Node.IPv6Base,
				out.Node.IPv4Ready, out.Node.IPv6BaseReady, out.Node.IPv6MultiReady, out.Node.IPv6MultiReason)
			go func(eid string) {
				rCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
				defer cancel()
				s.SyncRelaysForExit(rCtx, eid)
			}(nodeID)
		}
	}

	// Check if Snapshot Sync is needed (db_epoch mismatch, outbox gap, or rev regression after DB restore)
	needSnap := out.NeedSnapshot ||
		(node.DBEpoch != "" && node.DBEpoch != out.DBEpoch) ||
		out.CurrentRev < node.LastAppliedRev ||
		(node.DBEpoch == "" && out.CurrentRev == 0)

	var appliedRev int64
	if needSnap {
		appliedRev, err = s.runSnapshotSync(ctx, nodeID)
		if err != nil {
			return err
		}
	} else {
		s.notifyPolicyDisableTransitions(ctx, node, out.Events)
		appliedRev, err = s.repo.ApplyOutboxEvents(ctx, nodeID, out.DBEpoch, out.Events)
		if err != nil {
			// Fallback to snapshot if epoch changed concurrently
			appliedRev, err = s.runSnapshotSync(ctx, nodeID)
			if err != nil {
				return err
			}
		}
		// Keep draining if more than 500 events were pending
		if len(out.Events) == 500 && appliedRev < out.CurrentRev {
			s.scheduleNodeSync(nodeID)
		}
	}

	s.broadcastAppliedRev(nodeID, appliedRev)
	if node.NodeKind == model.NodeKindRelay {
		select {
		case s.exitPortWake <- struct{}{}:
		default:
		}
	}
	if err := s.repo.ClearAppliedFleetForwardReservations(ctx, nodeID, out.DBEpoch, appliedRev); err != nil {
		s.logger.Warn("clear applied forward reservations", "node_id", nodeID, "err", err)
	}

	// Send ack(rev) so Node can prune outbox rows <= appliedRev
	if appliedRev > 0 {
		ackCtx, ackCancel := context.WithTimeout(ctx, 10*time.Second)
		ackBody, _ := json.Marshal(map[string]int64{"rev": appliedRev})
		ackReq, _ := http.NewRequestWithContext(ackCtx, http.MethodPost, "/agent/v1/sync/ack", bytes.NewReader(ackBody))
		ackReq.Header.Set("Content-Type", "application/json")
		if ackResp, err := s.broker.DoNodeRequest(ackCtx, nodeID, ackReq); err == nil {
			_, _ = io.Copy(io.Discard, ackResp.Body)
			_ = ackResp.Body.Close()
		}
		ackCancel()
	}
	return nil
}

func (s *Service) runSnapshotSync(ctx context.Context, nodeID string) (int64, error) {
	snapCtx, snapCancel := context.WithTimeout(ctx, 60*time.Second)
	defer snapCancel()
	req, _ := http.NewRequestWithContext(snapCtx, http.MethodGet, "/agent/v1/sync/snapshot", nil)
	resp, err := s.broker.DoNodeRequest(snapCtx, nodeID, req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return 0, fmt.Errorf("snapshot endpoint returned %d", resp.StatusCode)
	}

	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return 0, fmt.Errorf("gzip snapshot reader: %w", err)
		}
		defer gz.Close()
		reader = gz
	}

	syncID := uuid.NewString()
	defer s.repo.CleanupSnapshotStaging(context.Background(), syncID)

	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 128*1024), 16*1024*1024)

	var (
		snapEpoch string
		snapRev   int64
		gotPage   bool
	)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var page model.SnapshotPage
		if err := json.Unmarshal(line, &page); err != nil {
			return 0, fmt.Errorf("decode snapshot page: %w", err)
		}
		gotPage = true
		snapEpoch = page.DBEpoch
		snapRev = page.Rev
		if len(page.Proxies) > 0 {
			if err := s.repo.InsertSnapshotStaging(ctx, syncID, nodeID, page.Proxies); err != nil {
				return 0, err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !gotPage {
		return 0, errors.New("empty snapshot response")
	}

	if err := s.repo.CommitSnapshotStaging(ctx, syncID, nodeID, snapEpoch, snapRev); err != nil {
		return 0, err
	}
	s.logger.Info("atomic snapshot staging swap completed", "node_id", nodeID, "db_epoch", snapEpoch, "rev", snapRev)
	return snapRev, nil
}

// --- Node RPC Helpers (503 immediately if offline, read-your-writes on mutations) ---

func (s *Service) CallNodeJSON(ctx context.Context, nodeID, method, path string, reqBody any, out any) (int, error) {
	return s.CallNodeJSONWithTimeout(ctx, nodeID, method, path, reqBody, out, 30*time.Second)
}

// CallNodeJSONWithTimeout executes a JSON HTTP RPC to nodeID over yamux with a per-call timeout.
// Batch chunk RPCs use 60s while regular interactive RPCs default to 30s.
func (s *Service) CallNodeJSONWithTimeout(ctx context.Context, nodeID, method, path string, reqBody any, out any, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(callCtx, method, path, body)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.broker.DoNodeRequest(callCtx, nodeID, req)
	if err != nil {
		if errors.Is(err, tunnel.ErrNodeOffline) {
			return http.StatusServiceUnavailable, tunnel.ErrNodeOffline
		}
		return http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return http.StatusBadGateway, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return resp.StatusCode, errors.New(e.Error)
		}
		return resp.StatusCode, fmt.Errorf("node error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return http.StatusBadGateway, err
		}
	}
	return resp.StatusCode, nil
}

// --- Node Enrollment & Restore (F6) ---

func (s *Service) EnrollNode(ctx context.Context, req model.EnrollRequest, observedIP string) (*model.EnrollResponse, error) {
	if req.Token == "" || req.PublicKeyB64 == "" {
		return nil, errors.New("token and public_key_b64 are required")
	}

	var (
		nodeKind         string
		nodeName         string
		tags             []string
		relayNodeID      string
		portStart        int
		maxProxies       int
		reusableInstName string
		reusablePrefix   string
	)

	tokRec, err := s.repo.ConsumeEnrollToken(ctx, req.Token, req.NodeKind)
	if err == nil {
		nodeKind = tokRec.NodeKind
		if nodeKind == "" {
			nodeKind = model.NodeKindIPv6
		}
		nodeName = tokRec.NodeName
		tags = tokRec.Tags
		relayNodeID = tokRec.RelayNodeID
		portStart = tokRec.PortStart
		maxProxies = tokRec.MaxProxies
	} else if req.NodeKind == model.NodeKindExit && strings.Contains(err.Error(), "invalid enroll token") {
		instRec, ierr := s.repo.ConsumeExitInstallerToken(ctx, req.Token)
		if ierr != nil {
			return nil, ierr
		}
		nodeKind = model.NodeKindExit
		tags = instRec.Tags
		relayNodeID = instRec.RelayNodeID
		portStart = 0
		maxProxies = instRec.MaxProxies
		reusableInstName = instRec.InstallerName
		reusablePrefix = instRec.NamePrefix
	} else {
		return nil, err
	}

	ipv4Pub := req.IPv4Public
	if parsed, err := netip.ParseAddr(observedIP); err == nil {
		u := parsed.Unmap()
		if u.Is4() && (!u.IsLoopback() && !u.IsPrivate() || ipv4Pub == "") {
			ipv4Pub = u.String()
		}
	}

	if req.NodeKind != "" && req.NodeKind != nodeKind {
		return nil, fmt.Errorf("enroll token này dành cho node loại %q, nhưng agent gửi loại %q", nodeKind, req.NodeKind)
	}

	var node *model.HubNode
	for attempt := 0; attempt < 4; attempt++ {
		candName := nodeName
		if reusableInstName != "" {
			var nerr error
			candName, nerr = s.repo.PickUniqueNodeName(ctx, reusablePrefix, req.Hostname)
			if nerr != nil {
				return nil, nerr
			}
		}
		var cerr error
		node, cerr = s.repo.CreateNode(ctx, model.HubNode{
			NodeKind:        nodeKind,
			HostID:          req.MachineID,
			Name:            candName,
			Tags:            tags,
			PublicKeyB64:    req.PublicKeyB64,
			MachineID:       req.MachineID,
			BootID:          req.BootID,
			Driver:          req.Driver,
			SingBoxVersion:  req.SingBoxVersion,
			Iface:           req.Iface,
			IPv4LAN:         req.IPv4LAN,
			IPv4Public:      ipv4Pub,
			IPv6Base:        req.IPv6Base,
			IPv6Subnet:      req.IPv6Subnet,
			PrefixLen:       req.PrefixLen,
			PortStart:       portStart,
			MaxProxies:      maxProxies,
			Version:         req.Version,
			RelayPublicAddr: normalizeRelayPublicAddr(req.RelayPublicAddr, observedIP, ipv4Pub, ""),
			OSType:          req.OSType,
			Arch:            req.Arch,
			IPv4Ready:       req.IPv4Ready,
			IPv6BaseReady:   req.IPv6BaseReady,
			IPv6MultiReady:  req.IPv6MultiReady,
			IPv6MultiReason: req.IPv6MultiReason,
		})
		if cerr == nil {
			break
		}
		// Retry name generation if two machines with identical hostnames raced concurrently
		if reusableInstName != "" && strings.Contains(strings.ToLower(cerr.Error()), "unique") && attempt < 3 {
			continue
		}
		return nil, cerr
	}
	if nodeKind == model.NodeKindExit && relayNodeID != "" {
		_, _ = s.AttachExitToRelay(ctx, relayNodeID, node.ID)
	}
	// Auto-inherit shared VPS domain when enrolling another public role (IPv6 / VPN / Relay) on a VPS that already has DNS configured!
	if nodeKind != model.NodeKindExit {
		if siblings, serr := s.findSameHostPublicNodes(ctx, *node); serr == nil {
			for _, sib := range siblings {
				if sib.ID != node.ID && sib.DomainID != "" && sib.FQDN != "" {
					if uerr := s.repo.UpdateNodeDNS(ctx, node.ID, sib.DomainID, sib.Subdomain, sib.FQDN, sib.CFRecordID); uerr == nil {
						node.DomainID = sib.DomainID
						node.Subdomain = sib.Subdomain
						node.FQDN = sib.FQDN
						node.CFRecordID = sib.CFRecordID
						if nodeKind == model.NodeKindRelay {
							if norm := normalizeRelayPublicAddr(node.RelayPublicAddr, observedIP, ipv4Pub, sib.FQDN); norm != "" {
								_ = s.repo.UpdateNodeRelayMeta(ctx, node.ID, norm)
							}
						}
					}
					break
				}
			}
		}
	}
	if reusableInstName != "" {
		alertMsg := fmt.Sprintf("Máy mới %q (host=%s, IP=%s) vừa tự ghi danh qua bộ cài 1-Click %q",
			node.Name, fallbackStr(req.Hostname, "unknown"), fallbackStr(ipv4Pub, observedIP), reusableInstName)
		_ = s.repo.RecordAlert(ctx, "info", "enroll", node.ID, alertMsg)
		s.notifyTelegram(ctx, "🖥️ "+alertMsg)
	}
	return &model.EnrollResponse{
		NodeID:     node.ID,
		Name:       node.Name,
		PortStart:  node.PortStart,
		MaxProxies: node.MaxProxies,
	}, nil
}

func fallbackStr(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// RestoreNode rebinds a rebuilt VPS to an existing node_id using a single-use Restore Token (F6).
func (s *Service) RestoreNode(ctx context.Context, req model.RestoreNodeRequest, observedIP string) (*model.RestoreNodeResponse, error) {
	if req.NodeID == "" || req.RestoreToken == "" || req.PublicKeyB64 == "" {
		return nil, errors.New("node_id, restore_token, and public_key_b64 are required")
	}
	node, err := s.repo.GetNode(ctx, req.NodeID)
	if err != nil || node == nil {
		return nil, errors.New("node not found")
	}
	if err := s.repo.ConsumeRestoreToken(ctx, req.NodeID, req.RestoreToken); err != nil {
		return nil, err
	}

	proxies, err := s.repo.GetNodeProxiesDecrypted(ctx, req.NodeID)
	if err != nil {
		return nil, err
	}

	// Disconnect any stale tunnel session before replacing Ed25519 key
	s.broker.Disconnect(req.NodeID)

	ipv4Pub := req.IPv4Public
	if parsed, err := netip.ParseAddr(observedIP); err == nil {
		u := parsed.Unmap()
		if u.Is4() && (!u.IsLoopback() && !u.IsPrivate() || ipv4Pub == "") {
			ipv4Pub = u.String()
		}
	}

	prevSubnet := node.IPv6Subnet
	regenV6 := prevSubnet != "" && req.IPv6Subnet != "" && prevSubnet != req.IPv6Subnet

	if err := s.repo.RebindNodeIdentity(ctx, req.NodeID, req.PublicKeyB64, req.MachineID, req.BootID, ipv4Pub, req.IPv6Subnet, req.IPv6Base, req.PrefixLen); err != nil {
		return nil, err
	}

	msg := fmt.Sprintf("Node %s (%s) đã được khôi phục sang VPS mới (IPv4=%s, prefix=%s, regen_v6=%v, proxies=%d)",
		node.Name, node.ID, ipv4Pub, req.IPv6Subnet, regenV6, len(proxies))
	_ = s.repo.RecordAlert(ctx, "warning", "restore", node.ID, msg)
	s.notifyTelegram(ctx, "♻️ "+msg)

	// Immediately update Cloudflare DNS if assigned and IPv4 changed
	if node.DomainID != "" && node.FQDN != "" && ipv4Pub != "" && ipv4Pub != node.IPv4Public {
		if dom, cfToken, err := s.repo.GetDomain(ctx, node.DomainID); err == nil && dom != nil && dom.AutoDDNS && cfToken != "" {
			if recID, err := s.dnsCli.UpsertARecord(ctx, cfToken, dom.ZoneID, node.FQDN, ipv4Pub, node.CFRecordID); err == nil {
				_ = s.repo.UpdateNodeDNS(ctx, node.ID, node.DomainID, node.Subdomain, node.FQDN, recID)
			}
		}
	}

	return &model.RestoreNodeResponse{
		NodeID:         node.ID,
		Name:           node.Name,
		PortStart:      node.PortStart,
		MaxProxies:     node.MaxProxies,
		PreviousSubnet: prevSubnet,
		RegenerateIPv6: regenV6,
		Proxies:        proxies,
	}, nil
}

// samePublicVPSHost returns true when two non-Exit nodes run on the exact same VPS host.
// Requires BOTH non-empty host identity (host_id/machine_id) AND matching public IPv4 so cloned OS templates
// with identical /etc/machine-id on different VPS instances are NEVER merged.
func samePublicVPSHost(a, b model.HubNode) bool {
	if a.NodeKind == model.NodeKindExit || b.NodeKind == model.NodeKindExit {
		return false
	}
	hidA := strings.TrimSpace(a.HostID)
	if hidA == "" {
		hidA = strings.TrimSpace(a.MachineID)
	}
	hidB := strings.TrimSpace(b.HostID)
	if hidB == "" {
		hidB = strings.TrimSpace(b.MachineID)
	}
	ipA := strings.TrimSpace(a.IPv4Public)
	ipB := strings.TrimSpace(b.IPv4Public)
	if hidA == "" || hidB == "" || ipA == "" || ipB == "" {
		return false
	}
	return hidA == hidB && ipA == ipB
}

func (s *Service) findSameHostPublicNodes(ctx context.Context, target model.HubNode) ([]model.HubNode, error) {
	all, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.HubNode, 0, 3)
	foundSelf := false
	for _, n := range all {
		if n.ID == target.ID {
			out = append(out, n)
			foundSelf = true
			continue
		}
		if samePublicVPSHost(target, n) {
			out = append(out, n)
		}
	}
	if !foundSelf {
		out = append([]model.HubNode{target}, out...)
	}
	return out, nil
}

func (s *Service) syncExitRelaysForRelaySiblings(ctx context.Context, siblings []model.HubNode) {
	for _, sib := range siblings {
		if sib.NodeKind != model.NodeKindRelay {
			continue
		}
		atts, err := s.repo.ListRelayAttachments(ctx, sib.ID, "")
		if err != nil || len(atts) == 0 {
			continue
		}
		go func(list []model.RelayAttachment) {
			for _, att := range list {
				if s.ctx.Err() != nil {
					return
				}
				eCtx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
				_ = s.SyncExitRelays(eCtx, att.ExitNodeID)
				cancel()
			}
		}(atts)
	}
}

// AssignNodeSubdomain assigns a Hub-controlled subdomain within an allowed Cloudflare zone,
// upserts a single DNS A record, and shares it automatically across all public roles (IPv6 / VPN / Relay)
// running on the exact same VPS (matching host_id + ipv4_public).
func (s *Service) AssignNodeSubdomain(ctx context.Context, nodeID, domainID, subdomain string) (*model.HubNode, error) {
	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil || node == nil {
		return nil, errors.New("node not found")
	}
	if node.NodeKind == model.NodeKindExit {
		return nil, errors.New("NAT Exit Node chạy sau router NAT, không dùng tên miền Cloudflare inbound")
	}

	allNodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	siblings := make([]model.HubNode, 0, 3)
	siblingSet := make(map[string]bool, 3)
	for _, n := range allNodes {
		if n.ID == node.ID || samePublicVPSHost(*node, n) {
			siblings = append(siblings, n)
			siblingSet[n.ID] = true
		}
	}
	if !siblingSet[node.ID] {
		siblings = append(siblings, *node)
		siblingSet[node.ID] = true
	}

	subdomain = strings.ToLower(strings.TrimSpace(subdomain))
	if domainID == "" || subdomain == "" {
		// Unassign DNS across all sibling public roles on this VPS, deleting each unique Cloudflare record once.
		deletedRecs := make(map[string]bool)
		for _, sib := range siblings {
			if sib.DomainID != "" && sib.CFRecordID != "" && !deletedRecs[sib.CFRecordID] {
				deletedRecs[sib.CFRecordID] = true
				if dom, tok, derr := s.repo.GetDomain(ctx, sib.DomainID); derr == nil && dom != nil && tok != "" {
					_ = s.dnsCli.DeleteRecord(ctx, tok, dom.ZoneID, sib.CFRecordID)
				}
			}
		}
		for _, sib := range siblings {
			if err := s.repo.UpdateNodeDNS(ctx, sib.ID, "", "", "", ""); err != nil {
				return nil, err
			}
		}
		s.syncExitRelaysForRelaySiblings(ctx, siblings)
		return s.repo.GetNode(ctx, nodeID)
	}

	// Sanitize subdomain label (only [a-z0-9-])
	for _, r := range subdomain {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
			return nil, fmt.Errorf("invalid subdomain label %q", subdomain)
		}
	}

	dom, cfToken, err := s.repo.GetDomain(ctx, domainID)
	if err != nil || dom == nil {
		return nil, errors.New("domain not found")
	}
	fqdn := subdomain + "." + dom.ZoneName

	// Reject FQDN collision with a DIFFERENT VPS
	for _, other := range allNodes {
		if siblingSet[other.ID] {
			continue
		}
		if strings.EqualFold(other.FQDN, fqdn) {
			return nil, fmt.Errorf("tên miền %q đang được gán cho VPS khác (%s)", fqdn, other.Name)
		}
	}

	// Reuse existing CFRecordID if any sibling on this VPS already owns this exact FQDN
	recID := ""
	for _, sib := range siblings {
		if sib.DomainID == domainID && strings.EqualFold(sib.FQDN, fqdn) && sib.CFRecordID != "" {
			recID = sib.CFRecordID
			break
		}
	}
	targetIPv4 := strings.TrimSpace(node.IPv4Public)
	if targetIPv4 == "" {
		for _, sib := range siblings {
			if ip := strings.TrimSpace(sib.IPv4Public); ip != "" {
				targetIPv4 = ip
				break
			}
		}
	}
	if targetIPv4 != "" && cfToken != "" {
		recID, err = s.dnsCli.UpsertARecord(ctx, cfToken, dom.ZoneID, fqdn, targetIPv4, recID)
		if err != nil {
			return nil, fmt.Errorf("cloudflare dns upsert failed: %w", err)
		}
	}
	for _, sib := range siblings {
		if err := s.repo.UpdateNodeDNS(ctx, sib.ID, domainID, subdomain, fqdn, recID); err != nil {
			return nil, err
		}
	}
	s.syncExitRelaysForRelaySiblings(ctx, siblings)
	return s.repo.GetNode(ctx, nodeID)
}

// --- Dual Proxy Check (M8) ---

func (s *Service) DualCheckProxy(ctx context.Context, nodeID string, port int) (*model.ProxyCheckResult, int, error) {
	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil || node == nil {
		return nil, http.StatusNotFound, errors.New("node not found")
	}
	echoURL, _ := s.repo.GetMeta(ctx, "public_api_url")
	if echoURL != "" {
		echoURL = strings.TrimRight(echoURL, "/") + "/api/v1/echo"
	}
	var res model.ProxyCheckResult
	code, err := s.CallNodeJSON(ctx, nodeID, http.MethodPost, fmt.Sprintf("/agent/v1/proxies/%d/check", port), map[string]string{
		"echo_url": echoURL,
	}, &res)
	if err != nil {
		return nil, code, err
	}

	// Second leg: TCP reachability check from Hub directly to node.IPv4Public:port
	if node.IPv4Public != "" {
		start := time.Now()
		conn, dialErr := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort(node.IPv4Public, strconv.Itoa(port)))
		res.ReachLatencyMs = time.Since(start).Milliseconds()
		ok := dialErr == nil
		res.ReachableFromHub = &ok
		if dialErr != nil {
			res.ReachError = dialErr.Error()
		} else {
			_ = conn.Close()
		}
	}
	return &res, http.StatusOK, nil
}

// --- Fleet Allocate (per-node mutex + atomic bulk RPC + read-your-writes) ---

func (s *Service) FleetAllocate(ctx context.Context, req model.FleetAllocateRequest, allowedNodeIDs map[string]bool) ([]model.HubMirrorProxy, error) {
	if req.Count <= 0 {
		return nil, errors.New("count must be > 0")
	}
	if u := strings.TrimSpace(req.UsernamePrefix); u != "" {
		if err := auth.ValidateProxyUsername(u); err != nil {
			return nil, err
		}
		req.UsernamePrefix = u
	}
	if !req.RandomPassword && req.SamePassword != "" {
		if err := auth.ValidateProxyPassword(req.SamePassword); err != nil {
			return nil, err
		}
	}
	nodes, err := s.repo.ListNodes(ctx)
	if err != nil {
		return nil, err
	}

	// Filter eligible online nodes with spare quota
	var candidates []model.HubNode
	for _, n := range nodes {
		if n.Revoked || n.NodeKind == model.NodeKindVPN || !s.broker.IsOnline(n.ID) {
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
		return nil, errors.New("no online nodes with available quota match filters")
	}
	// Prefer nodes with the most remaining headroom (balanced packing)
	sort.Slice(candidates, func(i, j int) bool {
		return (candidates[i].MaxProxies - candidates[i].ProxyCount) > (candidates[j].MaxProxies - candidates[j].ProxyCount)
	})

	remaining := req.Count
	var allocated []model.HubMirrorProxy

	for _, n := range candidates {
		if remaining <= 0 {
			break
		}
		mu := s.getNodeMutex(n.ID)
		mu.Lock()

		fresh, _ := s.repo.GetNode(ctx, n.ID)
		if fresh == nil {
			mu.Unlock()
			continue
		}
		spare := fresh.MaxProxies - fresh.ProxyCount
		if spare <= 0 {
			mu.Unlock()
			continue
		}
		take := min(remaining, spare)

		var mut model.MutationResponse
		_, err := s.CallNodeJSON(ctx, n.ID, http.MethodPost, "/agent/v1/proxies/bulk", model.BulkCreateRequest{
			Count:          take,
			Protocol:       req.Protocol,
			UsernamePrefix: req.UsernamePrefix,
			SamePassword:   req.SamePassword,
			RandomPassword: req.RandomPassword,
			IPv6Mode:       req.IPv6Mode,
			IPv4Fallback:   req.IPv4Fallback,
			AutoRotateMin:  req.AutoRotateMin,
		}, &mut)
		if err != nil {
			mu.Unlock()
			continue
		}
		_ = s.WaitForAppliedRev(ctx, n.ID, mut.Rev)
		mu.Unlock()

		for _, p := range mut.Proxies {
			allocated = append(allocated, model.HubMirrorProxy{
				NodeID:        fresh.ID,
				NodeName:      fresh.Name,
				NodeOnline:    true,
				NodeIPv4:      fresh.IPv4Public,
				NodeFQDN:      fresh.FQDN,
				Port:          p.Port,
				Protocol:      p.Protocol,
				Username:      p.Username,
				Password:      p.Password,
				EgressIP:      p.EgressIP,
				EgressFamily:  p.EgressFamily,
				IPv4Fallback:  p.IPv4Fallback,
				Enabled:       p.Enabled,
				AutoRotateMin: p.AutoRotateMin,
				Generation:    p.Generation,
			})
		}
		remaining -= len(mut.Proxies)
	}

	if len(allocated) == 0 {
		return nil, errors.New("failed to allocate proxies on any candidate node")
	}
	return allocated, nil
}

// --- Enrichers & Helpers ---

func (s *Service) EnrichNodes(nodes []model.HubNode) []model.HubNode {
	hasRelayOrExit := false
	s.statsMu.RLock()
	for i := range nodes {
		nodes[i].Online = s.broker.IsOnline(nodes[i].ID)
		if b := s.stats[nodes[i].ID]; b != nil {
			nodes[i].ActiveConns = b.activeConns
		}
		if nodes[i].NodeKind == model.NodeKindRelay || nodes[i].NodeKind == model.NodeKindExit {
			hasRelayOrExit = true
		}
	}
	s.statsMu.RUnlock()
	if hasRelayOrExit {
		s.EnrichNodesWithRelayState(context.Background(), nodes)
	}
	return nodes
}

func (s *Service) EnrichProxies(proxies []model.HubMirrorProxy) []model.HubMirrorProxy {
	needExitNames := false
	s.statsMu.RLock()
	for i := range proxies {
		proxies[i].NodeOnline = s.broker.IsOnline(proxies[i].NodeID)
		if b := s.stats[proxies[i].NodeID]; b != nil {
			if st, ok := b.byPort[proxies[i].Port]; ok && st.ProxyID == proxies[i].ProxyID {
				proxies[i].ActiveConns = st.ActiveConns
				proxies[i].BytesIn = st.BytesIn
				proxies[i].BytesOut = st.BytesOut
				if st.BandwidthUsedBytes > proxies[i].BandwidthUsedBytes {
					proxies[i].BandwidthUsedBytes = st.BandwidthUsedBytes
				}
				proxies[i].VPNState = st.VPNState
				proxies[i].RelayState = st.RelayState
				proxies[i].RelayTransport = st.RelayTransport
				proxies[i].ActiveExitNodeID = st.ActiveExitNodeID
				proxies[i].OnlineExitCount = st.OnlineExitCount
				proxies[i].TotalExitCount = st.TotalExitCount
				proxies[i].ExitIP = st.ExitIP
				proxies[i].ExitCountry = st.ExitCountry
				proxies[i].LatencyMs = st.LatencyMs
				proxies[i].LastError = st.LastError
				proxies[i].RetryAt = st.RetryAt
				if st.ActiveExitNodeID != "" {
					needExitNames = true
				}
			}
		}
	}
	s.statsMu.RUnlock()

	if needExitNames {
		if nodes, err := s.repo.ListNodes(context.Background()); err == nil {
			names := make(map[string]string, len(nodes))
			for _, n := range nodes {
				names[n.ID] = n.Name
			}
			for i := range proxies {
				if proxies[i].ActiveExitNodeID != "" {
					proxies[i].ActiveExitNodeName = names[proxies[i].ActiveExitNodeID]
				}
			}
		}
	}
	return proxies
}

// UpdateNodeQuota updates max_proxies/meta on Hub AND propagates to Node over yamux (if online).
// port_start is locked after enrollment to keep UFW and Linux ip_local_reserved_ports consistent.
func (s *Service) UpdateNodeQuota(ctx context.Context, nodeID, name string, tags []string, portStart, maxProxies int) (*model.HubNode, int, error) {
	node, err := s.repo.GetNode(ctx, nodeID)
	if err != nil || node == nil {
		return nil, http.StatusNotFound, errors.New("node not found")
	}
	if node.NodeKind != model.NodeKindExit {
		if portStart == 0 {
			portStart = node.PortStart
		}
		if portStart != node.PortStart {
			return nil, http.StatusBadRequest, fmt.Errorf("port_start cố định (%d) theo lúc cài VPS, chỉ được thay đổi max_proxies trên Hub", node.PortStart)
		}
		if maxProxies < node.ProxyCount {
			return nil, http.StatusBadRequest, fmt.Errorf("max_proxies (%d) không thể nhỏ hơn số proxy hiện có (%d)", maxProxies, node.ProxyCount)
		}
		if err := netmgr.ValidatePortRange(portStart, maxProxies); err != nil {
			return nil, http.StatusBadRequest, err
		}
	} else {
		portStart = 0
		if maxProxies <= 0 {
			maxProxies = node.MaxProxies
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = node.Name
	}
	if tags == nil {
		tags = node.Tags
	}
	// Propagate to Node if online (required when quota changes)
	if maxProxies != node.MaxProxies {
		code, err := s.CallNodeJSON(ctx, nodeID, http.MethodPut, "/agent/v1/quota", map[string]int{
			"port_start":  portStart,
			"max_proxies": maxProxies,
		}, nil)
		if err != nil {
			return nil, code, err
		}
	}
	if err := s.repo.UpdateNodeQuotaAndMeta(ctx, nodeID, name, tags, portStart, maxProxies); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, http.StatusConflict, fmt.Errorf("tên node %q đã tồn tại", name)
		}
		return nil, http.StatusInternalServerError, err
	}
	updated, _ := s.repo.GetNode(ctx, nodeID)
	if updated != nil && updated.NodeKind == model.NodeKindExit {
		go s.SyncRelaysForExit(context.Background(), nodeID)
	}
	return updated, http.StatusOK, nil
}

// notifyTelegram enqueues an async notification onto the bounded Telegram worker queue (~1.1s pacing).
func (s *Service) notifyTelegram(_ context.Context, text string) {
	if text == "" || s.ctx.Err() != nil {
		return
	}
	select {
	case s.tgCh <- text:
	default:
		s.logger.Warn("telegram notification queue full, dropping alert")
	}
}

func (s *Service) telegramWorker() {
	defer s.bgWG.Done()
	var lastSent time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case text := <-s.tgCh:
			if s.ctx.Err() != nil {
				return
			}
			token, _ := s.repo.GetSecretMeta(s.ctx, "telegram_bot_token")
			chatID, _ := s.repo.GetMeta(s.ctx, "telegram_chat_id")
			if token == "" || chatID == "" {
				continue
			}
			if wait := 1100*time.Millisecond - time.Since(lastSent); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-s.ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			body, _ := json.Marshal(map[string]string{
				"chat_id": chatID,
				"text":    text,
			})
			reqCtx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
			apiBase := strings.TrimRight(s.cfg.TelegramAPIBase, "/")
			if apiBase == "" {
				apiBase = "https://api.telegram.org"
			}
			req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, apiBase+"/bot"+token+"/sendMessage", bytes.NewReader(body))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
				resp, doErr := s.httpClient.Do(req)
				if doErr == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				}
			}
			cancel()
			lastSent = time.Now()
		}
	}
}

// SendTelegramExport sends an exported proxy list message/document to the configured Telegram chat.
func (s *Service) SendTelegramExport(ctx context.Context, caption, content string) error {
	token, _ := s.repo.GetSecretMeta(ctx, "telegram_bot_token")
	chatID, _ := s.repo.GetMeta(ctx, "telegram_chat_id")
	if token == "" || chatID == "" {
		return errors.New("chưa cấu hình Telegram Bot Token hoặc Chat ID")
	}
	if len(content) > 3800 {
		content = content[:3800] + "\n... (truncated)"
	}
	body, _ := json.Marshal(map[string]string{
		"chat_id": chatID,
		"text":    caption + "\n\n" + content,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("telegram api %d: %s", resp.StatusCode, string(raw))
	}
	return nil
}

func (s *Service) notifyPolicyDisableTransitions(ctx context.Context, node *model.HubNode, events []model.OutboxEvent) {
	if node == nil || len(events) == 0 {
		return
	}
	var candidates []model.Proxy
	for _, ev := range events {
		if ev.Rev <= node.LastAppliedRev || ev.EventType != model.EventProxyUpsert {
			continue
		}
		var p model.Proxy
		if err := json.Unmarshal(ev.Payload, &p); err != nil {
			continue
		}
		if !p.Enabled && (p.DisableReason == model.DisableReasonExpired || p.DisableReason == model.DisableReasonQuotaExceeded) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return
	}
	existing, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{NodeIDs: []string{node.ID}})
	if err != nil {
		return
	}
	prevEnabled := make(map[int]bool, len(existing))
	for _, m := range existing {
		prevEnabled[m.Port] = m.Enabled
	}
	for _, p := range candidates {
		if !prevEnabled[p.Port] {
			continue
		}
		var msg string
		if p.DisableReason == model.DisableReasonExpired {
			msg = fmt.Sprintf("Proxy %s:%d đã tự động tắt vì hết hạn sử dụng.", node.Name, p.Port)
		} else {
			msg = fmt.Sprintf("Proxy %s:%d đã tự động tắt vì hết hạn mức dung lượng (%s / %s).",
				node.Name, p.Port, formatBytesSimple(p.BandwidthUsedBytes), formatBytesSimple(p.BandwidthLimitBytes))
		}
		_ = s.repo.RecordAlert(ctx, "warning", "quota", node.ID, msg)
		s.notifyTelegram(ctx, "⏳ "+msg)
	}
}

func (s *Service) expiryWarningLoop() {
	defer s.bgWG.Done()
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.checkExpiringSoonProxies(s.ctx)
		}
	}
}

func (s *Service) checkExpiringSoonProxies(ctx context.Context) {
	list, err := s.repo.QueryFleetProxies(ctx, db.ProxyQueryFilter{})
	if err != nil || len(list) == 0 {
		return
	}
	now := time.Now().UTC()
	horizon := now.Add(24 * time.Hour)
	var lines []string

	s.expiryWarnMu.Lock()
	for _, m := range list {
		if !m.Enabled || m.ExpiresAt == nil || m.ExpiresAt.IsZero() {
			continue
		}
		exp := m.ExpiresAt.UTC()
		if !exp.After(now) || exp.After(horizon) {
			continue
		}
		key := fmt.Sprintf("%s:%d", m.NodeID, m.Port)
		stamp := exp.Format(time.RFC3339)
		if s.expiryWarned[key] == stamp {
			continue
		}
		s.expiryWarned[key] = stamp
		remHrs := int(exp.Sub(now).Hours())
		if remHrs < 1 {
			remHrs = 1
		}
		lines = append(lines, fmt.Sprintf("• %s:%d (còn ~%dh — hết hạn %s)", m.NodeName, m.Port, remHrs, exp.Format("2006-01-02 15:04 UTC")))
	}
	// Prune stale entries so map stays bounded
	if len(s.expiryWarned) > 10000 {
		s.expiryWarned = make(map[string]string)
	}
	s.expiryWarnMu.Unlock()

	if len(lines) == 0 {
		return
	}
	summary := fmt.Sprintf("Có %d proxy sắp hết hạn trong 24h tới:\n%s", len(lines), strings.Join(lines[:min(len(lines), 15)], "\n"))
	if len(lines) > 15 {
		summary += fmt.Sprintf("\n… và %d proxy khác", len(lines)-15)
	}
	_ = s.repo.RecordAlert(ctx, "info", "quota", "", summary)
	s.notifyTelegram(ctx, "⏰ "+summary)
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func hasAnyTag(nodeTags, filterTags []string) bool {
	for _, f := range filterTags {
		if containsStr(nodeTags, f) {
			return true
		}
	}
	return false
}
