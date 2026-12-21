package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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
	"v6node/internal/tunnel"
	"v6node/internal/vpnbackend"
	"v6node/internal/vpnbackend/providers/expressvpn"
	fileprovider "v6node/internal/vpnbackend/providers/file"
	"v6node/internal/vpnbackend/providers/hma"
	"v6node/internal/vpnbackend/providers/microwarp"
	"v6node/internal/vpnbackend/providers/nordvpn"
	"v6node/internal/vpnbackend/providers/surfshark"
	"v6node/internal/vpnbackend/providers/warp"
	"v6node/internal/vpnbackend/providers/zoogvpn"
)

// DefaultVPNSocketPath returns the default local control socket path for v6node-vpn.service.
func DefaultVPNSocketPath(dataDir string) string {
	if env := os.Getenv("V6NODE_VPN_SOCKET"); env != "" {
		return env
	}
	if runtime.GOOS == "linux" {
		return "/run/v6node-vpn/agent.sock"
	}
	if dataDir == "" {
		dataDir = filepath.Join(os.TempDir(), "v6node-vpn")
	}
	return filepath.Join(dataDir, "agent.sock")
}

// VPNConfig configures the standalone VPN Node daemon (`v6node vpn-agent`).
// It has zero IPv6 / netlink dependencies and runs with zero Linux capabilities (H2).
type VPNConfig struct {
	DataDir            string
	SocketPath         string
	SingBoxBin         string
	IPv4Public         string
	ListenHost         string
	PortStart          int
	MaxProxies         int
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

	// Optional dependency overrides (mainly for tests & mock dev mode).
	ProcessRunner     vpnbackend.ProcessRunner
	WARPNativeStarter func(ctx context.Context, cfg warp.NativeTunnelConfig) (vpnbackend.TunnelProcess, *proxyengine.UpstreamTarget, error)
	WARPAPIBase       string        // optional override for Cloudflare WARP registration API (tests)
	WARPRegInterval   time.Duration // pacing between bulk auto-WARP registrations; 0 defaults to 800ms, <0 disables pacing
	Prober            *vpnbackend.Prober
	NordCatalog       *nordvpn.Catalog
	HMACatalog        *hma.Catalog
	ExpressCatalog    *expressvpn.Catalog
	ZoogCatalog       *zoogvpn.Catalog
	SurfsharkCatalog  *surfshark.Catalog
	StartQueue        *vpnbackend.StartQueue
	HealthInterval    time.Duration
	IdleCheckInterval time.Duration
	IdleMinuteUnit    time.Duration // default time.Minute; overridable in tests
	StartupTimeout    time.Duration
	MinBlueGreenMemMB int64
	MemAvailFn        func() int64
	SkipVersionCheck  bool
}

type runningVPNSlot struct {
	id        string
	port      int
	accountID string
	leaseID   string
	serverIP  string
	green     bool
	proc      vpnbackend.TunnelProcess
	upstream  *proxyengine.UpstreamTarget
}

// directUpstreamProcess is a zero-overhead TunnelProcess handle used by local sidecars
// like ccbkkb/MicroWARP where ChainDialer connects directly to 127.0.0.1:port with 0 sing-box processes.
type directUpstreamProcess struct {
	done chan error
	once sync.Once
}

func newDirectUpstreamProcess() *directUpstreamProcess {
	return &directUpstreamProcess{done: make(chan error, 1)}
}

func (p *directUpstreamProcess) PID() int           { return 0 }
func (p *directUpstreamProcess) Wait() <-chan error { return p.done }
func (p *directUpstreamProcess) Logs() []string     { return nil }
func (p *directUpstreamProcess) Stop() error {
	p.once.Do(func() { close(p.done) })
	return nil
}

type vpnPortRuntime struct {
	proxyID     string
	port        int
	cancel      context.CancelFunc
	rotCancel   context.CancelFunc
	slot        *runningVPNSlot
	state       string
	exitIP      string
	exitCountry string
	latencyMs   int64
	lastError   string
	retryAt     *time.Time
	failures    int
	rotating    bool
	onlineSince time.Time
	updatedAt   time.Time
}

// VPNService runs the independent VPN Geo-IPv4 proxy daemon (`v6node-vpn.service`).
type VPNService struct {
	cfg            VPNConfig
	logger         *slog.Logger
	logBuf         *logbuf.RingBuffer
	repo           *db.NodeRepo
	ssrf           *proxyengine.SSRFGuard
	engine         *proxyengine.Engine
	runner         vpnbackend.ProcessRunner
	prober         *vpnbackend.Prober
	nordCatalog      *nordvpn.Catalog
	hmaCatalog       *hma.Catalog
	expressCatalog   *expressvpn.Catalog
	zoogCatalog      *zoogvpn.Catalog
	surfsharkCatalog *surfshark.Catalog
	startQueue     *vpnbackend.StartQueue
	singBoxMu      sync.Mutex
	singBoxVersion string
	singBoxErr     error
	memAvailFn     func() int64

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
	pendingV4  string
	pendingHit int

	rtMu          sync.Mutex
	runtimes      map[int]*vpnPortRuntime
	drainingSlots map[string]*runningVPNSlot // live old sing-box processes draining after Blue/Green swap

	warpRegMu      sync.Mutex
	lastWARPReg    time.Time
	warpHTTPClient *http.Client

	tunnelMu     sync.RWMutex
	tunnelCli    *tunnel.AgentClient
	tunnelCancel context.CancelFunc

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewVPNService initializes a standalone VPN Node service without any IPv6/netlink requirements.
func NewVPNService(ctx context.Context, cfg VPNConfig) (*VPNService, error) {
	if cfg.DataDir == "" {
		if runtime.GOOS == "linux" {
			cfg.DataDir = "/var/lib/v6node-vpn"
		} else {
			cfg.DataDir = filepath.Join(".", ".v6node-vpn-data")
		}
	}
	if cfg.SingBoxBin == "" {
		cfg.SingBoxBin = "/usr/local/bin/sing-box"
	}
	if cfg.PortStart <= 0 {
		cfg.PortStart = 61000
	}
	if cfg.MaxProxies <= 0 {
		cfg.MaxProxies = 30
	}
	if cfg.ListenHost == "" {
		cfg.ListenHost = "0.0.0.0"
	}
	if cfg.IdleTimeoutSec <= 0 {
		cfg.IdleTimeoutSec = 300
	}
	if cfg.GraceDrainSec <= 0 {
		cfg.GraceDrainSec = 10
	}
	if cfg.MaxConnsGlobal <= 0 {
		cfg.MaxConnsGlobal = 5000
	}
	if cfg.MaxConnsPerPort <= 0 {
		cfg.MaxConnsPerPort = 500
	}
	if cfg.HealthInterval <= 0 {
		cfg.HealthInterval = 30 * time.Second
	}
	if cfg.IdleCheckInterval <= 0 {
		cfg.IdleCheckInterval = 15 * time.Second
	}
	if cfg.IdleMinuteUnit <= 0 {
		cfg.IdleMinuteUnit = time.Minute
	}
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = 20 * time.Second
	}
	if cfg.WARPRegInterval == 0 {
		cfg.WARPRegInterval = 800 * time.Millisecond
	}
	if cfg.MinBlueGreenMemMB <= 0 {
		cfg.MinBlueGreenMemMB = 96
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	wrappedLogger, logBuf := logbuf.WrapLogger(cfg.Logger, logbuf.DefaultCapacity)
	cfg.Logger = wrappedLogger
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create vpn data dir: %w", err)
	}

	// Check pinned sing-box 1.14.x binary if present; missing sing-box is non-fatal at boot so
	// pure-Go in-process Cloudflare WARP and MicroWARP Sidecar run cleanly with zero sing-box installed!
	sbVer := "mock-1.14.2"
	var sbErr error
	if cfg.ProcessRunner == nil && !cfg.SkipVersionCheck {
		v, err := vpnbackend.VerifySingBoxVersion(ctx, cfg.SingBoxBin)
		if err != nil {
			sbVer = "in-process-only"
			sbErr = err
			cfg.Logger.Warn("sing-box 1.14.x not found; running VPN node in WARP/MicroWARP-only mode (install sing-box 1.14.2 to enable other VPN providers)",
				"bin", cfg.SingBoxBin, "err", err)
		} else {
			sbVer = v
		}
	}

	repo, err := db.OpenNodeRepo(filepath.Join(cfg.DataDir, "node.db"))
	if err != nil {
		return nil, err
	}
	cipherBox, err := auth.LoadOrCreateMasterKey(filepath.Join(cfg.DataDir, "node-master.key"))
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("vpn node master key: %w", err)
	}
	repo.SetCipher(cipherBox)

	pub, priv, err := auth.LoadOrCreateEd25519Key(filepath.Join(cfg.DataDir, "identity.key"))
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("vpn identity key: %w", err)
	}

	if v, _ := repo.GetMeta(ctx, "port_start"); v == "" {
		if err := netmgr.ValidatePortRange(cfg.PortStart, cfg.MaxProxies); err != nil {
			_ = repo.Close()
			return nil, err
		}
		_ = repo.SetMeta(ctx, "port_start", strconv.Itoa(cfg.PortStart))
		_ = repo.SetMeta(ctx, "max_proxies", strconv.Itoa(cfg.MaxProxies))
	}
	if cfg.HubURL != "" {
		_ = repo.SetMeta(ctx, "hub_url", strings.TrimRight(cfg.HubURL, "/"))
	}

	ssrf := proxyengine.NewSSRFGuard(cfg.BlockPort25)
	// Engine created with dialer=nil => kill-switch guaranteed structurally (NEVER leaks VPS IP!)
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
	})

	runner := cfg.ProcessRunner
	if runner == nil {
		runner = vpnbackend.NewSingBoxRunner(cfg.SingBoxBin)
	}
	prober := cfg.Prober
	if prober == nil {
		prober = vpnbackend.NewProber(ssrf)
	}
	catalog := cfg.NordCatalog
	if catalog == nil {
		catalog = nordvpn.NewCatalog(filepath.Join(cfg.DataDir, "nordvpn-servers.json"), nil)
	}
	hmaCat := cfg.HMACatalog
	if hmaCat == nil {
		hmaCat = hma.NewCatalog(filepath.Join(cfg.DataDir, "hma-catalog.json"), nil)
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
	sq := cfg.StartQueue
	if sq == nil {
		sq = vpnbackend.NewStartQueue(3, 2*time.Second, 5*time.Second)
	}
	memFn := cfg.MemAvailFn
	if memFn == nil {
		memFn = vpnbackend.MemAvailableMB
	}

	lanV4 := detectLocalIPv4()
	pubV4 := cfg.IPv4Public
	if pubV4 == "" {
		pubV4, _ = repo.GetMeta(ctx, "ipv4_public")
	}
	if pubV4 == "" {
		pubV4 = lanV4
	}

	runCtx, runCancel := context.WithCancel(context.Background())

	s := &VPNService{
		cfg:            cfg,
		logger:         cfg.Logger,
		logBuf:         logBuf,
		repo:           repo,
		ssrf:           ssrf,
		engine:         eng,
		runner:         runner,
		prober:         prober,
		nordCatalog:      catalog,
		hmaCatalog:       hmaCat,
		expressCatalog:   expressCat,
		zoogCatalog:      zoogCat,
		surfsharkCatalog: surfCat,
		startQueue:     sq,
		singBoxVersion: sbVer,
		singBoxErr:     sbErr,
		memAvailFn:     memFn,
		pubKey:         pub,
		privKey:        priv,
		machineID:      tunnel.ReadMachineID(cfg.DataDir),
		bootID:         tunnel.ReadBootID(),
		startedAt:      time.Now(),
		ipv4LAN:        lanV4,
		ipv4Public:     pubV4,
		runtimes:       make(map[int]*vpnPortRuntime),
		drainingSlots:  make(map[string]*runningVPNSlot),
		warpHTTPClient: tunnel.NewTCP4HTTPClient(20*time.Second, false),
		ctx:            runCtx,
		cancel:         runCancel,
	}
	s.refreshSSRFLocalIPs()
	// Wire Wake-on-Demand hook: when a proxy client connects to a sleeping VPN port,
	// wake sing-box automatically and wait until verified online (zero VPS IP leak!).
	s.engine.SetUpstreamWaker(s.WakePortAndWait)
	return s, nil
}

func (s *VPNService) getSingBoxVersion() string {
	s.singBoxMu.Lock()
	defer s.singBoxMu.Unlock()
	return s.singBoxVersion
}

// ensureSingBoxReady verifies that pinned sing-box 1.14.x is available before starting
// any non-WARP/MicroWARP VPN provider. Re-checks lazily if sing-box was missing at boot.
func (s *VPNService) ensureSingBoxReady(ctx context.Context) error {
	if s.cfg.ProcessRunner != nil || s.cfg.SkipVersionCheck {
		return nil
	}
	s.singBoxMu.Lock()
	defer s.singBoxMu.Unlock()
	if s.singBoxErr == nil {
		return nil
	}
	v, err := vpnbackend.VerifySingBoxVersion(ctx, s.cfg.SingBoxBin)
	if err != nil {
		s.singBoxErr = err
		return fmt.Errorf("provider VPN này cần sing-box 1.14.x (chỉ Cloudflare WARP Native và MicroWARP chạy không cần sing-box): %w", err)
	}
	s.singBoxVersion = v
	s.singBoxErr = nil
	return nil
}

// Start restores persisted VPN proxies via StartQueue, starts scheduler, and connects to Hub if enrolled.
func (s *VPNService) Start(ctx context.Context) error {
	s.enforceProxyQuotas(ctx)
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return fmt.Errorf("load vpn proxies: %w", err)
	}
	overrides, err := s.repo.ListPortForwardOverrides(ctx)
	if err != nil {
		return fmt.Errorf("load port forward overrides: %w", err)
	}
	ovByPort := make(map[int]model.PortForwardOverride, len(overrides))
	for _, ov := range overrides {
		ovByPort[ov.Port] = ov
	}
	now := time.Now().UTC()
	outboxDirty := false
	for _, p := range proxies {
		if !p.Enabled {
			s.setRuntimeState(p.Port, model.VPNStateStopped, "", "", 0, "", nil)
			continue
		}
		if ov, hasOv := ovByPort[p.Port]; hasOv {
			if ov.ExpiresAt != nil && !now.Before(*ov.ExpiresAt) {
				// Forward TTL expired while daemon was stopped -> cleanly revert to original VPN!
				_ = s.repo.DeletePortForwardOverride(ctx, p.Port)
				if p.ForwardTarget != nil {
					p.ForwardTarget = nil
					p.EgressIP = ""
					_, _ = s.repo.UpsertProxy(ctx, p)
					outboxDirty = true
				}
			} else {
				if p.ForwardTarget == nil {
					p.ForwardTarget = ov.PublicInfo()
					_, _ = s.repo.UpsertProxy(ctx, p)
					outboxDirty = true
				}
				if err := s.launchForwardSupervisor(p, ov, nil, 0); err != nil {
					s.logger.Error("failed to restore forward override on boot", "port", p.Port, "err", err)
				}
				continue
			}
		} else if p.ForwardTarget != nil {
			// Clear stale forward metadata if local override row is missing
			p.ForwardTarget = nil
			_, _ = s.repo.UpsertProxy(ctx, p)
			outboxDirty = true
		}
		// Bind listener immediately with nil upstream (kill-switch refuses traffic until tunnel is verified)
		if err := s.engine.UpsertProxyWithUpstream(p, nil); err != nil {
			s.logger.Error("failed to bind vpn proxy listener on boot", "port", p.Port, "err", err)
			continue
		}
		s.launchPortSupervisor(p)
	}
	if outboxDirty {
		s.notifyHubOutbox()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.runVPNScheduler(s.ctx)
	}()

	if err := s.StartTunnelIfEnrolled(ctx); err != nil {
		s.logger.Warn("vpn hub tunnel start skipped", "err", err)
	}
	return nil
}

// Close terminates all sing-box child processes, listeners, Hub tunnel, and SQLite DB cleanly.
func (s *VPNService) Close() error {
	s.cancel()

	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	s.tunnelMu.Unlock()

	s.rtMu.Lock()
	var procs []vpnbackend.TunnelProcess
	for _, rt := range s.runtimes {
		if rt.cancel != nil {
			rt.cancel()
		}
		if rt.slot != nil && rt.slot.proc != nil {
			procs = append(procs, rt.slot.proc)
			rt.slot = nil
		}
	}
	for id, ds := range s.drainingSlots {
		if ds.proc != nil {
			procs = append(procs, ds.proc)
		}
		delete(s.drainingSlots, id)
	}
	s.rtMu.Unlock()

	for _, pr := range procs {
		_ = pr.Stop()
	}

	if s.engine != nil && s.repo != nil {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
		flushDirtyBandwidth(flushCtx, s.engine, s.repo, s.logger)
		flushCancel()
	}
	_ = s.engine.Close()
	s.wg.Wait()
	return s.repo.Close()
}

func (s *VPNService) Repo() *db.NodeRepo          { return s.repo }
func (s *VPNService) Engine() *proxyengine.Engine { return s.engine }
func (s *VPNService) LogBuffer() *logbuf.RingBuffer { return s.logBuf }
func (s *VPNService) PublicKeyB64() string {
	s.keyMu.RLock()
	pub := s.pubKey
	s.keyMu.RUnlock()
	return base64.StdEncoding.EncodeToString(pub)
}

func (s *VPNService) isEnrolled(ctx context.Context) bool {
	id, _ := s.repo.GetMeta(ctx, "node_id")
	return id != ""
}

func (s *VPNService) getQuota(ctx context.Context) (int, int) {
	psStr, _ := s.repo.GetMeta(ctx, "port_start")
	mpStr, _ := s.repo.GetMeta(ctx, "max_proxies")
	ps, _ := strconv.Atoi(psStr)
	mp, _ := strconv.Atoi(mpStr)
	if ps < 1024 {
		ps = s.cfg.PortStart
	}
	if mp < 1 {
		mp = s.cfg.MaxProxies
	}
	return ps, mp
}

func (s *VPNService) refreshSSRFLocalIPs() {
	var ips []netip.Addr
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if addr, ok := netip.AddrFromSlice(ipn.IP); ok {
						ips = append(ips, addr.Unmap())
					}
				}
			}
		}
	}
	s.ipv4Mu.RLock()
	pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if pub != "" {
		if a, err := netip.ParseAddr(pub); err == nil {
			ips = append(ips, a.Unmap())
		}
	}
	s.ssrf.SetLocalIPs(ips)
}

// isNodeOwnIP returns true if exitIP is invalid, private/loopback, or matches any local/public IP of this VPS (M7).
func (s *VPNService) isNodeOwnIP(exitIP string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(exitIP))
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	if s.ssrf != nil && s.ssrf.CheckAddr(addr, 443) != nil {
		return true
	}
	s.ipv4Mu.RLock()
	pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if pub != "" {
		if pubAddr, perr := netip.ParseAddr(pub); perr == nil && pubAddr.Unmap() == addr {
			return true
		}
	}
	return false
}

func (s *VPNService) notifyHubOutbox() {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli != nil {
		cli.NotifyOutboxReady()
	}
}

// StartTunnelIfEnrolled starts the outbound WSS+yamux tunnel to the Central Hub.
func (s *VPNService) StartTunnelIfEnrolled(ctx context.Context) error {
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if nodeID == "" || hubURL == "" {
		return nil
	}
	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	s.keyMu.RLock()
	pub := s.pubKey
	priv := s.privKey
	s.keyMu.RUnlock()

	tCtx, cancel := context.WithCancel(s.ctx)
	cli := tunnel.NewAgentClient(tunnel.AgentClientConfig{
		HubURL:             hubURL,
		NodeID:             nodeID,
		PubKey:             pub,
		PrivKey:            priv,
		MachineID:          s.machineID,
		BootID:             s.bootID,
		InsecureSkipVerify: s.cfg.InsecureSkipVerify,
		AllowInsecureHub:   s.cfg.AllowInsecureHub,
		StatusProvider: func(c context.Context) model.NodeStatus {
			return s.Status(c)
		},
		RPCHandler: s.HubRPCHandler(),
		OnConnected: func(c context.Context) {
			// Immediately push full VPN state snapshot to Hub after reconnect (C2/H5)
			time.Sleep(150 * time.Millisecond)
			s.pushVPNStats(c, true)
		},
		Logger: s.logger,
	})
	s.tunnelCli = cli
	s.tunnelCancel = cancel
	s.tunnelMu.Unlock()

	go cli.Run(tCtx)
	return nil
}

// Status returns the NodeStatus with node_kind="vpn", host_id, singbox_version, and mem_avail_mb.
func (s *VPNService) Status(ctx context.Context) model.NodeStatus {
	ps, mp := s.getQuota(ctx)
	rev, _ := s.repo.CurrentRev(ctx)
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	name, _ := s.repo.GetMeta(ctx, "name")
	proxies, _ := s.repo.ListProxies(ctx)

	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	ipv4LAN := s.ipv4LAN
	s.ipv4Mu.RUnlock()

	s.tunnelMu.RLock()
	hubConn := s.tunnelCli != nil && s.tunnelCli.IsConnected()
	s.tunnelMu.RUnlock()

	return model.NodeStatus{
		NodeID:          nodeID,
		NodeKind:        model.NodeKindVPN,
		HostID:          s.machineID,
		Name:            name,
		Driver:          "sing-box",
		SingBoxVersion:  s.getSingBoxVersion(),
		Iface:           "userspace",
		IPv4LAN:         ipv4LAN,
		IPv4Public:      ipv4Pub,
		PortStart:       ps,
		MaxProxies:      mp,
		MaxVPNPorts:     mp,
		MemAvailMB:      s.memAvailFn(),
		ActiveProxies:   s.engine.ActivePorts(),
		TotalProxies:    len(proxies),
		DBEpoch:         s.repo.DBEpoch(),
		Rev:             rev,
		MachineID:       s.machineID,
		BootID:          s.bootID,
		Version:         Version,
		UptimeSec:       int64(time.Since(s.startedAt).Seconds()),
		HubConnected:    hubConn,
		Enrolled:        nodeID != "",
		BlockPort25:     s.cfg.BlockPort25,
		ClientAllowlist: s.cfg.ClientAllowlist,
		IdleTimeoutSec:  s.cfg.IdleTimeoutSec,
		MaxConnsGlobal:  s.cfg.MaxConnsGlobal,
		MaxConnsPerPort: s.cfg.MaxConnsPerPort,
		ZeroCopy:        s.cfg.ZeroCopy,
		ActiveConns:     s.engine.GlobalActiveConns(),
	}
}

// UpdateQuota updates max_proxies (port_start remains locked from Hub).
func (s *VPNService) UpdateQuota(ctx context.Context, portStart, maxProxies int, fromHub, forceLocal bool) error {
	if err := netmgr.ValidatePortRange(portStart, maxProxies); err != nil {
		return err
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if s.isEnrolled(ctx) && !fromHub && !forceLocal {
		return errors.New("node is enrolled with Central Hub; change quota from Hub or pass --force-local")
	}
	curStart, _ := s.getQuota(ctx)
	if fromHub && portStart != curStart {
		return fmt.Errorf("port_start cố định (%d) theo cấu hình lúc cài VPS — không thể đổi từ xa qua Hub", curStart)
	}
	existing, err := s.repo.ListProxies(ctx)
	if err != nil {
		return err
	}
	if maxProxies < len(existing) {
		return fmt.Errorf("max_proxies (%d) không thể nhỏ hơn số proxy hiện có (%d)", maxProxies, len(existing))
	}
	portEnd := portStart + maxProxies - 1
	for _, p := range existing {
		if p.Port < portStart || p.Port > portEnd {
			return fmt.Errorf("dải port mới %d-%d không bao phủ proxy đang chạy trên port %d", portStart, portEnd, p.Port)
		}
	}
	if err := s.repo.SetMeta(ctx, "port_start", strconv.Itoa(portStart)); err != nil {
		return err
	}
	if err := s.repo.SetMeta(ctx, "max_proxies", strconv.Itoa(maxProxies)); err != nil {
		return err
	}
	if !fromHub && forceLocal {
		_ = s.repo.RecordAudit(ctx, "cli-local", "quota.override", fmt.Sprintf("port_start=%d max_proxies=%d", portStart, maxProxies))
	}
	return nil
}

// SyncHubLeases applies a lease snapshot pushed from the Central Hub and enforces revoked/shrunk budgets (C2/C3).
func (s *VPNService) SyncHubLeases(ctx context.Context, leases []model.VPNAccountLease) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if err := s.repo.SyncHubVPNLeases(ctx, leases); err != nil {
		return err
	}

	allLeases, err := s.repo.ListVPNLeases(ctx)
	if err != nil {
		return err
	}
	leaseByID := make(map[string]model.VPNAccountLease, len(allLeases))
	for _, l := range allLeases {
		leaseByID[l.ID] = l
	}

	// Enforce seat budgets and revoked leases across running VPN proxies
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return err
	}
	usedPerLease := make(map[string]int)
	for _, p := range proxies {
		if !p.Enabled || p.Backend != model.BackendVPN || p.ForwardTarget != nil {
			continue
		}
		l, ok := leaseByID[p.VPNLeaseID]
		if !ok {
			s.stopPortRuntime(p.Port, true, model.VPNStateFailed, "lease đã bị thu hồi từ Hub")
			_ = s.engine.UpsertProxyWithUpstream(p, nil)
			continue
		}
		usedPerLease[l.ID]++
		if usedPerLease[l.ID] > l.SeatBudget {
			s.stopPortRuntime(p.Port, true, model.VPNStateFailed, fmt.Sprintf("vượt giới hạn seat_budget (%d) của lease", l.SeatBudget))
			_ = s.engine.UpsertProxyWithUpstream(p, nil)
			continue
		}
		// If a previously failed/stopped port now has a valid lease (e.g. after restore), bring it up!
		s.rtMu.Lock()
		rt := s.runtimes[p.Port]
		needsStart := rt == nil || (rt.slot == nil && (rt.state == model.VPNStateFailed || rt.state == model.VPNStateStopped))
		s.rtMu.Unlock()
		if needsStart {
			_ = s.engine.UpsertProxyWithUpstream(p, nil)
			s.launchPortSupervisor(p)
		}
	}
	go s.pushVPNStats(context.Background(), true)
	return nil
}

// ListLocationsForLease returns available locations for a given lease (or all leases if leaseID == "").
func (s *VPNService) ListLocationsForLease(ctx context.Context, leaseID string) ([]model.VPNLocation, error) {
	var leases []model.VPNAccountLease
	if leaseID != "" {
		l, err := s.repo.GetVPNLease(ctx, leaseID)
		if err != nil {
			return nil, err
		}
		if l == nil {
			return nil, fmt.Errorf("vpn lease %q không tồn tại trên node", leaseID)
		}
		leases = []model.VPNAccountLease{*l}
	} else {
		var err error
		leases, err = s.repo.ListVPNLeases(ctx)
		if err != nil {
			return nil, err
		}
	}

	var out []model.VPNLocation
	for _, l := range leases {
		switch l.Provider {
		case model.VPNProviderFile:
			sec, err := fileprovider.DecodeFileSecret(l.DerivedSecretJSON)
			if err != nil {
				continue
			}
			out = append(out, sec.Location(l.AccountID, fallback(l.AccountName, l.AccountID)))
		case model.VPNProviderNordVPN:
			locs, err := s.nordCatalog.ModelLocations(ctx)
			if err != nil {
				return nil, err
			}
			for _, loc := range locs {
				var partServers []string
				for _, ip := range loc.Servers {
					if vpnbackend.ServerPartitionMatch(ip, l.PartitionIndex, l.PartitionTotal) {
						partServers = append(partServers, ip)
					}
				}
				if len(partServers) == 0 {
					partServers = loc.Servers
				}
				loc.Servers = partServers
				loc.ServerCount = len(partServers)
				out = append(out, loc)
			}
		case model.VPNProviderHMA:
			sec, err := hma.DecodeHMASecret(l.DerivedSecretJSON)
			if err != nil {
				continue
			}
			locs, err := s.hmaCatalog.ModelLocations(ctx, sec.TenantID)
			if err != nil {
				return nil, err
			}
			out = append(out, locs...)
		case model.VPNProviderExpressVPN:
			out = append(out, s.expressCatalog.ModelLocations()...)
		case model.VPNProviderZoogVPN:
			out = append(out, s.zoogCatalog.ModelLocations()...)
		case model.VPNProviderSurfshark:
			locs, err := s.surfsharkCatalog.ModelLocations(ctx)
			if err != nil {
				return nil, err
			}
			out = append(out, locs...)
		case model.VPNProviderWARP:
			sec, err := warp.DecodeWARPSecret(l.DerivedSecretJSON)
			if err != nil {
				continue
			}
			out = append(out, sec.Location(l.AccountID, fallback(l.AccountName, l.AccountID)))
		case model.VPNProviderMicroWARP:
			sec, err := microwarp.DecodeMicroWARPSecret(l.DerivedSecretJSON)
			if err != nil {
				continue
			}
			out = append(out, sec.Location(l.AccountID, fallback(l.AccountName, l.AccountID)))
		}
	}
	return out, nil
}

// CreateVPNProxies validates quota + lease seat_budget + server availability, persists ports,
// and starts queued bring-up immediately. When AutoWARP is requested (or LeaseID=="auto-warp"),
// each port receives its own independent node-owned local WARP lease ("auto-warp:<port>")
// whose Cloudflare WARP Free credentials are auto-registered lazily & encrypted in node.db.
func (s *VPNService) CreateVPNProxies(ctx context.Context, req model.CreateVPNProxyRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	isAutoWARP := req.AutoWARP || strings.EqualFold(strings.TrimSpace(req.LeaseID), model.AutoWARPLeaseSentinel)
	isLocalMicroWARP := req.LocalMicroWARP || strings.EqualFold(strings.TrimSpace(req.LeaseID), model.LocalMicroWARPLeaseSentinel)
	if isAutoWARP && isLocalMicroWARP {
		return nil, errors.New("không thể bật đồng thời auto_warp và local_microwarp")
	}
	var quotaTemplate model.Proxy
	if err := applyProxyQuotaCreate(&quotaTemplate, req.ExpiresAt, req.BandwidthLimitBytes, req.SpeedLimitKbps, req.IPWhitelist, req.AuthMode); err != nil {
		return nil, err
	}
	isLocalManaged := isAutoWARP || isLocalMicroWARP

	var (
		lease          *model.VPNAccountLease
		autoWARPEp     string
		localMWSec     *microwarp.MicroWARPSecret
		localMWSecJSON string
		err            error
	)
	if isAutoWARP {
		rawEp := strings.TrimSpace(req.WARPEndpoint)
		if rawEp == "" {
			rawEp = strings.TrimSpace(req.ServerIP)
		}
		if rawEp != "" {
			autoWARPEp, err = warp.NormalizeEndpoint(rawEp)
			if err != nil {
				return nil, err
			}
			// Guard against private/loopback SSRF in custom endpoint
			if h, _, serr := net.SplitHostPort(autoWARPEp); serr == nil {
				if ip, perr := netip.ParseAddr(h); perr == nil && s.ssrf != nil {
					if cerr := s.ssrf.CheckAddr(ip.Unmap(), 2408); cerr != nil {
						return nil, fmt.Errorf("warp_endpoint %q bị chặn bởi chính sách SSRF: %w", autoWARPEp, cerr)
					}
				}
			}
		}
	} else if isLocalMicroWARP {
		socksAddr := strings.TrimSpace(req.MicroWARPSocksAddr)
		if socksAddr == "" {
			socksAddr = strings.TrimSpace(req.ServerIP)
		}
		mwProto := strings.TrimSpace(req.MicroWARPProtocol)
		if mwProto == "" {
			mwProto = "masque"
		}
		localMWSec, err = microwarp.Validate(socksAddr, req.MicroWARPUsername, req.MicroWARPPassword, mwProto, "CF", "MicroWARP Sidecar")
		if err != nil {
			return nil, err
		}
		b, merr := json.Marshal(localMWSec)
		if merr != nil {
			return nil, merr
		}
		localMWSecJSON = string(b)
	} else {
		if req.LeaseID == "" {
			return nil, errors.New("lease_id là bắt buộc (hoặc chọn auto_warp / local_microwarp)")
		}
		lease, err = s.repo.GetVPNLease(ctx, req.LeaseID)
		if err != nil {
			return nil, err
		}
		if lease == nil {
			return nil, fmt.Errorf("không tìm thấy VPN lease %q trên node", req.LeaseID)
		}
	}

	count := req.Count
	if count <= 0 {
		count = 1
	}
	if req.Port > 0 && count > 1 {
		return nil, errors.New("không thể chỉ định port cố định khi count > 1")
	}

	proto, err := normalizeProtocol(req.Protocol)
	if err != nil {
		return nil, err
	}

	portStart, maxProxies := s.getQuota(ctx)
	portEnd := portStart + maxProxies - 1
	existing, err := s.repo.ListProxies(ctx)
	if err != nil {
		return nil, err
	}
	if len(existing)+count > maxProxies {
		return nil, fmt.Errorf("vượt quá quota node: đang có %d, yêu cầu thêm %d, tối đa %d", len(existing), count, maxProxies)
	}

	// Track occupied ports & enforce per-lease seat_budget (C3) for Hub/account leases
	usedSeats := 0
	usedPorts := make(map[int]struct{}, len(existing))
	usedServers := make(map[string]bool)
	for _, p := range existing {
		usedPorts[p.Port] = struct{}{}
		if !isLocalManaged && lease != nil {
			if p.Enabled && p.ForwardTarget == nil && p.VPNLeaseID == lease.ID {
				usedSeats++
			}
			if p.Enabled && p.ForwardTarget == nil && p.VPNLeaseID == lease.ID && p.VPNServerIP != "" {
				usedServers[p.VPNServerIP] = true
			}
		} else if isAutoWARP && p.Enabled && p.ForwardTarget == nil && p.VPNProvider == model.VPNProviderWARP && p.VPNServerIP != "" {
			usedServers[p.VPNServerIP] = true
		}
	}
	if !isLocalManaged && lease != nil && lease.Provider != model.VPNProviderWARP && lease.Provider != model.VPNProviderMicroWARP {
		if err := s.ensureSingBoxReady(ctx); err != nil {
			return nil, err
		}
	}
	if !isLocalManaged && usedSeats+count > lease.SeatBudget {
		return nil, fmt.Errorf("vượt quá seat_budget của lease (%d/%d slot đang dùng, yêu cầu thêm %d)", usedSeats, lease.SeatBudget, count)
	}

	// Resolve location default for single-pool providers (file, warp, microwarp)
	locKey := strings.TrimSpace(req.LocationKey)
	if !isLocalManaged {
		if locKey == "" {
			switch lease.Provider {
			case model.VPNProviderFile:
				locKey = fmt.Sprintf("file:%s", lease.AccountID)
			case model.VPNProviderWARP:
				locKey = fmt.Sprintf("warp:%s", lease.AccountID)
			case model.VPNProviderMicroWARP:
				locKey = fmt.Sprintf("microwarp:%s", lease.AccountID)
			}
		}
		if locKey == "" {
			return nil, errors.New("location_key là bắt buộc")
		}
	}

	// Allocate free ports
	var ports []int
	if req.Port > 0 {
		if req.Port < portStart || req.Port > portEnd {
			return nil, fmt.Errorf("port %d nằm ngoài quota %d-%d", req.Port, portStart, portEnd)
		}
		if _, ok := usedPorts[req.Port]; ok {
			return nil, fmt.Errorf("port %d đã tồn tại", req.Port)
		}
		ports = []int{req.Port}
	} else {
		for p := portStart; p <= portEnd && len(ports) < count; p++ {
			if _, ok := usedPorts[p]; !ok {
				ports = append(ports, p)
			}
		}
		if len(ports) < count {
			return nil, fmt.Errorf("không đủ port trống trong dải %d-%d", portStart, portEnd)
		}
	}

	// Resolve rotation & idle policies (nil -> -1 inherit Node defaults)
	rotScope := ""
	if strings.TrimSpace(req.VPNRotateScope) != "" {
		var serr error
		rotScope, serr = normalizeVPNRotateScope(req.VPNRotateScope)
		if serr != nil {
			return nil, serr
		}
	}
	rotPool := sanitizeLocationPool(req.VPNRotatePool)
	if rotScope == model.VPNRotatePool && len(rotPool) == 0 && locKey != "" {
		rotPool = []string{locKey}
	}
	autoRot := -1
	if req.AutoRotateMin != nil {
		if *req.AutoRotateMin < -1 {
			return nil, errors.New("auto_rotate_min không hợp lệ")
		}
		autoRot = *req.AutoRotateMin
	}
	idleDisc := -1
	if req.IdleDisconnectMin != nil {
		if *req.IdleDisconnectMin < -1 {
			return nil, errors.New("idle_disconnect_min không hợp lệ")
		}
		idleDisc = *req.IdleDisconnectMin
	}

	// Pre-select disjoint servers so each port gets a distinct server IP (H1)
	now := time.Now().UTC()
	created := make([]model.Proxy, 0, len(ports))
	createdLocalLeases := make([]string, 0, len(ports))
	cleanupCreated := func() {
		for _, prev := range created {
			s.engine.RemoveProxy(prev.Port, true)
		}
		for _, lid := range createdLocalLeases {
			_ = s.repo.DeleteLocalVPNLease(ctx, lid)
		}
	}

	for i, port := range ports {
		var (
			portLeaseID  string
			portProvider string
			portLocKey   string
			srvIP        string
		)
		if isAutoWARP {
			portLeaseID = fmt.Sprintf("%s%d", model.AutoWARPLeasePrefix, port)
			portProvider = model.VPNProviderWARP
			portLocKey = fmt.Sprintf("warp:%s", portLeaseID)
			meta := map[string]string{"mode": "auto-warp"}
			if autoWARPEp != "" {
				meta["custom_endpoint"] = autoWARPEp
			}
			localLease := model.VPNAccountLease{
				ID:             portLeaseID,
				AccountID:      portLeaseID,
				AccountName:    fmt.Sprintf("WARP Auto :%d", port),
				Provider:       model.VPNProviderWARP,
				SeatBudget:     2, // 1 active + 1 spare slot for zero-downtime Blue/Green rotation
				PartitionIndex: 0,
				PartitionTotal: 1,
				Owner:          "node",
				Meta:           meta,
			}
			if uerr := s.repo.UpsertLocalVPNLease(ctx, localLease); uerr != nil {
				cleanupCreated()
				return nil, fmt.Errorf("tạo auto-warp lease cho port %d thất bại: %w", port, uerr)
			}
			createdLocalLeases = append(createdLocalLeases, portLeaseID)
			if autoWARPEp != "" {
				srvIP = autoWARPEp
			} else {
				picked, pickErr := s.pickServerForLease(ctx, localLease, portLocKey, usedServers)
				if pickErr != nil {
					srvIP = warp.DefaultAnycastEndpoints[i%len(warp.DefaultAnycastEndpoints)]
				} else {
					srvIP = picked
				}
			}
		} else if isLocalMicroWARP {
			portLeaseID = fmt.Sprintf("%s%d", model.LocalMicroWARPLeasePrefix, port)
			portProvider = model.VPNProviderMicroWARP
			portLocKey = fmt.Sprintf("microwarp:%s", portLeaseID)
			srvIP = localMWSec.SocksAddr
			localLease := model.VPNAccountLease{
				ID:                portLeaseID,
				AccountID:         portLeaseID,
				AccountName:       fmt.Sprintf("MicroWARP %s", localMWSec.SocksAddr),
				Provider:          model.VPNProviderMicroWARP,
				SeatBudget:        2,
				PartitionIndex:    0,
				PartitionTotal:    1,
				Owner:             "node",
				Meta:              map[string]string{"mode": "local-microwarp", "protocol": localMWSec.Protocol, "socks_addr": localMWSec.SocksAddr},
				DerivedSecretJSON: localMWSecJSON,
			}
			if uerr := s.repo.UpsertLocalVPNLease(ctx, localLease); uerr != nil {
				cleanupCreated()
				return nil, fmt.Errorf("tạo local-microwarp lease cho port %d thất bại: %w", port, uerr)
			}
			createdLocalLeases = append(createdLocalLeases, portLeaseID)
		} else {
			portLeaseID = lease.ID
			portProvider = lease.Provider
			portLocKey = locKey
			if i == 0 && req.ServerIP != "" {
				candidate := strings.TrimSpace(req.ServerIP)
				if err := s.validateServerIPForLease(ctx, *lease, locKey, candidate); err != nil {
					cleanupCreated()
					return nil, err
				}
				srvIP = candidate
			} else {
				picked, pickErr := s.pickServerForLease(ctx, *lease, locKey, usedServers)
				if pickErr != nil {
					cleanupCreated()
					return nil, pickErr
				}
				srvIP = picked
			}
		}
		usedServers[srvIP] = true

		user := strings.TrimSpace(req.Username)
		pass := req.Password
		if user != "" {
			if verr := auth.ValidateProxyUsername(user); verr != nil {
				cleanupCreated()
				return nil, verr
			}
		}
		if pass != "" {
			if verr := auth.ValidateProxyPassword(pass); verr != nil {
				cleanupCreated()
				return nil, verr
			}
		}
		if user == "" {
			user = fmt.Sprintf("vpn%d", port)
		} else if count > 1 {
			user = fmt.Sprintf("%s%d", user, port)
		}
		if pass == "" {
			randPass, rerr := auth.RandomStrongPassword(12)
			if rerr != nil {
				cleanupCreated()
				return nil, fmt.Errorf("không thể sinh password ngẫu nhiên: %w", rerr)
			}
			pass = randPass
		}

		p := model.Proxy{
			ID:                  uuid.NewString(),
			Port:                port,
			Backend:             model.BackendVPN,
			Protocol:            proto,
			Username:            user,
			Password:            pass,
			EgressIP:            "", // Populated when tunnel finishes verifying exit IP
			EgressFamily:        model.FamilyIPv4,
			IPv4Fallback:        false,
			Enabled:             true,
			AutoRotateMin:       autoRot,
			IdleDisconnectMin:   idleDisc,
			Generation:          1,
			Note:                req.Note,
			VPNLeaseID:          portLeaseID,
			VPNProvider:         portProvider,
			VPNLocation:         portLocKey,
			VPNServerIP:         srvIP,
			VPNRotateScope:      rotScope,
			VPNRotatePool:       rotPool,
			ExpiresAt:           quotaTemplate.ExpiresAt,
			BandwidthLimitBytes: quotaTemplate.BandwidthLimitBytes,
			SpeedLimitKbps:      quotaTemplate.SpeedLimitKbps,
			IPWhitelist:         append([]string(nil), quotaTemplate.IPWhitelist...),
			AuthMode:            quotaTemplate.AuthMode,
			CreatedAt:           now,
			UpdatedAt:           now,
		}
		// Bind listener with nil upstream (kill-switch active until verified)
		if err := s.engine.UpsertProxyWithUpstream(p, nil); err != nil {
			cleanupCreated()
			return nil, fmt.Errorf("bind port %d failed: %w", port, err)
		}
		created = append(created, p)
	}

	rev, err := s.repo.UpsertProxiesBatch(ctx, created)
	if err != nil {
		cleanupCreated()
		return nil, err
	}

	for _, p := range created {
		s.launchPortSupervisor(p)
	}
	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)

	resp := &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
	}
	if len(created) == 1 {
		cp := created[0]
		resp.Proxy = &cp
	} else {
		ptrs := make([]*model.Proxy, len(created))
		for i := range created {
			cp := created[i]
			ptrs[i] = &cp
		}
		resp.Proxies = ptrs
	}
	return resp, nil
}

// EditProxy updates mutable settings (protocol, credentials, enabled, auto_rotate_min, note,
// vpn_location for live Geo switching, and vpn_rotate_scope/vpn_rotate_pool).
func (s *VPNService) EditProxy(ctx context.Context, port int, req model.EditProxyRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proxy on port %d not found", port)
	}
	wasEnabled := p.Enabled
	locationChanged := false

	if req.Protocol != nil {
		proto, err := normalizeProtocol(*req.Protocol)
		if err != nil {
			return nil, err
		}
		p.Protocol = proto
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
		if *req.AutoRotateMin < -1 {
			return nil, errors.New("auto_rotate_min không hợp lệ (dùng -1 cho mặc định node, 0 để tắt, >0 là số phút)")
		}
		p.AutoRotateMin = *req.AutoRotateMin
	}
	if req.IdleDisconnectMin != nil {
		if *req.IdleDisconnectMin < -1 {
			return nil, errors.New("idle_disconnect_min không hợp lệ (dùng -1 cho mặc định node, 0 để luôn giữ kết nối, >0 là số phút)")
		}
		p.IdleDisconnectMin = *req.IdleDisconnectMin
	}
	if req.Note != nil {
		p.Note = *req.Note
	}
	if req.VPNRotateScope != nil {
		if strings.TrimSpace(*req.VPNRotateScope) == "" {
			p.VPNRotateScope = "" // inherit node default
		} else {
			scope, err := normalizeVPNRotateScope(*req.VPNRotateScope)
			if err != nil {
				return nil, err
			}
			p.VPNRotateScope = scope
		}
	}
	if req.VPNRotatePool != nil {
		p.VPNRotatePool = sanitizeLocationPool(req.VPNRotatePool)
	}
	if p.VPNRotateScope == model.VPNRotatePool && len(p.VPNRotatePool) == 0 {
		return nil, errors.New("chiến lược xoay theo danh sách (pool) cần ít nhất 1 vị trí Geo")
	}
	if req.VPNLocation != nil {
		newLoc := strings.TrimSpace(*req.VPNLocation)
		if newLoc != "" && newLoc != p.VPNLocation {
			if p.VPNProvider == model.VPNProviderFile || p.VPNProvider == model.VPNProviderWARP || p.VPNProvider == model.VPNProviderMicroWARP {
				return nil, fmt.Errorf("provider %s chỉ có 1 vị trí cố định", p.VPNProvider)
			}
			locs, lerr := s.ListLocationsForLease(ctx, p.VPNLeaseID)
			if lerr != nil {
				return nil, lerr
			}
			valid := false
			for _, l := range locs {
				if l.Key == newLoc {
					valid = true
					break
				}
			}
			if !valid {
				return nil, fmt.Errorf("vị trí Geo %q không tồn tại trên lease VPN của port %d", newLoc, port)
			}
			p.VPNLocation = newLoc
			p.VPNServerIP = ""
			locationChanged = true
		}
	}
	bwReset, _, err := applyProxyQuotaEdit(p, req, s.engine.PortTotalUsedBytes(port))
	if err != nil {
		return nil, err
	}

	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}

	if !p.Enabled {
		s.stopPortRuntime(p.Port, true, model.VPNStateStopped, p.DisableReason)
		s.engine.RemoveProxy(p.Port, false)
	} else if !wasEnabled {
		if p.ForwardTarget != nil {
			if ov, oerr := s.repo.GetPortForwardOverride(ctx, p.Port); oerr == nil && ov != nil {
				if err := s.launchForwardSupervisor(*p, *ov, nil, 0); err != nil {
					return nil, err
				}
			} else {
				p.ForwardTarget = nil
				rev, _ = s.repo.UpsertProxy(ctx, *p)
				if err := s.engine.UpsertProxyWithUpstream(*p, nil); err != nil {
					return nil, err
				}
				s.launchPortSupervisor(*p)
			}
		} else {
			if err := s.engine.UpsertProxyWithUpstream(*p, nil); err != nil {
				return nil, err
			}
			s.launchPortSupervisor(*p)
		}
		if bwReset {
			s.engine.ResetPortBandwidth(p.Port, 0)
		}
	} else {
		// Keep existing live upstream intact while updating auth/protocol in O(1)
		s.rtMu.Lock()
		var up *proxyengine.UpstreamTarget
		hasLiveSlot := false
		if rt := s.runtimes[p.Port]; rt != nil && rt.slot != nil {
			up = rt.slot.upstream
			hasLiveSlot = true
		}
		s.rtMu.Unlock()
		if err := s.engine.UpsertProxyWithUpstream(*p, up); err != nil {
			return nil, err
		}
		if bwReset {
			s.engine.ResetPortBandwidth(p.Port, 0)
		}
		if locationChanged && p.ForwardTarget == nil {
			if hasLiveSlot {
				// Switch Geo asynchronously (Blue/Green if spare seat & RAM allow, else Stop-then-Start)
				s.wg.Add(1)
				go func(targetPort int) {
					defer s.wg.Done()
					s.rotateOnePort(s.ctx, targetPort, p.ID, false, "geo-change")
				}(p.Port)
			} else {
				// Not yet online -> restart supervisor immediately on the newly selected Geo
				s.launchPortSupervisor(*p)
			}
		}
	}

	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   p,
	}, nil
}

// BulkUpdateProxyQuota updates expiry, bandwidth quota, speed limit, and/or IP whitelist across multiple VPN ports.
func (s *VPNService) BulkUpdateProxyQuota(ctx context.Context, req model.BulkProxyQuotaRequest) (*model.MutationResponse, error) {
	if len(req.Ports) == 0 {
		return nil, errors.New("ports must not be empty")
	}
	editReq := bulkQuotaToEditReq(req)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	type item struct {
		proxy      model.Proxy
		wasEnabled bool
		bwReset    bool
	}
	var items []item
	for _, port := range req.Ports {
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		wasEnabled := p.Enabled
		bwReset, _, err := applyProxyQuotaEdit(p, editReq, s.engine.PortTotalUsedBytes(port))
		if err != nil {
			return nil, fmt.Errorf("port %d: %w", port, err)
		}
		items = append(items, item{proxy: *p, wasEnabled: wasEnabled, bwReset: bwReset})
	}
	if len(items) == 0 {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.MutationResponse{Rev: curRev, DBEpoch: s.repo.DBEpoch()}, nil
	}

	updated := make([]model.Proxy, len(items))
	for i, it := range items {
		updated[i] = it.proxy
	}
	rev, err := s.repo.UpsertProxiesBatch(ctx, updated)
	if err != nil {
		return nil, err
	}

	for _, it := range items {
		p := it.proxy
		if !p.Enabled {
			s.stopPortRuntime(p.Port, true, model.VPNStateStopped, p.DisableReason)
			s.engine.RemoveProxy(p.Port, false)
			continue
		}
		if !it.wasEnabled {
			if p.ForwardTarget != nil {
				if ov, oerr := s.repo.GetPortForwardOverride(ctx, p.Port); oerr == nil && ov != nil {
					_ = s.launchForwardSupervisor(p, *ov, nil, 0)
				} else {
					_ = s.engine.UpsertProxyWithUpstream(p, nil)
					s.launchPortSupervisor(p)
				}
			} else {
				_ = s.engine.UpsertProxyWithUpstream(p, nil)
				s.launchPortSupervisor(p)
			}
		} else {
			s.rtMu.Lock()
			var up *proxyengine.UpstreamTarget
			if rt := s.runtimes[p.Port]; rt != nil && rt.slot != nil {
				up = rt.slot.upstream
			}
			s.rtMu.Unlock()
			_ = s.engine.UpsertProxyWithUpstream(p, up)
		}
		if it.bwReset {
			s.engine.ResetPortBandwidth(p.Port, 0)
		}
	}

	s.notifyHubOutbox()
	go s.pushVPNStats(context.Background(), true)
	ptrs := make([]*model.Proxy, len(updated))
	for i := range updated {
		cp := updated[i]
		ptrs[i] = &cp
	}
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxies: ptrs,
	}, nil
}

// enforceProxyQuotas persists dirty per-port bandwidth counters and auto-disables expired or over-quota VPN ports,
// freeing sing-box/WARP processes and VPN seats immediately.
func (s *VPNService) enforceProxyQuotas(ctx context.Context) {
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
		s.stopPortRuntime(p.Port, true, model.VPNStateStopped, reason)
		s.engine.RemoveProxy(p.Port, true)
		disabled = append(disabled, *p)
		s.logger.Warn("vpn proxy auto-disabled by policy", "port", p.Port, "reason", reason, "used_bytes", usedBytes, "limit_bytes", p.BandwidthLimitBytes)
	}
	if len(disabled) > 0 {
		if _, err := s.repo.UpsertProxiesBatch(ctx, disabled); err != nil {
			s.logger.Error("persist auto-disabled vpn proxies failed", "err", err)
		}
	}
	s.applyMu.Unlock()

	if len(disabled) > 0 {
		s.notifyHubOutbox()
		go s.pushVPNStats(context.Background(), true)
	}
}

// DeleteProxies stops sing-box/WARP runtimes concurrently (bounded 8 workers), removes listeners,
// and deletes DB rows cleanly in a single atomic SQLite batch TX + single outbox event.
func (s *VPNService) DeleteProxies(ctx context.Context, ports []int, force bool) (*model.MutationResponse, error) {
	return s.deleteProxies(ctx, ports, force, nil)
}

func (s *VPNService) deleteProxies(ctx context.Context, ports []int, force bool, expected map[int]string) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	var (
		targets      []model.Proxy
		targetPorts  []int
		localLeases  []string
	)
	for _, port := range ports {
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil || p == nil || (expected[port] != "" && expected[port] != p.ID) {
			continue
		}
		targets = append(targets, *p)
		targetPorts = append(targetPorts, port)
		if strings.HasPrefix(p.VPNLeaseID, model.AutoWARPLeasePrefix) || strings.HasPrefix(p.VPNLeaseID, model.LocalMicroWARPLeasePrefix) {
			localLeases = append(localLeases, p.VPNLeaseID)
		}
	}
	if len(targets) == 0 {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.MutationResponse{Rev: curRev, DBEpoch: s.repo.DBEpoch()}, nil
	}

	// Stop runtimes concurrently with bounded concurrency (max 8 workers) so deleting 50+ sing-box ports stays fast!
	sem := make(chan struct{}, 8)
	var stopWG sync.WaitGroup
	for _, p := range targets {
		port := p.Port
		sem <- struct{}{}
		stopWG.Add(1)
		go func() {
			defer func() {
				<-sem
				stopWG.Done()
			}()
			s.stopPortRuntime(port, true, model.VPNStateStopped, "")
			s.engine.RemoveProxy(port, force)
		}()
	}
	stopWG.Wait()

	rev, deleted, err := s.repo.DeleteProxiesBatch(ctx, targetPorts)
	if err != nil {
		return nil, err
	}
	for _, lid := range localLeases {
		_ = s.repo.DeleteLocalVPNLease(ctx, lid)
	}
	s.rtMu.Lock()
	for _, port := range deleted {
		delete(s.runtimes, port)
	}
	s.rtMu.Unlock()

	if len(deleted) > 0 {
		s.notifyHubOutbox()
		go s.pushVPNStats(context.Background(), true)
	}
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Deleted: deleted,
	}, nil
}

// RotateVPNProxiesAsync schedules asynchronous VPN rotation and returns immediately (HTTP 202 — H3).
func (s *VPNService) RotateVPNProxiesAsync(ctx context.Context, req model.RotateRequest) (*model.AsyncRotateResponse, error) {
	var targets []model.Proxy
	if req.All {
		all, err := s.repo.ListProxies(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range all {
			if p.Enabled && p.Backend == model.BackendVPN && p.ForwardTarget == nil {
				targets = append(targets, p)
			}
		}
	} else {
		for _, port := range req.Ports {
			p, err := s.repo.GetProxy(ctx, port)
			if err != nil {
				return nil, err
			}
			if p != nil && p.Enabled && (req.ProxyIDs[port] == "" || p.ID == req.ProxyIDs[port]) {
				if p.ForwardTarget != nil {
					return nil, fmt.Errorf("port %d đang bật Forward tạm thời sang %s — hãy gỡ Forward trước khi xoay IP VPN", p.Port, fallback(p.ForwardTarget.Label, p.ForwardTarget.Addr))
				}
				targets = append(targets, *p)
			}
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("không tìm thấy VPN proxy hợp lệ để xoay")
	}

	reason := req.Reason
	if reason == "" {
		reason = "manual"
	}
	jobID := "rot-" + uuid.NewString()[:8]
	targetPorts := make([]int, 0, len(targets))
	for _, p := range targets {
		targetPorts = append(targetPorts, p.Port)
		cp := p
		s.wg.Add(1)
		go func(proxy model.Proxy) {
			defer s.wg.Done()
			s.rotateOnePort(s.ctx, proxy.Port, proxy.ID, req.Force, reason)
		}(cp)
	}

	return &model.AsyncRotateResponse{
		Accepted: true,
		Status:   "rotating",
		JobID:    jobID,
		Ports:    targetPorts,
		Message:  fmt.Sprintf("Đã nhận lệnh xoay %d cổng VPN (chạy nền, tự động cập nhật trạng thái)", len(targetPorts)),
	}, nil
}

// CheckProxy probes the port's live sing-box upstream via ChainDialer (ATYP=0x03).
func (s *VPNService) CheckProxy(ctx context.Context, port int, echoURL string) (*model.ProxyCheckResult, error) {
	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("port %d not found", port)
	}

	s.rtMu.Lock()
	var up *proxyengine.UpstreamTarget
	var state, lastErr string
	if rt := s.runtimes[port]; rt != nil {
		state = rt.state
		lastErr = rt.lastError
		if rt.slot != nil {
			up = rt.slot.upstream
		}
	}
	s.rtMu.Unlock()

	res := &model.ProxyCheckResult{
		Port:             port,
		ExpectedEgressIP: p.EgressIP,
	}
	if up == nil && state == model.VPNStateSleeping && p.Enabled {
		if wokenUp, werr := s.WakePortAndWait(ctx, port); werr == nil && wokenUp != nil {
			up = wokenUp
			if fresh, ferr := s.repo.GetProxy(ctx, port); ferr == nil && fresh != nil && fresh.EgressIP != "" {
				res.ExpectedEgressIP = fresh.EgressIP
			}
		} else if werr != nil {
			res.EgressOK = false
			res.EgressError = fmt.Sprintf("không thể đánh thức tunnel đang ngủ: %v", werr)
			return res, nil
		}
	}
	if up == nil {
		res.EgressOK = false
		res.EgressError = fmt.Sprintf("tunnel chưa sẵn sàng (state=%s %s)", fallback(state, "stopped"), lastErr)
		return res, nil
	}

	hubEcho := echoURL
	if hubEcho == "" {
		hubEcho = s.hubEchoURL(ctx)
	}
	pr := s.prober.ProbeExitIP(ctx, up, hubEcho)
	res.EgressLatencyMs = pr.LatencyMs
	if !pr.OK {
		res.EgressOK = false
		if pr.Err != nil {
			res.EgressError = pr.Err.Error()
		}
		return res, nil
	}
	res.ObservedEgressIP = pr.ExitIP
	res.EgressOK = true
	return res, nil
}

// --- Tunnel Supervisor, Blue/Green Rotate & Server Selection ---

func (s *VPNService) launchPortSupervisor(p model.Proxy) {
	s.rtMu.Lock()
	if prev, ok := s.runtimes[p.Port]; ok && prev.cancel != nil {
		prev.cancel()
	}
	pCtx, pCancel := context.WithCancel(s.ctx)
	rt := &vpnPortRuntime{
		proxyID:   p.ID,
		port:      p.Port,
		cancel:    pCancel,
		state:     model.VPNStateQueued,
		updatedAt: time.Now().UTC(),
	}
	s.runtimes[p.Port] = rt
	s.rtMu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.portSupervisorLoop(pCtx, p.Port)
	}()
}

func (s *VPNService) stopPortRuntime(port int, killProc bool, finalState, errMsg string) {
	s.rtMu.Lock()
	rt := s.runtimes[port]
	var procs []vpnbackend.TunnelProcess
	if rt != nil {
		if rt.cancel != nil {
			rt.cancel()
			rt.cancel = nil
		}
		if rt.rotCancel != nil {
			rt.rotCancel()
			rt.rotCancel = nil
		}
		if killProc && rt.slot != nil {
			procs = append(procs, rt.slot.proc)
			rt.slot = nil
		}
		rt.state = finalState
		rt.lastError = errMsg
		rt.retryAt = nil
		rt.updatedAt = time.Now().UTC()
	}
	if killProc {
		for id, ds := range s.drainingSlots {
			if ds.port == port {
				if ds.proc != nil {
					procs = append(procs, ds.proc)
				}
				delete(s.drainingSlots, id)
			}
		}
	}
	s.rtMu.Unlock()
	for _, proc := range procs {
		if proc != nil {
			_ = proc.Stop()
		}
	}
}

func (s *VPNService) setRuntimeState(port int, state, exitIP, country string, latencyMs int64, lastErr string, retryAt *time.Time) {
	s.rtMu.Lock()
	rt := s.runtimes[port]
	if rt == nil {
		rt = &vpnPortRuntime{port: port}
		s.runtimes[port] = rt
	}
	rt.state = state
	if exitIP != "" {
		rt.exitIP = exitIP
	}
	if country != "" {
		rt.exitCountry = country
	}
	if latencyMs > 0 {
		rt.latencyMs = latencyMs
	}
	rt.lastError = lastErr
	rt.retryAt = retryAt
	rt.updatedAt = time.Now().UTC()
	s.rtMu.Unlock()
}

func (s *VPNService) portSupervisorLoop(ctx context.Context, port int) {
	failures := 0
	for {
		if ctx.Err() != nil {
			return
		}
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil || p == nil || !p.Enabled {
			return
		}
		lease, err := s.repo.GetVPNLease(ctx, p.VPNLeaseID)
		if err != nil || lease == nil {
			s.setRuntimeState(port, model.VPNStateFailed, "", "", 0, "không tìm thấy lease VPN trên node", nil)
			go s.pushVPNStats(context.Background(), true)
			return
		}

		// Queue bring-up through StartQueue (max 3 concurrent + 2-5s stagger — H6)
		s.setRuntimeState(port, model.VPNStateQueued, "", "", 0, "", nil)
		release, err := s.startQueue.Acquire(ctx)
		if err != nil {
			return
		}

		// Pick server (use persisted serverIP first if not blocked/taken; else pick fresh)
		srvIP := p.VPNServerIP
		if srvIP == "" {
			picked, pickErr := s.pickServerForLease(ctx, *lease, p.VPNLocation, s.activeServersForAccount(lease.AccountID, port))
			if pickErr != nil {
				release()
				failures++
				if !s.sleepRetryBackoff(ctx, port, failures, pickErr.Error()) {
					return
				}
				continue
			}
			srvIP = picked
		}

		slot, probeRes, authFail, startErr := s.startAndVerifySlot(ctx, *p, *lease, srvIP, false)
		release()

		if startErr != nil {
			if ctx.Err() != nil {
				return
			}
			if authFail {
				// HMA OpenVPN passwords rotate every 7 days on passage: try refreshing once before failing!
				if lease.Provider == model.VPNProviderHMA && s.refreshHMALeaseCredentials(ctx, lease) {
					failures++
					if !s.sleepRetryBackoff(ctx, port, failures, "đã làm mới OpenVPN credentials HMA, đang nối lại...") {
						return
					}
					continue
				}
				// Terminal auth failure — stop retrying to avoid provider bans (H6)
				s.setRuntimeState(port, model.VPNStateFailed, "", "", 0, "xác thực VPN thất bại: "+startErr.Error(), nil)
				go s.pushVPNStats(context.Background(), true)
				return
			}
			// Mark server cooldown and rotate to another server on next attempt
			_ = s.repo.MarkVPNServerHealth(ctx, lease.AccountID, srvIP, "cooldown", startErr.Error(), 10*time.Minute)
			if lease.Provider != model.VPNProviderFile {
				if alt, err := s.pickServerForLease(ctx, *lease, p.VPNLocation, s.activeServersForAccount(lease.AccountID, port)); err == nil {
					if freshP, gerr := s.repo.GetProxy(ctx, port); gerr == nil && freshP != nil && freshP.Enabled && freshP.VPNLeaseID == lease.ID {
						freshP.VPNServerIP = alt
						_, _ = s.repo.UpsertProxy(ctx, *freshP)
					}
				}
			}
			failures++
			if !s.sleepRetryBackoff(ctx, port, failures, startErr.Error()) {
				return
			}
			continue
		}

		// Publish the verified upstream under the same mutation lock as a port move.
		s.applyMu.Lock()
		if ctx.Err() != nil {
			s.applyMu.Unlock()
			_ = slot.proc.Stop()
			return
		}
		curP, gerr := s.repo.GetProxy(ctx, port)
		if gerr != nil || curP == nil || curP.ID != p.ID || !curP.Enabled || curP.VPNLeaseID != lease.ID || curP.ForwardTarget != nil {
			s.applyMu.Unlock()
			_ = slot.proc.Stop()
			return
		}
		curLease, lerr := s.repo.GetVPNLease(ctx, curP.VPNLeaseID)
		if lerr != nil || curLease == nil {
			s.applyMu.Unlock()
			_ = slot.proc.Stop()
			return
		}

		failures = 0
		var oldSlot *runningVPNSlot
		s.rtMu.Lock()
		rt := s.runtimes[port]
		if rt == nil || ctx.Err() != nil {
			s.rtMu.Unlock()
			s.applyMu.Unlock()
			_ = slot.proc.Stop()
			return
		}
		oldSlot = rt.slot
		rt.slot = slot
		rt.state = model.VPNStateOnline
		rt.exitIP = probeRes.ExitIP
		rt.exitCountry = fallback(probeRes.Country, locationCountryCode(curP.VPNLocation))
		rt.latencyMs = probeRes.LatencyMs
		rt.lastError = ""
		rt.retryAt = nil
		rt.failures = 0
		nowUTC := time.Now().UTC()
		rt.onlineSince = nowUTC
		rt.updatedAt = nowUTC
		s.rtMu.Unlock()

		// Stop displaced process outside rtMu so other ports are never stalled (M9)
		if oldSlot != nil && oldSlot.proc != nil {
			_ = oldSlot.proc.Stop()
		}

		// Persist observed exit IP / server IP using fresh curP so concurrent edits are never clobbered
		if curP.EgressIP != probeRes.ExitIP || curP.VPNServerIP != srvIP {
			curP.EgressIP = probeRes.ExitIP
			curP.VPNServerIP = srvIP
			_, _ = s.repo.UpsertProxy(ctx, *curP)
			s.notifyHubOutbox()
		}
		_ = s.engine.UpsertProxyWithUpstream(*curP, slot.upstream)
		s.applyMu.Unlock()
		go s.pushVPNStats(context.Background(), true)

		// Watch live slot health until process exits, health probe fails twice, or slot is replaced by rotation
		if !s.monitorSlotUntilUnhealthy(ctx, port, slot, *curLease) {
			return
		}
		// Unhealthy: clear slot & detach upstream (kill-switch active), then loop to recover
		if !s.detachSlotIfCurrent(port, slot, *curP) {
			return
		}
		failures++
		if !s.sleepRetryBackoff(ctx, port, failures, "tunnel mất kết nối, đang thử nối lại") {
			return
		}
	}
}

func (s *VPNService) monitorSlotUntilUnhealthy(ctx context.Context, port int, slot *runningVPNSlot, lease model.VPNAccountLease) bool {
	ticker := time.NewTicker(s.cfg.HealthInterval)
	defer ticker.Stop()

	consecFail := 0
	for {
		select {
		case <-ctx.Done():
			return false
		case err := <-slot.proc.Wait():
			// Ignore exit if slot was already swapped out by Blue/Green rotation!
			if !s.isCurrentSlot(port, slot.id) {
				return false
			}
			s.logger.Warn("sing-box tunnel exited unexpectedly", "port", port, "server", slot.serverIP, "err", err)
			_ = s.repo.MarkVPNServerHealth(ctx, lease.AccountID, slot.serverIP, "cooldown", "process exited", 10*time.Minute)
			return true
		case <-ticker.C:
			if !s.isCurrentSlot(port, slot.id) {
				return false
			}
			lat, err := s.prober.ProbeConnectivity(ctx, slot.upstream)
			if ctx.Err() != nil {
				return false
			}
			if err == nil {
				consecFail = 0
				s.rtMu.Lock()
				if rt := s.runtimes[port]; rt != nil && rt.slot == slot {
					rt.latencyMs = lat
					rt.state = model.VPNStateOnline
					rt.lastError = ""
					rt.updatedAt = time.Now().UTC()
				}
				s.rtMu.Unlock()
				continue
			}
			consecFail++
			s.logger.Warn("vpn health probe failed", "port", port, "attempt", consecFail, "err", err)
			if consecFail >= 2 {
				_ = s.repo.MarkVPNServerHealth(ctx, lease.AccountID, slot.serverIP, "cooldown", err.Error(), 10*time.Minute)
				_ = slot.proc.Stop()
				return true
			}
		}
	}
}

func (s *VPNService) isCurrentSlot(port int, slotID string) bool {
	s.rtMu.Lock()
	defer s.rtMu.Unlock()
	rt := s.runtimes[port]
	return rt != nil && rt.slot != nil && rt.slot.id == slotID
}

func (s *VPNService) detachSlotIfCurrent(port int, slot *runningVPNSlot, p model.Proxy) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.rtMu.Lock()
	rt := s.runtimes[port]
	matched := rt != nil && rt.slot == slot
	if matched {
		rt.slot = nil
	}
	s.rtMu.Unlock()
	if matched {
		_ = s.engine.UpsertProxyWithUpstream(p, nil) // kill-switch
		_ = slot.proc.Stop()
	}
	return matched
}

func (s *VPNService) sleepRetryBackoff(ctx context.Context, port, failures int, reason string) bool {
	delay := vpnbackend.BackoffDuration(failures)
	retryAt := time.Now().UTC().Add(delay)
	s.setRuntimeState(port, model.VPNStateRetrying, "", "", 0, reason, &retryAt)
	go s.pushVPNStats(context.Background(), true)

	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *VPNService) startAndVerifySlot(ctx context.Context, p model.Proxy, lease model.VPNAccountLease, serverIP string, green bool) (*runningVPNSlot, vpnbackend.ProbeResult, bool, error) {
	s.setRuntimeState(p.Port, model.VPNStateConnecting, "", "", 0, "", nil)

	var (
		proc     vpnbackend.TunnelProcess
		upstream *proxyengine.UpstreamTarget
		err      error
	)
	switch lease.Provider {
	case model.VPNProviderMicroWARP:
		// MicroWARP direct sidecar mode: chain directly to local SOCKS5 (Kernel WG / MASQUE) with 0 sing-box processes!
		sec, derr := microwarp.DecodeMicroWARPSecret(lease.DerivedSecretJSON)
		if derr != nil {
			return nil, vpnbackend.ProbeResult{}, false, derr
		}
		proc = newDirectUpstreamProcess()
		upstream = &proxyengine.UpstreamTarget{
			Addr:     sec.SocksAddr,
			Username: sec.Username,
			Password: sec.Password,
		}
	case model.VPNProviderWARP:
		// Native Cloudflare WARP Pure-Go in-process WireGuard + netstack engine (0 sing-box child processes, ~1-3MB RAM/port!)
		if err := s.ensureAutoWARPSecret(ctx, &lease); err != nil {
			return nil, vpnbackend.ProbeResult{}, false, err
		}
		sec, derr := warp.DecodeWARPSecret(lease.DerivedSecretJSON)
		if derr != nil {
			return nil, vpnbackend.ProbeResult{}, false, derr
		}
		var extraDenied []string
		s.ipv4Mu.RLock()
		if s.ipv4Public != "" {
			extraDenied = append(extraDenied, s.ipv4Public)
		}
		s.ipv4Mu.RUnlock()
		ntCfg := warp.NativeTunnelConfig{
			Secret:      sec,
			ServerAddr:  serverIP,
			SSRF:        s.ssrf,
			ExtraDenied: extraDenied,
		}
		if s.cfg.WARPNativeStarter != nil {
			proc, upstream, err = s.cfg.WARPNativeStarter(ctx, ntCfg)
			if err != nil {
				return nil, vpnbackend.ProbeResult{}, false, err
			}
		} else {
			nt, nerr := warp.StartNativeTunnel(ntCfg)
			if nerr != nil {
				return nil, vpnbackend.ProbeResult{}, false, nerr
			}
			proc = nt
			upstream = &proxyengine.UpstreamTarget{
				DialContext: nt.DialContext,
			}
		}
	default:
		if err := s.ensureSingBoxReady(ctx); err != nil {
			return nil, vpnbackend.ProbeResult{}, false, err
		}
		host, lport, lerr := vpnbackend.LoopbackForSlot(p.Port, green)
		if lerr != nil {
			return nil, vpnbackend.ProbeResult{}, false, lerr
		}
		authUser, rerr := auth.RandomAlnum(16)
		if rerr != nil {
			return nil, vpnbackend.ProbeResult{}, false, rerr
		}
		authPass, rerr := auth.RandomAlnum(16)
		if rerr != nil {
			return nil, vpnbackend.ProbeResult{}, false, rerr
		}

		ep, eerr := s.buildEndpointForLease(ctx, lease, p.VPNLocation, serverIP)
		if eerr != nil {
			return nil, vpnbackend.ProbeResult{}, false, eerr
		}
		var extraDenied []string
		s.ipv4Mu.RLock()
		if s.ipv4Public != "" {
			extraDenied = append(extraDenied, s.ipv4Public)
		}
		s.ipv4Mu.RUnlock()
		cfgJSON, rerr := vpnbackend.RenderSingBoxConfig(vpnbackend.RenderInput{
			ListenHost:       host,
			ListenPort:       lport,
			AuthUser:         authUser,
			AuthPass:         authPass,
			Endpoint:         ep,
			ExtraDeniedCIDRs: extraDenied,
		})
		if rerr != nil {
			return nil, vpnbackend.ProbeResult{}, false, rerr
		}

		proc, err = s.runner.Start(ctx, cfgJSON)
		if err != nil {
			return nil, vpnbackend.ProbeResult{}, false, err
		}

		upstream = &proxyengine.UpstreamTarget{
			Addr:     fmt.Sprintf("%s:%d", host, lport),
			Username: authUser,
			Password: authPass,
		}
	}

	s.setRuntimeState(p.Port, model.VPNStateVerifying, "", "", 0, "", nil)
	deadline := time.Now().Add(s.cfg.StartupTimeout)
	hubEcho := s.hubEchoURL(ctx)

	var lastProbe vpnbackend.ProbeResult
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			_ = proc.Stop()
			return nil, lastProbe, false, ctx.Err()
		case exitErr := <-proc.Wait():
			logs := proc.Logs()
			isAuth := vpnbackend.IsAuthFailureLog(logs)
			if exitErr == nil {
				exitErr = vpnbackend.ErrProcessExitedEarly
			}
			if lease.Provider == model.VPNProviderWARP || lease.Provider == model.VPNProviderMicroWARP {
				return nil, lastProbe, isAuth, fmt.Errorf("vpn tunnel thoát sớm: %w", exitErr)
			}
			return nil, lastProbe, isAuth, fmt.Errorf("sing-box thoát sớm: %w", exitErr)
		default:
		}

		pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
		pr := s.prober.ProbeExitIP(pCtx, upstream, hubEcho)
		pCancel()
		if pr.OK {
			// M7: Reject exit IP that matches the VPS's own public/local IP (guards against local upstream hijack/direct leak)
			if s.isNodeOwnIP(pr.ExitIP) {
				pr.OK = false
				pr.Err = fmt.Errorf("exit IP %s trùng IP local/public của VPS (nghi rò rỉ hoặc chiếm loopback)", pr.ExitIP)
				lastProbe = pr
			} else {
				slot := &runningVPNSlot{
					id:        uuid.NewString(),
					port:      p.Port,
					accountID: lease.AccountID,
					leaseID:   lease.ID,
					serverIP:  serverIP,
					green:     green,
					proc:      proc,
					upstream:  upstream,
				}
				return slot, pr, false, nil
			}
		} else {
			lastProbe = pr
		}

		select {
		case <-ctx.Done():
			_ = proc.Stop()
			return nil, lastProbe, false, ctx.Err()
		case exitErr := <-proc.Wait():
			logs := proc.Logs()
			isAuth := vpnbackend.IsAuthFailureLog(logs)
			if exitErr == nil {
				exitErr = vpnbackend.ErrProcessExitedEarly
			}
			return nil, lastProbe, isAuth, fmt.Errorf("sing-box thoát sớm: %w", exitErr)
		case <-time.After(350 * time.Millisecond):
		}
	}

	logs := proc.Logs()
	isAuth := vpnbackend.IsAuthFailureLog(logs)
	_ = proc.Stop()
	errMsg := "quá thời gian xác minh tunnel VPN"
	if lastProbe.Err != nil {
		errMsg = lastProbe.Err.Error()
	}
	s.logger.Warn("vpn tunnel verification failed",
		"port", p.Port,
		"provider", lease.Provider,
		"server", serverIP,
		"err", errMsg,
		"logs", strings.Join(logs, " | "),
	)
	return nil, lastProbe, isAuth, errors.New(errMsg)
}

func (s *VPNService) rotateOnePort(ctx context.Context, port int, proxyID string, force bool, reason string) {
	s.applyMu.Lock()
	p, err := s.repo.GetProxy(ctx, port)
	if err != nil || p == nil || p.ID != proxyID || !p.Enabled || p.ForwardTarget != nil {
		s.applyMu.Unlock()
		return
	}

	// Prevent overlapping rotations on the same port; tie to a cancellable context so lease revocation/delete aborts cleanly.
	rotCtx, rotCancel := context.WithCancel(ctx)
	s.rtMu.Lock()
	rt := s.runtimes[port]
	if rt == nil {
		rt = &vpnPortRuntime{port: port, proxyID: p.ID}
		s.runtimes[port] = rt
	}
	if rt.rotating {
		s.rtMu.Unlock()
		s.applyMu.Unlock()
		rotCancel()
		return
	}
	rt.rotating = true
	rt.rotCancel = rotCancel
	oldSlot := rt.slot
	s.rtMu.Unlock()
	s.applyMu.Unlock()

	defer func() {
		rotCancel()
		s.rtMu.Lock()
		if cur := s.runtimes[port]; cur == rt {
			cur.rotating = false
			cur.rotCancel = nil
		}
		s.rtMu.Unlock()
		go s.pushVPNStats(context.Background(), true)
	}()

	lease, err := s.repo.GetVPNLease(rotCtx, p.VPNLeaseID)
	if err != nil || lease == nil {
		s.setRuntimeState(port, model.VPNStateFailed, "", "", 0, "không tìm thấy lease VPN khi xoay", nil)
		return
	}

	// Exclude other ports' servers + current server to prefer a fresh server on rotate (H1/H3).
	// For explicit "source-switch", honor the newly chosen VPNLocation/VPNServerIP directly!
	var (
		targetLoc   string
		newServerIP string
	)
	if reason == "source-switch" && p.VPNServerIP != "" {
		targetLoc = p.VPNLocation
		newServerIP = p.VPNServerIP
	} else {
		excl := s.activeServersForAccount(lease.AccountID, port)
		if reason != "source-switch" && p.VPNServerIP != "" {
			excl[p.VPNServerIP] = true
		}
		targetLoc, newServerIP, err = s.pickNextLocationAndServer(rotCtx, *lease, *p, excl, reason)
		if err != nil {
			// Single-endpoint fallback (file / microwarp / custom single WARP endpoint): reconnect cleanly
			if p.VPNServerIP != "" && (lease.Provider == model.VPNProviderFile || lease.Provider == model.VPNProviderMicroWARP || lease.Provider == model.VPNProviderWARP) {
				targetLoc = p.VPNLocation
				newServerIP = p.VPNServerIP
			} else {
				s.setRuntimeState(port, rt.state, "", "", 0, "xoay thất bại: "+err.Error(), nil)
				return
			}
		}
	}

	// C3 + M4: Decide Blue/Green vs Stop-Then-Start based on spare seat budget & available RAM.
	// In-process WARP & direct MicroWARP spawn 0 sing-box child processes, so they need minimal headroom (16 MiB).
	activeForAcc := s.countActiveProcessesForAccount(lease.AccountID)
	spareSeats := lease.SeatBudget - activeForAcc
	memAvail := s.memAvailFn()
	minMem := s.cfg.MinBlueGreenMemMB
	if (lease.Provider == model.VPNProviderWARP || lease.Provider == model.VPNProviderMicroWARP) && minMem > 16 {
		minMem = 16
	}
	memOK := memAvail < 0 || memAvail >= minMem
	useBlueGreen := oldSlot != nil && spareSeats >= 1 && memOK

	release, err := s.startQueue.Acquire(rotCtx)
	if err != nil {
		return
	}

	nextGreen := false
	if oldSlot != nil {
		nextGreen = !oldSlot.green
	}

	if !useBlueGreen && oldSlot != nil {
		// Stop-then-Start: free seat & RAM first, engage kill-switch so zero VPS IP leaks!
		s.rtMu.Lock()
		if cur := s.runtimes[port]; cur != nil && cur.slot == oldSlot {
			cur.slot = nil
		}
		s.rtMu.Unlock()
		_ = s.engine.UpsertProxyWithUpstream(*p, nil)
		_ = oldSlot.proc.Stop()
		oldSlot = nil
	}

	candProxy := *p
	candProxy.VPNLocation = targetLoc
	newSlot, probeRes, authFail, startErr := s.startAndVerifySlot(rotCtx, candProxy, *lease, newServerIP, nextGreen)
	release()

	if startErr != nil {
		if rotCtx.Err() != nil {
			return
		}
		if authFail {
			s.setRuntimeState(port, model.VPNStateFailed, "", "", 0, "xác thực VPN thất bại: "+startErr.Error(), nil)
			return
		}
		_ = s.repo.MarkVPNServerHealth(ctx, lease.AccountID, newServerIP, "cooldown", startErr.Error(), 10*time.Minute)
		if useBlueGreen && oldSlot != nil {
			// Blue/Green failed before swap: old blue tunnel is still live & serving! Restore status.
			s.rtMu.Lock()
			if cur := s.runtimes[port]; cur != nil && cur.slot == oldSlot {
				cur.state = model.VPNStateOnline
				cur.lastError = "xoay thất bại (giữ kết nối cũ): " + startErr.Error()
				cur.updatedAt = time.Now().UTC()
			}
			s.rtMu.Unlock()
			return
		}
		// Stop-then-Start failed: restart supervisor loop to recover with backoff
		s.launchPortSupervisor(*p)
		return
	}

	// Re-verify port was not deleted/stopped or lease revoked while newSlot was starting!
	if rotCtx.Err() != nil {
		_ = newSlot.proc.Stop()
		return
	}
	if curLease, lerr := s.repo.GetVPNLease(rotCtx, p.VPNLeaseID); lerr != nil || curLease == nil {
		_ = newSlot.proc.Stop()
		return
	}

	// Update proxy record + rotation log + outbox
	oldIP := p.EgressIP
	oldGen := p.Generation
	if oldGen <= 0 {
		oldGen = 1
	}
	p.EgressIP = probeRes.ExitIP
	p.VPNLocation = targetLoc
	p.VPNServerIP = newServerIP
	p.Generation = oldGen + 1
	if _, err := s.repo.RecordRotation(rotCtx, *p, oldIP, reason); err != nil {
		_ = newSlot.proc.Stop()
		return
	}

	grace := time.Duration(s.cfg.GraceDrainSec) * time.Second
	if force {
		grace = 0
	}

	// Cancel old supervisor goroutine, install new slot, and spawn fresh monitor for newSlot
	s.rtMu.Lock()
	if rotCtx.Err() != nil {
		s.rtMu.Unlock()
		_ = newSlot.proc.Stop()
		return
	}
	cur := s.runtimes[port]
	if cur == nil {
		s.rtMu.Unlock()
		_ = newSlot.proc.Stop()
		return
	}
	if cur.cancel != nil {
		cur.cancel()
	}
	monCtx, monCancel := context.WithCancel(s.ctx)
	cur.cancel = monCancel
	cur.slot = newSlot
	cur.state = model.VPNStateOnline
	cur.exitIP = probeRes.ExitIP
	cur.exitCountry = fallback(probeRes.Country, locationCountryCode(p.VPNLocation))
	cur.latencyMs = probeRes.LatencyMs
	cur.lastError = ""
	cur.retryAt = nil
	cur.failures = 0
	nowUTC := time.Now().UTC()
	cur.onlineSince = nowUTC
	cur.updatedAt = nowUTC
	if oldSlot != nil {
		s.drainingSlots[oldSlot.id] = oldSlot
	}
	s.rtMu.Unlock()

	if oldSlot != nil {
		ds := oldSlot
		_ = s.engine.RotatePortWithUpstream(*p, newSlot.upstream, oldGen, grace, func() {
			_ = ds.proc.Stop()
			s.rtMu.Lock()
			delete(s.drainingSlots, ds.id)
			s.rtMu.Unlock()
		})
	} else {
		_ = s.engine.UpsertProxyWithUpstream(*p, newSlot.upstream)
	}

	s.notifyHubOutbox()
	// Start monitoring the newly rotated slot
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if s.monitorSlotUntilUnhealthy(monCtx, port, newSlot, *lease) {
			s.detachSlotIfCurrent(port, newSlot, *p)
			s.launchPortSupervisor(*p)
		}
	}()
}

func (s *VPNService) countActiveProcessesForAccount(accountID string) int {
	s.rtMu.Lock()
	defer s.rtMu.Unlock()
	n := 0
	for _, rt := range s.runtimes {
		if rt.slot != nil && rt.slot.accountID == accountID {
			n++
		}
	}
	for _, ds := range s.drainingSlots {
		if ds.accountID == accountID {
			n++
		}
	}
	return n
}

func (s *VPNService) activeServersForAccount(accountID string, exceptPort int) map[string]bool {
	s.rtMu.Lock()
	defer s.rtMu.Unlock()
	used := make(map[string]bool)
	for port, rt := range s.runtimes {
		if port == exceptPort {
			continue
		}
		if rt.slot != nil && rt.slot.accountID == accountID && rt.slot.serverIP != "" {
			used[rt.slot.serverIP] = true
		}
	}
	for _, ds := range s.drainingSlots {
		if ds.accountID == accountID && ds.serverIP != "" {
			used[ds.serverIP] = true
		}
	}
	return used
}

func normalizeVPNRotateScope(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", model.VPNRotateSameLocation:
		return model.VPNRotateSameLocation, nil
	case model.VPNRotateSameCountry, model.VPNRotateAnyGeo, model.VPNRotatePool:
		return s, nil
	default:
		return "", fmt.Errorf("chiến lược xoay VPN không hợp lệ: %q (hỗ trợ: same_location, same_country, any_geo, pool)", raw)
	}
}

func sanitizeLocationPool(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, item := range in {
		k := strings.TrimSpace(item)
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func shuffleStrings(in []string) []string {
	out := append([]string(nil), in...)
	for i := len(out) - 1; i > 0; i-- {
		j := rand.IntN(i + 1)
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// pickNextLocationAndServer chooses the next (locationKey, serverIP) honoring the port's VPNRotateScope
// (falling back to the VPN node's default rotation scope when empty).
func (s *VPNService) pickNextLocationAndServer(ctx context.Context, lease model.VPNAccountLease, p model.Proxy, exclude map[string]bool, reason string) (string, string, error) {
	scope := p.VPNRotateScope
	if scope == "" {
		defs := s.GetDefaults(ctx)
		scope = defs.DefaultVPNRotateScope
	}
	if scope == "" {
		scope = model.VPNRotateSameLocation
	}
	// Explicit geo-change, source-switch, or single-pool providers always use the port's target VPNLocation directly
	if reason == "geo-change" || reason == "source-switch" || lease.Provider == model.VPNProviderFile || lease.Provider == model.VPNProviderWARP || lease.Provider == model.VPNProviderMicroWARP || scope == model.VPNRotateSameLocation {
		srv, err := s.pickServerForLease(ctx, lease, p.VPNLocation, exclude)
		return p.VPNLocation, srv, err
	}

	var candidates []string
	switch scope {
	case model.VPNRotatePool:
		var others []string
		hasCurrent := false
		for _, k := range sanitizeLocationPool(p.VPNRotatePool) {
			if k == p.VPNLocation {
				hasCurrent = true
			} else {
				others = append(others, k)
			}
		}
		candidates = append(shuffleStrings(others), p.VPNLocation)
		if !hasCurrent && len(others) > 0 {
			candidates = shuffleStrings(others)
		}

	case model.VPNRotateSameCountry:
		locs, err := s.ListLocationsForLease(ctx, lease.ID)
		if err != nil {
			srv, serr := s.pickServerForLease(ctx, lease, p.VPNLocation, exclude)
			return p.VPNLocation, srv, serr
		}
		curCC := locationCountryCode(p.VPNLocation)
		for _, l := range locs {
			if l.Key == p.VPNLocation && l.Country != "" {
				curCC = strings.ToUpper(l.Country)
				break
			}
		}
		var sameCountryOther []string
		for _, l := range locs {
			if strings.EqualFold(l.Country, curCC) && l.Key != p.VPNLocation {
				sameCountryOther = append(sameCountryOther, l.Key)
			}
		}
		candidates = append(shuffleStrings(sameCountryOther), p.VPNLocation)

	case model.VPNRotateAnyGeo:
		locs, err := s.ListLocationsForLease(ctx, lease.ID)
		if err != nil {
			srv, serr := s.pickServerForLease(ctx, lease, p.VPNLocation, exclude)
			return p.VPNLocation, srv, serr
		}
		curCC := locationCountryCode(p.VPNLocation)
		for _, l := range locs {
			if l.Key == p.VPNLocation && l.Country != "" {
				curCC = strings.ToUpper(l.Country)
				break
			}
		}
		var diffCountry, sameCountry []string
		for _, l := range locs {
			if l.Key == p.VPNLocation {
				continue
			}
			if !strings.EqualFold(l.Country, curCC) {
				diffCountry = append(diffCountry, l.Key)
			} else {
				sameCountry = append(sameCountry, l.Key)
			}
		}
		candidates = append(shuffleStrings(diffCountry), shuffleStrings(sameCountry)...)
		candidates = append(candidates, p.VPNLocation)
	}

	if len(candidates) == 0 {
		candidates = []string{p.VPNLocation}
	}
	maxTry := min(8, len(candidates))
	var lastErr error
	for _, locKey := range candidates[:maxTry] {
		srv, err := s.pickServerForLease(ctx, lease, locKey, exclude)
		if err == nil && srv != "" {
			return locKey, srv, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("không tìm thấy server khả dụng theo chiến lược %s", scope)
	}
	return "", "", lastErr
}

func (s *VPNService) pickServerForLease(ctx context.Context, lease model.VPNAccountLease, locKey string, exclude map[string]bool) (string, error) {
	blocked, _ := s.repo.ListBlockedVPNServers(ctx, lease.AccountID)

	switch lease.Provider {
	case model.VPNProviderFile:
		sec, err := fileprovider.DecodeFileSecret(lease.DerivedSecretJSON)
		if err != nil {
			return "", err
		}
		var candidates []string
		if sec.Kind == "wireguard" && sec.WG != nil {
			candidates = []string{sec.WG.EndpointHost}
		} else if sec.Kind == "openvpn" && sec.OVPN != nil {
			candidates = sec.OVPN.Servers
		}
		if len(candidates) == 0 {
			return "", errors.New("file config không có server endpoint")
		}
		for _, c := range candidates {
			if !exclude[c] && !blocked[c] && vpnbackend.ServerPartitionMatch(c, lease.PartitionIndex, lease.PartitionTotal) {
				return c, nil
			}
		}
		for _, c := range candidates {
			if !exclude[c] && !blocked[c] {
				return c, nil
			}
		}
		return candidates[0], nil

	case model.VPNProviderNordVPN:
		loc, err := s.nordCatalog.LookupLocation(ctx, locKey)
		if err != nil {
			return "", err
		}
		var inPart, fallbackPool []nordvpn.NordServer
		for _, srv := range loc.Servers {
			if blocked[srv.IP] || exclude[srv.IP] {
				continue
			}
			if vpnbackend.ServerPartitionMatch(srv.IP, lease.PartitionIndex, lease.PartitionTotal) {
				inPart = append(inPart, srv)
			} else {
				fallbackPool = append(fallbackPool, srv)
			}
		}
		pool := inPart
		if len(pool) == 0 && lease.PartitionTotal <= 1 {
			pool = fallbackPool
		}
		if len(pool) == 0 {
			return "", fmt.Errorf("hết server khả dụng cho %s trong phân vùng node (%d/%d)", locKey, lease.PartitionIndex, lease.PartitionTotal)
		}
		// Pick randomly among top-3 lowest-load servers to distribute load cleanly
		topN := min(3, len(pool))
		return pool[rand.IntN(topN)].IP, nil

	case model.VPNProviderHMA:
		sec, err := hma.DecodeHMASecret(lease.DerivedSecretJSON)
		if err != nil {
			return "", err
		}
		var ips []string
		// Prefer Hub-delegated discovery so nodes never hold HMA license keys or refresh tokens (M1).
		var hubResp struct {
			IPs []string `json:"ips"`
		}
		if err := s.callHubTunnelJSON(ctx, "/_tunnel/vpn/hma/discover", map[string]string{
			"lease_id":     lease.ID,
			"location_key": locKey,
		}, &hubResp); err == nil && len(hubResp.IPs) > 0 {
			ips = s.hmaCatalog.MergeCachedOpenVPN(locKey, hubResp.IPs)
		} else {
			// Offline resilience: fall back to locally cached gateway pool (or legacy direct discovery if full secret present)
			ips = s.hmaCatalog.CachedOpenVPN(locKey)
			if len(ips) == 0 && sec.WalletKey != "" {
				ips, err = s.hmaCatalog.DiscoverOpenVPN(ctx, lease.AccountID, *sec, locKey)
				if err != nil {
					return "", err
				}
			}
			if len(ips) == 0 {
				if err != nil {
					return "", fmt.Errorf("hma discover %s qua Hub thất bại (và chưa có cache cục bộ): %w", locKey, err)
				}
				return "", fmt.Errorf("hma: không tìm thấy OpenVPN gateway khả dụng cho %s", locKey)
			}
		}
		var inPart, fallbackPool []string
		for _, ip := range ips {
			if blocked[ip] || exclude[ip] {
				continue
			}
			if vpnbackend.ServerPartitionMatch(ip, lease.PartitionIndex, lease.PartitionTotal) {
				inPart = append(inPart, ip)
			} else {
				fallbackPool = append(fallbackPool, ip)
			}
		}
		pool := inPart
		if len(pool) == 0 {
			pool = fallbackPool
		}
		if len(pool) == 0 {
			// If all discovered gateways are excluded/current (e.g. tiny city), pick first non-blocked IP
			for _, ip := range ips {
				if !blocked[ip] {
					return ip, nil
				}
			}
			return "", fmt.Errorf("hma: hết OpenVPN gateway khả dụng cho %s", locKey)
		}
		// Freshly discovered IPs are sorted first by DiscoverOpenVPN; pick from top-3 fresh IPs
		topN := min(3, len(pool))
		return pool[rand.IntN(topN)], nil

	case model.VPNProviderExpressVPN:
		ips, err := s.expressCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return "", err
		}
		return pickPartitionedIP(ips, lease, locKey, blocked, exclude)

	case model.VPNProviderZoogVPN:
		ips, err := s.zoogCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return "", err
		}
		return pickPartitionedIP(ips, lease, locKey, blocked, exclude)

	case model.VPNProviderSurfshark:
		ips, err := s.surfsharkCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return "", err
		}
		return pickPartitionedIP(ips, lease, locKey, blocked, exclude)

	case model.VPNProviderWARP:
		if strings.TrimSpace(lease.DerivedSecretJSON) == "" && strings.HasPrefix(lease.ID, model.AutoWARPLeasePrefix) {
			if customEp := strings.TrimSpace(lease.Meta["custom_endpoint"]); customEp != "" {
				return customEp, nil
			}
			return pickPartitionedIP(warp.DefaultAnycastEndpoints, lease, locKey, blocked, exclude)
		}
		sec, err := warp.DecodeWARPSecret(lease.DerivedSecretJSON)
		if err != nil {
			return "", err
		}
		if len(sec.Endpoints) == 0 {
			return "", errors.New("warp: không có endpoint Cloudflare khả dụng")
		}
		return pickPartitionedIP(sec.Endpoints, lease, locKey, blocked, exclude)

	case model.VPNProviderMicroWARP:
		sec, err := microwarp.DecodeMicroWARPSecret(lease.DerivedSecretJSON)
		if err != nil {
			return "", err
		}
		return sec.SocksAddr, nil

	default:
		return "", fmt.Errorf("provider VPN không hỗ trợ: %s", lease.Provider)
	}
}

func pickPartitionedIP(ips []string, lease model.VPNAccountLease, locKey string, blocked, exclude map[string]bool) (string, error) {
	var inPart, fallbackPool []string
	for _, ip := range ips {
		if blocked[ip] || exclude[ip] {
			continue
		}
		if vpnbackend.ServerPartitionMatch(ip, lease.PartitionIndex, lease.PartitionTotal) {
			inPart = append(inPart, ip)
		} else {
			fallbackPool = append(fallbackPool, ip)
		}
	}
	pool := inPart
	if len(pool) == 0 && lease.PartitionTotal <= 1 {
		pool = fallbackPool
	}
	if len(pool) == 0 && len(fallbackPool) > 0 {
		pool = fallbackPool
	}
	if len(pool) == 0 {
		for _, ip := range ips {
			if !blocked[ip] {
				return ip, nil
			}
		}
		return "", fmt.Errorf("%s: hết server IPv4 khả dụng cho %s", lease.Provider, locKey)
	}
	return pool[rand.IntN(len(pool))], nil
}

func (s *VPNService) buildEndpointForLease(ctx context.Context, lease model.VPNAccountLease, locKey, serverIP string) (map[string]any, error) {
	switch lease.Provider {
	case model.VPNProviderFile:
		sec, err := fileprovider.DecodeFileSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return sec.BuildEndpoint(serverIP)
	case model.VPNProviderNordVPN:
		sec, err := nordvpn.DecodeNordSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return s.nordCatalog.BuildEndpoint(ctx, sec.PrivateKey, serverIP)
	case model.VPNProviderHMA:
		sec, err := hma.DecodeHMASecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		if sec.CredentialsDue(time.Now().UTC()) {
			leaseCopy := lease
			if s.refreshHMALeaseCredentials(ctx, &leaseCopy) {
				if updated, derr := hma.DecodeHMASecret(leaseCopy.DerivedSecretJSON); derr == nil {
					sec = updated
				}
			}
		}
		return sec.BuildEndpoint(serverIP)
	case model.VPNProviderExpressVPN:
		sec, err := expressvpn.DecodeExpressSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return sec.BuildEndpoint(serverIP)
	case model.VPNProviderZoogVPN:
		sec, err := zoogvpn.DecodeZoogSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return sec.BuildEndpoint(serverIP)
	case model.VPNProviderSurfshark:
		sec, err := surfshark.DecodeSurfsharkSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return s.surfsharkCatalog.BuildEndpoint(ctx, sec, locKey, serverIP)
	case model.VPNProviderWARP:
		sec, err := warp.DecodeWARPSecret(lease.DerivedSecretJSON)
		if err != nil {
			return nil, err
		}
		return sec.BuildEndpoint(serverIP)
	default:
		return nil, fmt.Errorf("provider không hỗ trợ: %s", lease.Provider)
	}
}

func (s *VPNService) callHubTunnelJSON(ctx context.Context, path string, reqBody, respOut any) error {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil {
		return errors.New("hub tunnel not connected")
	}
	return cli.CallHubJSON(ctx, path, reqBody, respOut)
}

func (s *VPNService) refreshHMALeaseCredentials(ctx context.Context, lease *model.VPNAccountLease) bool {
	// Delegate HMA credential refresh to Hub over yamux (Hub holds license/refresh tokens — M1).
	var resp struct {
		DerivedSecretJSON string `json:"derived_secret_json"`
	}
	if err := s.callHubTunnelJSON(ctx, "/_tunnel/vpn/hma/refresh", map[string]string{
		"lease_id": lease.ID,
	}, &resp); err == nil && resp.DerivedSecretJSON != "" {
		if _, derr := hma.DecodeHMASecret(resp.DerivedSecretJSON); derr == nil {
			if err := s.repo.UpdateVPNLeaseSecret(ctx, lease.ID, resp.DerivedSecretJSON); err == nil {
				lease.DerivedSecretJSON = resp.DerivedSecretJSON
				return true
			}
		}
	}
	// Legacy standalone fallback only if full secret is present locally
	sec, err := hma.DecodeHMASecret(lease.DerivedSecretJSON)
	if err != nil || sec.WalletKey == "" {
		return false
	}
	refreshed, err := hma.RefreshCredentials(ctx, s.hmaCatalog.Client(), s.hmaCatalog.MinterFor(lease.AccountID, *sec), sec)
	if err != nil || refreshed == nil {
		return false
	}
	b, err := json.Marshal(refreshed)
	if err != nil {
		return false
	}
	if err := s.repo.UpdateVPNLeaseSecret(ctx, lease.ID, string(b)); err != nil {
		return false
	}
	lease.DerivedSecretJSON = string(b)
	return true
}

func (s *VPNService) hubEchoURL(ctx context.Context) string {
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if hubURL == "" {
		return ""
	}
	return strings.TrimRight(hubURL, "/") + "/api/v1/echo"
}

// --- Node Defaults, Idle Tunnel Sleep & Wake-on-Demand ---

// DefaultVPNIdleDisconnectMin is the out-of-the-box idle sleep timeout (minutes) for VPN nodes
// so unused tunnels don't waste RAM or provider seats (Wake-on-Demand brings them back automatically).
const DefaultVPNIdleDisconnectMin = 15

// GetDefaults returns node-wide default rotation & idle-disconnect policies stored in node_meta.
func (s *VPNService) GetDefaults(ctx context.Context) model.NodeDefaults {
	d := model.NodeDefaults{
		DefaultVPNRotateScope:    model.VPNRotateSameLocation,
		DefaultIdleDisconnectMin: DefaultVPNIdleDisconnectMin,
	}
	if v, _ := s.repo.GetMeta(ctx, "default_auto_rotate_min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			d.DefaultAutoRotateMin = n
		}
	}
	if v, _ := s.repo.GetMeta(ctx, "default_idle_disconnect_min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			d.DefaultIdleDisconnectMin = n
		}
	}
	if v, _ := s.repo.GetMeta(ctx, "default_vpn_rotate_scope"); v != "" {
		if sc, err := normalizeVPNRotateScope(v); err == nil && sc != model.VPNRotatePool {
			d.DefaultVPNRotateScope = sc
		}
	}
	return d
}

// UpdateDefaults persists node-wide default rotation & idle-disconnect policies
// and optionally resets existing ports to inherit them.
func (s *VPNService) UpdateDefaults(ctx context.Context, req model.NodeDefaults) (model.NodeDefaults, int64, error) {
	if req.DefaultAutoRotateMin < 0 {
		return model.NodeDefaults{}, 0, errors.New("default_auto_rotate_min không được âm")
	}
	if req.DefaultIdleDisconnectMin < 0 {
		return model.NodeDefaults{}, 0, errors.New("default_idle_disconnect_min không được âm")
	}
	scope := model.VPNRotateSameLocation
	if strings.TrimSpace(req.DefaultVPNRotateScope) != "" {
		sc, err := normalizeVPNRotateScope(req.DefaultVPNRotateScope)
		if err != nil {
			return model.NodeDefaults{}, 0, err
		}
		if sc == model.VPNRotatePool {
			return model.NodeDefaults{}, 0, errors.New("mặc định cấp Node không dùng chế độ pool (chỉ hỗ trợ same_location, same_country, any_geo)")
		}
		scope = sc
	}

	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if err := s.repo.SetMeta(ctx, "default_auto_rotate_min", strconv.Itoa(req.DefaultAutoRotateMin)); err != nil {
		return model.NodeDefaults{}, 0, err
	}
	if err := s.repo.SetMeta(ctx, "default_idle_disconnect_min", strconv.Itoa(req.DefaultIdleDisconnectMin)); err != nil {
		return model.NodeDefaults{}, 0, err
	}
	if err := s.repo.SetMeta(ctx, "default_vpn_rotate_scope", scope); err != nil {
		return model.NodeDefaults{}, 0, err
	}

	var rev int64
	if req.ApplyToExisting {
		proxies, err := s.repo.ListProxies(ctx)
		if err != nil {
			return model.NodeDefaults{}, 0, err
		}
		for i := range proxies {
			proxies[i].AutoRotateMin = -1
			proxies[i].IdleDisconnectMin = -1
			if proxies[i].VPNRotateScope != model.VPNRotatePool {
				proxies[i].VPNRotateScope = ""
			}
		}
		if len(proxies) > 0 {
			r, err := s.repo.UpsertProxiesBatch(ctx, proxies)
			if err != nil {
				return model.NodeDefaults{}, 0, err
			}
			rev = r
			s.notifyHubOutbox()
		}
	}
	return s.GetDefaults(ctx), rev, nil
}

// SleepPort disconnects the port's sing-box tunnel (freeing RAM & VPN seat) while keeping
// the proxy listener open for automatic Wake-on-Demand when traffic arrives.
func (s *VPNService) SleepPort(ctx context.Context, port int, reason string) error {
	return s.sleepPort(ctx, port, reason, "")
}

func (s *VPNService) sleepPort(ctx context.Context, port int, reason, proxyID string) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("port %d not found", port)
	}
	if !p.Enabled || (proxyID != "" && p.ID != proxyID) {
		return nil
	}
	if p.ForwardTarget != nil {
		return fmt.Errorf("port %d đang bật Forward tạm thời — không cần đưa vào chế độ ngủ", port)
	}
	s.stopPortRuntime(port, true, model.VPNStateSleeping, reason)
	_ = s.engine.UpsertProxyWithUpstream(*p, nil)
	go s.pushVPNStats(context.Background(), true)
	return nil
}

// WakePort launches the supervisor for a sleeping/stopped/failed VPN port asynchronously.
func (s *VPNService) WakePort(ctx context.Context, port int) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return err
	}
	if p == nil {
		return fmt.Errorf("port %d not found", port)
	}
	if !p.Enabled {
		return fmt.Errorf("port %d đang bị tắt", port)
	}
	if p.ForwardTarget != nil {
		return nil
	}
	lease, err := s.repo.GetVPNLease(ctx, p.VPNLeaseID)
	if err != nil || lease == nil {
		return fmt.Errorf("không tìm thấy VPN lease %q cho port %d", p.VPNLeaseID, port)
	}
	allProxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return err
	}
	s.rtMu.Lock()
	rt := s.runtimes[port]
	alreadyActive := rt != nil && (rt.slot != nil || rt.state == model.VPNStateQueued || rt.state == model.VPNStateConnecting || rt.state == model.VPNStateVerifying)
	if alreadyActive {
		s.rtMu.Unlock()
		return nil
	}
	// Enforce lease seat_budget across currently active tunnels so waking a failed/sleeping port cannot exceed budget.
	activeSeats := 0
	for _, op := range allProxies {
		if op.Port == port || !op.Enabled || op.ForwardTarget != nil || op.VPNLeaseID != lease.ID {
			continue
		}
		if ort := s.runtimes[op.Port]; ort != nil {
			if ort.slot != nil || ort.state == model.VPNStateQueued || ort.state == model.VPNStateConnecting || ort.state == model.VPNStateVerifying || ort.state == model.VPNStateOnline || ort.state == model.VPNStateRetrying {
				activeSeats++
			}
		}
	}
	s.rtMu.Unlock()
	if activeSeats >= lease.SeatBudget {
		return fmt.Errorf("không thể đánh thức port %d: đã đạt giới hạn seat_budget của lease (%d/%d)", port, activeSeats, lease.SeatBudget)
	}
	s.launchPortSupervisor(*p)
	return nil
}

func (s *VPNService) validateServerIPForLease(ctx context.Context, lease model.VPNAccountLease, locKey, candidate string) error {
	if candidate == "" {
		return errors.New("server_ip không được để trống")
	}
	if ip, err := netip.ParseAddr(candidate); err == nil {
		if s.ssrf != nil {
			if serr := s.ssrf.CheckAddr(ip.Unmap(), 443); serr != nil {
				return fmt.Errorf("server_ip %q bị chặn bởi chính sách SSRF: %w", candidate, serr)
			}
		}
	} else if lease.Provider != model.VPNProviderFile && lease.Provider != model.VPNProviderWARP && lease.Provider != model.VPNProviderMicroWARP {
		return fmt.Errorf("server_ip %q phải là địa chỉ IP hợp lệ", candidate)
	}

	switch lease.Provider {
	case model.VPNProviderFile:
		sec, err := fileprovider.DecodeFileSecret(lease.DerivedSecretJSON)
		if err != nil {
			return err
		}
		loc := sec.Location(lease.AccountID, lease.AccountName)
		for _, srv := range loc.Servers {
			if srv == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc danh sách server của cấu hình file", candidate)
	case model.VPNProviderNordVPN:
		loc, err := s.nordCatalog.LookupLocation(ctx, locKey)
		if err != nil {
			return err
		}
		for _, srv := range loc.Servers {
			if srv.IP == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc danh sách NordVPN cho vị trí %s", candidate, locKey)
	case model.VPNProviderExpressVPN:
		ips, err := s.expressCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return err
		}
		for _, ip := range ips {
			if ip == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc pool ExpressVPN cho vị trí %s", candidate, locKey)
	case model.VPNProviderZoogVPN:
		ips, err := s.zoogCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return err
		}
		for _, ip := range ips {
			if ip == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc pool ZoogVPN cho vị trí %s", candidate, locKey)
	case model.VPNProviderSurfshark:
		ips, err := s.surfsharkCatalog.ResolveServerIPs(ctx, locKey)
		if err != nil {
			return err
		}
		for _, ip := range ips {
			if ip == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc pool Surfshark cho vị trí %s", candidate, locKey)
	case model.VPNProviderHMA:
		var ips []string
		var hubResp struct {
			IPs []string `json:"ips"`
		}
		if err := s.callHubTunnelJSON(ctx, "/_tunnel/vpn/hma/discover", map[string]string{
			"lease_id":     lease.ID,
			"location_key": locKey,
		}, &hubResp); err == nil && len(hubResp.IPs) > 0 {
			ips = s.hmaCatalog.MergeCachedOpenVPN(locKey, hubResp.IPs)
		} else {
			ips = s.hmaCatalog.CachedOpenVPN(locKey)
		}
		for _, ip := range ips {
			if ip == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc pool HMA cho vị trí %s", candidate, locKey)
	case model.VPNProviderWARP:
		var endpoints []string
		if strings.TrimSpace(lease.DerivedSecretJSON) == "" && strings.HasPrefix(lease.ID, model.AutoWARPLeasePrefix) {
			if customEp := strings.TrimSpace(lease.Meta["custom_endpoint"]); customEp != "" {
				endpoints = []string{customEp}
			} else {
				endpoints = warp.DefaultAnycastEndpoints
			}
		} else {
			sec, err := warp.DecodeWARPSecret(lease.DerivedSecretJSON)
			if err != nil {
				return err
			}
			endpoints = sec.Endpoints
		}
		candHost := candidate
		if h, _, serr := net.SplitHostPort(candidate); serr == nil {
			candHost = h
		}
		if ip, perr := netip.ParseAddr(candHost); perr == nil && s.ssrf != nil {
			if serr := s.ssrf.CheckAddr(ip.Unmap(), 2408); serr != nil {
				return fmt.Errorf("server_ip %q bị chặn bởi chính sách SSRF: %w", candidate, serr)
			}
		}
		for _, ep := range endpoints {
			if ep == candidate {
				return nil
			}
			if h, _, serr := net.SplitHostPort(ep); serr == nil && h == candidate {
				return nil
			}
		}
		return fmt.Errorf("server_ip %q không thuộc danh sách endpoint Cloudflare WARP", candidate)
	case model.VPNProviderMicroWARP:
		sec, err := microwarp.DecodeMicroWARPSecret(lease.DerivedSecretJSON)
		if err != nil {
			return err
		}
		if candidate == sec.SocksAddr {
			return nil
		}
		return fmt.Errorf("server_ip %q không khớp địa chỉ MicroWARP sidecar (%s)", candidate, sec.SocksAddr)
	default:
		return fmt.Errorf("provider VPN không hỗ trợ: %s", lease.Provider)
	}
}

// WakePortAndWait is invoked by proxyengine when a client connects to a sleeping VPN port.
// It wakes the port once (coalescing concurrent requests) and waits until verified online.
func (s *VPNService) WakePortAndWait(ctx context.Context, port int) (*proxyengine.UpstreamTarget, error) {
	s.rtMu.Lock()
	rt := s.runtimes[port]
	if rt != nil && rt.slot != nil && rt.slot.upstream != nil {
		up := rt.slot.upstream
		s.rtMu.Unlock()
		return up, nil
	}
	state := ""
	if rt != nil {
		state = rt.state
	}
	s.rtMu.Unlock()

	if state == model.VPNStateSleeping {
		if err := s.WakePort(ctx, port); err != nil {
			return nil, err
		}
	} else if state != model.VPNStateQueued && state != model.VPNStateConnecting && state != model.VPNStateVerifying {
		return nil, fmt.Errorf("vpn tunnel on port %d is not ready (state=%s)", port, fallback(state, "stopped"))
	}

	waitTimeout := s.cfg.StartupTimeout + 5*time.Second
	if waitTimeout < 10*time.Second {
		waitTimeout = 10 * time.Second
	}
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		s.rtMu.Lock()
		cur := s.runtimes[port]
		if cur != nil && cur.slot != nil && cur.slot.upstream != nil {
			up := cur.slot.upstream
			s.rtMu.Unlock()
			return up, nil
		}
		if cur != nil && (cur.state == model.VPNStateFailed || cur.state == model.VPNStateStopped) {
			errMsg := cur.lastError
			s.rtMu.Unlock()
			return nil, fmt.Errorf("vpn tunnel on port %d failed to wake: %s", port, errMsg)
		}
		s.rtMu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("quá thời gian đánh thức tunnel VPN trên port %d", port)
}

// --- Scheduler, Stats Push & IPv4 Watchdog ---

func (s *VPNService) runVPNScheduler(ctx context.Context) {
	autoRotTicker := time.NewTicker(30 * time.Second)
	idleTicker := time.NewTicker(s.cfg.IdleCheckInterval)
	statsTicker := time.NewTicker(15 * time.Second)
	watchdogTicker := time.NewTicker(60 * time.Second)
	retentionTicker := time.NewTicker(6 * time.Hour)
	defer autoRotTicker.Stop()
	defer idleTicker.Stop()
	defer statsTicker.Stop()
	defer watchdogTicker.Stop()
	defer retentionTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-autoRotTicker.C:
			s.enforceProxyQuotas(ctx)
			s.runVPNAutoRotatePass(ctx)
		case <-idleTicker.C:
			s.runForwardExpiryPass(ctx)
			s.runVPNIdleSleepPass(ctx)
		case <-statsTicker.C:
			s.pushVPNStats(ctx, true)
		case <-watchdogTicker.C:
			s.checkIPv4Watchdog(ctx)
		case <-retentionTicker.C:
			_ = s.repo.PruneRotationLogs(ctx)
		}
	}
}

func (s *VPNService) runVPNIdleSleepPass(ctx context.Context) {
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return
	}
	defs := s.GetDefaults(ctx)
	now := time.Now()
	for _, p := range proxies {
		if !p.Enabled || p.Backend != model.BackendVPN || p.ForwardTarget != nil {
			continue
		}
		// MicroWARP direct sidecar spawns 0 sing-box processes (~0 MB overhead per port), so skip auto-sleep
		if p.VPNProvider == model.VPNProviderMicroWARP {
			continue
		}
		idleMin := p.IdleDisconnectMin
		if idleMin < 0 {
			idleMin = defs.DefaultIdleDisconnectMin
		}
		if idleMin <= 0 {
			continue
		}

		s.rtMu.Lock()
		rt := s.runtimes[p.Port]
		isOnline := rt != nil && rt.state == model.VPNStateOnline && rt.slot != nil && !rt.rotating
		onlineSince := time.Time{}
		if rt != nil {
			onlineSince = rt.onlineSince
		}
		s.rtMu.Unlock()
		if !isOnline {
			continue
		}

		active, lastAct, ok := s.engine.PortActivity(p.Port)
		if !ok || active > 0 {
			continue
		}
		ref := lastAct
		if onlineSince.After(ref) {
			ref = onlineSince
		}
		if now.Sub(ref) >= time.Duration(idleMin)*s.cfg.IdleMinuteUnit {
			s.logger.Info("putting idle VPN port to sleep to free RAM & VPN seat", "port", p.Port, "idle_min", idleMin)
			_ = s.sleepPort(ctx, p.Port, "", p.ID)
		}
	}
}

func (s *VPNService) runVPNAutoRotatePass(ctx context.Context) {
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return
	}
	defs := s.GetDefaults(ctx)
	now := time.Now().UTC()
	var due []int
	ids := make(map[int]string)
	for _, p := range proxies {
		rotMin := p.AutoRotateMin
		if rotMin < 0 {
			rotMin = defs.DefaultAutoRotateMin
		}
		if !p.Enabled || p.ForwardTarget != nil || rotMin <= 0 {
			continue
		}
		// Never wastefully wake a sleeping VPN tunnel just to rotate it!
		s.rtMu.Lock()
		rt := s.runtimes[p.Port]
		isSleeping := rt != nil && rt.state == model.VPNStateSleeping
		s.rtMu.Unlock()
		if isSleeping {
			continue
		}
		last := p.CreatedAt
		if p.LastRotatedAt != nil {
			last = *p.LastRotatedAt
		}
		if now.Sub(last) >= time.Duration(rotMin)*time.Minute {
			due = append(due, p.Port)
			ids[p.Port] = p.ID
		}
	}
	if len(due) > 0 {
		_, _ = s.RotateVPNProxiesAsync(ctx, model.RotateRequest{
			Ports:  due,
			ProxyIDs: ids,
			Reason: "auto-rotate",
		})
	}
}

// CollectVPNStats merges proxyengine traffic counters with live VPN runtime health states.
func (s *VPNService) CollectVPNStats(all bool) []model.ProxyStats {
	base := s.engine.CollectStats(all)
	byPort := make(map[int]model.ProxyStats, len(base))
	for _, st := range base {
		byPort[st.Port] = st
	}

	s.rtMu.Lock()
	for port, rt := range s.runtimes {
		st, ok := byPort[port]
		if !ok {
			st = model.ProxyStats{Port: port, ProxyID: rt.proxyID, UpdatedAt: rt.updatedAt}
		}
		if rt.proxyID != "" && st.ProxyID != rt.proxyID {
			continue
		}
		st.VPNState = rt.state
		st.ExitIP = rt.exitIP
		st.ExitCountry = rt.exitCountry
		st.LatencyMs = rt.latencyMs
		st.LastError = rt.lastError
		st.RetryAt = rt.retryAt
		if !rt.updatedAt.IsZero() {
			st.UpdatedAt = rt.updatedAt
		}
		byPort[port] = st
	}
	s.rtMu.Unlock()

	out := make([]model.ProxyStats, 0, len(byPort))
	for _, st := range byPort {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func (s *VPNService) pushVPNStats(ctx context.Context, all bool) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	s.ipv4Mu.RLock()
	ipv4 := s.ipv4Public
	s.ipv4Mu.RUnlock()

	_ = cli.PushToHub(ctx, "/_tunnel/stats", model.StatsPushMessage{
		NodeID:      nodeID,
		ActiveConns: s.engine.GlobalActiveConns(),
		IPv4Public:  ipv4,
		Stats:       s.CollectVPNStats(all),
	})
}

func (s *VPNService) checkIPv4Watchdog(ctx context.Context) {
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if hubURL == "" {
		return
	}
	httpCli := tunnel.NewTCP4HTTPClient(8*time.Second, s.cfg.InsecureSkipVerify)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(hubURL, "/")+"/api/v1/echo", nil)
	if err != nil {
		return
	}
	resp, err := httpCli.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if err != nil {
		return
	}
	var payload struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &payload) != nil || payload.IP == "" {
		return
	}
	parsed, err := netip.ParseAddr(strings.TrimSpace(payload.IP))
	if err != nil || !parsed.Unmap().Is4() {
		return
	}
	observed := parsed.Unmap().String()

	s.ipv4Mu.Lock()
	if observed == s.ipv4Public {
		s.pendingV4 = ""
		s.pendingHit = 0
		s.ipv4Mu.Unlock()
		return
	}
	if observed == s.pendingV4 {
		s.pendingHit++
	} else {
		s.pendingV4 = observed
		s.pendingHit = 1
	}
	confirmed := s.pendingHit >= 2
	if confirmed {
		s.ipv4Public = observed
		s.pendingV4 = ""
		s.pendingHit = 0
	}
	s.ipv4Mu.Unlock()

	if confirmed {
		_ = s.repo.SetMeta(ctx, "ipv4_public", observed)
		s.refreshSSRFLocalIPs()
		s.tunnelMu.RLock()
		cli := s.tunnelCli
		s.tunnelMu.RUnlock()
		if cli != nil && cli.IsConnected() {
			nodeID, _ := s.repo.GetMeta(ctx, "node_id")
			_ = cli.PushToHub(ctx, "/_tunnel/ipv4", map[string]string{
				"node_id":     nodeID,
				"ipv4_public": observed,
			})
		}
	}
}

// --- Enrollment, Restore, Snapshot & Export ---

// Enroll registers this VPN Node with the Central Hub with node_kind="vpn".
func (s *VPNService) Enroll(ctx context.Context, hubURL, token string) (*model.EnrollResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || token == "" {
		return nil, errors.New("hub_url and enroll token are required")
	}
	if err := tunnel.ValidateHubURL(hubURL, s.cfg.AllowInsecureHub); err != nil {
		return nil, err
	}
	st := s.Status(ctx)
	reqBody := model.EnrollRequest{
		Token:          token,
		NodeKind:       model.NodeKindVPN,
		PublicKeyB64:   s.PublicKeyB64(),
		MachineID:      s.machineID,
		BootID:         s.bootID,
		IPv4Public:     st.IPv4Public,
		IPv4LAN:        st.IPv4LAN,
		Driver:         st.Driver,
		SingBoxVersion: s.getSingBoxVersion(),
		Iface:          st.Iface,
		PortStart:      st.PortStart,
		MaxProxies:     st.MaxProxies,
		Version:        Version,
	}
	b, _ := json.Marshal(reqBody)
	cli := tunnel.NewTCP4HTTPClient(15*time.Second, s.cfg.InsecureSkipVerify)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/api/v1/agent/enroll", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("vpn enroll request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hub enroll failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out model.EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	_ = s.repo.SetMeta(ctx, "node_id", out.NodeID)
	_ = s.repo.SetMeta(ctx, "name", out.Name)
	_ = s.repo.SetMeta(ctx, "hub_url", hubURL)
	if out.PortStart >= 1024 && out.MaxProxies >= 1 {
		_ = s.repo.SetMeta(ctx, "port_start", strconv.Itoa(out.PortStart))
		_ = s.repo.SetMeta(ctx, "max_proxies", strconv.Itoa(out.MaxProxies))
	}
	_ = s.StartTunnelIfEnrolled(context.Background())
	return &out, nil
}

// RestoreFromHub rebinds a rebuilt VPN VPS to an existing node_id using a single-use Restore Token (F6).
// Restored VPN ports are bound with kill-switch active (upstream=nil) and automatically brought up
// once Hub syncs the node's VPN leases over the newly established yamux tunnel.
func (s *VPNService) RestoreFromHub(ctx context.Context, hubURL, nodeID, restoreToken string) (*model.RestoreNodeResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || nodeID == "" || restoreToken == "" {
		return nil, errors.New("hub_url, node_id, and restore_token are required")
	}
	if err := tunnel.ValidateHubURL(hubURL, s.cfg.AllowInsecureHub); err != nil {
		return nil, err
	}

	// M6: Generate new keypair in memory ONLY; persist atomically only after Hub accepts 2xx!
	pub, priv, err := auth.GenerateEd25519Key()
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()

	reqBody := model.RestoreNodeRequest{
		NodeID:       nodeID,
		RestoreToken: restoreToken,
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		MachineID:    s.machineID,
		BootID:       s.bootID,
		IPv4Public:   ipv4Pub,
	}
	b, _ := json.Marshal(reqBody)
	cli := tunnel.NewTCP4HTTPClient(30*time.Second, s.cfg.InsecureSkipVerify)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, hubURL+"/api/v1/agent/restore", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("vpn restore request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hub restore failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out model.RestoreNodeResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}

	// Hub accepted restore -> atomically persist new identity.key before adopting in memory (M6)
	if err := auth.SaveEd25519KeyAtomic(filepath.Join(s.cfg.DataDir, "identity.key"), priv); err != nil {
		return nil, fmt.Errorf("persist ed25519 key: %w", err)
	}
	s.keyMu.Lock()
	s.pubKey = pub
	s.privKey = priv
	s.keyMu.Unlock()

	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	_ = s.repo.SetMeta(ctx, "node_id", out.NodeID)
	_ = s.repo.SetMeta(ctx, "name", out.Name)
	_ = s.repo.SetMeta(ctx, "hub_url", hubURL)
	if out.PortStart >= 1024 && out.MaxProxies >= 1 {
		_ = s.repo.SetMeta(ctx, "port_start", strconv.Itoa(out.PortStart))
		_ = s.repo.SetMeta(ctx, "max_proxies", strconv.Itoa(out.MaxProxies))
	}

	restored := make([]model.Proxy, 0, len(out.Proxies))
	var localManagedToStart []model.Proxy
	sort.Slice(out.Proxies, func(i, j int) bool { return out.Proxies[i].Port < out.Proxies[j].Port })
	for _, p := range out.Proxies {
		if p.Backend == "" {
			p.Backend = model.BackendVPN
		}
		// Forward overrides hold node-encrypted secrets only in local node.db, so on VPS rebuild
		// always restore cleanly back to the port's underlying VPN configuration.
		p.ForwardTarget = nil
		isLocalLease := false
		if strings.HasPrefix(p.VPNLeaseID, model.AutoWARPLeasePrefix) {
			isLocalLease = true
			_ = s.repo.UpsertLocalVPNLease(ctx, model.VPNAccountLease{
				ID:             p.VPNLeaseID,
				AccountID:      p.VPNLeaseID,
				AccountName:    fmt.Sprintf("WARP Auto :%d", p.Port),
				Provider:       model.VPNProviderWARP,
				SeatBudget:     2,
				PartitionIndex: 0,
				PartitionTotal: 1,
				Owner:          "node",
				Meta:           map[string]string{"mode": "auto-warp"},
			})
		} else if strings.HasPrefix(p.VPNLeaseID, model.LocalMicroWARPLeasePrefix) {
			if mwSec, verr := microwarp.Validate(p.VPNServerIP, "", "", "masque", "CF", "MicroWARP Sidecar"); verr == nil {
				if rawSec, merr := json.Marshal(mwSec); merr == nil {
					isLocalLease = true
					_ = s.repo.UpsertLocalVPNLease(ctx, model.VPNAccountLease{
						ID:                p.VPNLeaseID,
						AccountID:         p.VPNLeaseID,
						AccountName:       fmt.Sprintf("MicroWARP %s", mwSec.SocksAddr),
						Provider:          model.VPNProviderMicroWARP,
						SeatBudget:        2,
						PartitionIndex:    0,
						PartitionTotal:    1,
						Owner:             "node",
						Meta:              map[string]string{"mode": "local-microwarp", "protocol": mwSec.Protocol, "socks_addr": mwSec.SocksAddr},
						DerivedSecretJSON: string(rawSec),
					})
				}
			}
		}
		if p.Enabled {
			if err := s.engine.UpsertProxyWithUpstream(p, nil); err != nil {
				s.logger.Warn("vpn restore bind port failed", "port", p.Port, "err", err)
			}
			if isLocalLease {
				s.setRuntimeState(p.Port, model.VPNStateQueued, "", "", 0, "", nil)
				localManagedToStart = append(localManagedToStart, p)
			} else {
				s.setRuntimeState(p.Port, model.VPNStateStopped, "", "", 0, "đang chờ Hub đồng bộ lease VPN...", nil)
			}
		}
		restored = append(restored, p)
	}
	if _, err := s.repo.UpsertProxiesBatch(ctx, restored); err != nil {
		return nil, err
	}
	for _, p := range localManagedToStart {
		s.launchPortSupervisor(p)
	}
	_ = s.StartTunnelIfEnrolled(context.Background())
	out.Proxies = restored
	return &out, nil
}

// ensureAutoWARPSecret lazily registers a dedicated Cloudflare WARP Free device for a node-owned
// auto-warp:<port> lease if it has not been registered yet, serializing calls with pacing to avoid 429s.
func (s *VPNService) ensureAutoWARPSecret(ctx context.Context, lease *model.VPNAccountLease) error {
	if lease == nil || lease.Provider != model.VPNProviderWARP {
		return nil
	}
	if strings.TrimSpace(lease.DerivedSecretJSON) != "" {
		return nil
	}
	if !strings.HasPrefix(lease.ID, model.AutoWARPLeasePrefix) {
		return errors.New("warp: lease thiếu thông tin xác thực")
	}

	s.warpRegMu.Lock()
	defer s.warpRegMu.Unlock()

	// Double-check DB in case another goroutine already completed registration.
	if fresh, err := s.repo.GetVPNLease(ctx, lease.ID); err == nil && fresh != nil && strings.TrimSpace(fresh.DerivedSecretJSON) != "" {
		lease.DerivedSecretJSON = fresh.DerivedSecretJSON
		return nil
	}

	if s.cfg.WARPRegInterval > 0 && !s.lastWARPReg.IsZero() {
		if wait := s.cfg.WARPRegInterval - time.Since(s.lastWARPReg); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	customEp := ""
	if lease.Meta != nil {
		customEp = strings.TrimSpace(lease.Meta["custom_endpoint"])
	}
	sec, err := warp.RegisterDevice(ctx, s.warpHTTPClient, s.cfg.WARPAPIBase, "", customEp)
	s.lastWARPReg = time.Now()
	if err != nil {
		return fmt.Errorf("auto-warp đăng ký thiết bị thất bại: %w", err)
	}
	raw, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	if err := s.repo.UpdateVPNLeaseSecret(ctx, lease.ID, string(raw)); err != nil {
		return fmt.Errorf("lưu auto-warp secret thất bại: %w", err)
	}
	lease.DerivedSecretJSON = string(raw)
	s.logger.Info("auto-registered Cloudflare WARP device for port lease",
		"lease_id", lease.ID, "client_id", sec.ClientID, "endpoint", customEp)
	return nil
}

// WriteSnapshotGzip streams a consistent WAL read-TX snapshot of all VPN proxies.
func (s *VPNService) WriteSnapshotGzip(ctx context.Context, w io.Writer) error {
	epoch, rev, proxies, err := s.repo.SnapshotAllProxies(ctx)
	if err != nil {
		return err
	}
	status := s.Status(ctx)
	status.DBEpoch = epoch
	status.Rev = rev

	gz := gzip.NewWriter(w)
	defer gz.Close()

	const pageSize = 500
	totalPages := (len(proxies) + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}

	enc := json.NewEncoder(gz)
	for page := 0; page < totalPages; page++ {
		start := page * pageSize
		end := min(start+pageSize, len(proxies))
		var chunk []model.Proxy
		if start < len(proxies) {
			chunk = proxies[start:end]
		}
		sp := model.SnapshotPage{
			DBEpoch:    epoch,
			Rev:        rev,
			Page:       page + 1,
			TotalPages: totalPages,
			Proxies:    chunk,
		}
		if page == 0 {
			sp.Node = status
		}
		if err := enc.Encode(sp); err != nil {
			return err
		}
	}
	return gz.Close()
}

// ExportProxies renders local VPN proxies in standard proxy list formats.
func (s *VPNService) ExportProxies(ctx context.Context, format, hostOverride string) (string, error) {
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return "", err
	}
	host := hostOverride
	if host == "" {
		s.ipv4Mu.RLock()
		host = s.ipv4Public
		s.ipv4Mu.RUnlock()
	}
	if format == "json" {
		b, err := json.MarshalIndent(proxies, "", "  ")
		return string(b), err
	}
	var sb strings.Builder
	for _, p := range proxies {
		if !p.Enabled {
			continue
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
	return sb.String(), nil
}

// --- HTTP / Unix Socket Control Server & Hub RPC Handler ---

func (s *VPNService) HubRPCHandler() http.Handler {
	mux := s.buildMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-V6Node-Source", "hub")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *VPNService) LocalCLIHandler() http.Handler {
	mux := s.buildMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-V6Node-Source")
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

// ServeLocalSocket exposes local CLI HTTP API on Unix socket (0600 + SO_PEERCRED) or loopback tcp://127.0.0.1:port.
func (s *VPNService) ServeLocalSocket(ctx context.Context, socketPath string) (net.Listener, error) {
	if socketPath == "" {
		socketPath = DefaultVPNSocketPath(s.cfg.DataDir)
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
			return nil, fmt.Errorf("create vpn socket dir: %w", err)
		}
		_ = os.Remove(socketPath)
		ln, err = net.Listen("unix", socketPath)
		if err == nil {
			_ = os.Chmod(socketPath, 0o600)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("listen vpn socket %s: %w", socketPath, err)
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
			s.logger.Warn("vpn local socket stopped", "err", err)
		}
	}()
	return wrappedLn, nil
}

func (s *VPNService) buildMux() *http.ServeMux {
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

	mux.HandleFunc("POST /agent/v1/proxies/{port}/wake", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		if err := s.WakePort(r.Context(), port); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"port": port, "status": "waking"})
	})

	mux.HandleFunc("POST /agent/v1/proxies/{port}/sleep", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		if err := s.SleepPort(r.Context(), port, ""); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"port": port, "status": "sleeping"})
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

	mux.HandleFunc("GET /agent/v1/vpn/leases", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.repo.ListVPNLeases(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		// Never leak derived secrets on read endpoints
		for i := range list {
			list[i].DerivedSecretJSON = ""
		}
		if list == nil {
			list = []model.VPNAccountLease{}
		}
		writeJSON(w, http.StatusOK, list)
	})

	mux.HandleFunc("PUT /agent/v1/vpn/leases/sync", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Leases []model.VPNAccountLease `json:"leases"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.SyncHubLeases(r.Context(), body.Leases); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"synced": len(body.Leases)})
	})

	mux.HandleFunc("GET /agent/v1/vpn/locations", func(w http.ResponseWriter, r *http.Request) {
		locs, err := s.ListLocationsForLease(r.Context(), r.URL.Query().Get("lease_id"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if locs == nil {
			locs = []model.VPNLocation{}
		}
		writeJSON(w, http.StatusOK, locs)
	})

	mux.HandleFunc("POST /agent/v1/vpn/proxies", func(w http.ResponseWriter, r *http.Request) {
		var req model.CreateVPNProxyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.CreateVPNProxies(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, res)
	})

	mux.HandleFunc("POST /agent/v1/vpn/proxies/{port}/source", func(w http.ResponseWriter, r *http.Request) {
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
		res, err := s.SwitchProxySource(r.Context(), port, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("PUT /agent/v1/vpn/proxies/{port}/forward", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		var req model.AgentSetForwardRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.SetProxyForward(r.Context(), port, req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	mux.HandleFunc("DELETE /agent/v1/vpn/proxies/{port}/forward", func(w http.ResponseWriter, r *http.Request) {
		port, err := strconv.Atoi(r.PathValue("port"))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid port")
			return
		}
		res, err := s.ClearProxyForward(r.Context(), port)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})

	// H3: VPN rotate is asynchronous and always returns HTTP 202 Accepted immediately!
	mux.HandleFunc("POST /agent/v1/proxies/rotate", func(w http.ResponseWriter, r *http.Request) {
		var req model.RotateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.RotateVPNProxiesAsync(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, res)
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

func detectLocalIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "127.0.0.1"
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func locationCountryCode(locKey string) string {
	// nordvpn:US-NEW-YORK -> US | hma:US-NY-NYC -> US | expressvpn:US-NEW-YORK -> US | zoogvpn:US-EAST -> US | surfshark:jp-tok -> JP
	if strings.HasPrefix(locKey, "warp:") || strings.HasPrefix(locKey, "microwarp:") {
		return "CF"
	}
	for _, pfx := range []string{"nordvpn:", "hma:", "expressvpn:", "zoogvpn:", "surfshark:"} {
		if strings.HasPrefix(locKey, pfx) {
			rest := strings.TrimPrefix(locKey, pfx)
			if len(rest) == 2 {
				return strings.ToUpper(rest)
			}
			if idx := strings.IndexByte(rest, '-'); idx == 2 {
				return strings.ToUpper(rest[:2])
			}
		}
	}
	return ""
}
