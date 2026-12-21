package agent

import (
	"bufio"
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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/db"
	"v6node/internal/logbuf"
	"v6node/internal/model"
	"v6node/internal/netmgr"
	"v6node/internal/proxyengine"
	"v6node/internal/tunnel"
)

// Version is stamped at build time via -ldflags "-X v6node/internal/agent.Version=v1.x.y".
var Version = "2.1.1"

// Config configures the VPS Node daemon.
type Config struct {
	DataDir            string
	SocketPath         string
	DriverMode         string // auto | routed | onlink | mock
	Iface              string
	IPv6Subnet         string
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
	PrefixSettleWait   time.Duration // Debounce wait to confirm dynamic IPv6 prefix stability before mass rebind (default 10s in production, 0 in mock unless set)
	InitialDriver      netmgr.NetDriver
	UpgradeDriverFn    func(ctx context.Context) (netmgr.NetDriver, error)
	Logger             *slog.Logger
}

// Service coordinates SQLite state, Linux NetMgr + Reconciler, Native Proxy Engine, and Hub tunnel.
type Service struct {
	cfg        Config
	logger     *slog.Logger
	logBuf     *logbuf.RingBuffer
	repo       *db.NodeRepo
	driver     *netmgr.SwappableDriver
	reconciler *netmgr.Reconciler
	ssrf       *proxyengine.SSRFGuard
	dialer     *proxyengine.EgressDialer
	engine     *proxyengine.Engine

	keyMu     sync.RWMutex
	pubKey    ed25519.PublicKey
	privKey   ed25519.PrivateKey
	machineID string
	bootID    string
	startedAt time.Time

	applyMu             sync.Mutex
	rebindMu            sync.Mutex
	prefixSettleWait    time.Duration
	lastCommittedSubnet netip.Prefix
	ipv4Mu              sync.RWMutex
	ipv4Public string
	pendingV4  string
	pendingHit int

	tunnelMu     sync.RWMutex
	tunnelCli    *tunnel.AgentClient
	tunnelCancel context.CancelFunc

	ssrfDebounce atomic.Bool
}

// NewService initializes all components for a VPS Node.
func NewService(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "/var/lib/v6node"
	}
	if cfg.PortStart <= 0 {
		cfg.PortStart = 60000
	}
	if cfg.MaxProxies <= 0 {
		cfg.MaxProxies = 1000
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
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	repo, err := db.OpenNodeRepo(filepath.Join(cfg.DataDir, "node.db"))
	if err != nil {
		return nil, err
	}

	// Load or generate Ed25519 identity key (0600)
	pub, priv, err := auth.LoadOrCreateEd25519Key(filepath.Join(cfg.DataDir, "identity.key"))
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("identity key: %w", err)
	}

	// Initialize NetDriver (mock, injected, linux netlink, or automatic ipv4-only fallback when IPv6 is not yet available)
	var rawDriver netmgr.NetDriver
	if cfg.InitialDriver != nil {
		rawDriver = cfg.InitialDriver
	} else if cfg.DriverMode == model.DriverMock {
		rawDriver, err = netmgr.NewMockNetDriver(cfg.IPv6Subnet, "", "127.0.0.1")
		if err != nil {
			_ = repo.Close()
			return nil, fmt.Errorf("init net driver (%s): %w", cfg.DriverMode, err)
		}
	} else {
		rawDriver, err = netmgr.NewLinuxDriverWithTimeout(ctx, cfg.DriverMode, cfg.Iface, cfg.IPv6Subnet, 3*time.Second)
		if err != nil {
			cfg.Logger.Warn("no usable IPv6 route/prefix detected at startup; starting in ipv4-only fallback mode (will auto-upgrade when IPv6 becomes available)",
				"mode", cfg.DriverMode, "iface", cfg.Iface, "err", err)
			rawDriver = netmgr.NewIPv4OnlyDriver(cfg.Iface, err.Error())
		}
	}
	driver := netmgr.NewSwappableDriver(rawDriver)

	// Initialize persisted quota defaults if not already stored
	if v, _ := repo.GetMeta(ctx, "port_start"); v == "" {
		if err := netmgr.ValidatePortRange(cfg.PortStart, cfg.MaxProxies); err != nil {
			_ = driver.Close()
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
	if cfg.DriverMode == model.DriverMock {
		// Allow local testing in mock mode only when explicitly opted-in via env
		if os.Getenv("V6NODE_ALLOW_LOOPBACK_TEST") == "1" {
			ssrf.SetAllowLoopbackForTests(true)
		}
	}
	dialer := proxyengine.NewEgressDialer(ssrf, nil, driver.UsesFreebind())
	if cfg.DriverMode == model.DriverMock {
		dialer.MockLocalBypass = true
	}

	eng := proxyengine.NewEngine(dialer, proxyengine.EngineConfig{
		ListenHost:       cfg.ListenHost,
		HandshakeTimeout: 10 * time.Second,
		IdleTimeout:      time.Duration(cfg.IdleTimeoutSec) * time.Second,
		GraceDrain:       time.Duration(cfg.GraceDrainSec) * time.Second,
		MaxConnsGlobal:   cfg.MaxConnsGlobal,
		MaxConnsPerPort:  cfg.MaxConnsPerPort,
		ZeroCopy:         cfg.ZeroCopy,
		ClientAllowlist:  cfg.ClientAllowlist,
	})

	rec := netmgr.NewReconciler(driver, repo, cfg.Logger)

	ipv4Pub := cfg.IPv4Public
	if ipv4Pub == "" {
		ipv4Pub, _ = repo.GetMeta(ctx, "ipv4_public")
	}
	if ipv4Pub == "" {
		ipv4Pub = driver.Info().IPv4LAN
	}

	settleWait := cfg.PrefixSettleWait
	if settleWait < 0 {
		settleWait = 0
	} else if settleWait == 0 && cfg.DriverMode != model.DriverMock {
		settleWait = 10 * time.Second
	}

	var initSubnet netip.Prefix
	if driver.Mode() != model.DriverIPv4Only {
		initSubnet = driver.Info().IPv6Subnet
	}

	return &Service{
		cfg:                 cfg,
		logger:              cfg.Logger,
		logBuf:              logBuf,
		repo:                repo,
		driver:              driver,
		reconciler:          rec,
		ssrf:                ssrf,
		dialer:              dialer,
		engine:              eng,
		pubKey:              pub,
		privKey:             priv,
		machineID:           tunnel.ReadMachineID(cfg.DataDir),
		bootID:              tunnel.ReadBootID(),
		startedAt:           time.Now(),
		prefixSettleWait:    settleWait,
		lastCommittedSubnet: initSubnet,
		ipv4Public:          ipv4Pub,
	}, nil
}

// Start boots the network driver, reconciles IPv6 addrs, binds all enabled proxies,
// and starts background loops (reconciler, scheduler, Hub tunnel if enrolled).
func (s *Service) Start(ctx context.Context) error {
	if err := s.driver.Setup(ctx); err != nil {
		return fmt.Errorf("net driver setup: %w", err)
	}
	// If ISP/router changed the IPv6 prefix while VPS was powered off, rebind stale proxies on boot.
	if s.hasUsableIPv6() {
		if nRebound, err := s.rebindStaleIPv6Locked(ctx, "boot-prefix-changed", false); err != nil {
			s.logger.Warn("boot prefix rebind completed with warnings", "err", err)
		} else if nRebound > 0 {
			s.logger.Info("rebound IPv6 proxies to new subnet on boot", "count", nRebound, "subnet", s.driver.Info().IPv6Subnet.String())
		}
		s.rebindMu.Lock()
		s.lastCommittedSubnet = s.driver.Info().IPv6Subnet
		s.rebindMu.Unlock()

		if err := s.reconciler.ReconcileOnce(ctx); err != nil {
			s.logger.Warn("initial reconcile completed with warnings", "err", err)
		}
	}
	s.refreshSSRFLocalIPs()
	s.enforceProxyQuotas(ctx)

	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return fmt.Errorf("load proxies: %w", err)
	}
	canV6 := s.hasUsableIPv6()
	for _, p := range proxies {
		if !p.Enabled {
			continue
		}
		if canV6 && p.EgressIP != "" && !p.SharedBase {
			if ip, err := netip.ParseAddr(p.EgressIP); err == nil && ip.Unmap().Is6() {
				_ = s.reconciler.AcquireIP(ctx, p.Port, ip.Unmap())
			}
		}
		if err := s.engine.UpsertProxy(p); err != nil {
			s.logger.Error("failed to start listener on boot", "port", p.Port, "err", err)
		}
	}
	s.refreshSSRFLocalIPs()

	go s.reconciler.Run(ctx)
	go s.runScheduler(ctx)

	// Auto-connect to Central Hub if already enrolled
	if err := s.StartTunnelIfEnrolled(ctx); err != nil {
		s.logger.Warn("tunnel start skipped", "err", err)
	}
	return nil
}

// StartTunnelIfEnrolled starts (or restarts) the outbound WSS+yamux tunnel if node_id & hub_url are configured.
func (s *Service) StartTunnelIfEnrolled(ctx context.Context) error {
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

	tCtx, cancel := context.WithCancel(ctx)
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
		OnConnected: func(cctx context.Context) {
			go func() {
				syncCtx, syncCancel := context.WithTimeout(cctx, 65*time.Second)
				defer syncCancel()
				rebound, _ := s.CheckAndRebindSubnet(syncCtx)
				if rebound == 0 && s.hasUsableIPv6() {
					info := s.driver.Info()
					if info.IPv6Subnet.IsValid() {
						s.pushSubnetMetaToHub(syncCtx, "", info, 0, false)
					}
				}
			}()
		},
		Logger: s.logger,
	})
	s.tunnelCli = cli
	s.tunnelCancel = cancel
	s.tunnelMu.Unlock()

	go cli.Run(tCtx)
	return nil
}

// Close shuts down the engine, tunnel, driver, and SQLite DB cleanly.
func (s *Service) Close() error {
	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	s.tunnelMu.Unlock()
	if s.engine != nil && s.repo != nil {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
		flushDirtyBandwidth(flushCtx, s.engine, s.repo, s.logger)
		flushCancel()
	}
	_ = s.engine.Close()
	_ = s.driver.Close()
	return s.repo.Close()
}

// CheckAndRebindSubnet re-probes the OS interface for NIC resets or dynamic ISP IPv6 prefix changes.
// Uses a stability settle debounce window (PrefixSettleWait, default 10s) so rapid ISP/router flaps
// within seconds coalesce into a single mass rebind instead of thrashing 1000 proxies twice.
func (s *Service) CheckAndRebindSubnet(ctx context.Context) (int, error) {
	return s.checkAndRebindSubnet(ctx, true)
}

// CheckAndRebindSubnetImmediate performs an immediate prefix refresh & rebind without waiting for
// the background settle window (used when the operator manually clicks Sync on the Hub UI).
func (s *Service) CheckAndRebindSubnetImmediate(ctx context.Context) (int, error) {
	return s.checkAndRebindSubnet(ctx, false)
}

func (s *Service) hasStaleIPv6Proxies(ctx context.Context, subnet netip.Prefix) (bool, error) {
	if !subnet.IsValid() {
		return false, nil
	}
	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return false, err
	}
	for _, p := range proxies {
		if !proxyUsesIPv6(p) {
			continue
		}
		if p.EgressIP == "" {
			return true, nil
		}
		if ip, perr := netip.ParseAddr(p.EgressIP); perr != nil || !subnet.Contains(ip.Unmap()) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) hasUsableIPv6() bool {
	if s.driver == nil || s.driver.Mode() == model.DriverIPv4Only {
		return false
	}
	info := s.driver.Info()
	return netmgr.ValidatePrefix(info.IPv6Subnet) == nil
}

func formatNetAddr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func formatNetPrefix(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

// tryUpgradeIPv6DriverLocked probes for a newly available IPv6 /64 prefix when running in ipv4-only fallback mode
// and atomically hot-upgrades the SwappableDriver without dropping active IPv4 proxy connections.
// Caller must hold rebindMu.
func (s *Service) tryUpgradeIPv6DriverLocked(ctx context.Context) (bool, error) {
	if s.hasUsableIPv6() {
		return false, nil
	}
	if s.cfg.DriverMode == model.DriverMock && s.cfg.UpgradeDriverFn == nil {
		return false, nil
	}
	var (
		newDrv netmgr.NetDriver
		err    error
	)
	if s.cfg.UpgradeDriverFn != nil {
		newDrv, err = s.cfg.UpgradeDriverFn(ctx)
	} else {
		newDrv, err = netmgr.NewLinuxDriverWithTimeout(ctx, s.cfg.DriverMode, s.cfg.Iface, s.cfg.IPv6Subnet, 2*time.Second)
	}
	if err != nil || newDrv == nil {
		return false, nil
	}
	info := newDrv.Info()
	if err := netmgr.ValidatePrefix(info.IPv6Subnet); err != nil {
		_ = newDrv.Close()
		return false, nil
	}
	if err := newDrv.Setup(ctx); err != nil {
		_ = newDrv.Close()
		return false, err
	}
	oldDrv := s.driver.Swap(newDrv)
	if oldDrv != nil {
		_ = oldDrv.Close()
	}
	s.dialer.SetFreebind(newDrv.UsesFreebind())
	s.logger.Info("IPv6 prefix became available; hot-upgraded node from ipv4-only to IPv6 driver",
		"driver", newDrv.Mode(),
		"iface", info.Iface,
		"subnet", info.IPv6Subnet.String(),
		"base", formatNetAddr(info.IPv6Base),
	)
	return true, nil
}

func (s *Service) checkAndRebindSubnet(ctx context.Context, settle bool) (int, error) {
	s.rebindMu.Lock()
	defer s.rebindMu.Unlock()

	upgraded := false
	if !s.hasUsableIPv6() {
		var upErr error
		upgraded, upErr = s.tryUpgradeIPv6DriverLocked(ctx)
		if !upgraded {
			return 0, upErr
		}
	}

	origSubnet := s.lastCommittedSubnet
	if upgraded {
		origSubnet = netip.Prefix{}
	} else if !origSubnet.IsValid() {
		origSubnet = s.driver.Info().IPv6Subnet
	}

	var (
		newInfo netmgr.NetInfo
		changed bool
		err     error
	)
	if upgraded {
		newInfo = s.driver.Info()
		changed = true
	} else {
		newInfo, changed, err = s.driver.RefreshInfo()
		if err != nil {
			return 0, err
		}
	}
	subnetDiffers := newInfo.IPv6Subnet.IsValid() && (!origSubnet.IsValid() || newInfo.IPv6Subnet != origSubnet)
	if !changed && !subnetDiffers {
		hasStale, listErr := s.hasStaleIPv6Proxies(ctx, newInfo.IPv6Subnet)
		if listErr != nil {
			return 0, listErr
		}
		if !hasStale {
			s.lastCommittedSubnet = newInfo.IPv6Subnet
			return 0, nil
		}
	}

	// Anti-Flap Debounce / Settle Window: wait until the new dynamic prefix remains unchanged for
	// PrefixSettleWait (default 10s). If the router flaps A -> B -> C within seconds, B is skipped
	// completely and all proxies rebind ONCE directly from A -> C!
	if settle && !upgraded && s.prefixSettleWait > 0 && newInfo.IPv6Subnet.IsValid() {
		candidate := newInfo.IPv6Subnet
		s.logger.Info("IPv6 prefix change detected; waiting for prefix to settle before rebinding",
			"old_subnet", origSubnet.String(),
			"candidate_subnet", candidate.String(),
			"settle_wait", s.prefixSettleWait.String(),
		)
		const maxSettleRounds = 4
		for round := 0; round < maxSettleRounds; round++ {
			timer := time.NewTimer(s.prefixSettleWait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return 0, ctx.Err()
			case <-timer.C:
			}
			recheckInfo, _, rerr := s.driver.RefreshInfo()
			if rerr != nil {
				s.logger.Warn("IPv6 prefix check unstable during settle window; deferring rebind", "err", rerr)
				return 0, rerr
			}
			if recheckInfo.IPv6Subnet == candidate {
				newInfo = recheckInfo
				break
			}
			s.logger.Info("IPv6 prefix flapped during settle window; resetting settle timer",
				"prev_candidate", candidate.String(),
				"new_candidate", recheckInfo.IPv6Subnet.String(),
			)
			candidate = recheckInfo.IPv6Subnet
			newInfo = recheckInfo
		}

		// If the prefix flapped back to the original subnet (A -> B -> A) and nothing is stale, skip rebind!
		if newInfo.IPv6Subnet == origSubnet {
			if hasStale, _ := s.hasStaleIPv6Proxies(ctx, newInfo.IPv6Subnet); !hasStale {
				s.logger.Info("IPv6 prefix reverted to original subnet during settle window; skipping rebind",
					"subnet", origSubnet.String(),
				)
				return 0, nil
			}
		}
	}

	reason := "prefix-changed"
	if upgraded {
		reason = "ipv6-available"
		// If the node previously had same-subnet IPv6 proxies before booting into ipv4-only,
		// ensure their managed_addrs are re-applied on the newly upgraded driver immediately.
		_ = s.reconciler.ReconcileOnce(ctx)
	}
	s.applyMu.Lock()
	rebound, rebindErr := s.rebindStaleIPv6Locked(ctx, reason, true)
	s.applyMu.Unlock()

	if rebindErr == nil || rebound > 0 {
		s.lastCommittedSubnet = newInfo.IPv6Subnet
	}

	if rebound > 0 || newInfo.IPv6Subnet != origSubnet || upgraded {
		s.logger.Info("dynamic IPv6 prefix change handled automatically",
			"old_subnet", formatNetPrefix(origSubnet),
			"new_subnet", formatNetPrefix(newInfo.IPv6Subnet),
			"driver", newInfo.DriverMode,
			"rebound_proxies", rebound,
		)
		s.refreshSSRFLocalIPs()
		s.pushSubnetMetaToHub(ctx, formatNetPrefix(origSubnet), newInfo, rebound, upgraded)
		s.notifyHubOutbox()
	}
	return rebound, rebindErr
}

// rebindStaleIPv6Locked regenerates egress IPv6 addresses for all proxies outside current driver subnet
// using batched OS & SQLite transactions (AcquireIPBatch + RecordRotationsBatch + ReleaseIPBatch),
// preserving 100% of ports and credentials while minimizing lock duration for 1000+ proxies.
// Caller must hold applyMu (except during Start before concurrent access begins).
func (s *Service) rebindStaleIPv6Locked(ctx context.Context, reason string, hotSwap bool) (int, error) {
	if !s.hasUsableIPv6() {
		return 0, nil
	}
	info := s.driver.Info()

	proxies, err := s.repo.ListProxies(ctx)
	if err != nil {
		return 0, err
	}
	excl := s.buildExcludeSet(ctx)

	type hotSwapItem struct {
		proxy  model.Proxy
		oldGen int64
	}
	var (
		toAcquire       []netmgr.ManagedAddrAcquire
		acquiredIPs     []netip.Addr
		rotEntries      []db.RotationBatchEntry
		swaps           []hotSwapItem
		oldIPsToRelease []netip.Addr
		firstErr        error
	)

	for _, p := range proxies {
		if !proxyUsesIPv6(p) {
			continue
		}
		needsRebind := p.EgressIP == ""
		if !needsRebind {
			addr, perr := netip.ParseAddr(p.EgressIP)
			if perr != nil || !info.IPv6Subnet.Contains(addr.Unmap()) {
				needsRebind = true
			}
		}
		if !needsRebind {
			continue
		}

		newIP, genErr := netmgr.GenerateRandom(info.IPv6Subnet, excl)
		if genErr != nil {
			if firstErr == nil {
				firstErr = genErr
			}
			continue
		}
		excl[newIP] = struct{}{}

		oldIPStr := p.EgressIP
		oldGen := p.Generation
		if oldGen <= 0 {
			oldGen = 1
		}
		p.EgressIP = newIP.String()
		p.SharedBase = false
		p.Generation = oldGen + 1

		toAcquire = append(toAcquire, netmgr.ManagedAddrAcquire{Port: p.Port, IP: newIP})
		acquiredIPs = append(acquiredIPs, newIP)
		rotEntries = append(rotEntries, db.RotationBatchEntry{Proxy: p, OldIP: oldIPStr})
		if hotSwap && p.Enabled {
			swaps = append(swaps, hotSwapItem{proxy: p, oldGen: oldGen})
		}
		if oldAddr, perr := netip.ParseAddr(oldIPStr); perr == nil && oldAddr.Unmap().Is6() {
			oldIPsToRelease = append(oldIPsToRelease, oldAddr.Unmap())
		}
	}

	rebound := 0
	if len(rotEntries) > 0 {
		if acqErr := s.reconciler.AcquireIPBatch(ctx, toAcquire); acqErr != nil {
			return 0, acqErr
		}
		if _, recErr := s.repo.RecordRotationsBatch(ctx, rotEntries, reason); recErr != nil {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = s.reconciler.ReleaseIPBatch(rbCtx, acquiredIPs)
			rbCancel()
			return 0, recErr
		}
		grace := time.Duration(0)
		if reason == "ipv6-available" {
			// Active IPv4 fallback sockets are still healthy; let them drain gracefully while new conns use IPv6.
			grace = 10 * time.Second
		}
		for _, sw := range swaps {
			_ = s.engine.RotatePort(sw.proxy, sw.oldGen, grace, nil)
		}
		rebound = len(rotEntries)
	}

	// Collect all dead old-prefix managed_addrs (deduplicated) and release in ONE OS/DB batch.
	seenRelease := make(map[netip.Addr]struct{}, len(oldIPsToRelease))
	var releaseBatch []netip.Addr
	addRelease := func(ip netip.Addr) {
		ip = ip.Unmap()
		if !ip.Is6() || info.IPv6Subnet.Contains(ip) {
			return
		}
		if _, dup := seenRelease[ip]; dup {
			return
		}
		seenRelease[ip] = struct{}{}
		releaseBatch = append(releaseBatch, ip)
	}
	for _, ip := range oldIPsToRelease {
		addRelease(ip)
	}
	if managed, merr := s.repo.ListManagedAddrs(ctx); merr == nil {
		for _, ma := range managed {
			if ip, perr := netip.ParseAddr(ma.IP); perr == nil {
				addRelease(ip)
			}
		}
	}
	if len(releaseBatch) > 0 {
		_ = s.reconciler.ReleaseIPBatch(ctx, releaseBatch)
	}
	return rebound, firstErr
}

func (s *Service) pushSubnetMetaToHub(ctx context.Context, oldSubnet string, info netmgr.NetInfo, rebound int, upgradedFromIPv4 bool) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	_ = cli.PushToHub(ctx, "/_tunnel/meta", map[string]any{
		"node_id":            nodeID,
		"driver":             info.DriverMode,
		"iface":              info.Iface,
		"old_subnet":         oldSubnet,
		"ipv6_subnet":        formatNetPrefix(info.IPv6Subnet),
		"ipv6_base":          formatNetAddr(info.IPv6Base),
		"prefix_len":         info.PrefixLen,
		"rebound_proxies":    rebound,
		"upgraded_from_ipv4": upgradedFromIPv4,
	})
}

func (s *Service) Repo() *db.NodeRepo          { return s.repo }
func (s *Service) Engine() *proxyengine.Engine { return s.engine }
func (s *Service) Driver() netmgr.NetDriver    { return s.driver.Inner() }
func (s *Service) SSRF() *proxyengine.SSRFGuard { return s.ssrf }
func (s *Service) LogBuffer() *logbuf.RingBuffer { return s.logBuf }
func (s *Service) PublicKeyB64() string {
	s.keyMu.RLock()
	pub := s.pubKey
	s.keyMu.RUnlock()
	return base64.StdEncoding.EncodeToString(pub)
}

func (s *Service) notifyHubOutbox() {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli != nil {
		cli.NotifyOutboxReady()
	}
}

func (s *Service) refreshSSRFLocalIPs() {
	ips, err := s.driver.ListLocalIPs()
	if err != nil {
		return
	}
	s.ipv4Mu.RLock()
	pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if pub != "" {
		if a, err := netip.ParseAddr(pub); err == nil {
			ips = append(ips, a)
		}
	}
	s.ssrf.SetLocalIPs(ips)
}

// scheduleSSRFLocalIPsRefresh coalesces bursty Grace Drain callbacks (e.g. 500-1000 rotations finishing together)
// into a single OS interface scan every 500ms.
func (s *Service) scheduleSSRFLocalIPsRefresh() {
	if s.ssrfDebounce.CompareAndSwap(false, true) {
		time.AfterFunc(500*time.Millisecond, func() {
			s.ssrfDebounce.Store(false)
			s.refreshSSRFLocalIPs()
		})
	}
}

func (s *Service) getQuota(ctx context.Context) (int, int) {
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

func (s *Service) isEnrolled(ctx context.Context) bool {
	id, _ := s.repo.GetMeta(ctx, "node_id")
	return id != ""
}

// Status returns the complete NodeStatus snapshot.
func (s *Service) Status(ctx context.Context) model.NodeStatus {
	info := s.driver.Info()
	ps, mp := s.getQuota(ctx)
	rev, _ := s.repo.CurrentRev(ctx)
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	name, _ := s.repo.GetMeta(ctx, "name")
	proxies, _ := s.repo.ListProxies(ctx)

	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()

	s.tunnelMu.RLock()
	hubConn := s.tunnelCli != nil && s.tunnelCli.IsConnected()
	s.tunnelMu.RUnlock()

	ipv6Base := ""
	ipv6Subnet := ""
	prefixLen := 0
	if s.hasUsableIPv6() {
		ipv6Base = formatNetAddr(info.IPv6Base)
		ipv6Subnet = formatNetPrefix(info.IPv6Subnet)
		prefixLen = info.PrefixLen
	}

	return model.NodeStatus{
		NodeID:          nodeID,
		NodeKind:        model.NodeKindIPv6,
		HostID:          s.machineID,
		Name:            name,
		Driver:          info.DriverMode,
		Iface:           info.Iface,
		IPv4LAN:         info.IPv4LAN,
		IPv4Public:      ipv4Pub,
		IPv6Base:        ipv6Base,
		IPv6Subnet:      ipv6Subnet,
		PrefixLen:       prefixLen,
		PortStart:       ps,
		MaxProxies:      mp,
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

// UpdateQuota enforces single-owner quota control: after enroll, Hub owns quota unless --force-local + audit.
// When called remotely from Hub, port_start is locked to prevent UFW / ip_local_reserved_ports drift,
// and the new range must continue covering all currently allocated proxies.
func (s *Service) UpdateQuota(ctx context.Context, portStart, maxProxies int, fromHub, forceLocal bool) error {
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

// GetDefaults returns node-wide default auto-rotate settings persisted in node_meta.
func (s *Service) GetDefaults(ctx context.Context) model.NodeDefaults {
	var d model.NodeDefaults
	if v, _ := s.repo.GetMeta(ctx, "default_auto_rotate_min"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			d.DefaultAutoRotateMin = n
		}
	}
	return d
}

// UpdateDefaults updates node-wide default auto-rotate settings (and optionally resets existing ports to inherit).
func (s *Service) UpdateDefaults(ctx context.Context, req model.NodeDefaults) (model.NodeDefaults, int64, error) {
	if req.DefaultAutoRotateMin < 0 {
		return model.NodeDefaults{}, 0, errors.New("default_auto_rotate_min không được âm")
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if err := s.repo.SetMeta(ctx, "default_auto_rotate_min", strconv.Itoa(req.DefaultAutoRotateMin)); err != nil {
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

func (s *Service) buildExcludeSet(ctx context.Context) map[netip.Addr]struct{} {
	excl := make(map[netip.Addr]struct{})
	info := s.driver.Info()
	if info.IPv6Base.IsValid() {
		excl[info.IPv6Base.Unmap()] = struct{}{}
	}
	if info.GatewayV6.IsValid() {
		excl[info.GatewayV6.Unmap()] = struct{}{}
	}
	if managed, err := s.repo.ListManagedAddrs(ctx); err == nil {
		for _, m := range managed {
			if a, err := netip.ParseAddr(m.IP); err == nil {
				excl[a.Unmap()] = struct{}{}
			}
		}
	}
	if proxies, err := s.repo.ListProxies(ctx); err == nil {
		for _, p := range proxies {
			if a, err := netip.ParseAddr(p.EgressIP); err == nil {
				excl[a.Unmap()] = struct{}{}
			}
		}
	}
	return excl
}

func normalizeProtocol(p string) (string, error) {
	if p == "" {
		return model.ProtoSOCKS5, nil
	}
	switch strings.ToLower(p) {
	case model.ProtoSOCKS5, model.ProtoHTTP, model.ProtoMixed:
		return strings.ToLower(p), nil
	default:
		return "", fmt.Errorf("unsupported protocol %q (allowed: socks5, http, mixed)", p)
	}
}

// CreateProxy creates a single proxy within the configured quota.
func (s *Service) CreateProxy(ctx context.Context, req model.CreateProxyRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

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
	if len(existing) >= maxProxies {
		return nil, fmt.Errorf("quota exceeded: %d/%d proxies already allocated", len(existing), maxProxies)
	}
	usedPorts := make(map[int]struct{}, len(existing))
	for _, p := range existing {
		usedPorts[p.Port] = struct{}{}
	}

	port := req.Port
	if port == 0 {
		for p := portStart; p <= portEnd; p++ {
			if _, ok := usedPorts[p]; !ok {
				port = p
				break
			}
		}
		if port == 0 {
			return nil, fmt.Errorf("no free port in range %d-%d", portStart, portEnd)
		}
	} else {
		if port < portStart || port > portEnd {
			return nil, fmt.Errorf("port %d outside allowed quota range %d-%d", port, portStart, portEnd)
		}
		if _, ok := usedPorts[port]; ok {
			return nil, fmt.Errorf("port %d already exists", port)
		}
	}

	family := strings.ToLower(req.EgressFamily)
	if family == "" {
		family = model.FamilyIPv6
	}
	if family != model.FamilyIPv6 && family != model.FamilyIPv4 {
		return nil, fmt.Errorf("invalid egress_family %q", family)
	}

	user, pass := strings.TrimSpace(req.Username), req.Password
	if user != "" {
		if err := auth.ValidateProxyUsername(user); err != nil {
			return nil, err
		}
	}
	if pass != "" {
		if err := auth.ValidateProxyPassword(pass); err != nil {
			return nil, err
		}
	}
	if req.ReuseCreds && user == "" {
		if hist, err := s.repo.GetCredentialHistory(ctx, port); err == nil && hist != nil {
			user = hist.Username
			pass = hist.Password
		}
	}
	if user == "" {
		user = fmt.Sprintf("u%d", port)
	}
	if pass == "" {
		randPass, rerr := auth.RandomStrongPassword(12)
		if rerr != nil {
			return nil, fmt.Errorf("không thể sinh password ngẫu nhiên: %w", rerr)
		}
		pass = randPass
	}

	ipv4Fallback := true
	if req.IPv4Fallback != nil {
		ipv4Fallback = *req.IPv4Fallback
	}
	var quotaTemplate model.Proxy
	if err := applyProxyQuotaCreate(&quotaTemplate, req.ExpiresAt, req.BandwidthLimitBytes, req.SpeedLimitKbps, req.IPWhitelist, req.AuthMode); err != nil {
		return nil, err
	}

	egressIP := ""
	if family == model.FamilyIPv6 {
		if !s.hasUsableIPv6() {
			if !ipv4Fallback {
				return nil, errors.New("VPS hiện chưa có subnet IPv6 (chế độ IPv4-only) — hãy dùng chế độ -4 (IPv4 thuần) hoặc -64 (tạm chạy IPv4, tự động nâng lên IPv6 khi khả dụng)")
			}
			// -64 on an IPv4-only VPS: run via IPv4 fallback now; auto-upgraded to IPv6 once prefix arrives!
			egressIP = ""
		} else {
			info := s.driver.Info()
			excl := s.buildExcludeSet(ctx)
			var chosen netip.Addr
			if req.EgressIP != "" {
				chosen, err = netip.ParseAddr(req.EgressIP)
				if err != nil || !chosen.Unmap().Is6() {
					return nil, fmt.Errorf("invalid IPv6 egress_ip %q", req.EgressIP)
				}
				chosen = chosen.Unmap()
			} else if strings.EqualFold(req.IPv6Mode, "sequential") {
				offStr, _ := s.repo.GetMeta(ctx, "seq_offset")
				off, _ := strconv.ParseUint(offStr, 10, 64)
				var nextOff uint64
				chosen, nextOff, err = netmgr.GenerateSequential(info.IPv6Subnet, off, excl)
				if err != nil {
					return nil, err
				}
				_ = s.repo.SetMeta(ctx, "seq_offset", strconv.FormatUint(nextOff, 10))
			} else {
				chosen, err = netmgr.GenerateRandom(info.IPv6Subnet, excl)
				if err != nil {
					return nil, err
				}
			}
			if !req.SharedBase {
				if err := s.reconciler.AcquireIP(ctx, port, chosen); err != nil {
					return nil, err
				}
			}
			egressIP = chosen.String()
		}
	} else {
		egressIP = s.driver.Info().IPv4LAN
	}

	p := model.Proxy{
		ID:                  uuid.NewString(),
		Port:                port,
		Protocol:            proto,
		Username:            user,
		Password:            pass,
		EgressIP:            egressIP,
		EgressFamily:        family,
		IPv4Fallback:        ipv4Fallback,
		SharedBase:          req.SharedBase,
		Enabled:             true,
		AutoRotateMin:       req.AutoRotateMin,
		Generation:          1,
		Note:                req.Note,
		ExpiresAt:           quotaTemplate.ExpiresAt,
		BandwidthLimitBytes: quotaTemplate.BandwidthLimitBytes,
		SpeedLimitKbps:      quotaTemplate.SpeedLimitKbps,
		IPWhitelist:         quotaTemplate.IPWhitelist,
		AuthMode:            quotaTemplate.AuthMode,
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}

	if err := s.engine.UpsertProxy(p); err != nil {
		if family == model.FamilyIPv6 && !req.SharedBase {
			if ip, perr := netip.ParseAddr(egressIP); perr == nil {
				_ = s.reconciler.ReleaseIP(ctx, ip)
			}
		}
		return nil, err
	}

	rev, err := s.repo.UpsertProxy(ctx, p)
	if err != nil {
		s.engine.RemoveProxy(port, true)
		return nil, err
	}
	s.refreshSSRFLocalIPs()
	s.notifyHubOutbox()
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   &p,
	}, nil
}

// BulkCreate creates N proxies atomically in a single DB batch TX.
func (s *Service) BulkCreate(ctx context.Context, req model.BulkCreateRequest) (*model.MutationResponse, error) {
	if req.Count <= 0 {
		return nil, errors.New("count must be > 0")
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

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
	remaining := maxProxies - len(existing)
	if req.Count > remaining {
		return nil, fmt.Errorf("quota exceeded: requested %d, only %d remaining (max=%d)", req.Count, remaining, maxProxies)
	}
	usedPorts := make(map[int]struct{}, len(existing))
	for _, p := range existing {
		usedPorts[p.Port] = struct{}{}
	}

	scanStart := portStart
	if req.StartPort > scanStart {
		scanStart = req.StartPort
	}
	freePorts := make([]int, 0, req.Count)
	for p := scanStart; p <= portEnd && len(freePorts) < req.Count; p++ {
		if _, ok := usedPorts[p]; !ok {
			freePorts = append(freePorts, p)
		}
	}
	if len(freePorts) < req.Count {
		return nil, fmt.Errorf("not enough free ports in range %d-%d (need %d, found %d)", scanStart, portEnd, req.Count, len(freePorts))
	}

	info := s.driver.Info()
	excl := s.buildExcludeSet(ctx)
	seqOffsetStr, _ := s.repo.GetMeta(ctx, "seq_offset")
	seqOffset, _ := strconv.ParseUint(seqOffsetStr, 10, 64)
	isSeq := strings.EqualFold(req.IPv6Mode, "sequential")

	ipv4Fallback := true
	if req.IPv4Fallback != nil {
		ipv4Fallback = *req.IPv4Fallback
	}
	prefixUser := strings.TrimSpace(req.UsernamePrefix)
	if prefixUser == "" {
		prefixUser = "proxy"
	}
	if err := auth.ValidateProxyUsername(prefixUser); err != nil {
		return nil, err
	}
	if !req.RandomPassword && req.SamePassword != "" {
		if err := auth.ValidateProxyPassword(req.SamePassword); err != nil {
			return nil, err
		}
	}
	var quotaTemplate model.Proxy
	if err := applyProxyQuotaCreate(&quotaTemplate, req.ExpiresAt, req.BandwidthLimitBytes, req.SpeedLimitKbps, req.IPWhitelist, req.AuthMode); err != nil {
		return nil, err
	}

	created := make([]model.Proxy, 0, req.Count)
	acquireEntries := make([]netmgr.ManagedAddrAcquire, 0, req.Count)
	acquiredIPs := make([]netip.Addr, 0, req.Count)
	rollback := func() {
		for _, p := range created {
			s.engine.RemoveProxy(p.Port, true)
		}
		if len(acquiredIPs) > 0 {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = s.reconciler.ReleaseIPBatch(rbCtx, acquiredIPs)
			rbCancel()
		}
	}

	now := time.Now().UTC()
	defaultFamily := model.FamilyIPv6
	defaultNeedsV6 := true
	if req.EgressMode != "" {
		fam, fb, needsV6, err := parseEgressMode(req.EgressMode)
		if err != nil {
			return nil, err
		}
		defaultFamily = fam
		ipv4Fallback = fb
		defaultNeedsV6 = needsV6
	}
	canV6 := s.hasUsableIPv6()
	if !canV6 {
		if req.EgressMode == "" {
			// Default to -64 fallback on IPv4-only VPS so proxies run on IPv4 now and auto-upgrade to IPv6 when available!
			defaultFamily = model.FamilyIPv6
			ipv4Fallback = true
			defaultNeedsV6 = false
		} else if defaultNeedsV6 && !ipv4Fallback {
			return nil, errors.New("VPS hiện chưa có subnet IPv6 (chế độ IPv4-only) — không thể tạo proxy IPv6 thuần (-6). Hãy chọn -4 (IPv4 thuần) hoặc -64 (tạm chạy IPv4, tự động nâng lên IPv6 khi khả dụng)")
		} else {
			defaultNeedsV6 = false
		}
	}

	for i, port := range freePorts {
		family := defaultFamily
		needsV6 := defaultNeedsV6
		portFallback := ipv4Fallback
		if req.IncludeIPv4 && i == 0 {
			family = model.FamilyIPv4
			portFallback = false
			needsV6 = false
		}
		var user, pass string
		if req.ReuseCreds {
			if hist, err := s.repo.GetCredentialHistory(ctx, port); err == nil && hist != nil {
				user = hist.Username
				pass = hist.Password
			}
		}
		if user == "" {
			if req.RandomPassword {
				user = fmt.Sprintf("%s%d", prefixUser, port)
				randPass, rerr := auth.RandomStrongPassword(12)
				if rerr != nil {
					return nil, fmt.Errorf("không thể sinh password ngẫu nhiên: %w", rerr)
				}
				pass = randPass
			} else {
				user = prefixUser
				pass = req.SamePassword
				if pass == "" {
					randPass, rerr := auth.RandomStrongPassword(12)
					if rerr != nil {
						return nil, fmt.Errorf("không thể sinh password ngẫu nhiên: %w", rerr)
					}
					pass = randPass
				}
			}
		}

		egressIP := info.IPv4LAN
		if !canV6 && family == model.FamilyIPv6 {
			// Waiting for IPv6 prefix: leave egressIP empty so dialer uses IPv4 fallback immediately
			// and hot-upgrade automatically assigns a real IPv6 when the subnet arrives.
			egressIP = ""
		}
		if needsV6 {
			var chosen netip.Addr
			if isSeq {
				var nextOff uint64
				chosen, nextOff, err = netmgr.GenerateSequential(info.IPv6Subnet, seqOffset, excl)
				if err != nil {
					return nil, err
				}
				seqOffset = nextOff
			} else {
				chosen, err = netmgr.GenerateRandom(info.IPv6Subnet, excl)
				if err != nil {
					return nil, err
				}
			}
			excl[chosen] = struct{}{}
			acquireEntries = append(acquireEntries, netmgr.ManagedAddrAcquire{Port: port, IP: chosen})
			acquiredIPs = append(acquiredIPs, chosen)
			egressIP = chosen.String()
		}

		created = append(created, model.Proxy{
			ID:                  uuid.NewString(),
			Port:                port,
			Protocol:            proto,
			Username:            user,
			Password:            pass,
			EgressIP:            egressIP,
			EgressFamily:        family,
			IPv4Fallback:        portFallback,
			Enabled:             true,
			AutoRotateMin:       req.AutoRotateMin,
			Generation:          1,
			ExpiresAt:           quotaTemplate.ExpiresAt,
			BandwidthLimitBytes: quotaTemplate.BandwidthLimitBytes,
			SpeedLimitKbps:      quotaTemplate.SpeedLimitKbps,
			IPWhitelist:         append([]string(nil), quotaTemplate.IPWhitelist...),
			AuthMode:            quotaTemplate.AuthMode,
			CreatedAt:           now,
			UpdatedAt:           now,
		})
	}

	if len(acquireEntries) > 0 {
		if err := s.reconciler.AcquireIPBatch(ctx, acquireEntries); err != nil {
			return nil, err
		}
	}
	for _, p := range created {
		if err := s.engine.UpsertProxy(p); err != nil {
			rollback()
			return nil, fmt.Errorf("bind port %d failed: %w", p.Port, err)
		}
	}

	if isSeq {
		_ = s.repo.SetMeta(ctx, "seq_offset", strconv.FormatUint(seqOffset, 10))
	}
	rev, err := s.repo.UpsertProxiesBatch(ctx, created)
	if err != nil {
		rollback()
		return nil, err
	}
	s.refreshSSRFLocalIPs()
	s.notifyHubOutbox()

	ptrs := make([]*model.Proxy, len(created))
	for i := range created {
		cp := created[i]
		ptrs[i] = &cp
	}
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxies: ptrs,
	}, nil
}

func parseEgressMode(mode string) (family string, fallback bool, needsV6 bool, err error) {
	switch strings.TrimPrefix(strings.TrimSpace(mode), "-") {
	case "64":
		return model.FamilyIPv6, true, true, nil
	case "6":
		return model.FamilyIPv6, false, true, nil
	case "4":
		return model.FamilyIPv4, false, false, nil
	case "46":
		return model.FamilyIPv4, true, true, nil
	default:
		return "", false, false, fmt.Errorf("chế độ egress không hợp lệ %q (chỉ hỗ trợ 64, 6, 4, 46)", mode)
	}
}

func proxyUsesIPv6(p model.Proxy) bool {
	return p.EgressFamily == model.FamilyIPv6 || (p.EgressFamily == model.FamilyIPv4 && p.IPv4Fallback)
}

// applyEgressModeLocked mutates p's egress mode, acquiring or scheduling release of IPv6 when crossing -4 boundary.
func (s *Service) applyEgressModeLocked(ctx context.Context, p *model.Proxy, mode string, excl map[netip.Addr]struct{}) (releaseOldV6 *netip.Addr, err error) {
	fam, fb, needsV6, err := parseEgressMode(mode)
	if err != nil {
		return nil, err
	}
	info := s.driver.Info()
	var curV6 netip.Addr
	if a, perr := netip.ParseAddr(p.EgressIP); perr == nil && a.Unmap().Is6() {
		curV6 = a.Unmap()
	}

	if needsV6 {
		if !s.hasUsableIPv6() {
			if !fb {
				return nil, errors.New("VPS hiện chưa có subnet IPv6 (chế độ IPv4-only) — không thể chuyển sang -6 (IPv6 thuần)")
			}
			if fam == model.FamilyIPv6 {
				p.EgressIP = ""
			} else {
				p.EgressIP = info.IPv4LAN
			}
			p.SharedBase = false
		} else if !curV6.IsValid() {
			chosen, err := netmgr.GenerateRandom(info.IPv6Subnet, excl)
			if err != nil {
				return nil, err
			}
			excl[chosen] = struct{}{}
			if err := s.reconciler.AcquireIP(ctx, p.Port, chosen); err != nil {
				return nil, err
			}
			p.EgressIP = chosen.String()
			p.SharedBase = false
		}
	} else {
		// Switching to pure IPv4 (-4): release dedicated IPv6 after engine swap
		if curV6.IsValid() && !p.SharedBase {
			cp := curV6
			releaseOldV6 = &cp
		}
		p.EgressIP = info.IPv4LAN
		p.SharedBase = false
	}
	p.EgressFamily = fam
	p.IPv4Fallback = fb
	return releaseOldV6, nil
}

// EditProxy updates mutable settings on a port without downtime.
func (s *Service) EditProxy(ctx context.Context, port int, req model.EditProxyRequest) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("proxy on port %d not found", port)
	}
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
	var releaseOldV6 *netip.Addr
	if req.EgressMode != nil && *req.EgressMode != "" {
		excl := s.buildExcludeSet(ctx)
		releaseOldV6, err = s.applyEgressModeLocked(ctx, p, *req.EgressMode, excl)
		if err != nil {
			return nil, err
		}
	} else if req.IPv4Fallback != nil {
		p.IPv4Fallback = *req.IPv4Fallback
	}
	if req.AutoRotateMin != nil {
		p.AutoRotateMin = *req.AutoRotateMin
	}
	if req.Note != nil {
		p.Note = *req.Note
	}
	bwReset, _, err := applyProxyQuotaEdit(p, req, s.engine.PortTotalUsedBytes(port))
	if err != nil {
		return nil, err
	}

	if p.Enabled {
		if err := s.engine.UpsertProxy(*p); err != nil {
			return nil, err
		}
		if bwReset {
			s.engine.ResetPortBandwidth(p.Port, 0)
		}
	} else {
		s.engine.RemoveProxy(p.Port, false)
	}

	rev, err := s.repo.UpsertProxy(ctx, *p)
	if err != nil {
		return nil, err
	}
	if releaseOldV6 != nil {
		_ = s.reconciler.ReleaseIP(ctx, *releaseOldV6)
	}
	s.refreshSSRFLocalIPs()
	s.notifyHubOutbox()
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Proxy:   p,
	}, nil
}

// BulkUpdateProxyQuota updates expiry, bandwidth quota, speed limit, and/or IP whitelist across multiple ports atomically.
func (s *Service) BulkUpdateProxyQuota(ctx context.Context, req model.BulkProxyQuotaRequest) (*model.MutationResponse, error) {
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
		if p.Enabled {
			if err := s.engine.UpsertProxy(p); err != nil {
				return nil, fmt.Errorf("port %d: %w", p.Port, err)
			}
		} else {
			s.engine.RemoveProxy(p.Port, false)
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

// enforceProxyQuotas flushes dirty per-port bandwidth counters to SQLite and auto-disables
// any enabled proxy that has expired or exhausted its bandwidth cap.
func (s *Service) enforceProxyQuotas(ctx context.Context) {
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
		s.engine.RemoveProxy(p.Port, true)
		disabled = append(disabled, *p)
		s.logger.Warn("proxy auto-disabled by policy", "port", p.Port, "reason", reason, "used_bytes", usedBytes, "limit_bytes", p.BandwidthLimitBytes)
	}
	if len(disabled) > 0 {
		if _, err := s.repo.UpsertProxiesBatch(ctx, disabled); err != nil {
			s.logger.Error("persist auto-disabled proxies failed", "err", err)
		}
	}
	s.applyMu.Unlock()

	if len(disabled) > 0 {
		s.notifyHubOutbox()
	}
}

// SetEgressModeBatch updates egress mode (-64, -6, -4, -46) for multiple ports in one atomic DB & OS batch.
func (s *Service) SetEgressModeBatch(ctx context.Context, req model.BulkEgressModeRequest) (*model.MutationResponse, error) {
	if len(req.Ports) == 0 {
		return nil, errors.New("ports must not be empty")
	}
	fam, fb, needsV6, err := parseEgressMode(req.EgressMode)
	if err != nil {
		return nil, err
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	info := s.driver.Info()
	canV6 := s.hasUsableIPv6()
	if needsV6 && !canV6 && !fb {
		return nil, errors.New("VPS hiện chưa có subnet IPv6 (chế độ IPv4-only) — không thể chuyển sang -6 (IPv6 thuần)")
	}
	excl := s.buildExcludeSet(ctx)
	var (
		updated     []model.Proxy
		toAcquire   []netmgr.ManagedAddrAcquire
		acquiredIPs []netip.Addr
		toReleaseV6 []netip.Addr
	)
	for _, port := range req.Ports {
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil {
			return nil, err
		}
		if p == nil || (req.ProxyIDs[port] != "" && req.ProxyIDs[port] != p.ID) {
			continue
		}
		var curV6 netip.Addr
		if a, perr := netip.ParseAddr(p.EgressIP); perr == nil && a.Unmap().Is6() {
			curV6 = a.Unmap()
		}
		if needsV6 {
			if !canV6 {
				if fam == model.FamilyIPv6 {
					p.EgressIP = ""
				} else {
					p.EgressIP = info.IPv4LAN
				}
				p.SharedBase = false
			} else if !curV6.IsValid() {
				chosen, err := netmgr.GenerateRandom(info.IPv6Subnet, excl)
				if err != nil {
					return nil, err
				}
				excl[chosen] = struct{}{}
				toAcquire = append(toAcquire, netmgr.ManagedAddrAcquire{Port: p.Port, IP: chosen})
				acquiredIPs = append(acquiredIPs, chosen)
				p.EgressIP = chosen.String()
				p.SharedBase = false
			}
		} else {
			if curV6.IsValid() && !p.SharedBase {
				toReleaseV6 = append(toReleaseV6, curV6)
			}
			p.EgressIP = info.IPv4LAN
			p.SharedBase = false
		}
		p.EgressFamily = fam
		p.IPv4Fallback = fb
		updated = append(updated, *p)
	}
	if len(updated) == 0 {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.MutationResponse{Rev: curRev, DBEpoch: s.repo.DBEpoch()}, nil
	}
	if len(toAcquire) > 0 {
		if err := s.reconciler.AcquireIPBatch(ctx, toAcquire); err != nil {
			return nil, err
		}
	}
	for _, p := range updated {
		if p.Enabled {
			if err := s.engine.UpsertProxy(p); err != nil {
				if len(acquiredIPs) > 0 {
					rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
					_ = s.reconciler.ReleaseIPBatch(rbCtx, acquiredIPs)
					rbCancel()
				}
				return nil, err
			}
		}
	}
	rev, err := s.repo.UpsertProxiesBatch(ctx, updated)
	if err != nil {
		if len(acquiredIPs) > 0 {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
			_ = s.reconciler.ReleaseIPBatch(rbCtx, acquiredIPs)
			rbCancel()
		}
		return nil, err
	}
	if len(toReleaseV6) > 0 {
		_ = s.reconciler.ReleaseIPBatch(ctx, toReleaseV6)
	}
	s.refreshSSRFLocalIPs()
	s.notifyHubOutbox()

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

// DeleteProxies removes specified ports, closes listeners, releases IPv6 addresses in batch,
// and deletes DB rows in a single atomic SQLite TX + single outbox batch event.
func (s *Service) DeleteProxies(ctx context.Context, ports []int, force bool) (*model.MutationResponse, error) {
	return s.deleteProxies(ctx, ports, force, nil)
}

func (s *Service) deleteProxies(ctx context.Context, ports []int, force bool, expected map[int]string) (*model.MutationResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	var (
		targetPorts []int
		releaseIPs  []netip.Addr
	)
	for _, port := range ports {
		p, err := s.repo.GetProxy(ctx, port)
		if err != nil || p == nil || (expected[port] != "" && expected[port] != p.ID) {
			continue
		}
		s.engine.RemoveProxy(port, force)
		if p.EgressIP != "" && !p.SharedBase {
			if ip, err := netip.ParseAddr(p.EgressIP); err == nil && ip.Unmap().Is6() {
				releaseIPs = append(releaseIPs, ip.Unmap())
			}
		}
		targetPorts = append(targetPorts, port)
	}
	if len(releaseIPs) > 0 {
		_ = s.reconciler.ReleaseIPBatch(ctx, releaseIPs)
	}
	rev, deleted, err := s.repo.DeleteProxiesBatch(ctx, targetPorts)
	if err != nil {
		return nil, err
	}
	s.refreshSSRFLocalIPs()
	if len(deleted) > 0 {
		s.notifyHubOutbox()
	}
	return &model.MutationResponse{
		Rev:     rev,
		DBEpoch: s.repo.DBEpoch(),
		Deleted: deleted,
	}, nil
}

// RotateProxies performs O(1) Random IPv6 delta rotation using batch OS/SQLite I/O
// with Generation-Tracked Grace Drain (10s / --force) and debounced SSRF refresh.
func (s *Service) RotateProxies(ctx context.Context, req model.RotateRequest) (*model.RotateResponse, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if !s.hasUsableIPv6() {
		return nil, errors.New("VPS đang chạy chế độ IPv4-only (chưa có subnet IPv6 để xoay) — hệ thống đang tự quét IPv6 định kỳ mỗi 30 giây")
	}

	var targets []model.Proxy
	if req.All {
		all, err := s.repo.ListProxies(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range all {
			if proxyUsesIPv6(p) && p.Enabled {
				targets = append(targets, p)
			}
		}
	} else {
		for _, port := range req.Ports {
			p, err := s.repo.GetProxy(ctx, port)
			if err != nil {
				return nil, err
			}
			if p == nil || (req.ProxyIDs[port] != "" && p.ID != req.ProxyIDs[port]) {
				continue
			}
			targets = append(targets, *p)
		}
	}

	info := s.driver.Info()
	excl := s.buildExcludeSet(ctx)
	grace := time.Duration(s.cfg.GraceDrainSec) * time.Second
	if req.Force {
		grace = 0
	}
	reason := req.Reason
	if reason == "" {
		reason = "manual"
	}

	type rotItem struct {
		proxy         model.Proxy
		oldIP         string
		oldAddr       netip.Addr
		oldGen        int64
		newIP         netip.Addr
		shouldRelease bool
	}

	results := make([]model.RotateResult, 0, len(targets))
	plans := make([]rotItem, 0, len(targets))
	acquireEntries := make([]netmgr.ManagedAddrAcquire, 0, len(targets))

	for _, p := range targets {
		if !proxyUsesIPv6(p) {
			results = append(results, model.RotateResult{
				Port:  p.Port,
				OldIP: p.EgressIP,
				Error: "IPv4 proxy cannot rotate IPv6",
			})
			continue
		}
		newIP, err := netmgr.GenerateRandom(info.IPv6Subnet, excl)
		if err != nil {
			results = append(results, model.RotateResult{Port: p.Port, OldIP: p.EgressIP, Error: err.Error()})
			continue
		}
		excl[newIP] = struct{}{}
		acquireEntries = append(acquireEntries, netmgr.ManagedAddrAcquire{Port: p.Port, IP: newIP})

		oldIPStr := p.EgressIP
		oldShared := p.SharedBase
		oldGen := p.Generation
		if oldGen <= 0 {
			oldGen = 1
		}
		p.EgressIP = newIP.String()
		p.SharedBase = false
		p.Generation = oldGen + 1

		var oldAddr netip.Addr
		shouldRelease := false
		if !oldShared && oldIPStr != "" {
			if parsed, perr := netip.ParseAddr(oldIPStr); perr == nil {
				oldAddr = parsed.Unmap()
				shouldRelease = true
			}
		}
		plans = append(plans, rotItem{
			proxy:         p,
			oldIP:         oldIPStr,
			oldAddr:       oldAddr,
			oldGen:        oldGen,
			newIP:         newIP,
			shouldRelease: shouldRelease,
		})
	}

	if len(plans) == 0 {
		curRev, _ := s.repo.CurrentRev(ctx)
		return &model.RotateResponse{Rev: curRev, DBEpoch: s.repo.DBEpoch(), Results: results}, nil
	}

	if err := s.reconciler.AcquireIPBatch(ctx, acquireEntries); err != nil {
		return nil, err
	}

	if grace > 0 {
		drainEntries := make([]netmgr.ManagedAddrAcquire, 0, len(plans))
		for _, pl := range plans {
			if pl.shouldRelease {
				drainEntries = append(drainEntries, netmgr.ManagedAddrAcquire{Port: pl.proxy.Port, IP: pl.oldAddr})
			}
		}
		if len(drainEntries) > 0 {
			_ = s.reconciler.MarkDrainingBatch(ctx, drainEntries, time.Now().UTC().Add(grace))
		}
	}

	batchEntries := make([]db.RotationBatchEntry, len(plans))
	for i, pl := range plans {
		batchEntries[i] = db.RotationBatchEntry{Proxy: pl.proxy, OldIP: pl.oldIP}
	}
	lastRev, err := s.repo.RecordRotationsBatch(ctx, batchEntries, reason)
	if err != nil {
		rbIPs := make([]netip.Addr, len(plans))
		for i, pl := range plans {
			rbIPs[i] = pl.newIP
		}
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
		_ = s.reconciler.ReleaseIPBatch(rbCtx, rbIPs)
		rbCancel()
		return nil, err
	}

	var forceReleaseIPs []netip.Addr
	for idx, pl := range plans {
		item := pl
		var releaseFn func()
		if grace == 0 {
			if item.shouldRelease {
				forceReleaseIPs = append(forceReleaseIPs, item.oldAddr)
			}
		} else if item.shouldRelease {
			stagger := time.Duration(0)
			if len(plans) > 20 {
				stagger = time.Duration((idx%30)*50) * time.Millisecond
			}
			releaseFn = func() {
				if stagger > 0 {
					time.Sleep(stagger)
				}
				_ = s.reconciler.ReleaseIP(context.Background(), item.oldAddr)
				s.scheduleSSRFLocalIPsRefresh()
			}
		}
		if err := s.engine.RotatePort(item.proxy, item.oldGen, grace, releaseFn); err != nil {
			results = append(results, model.RotateResult{Port: item.proxy.Port, OldIP: item.oldIP, NewIP: item.proxy.EgressIP, Generation: item.proxy.Generation, Error: err.Error()})
			continue
		}
		results = append(results, model.RotateResult{
			Port:       item.proxy.Port,
			OldIP:      item.oldIP,
			NewIP:      item.proxy.EgressIP,
			Generation: item.proxy.Generation,
		})
	}
	if len(forceReleaseIPs) > 0 {
		_ = s.reconciler.ReleaseIPBatch(ctx, forceReleaseIPs)
	}

	if lastRev == 0 {
		lastRev, _ = s.repo.CurrentRev(ctx)
	}
	s.scheduleSSRFLocalIPsRefresh()
	if len(results) > 0 {
		s.notifyHubOutbox()
	}

	return &model.RotateResponse{
		Rev:     lastRev,
		DBEpoch: s.repo.DBEpoch(),
		Results: results,
	}, nil
}

// Import3Proxy ingests parsed 3proxy entries from root CLI, preserves user:pass & IPs,
// standardizes preferred_lft=0 via AddrReplace, detects orphan IPv6 addresses, and rolls back on bind failure.
func (s *Service) Import3Proxy(ctx context.Context, req model.Import3ProxyRequest) (*model.Import3ProxyResponse, error) {
	if len(req.Entries) == 0 {
		return nil, errors.New("no 3proxy entries provided")
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	portStart, maxProxies := s.getQuota(ctx)
	minPort, maxPort := req.Entries[0].Port, req.Entries[0].Port
	for _, e := range req.Entries {
		if e.Port < minPort {
			minPort = e.Port
		}
		if e.Port > maxPort {
			maxPort = e.Port
		}
	}
	needRange := maxPort - minPort + 1
	needExpand := minPort < portStart || maxPort > portStart+maxProxies-1 || len(req.Entries) > maxProxies
	if needExpand {
		if !req.ExpandQuota {
			return nil, fmt.Errorf("3proxy entries span ports %d-%d (%d proxies), exceeding current quota %d-%d (pass --expand-quota)",
				minPort, maxPort, len(req.Entries), portStart, portStart+maxProxies-1)
		}
		if s.isEnrolled(ctx) && !req.ForceLocal {
			return nil, errors.New("expanding quota on an enrolled node requires Hub approval or --force-local")
		}
		newStart := min(portStart, minPort)
		newEnd := max(portStart+maxProxies-1, maxPort)
		newMax := max(newEnd-newStart+1, needRange)
		if err := netmgr.ValidatePortRange(newStart, newMax); err != nil {
			return nil, err
		}
		_ = s.repo.SetMeta(ctx, "port_start", strconv.Itoa(newStart))
		_ = s.repo.SetMeta(ctx, "max_proxies", strconv.Itoa(newMax))
		if req.ForceLocal {
			_ = s.repo.RecordAudit(ctx, "cli-root", "import-3proxy.quota-expand", fmt.Sprintf("port_start=%d max_proxies=%d", newStart, newMax))
		}
	}

	info := s.driver.Info()
	knownIPs := make(map[netip.Addr]struct{}, len(req.Entries))
	now := time.Now().UTC()
	var (
		toSave      []model.Proxy
		startedPort []int
	)
	rollback := func() {
		for _, p := range startedPort {
			s.engine.RemoveProxy(p, true)
		}
	}

	for _, e := range req.Entries {
		proto, err := normalizeProtocol(e.Protocol)
		if err != nil {
			proto = model.ProtoSOCKS5
		}
		sharedBase := e.SharedBase
		if e.EgressFamily == model.FamilyIPv6 && e.EgressIP != "" {
			if ip, err := netip.ParseAddr(e.EgressIP); err == nil {
				ip = ip.Unmap()
				knownIPs[ip] = struct{}{}
				if info.IPv6Base.IsValid() && ip == info.IPv6Base {
					sharedBase = true
				}
				if !sharedBase {
					// AddrReplace standardizes ValidLft=0xFFFFFFFF, PreferedLft=0 (C1/F2)
					if err := s.reconciler.AcquireIP(ctx, e.Port, ip); err != nil {
						rollback()
						return nil, fmt.Errorf("reconcile imported IP %s for port %d: %w", ip, e.Port, err)
					}
				}
			}
		}

		p := model.Proxy{
			ID:           uuid.NewString(),
			Port:         e.Port,
			Protocol:     proto,
			Username:     e.Username,
			Password:     e.Password,
			EgressIP:     e.EgressIP,
			EgressFamily: e.EgressFamily,
			IPv4Fallback: e.IPv4Fallback,
			SharedBase:   sharedBase,
			Enabled:      true,
			Generation:   1,
			Note:         "imported-3proxy",
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		if err := s.engine.UpsertProxy(p); err != nil {
			rollback()
			return nil, fmt.Errorf("bind imported port %d failed (rolling back): %w", e.Port, err)
		}
		startedPort = append(startedPort, e.Port)
		toSave = append(toSave, p)
	}

	rev, err := s.repo.UpsertProxiesBatch(ctx, toSave)
	if err != nil {
		rollback()
		return nil, err
	}

	// Detect orphan IPv6 addresses left over from previous 3proxy runs
	var orphanStrs, adoptedStrs []string
	if ifaceIPs, err := s.driver.ListGlobalIPv6(); err == nil {
		// Include any already-managed IPs in known set
		if managed, err := s.repo.ListManagedAddrs(ctx); err == nil {
			for _, m := range managed {
				if ip, err := netip.ParseAddr(m.IP); err == nil {
					knownIPs[ip.Unmap()] = struct{}{}
				}
			}
		}
		orphans := netmgr.FindOrphanIPv6(ifaceIPs, knownIPs, info.IPv6Base, info.IPv6Subnet)
		for _, o := range orphans {
			orphanStrs = append(orphanStrs, o.String())
			if req.AdoptOrphans {
				_ = s.reconciler.MarkDraining(ctx, 0, o, time.Now().UTC())
				if err := s.reconciler.ReleaseIP(ctx, o); err == nil {
					adoptedStrs = append(adoptedStrs, o.String())
				}
			}
		}
	}

	s.refreshSSRFLocalIPs()
	s.notifyHubOutbox()
	return &model.Import3ProxyResponse{
		Imported:   len(toSave),
		OrphanIPs:  orphanStrs,
		AdoptedIPs: adoptedStrs,
		Rev:        rev,
		DBEpoch:    s.repo.DBEpoch(),
	}, nil
}

// CheckProxy verifies proxy egress by making an HTTP request through the local proxy to echoURL.
func (s *Service) CheckProxy(ctx context.Context, port int, echoURL string) (*model.ProxyCheckResult, error) {
	p, err := s.repo.GetProxy(ctx, port)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, fmt.Errorf("port %d not found", port)
	}
	if echoURL == "" {
		hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
		if hubURL != "" {
			echoURL = strings.TrimRight(hubURL, "/") + "/api/v1/echo"
		} else {
			echoURL = "https://api64.ipify.org?format=json"
		}
	}

	res := &model.ProxyCheckResult{
		Port:             port,
		ExpectedEgressIP: p.EgressIP,
	}

	start := time.Now()
	obsIP, err := s.probeViaLocalProxy(ctx, *p, echoURL)
	res.EgressLatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.EgressError = err.Error()
		return res, nil
	}
	res.ObservedEgressIP = obsIP
	if p.EgressFamily == model.FamilyIPv6 && p.EgressIP != "" {
		exp, err1 := netip.ParseAddr(p.EgressIP)
		got, err2 := netip.ParseAddr(obsIP)
		res.EgressOK = err1 == nil && err2 == nil && exp.Unmap() == got.Unmap()
	} else {
		res.EgressOK = obsIP != ""
	}
	return res, nil
}

func (s *Service) probeViaLocalProxy(ctx context.Context, p model.Proxy, echoURL string) (string, error) {
	u, err := url.Parse(echoURL)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		if u.Scheme == "https" {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	dstPort, _ := strconv.Atoi(portStr)

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", p.Port)
	if s.cfg.ListenHost != "" && s.cfg.ListenHost != "0.0.0.0" {
		proxyAddr = fmt.Sprintf("%s:%d", s.cfg.ListenHost, p.Port)
	}

	var dialFn func(ctx context.Context, network, addr string) (net.Conn, error)
	if p.Protocol == model.ProtoHTTP {
		dialFn = func(ctx context.Context, _, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp4", proxyAddr)
			if err != nil {
				return nil, err
			}
			authHdr := ""
			if p.Username != "" || p.Password != "" {
				authHdr = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password)) + "\r\n"
			}
			_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", addr, addr, authHdr)
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			br := bufio.NewReader(c)
			resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if err != nil || resp.StatusCode != 200 {
				_ = c.Close()
				return nil, fmt.Errorf("http connect status %v err=%v", resp, err)
			}
			return c, nil
		}
	} else {
		dialFn = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialSOCKS5Client(ctx, proxyAddr, p.Username, p.Password, host, dstPort)
		}
	}

	cli := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: dialFn,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, echoURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &obj) == nil && obj.IP != "" {
		return strings.TrimSpace(obj.IP), nil
	}
	return strings.TrimSpace(string(body)), nil
}

func dialSOCKS5Client(ctx context.Context, proxyAddr, user, pass, dstHost string, dstPort int) (net.Conn, error) {
	c, err := (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp4", proxyAddr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	useAuth := user != "" || pass != ""
	if useAuth {
		_, _ = c.Write([]byte{0x05, 0x01, 0x02})
	} else {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	}
	var mrep [2]byte
	wantMethod := byte(0x00)
	if useAuth {
		wantMethod = 0x02
	}
	if _, err := io.ReadFull(c, mrep[:]); err != nil || mrep[0] != 0x05 || mrep[1] != wantMethod {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 greeting failed (method=0x%02x want=0x%02x): %v", mrep[1], wantMethod, err)
	}
	if mrep[1] == 0x02 {
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, []byte(user)...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, []byte(pass)...)
		_, _ = c.Write(buf)
		var arep [2]byte
		if _, err := io.ReadFull(c, arep[:]); err != nil || arep[1] != 0x00 {
			_ = c.Close()
			return nil, errors.New("socks5 authentication failed")
		}
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(dstHost))}
	req = append(req, []byte(dstHost)...)
	req = append(req, byte(dstPort>>8), byte(dstPort&0xFF))
	_, _ = c.Write(req)

	var hrep [4]byte
	if _, err := io.ReadFull(c, hrep[:]); err != nil || hrep[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5 connect failed rep=0x%02x err=%v", hrep[1], err)
	}
	switch hrep[3] {
	case 0x01:
		_, _ = io.CopyN(io.Discard, c, 6)
	case 0x04:
		_, _ = io.CopyN(io.Discard, c, 18)
	case 0x03:
		var lb [1]byte
		_, _ = io.ReadFull(c, lb[:])
		_, _ = io.CopyN(io.Discard, c, int64(lb[0])+2)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// ExportProxies renders the local proxy list in common formats.
func (s *Service) ExportProxies(ctx context.Context, format, hostOverride string) (string, error) {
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
	if host == "" {
		host = s.driver.Info().IPv4LAN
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
		default: // user:pass@host:port (matches legacy 3proxy format)
			fmt.Fprintf(&sb, "%s:%s@%s:%d\n", p.Username, p.Password, host, p.Port)
		}
	}
	return sb.String(), nil
}

// WriteSnapshotGzip streams a consistent WAL read-TX snapshot of all proxies (500/page) gzipped as NDJSON.
func (s *Service) WriteSnapshotGzip(ctx context.Context, w io.Writer) error {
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

// Enroll exchanges a single-use enroll token with the Hub over tcp4 HTTPS and saves node_id/hub_url.
func (s *Service) Enroll(ctx context.Context, hubURL, token string) (*model.EnrollResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || token == "" {
		return nil, errors.New("hub_url and enroll token are required")
	}
	if err := tunnel.ValidateHubURL(hubURL, s.cfg.AllowInsecureHub); err != nil {
		return nil, err
	}
	st := s.Status(ctx)
	reqBody := model.EnrollRequest{
		Token:        token,
		NodeKind:     model.NodeKindIPv6,
		PublicKeyB64: s.PublicKeyB64(),
		MachineID:    s.machineID,
		BootID:       s.bootID,
		IPv4Public:   st.IPv4Public,
		IPv4LAN:      st.IPv4LAN,
		Driver:       st.Driver,
		Iface:        st.Iface,
		IPv6Base:     st.IPv6Base,
		IPv6Subnet:   st.IPv6Subnet,
		PrefixLen:    st.PrefixLen,
		PortStart:    st.PortStart,
		MaxProxies:   st.MaxProxies,
		Version:      Version,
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
		return nil, fmt.Errorf("enroll request failed: %w", err)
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

// RestoreFromHub implements F6: generates a fresh Ed25519 keypair, authenticates with a single-use
// Restore Token for nodeID, pulls mirrored ports + credentials, and regenerates IPv6 if the VPS prefix changed.
func (s *Service) RestoreFromHub(ctx context.Context, hubURL, nodeID, restoreToken string) (*model.RestoreNodeResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || nodeID == "" || restoreToken == "" {
		return nil, errors.New("hub_url, node_id, and restore_token are required")
	}
	if err := tunnel.ValidateHubURL(hubURL, s.cfg.AllowInsecureHub); err != nil {
		return nil, err
	}

	// M6: Generate fresh Ed25519 keypair in memory; persist atomically ONLY after Hub accepts 2xx!
	pub, priv, err := auth.GenerateEd25519Key()
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	info := s.driver.Info()
	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()

	canV6Restore := s.hasUsableIPv6()
	restoreSubnet := ""
	restoreBase := ""
	restorePrefixLen := 0
	if canV6Restore {
		restoreSubnet = formatNetPrefix(info.IPv6Subnet)
		restoreBase = formatNetAddr(info.IPv6Base)
		restorePrefixLen = info.PrefixLen
	}
	reqBody := model.RestoreNodeRequest{
		NodeID:       nodeID,
		RestoreToken: restoreToken,
		PublicKeyB64: base64.StdEncoding.EncodeToString(pub),
		MachineID:    s.machineID,
		BootID:       s.bootID,
		IPv4Public:   ipv4Pub,
		IPv6Subnet:   restoreSubnet,
		IPv6Base:     restoreBase,
		PrefixLen:    restorePrefixLen,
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
		return nil, fmt.Errorf("restore request failed: %w", err)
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

	excl := s.buildExcludeSet(ctx)
	restored := make([]model.Proxy, 0, len(out.Proxies))
	var acquireEntries []netmgr.ManagedAddrAcquire
	sort.Slice(out.Proxies, func(i, j int) bool { return out.Proxies[i].Port < out.Proxies[j].Port })
	for _, p := range out.Proxies {
		if p.EgressFamily == model.FamilyIPv6 {
			if !canV6Restore {
				// Restoring onto a VPS currently without IPv6: clear stale IPv6 so -64 runs via IPv4 fallback
				// and auto-upgrades as soon as an IPv6 prefix becomes available.
				p.EgressIP = ""
				p.SharedBase = false
			} else {
				needNewIP := out.RegenerateIPv6 || p.EgressIP == ""
				if !needNewIP {
					if addr, err := netip.ParseAddr(p.EgressIP); err != nil || !info.IPv6Subnet.Contains(addr.Unmap()) {
						needNewIP = true
					}
				}
				if needNewIP {
					chosen, err := netmgr.GenerateRandom(info.IPv6Subnet, excl)
					if err != nil {
						return nil, err
					}
					excl[chosen] = struct{}{}
					p.EgressIP = chosen.String()
					p.SharedBase = false
				}
				if !p.SharedBase {
					if ip, err := netip.ParseAddr(p.EgressIP); err == nil {
						acquireEntries = append(acquireEntries, netmgr.ManagedAddrAcquire{Port: p.Port, IP: ip.Unmap()})
					}
				}
			}
		} else {
			p.EgressIP = info.IPv4LAN
		}
		restored = append(restored, p)
	}
	if len(acquireEntries) > 0 {
		_ = s.reconciler.AcquireIPBatch(ctx, acquireEntries)
	}
	for _, p := range restored {
		if p.Enabled {
			if err := s.engine.UpsertProxy(p); err != nil {
				s.logger.Warn("restore bind port failed", "port", p.Port, "err", err)
			}
		}
	}
	if _, err := s.repo.UpsertProxiesBatch(ctx, restored); err != nil {
		return nil, err
	}
	s.refreshSSRFLocalIPs()
	_ = s.StartTunnelIfEnrolled(context.Background())
	out.Proxies = restored
	return &out, nil
}
