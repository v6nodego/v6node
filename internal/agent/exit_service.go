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
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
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
	"v6node/internal/relaytunnel"
	"v6node/internal/tunnel"
)

// ExitConfig configures a NAT Exit Node daemon (`v6node exit-agent`) for Windows & Linux behind NAT routers.
// Opens ZERO inbound firewall ports: dials outbound to Hub (WSS) and assigned Relay Node (QUIC UDP -> TCP fallback).
type ExitConfig struct {
	DataDir            string
	SocketPath         string // Local control socket for Windows System Tray / CLI (e.g. tcp://127.0.0.1:18039)
	DriverMode         string // auto | mock
	Driver             netmgr.NetDriver
	Iface              string
	IPv6Subnet         string
	TransportMode      string // auto (QUIC -> TCP fallback) | quic | tcp
	TCPPoolSize        int    // default 2
	QUICProbeTimeout   time.Duration
	HubURL             string
	InsecureSkipVerify bool
	AllowInsecureHub   bool
	BlockPort25        bool
	IdleTimeoutSec     int
	GraceDrainSec      int
	CleanupIPv6OnExit    bool          // Remove managed IPv6 addresses from PC NIC on clean stop (default true)
	PrefixSettleWait     time.Duration // Debounce wait to confirm dynamic ISP IPv6 prefix stability before mass rebind (default 10s in production, 0 in mock unless set)
	VersionOverride      string
	OSTypeOverride       string
	OnSelfUpdateShutdown func()
	ApplyUpdateHook      func(ctx context.Context, stagingPath, targetVersion, gotSHA256 string) error
	Logger               *slog.Logger
}

// ExitTrayStatus is returned over the local control socket to the Windows System Tray Companion.
type ExitTrayStatus struct {
	NodeID          string                  `json:"node_id"`
	NodeName        string                  `json:"node_name"`
	HubURL          string                  `json:"hub_url"`
	HubConnected    bool                    `json:"hub_connected"`
	RelayConnected  bool                    `json:"relay_connected"`
	RelayAddr       string                  `json:"relay_addr,omitempty"`
	RelayTransport  string                  `json:"relay_transport,omitempty"`
	RelayLastError  string                  `json:"relay_last_error,omitempty"`
	SlotCount       int                     `json:"slot_count"`
	ActiveConns     int64                   `json:"active_conns"`
	MaxConns        int                     `json:"max_conns"`
	BytesIn         int64                   `json:"bytes_in"`
	BytesOut        int64                   `json:"bytes_out"`
	Capabilities    netmgr.ExitCapabilities `json:"capabilities"`
	DataDir         string                  `json:"data_dir"`
	Version         string                  `json:"version"`
}

type autoExitSlot struct {
	slotID       string
	relayNodeID  string
	relayPort    int
	egressIP     string
	egressFamily string
	ipv4Fallback bool
	sharedBase   bool
	lastUsedAt   time.Time
}

type autoSlotFlight struct {
	done chan struct{}
	slot model.ExitSlot
	err  error
}

// ExitService runs on a Windows or Linux PC behind a NAT router with zero port forwarding.
type ExitService struct {
	cfg           ExitConfig
	logger        *slog.Logger
	logBuf        *logbuf.RingBuffer
	repo          *db.NodeRepo
	driverMu      sync.RWMutex
	driver        netmgr.NetDriver
	canManageIPv6 bool
	initReason    string
	reconciler          *netmgr.Reconciler
	rebindMu            sync.Mutex
	prefixSettleWait    time.Duration
	lastCommittedSubnet netip.Prefix
	ssrf                *proxyengine.SSRFGuard
	dialer        *proxyengine.EgressDialer
	relayCli      *relaytunnel.Client
	localToken    string

	pubKey    ed25519.PublicKey
	privKey   ed25519.PrivateKey
	machineID string
	bootID    string
	startedAt time.Time

	metaMu   sync.RWMutex
	nodeID   string
	nodeName string
	hubURL   string

	capsMu sync.RWMutex
	caps   netmgr.ExitCapabilities

	slotsMu      sync.RWMutex
	slots        map[string]model.ExitSlot
	reservingIPs map[netip.Addr]struct{}
	slotCount    atomic.Int64

	autoSlotsMu      sync.Mutex
	autoSlots        map[string]*autoExitSlot
	autoSlotInflight map[string]*autoSlotFlight
	autoSlotSem      chan struct{}

	ipv4Mu     sync.RWMutex
	ipv4Public string

	activeConns atomic.Int64
	maxConns    atomic.Int64
	bytesIn     atomic.Int64
	bytesOut    atomic.Int64

	updating    atomic.Bool
	verOverride atomic.Value // string (optional test override)

	tunnelMu     sync.RWMutex
	tunnelCli    *tunnel.AgentClient
	tunnelCancel context.CancelFunc

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewExitService initializes a NAT Exit Node for Windows or Linux.
func NewExitService(ctx context.Context, cfg ExitConfig) (*ExitService, error) {
	if cfg.DataDir == "" {
		if runtime.GOOS == "windows" {
			cfg.DataDir = filepath.Join(os.Getenv("ProgramData"), "v6node-exit")
			if cfg.DataDir == "v6node-exit" {
				cfg.DataDir = `.v6node-exit-data`
			}
		} else {
			cfg.DataDir = "/var/lib/v6node-exit"
		}
	}
	if cfg.IdleTimeoutSec <= 0 {
		cfg.IdleTimeoutSec = 300
	}
	if cfg.GraceDrainSec <= 0 {
		cfg.GraceDrainSec = 10
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	wrappedLogger, logBuf := logbuf.WrapLogger(cfg.Logger, logbuf.DefaultCapacity)
	cfg.Logger = wrappedLogger
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create exit data dir: %w", err)
	}
	logBuf.PreloadTail(filepath.Join(cfg.DataDir, "exit-agent.log"), 200)

	repo, err := db.OpenNodeRepo(filepath.Join(cfg.DataDir, "exit.db"))
	if err != nil {
		return nil, err
	}
	pub, priv, err := auth.LoadOrCreateEd25519Key(filepath.Join(cfg.DataDir, "identity.key"))
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("exit identity key: %w", err)
	}
	if cfg.HubURL != "" {
		_ = repo.SetMeta(ctx, "hub_url", strings.TrimRight(cfg.HubURL, "/"))
	}

	// Local control token (protects 127.0.0.1:18039 Tray Companion API)
	localTok, err := loadOrCreateLocalToken(filepath.Join(cfg.DataDir, "local.token"))
	if err != nil {
		localTok, _ = auth.RandomTokenURL(24)
	}

	var (
		drv        netmgr.NetDriver
		canManage  bool
		initReason string
	)
	if cfg.Driver != nil {
		drv = cfg.Driver
		canManage = drv.Info().IPv6Subnet.IsValid()
	} else {
		drv, canManage, initReason, err = netmgr.NewExitNetDriver(ctx, cfg.DriverMode, cfg.Iface, cfg.IPv6Subnet)
		if err != nil {
			_ = repo.Close()
			return nil, fmt.Errorf("init exit net driver: %w", err)
		}
	}

	// CRITICAL SECURITY: Always enable SSRFGuard on NAT Exit Node so proxy clients CANNOT access home LAN (192.168.x.x / router admin)!
	ssrf := proxyengine.NewSSRFGuard(cfg.BlockPort25)
	if cfg.DriverMode == model.DriverMock && os.Getenv("V6NODE_ALLOW_LOOPBACK_TEST") == "1" {
		ssrf.SetAllowLoopbackForTests(true)
	}
	dialer := proxyengine.NewEgressDialer(ssrf, nil, drv.UsesFreebind())
	if cfg.DriverMode == model.DriverMock {
		dialer.MockLocalBypass = true
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	nodeID, _ := repo.GetMeta(ctx, "node_id")
	nodeName, _ := repo.GetMeta(ctx, "node_name")
	hubURL, _ := repo.GetMeta(ctx, "hub_url")

	settleWait := cfg.PrefixSettleWait
	if settleWait < 0 {
		settleWait = 0
	} else if settleWait == 0 && cfg.DriverMode != model.DriverMock && cfg.Driver == nil {
		settleWait = 10 * time.Second
	}

	s := &ExitService{
		cfg:                 cfg,
		logger:              cfg.Logger,
		logBuf:              logBuf,
		repo:                repo,
		driver:              drv,
		canManageIPv6:       canManage,
		initReason:          initReason,
		prefixSettleWait:    settleWait,
		lastCommittedSubnet: drv.Info().IPv6Subnet,
		ssrf:                ssrf,
		dialer:           dialer,
		localToken:       localTok,
		pubKey:           pub,
		privKey:          priv,
		machineID:        tunnel.ReadMachineID(cfg.DataDir),
		bootID:           tunnel.ReadBootID(),
		startedAt:        time.Now(),
		nodeID:           nodeID,
		nodeName:         nodeName,
		hubURL:           hubURL,
		slots:            make(map[string]model.ExitSlot),
		reservingIPs:     make(map[netip.Addr]struct{}),
		autoSlots:        make(map[string]*autoExitSlot),
		autoSlotInflight: make(map[string]*autoSlotFlight),
		autoSlotSem:      make(chan struct{}, 8),
		ctx:              runCtx,
		cancel:           runCancel,
	}
	if cfg.VersionOverride != "" {
		s.verOverride.Store(cfg.VersionOverride)
	}
	if rawMax, _ := repo.GetMeta(ctx, "exit_max_conns"); rawMax != "" {
		if v, err := strconv.Atoi(strings.TrimSpace(rawMax)); err == nil && v > 0 {
			s.maxConns.Store(int64(v))
		}
	}
	if canManage {
		s.reconciler = netmgr.NewReconciler(drv, repo, cfg.Logger)
	}

	s.relayCli = relaytunnel.NewClient(relaytunnel.ClientConfig{
		ExitNodeID:       nodeID,
		PrivKey:          priv,
		TransportMode:    cfg.TransportMode,
		TCPPoolSize:      cfg.TCPPoolSize,
		QUICProbeTimeout: cfg.QUICProbeTimeout,
		IdleTimeout:      time.Duration(cfg.IdleTimeoutSec) * time.Second,
		DialHandler:      s.handleRelayDial,
		Logger:           cfg.Logger,
	})
	return s, nil
}

// LocalToken returns the loopback Tray control token persisted in DataDir/local.token.
func (s *ExitService) LocalToken() string { return s.localToken }

// LogBuffer returns the in-memory redacted live log buffer.
func (s *ExitService) LogBuffer() *logbuf.RingBuffer { return s.logBuf }

// Driver returns the underlying NetDriver (useful for tests, e.g. SimulateSubnetChange).
func (s *ExitService) Driver() netmgr.NetDriver {
	s.driverMu.RLock()
	defer s.driverMu.RUnlock()
	return s.driver
}

func (s *ExitService) getDriverState() (netmgr.NetDriver, bool, string, *netmgr.Reconciler) {
	s.driverMu.RLock()
	defer s.driverMu.RUnlock()
	return s.driver, s.canManageIPv6, s.initReason, s.reconciler
}

// tryUpgradeIPv6Driver attempts to hot-upgrade an IPv4-only fallback Exit Node to a real IPv6-capable driver
// when the home ISP router finishes booting and delivers a dynamic IPv6 prefix AFTER the PC already started.
func (s *ExitService) tryUpgradeIPv6Driver(ctx context.Context) bool {
	if s.cfg.Driver != nil {
		return false
	}
	s.driverMu.RLock()
	alreadyCan := s.canManageIPv6
	s.driverMu.RUnlock()
	if alreadyCan {
		return false
	}

	newDrv, canManage, reason, err := netmgr.NewExitNetDriver(ctx, s.cfg.DriverMode, s.cfg.Iface, s.cfg.IPv6Subnet)
	if err != nil {
		return false
	}
	if !canManage {
		if newDrv != nil {
			_ = newDrv.Close()
		}
		return false
	}
	if err := newDrv.Setup(ctx); err != nil {
		s.logger.Warn("upgraded exit IPv6 driver setup warning", "err", err)
	}
	newRec := netmgr.NewReconciler(newDrv, s.repo, s.logger)

	s.driverMu.Lock()
	if s.canManageIPv6 {
		s.driverMu.Unlock()
		_ = newDrv.Close()
		return false
	}
	oldDrv := s.driver
	s.driver = newDrv
	s.canManageIPv6 = true
	s.initReason = reason
	s.reconciler = newRec
	s.driverMu.Unlock()

	if oldDrv != nil {
		_ = oldDrv.Close()
	}
	if s.ctx != nil && s.ctx.Err() == nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			newRec.Run(s.ctx)
		}()
	}
	s.refreshSSRFLocalIPs()
	info := newDrv.Info()
	s.logger.Info("upgraded NAT exit driver to IPv6 after ISP prefix became available",
		"driver", newDrv.Mode(), "iface", info.Iface, "subnet", info.IPv6Subnet.String())
	return true
}

func (s *ExitService) effectiveVersion() string {
	if v, ok := s.verOverride.Load().(string); ok && v != "" {
		return v
	}
	return Version
}

func (s *ExitService) effectiveOSType() string {
	if s.cfg.OSTypeOverride != "" {
		return s.cfg.OSTypeOverride
	}
	return runtime.GOOS
}

// SetVersionForTest updates the reported version and clears the updating flag (used by E2E tests simulating restart).
func (s *ExitService) SetVersionForTest(v string) {
	s.verOverride.Store(v)
	s.updating.Store(false)
}

// Start sets up the OS driver, probes real IPv6 capabilities, restores local slots & assigned relays,
// and starts outbound Relay tunnels + Hub WSS control plane.
func (s *ExitService) Start(ctx context.Context) error {
	drv, canManage, _, rec := s.getDriverState()
	if err := drv.Setup(ctx); err != nil {
		s.logger.Warn("exit net driver setup warning", "err", err)
	}
	s.refreshSSRFLocalIPs()

	// Load persisted exit slots into memory & ensure IPv6 addresses exist on NIC
	slots, err := s.repo.ListExitSlots(ctx)
	if err != nil {
		return fmt.Errorf("load exit slots: %w", err)
	}
	s.slotsMu.Lock()
	for _, sl := range slots {
		s.slots[sl.SlotID] = sl
	}
	s.slotCount.Store(int64(len(s.slots)))
	s.slotsMu.Unlock()

	// Probe verified IPv4 / IPv6 multi-address capabilities (skip blocking 500-slot rebind here; boot reconcile runs async below)
	_ = s.probeCapabilitiesInternal(ctx, false)

	// Restore persisted Relay targets & start outbound QUIC/TCP tunnel immediately (works even when Hub is offline!)
	relays, err := s.repo.ListAssignedRelays(ctx)
	if err == nil && len(relays) > 0 {
		s.applyAssignedRelays(relays)
	}
	s.relayCli.Start(s.ctx)

	// Restore IPv6 addresses asynchronously on boot so Windows SCM NEVER times out (30s) when 500+ slots exist!
	if canManage {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if rerr := s.reconcileSlotsOnBoot(s.ctx); rerr != nil {
				s.logger.Warn("exit slot boot reconcile warning", "err", rerr)
			}
		}()
	}

	if rec != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			rec.Run(s.ctx)
		}()
	}

	// Best-effort cleanup of stale Windows updater files and opt-in idle auto-update loop
	go s.cleanupStaleUpdateFiles()
	if runtime.GOOS == "windows" {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.autoUpdateLoop(s.ctx)
		}()
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.schedulerLoop(s.ctx)
	}()

	if err := s.StartTunnelIfEnrolled(ctx); err != nil {
		s.logger.Warn("exit hub tunnel start skipped", "err", err)
	}
	return nil
}

// Close shuts down outbound Relay tunnels, Hub tunnel, optionally removes managed IPv6 addresses from PC NIC, and closes DB.
func (s *ExitService) Close() error {
	s.cancel()
	s.tunnelMu.Lock()
	if s.tunnelCancel != nil {
		s.tunnelCancel()
	}
	s.tunnelMu.Unlock()

	if s.relayCli != nil {
		_ = s.relayCli.Close()
	}
	s.wg.Wait()

	// Leave personal Windows/Linux PC NIC clean on graceful exit (never remove IPv6Base!)
	drv, canManage, _, _ := s.getDriverState()
	if s.cfg.CleanupIPv6OnExit && canManage && drv != nil {
		base := drv.Info().IPv6Base
		var toDel []netip.Addr
		s.slotsMu.RLock()
		for _, sl := range s.slots {
			if sl.SharedBase || sl.EgressFamily != model.FamilyIPv6 || sl.EgressIP == "" {
				continue
			}
			if ip, err := netip.ParseAddr(sl.EgressIP); err == nil && ip.Unmap() != base {
				toDel = append(toDel, ip.Unmap())
			}
		}
		s.slotsMu.RUnlock()
		if len(toDel) > 0 {
			delCtx, delCancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = netmgr.DelIPs(delCtx, drv, toDel)
			delCancel()
		}
		s.cleanupAllAutoSlots()
	}
	if drv != nil {
		_ = drv.Close()
	}
	if s.repo != nil {
		return s.repo.Close()
	}
	return nil
}

func (s *ExitService) refreshSSRFLocalIPs() {
	drv, _, _, _ := s.getDriverState()
	if drv == nil || s.ssrf == nil {
		return
	}
	if ips, err := drv.ListLocalIPs(); err == nil {
		s.ssrf.SetLocalIPs(ips)
	}
}

// ProbeCapabilities refreshes the OS IPv6 prefix (hot-upgrading from IPv4-only if IPv6 just appeared),
// runs netmgr.ProbeIPv6Multi, rebinds any stale slots, and notifies Hub if capabilities or subnet changed.
func (s *ExitService) ProbeCapabilities(ctx context.Context) netmgr.ExitCapabilities {
	return s.probeCapabilitiesInternal(ctx, true)
}

func (s *ExitService) probeCapabilitiesInternal(ctx context.Context, rebindAndNotify bool) netmgr.ExitCapabilities {
	// NewExitService just selected the boot driver. Only retry discovery on a
	// later probe, otherwise IPv4-only hosts wait twice before opening the socket.
	upgraded := rebindAndNotify && s.tryUpgradeIPv6Driver(ctx)
	drv, canManage, initReason, _ := s.getDriverState()
	prevCaps := s.getCaps()
	oldSubnetStr := prevCaps.IPv6Subnet
	if oldSubnetStr == "" {
		if sub := drv.Info().IPv6Subnet; sub.IsValid() {
			oldSubnetStr = sub.String()
		}
	}
	if canManage {
		_, _, _ = drv.RefreshInfo()
	}
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	probeURL := ""
	if hubURL != "" {
		probeURL = strings.TrimRight(hubURL, "/") + "/api/v1/echo"
	}
	caps := netmgr.ProbeIPv6Multi(ctx, drv, canManage, initReason, probeURL)
	s.capsMu.Lock()
	s.caps = caps
	s.capsMu.Unlock()
	s.refreshSSRFLocalIPs()

	if rebindAndNotify {
		rebound := 0
		if canManage {
			if n, rerr := s.rebindStaleIPv6(ctx, "probe-prefix-changed"); rerr == nil {
				rebound = n
			}
		}
		capsChanged := upgraded ||
			prevCaps.IPv6Subnet != caps.IPv6Subnet ||
			prevCaps.IPv6Base != caps.IPv6Base ||
			prevCaps.IPv6BaseReady != caps.IPv6BaseReady ||
			prevCaps.IPv6MultiReady != caps.IPv6MultiReady ||
			prevCaps.IPv6MultiReason != caps.IPv6MultiReason
		if capsChanged || rebound > 0 {
			info := drv.Info()
			s.pushSubnetMetaToHub(ctx, oldSubnetStr, info, caps, rebound)
		}
	}
	return caps
}

func (s *ExitService) getCaps() netmgr.ExitCapabilities {
	s.capsMu.RLock()
	defer s.capsMu.RUnlock()
	return s.caps
}

func (s *ExitService) applyAssignedRelays(items []model.ExitRelaySyncItem) {
	relays := make([]relaytunnel.AssignedRelay, 0, len(items))
	for _, it := range items {
		pk, err := base64.StdEncoding.DecodeString(it.RelayPubKeyB64)
		if err != nil || len(pk) != ed25519.PublicKeySize {
			continue
		}
		relays = append(relays, relaytunnel.AssignedRelay{
			RelayNodeID: it.RelayNodeID,
			RelayAddr:   it.RelayAddr,
			RelayPubKey: ed25519.PublicKey(pk),
		})
	}
	s.relayCli.SetRelays(relays)
}

func (s *ExitService) reconcileSlotsOnBoot(ctx context.Context) error {
	if _, err := s.rebindStaleIPv6(ctx, "boot-prefix-changed"); err != nil {
		return err
	}
	drv, canManage, _, _ := s.getDriverState()
	if !canManage || drv == nil {
		return nil
	}
	info := drv.Info()
	s.slotsMu.RLock()
	list := make([]model.ExitSlot, 0, len(s.slots))
	for _, sl := range s.slots {
		list = append(list, sl)
	}
	s.slotsMu.RUnlock()

	presentSet := make(map[netip.Addr]struct{})
	if curIPs, err := drv.ListGlobalIPv6(); err == nil {
		for _, cip := range curIPs {
			presentSet[cip.Unmap()] = struct{}{}
		}
	}

	var (
		toAdd       []netip.Addr
		managedRows []model.ManagedAddr
	)
	now := time.Now().UTC()
	for _, sl := range list {
		if sl.EgressFamily != model.FamilyIPv6 || sl.SharedBase || sl.EgressIP == "" {
			continue
		}
		ip, err := netip.ParseAddr(sl.EgressIP)
		if err != nil || !info.IPv6Subnet.Contains(ip.Unmap()) {
			continue
		}
		u := ip.Unmap()
		if _, exists := presentSet[u]; !exists {
			toAdd = append(toAdd, u)
		}
		managedRows = append(managedRows, model.ManagedAddr{
			IP:        u.String(),
			Port:      sl.RelayPort,
			State:     model.AddrStateActive,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	if len(toAdd) > 0 {
		if _, err := netmgr.AddIPs(ctx, drv, toAdd); err != nil {
			return err
		}
	}
	if len(managedRows) > 0 {
		_ = s.repo.UpsertManagedAddrsBatch(ctx, managedRows)
	}
	return nil
}

// SetMaxConns updates and persists this Exit Node's local concurrent connection cap (0 = unlimited).
func (s *ExitService) SetMaxConns(ctx context.Context, max int) error {
	if max < 0 {
		max = 0
	}
	if err := s.repo.SetMeta(ctx, "exit_max_conns", strconv.Itoa(max)); err != nil {
		return err
	}
	s.maxConns.Store(int64(max))
	return nil
}

// MaxConns returns this Exit Node's configured concurrent connection cap (0 = unlimited).
func (s *ExitService) MaxConns() int {
	return int(s.maxConns.Load())
}

// handleRelayDial handles an incoming DIAL stream from a Relay Node on this NAT Exit Node.
func (s *ExitService) handleRelayDial(ctx context.Context, req relaytunnel.DialRequest) (net.Conn, byte, string) {
	// Layer-2 local concurrency cap across all Relays sharing this Exit Node
	for {
		cur := s.activeConns.Load()
		lim := s.maxConns.Load()
		if lim > 0 && cur >= lim {
			return nil, relaytunnel.StatusErrOverloaded, fmt.Sprintf("exit node reached max_conns (%d/%d)", cur, lim)
		}
		if s.activeConns.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	handedOff := false
	defer func() {
		if !handedOff {
			s.activeConns.Add(-1)
		}
	}()

	s.slotsMu.RLock()
	slot, ok := s.slots[req.SlotID]
	s.slotsMu.RUnlock()
	if !ok {
		if strings.HasPrefix(req.SlotID, "auto:") {
			var err error
			slot, err = s.resolveAutoSlot(ctx, req.SlotID)
			if err != nil {
				return nil, relaytunnel.StatusErrDialFailed, err.Error()
			}
		} else {
			return nil, relaytunnel.StatusErrSlotNotFound, fmt.Sprintf("exit slot %q not found", req.SlotID)
		}
	}

	conn, err := s.dialer.DialTarget(ctx, req.Host, int(req.Port), slot.EgressFamily, slot.EgressIP, slot.IPv4Fallback)
	if err != nil {
		if errors.Is(err, proxyengine.ErrPort25Blocked) {
			return nil, relaytunnel.StatusErrPort25, err.Error()
		}
		if errors.Is(err, proxyengine.ErrSSRFBlocked) {
			return nil, relaytunnel.StatusErrSSRF, err.Error()
		}
		return nil, relaytunnel.StatusErrDialFailed, err.Error()
	}

	handedOff = true
	return &exitCountingConn{
		Conn: conn,
		svc:  s,
	}, relaytunnel.StatusOK, ""
}

// resolveAutoSlot lazily allocates or reuses a Dynamic Auto-Slot ("auto:<relay_node_id>:<relay_port>:<egress_mode>")
// when a Relay fails over or load-balances onto this Exit Node without a pre-allocated static slot.
// Uses per-slot singleflight + lock-free AddIP with bounded concurrency (8) so 100+ simultaneous failover
// connections never serialize behind autoSlotsMu during Windows DAD.
func (s *ExitService) resolveAutoSlot(ctx context.Context, rawSlotID string) (model.ExitSlot, error) {
	parts := strings.Split(rawSlotID, ":")
	if len(parts) < 4 || parts[0] != "auto" {
		return model.ExitSlot{}, fmt.Errorf("invalid auto slot format %q", rawSlotID)
	}
	relayNodeID := parts[1]
	relayPort, _ := strconv.Atoi(parts[2])
	mode := parts[3]

	now := time.Now().UTC()
	drv, canManage, _, _ := s.getDriverState()
	info := drv.Info()
	caps := s.getCaps()

	for {
		s.autoSlotsMu.Lock()
		var staleIP string
		if existing, ok := s.autoSlots[rawSlotID]; ok {
			valid := true
			if existing.egressFamily == model.FamilyIPv6 && !existing.sharedBase && existing.egressIP != "" && canManage {
				if ip, err := netip.ParseAddr(existing.egressIP); err != nil || !info.IPv6Subnet.IsValid() || !info.IPv6Subnet.Contains(ip.Unmap()) {
					valid = false
					if err == nil && ip.Unmap() != info.IPv6Base {
						staleIP = existing.egressIP
					}
					delete(s.autoSlots, rawSlotID)
				}
			}
			if valid {
				existing.lastUsedAt = now
				out := model.ExitSlot{
					SlotID:       existing.slotID,
					RelayNodeID:  existing.relayNodeID,
					RelayPort:    existing.relayPort,
					EgressIP:     existing.egressIP,
					EgressFamily: existing.egressFamily,
					IPv4Fallback: existing.ipv4Fallback,
					SharedBase:   existing.sharedBase,
				}
				s.autoSlotsMu.Unlock()
				return out, nil
			}
		}

		// Singleflight: if another dial is already allocating this exact rawSlotID, wait outside the lock.
		if fl, inflight := s.autoSlotInflight[rawSlotID]; inflight {
			s.autoSlotsMu.Unlock()
			if staleIP != "" {
				s.cleanupSingleStaleAutoIP(staleIP)
			}
			select {
			case <-fl.done:
				return fl.slot, fl.err
			case <-ctx.Done():
				return model.ExitSlot{}, ctx.Err()
			}
		}

		// Claim singleflight ownership for rawSlotID and release autoSlotsMu before doing OS/DB I/O.
		fl := &autoSlotFlight{done: make(chan struct{})}
		s.autoSlotInflight[rawSlotID] = fl
		s.autoSlotsMu.Unlock()

		if staleIP != "" {
			s.cleanupSingleStaleAutoIP(staleIP)
		}

		slot, as, allocErr := s.allocateAutoSlotUnlocked(ctx, rawSlotID, relayNodeID, relayPort, mode, now, info, caps)

		s.autoSlotsMu.Lock()
		if allocErr == nil && as != nil {
			s.autoSlots[rawSlotID] = as
		}
		delete(s.autoSlotInflight, rawSlotID)
		fl.slot = slot
		fl.err = allocErr
		close(fl.done)
		s.autoSlotsMu.Unlock()
		return slot, allocErr
	}
}

func (s *ExitService) cleanupSingleStaleAutoIP(ipStr string) {
	drv, _, _, _ := s.getDriverState()
	if drv != nil {
		if ip, err := netip.ParseAddr(ipStr); err == nil {
			_ = drv.DelIP(ip.Unmap())
		}
	}
	cCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.repo.DeleteManagedAddr(cCtx, ipStr)
}

func (s *ExitService) allocateAutoSlotUnlocked(
	ctx context.Context,
	rawSlotID, relayNodeID string,
	relayPort int,
	mode string,
	now time.Time,
	info netmgr.NetInfo,
	caps netmgr.ExitCapabilities,
) (model.ExitSlot, *autoExitSlot, error) {
	s.ipv4Mu.RLock()
	ipv4Egress := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if ipv4Egress == "" {
		ipv4Egress = info.IPv4LAN
	}

	as := &autoExitSlot{
		slotID:      rawSlotID,
		relayNodeID: relayNodeID,
		relayPort:   relayPort,
		lastUsedAt:  now,
	}

	drv, canManage, _, _ := s.getDriverState()
	allocateUniqueV6 := func() (string, error) {
		select {
		case s.autoSlotSem <- struct{}{}:
			defer func() { <-s.autoSlotSem }()
		case <-ctx.Done():
			return "", ctx.Err()
		}

		// Reserve a collision-free candidate IPv6 under brief locks
		s.slotsMu.Lock()
		exclude := make(map[netip.Addr]struct{}, len(s.slots)+len(s.reservingIPs)+8)
		if info.IPv6Base.IsValid() {
			exclude[info.IPv6Base] = struct{}{}
		}
		for _, sl := range s.slots {
			if ip, err := netip.ParseAddr(sl.EgressIP); err == nil {
				exclude[ip.Unmap()] = struct{}{}
			}
		}
		for rip := range s.reservingIPs {
			exclude[rip] = struct{}{}
		}
		s.autoSlotsMu.Lock()
		for _, existing := range s.autoSlots {
			if ip, err := netip.ParseAddr(existing.egressIP); err == nil {
				exclude[ip.Unmap()] = struct{}{}
			}
		}
		s.autoSlotsMu.Unlock()

		ip, err := netmgr.GenerateRandom(info.IPv6Subnet, exclude)
		if err != nil {
			s.slotsMu.Unlock()
			return "", err
		}
		s.reservingIPs[ip] = struct{}{}
		s.slotsMu.Unlock()

		defer func() {
			s.slotsMu.Lock()
			delete(s.reservingIPs, ip)
			s.slotsMu.Unlock()
		}()

		if err := s.repo.UpsertManagedAddr(ctx, model.ManagedAddr{IP: ip.String(), Port: relayPort, State: model.AddrStatePending}); err != nil {
			return "", err
		}
		if err := drv.AddIP(ip); err != nil {
			rbCtx, rbCancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.repo.DeleteManagedAddr(rbCtx, ip.String())
			rbCancel()
			return "", err
		}
		_ = s.repo.UpsertManagedAddr(ctx, model.ManagedAddr{IP: ip.String(), Port: relayPort, State: model.AddrStateActive})
		return ip.String(), nil
	}

	switch mode {
	case "4":
		as.egressFamily = model.FamilyIPv4
		as.ipv4Fallback = false
		as.egressIP = ipv4Egress
	case "46":
		as.egressFamily = model.FamilyIPv4
		as.ipv4Fallback = true
		as.egressIP = ipv4Egress
	case "6":
		if caps.IPv6MultiReady && canManage && info.IPv6Subnet.IsValid() {
			ipStr, err := allocateUniqueV6()
			if err != nil {
				return model.ExitSlot{}, nil, fmt.Errorf("auto-slot IPv6 alloc failed: %w", err)
			}
			as.egressFamily = model.FamilyIPv6
			as.ipv4Fallback = false
			as.egressIP = ipStr
		} else if caps.IPv6BaseReady && info.IPv6Base.IsValid() {
			as.egressFamily = model.FamilyIPv6
			as.ipv4Fallback = false
			as.sharedBase = true
			as.egressIP = info.IPv6Base.String()
		} else {
			return model.ExitSlot{}, nil, errors.New("exit node does not support strict IPv6 auto-slot")
		}
	default: // "64" — IPv6 preferred, seamless IPv4 fallback on IPv4-only backup Exits
		if caps.IPv6MultiReady && canManage && info.IPv6Subnet.IsValid() {
			if ipStr, err := allocateUniqueV6(); err == nil {
				as.egressFamily = model.FamilyIPv6
				as.ipv4Fallback = true
				as.egressIP = ipStr
			} else {
				as.egressFamily = model.FamilyIPv4
				as.ipv4Fallback = false
				as.egressIP = ipv4Egress
			}
		} else if caps.IPv6BaseReady && info.IPv6Base.IsValid() {
			as.egressFamily = model.FamilyIPv6
			as.ipv4Fallback = true
			as.sharedBase = true
			as.egressIP = info.IPv6Base.String()
		} else {
			as.egressFamily = model.FamilyIPv4
			as.ipv4Fallback = false
			as.egressIP = ipv4Egress
		}
	}

	return model.ExitSlot{
		SlotID:       as.slotID,
		RelayNodeID:  as.relayNodeID,
		RelayPort:    as.relayPort,
		EgressIP:     as.egressIP,
		EgressFamily: as.egressFamily,
		IPv4Fallback: as.ipv4Fallback,
		SharedBase:   as.sharedBase,
	}, as, nil
}

func (s *ExitService) cleanupIdleAutoSlots(ctx context.Context, maxIdle time.Duration) {
	now := time.Now().UTC()
	drv, canManage, _, _ := s.getDriverState()
	base := drv.Info().IPv6Base
	s.autoSlotsMu.Lock()
	var expiredIPs []string
	for id, as := range s.autoSlots {
		if now.Sub(as.lastUsedAt) >= maxIdle {
			if as.egressFamily == model.FamilyIPv6 && !as.sharedBase && as.egressIP != "" {
				expiredIPs = append(expiredIPs, as.egressIP)
			}
			delete(s.autoSlots, id)
		}
	}
	s.autoSlotsMu.Unlock()

	if canManage && drv != nil && len(expiredIPs) > 0 {
		var toDel []netip.Addr
		for _, ipStr := range expiredIPs {
			if ip, err := netip.ParseAddr(ipStr); err == nil && ip.Unmap() != base {
				toDel = append(toDel, ip.Unmap())
			}
		}
		if len(toDel) > 0 {
			_ = netmgr.DelIPs(ctx, drv, toDel)
		}
		_ = s.repo.DeleteManagedAddrsBatch(ctx, expiredIPs)
	}
}

func (s *ExitService) cleanupAllAutoSlots() {
	drv, _, _, _ := s.getDriverState()
	base := drv.Info().IPv6Base
	s.autoSlotsMu.Lock()
	var ips []netip.Addr
	for id, as := range s.autoSlots {
		if as.egressFamily == model.FamilyIPv6 && !as.sharedBase && as.egressIP != "" {
			if ip, err := netip.ParseAddr(as.egressIP); err == nil && ip.Unmap() != base {
				ips = append(ips, ip.Unmap())
			}
		}
		delete(s.autoSlots, id)
	}
	s.autoSlotsMu.Unlock()
	if len(ips) > 0 && drv != nil {
		cCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = netmgr.DelIPs(cCtx, drv, ips)
		cancel()
	}
}

type exitCountingConn struct {
	net.Conn
	svc       *ExitService
	closeOnce sync.Once
}

func (c *exitCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.svc.bytesOut.Add(int64(n))
	}
	return n, err
}

func (c *exitCountingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.svc.bytesIn.Add(int64(n))
	}
	return n, err
}

func (c *exitCountingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *exitCountingConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.svc.activeConns.Add(-1)
		err = c.Conn.Close()
	})
	return err
}

// AllocateSlots allocates N new egress slots (IPv6 unique per slot if supported, or IPv4 / shared_base IPv6)
// and adds any newly allocated IPv6 addresses to the Windows/Linux NIC.
func (s *ExitService) AllocateSlots(ctx context.Context, req model.CreateExitSlotsRequest) (*model.CreateExitSlotsResponse, error) {
	count := req.Count
	if count <= 0 {
		count = 1
	}
	if count > 500 {
		return nil, errors.New("tối đa 500 slot mỗi lần cấp phát trên Exit Node")
	}

	caps := s.getCaps()
	drv, _, _, _ := s.getDriverState()
	info := drv.Info()

	// Determine egress family & fallback from requested mode ("64", "6", "4", "46")
	mode := strings.TrimSpace(req.EgressMode)
	if mode == "" {
		if caps.IPv6MultiReady {
			mode = "64"
		} else {
			mode = "4"
		}
	}
	var family string
	var v4Fallback bool
	switch mode {
	case "6":
		family = model.FamilyIPv6
		v4Fallback = false
	case "4":
		family = model.FamilyIPv4
		v4Fallback = false
	case "46":
		family = model.FamilyIPv4
		v4Fallback = true
	default: // "64"
		family = model.FamilyIPv6
		v4Fallback = true
	}

	needUniqueV6 := family == model.FamilyIPv6 && !req.SharedBase
	if needUniqueV6 && !caps.IPv6MultiReady {
		if caps.IPv6BaseReady && count == 1 {
			// Automatically fall back to shared_base when user only asks for 1 IPv6 proxy on non-multi host
			req.SharedBase = true
			needUniqueV6 = false
		} else {
			reason := caps.IPv6MultiReason
			if reason == "" {
				reason = "máy này chưa hỗ trợ thêm nhiều IPv6"
			}
			return nil, fmt.Errorf("không thể tạo nhiều proxy IPv6 trên Exit Node: %s (hãy chọn chế độ IPv4 -4 hoặc bật quyền Service/Admin trên mạng có IPv6 /64)", reason)
		}
	}

	// Phase 1: Under brief slotsMu lock (<1ms), build exclusion set & reserve candidate IPv6s
	s.slotsMu.Lock()
	exclude := make(map[netip.Addr]struct{}, len(s.slots)+len(s.reservingIPs)+count+2)
	if info.IPv6Base.IsValid() {
		exclude[info.IPv6Base] = struct{}{}
	}
	for _, sl := range s.slots {
		if ip, err := netip.ParseAddr(sl.EgressIP); err == nil {
			exclude[ip.Unmap()] = struct{}{}
		}
	}
	for rip := range s.reservingIPs {
		exclude[rip] = struct{}{}
	}
	existingSlotCount := len(s.slots)

	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if ipv4Pub == "" {
		ipv4Pub = info.IPv4LAN
	}

	now := time.Now().UTC()
	created := make([]model.ExitSlot, 0, count)
	candidateIPs := make([]netip.Addr, 0, count)
	candidateIPStrs := make([]string, 0, count)
	pendingRows := make([]model.ManagedAddr, 0, count)

	var genErr error
	for i := 0; i < count; i++ {
		slotID := "slot_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
		var egressIP string
		if family == model.FamilyIPv4 {
			egressIP = ipv4Pub
		} else if req.SharedBase {
			if !info.IPv6Base.IsValid() {
				genErr = errors.New("máy Exit không có địa chỉ IPv6 nền")
				break
			}
			egressIP = info.IPv6Base.String()
		} else {
			var ip netip.Addr
			if req.IPv6Mode == "sequential" {
				ip, _, genErr = netmgr.GenerateSequential(info.IPv6Subnet, uint64(existingSlotCount+i+1), exclude)
			} else {
				ip, genErr = netmgr.GenerateRandom(info.IPv6Subnet, exclude)
			}
			if genErr != nil {
				break
			}
			exclude[ip] = struct{}{}
			s.reservingIPs[ip] = struct{}{}
			candidateIPs = append(candidateIPs, ip)
			candidateIPStrs = append(candidateIPStrs, ip.String())
			pendingRows = append(pendingRows, model.ManagedAddr{
				IP:        ip.String(),
				State:     model.AddrStatePending,
				CreatedAt: now,
				UpdatedAt: now,
			})
			egressIP = ip.String()
		}

		created = append(created, model.ExitSlot{
			SlotID:        slotID,
			RelayNodeID:   req.RelayNodeID,
			EgressIP:      egressIP,
			EgressFamily:  family,
			IPv4Fallback:  v4Fallback,
			SharedBase:    req.SharedBase,
			AutoRotateMin: req.AutoRotateMin,
			Generation:    1,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
	}
	if genErr != nil {
		for _, ip := range candidateIPs {
			delete(s.reservingIPs, ip)
		}
		s.slotsMu.Unlock()
		return nil, genErr
	}
	s.slotsMu.Unlock()

	// Always release candidate reservations on any exit path
	defer func() {
		if len(candidateIPs) == 0 {
			return
		}
		s.slotsMu.Lock()
		for _, ip := range candidateIPs {
			delete(s.reservingIPs, ip)
		}
		s.slotsMu.Unlock()
	}()

	// Phase 2: Run batch SQLite writes and pipelined OS AddIPBatch OUTSIDE slotsMu!
	// TrayStatus(), Status(), and all live proxy traffic stay 100% unblocked!
	rollbackAdded := func(added []netip.Addr) {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rbCancel()
		if len(added) > 0 {
			_ = netmgr.DelIPs(rbCtx, drv, added)
		}
		if len(candidateIPStrs) > 0 {
			_ = s.repo.DeleteManagedAddrsBatch(rbCtx, candidateIPStrs)
		}
	}

	var addedIPs []netip.Addr
	if len(candidateIPs) > 0 {
		if err := s.repo.UpsertManagedAddrsBatch(ctx, pendingRows); err != nil {
			return nil, err
		}
		var addErr error
		addedIPs, addErr = netmgr.AddIPs(ctx, drv, candidateIPs)
		if addErr != nil {
			rollbackAdded(addedIPs)
			return nil, fmt.Errorf("gắn IPv6 hàng loạt thất bại: %w", addErr)
		}
		activeNow := time.Now().UTC()
		activeRows := make([]model.ManagedAddr, len(pendingRows))
		for i, pr := range pendingRows {
			pr.State = model.AddrStateActive
			pr.UpdatedAt = activeNow
			activeRows[i] = pr
		}
		_ = s.repo.UpsertManagedAddrsBatch(ctx, activeRows)
	}

	if err := s.repo.UpsertExitSlotsBatch(ctx, created); err != nil {
		rollbackAdded(addedIPs)
		return nil, err
	}

	// Phase 3: Commit newly allocated slots into memory under brief lock (<1ms)
	s.slotsMu.Lock()
	for _, sl := range created {
		s.slots[sl.SlotID] = sl
	}
	s.slotCount.Store(int64(len(s.slots)))
	s.slotsMu.Unlock()
	return &model.CreateExitSlotsResponse{Slots: created}, nil
}

// BindRelayPorts records the Relay Node's assigned public port numbers onto existing exit slots.
func (s *ExitService) BindRelayPorts(ctx context.Context, bindings map[string]int) error {
	s.slotsMu.Lock()
	defer s.slotsMu.Unlock()
	var updated []model.ExitSlot
	for slotID, port := range bindings {
		sl, ok := s.slots[slotID]
		if !ok {
			continue
		}
		if sl.RelayPort != port {
			sl.RelayPort = port
			updated = append(updated, sl)
		}
	}
	if err := s.repo.UpdateExitSlotPorts(ctx, updated); err != nil {
		return err
	}
	for _, sl := range updated {
		s.slots[sl.SlotID] = sl
	}
	return nil
}

// RotateSlots rotates egress IPv6 addresses for specified slot_ids (or all IPv6 slots if All=true),
// draining old IPv6s after GraceDrainSec, and notifies Hub so Relay mirrors update seamlessly.
// Runs pipelined AddIPBatch & SQLite batch TX outside slotsMu so Tray & live traffic stay unblocked!
func (s *ExitService) RotateSlots(ctx context.Context, req model.ExitSlotRotateRequest) ([]model.ExitSlotRotateResult, error) {
	caps := s.getCaps()
	drv, _, _, _ := s.getDriverState()
	info := drv.Info()

	type rotPlan struct {
		slot  model.ExitSlot
		oldIP string
		newIP netip.Addr
	}

	// Phase 1: Snapshot eligible targets & reserve new random IPv6s under brief slotsMu lock
	s.slotsMu.Lock()
	var targets []model.ExitSlot
	if req.All {
		for _, sl := range s.slots {
			targets = append(targets, sl)
		}
	} else {
		for _, id := range req.SlotIDs {
			if sl, ok := s.slots[id]; ok {
				targets = append(targets, sl)
			}
		}
	}
	exclude := make(map[netip.Addr]struct{}, len(s.slots)+len(s.reservingIPs)+len(targets)+2)
	if info.IPv6Base.IsValid() {
		exclude[info.IPv6Base] = struct{}{}
	}
	for _, sl := range s.slots {
		if ip, err := netip.ParseAddr(sl.EgressIP); err == nil {
			exclude[ip.Unmap()] = struct{}{}
		}
	}
	for rip := range s.reservingIPs {
		exclude[rip] = struct{}{}
	}

	var (
		results      []model.ExitSlotRotateResult
		plans        []rotPlan
		newIPs       []netip.Addr
		newIPStrs    []string
		pendingRows  []model.ManagedAddr
	)
	now := time.Now().UTC()
	for _, sl := range targets {
		if sl.EgressFamily != model.FamilyIPv6 || sl.SharedBase || !caps.IPv6MultiReady {
			results = append(results, model.ExitSlotRotateResult{
				SlotID:     sl.SlotID,
				RelayPort:  sl.RelayPort,
				OldIP:      sl.EgressIP,
				NewIP:      sl.EgressIP,
				Generation: sl.Generation,
				Error:      "slot không hỗ trợ xoay IPv6 (chế độ IPv4 hoặc shared_base)",
			})
			continue
		}
		newIP, err := netmgr.GenerateRandom(info.IPv6Subnet, exclude)
		if err != nil {
			results = append(results, model.ExitSlotRotateResult{SlotID: sl.SlotID, RelayPort: sl.RelayPort, Error: err.Error()})
			continue
		}
		exclude[newIP] = struct{}{}
		s.reservingIPs[newIP] = struct{}{}
		newIPs = append(newIPs, newIP)
		newIPStrs = append(newIPStrs, newIP.String())
		pendingRows = append(pendingRows, model.ManagedAddr{
			IP:        newIP.String(),
			Port:      sl.RelayPort,
			State:     model.AddrStatePending,
			CreatedAt: now,
			UpdatedAt: now,
		})
		plans = append(plans, rotPlan{slot: sl, oldIP: sl.EgressIP, newIP: newIP})
	}
	s.slotsMu.Unlock()

	if len(plans) == 0 {
		return results, nil
	}

	defer func() {
		s.slotsMu.Lock()
		for _, ip := range newIPs {
			delete(s.reservingIPs, ip)
		}
		s.slotsMu.Unlock()
	}()

	// Phase 2: Batch write-ahead pending + pipelined AddIPBatch OUTSIDE slotsMu
	if err := s.repo.UpsertManagedAddrsBatch(ctx, pendingRows); err != nil {
		return nil, err
	}
	addedIPs, addErr := netmgr.AddIPs(ctx, drv, newIPs)
	if addErr != nil {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
		if len(addedIPs) > 0 {
			_ = netmgr.DelIPs(rbCtx, drv, addedIPs)
		}
		_ = s.repo.DeleteManagedAddrsBatch(rbCtx, newIPStrs)
		rbCancel()
		return nil, fmt.Errorf("xoay IPv6 hàng loạt thất bại: %w", addErr)
	}

	activeNow := time.Now().UTC()
	activeRows := make([]model.ManagedAddr, len(pendingRows))
	for i, pr := range pendingRows {
		pr.State = model.AddrStateActive
		pr.UpdatedAt = activeNow
		activeRows[i] = pr
	}
	_ = s.repo.UpsertManagedAddrsBatch(ctx, activeRows)

	var (
		toSave       []model.ExitSlot
		syncItems    []model.RelayExitSlotSync
		drainRows    []model.ManagedAddr
		forceDelIPs  []netip.Addr
		forceDelStrs []string
	)
	delAt := activeNow.Add(time.Duration(s.cfg.GraceDrainSec) * time.Second)

	// Phase 3: Commit rotated slots under brief slotsMu lock (<1ms)
	s.slotsMu.Lock()
	for _, pl := range plans {
		cur, exists := s.slots[pl.slot.SlotID]
		if !exists {
			continue
		}
		cur.EgressIP = pl.newIP.String()
		cur.Generation++
		cur.LastRotatedAt = &activeNow
		cur.UpdatedAt = activeNow
		s.slots[cur.SlotID] = cur
		toSave = append(toSave, cur)

		if pl.oldIP != "" && pl.oldIP != cur.EgressIP {
			if req.Force {
				if parsed, perr := netip.ParseAddr(pl.oldIP); perr == nil {
					forceDelIPs = append(forceDelIPs, parsed.Unmap())
				}
				forceDelStrs = append(forceDelStrs, pl.oldIP)
			} else {
				drainRows = append(drainRows, model.ManagedAddr{
					IP:        pl.oldIP,
					Port:      cur.RelayPort,
					State:     model.AddrStateDraining,
					DeleteAt:  &delAt,
					CreatedAt: activeNow,
					UpdatedAt: activeNow,
				})
			}
		}

		results = append(results, model.ExitSlotRotateResult{
			SlotID:     cur.SlotID,
			RelayPort:  cur.RelayPort,
			OldIP:      pl.oldIP,
			NewIP:      cur.EgressIP,
			Generation: cur.Generation,
		})
		syncItems = append(syncItems, model.RelayExitSlotSync{
			SlotID:       cur.SlotID,
			RelayNodeID:  cur.RelayNodeID,
			RelayPort:    cur.RelayPort,
			EgressIP:     cur.EgressIP,
			EgressFamily: cur.EgressFamily,
			IPv4Fallback: cur.IPv4Fallback,
			Generation:   cur.Generation,
		})
	}
	s.slotsMu.Unlock()

	if len(drainRows) > 0 {
		_ = s.repo.UpsertManagedAddrsBatch(ctx, drainRows)
	}
	if len(forceDelIPs) > 0 {
		_ = netmgr.DelIPs(ctx, drv, forceDelIPs)
	}
	if len(forceDelStrs) > 0 {
		_ = s.repo.DeleteManagedAddrsBatch(ctx, forceDelStrs)
	}
	if len(toSave) > 0 {
		_ = s.repo.UpsertExitSlotsBatch(ctx, toSave)
	}
	if len(syncItems) > 0 {
		go s.pushSlotSyncToHub(s.ctx, syncItems)
	}
	return results, nil
}

// DeleteSlots deletes exit slots and removes their managed IPv6 addresses from the Windows/Linux NIC in batch.
func (s *ExitService) DeleteSlots(ctx context.Context, slotIDs []string) error {
	if len(slotIDs) == 0 {
		return nil
	}
	s.slotsMu.Lock()
	var toDelStrs []string
	for _, id := range slotIDs {
		if sl, ok := s.slots[id]; ok {
			if sl.EgressFamily == model.FamilyIPv6 && !sl.SharedBase && sl.EgressIP != "" {
				toDelStrs = append(toDelStrs, sl.EgressIP)
			}
			delete(s.slots, id)
		}
	}
	s.slotCount.Store(int64(len(s.slots)))
	s.slotsMu.Unlock()

	if err := s.repo.DeleteExitSlotsBatch(ctx, slotIDs); err != nil {
		return err
	}
	if len(toDelStrs) > 0 {
		drv, _, _, _ := s.getDriverState()
		base := drv.Info().IPv6Base
		toDelIPs := make([]netip.Addr, 0, len(toDelStrs))
		for _, ipStr := range toDelStrs {
			if ip, err := netip.ParseAddr(ipStr); err == nil && ip.Unmap() != base {
				toDelIPs = append(toDelIPs, ip.Unmap())
			}
		}
		if len(toDelIPs) > 0 && drv != nil {
			_ = netmgr.DelIPs(ctx, drv, toDelIPs)
		}
		_ = s.repo.DeleteManagedAddrsBatch(ctx, toDelStrs)
	}
	return nil
}

// rebindStaleIPv6 detects if the home ISP router changed the /64 IPv6 prefix (or delivered IPv6 after an
// IPv4-only boot), updates capabilities, regenerates all managed IPv6 exit slots in the new prefix without
// blocking slotsMu during OS I/O, sweeps dead old-prefix addresses, and syncs Hub + Relay Nodes!
func (s *ExitService) rebindStaleIPv6(ctx context.Context, reason string) (int, error) {
	settle := reason == "isp-prefix-changed" || reason == "hub-reconnect"
	return s.rebindStaleIPv6WithOptions(ctx, reason, settle)
}

func (s *ExitService) hasStaleIPv6Slots(subnet netip.Prefix) bool {
	if !subnet.IsValid() {
		return false
	}
	s.slotsMu.RLock()
	defer s.slotsMu.RUnlock()
	for _, sl := range s.slots {
		if sl.EgressFamily != model.FamilyIPv6 || sl.EgressIP == "" {
			continue
		}
		if ip, err := netip.ParseAddr(sl.EgressIP); err != nil || !subnet.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (s *ExitService) rebindStaleIPv6WithOptions(ctx context.Context, reason string, settle bool) (int, error) {
	s.rebindMu.Lock()
	defer s.rebindMu.Unlock()

	drv, canManage, initReason, _ := s.getDriverState()
	upgraded := false
	if !canManage {
		upgraded = s.tryUpgradeIPv6Driver(ctx)
		drv, canManage, initReason, _ = s.getDriverState()
	}
	if !canManage || drv == nil {
		return 0, nil
	}

	prevCaps := s.getCaps()
	origSub := s.lastCommittedSubnet
	if !origSub.IsValid() {
		origSub = drv.Info().IPv6Subnet
	}
	oldSubnetStr := ""
	if origSub.IsValid() {
		oldSubnetStr = origSub.String()
	} else if prevCaps.IPv6Subnet != "" {
		oldSubnetStr = prevCaps.IPv6Subnet
	}

	info, changed, err := drv.RefreshInfo()
	if err != nil || !info.IPv6Subnet.IsValid() || info.IPv6Subnet.Bits() > 64 {
		return 0, err
	}

	newSubnetStr := info.IPv6Subnet.String()
	newBaseStr := ""
	if info.IPv6Base.IsValid() {
		newBaseStr = info.IPv6Base.String()
	}
	subnetChanged := changed || upgraded ||
		(origSub.IsValid() && info.IPv6Subnet != origSub) ||
		(prevCaps.IPv6Subnet != newSubnetStr) ||
		(newBaseStr != "" && prevCaps.IPv6Base != newBaseStr)

	// Anti-Flap Debounce / Settle Window for automatic ISP/reconnect triggers
	if settle && s.prefixSettleWait > 0 && (subnetChanged || s.hasStaleIPv6Slots(info.IPv6Subnet)) {
		candidate := info.IPv6Subnet
		s.logger.Info("NAT exit IPv6 prefix change detected; waiting for prefix to settle before rebinding",
			"reason", reason,
			"old_subnet", oldSubnetStr,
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
			recheckInfo, _, rerr := drv.RefreshInfo()
			if rerr != nil || !recheckInfo.IPv6Subnet.IsValid() || recheckInfo.IPv6Subnet.Bits() > 64 {
				s.logger.Warn("NAT exit IPv6 prefix unstable during settle window; deferring rebind", "err", rerr)
				return 0, rerr
			}
			if recheckInfo.IPv6Subnet == candidate {
				info = recheckInfo
				break
			}
			s.logger.Info("NAT exit IPv6 prefix flapped during settle window; resetting settle timer",
				"prev_candidate", candidate.String(),
				"new_candidate", recheckInfo.IPv6Subnet.String(),
			)
			candidate = recheckInfo.IPv6Subnet
			info = recheckInfo
		}
		newSubnetStr = info.IPv6Subnet.String()
		newBaseStr = ""
		if info.IPv6Base.IsValid() {
			newBaseStr = info.IPv6Base.String()
		}
		if origSub.IsValid() && info.IPv6Subnet == origSub && !s.hasStaleIPv6Slots(info.IPv6Subnet) {
			s.logger.Info("NAT exit IPv6 prefix reverted to original subnet during settle window; skipping rebind",
				"subnet", origSub.String(),
			)
			return 0, nil
		}
		subnetChanged = upgraded ||
			(origSub.IsValid() && info.IPv6Subnet != origSub) ||
			(prevCaps.IPv6Subnet != newSubnetStr) ||
			(newBaseStr != "" && prevCaps.IPv6Base != newBaseStr)
	}

	if subnetChanged {
		if upgraded || !prevCaps.IPv6MultiReady {
			hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
			probeURL := ""
			if hubURL != "" {
				probeURL = strings.TrimRight(hubURL, "/") + "/api/v1/echo"
			}
			freshCaps := netmgr.ProbeIPv6Multi(ctx, drv, canManage, initReason, probeURL)
			s.capsMu.Lock()
			s.caps = freshCaps
			s.capsMu.Unlock()
		} else {
			s.capsMu.Lock()
			s.caps.DriverMode = drv.Mode()
			s.caps.Iface = info.Iface
			s.caps.IPv6Subnet = newSubnetStr
			s.caps.IPv6Base = newBaseStr
			s.capsMu.Unlock()
		}
		s.refreshSSRFLocalIPs()
	}

	type rebindPlan struct {
		slot    model.ExitSlot
		oldIP   string
		newIP   netip.Addr
		useBase bool
	}

	// Phase 1: Snapshot stale slots & reserve new IPv6s under brief slotsMu lock
	s.slotsMu.Lock()
	var stale []model.ExitSlot
	for _, sl := range s.slots {
		if sl.EgressFamily != model.FamilyIPv6 || sl.EgressIP == "" {
			continue
		}
		ip, perr := netip.ParseAddr(sl.EgressIP)
		if perr != nil || !info.IPv6Subnet.Contains(ip.Unmap()) {
			stale = append(stale, sl)
		}
	}

	var (
		plans     []rebindPlan
		newIPs    []netip.Addr
		newActive []model.ManagedAddr
	)
	now := time.Now().UTC()
	if len(stale) > 0 {
		exclude := map[netip.Addr]struct{}{}
		if info.IPv6Base.IsValid() {
			exclude[info.IPv6Base] = struct{}{}
		}
		for _, sl := range s.slots {
			if sl.EgressFamily == model.FamilyIPv6 && sl.EgressIP != "" {
				if curIP, perr := netip.ParseAddr(sl.EgressIP); perr == nil && info.IPv6Subnet.Contains(curIP.Unmap()) {
					exclude[curIP.Unmap()] = struct{}{}
				}
			}
		}
		for rip := range s.reservingIPs {
			exclude[rip] = struct{}{}
		}

		for _, sl := range stale {
			if sl.SharedBase {
				if info.IPv6Base.IsValid() {
					plans = append(plans, rebindPlan{slot: sl, oldIP: sl.EgressIP, newIP: info.IPv6Base, useBase: true})
				}
				continue
			}
			ip, gerr := netmgr.GenerateRandom(info.IPv6Subnet, exclude)
			if gerr != nil {
				continue
			}
			exclude[ip] = struct{}{}
			s.reservingIPs[ip] = struct{}{}
			newIPs = append(newIPs, ip)
			newActive = append(newActive, model.ManagedAddr{
				IP:        ip.String(),
				Port:      sl.RelayPort,
				State:     model.AddrStateActive,
				CreatedAt: now,
				UpdatedAt: now,
			})
			plans = append(plans, rebindPlan{slot: sl, oldIP: sl.EgressIP, newIP: ip})
		}
	}
	s.slotsMu.Unlock()

	defer func() {
		if len(newIPs) == 0 {
			return
		}
		s.slotsMu.Lock()
		for _, ip := range newIPs {
			delete(s.reservingIPs, ip)
		}
		s.slotsMu.Unlock()
	}()

	// Phase 2: Pipelined AddIPBatch & cleanup old IPs OUTSIDE slotsMu
	if len(newIPs) > 0 {
		if _, err := netmgr.AddIPs(ctx, drv, newIPs); err != nil {
			return 0, err
		}
		_ = s.repo.UpsertManagedAddrsBatch(ctx, newActive)
	}

	var (
		updated    []model.ExitSlot
		syncItems  []model.RelayExitSlotSync
		oldDelIPs  []netip.Addr
		oldDelStrs []string
	)
	if len(plans) > 0 {
		s.slotsMu.Lock()
		for _, pl := range plans {
			cur, exists := s.slots[pl.slot.SlotID]
			if !exists {
				continue
			}
			newIPStr := pl.newIP.String()
			if pl.oldIP != "" && pl.oldIP != newIPStr && !pl.useBase {
				if oip, perr := netip.ParseAddr(pl.oldIP); perr == nil && oip.Unmap() != info.IPv6Base {
					oldDelIPs = append(oldDelIPs, oip.Unmap())
				}
				oldDelStrs = append(oldDelStrs, pl.oldIP)
			}
			cur.EgressIP = newIPStr
			cur.Generation++
			cur.LastRotatedAt = &now
			cur.UpdatedAt = now
			s.slots[cur.SlotID] = cur
			updated = append(updated, cur)
			syncItems = append(syncItems, model.RelayExitSlotSync{
				SlotID:       cur.SlotID,
				RelayNodeID:  cur.RelayNodeID,
				RelayPort:    cur.RelayPort,
				EgressIP:     cur.EgressIP,
				EgressFamily: cur.EgressFamily,
				IPv4Fallback: cur.IPv4Fallback,
				Generation:   cur.Generation,
			})
		}
		s.slotsMu.Unlock()
	}

	if len(oldDelIPs) > 0 {
		_ = netmgr.DelIPs(ctx, drv, oldDelIPs)
	}
	if len(oldDelStrs) > 0 {
		_ = s.repo.DeleteManagedAddrsBatch(ctx, oldDelStrs)
	}
	if len(updated) > 0 {
		_ = s.repo.UpsertExitSlotsBatch(ctx, updated)
		s.logger.Info("rebound NAT exit IPv6 slots after prefix change", "reason", reason, "count", len(updated), "subnet", newSubnetStr)
	}
	s.lastCommittedSubnet = info.IPv6Subnet

	// Sweep any leftover managed_addrs outside the current subnet (e.g. after power outage / crash)
	if subnetChanged || len(updated) > 0 {
		if managed, merr := s.repo.ListManagedAddrs(ctx); merr == nil {
			var sweepIPs []netip.Addr
			var sweepStrs []string
			for _, ma := range managed {
				if ip, perr := netip.ParseAddr(ma.IP); perr == nil && !info.IPv6Subnet.Contains(ip.Unmap()) {
					if ip.Unmap() != info.IPv6Base {
						sweepIPs = append(sweepIPs, ip.Unmap())
					}
					sweepStrs = append(sweepStrs, ma.IP)
				}
			}
			if len(sweepIPs) > 0 {
				_ = netmgr.DelIPs(ctx, drv, sweepIPs)
			}
			if len(sweepStrs) > 0 {
				_ = s.repo.DeleteManagedAddrsBatch(ctx, sweepStrs)
			}
		}
	}

	// Drop stale IPv6 Dynamic Auto-Slots so the next connection lazily allocates in the new prefix.
	s.autoSlotsMu.Lock()
	var staleAutoStrs []string
	var staleAutoIPs []netip.Addr
	for id, as := range s.autoSlots {
		if as.egressFamily != model.FamilyIPv6 || as.egressIP == "" {
			continue
		}
		if ip, perr := netip.ParseAddr(as.egressIP); perr != nil || !info.IPv6Subnet.Contains(ip.Unmap()) {
			if !as.sharedBase {
				staleAutoStrs = append(staleAutoStrs, as.egressIP)
				if perr == nil && ip.Unmap() != info.IPv6Base {
					staleAutoIPs = append(staleAutoIPs, ip.Unmap())
				}
			}
			delete(s.autoSlots, id)
		}
	}
	s.autoSlotsMu.Unlock()
	if len(staleAutoIPs) > 0 {
		_ = netmgr.DelIPs(ctx, drv, staleAutoIPs)
	}
	if len(staleAutoStrs) > 0 {
		_ = s.repo.DeleteManagedAddrsBatch(ctx, staleAutoStrs)
	}

	// Notify Central Hub of updated subnet + capabilities AND rebound Relay slot egress IPs!
	if subnetChanged || len(updated) > 0 {
		reportOld := oldSubnetStr
		if reportOld == newSubnetStr {
			if prevCaps.IPv6Subnet != "" && prevCaps.IPv6Subnet != newSubnetStr {
				reportOld = prevCaps.IPv6Subnet
			} else {
				reportOld = ""
			}
		}
		caps := s.getCaps()
		go func(oldS string, inf netmgr.NetInfo, cp netmgr.ExitCapabilities, reb int, items []model.RelayExitSlotSync) {
			pCtx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
			defer cancel()
			s.pushSubnetMetaToHub(pCtx, oldS, inf, cp, reb)
			if len(items) > 0 {
				s.pushSlotSyncToHub(pCtx, items)
			}
		}(reportOld, info, caps, len(updated), syncItems)
	}

	return len(updated), nil
}

func (s *ExitService) pushSubnetMetaToHub(ctx context.Context, oldSubnet string, info netmgr.NetInfo, caps netmgr.ExitCapabilities, rebound int) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() {
		return
	}
	v6Sub := caps.IPv6Subnet
	if v6Sub == "" && info.IPv6Subnet.IsValid() {
		v6Sub = info.IPv6Subnet.String()
	}
	v6Base := caps.IPv6Base
	if v6Base == "" && info.IPv6Base.IsValid() {
		v6Base = info.IPv6Base.String()
	}
	if v6Sub == "" && !caps.IPv4Ready {
		return
	}
	s.metaMu.RLock()
	nodeID := s.nodeID
	s.metaMu.RUnlock()
	_ = cli.PushToHub(ctx, "/_tunnel/meta", map[string]any{
		"node_id":           nodeID,
		"old_subnet":        oldSubnet,
		"ipv6_subnet":       v6Sub,
		"ipv6_base":         v6Base,
		"prefix_len":        info.PrefixLen,
		"rebound_proxies":   rebound,
		"has_caps":          true,
		"os_type":           s.effectiveOSType(),
		"arch":              runtime.GOARCH,
		"ipv4_ready":        caps.IPv4Ready,
		"ipv6_base_ready":   caps.IPv6BaseReady,
		"ipv6_multi_ready":  caps.IPv6MultiReady,
		"ipv6_multi_reason": caps.IPv6MultiReason,
	})
}

func (s *ExitService) pushSlotSyncToHub(ctx context.Context, items []model.RelayExitSlotSync) {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil || !cli.IsConnected() || len(items) == 0 {
		return
	}
	const chunkSize = 250
	for start := 0; start < len(items); start += chunkSize {
		end := start + chunkSize
		if end > len(items) {
			end = len(items)
		}
		_ = cli.PushToHub(ctx, "/_tunnel/exit-slots-sync", items[start:end])
	}
}

func (s *ExitService) pushAllSlotsSyncToHub(ctx context.Context) {
	s.slotsMu.RLock()
	items := make([]model.RelayExitSlotSync, 0, len(s.slots))
	for _, sl := range s.slots {
		if sl.RelayNodeID == "" || sl.RelayPort <= 0 {
			continue
		}
		items = append(items, model.RelayExitSlotSync{
			SlotID:       sl.SlotID,
			RelayNodeID:  sl.RelayNodeID,
			RelayPort:    sl.RelayPort,
			EgressIP:     sl.EgressIP,
			EgressFamily: sl.EgressFamily,
			IPv4Fallback: sl.IPv4Fallback,
			Generation:   sl.Generation,
		})
	}
	s.slotsMu.RUnlock()
	if len(items) > 0 {
		s.pushSlotSyncToHub(ctx, items)
	}
}

func (s *ExitService) schedulerLoop(ctx context.Context) {
	drainTick := time.NewTicker(5 * time.Second)
	prefixTick := time.NewTicker(30 * time.Second)
	defer drainTick.Stop()
	defer prefixTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-drainTick.C:
			// Clean up expired draining IPv6 addresses in batch
			drv, canManage, _, _ := s.getDriverState()
			if canManage && drv != nil {
				if addrs, err := s.repo.ListManagedAddrs(ctx); err == nil {
					now := time.Now().UTC()
					var delIPs []netip.Addr
					var delStrs []string
					for _, a := range addrs {
						if a.State != model.AddrStateDraining || a.DeleteAt == nil || a.DeleteAt.After(now) {
							continue
						}
						if ip, perr := netip.ParseAddr(a.IP); perr == nil {
							delIPs = append(delIPs, ip.Unmap())
						}
						delStrs = append(delStrs, a.IP)
					}
					if len(delIPs) > 0 {
						_ = netmgr.DelIPs(ctx, drv, delIPs)
					}
					if len(delStrs) > 0 {
						_ = s.repo.DeleteManagedAddrsBatch(ctx, delStrs)
					}
				}
			}
			// Check per-slot AutoRotateMin
			s.runDueAutoRotations(ctx)
		case <-prefixTick.C:
			// Always check dynamic ISP IPv6 prefix changes AND hot-upgrade IPv4-only boot once router IPv6 comes online!
			_, _ = s.rebindStaleIPv6(ctx, "isp-prefix-changed")
			s.cleanupIdleAutoSlots(ctx, 60*time.Minute)
		}
	}
}

func (s *ExitService) runDueAutoRotations(ctx context.Context) {
	now := time.Now().UTC()
	var due []string
	s.slotsMu.RLock()
	for _, sl := range s.slots {
		if sl.AutoRotateMin <= 0 || sl.EgressFamily != model.FamilyIPv6 || sl.SharedBase {
			continue
		}
		ref := sl.CreatedAt
		if sl.LastRotatedAt != nil {
			ref = *sl.LastRotatedAt
		}
		if now.Sub(ref) >= time.Duration(sl.AutoRotateMin)*time.Minute {
			due = append(due, sl.SlotID)
		}
	}
	s.slotsMu.RUnlock()
	if len(due) > 0 {
		_, _ = s.RotateSlots(ctx, model.ExitSlotRotateRequest{SlotIDs: due, Reason: "auto-rotate"})
	}
}

// Status returns live NAT Exit Node metadata for Hub and CLI (lock-free wrt slotsMu!).
func (s *ExitService) Status(ctx context.Context) model.NodeStatus {
	s.metaMu.RLock()
	nodeID, name := s.nodeID, s.nodeName
	s.metaMu.RUnlock()
	rev, _ := s.repo.CurrentRev(ctx)
	drv, _, _, _ := s.getDriverState()
	info := drv.Info()
	caps := s.getCaps()
	rc := s.relayCli.Status()

	slotCount := int(s.slotCount.Load())

	s.ipv4Mu.RLock()
	ipv4Pub := s.ipv4Public
	s.ipv4Mu.RUnlock()
	if ipv4Pub == "" {
		ipv4Pub = info.IPv4LAN
	}

	s.tunnelMu.RLock()
	hubConn := s.tunnelCli != nil && s.tunnelCli.IsConnected()
	s.tunnelMu.RUnlock()

	v6Base := ""
	if info.IPv6Base.IsValid() {
		v6Base = info.IPv6Base.String()
	}
	v6Sub := ""
	if info.IPv6Subnet.IsValid() {
		v6Sub = info.IPv6Subnet.String()
	}

	return model.NodeStatus{
		NodeID:          nodeID,
		NodeKind:        model.NodeKindExit,
		HostID:          s.machineID,
		Hostname:        currentHostname(),
		Name:            name,
		Driver:          drv.Mode(),
		Iface:           info.Iface,
		IPv4LAN:         info.IPv4LAN,
		IPv4Public:      ipv4Pub,
		IPv6Base:        v6Base,
		IPv6Subnet:      v6Sub,
		PrefixLen:       info.PrefixLen,
		MaxProxies:      500,
		ActiveProxies:   slotCount,
		TotalProxies:    slotCount,
		DBEpoch:         s.repo.DBEpoch(),
		Rev:             rev,
		MachineID:       s.machineID,
		BootID:          s.bootID,
		Version:         s.effectiveVersion(),
		UptimeSec:       int64(time.Since(s.startedAt).Seconds()),
		HubConnected:    hubConn,
		Enrolled:        nodeID != "",
		BlockPort25:     s.cfg.BlockPort25,
		IdleTimeoutSec:  s.cfg.IdleTimeoutSec,
		ActiveConns:     s.activeConns.Load(),
		OSType:          s.effectiveOSType(),
		Arch:            runtime.GOARCH,
		IPv4Ready:       caps.IPv4Ready,
		IPv6BaseReady:   caps.IPv6BaseReady,
		IPv6MultiReady:  caps.IPv6MultiReady,
		IPv6MultiReason: caps.IPv6MultiReason,
		RelayConnected:  rc.Connected,
		RelayTransport:  rc.Transport,
		AttachedRelayID: rc.RelayNodeID,
		ExitMaxConns:    int(s.maxConns.Load()),
	}
}

// TrayStatus returns a compact live status snapshot for the Windows System Tray Companion.
// Completely lock-free against slotsMu and performs zero SQLite I/O so Tray NEVER times out or turns false-red!
func (s *ExitService) TrayStatus(ctx context.Context) ExitTrayStatus {
	s.metaMu.RLock()
	nodeID, name, hubURL := s.nodeID, s.nodeName, s.hubURL
	s.metaMu.RUnlock()
	rc := s.relayCli.Status()
	s.tunnelMu.RLock()
	hubConn := s.tunnelCli != nil && s.tunnelCli.IsConnected()
	s.tunnelMu.RUnlock()
	return ExitTrayStatus{
		NodeID:         nodeID,
		NodeName:       name,
		HubURL:         hubURL,
		HubConnected:   hubConn,
		RelayConnected: rc.Connected,
		RelayAddr:      rc.RelayAddr,
		RelayTransport: rc.Transport,
		RelayLastError: rc.LastError,
		SlotCount:      int(s.slotCount.Load()),
		ActiveConns:    s.activeConns.Load(),
		MaxConns:       int(s.maxConns.Load()),
		BytesIn:        s.bytesIn.Load(),
		BytesOut:       s.bytesOut.Load(),
		Capabilities:   s.getCaps(),
		DataDir:        s.cfg.DataDir,
		Version:        s.effectiveVersion(),
	}
}

func currentHostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(h)
}

// Enroll exchanges a one-time or reusable Exit enroll token with the Central Hub and starts the Hub WSS tunnel.
func (s *ExitService) Enroll(ctx context.Context, hubURL, token string) (*model.EnrollResponse, error) {
	hubURL = strings.TrimRight(strings.TrimSpace(hubURL), "/")
	if hubURL == "" || token == "" {
		return nil, errors.New("hub_url và token là bắt buộc")
	}
	if err := tunnel.ValidateHubURL(hubURL, s.cfg.AllowInsecureHub); err != nil {
		return nil, err
	}
	st := s.Status(ctx)
	reqBody := model.EnrollRequest{
		Token:           token,
		NodeKind:        model.NodeKindExit,
		Hostname:        currentHostname(),
		PublicKeyB64:    base64.StdEncoding.EncodeToString(s.pubKey),
		MachineID:       s.machineID,
		BootID:          s.bootID,
		IPv4Public:      st.IPv4Public,
		IPv4LAN:         st.IPv4LAN,
		Driver:          st.Driver,
		Iface:           st.Iface,
		IPv6Base:        st.IPv6Base,
		IPv6Subnet:      st.IPv6Subnet,
		PrefixLen:       st.PrefixLen,
		MaxProxies:      500,
		Version:         s.effectiveVersion(),
		OSType:          s.effectiveOSType(),
		Arch:            runtime.GOARCH,
		IPv4Ready:       st.IPv4Ready,
		IPv6BaseReady:   st.IPv6BaseReady,
		IPv6MultiReady:  st.IPv6MultiReady,
		IPv6MultiReason: st.IPv6MultiReason,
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
		return nil, fmt.Errorf("exit enroll request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("exit enroll rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var enr model.EnrollResponse
	if err := json.Unmarshal(raw, &enr); err != nil {
		return nil, fmt.Errorf("decode exit enroll response: %w", err)
	}
	_ = s.repo.SetMeta(ctx, "node_id", enr.NodeID)
	_ = s.repo.SetMeta(ctx, "node_name", enr.Name)
	_ = s.repo.SetMeta(ctx, "hub_url", hubURL)
	s.metaMu.Lock()
	s.nodeID = enr.NodeID
	s.nodeName = enr.Name
	s.hubURL = hubURL
	s.metaMu.Unlock()
	s.relayCli.SetExitNodeID(enr.NodeID)

	if err := s.StartTunnelIfEnrolled(context.Background()); err != nil {
		return nil, err
	}
	return &enr, nil
}

// StartTunnelIfEnrolled connects outbound to the Central Hub WSS if enrolled.
func (s *ExitService) StartTunnelIfEnrolled(ctx context.Context) error {
	nodeID, _ := s.repo.GetMeta(ctx, "node_id")
	hubURL, _ := s.repo.GetMeta(ctx, "hub_url")
	if nodeID == "" || hubURL == "" {
		return nil
	}
	s.relayCli.SetExitNodeID(nodeID)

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
			if obs := s.tunnelObservedIP(); obs != "" {
				s.ipv4Mu.Lock()
				s.ipv4Public = obs
				s.ipv4Mu.Unlock()
			}
			go s.checkPendingRollbackReport(cctx)
			// Re-check dynamic ISP prefix & push latest subnet/capabilities + all slot egress IPs to Hub
			// so any prefix change or slot rebind that occurred while offline (e.g. power outage) syncs immediately!
			go func() {
				syncCtx, cancel := context.WithTimeout(cctx, 65*time.Second)
				defer cancel()
				_, _ = s.rebindStaleIPv6(syncCtx, "hub-reconnect")
				drv, _, _, _ := s.getDriverState()
				info := drv.Info()
				caps := s.getCaps()
				if info.IPv6Subnet.IsValid() || caps.IPv6Subnet != "" {
					s.pushSubnetMetaToHub(syncCtx, "", info, caps, 0)
				}
				s.pushAllSlotsSyncToHub(syncCtx)
			}()
		},
		Logger: s.logger,
	})
	s.tunnelCli = cli
	s.tunnelCancel = tCancel
	s.tunnelMu.Unlock()

	go cli.Run(tCtx)
	return nil
}

func (s *ExitService) tunnelObservedIP() string {
	s.tunnelMu.RLock()
	cli := s.tunnelCli
	s.tunnelMu.RUnlock()
	if cli == nil {
		return ""
	}
	return cli.ObservedIP()
}

// HubRPCHandler builds the HTTP handler exposed over the Hub <-> Exit yamux tunnel and local Tray socket.
func (s *ExitService) HubRPCHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /agent/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status(r.Context()))
	})
	mux.HandleFunc("GET /agent/v1/live-logs", func(w http.ResponseWriter, r *http.Request) {
		writeLiveLogsResponse(w, r, s.logBuf)
	})
	mux.HandleFunc("GET /agent/v1/exit/tray-status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.TrayStatus(r.Context()))
	})
	mux.HandleFunc("POST /agent/v1/exit/relays", func(w http.ResponseWriter, r *http.Request) {
		var relays []model.ExitRelaySyncItem
		if err := json.NewDecoder(r.Body).Decode(&relays); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.repo.ReplaceAssignedRelays(r.Context(), relays); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.applyAssignedRelays(relays)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(relays)})
	})
	mux.HandleFunc("POST /agent/v1/exit/probe", func(w http.ResponseWriter, r *http.Request) {
		caps := s.ProbeCapabilities(r.Context())
		writeJSON(w, http.StatusOK, caps)
	})
	mux.HandleFunc("POST /agent/v1/exit/update", func(w http.ResponseWriter, r *http.Request) {
		var req model.ExitUpdateTriggerRequest
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		res, err := s.TriggerSelfUpdate(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if res.Accepted {
			writeJSON(w, http.StatusAccepted, res)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("GET /agent/v1/exit/slots", func(w http.ResponseWriter, r *http.Request) {
		list, err := s.repo.ListExitSlots(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if list == nil {
			list = []model.ExitSlot{}
		}
		writeJSON(w, http.StatusOK, list)
	})
	mux.HandleFunc("POST /agent/v1/exit/slots/bulk", func(w http.ResponseWriter, r *http.Request) {
		var req model.CreateExitSlotsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		res, err := s.AllocateSlots(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, res)
	})
	mux.HandleFunc("POST /agent/v1/exit/slots/bind-ports", func(w http.ResponseWriter, r *http.Request) {
		var bindings map[string]int
		if err := json.NewDecoder(r.Body).Decode(&bindings); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.BindRelayPorts(r.Context(), bindings); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("POST /agent/v1/exit/slots/rotate", func(w http.ResponseWriter, r *http.Request) {
		var req model.ExitSlotRotateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		results, err := s.RotateSlots(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"results": results})
	})
	mux.HandleFunc("POST /agent/v1/exit/slots/delete", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SlotIDs []string `json:"slot_ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.DeleteSlots(r.Context(), body.SlotIDs); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": len(body.SlotIDs)})
	})
	mux.HandleFunc("POST /agent/v1/exit/rebind", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.rebindStaleIPv6(r.Context(), "manual-rebind")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rebound": n})
	})
	mux.HandleFunc("PUT /agent/v1/exit/limits", func(w http.ResponseWriter, r *http.Request) {
		var cfg model.ExitLimitsConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.SetMaxConns(r.Context(), cfg.MaxConns); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, model.ExitLimitsConfig{MaxConns: s.MaxConns()})
	})
	// Standard Hub sync endpoints (Exit Node does not own proxy listeners directly; Relay owns them)
	mux.HandleFunc("GET /agent/v1/sync/outbox", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh_prefix") == "1" {
			_, _ = s.rebindStaleIPv6(r.Context(), "manual-sync")
		}
		st := s.Status(r.Context())
		writeJSON(w, http.StatusOK, model.SyncOutboxResponse{
			DBEpoch:    s.repo.DBEpoch(),
			CurrentRev: 0,
			Node:       &st,
		})
	})
	mux.HandleFunc("POST /agent/v1/sync/ack", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /agent/v1/sync/snapshot", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, model.SnapshotPage{
			DBEpoch:    s.repo.DBEpoch(),
			Rev:        0,
			Page:       1,
			TotalPages: 1,
			Node:       s.Status(r.Context()),
			Proxies:    []model.Proxy{},
		})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		}
		mux.ServeHTTP(w, r)
	})
}

// ServeLocalSocket starts the loopback control endpoint for the Windows System Tray Companion & local CLI.
func (s *ExitService) ServeLocalSocket(ctx context.Context, socketPath string) (net.Listener, error) {
	if socketPath == "" {
		if runtime.GOOS == "windows" {
			socketPath = "tcp://127.0.0.1:18039"
		} else {
			socketPath = DefaultSocketPath(s.cfg.DataDir)
		}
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
	baseHandler := s.HubRPCHandler()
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
	localMux.Handle("/", baseHandler)
	localHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(socketPath, "tcp://") && s.localToken != "" {
			if r.Header.Get("X-V6Node-Local-Token") != s.localToken {
				writeErr(w, http.StatusUnauthorized, "invalid local tray token")
				return
			}
		}
		localMux.ServeHTTP(w, r)
	})
	wrapped := &peerCredListener{Listener: ln}
	srv := &http.Server{Handler: localHandler, ReadHeaderTimeout: 15 * time.Second}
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

func loadOrCreateLocalToken(path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(b)); tok != "" {
			return tok, nil
		}
	}
	tok, err := auth.RandomTokenURL(24)
	if err != nil {
		return "", err
	}
	_ = os.WriteFile(path, []byte(tok+"\n"), 0o600)
	return tok, nil
}
