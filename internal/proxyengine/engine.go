package proxyengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"v6node/internal/auth"
	"v6node/internal/model"
)

// ErrExitOverloaded is returned when all eligible Exit Nodes for a Relay port have reached their max_conns cap.
var ErrExitOverloaded = errors.New("exit node reached max concurrent connections")

// RelayDialer opens a proxied TCP stream through a Relay Node's QUIC/TCP tunnel to a NAT Exit Node.
// Implementations MUST NOT resolve hostnames on the Relay Node (pass host verbatim to Exit Node).
type RelayDialer interface {
	DialRelay(ctx context.Context, relayPort int, exitNodeID, slotID, host string, port int) (net.Conn, error)
}

// EngineConfig configures the Native Go TCP Proxy Engine.
type EngineConfig struct {
	ListenHost       string        // Default "0.0.0.0" (survives LAN IPv4 change)
	HandshakeTimeout time.Duration // Default 10s
	IdleTimeout      time.Duration // Default 300s (300-1800s)
	GraceDrain       time.Duration // Default 10s
	MaxConnsGlobal   int           // Default 10000
	MaxConnsPerPort  int           // Default 1000
	ZeroCopy         bool          // Use Linux splice(2) via TCPConn.ReadFrom
	ClientAllowlist  []string      // Optional CIDR/IP allowlist
	SSRF             *SSRFGuard    // Optional explicit SSRF guard when dialer is nil (VPN/Relay mode)
	RelayDialer      RelayDialer   // Optional Relay tunnel dialer for BackendRelay ports
}

type portConfig struct {
	ProxyID             string
	Port                int
	Backend             string
	Protocol            string
	Username            string
	Password            string
	EgressIP            string
	EgressFamily        string
	IPv4Fallback        bool
	Enabled             bool
	Generation          int64
	Upstream            *UpstreamTarget // non-nil for VPN-backed ports chaining to local sing-box (C1)
	RelayExitNodeID     string          // non-empty for Relay-backed ports routing to a NAT Exit Node
	RelayExitSlotID     string
	ExpiresAt           *time.Time
	BandwidthLimitBytes int64
	SpeedLimitKbps      int
	AuthMode            string
	Whitelist           []netip.Prefix
}

func (c *portConfig) isExpired(now time.Time) bool {
	return c.ExpiresAt != nil && !now.Before(*c.ExpiresAt)
}

func (c *portConfig) matchWhitelist(ipStr string) bool {
	if len(c.Whitelist) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range c.Whitelist {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

type trackedPair struct {
	mu       sync.Mutex
	client   net.Conn
	upstream net.Conn
	closed   bool
}

func (p *trackedPair) SetUpstream(u net.Conn) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = u.Close()
		return
	}
	p.upstream = u
	p.mu.Unlock()
}

func (p *trackedPair) CloseAll() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	c := p.client
	u := p.upstream
	p.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if u != nil {
		_ = u.Close()
	}
}

// portTraffic survives a listener replacement, including bytes still being
// accounted for by the last old connections.
type portTraffic struct {
	bytesIn       atomic.Int64
	bytesOut      atomic.Int64
	baseUsedBytes atomic.Int64
	flushedBytes  atomic.Int64
	dirty         atomic.Bool
}

type portSlot struct {
	*portTraffic
	port     int
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	cfg      atomic.Pointer[portConfig]

	activeConns      atomic.Int64
	totalConns       atomic.Int64
	lastActivityUnix atomic.Int64

	speedMu   sync.Mutex
	speedKbps int
	speedLim  *rate.Limiter

	genMu        sync.Mutex
	retired      bool
	genConns     map[int64]map[*trackedPair]struct{}
	drainWaiters map[int64][]chan struct{}
}

func newPortSlot(parent context.Context, port int, ln net.Listener, cfg *portConfig, initialUsedBytes int64) *portSlot {
	ctx, cancel := context.WithCancel(parent)
	s := &portSlot{
		portTraffic:  &portTraffic{},
		ctx:          ctx,
		cancel:       cancel,
		port:         port,
		listener:     ln,
		genConns:     make(map[int64]map[*trackedPair]struct{}),
		drainWaiters: make(map[int64][]chan struct{}),
	}
	if initialUsedBytes > 0 {
		s.baseUsedBytes.Store(initialUsedBytes)
	}
	s.lastActivityUnix.Store(time.Now().Unix())
	s.cfg.Store(cfg)
	return s
}

func (s *portSlot) TotalUsedBytes() int64 {
	return s.baseUsedBytes.Load() + s.bytesIn.Load() + s.bytesOut.Load()
}

func (s *portSlot) quotaExceeded(cfg *portConfig) bool {
	return cfg != nil && cfg.BandwidthLimitBytes > 0 && s.TotalUsedBytes() >= cfg.BandwidthLimitBytes
}

func (s *portSlot) getSpeedLimiter(kbps int) *rate.Limiter {
	if kbps <= 0 {
		return nil
	}
	s.speedMu.Lock()
	defer s.speedMu.Unlock()
	if s.speedLim != nil && s.speedKbps == kbps {
		return s.speedLim
	}
	bytesPerSec := float64(kbps) * 1000.0 / 8.0
	if bytesPerSec < 1024 {
		bytesPerSec = 1024
	}
	burst := int(bytesPerSec / 4)
	if burst < 16*1024 {
		burst = 16 * 1024
	}
	if burst > 256*1024 {
		burst = 256 * 1024
	}
	s.speedKbps = kbps
	s.speedLim = rate.NewLimiter(rate.Limit(bytesPerSec), burst)
	return s.speedLim
}

func (s *portSlot) registerConn(gen int64, p *trackedPair) bool {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if s.retired {
		return false
	}
	m := s.genConns[gen]
	if m == nil {
		m = make(map[*trackedPair]struct{})
		s.genConns[gen] = m
	}
	m[p] = struct{}{}
	return true
}

func (s *portSlot) unregisterConn(gen int64, p *trackedPair) {
	s.genMu.Lock()
	if m := s.genConns[gen]; m != nil {
		delete(m, p)
		if len(m) == 0 {
			delete(s.genConns, gen)
			if waiters := s.drainWaiters[gen]; len(waiters) > 0 {
				for _, ch := range waiters {
					close(ch)
				}
				delete(s.drainWaiters, gen)
			}
		}
	}
	s.genMu.Unlock()
}

func (s *portSlot) waitEmptyChannel(gen int64) (<-chan struct{}, bool) {
	s.genMu.Lock()
	defer s.genMu.Unlock()
	if len(s.genConns[gen]) == 0 {
		return nil, true
	}
	ch := make(chan struct{})
	s.drainWaiters[gen] = append(s.drainWaiters[gen], ch)
	return ch, false
}

func (s *portSlot) forceCloseGeneration(gen int64) int {
	s.genMu.Lock()
	m := s.genConns[gen]
	pairs := make([]*trackedPair, 0, len(m))
	for p := range m {
		pairs = append(pairs, p)
	}
	s.genMu.Unlock()
	for _, p := range pairs {
		p.CloseAll()
	}
	return len(pairs)
}

func (s *portSlot) forceCloseAll() {
	s.closeConnections(false)
}

func (s *portSlot) closeConnections(retire bool) {
	s.genMu.Lock()
	s.retired = s.retired || retire
	var pairs []*trackedPair
	for _, m := range s.genConns {
		for p := range m {
			pairs = append(pairs, p)
		}
	}
	s.genMu.Unlock()
	for _, p := range pairs {
		p.CloseAll()
	}
}

// Engine manages per-port TCP proxy listeners, O(1) rotation, and Generation Drain.
type Engine struct {
	dialer           *EgressDialer
	chainDialer      *ChainDialer
	relayDialer      RelayDialer
	listenHost       string
	handshakeTimeout time.Duration
	idleTimeout      time.Duration
	graceDrain       time.Duration
	maxConnsGlobal   int64
	maxConnsPerPort  int64
	zeroCopy         bool

	authLimiter *auth.BoundedLimiter

	allowMu   sync.RWMutex
	allowlist []netip.Prefix

	wakerMu       sync.RWMutex
	upstreamWaker func(ctx context.Context, port int) (*UpstreamTarget, error)

	slotsMu     sync.RWMutex
	slots       map[int]*portSlot
	globalConns atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewEngine creates a new Native Go Proxy Engine.
func NewEngine(dialer *EgressDialer, cfg EngineConfig) *Engine {
	if cfg.ListenHost == "" {
		cfg.ListenHost = "0.0.0.0"
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 300 * time.Second
	}
	if cfg.GraceDrain <= 0 {
		cfg.GraceDrain = 10 * time.Second
	}
	if cfg.MaxConnsGlobal <= 0 {
		cfg.MaxConnsGlobal = 10000
	}
	if cfg.MaxConnsPerPort <= 0 {
		cfg.MaxConnsPerPort = 1000
	}
	ssrfGuard := cfg.SSRF
	if ssrfGuard == nil && dialer != nil {
		ssrfGuard = dialer.SSRF
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		dialer:           dialer,
		chainDialer:      NewChainDialer(ssrfGuard),
		relayDialer:      cfg.RelayDialer,
		listenHost:       cfg.ListenHost,
		handshakeTimeout: cfg.HandshakeTimeout,
		idleTimeout:      cfg.IdleTimeout,
		graceDrain:       cfg.GraceDrain,
		maxConnsGlobal:   int64(cfg.MaxConnsGlobal),
		maxConnsPerPort:  int64(cfg.MaxConnsPerPort),
		zeroCopy:         cfg.ZeroCopy,
		authLimiter:      auth.NewBoundedLimiter(10000, 15, time.Minute, 2*time.Minute),
		slots:            make(map[int]*portSlot),
		ctx:              ctx,
		cancel:           cancel,
	}
	e.SetClientAllowlist(cfg.ClientAllowlist)
	return e
}

// AuthLimiter returns the bounded LRU auth failure limiter (for testing/inspection).
func (e *Engine) AuthLimiter() *auth.BoundedLimiter { return e.authLimiter }

// SetClientAllowlist configures optional CIDR/IP client allowlist.
func (e *Engine) SetClientAllowlist(entries []string) {
	var pfxs []netip.Prefix
	for _, s := range entries {
		if p, err := netip.ParsePrefix(s); err == nil {
			pfxs = append(pfxs, p)
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			bits := 32
			if a.Is6() {
				bits = 128
			}
			pfxs = append(pfxs, netip.PrefixFrom(a, bits))
		}
	}
	e.allowMu.Lock()
	e.allowlist = pfxs
	e.allowMu.Unlock()
}

func (e *Engine) isClientAllowed(ipStr string) bool {
	e.allowMu.RLock()
	list := e.allowlist
	e.allowMu.RUnlock()
	if len(list) == 0 {
		return true
	}
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, pfx := range list {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// SetRelayDialer attaches or updates the RelayDialer used by BackendRelay ports.
func (e *Engine) SetRelayDialer(rd RelayDialer) {
	e.wakerMu.Lock()
	e.relayDialer = rd
	e.wakerMu.Unlock()
}

// SetUpstreamWaker registers an optional Wake-on-Demand hook invoked when a client connects
// to a sleeping VPN port whose upstream is nil.
func (e *Engine) SetUpstreamWaker(fn func(ctx context.Context, port int) (*UpstreamTarget, error)) {
	e.wakerMu.Lock()
	e.upstreamWaker = fn
	e.wakerMu.Unlock()
}

// PortActivity returns active connection count and last activity timestamp for port.
func (e *Engine) PortActivity(port int) (int64, time.Time, bool) {
	e.slotsMu.RLock()
	slot, ok := e.slots[port]
	e.slotsMu.RUnlock()
	if !ok {
		return 0, time.Time{}, false
	}
	ts := slot.lastActivityUnix.Load()
	return slot.activeConns.Load(), time.Unix(ts, 0), true
}

func (e *Engine) acquireConnSlot(slot *portSlot) bool {
	if e.globalConns.Add(1) > e.maxConnsGlobal {
		e.globalConns.Add(-1)
		return false
	}
	if slot.activeConns.Add(1) > e.maxConnsPerPort {
		slot.activeConns.Add(-1)
		e.globalConns.Add(-1)
		return false
	}
	slot.totalConns.Add(1)
	slot.lastActivityUnix.Store(time.Now().Unix())
	slot.dirty.Store(true)
	return true
}

func (e *Engine) releaseConnSlot(slot *portSlot) {
	slot.activeConns.Add(-1)
	e.globalConns.Add(-1)
	slot.lastActivityUnix.Store(time.Now().Unix())
	slot.dirty.Store(true)
}

func (e *Engine) dialForPort(ctx context.Context, cfg *portConfig, host string, port int) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Backend == model.BackendRelay {
		e.wakerMu.RLock()
		rd := e.relayDialer
		e.wakerMu.RUnlock()
		if rd == nil {
			return nil, fmt.Errorf("relay tunnel on port %d is not configured", cfg.Port)
		}
		// Pre-check port 25 and literal IP SSRF on the Relay before opening a stream to the home/office Exit Node
		if e.chainDialer != nil && e.chainDialer.SSRF != nil {
			e.chainDialer.SSRF.mu.RLock()
			block25 := e.chainDialer.SSRF.blockPort25
			e.chainDialer.SSRF.mu.RUnlock()
			if block25 && port == 25 {
				return nil, ErrPort25Blocked
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				if err := e.chainDialer.SSRF.CheckAddr(ip, port); err != nil {
					return nil, err
				}
			}
		}
		return rd.DialRelay(ctx, cfg.Port, cfg.RelayExitNodeID, cfg.RelayExitSlotID, host, port)
	}

	up := cfg.Upstream
	if up == nil && cfg.Backend == model.BackendVPN {
		e.wakerMu.RLock()
		waker := e.upstreamWaker
		e.wakerMu.RUnlock()
		if waker != nil {
			woken, err := waker(ctx, cfg.Port)
			if err != nil {
				return nil, err
			}
			up = woken
		}
	}
	if up != nil {
		return e.chainDialer.DialThrough(ctx, up, host, port)
	}
	if cfg.Backend == model.BackendVPN || e.dialer == nil {
		return nil, fmt.Errorf("vpn tunnel on port %d is not ready (kill-switch active)", cfg.Port)
	}
	return e.dialer.DialTarget(ctx, host, port, cfg.EgressFamily, cfg.EgressIP, cfg.IPv4Fallback)
}

func parseWhitelistPrefixes(entries []string) []netip.Prefix {
	if len(entries) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(entries))
	for _, s := range entries {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			bits := 32
			if a.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(a, bits))
		}
	}
	return out
}

func toPortConfig(p model.Proxy, upstream *UpstreamTarget) *portConfig {
	gen := p.Generation
	if gen <= 0 {
		gen = 1
	}
	var expCopy *time.Time
	if p.ExpiresAt != nil {
		t := p.ExpiresAt.UTC()
		expCopy = &t
	}
	return &portConfig{
		ProxyID:             p.ID,
		Port:                p.Port,
		Backend:             p.Backend,
		Protocol:            p.Protocol,
		Username:            p.Username,
		Password:            p.Password,
		EgressIP:            p.EgressIP,
		EgressFamily:        p.EgressFamily,
		IPv4Fallback:        p.IPv4Fallback,
		Enabled:             p.Enabled,
		Generation:          gen,
		Upstream:            upstream,
		RelayExitNodeID:     p.RelayExitNodeID,
		RelayExitSlotID:     p.RelayExitSlotID,
		ExpiresAt:           expCopy,
		BandwidthLimitBytes: p.BandwidthLimitBytes,
		SpeedLimitKbps:      p.SpeedLimitKbps,
		AuthMode:            model.NormalizeAuthMode(p.AuthMode),
		Whitelist:           parseWhitelistPrefixes(p.IPWhitelist),
	}
}

// UpsertProxy starts a new listener on p.Port or atomically updates an existing one in O(1).
func (e *Engine) UpsertProxy(p model.Proxy) error {
	return e.UpsertProxyWithUpstream(p, nil)
}

// UpsertProxyWithUpstream starts or atomically updates a listener with an optional VPN upstream target.
func (e *Engine) UpsertProxyWithUpstream(p model.Proxy, upstream *UpstreamTarget) error {
	e.slotsMu.Lock()
	if existing, ok := e.slots[p.Port]; ok {
		existing.cfg.Store(toPortConfig(p, upstream))
		e.slotsMu.Unlock()
		return nil
	}
	e.slotsMu.Unlock()

	addr := fmt.Sprintf("%s:%d", e.listenHost, p.Port)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	slot := newPortSlot(e.ctx, p.Port, ln, toPortConfig(p, upstream), p.BandwidthUsedBytes)

	e.slotsMu.Lock()
	if existing, ok := e.slots[p.Port]; ok {
		existing.cfg.Store(toPortConfig(p, upstream))
		e.slotsMu.Unlock()
		slot.cancel()
		_ = ln.Close()
		return nil
	}
	e.slots[p.Port] = slot
	e.slotsMu.Unlock()

	e.wg.Add(1)
	go e.acceptLoop(slot)
	return nil
}

// ListenAddr returns the actual bound address for port (useful when tests inspect listener state).
func (e *Engine) ListenAddr(port int) string {
	e.slotsMu.RLock()
	slot := e.slots[port]
	e.slotsMu.RUnlock()
	if slot == nil || slot.listener == nil {
		return ""
	}
	return slot.listener.Addr().String()
}

func (e *Engine) acceptLoop(slot *portSlot) {
	defer e.wg.Done()
	for {
		conn, err := slot.listener.Accept()
		if err != nil {
			return
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(60 * time.Second)
		}
		e.wg.Add(1)
		go func(c net.Conn) {
			defer e.wg.Done()
			e.handleClient(slot.ctx, slot, c)
		}(conn)
	}
}

// RotatePort swaps port's egress IP atomically in <1ms with ZERO effect on other ports,
// and drains old-generation connections up to grace (0 = immediate --force drop) before calling onDrained.
func (e *Engine) RotatePort(p model.Proxy, oldGen int64, grace time.Duration, onDrained func()) error {
	return e.RotatePortWithUpstream(p, nil, oldGen, grace, onDrained)
}

// RotatePortWithUpstream swaps a port's upstream (e.g. Blue/Green sing-box) atomically
// and drains old-generation connections up to grace before invoking onDrained.
func (e *Engine) RotatePortWithUpstream(p model.Proxy, upstream *UpstreamTarget, oldGen int64, grace time.Duration, onDrained func()) error {
	e.slotsMu.RLock()
	slot := e.slots[p.Port]
	e.slotsMu.RUnlock()
	if slot == nil {
		if onDrained != nil {
			onDrained()
		}
		return e.UpsertProxyWithUpstream(p, upstream)
	}

	// Atomic O(1) swap for all future connections
	slot.cfg.Store(toPortConfig(p, upstream))

	if grace <= 0 {
		// --force: close old generation immediately before invoking onDrained
		slot.forceCloseGeneration(oldGen)
		if onDrained != nil {
			onDrained()
		}
		return nil
	}

	waitCh, alreadyEmpty := slot.waitEmptyChannel(oldGen)
	if alreadyEmpty {
		if onDrained != nil {
			onDrained()
		}
		return nil
	}

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		timer := time.NewTimer(grace)
		defer timer.Stop()

		select {
		case <-waitCh:
			// All old-generation connections closed cleanly before deadline
		case <-timer.C:
			// Deadline expired: actively close remaining old-gen connections BEFORE deleting old IP
			slot.forceCloseGeneration(oldGen)
		case <-e.ctx.Done():
			slot.forceCloseGeneration(oldGen)
			return
		}
		if onDrained != nil {
			onDrained()
		}
	}()
	return nil
}

// ForceClosePortConns terminates all in-flight connections on port while keeping the listener slot intact.
func (e *Engine) ForceClosePortConns(port int) {
	e.slotsMu.RLock()
	slot := e.slots[port]
	e.slotsMu.RUnlock()
	if slot != nil {
		slot.forceCloseAll()
	}
}

// ResetPortBandwidth sets a port's persisted usage baseline (e.g. 0 on admin reset) and clears session deltas.
func (e *Engine) ResetPortBandwidth(port int, newUsedBytes int64) {
	e.slotsMu.RLock()
	slot := e.slots[port]
	e.slotsMu.RUnlock()
	if slot == nil {
		return
	}
	if newUsedBytes < 0 {
		newUsedBytes = 0
	}
	slot.baseUsedBytes.Store(newUsedBytes)
	slot.bytesIn.Store(0)
	slot.bytesOut.Store(0)
	slot.flushedBytes.Store(0)
	slot.dirty.Store(true)
}

// CollectDirtyUsage returns map[port]totalUsedBytes for ports whose byte counters advanced since the last flush.
func (e *Engine) CollectDirtyUsage() map[int]int64 {
	e.slotsMu.RLock()
	defer e.slotsMu.RUnlock()
	return e.collectDirtyUsageLocked()
}

// FlushDirtyUsage prevents listener replacement while the snapshot is written.
func (e *Engine) FlushDirtyUsage(save func(map[int]int64) error) error {
	e.slotsMu.RLock()
	defer e.slotsMu.RUnlock()
	return save(e.collectDirtyUsageLocked())
}

func (e *Engine) collectDirtyUsageLocked() map[int]int64 {
	var out map[int]int64
	for port, slot := range e.slots {
		sessBytes := slot.bytesIn.Load() + slot.bytesOut.Load()
		if sessBytes <= slot.flushedBytes.Load() {
			continue
		}
		slot.flushedBytes.Store(sessBytes)
		if out == nil {
			out = make(map[int]int64)
		}
		out[port] = slot.baseUsedBytes.Load() + sessBytes
	}
	return out
}

// PortTotalUsedBytes returns the live cumulative (persisted + session) bytes transferred on port.
func (e *Engine) PortTotalUsedBytes(port int) int64 {
	e.slotsMu.RLock()
	slot := e.slots[port]
	e.slotsMu.RUnlock()
	if slot == nil {
		return 0
	}
	return slot.TotalUsedBytes()
}

// RemoveProxy closes the listener for port and optionally force-closes active connections.
func (e *Engine) RemoveProxy(port int, force bool) {
	e.slotsMu.Lock()
	slot := e.slots[port]
	delete(e.slots, port)
	e.slotsMu.Unlock()

	if slot == nil {
		return
	}
	_ = slot.listener.Close()
	if force {
		slot.cancel()
		slot.closeConnections(true)
	}
}

// ActivePorts returns the count of active listeners.
func (e *Engine) ActivePorts() int {
	e.slotsMu.RLock()
	defer e.slotsMu.RUnlock()
	return len(e.slots)
}

// GlobalActiveConns returns total in-flight connections across all ports.
func (e *Engine) GlobalActiveConns() int64 {
	return e.globalConns.Load()
}

// CollectStats returns either all stats (all=true) or only changed ports since last flush (delta push).
func (e *Engine) CollectStats(all bool) []model.ProxyStats {
	e.slotsMu.RLock()
	defer e.slotsMu.RUnlock()
	now := time.Now().UTC()
	out := make([]model.ProxyStats, 0, len(e.slots))
	for _, slot := range e.slots {
		if !all && !slot.dirty.Swap(false) {
			continue
		}
		if all {
			slot.dirty.Store(false)
		}
		out = append(out, model.ProxyStats{
			Port:               slot.port,
			ProxyID:            slot.cfg.Load().ProxyID,
			ActiveConns:        slot.activeConns.Load(),
			TotalConns:         slot.totalConns.Load(),
			BytesIn:            slot.bytesIn.Load(),
			BytesOut:           slot.bytesOut.Load(),
			BandwidthUsedBytes: slot.TotalUsedBytes(),
			UpdatedAt:          now,
		})
	}
	return out
}

// Close shuts down all listeners and waits for connections/goroutines to exit.
func (e *Engine) Close() error {
	e.cancel()
	e.slotsMu.Lock()
	slots := make([]*portSlot, 0, len(e.slots))
	for _, s := range e.slots {
		slots = append(slots, s)
	}
	e.slots = make(map[int]*portSlot)
	e.slotsMu.Unlock()

	for _, s := range slots {
		_ = s.listener.Close()
		s.forceCloseAll()
	}
	e.wg.Wait()
	return nil
}
