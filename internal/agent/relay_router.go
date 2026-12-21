package agent

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
	"v6node/internal/relaytunnel"
)

const defaultFailbackDebounce = 10 * time.Second

// relayTunnelBackend abstracts *relaytunnel.Server for RelayRouter and unit tests.
type relayTunnelBackend interface {
	DialRelay(ctx context.Context, exitNodeID, slotID, host string, port int) (net.Conn, error)
	ExitStatus(exitNodeID string) relaytunnel.ExitConnStatus
	AllExitStatuses() []relaytunnel.ExitConnStatus
}

// PortRuntimeInfo summarizes live multi-exit routing telemetry for a single Relay port.
type PortRuntimeInfo struct {
	ActiveExitNodeID string
	RelayState       string // online | failover | overloaded | exit_offline
	RelayTransport   string
	LatencyMs        int64
	OnlineExitCount  int
	TotalExitCount   int
}

type exitLoadTracker struct {
	active atomic.Int64
	max    atomic.Int64 // 0 = unlimited
}

func (t *exitLoadTracker) tryAcquire() bool {
	for {
		cur := t.active.Load()
		lim := t.max.Load()
		if lim > 0 && cur >= lim {
			return false
		}
		if t.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *exitLoadTracker) release() {
	t.active.Add(-1)
}

func (t *exitLoadTracker) current() (active, max int64) {
	return t.active.Load(), t.max.Load()
}

type routerTrackedConn struct {
	net.Conn
	tracker   *exitLoadTracker
	closeOnce sync.Once
}

func (c *routerTrackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.tracker.release()
		err = c.Conn.Close()
	})
	return err
}

func (c *routerTrackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

type relayPortRoute struct {
	mu                  sync.Mutex
	proxy               model.Proxy
	activeExitID        string    // currently selected Exit for failover/sticky
	overrideExitID      string    // explicit Exit chosen by SwitchNextExit
	rrCursor            uint64    // per-port round-robin cursor
	primaryHealthySince time.Time // continuous online start time of pool[0] for auto-failback debounce
	lastDialExitID      string    // most recent Exit that served a connection
}

// RelayRouter implements proxyengine.RelayDialer with local multi-exit routing strategies,
// per-Exit max_conns overflow, auto/sticky failback debounce, and Dynamic Auto-Slot targeting.
// Executes 100% locally inside the Relay Node data plane (works even when Central Hub is offline).
type RelayRouter struct {
	backend          relayTunnelBackend
	nowFn            func() time.Time
	failbackDebounce time.Duration

	mu          sync.RWMutex
	relayNodeID string
	peers       map[string]model.RelayPeerSyncItem
	peerOrder   []string
	ports       map[int]*relayPortRoute

	loadsMu sync.RWMutex
	loads   map[string]*exitLoadTracker
}

// NewRelayRouter creates a RelayRouter backed by a Dual-Stack relay tunnel server.
func NewRelayRouter(backend relayTunnelBackend, relayNodeID string) *RelayRouter {
	return &RelayRouter{
		backend:          backend,
		nowFn:            time.Now,
		failbackDebounce: defaultFailbackDebounce,
		relayNodeID:      relayNodeID,
		peers:            make(map[string]model.RelayPeerSyncItem),
		ports:            make(map[int]*relayPortRoute),
		loads:            make(map[string]*exitLoadTracker),
	}
}

// SetRelayNodeID updates the local Relay Node ID used when forming Dynamic Auto-Slot IDs.
func (r *RelayRouter) SetRelayNodeID(id string) {
	r.mu.Lock()
	r.relayNodeID = id
	r.mu.Unlock()
}

// SetPeers replaces authorized Exit peer metadata (tags, ipv6_multi_ready, max_conns) from Hub sync.
func (r *RelayRouter) SetPeers(peers []model.RelayPeerSyncItem) {
	newMap := make(map[string]model.RelayPeerSyncItem, len(peers))
	order := make([]string, 0, len(peers))
	for _, p := range peers {
		if p.ExitNodeID == "" {
			continue
		}
		cp := p
		cp.Tags = append([]string(nil), p.Tags...)
		newMap[p.ExitNodeID] = cp
		order = append(order, p.ExitNodeID)
	}
	sort.Strings(order)

	r.mu.Lock()
	r.peers = newMap
	r.peerOrder = order
	r.mu.Unlock()

	for id, p := range newMap {
		lim := int64(p.MaxConns)
		if lim < 0 {
			lim = 0
		}
		r.trackerFor(id).max.Store(lim)
	}
}

// PeerMeta returns cached metadata for an authorized Exit Node.
func (r *RelayRouter) PeerMeta(exitNodeID string) (model.RelayPeerSyncItem, bool) {
	r.mu.RLock()
	p, ok := r.peers[exitNodeID]
	r.mu.RUnlock()
	if !ok {
		return model.RelayPeerSyncItem{}, false
	}
	p.Tags = append([]string(nil), p.Tags...)
	return p, true
}

// UpsertPort registers or updates routing configuration for a Relay proxy port.
func (r *RelayRouter) UpsertPort(p model.Proxy) {
	cp := cloneRelayProxy(p)
	r.mu.Lock()
	rt, ok := r.ports[p.Port]
	if !ok {
		rt = &relayPortRoute{
			proxy:        cp,
			activeExitID: cp.RelayExitNodeID,
		}
		r.ports[p.Port] = rt
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	rt.mu.Lock()
	prevStrategy := normalizeRelayStrategy(rt.proxy.RelayStrategy)
	newStrategy := normalizeRelayStrategy(cp.RelayStrategy)
	prevPrimary := rt.proxy.RelayExitNodeID
	rt.proxy = cp
	if prevStrategy != newStrategy || prevPrimary != cp.RelayExitNodeID {
		rt.overrideExitID = ""
		rt.primaryHealthySince = time.Time{}
		if cp.RelayExitNodeID != "" && (newStrategy == model.RelayStrategyPinned || prevPrimary != cp.RelayExitNodeID) {
			rt.activeExitID = cp.RelayExitNodeID
		}
	}
	rt.mu.Unlock()
}

// MovePort retains the routing selection and counters during a listener move.
func (r *RelayRouter) MovePort(oldPort int, p model.Proxy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	route := r.ports[oldPort]
	if route == nil {
		route = &relayPortRoute{activeExitID: p.RelayExitNodeID}
	}
	route.mu.Lock()
	route.proxy = cloneRelayProxy(p)
	route.mu.Unlock()
	delete(r.ports, oldPort)
	r.ports[p.Port] = route
}

// RemovePort removes routing state for a deleted Relay port.
func (r *RelayRouter) RemovePort(port int) {
	r.mu.Lock()
	delete(r.ports, port)
	r.mu.Unlock()
}

// OnExitChanged is invoked by the tunnel server whenever an Exit Node transitions online/offline.
// It maintains continuous primary-healthy timestamps for failback debounce even when idle.
func (r *RelayRouter) OnExitChanged(exitNodeID string, connected bool) {
	now := r.nowFn()
	r.mu.RLock()
	peers := r.snapshotPeersLocked()
	order := append([]string(nil), r.peerOrder...)
	routes := make([]*relayPortRoute, 0, len(r.ports))
	for _, rt := range r.ports {
		routes = append(routes, rt)
	}
	r.mu.RUnlock()

	for _, rt := range routes {
		rt.mu.Lock()
		pool := resolvePoolFromSnapshot(rt.proxy, peers, order)
		if len(pool) > 0 && pool[0] == exitNodeID {
			if connected {
				if rt.primaryHealthySince.IsZero() {
					rt.primaryHealthySince = now
				}
			} else {
				rt.primaryHealthySince = time.Time{}
			}
		}
		if !connected && rt.overrideExitID == exitNodeID {
			rt.overrideExitID = ""
		}
		rt.mu.Unlock()
	}
}

// ExitActiveConns returns current simultaneous connections tracked by this Relay to exitNodeID.
func (r *RelayRouter) ExitActiveConns(exitNodeID string) int64 {
	r.loadsMu.RLock()
	t := r.loads[exitNodeID]
	r.loadsMu.RUnlock()
	if t == nil {
		return 0
	}
	return t.active.Load()
}

func (r *RelayRouter) trackerFor(exitNodeID string) *exitLoadTracker {
	r.loadsMu.RLock()
	t := r.loads[exitNodeID]
	r.loadsMu.RUnlock()
	if t != nil {
		return t
	}
	r.loadsMu.Lock()
	defer r.loadsMu.Unlock()
	if t = r.loads[exitNodeID]; t != nil {
		return t
	}
	t = &exitLoadTracker{}
	r.loads[exitNodeID] = t
	return t
}

func (r *RelayRouter) snapshotPeersLocked() map[string]model.RelayPeerSyncItem {
	cp := make(map[string]model.RelayPeerSyncItem, len(r.peers))
	for k, v := range r.peers {
		cp[k] = v
	}
	return cp
}

// DialRelay implements proxyengine.RelayDialer.
// Selects Exit Nodes per the port's routing strategy, enforces per-Exit max_conns with automatic overflow,
// and retries tunnel/overload errors across remaining pool candidates without ever retrying SSRF/Port25 blocks.
func (r *RelayRouter) DialRelay(ctx context.Context, relayPort int, fallbackExitID, fallbackSlotID, host string, dstPort int) (net.Conn, error) {
	r.mu.RLock()
	rt := r.ports[relayPort]
	peers := r.snapshotPeersLocked()
	order := append([]string(nil), r.peerOrder...)
	relayID := r.relayNodeID
	r.mu.RUnlock()

	if rt == nil {
		if fallbackExitID == "" {
			return nil, relaytunnel.ErrExitOffline
		}
		rt = &relayPortRoute{
			proxy: model.Proxy{
				Port:            relayPort,
				Backend:         model.BackendRelay,
				RelayExitNodeID: fallbackExitID,
				RelayExitSlotID: fallbackSlotID,
				RelayStrategy:   model.RelayStrategyPinned,
			},
			activeExitID: fallbackExitID,
		}
	}

	candidates, pool, proxySnap, err := r.orderCandidates(rt, peers, order)
	if err != nil {
		return nil, err
	}

	var (
		lastErr     error
		sawOverload bool
	)
	for _, exitID := range candidates {
		tracker := r.trackerFor(exitID)
		if !tracker.tryAcquire() {
			sawOverload = true
			continue
		}

		slotID := buildSlotIDForExit(proxySnap, relayID, exitID)
		conn, dialErr := r.backend.DialRelay(ctx, exitID, slotID, host, dstPort)
		if dialErr == nil {
			r.recordDialSuccess(rt, exitID, pool)
			return &routerTrackedConn{Conn: conn, tracker: tracker}, nil
		}
		tracker.release()

		var de *relaytunnel.DialError
		if errors.As(dialErr, &de) {
			switch de.Status {
			case relaytunnel.StatusErrSSRF:
				return nil, fmt.Errorf("%w: %s", proxyengine.ErrSSRFBlocked, de.Message)
			case relaytunnel.StatusErrPort25:
				return nil, fmt.Errorf("%w: %s", proxyengine.ErrPort25Blocked, de.Message)
			case relaytunnel.StatusErrDialFailed:
				// Target refused/unreachable from a healthy Exit Node; do not multiply latency across pool.
				return nil, dialErr
			case relaytunnel.StatusErrOverloaded:
				sawOverload = true
				lastErr = proxyengine.ErrExitOverloaded
				continue
			case relaytunnel.StatusErrSlotNotFound:
				lastErr = dialErr
				continue
			default:
				lastErr = dialErr
				continue
			}
		}

		// Tunnel / stream / ErrExitOffline transport error: transparently retry next Exit in pool.
		lastErr = dialErr
	}

	if sawOverload && (lastErr == nil || errors.Is(lastErr, proxyengine.ErrExitOverloaded)) {
		return nil, proxyengine.ErrExitOverloaded
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, relaytunnel.ErrExitOffline
}

type exitCandidate struct {
	id        string
	poolIdx   int
	status    relaytunnel.ExitConnStatus
	active    int64
	maxConns  int64
	saturated bool
}

func (r *RelayRouter) orderCandidates(
	rt *relayPortRoute,
	peers map[string]model.RelayPeerSyncItem,
	peerOrder []string,
) (candidates []string, pool []string, proxySnap model.Proxy, err error) {
	now := r.nowFn()

	rt.mu.Lock()
	proxySnap = cloneRelayProxy(rt.proxy)
	pool = resolvePoolFromSnapshot(proxySnap, peers, peerOrder)
	strategy := normalizeRelayStrategy(proxySnap.RelayStrategy)
	failback := normalizeRelayFailback(proxySnap.RelayFailbackMode)

	if len(pool) == 0 {
		rt.mu.Unlock()
		return nil, nil, proxySnap, relaytunnel.ErrExitOffline
	}

	var online []exitCandidate
	var available []exitCandidate
	primaryOnline := false
	for idx, id := range pool {
		st := r.backend.ExitStatus(id)
		if !st.Connected {
			continue
		}
		if idx == 0 {
			primaryOnline = true
		}
		act, lim := r.trackerFor(id).current()
		sat := lim > 0 && act >= lim
		c := exitCandidate{
			id:        id,
			poolIdx:   idx,
			status:    st,
			active:    act,
			maxConns:  lim,
			saturated: sat,
		}
		online = append(online, c)
		if !sat {
			available = append(available, c)
		}
	}

	// Maintain continuous primary healthy timestamp for auto-failback debounce.
	if primaryOnline {
		if rt.primaryHealthySince.IsZero() {
			rt.primaryHealthySince = now
		}
	} else {
		rt.primaryHealthySince = time.Time{}
	}

	// Clear explicit override if that Exit went offline.
	if rt.overrideExitID != "" && !containsCandidate(online, rt.overrideExitID) {
		rt.overrideExitID = ""
	}

	if len(online) == 0 {
		rt.mu.Unlock()
		return nil, pool, proxySnap, relaytunnel.ErrExitOffline
	}
	if len(available) == 0 {
		rt.mu.Unlock()
		return nil, pool, proxySnap, proxyengine.ErrExitOverloaded
	}

	out := make([]string, 0, len(available))
	switch strategy {
	case model.RelayStrategyPinned:
		for _, c := range available {
			out = append(out, c.id)
		}

	case model.RelayStrategyFailover:
		preferred := ""
		if rt.overrideExitID != "" && containsCandidate(available, rt.overrideExitID) {
			preferred = rt.overrideExitID
		} else if rt.activeExitID != "" && rt.activeExitID != pool[0] && containsCandidate(available, rt.activeExitID) {
			if failback == model.RelayFailbackSticky {
				preferred = rt.activeExitID
			} else {
				// Auto failback: only return to pool[0] after continuous debounce window AND pool[0] has capacity.
				primaryReady := primaryOnline &&
					containsCandidate(available, pool[0]) &&
					!rt.primaryHealthySince.IsZero() &&
					now.Sub(rt.primaryHealthySince) >= r.failbackDebounce
				if primaryReady {
					preferred = pool[0]
				} else {
					preferred = rt.activeExitID
				}
			}
		}
		if preferred != "" {
			out = append(out, preferred)
			for _, c := range available {
				if c.id != preferred {
					out = append(out, c.id)
				}
			}
		} else {
			for _, c := range available {
				out = append(out, c.id)
			}
		}

	case model.RelayStrategyRoundRobin:
		n := uint64(len(available))
		start := int(rt.rrCursor % n)
		rt.rrCursor++
		for i := 0; i < len(available); i++ {
			out = append(out, available[(start+i)%len(available)].id)
		}

	case model.RelayStrategyLeastConns:
		sorted := append([]exitCandidate(nil), available...)
		sort.SliceStable(sorted, func(i, j int) bool {
			a, b := sorted[i], sorted[j]
			if a.maxConns > 0 && b.maxConns > 0 {
				// Exact cross-multiplied utilization ratio: a.active/a.maxConns < b.active/b.maxConns
				lhs := a.active * b.maxConns
				rhs := b.active * a.maxConns
				if lhs != rhs {
					return lhs < rhs
				}
			}
			if a.active != b.active {
				return a.active < b.active
			}
			// Equal active conns: prefer unlimited Exit over capped Exit.
			if (a.maxConns == 0) != (b.maxConns == 0) {
				return a.maxConns == 0
			}
			latA, latB := effectiveLatency(a.status.LatencyMs), effectiveLatency(b.status.LatencyMs)
			if latA != latB {
				return latA < latB
			}
			return a.poolIdx < b.poolIdx
		})
		for _, c := range sorted {
			out = append(out, c.id)
		}

	case model.RelayStrategyLowestLatency:
		sorted := append([]exitCandidate(nil), available...)
		sort.SliceStable(sorted, func(i, j int) bool {
			a, b := sorted[i], sorted[j]
			latA, latB := effectiveLatency(a.status.LatencyMs), effectiveLatency(b.status.LatencyMs)
			if latA != latB {
				return latA < latB
			}
			// Tie-breaker: QUIC preferred over TCP, then fewer active conns.
			aQuic := a.status.Transport == relaytunnel.TransportQUIC
			bQuic := b.status.Transport == relaytunnel.TransportQUIC
			if aQuic != bQuic {
				return aQuic
			}
			if a.active != b.active {
				return a.active < b.active
			}
			return a.poolIdx < b.poolIdx
		})
		for _, c := range sorted {
			out = append(out, c.id)
		}

	case model.RelayStrategyRandom:
		shuffled := append([]exitCandidate(nil), available...)
		rand.Shuffle(len(shuffled), func(i, j int) {
			shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
		})
		for _, c := range shuffled {
			out = append(out, c.id)
		}
	}

	rt.mu.Unlock()
	return out, pool, proxySnap, nil
}

func (r *RelayRouter) recordDialSuccess(rt *relayPortRoute, chosenID string, pool []string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.lastDialExitID = chosenID
	strategy := normalizeRelayStrategy(rt.proxy.RelayStrategy)
	if strategy != model.RelayStrategyFailover {
		rt.activeExitID = chosenID
		return
	}
	if len(pool) == 0 {
		rt.activeExitID = chosenID
		return
	}
	if chosenID == pool[0] {
		if rt.overrideExitID == "" {
			rt.activeExitID = pool[0]
		}
		return
	}
	// If primary went offline (or previous backup went offline), latch failover onto chosenID.
	// If primary is still online and we merely overflowed 1 conn due to max_conns saturation,
	// keep activeExitID anchored so future traffic returns cleanly once capacity frees up.
	primaryOnline := r.backend.ExitStatus(pool[0]).Connected
	activeOnline := rt.activeExitID != "" && r.backend.ExitStatus(rt.activeExitID).Connected
	if !primaryOnline || !activeOnline || rt.overrideExitID == chosenID {
		rt.activeExitID = chosenID
	}
}

// SwitchNextExit explicitly rotates a port onto the next online Exit Node in its pool.
// Returns (oldExitID, newExitID, err).
func (r *RelayRouter) SwitchNextExit(port int) (string, string, error) {
	r.mu.RLock()
	rt := r.ports[port]
	peers := r.snapshotPeersLocked()
	order := append([]string(nil), r.peerOrder...)
	r.mu.RUnlock()

	if rt == nil {
		return "", "", fmt.Errorf("không tìm thấy port %d trong RelayRouter", port)
	}

	rt.mu.Lock()
	defer rt.mu.Unlock()

	strategy := normalizeRelayStrategy(rt.proxy.RelayStrategy)
	if strategy == model.RelayStrategyPinned {
		return rt.proxy.RelayExitNodeID, rt.proxy.RelayExitNodeID, errors.New("port đang dùng chiến lược pinned (cố định 1 Exit Node), hãy đổi chiến lược sang failover/pool để chuyển Exit")
	}
	pool := resolvePoolFromSnapshot(rt.proxy, peers, order)
	var online []string
	for _, id := range pool {
		if r.backend.ExitStatus(id).Connected {
			online = append(online, id)
		}
	}
	if len(online) == 0 {
		return rt.activeExitID, "", relaytunnel.ErrExitOffline
	}

	cur := rt.overrideExitID
	if cur == "" {
		cur = rt.activeExitID
	}
	if cur == "" {
		cur = rt.lastDialExitID
	}
	if cur == "" && len(pool) > 0 {
		cur = pool[0]
	}

	if len(online) == 1 {
		nextID := online[0]
		rt.activeExitID = nextID
		rt.lastDialExitID = nextID
		if strategy == model.RelayStrategyFailover {
			if nextID == pool[0] {
				rt.overrideExitID = ""
			} else {
				rt.overrideExitID = nextID
			}
		}
		return cur, nextID, nil
	}

	nextIdx := 0
	for i, id := range online {
		if id == cur {
			nextIdx = (i + 1) % len(online)
			break
		}
	}
	nextID := online[nextIdx]
	rt.activeExitID = nextID
	rt.lastDialExitID = nextID
	if strategy == model.RelayStrategyFailover {
		if nextID == pool[0] {
			rt.overrideExitID = ""
		} else {
			rt.overrideExitID = nextID
		}
	} else if strategy == model.RelayStrategyRoundRobin {
		rt.rrCursor++
	}
	return cur, nextID, nil
}

// PortRuntimeStatus returns live state, active Exit, transport, latency and pool counts for port.
func (r *RelayRouter) PortRuntimeStatus(port int) PortRuntimeInfo {
	r.mu.RLock()
	rt := r.ports[port]
	peers := r.snapshotPeersLocked()
	order := append([]string(nil), r.peerOrder...)
	r.mu.RUnlock()

	if rt == nil {
		return PortRuntimeInfo{RelayState: model.RelayStateExitOffline}
	}

	now := r.nowFn()
	rt.mu.Lock()
	proxySnap := cloneRelayProxy(rt.proxy)
	pool := resolvePoolFromSnapshot(proxySnap, peers, order)
	strategy := normalizeRelayStrategy(proxySnap.RelayStrategy)
	failback := normalizeRelayFailback(proxySnap.RelayFailbackMode)

	info := PortRuntimeInfo{
		TotalExitCount: len(pool),
	}
	if len(pool) == 0 {
		rt.mu.Unlock()
		info.RelayState = model.RelayStateExitOffline
		return info
	}

	var online []string
	var available []string
	primaryOnline := false
	for idx, id := range pool {
		st := r.backend.ExitStatus(id)
		if !st.Connected {
			continue
		}
		if idx == 0 {
			primaryOnline = true
		}
		online = append(online, id)
		act, lim := r.trackerFor(id).current()
		if lim == 0 || act < lim {
			available = append(available, id)
		}
	}
	info.OnlineExitCount = len(online)

	if primaryOnline {
		if rt.primaryHealthySince.IsZero() {
			rt.primaryHealthySince = now
		}
	} else {
		rt.primaryHealthySince = time.Time{}
	}
	if rt.overrideExitID != "" && !containsString(online, rt.overrideExitID) {
		rt.overrideExitID = ""
	}

	if len(online) == 0 {
		rt.mu.Unlock()
		info.ActiveExitNodeID = proxySnap.RelayExitNodeID
		info.RelayState = model.RelayStateExitOffline
		return info
	}

	var activeID string
	switch strategy {
	case model.RelayStrategyPinned:
		activeID = online[0]
	case model.RelayStrategyFailover:
		if rt.overrideExitID != "" && containsString(online, rt.overrideExitID) {
			activeID = rt.overrideExitID
		} else if rt.activeExitID != "" && rt.activeExitID != pool[0] && containsString(online, rt.activeExitID) {
			if failback == model.RelayFailbackSticky {
				activeID = rt.activeExitID
			} else {
				primaryReady := primaryOnline &&
					containsString(available, pool[0]) &&
					!rt.primaryHealthySince.IsZero() &&
					now.Sub(rt.primaryHealthySince) >= r.failbackDebounce
				if primaryReady {
					rt.activeExitID = pool[0]
					activeID = pool[0]
				} else {
					activeID = rt.activeExitID
				}
			}
		} else if len(available) > 0 {
			activeID = available[0]
		} else {
			activeID = online[0]
		}
	default:
		if rt.lastDialExitID != "" && containsString(online, rt.lastDialExitID) {
			activeID = rt.lastDialExitID
		} else if rt.activeExitID != "" && containsString(online, rt.activeExitID) {
			activeID = rt.activeExitID
		} else if len(available) > 0 {
			activeID = available[0]
		} else {
			activeID = online[0]
		}
	}
	rt.mu.Unlock()

	info.ActiveExitNodeID = activeID
	es := r.backend.ExitStatus(activeID)
	info.RelayTransport = es.Transport
	info.LatencyMs = es.LatencyMs

	if len(available) == 0 {
		info.RelayState = model.RelayStateOverloaded
	} else if strategy == model.RelayStrategyFailover && activeID != "" && activeID != pool[0] && proxySnap.RelayExitNodeID != "" {
		info.RelayState = model.RelayStateFailover
	} else {
		info.RelayState = model.RelayStateOnline
	}
	return info
}

func resolvePoolFromSnapshot(p model.Proxy, peers map[string]model.RelayPeerSyncItem, peerOrder []string) []string {
	strategy := normalizeRelayStrategy(p.RelayStrategy)
	if strategy == model.RelayStrategyPinned {
		if p.RelayExitNodeID == "" {
			return nil
		}
		return []string{p.RelayExitNodeID}
	}

	seen := make(map[string]struct{}, len(peerOrder)+len(p.RelayExitPool)+1)
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}

	scope := normalizeRelayPoolScope(p.RelayPoolScope)
	switch scope {
	case model.RelayPoolAllAttached:
		if p.RelayExitNodeID != "" {
			if _, ok := peers[p.RelayExitNodeID]; ok {
				add(p.RelayExitNodeID)
			}
		}
		for _, id := range peerOrder {
			add(id)
		}

	case model.RelayPoolTag:
		want := make(map[string]struct{}, len(p.RelayTagFilter))
		for _, t := range p.RelayTagFilter {
			t = strings.ToLower(strings.TrimSpace(t))
			if t != "" {
				want[t] = struct{}{}
			}
		}
		if len(want) == 0 {
			return nil
		}
		matchesPeer := func(id string) bool {
			peer, ok := peers[id]
			if !ok {
				return false
			}
			for _, pt := range peer.Tags {
				if _, hit := want[strings.ToLower(strings.TrimSpace(pt))]; hit {
					return true
				}
			}
			return false
		}
		if p.RelayExitNodeID != "" && matchesPeer(p.RelayExitNodeID) {
			add(p.RelayExitNodeID)
		}
		for _, id := range peerOrder {
			if matchesPeer(id) {
				add(id)
			}
		}

	default: // explicit
		add(p.RelayExitNodeID)
		for _, id := range p.RelayExitPool {
			add(id)
		}
	}
	return out
}

func buildSlotIDForExit(p model.Proxy, relayNodeID, exitID string) string {
	if exitID == p.RelayExitNodeID && p.RelayExitSlotID != "" {
		return p.RelayExitSlotID
	}
	mode := "4"
	if p.EgressFamily == model.FamilyIPv6 {
		if p.IPv4Fallback {
			mode = "64"
		} else {
			mode = "6"
		}
	} else if p.IPv4Fallback {
		mode = "46"
	}
	rid := relayNodeID
	if rid == "" {
		rid = "relay"
	}
	if p.LegacyRelayPort != 0 {
		return fmt.Sprintf("auto:%s:%d:%s", rid, p.LegacyRelayPort, mode)
	}
	if p.ID != "" {
		// Existing Exit agents accept a suffix after mode; keep the same
		// dynamic slot even when the Relay's public listener changes ports.
		return fmt.Sprintf("auto:%s:0:%s:%s", rid, mode, p.ID)
	}
	return fmt.Sprintf("auto:%s:%d:%s", rid, p.Port, mode)
}

func normalizeRelayStrategy(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayStrategyPinned, model.RelayStrategyFailover, model.RelayStrategyRoundRobin,
		model.RelayStrategyLeastConns, model.RelayStrategyLowestLatency, model.RelayStrategyRandom:
		return strings.TrimSpace(s)
	default:
		return model.RelayStrategyPinned
	}
}

func isValidRelayStrategy(s string) bool {
	switch strings.TrimSpace(s) {
	case "", model.RelayStrategyPinned, model.RelayStrategyFailover, model.RelayStrategyRoundRobin,
		model.RelayStrategyLeastConns, model.RelayStrategyLowestLatency, model.RelayStrategyRandom:
		return true
	default:
		return false
	}
}

func normalizeRelayPoolScope(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayPoolExplicit, model.RelayPoolAllAttached, model.RelayPoolTag:
		return strings.TrimSpace(s)
	default:
		return model.RelayPoolExplicit
	}
}

func isValidRelayPoolScope(s string) bool {
	switch strings.TrimSpace(s) {
	case "", model.RelayPoolExplicit, model.RelayPoolAllAttached, model.RelayPoolTag:
		return true
	default:
		return false
	}
}

func normalizeRelayFailback(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayFailbackAuto, model.RelayFailbackSticky:
		return strings.TrimSpace(s)
	default:
		return model.RelayFailbackAuto
	}
}

func isValidRelayFailback(s string) bool {
	switch strings.TrimSpace(s) {
	case "", model.RelayFailbackAuto, model.RelayFailbackSticky:
		return true
	default:
		return false
	}
}

func normalizeRelayRotateMode(s string) string {
	switch strings.TrimSpace(s) {
	case model.RelayRotateIPv6ThenExit, model.RelayRotateSwitchExit, model.RelayRotateSameExitOnly:
		return strings.TrimSpace(s)
	default:
		return model.RelayRotateIPv6ThenExit
	}
}

func isValidRelayRotateMode(s string) bool {
	switch strings.TrimSpace(s) {
	case "", model.RelayRotateIPv6ThenExit, model.RelayRotateSwitchExit, model.RelayRotateSameExitOnly:
		return true
	default:
		return false
	}
}

func effectiveLatency(ms int64) int64 {
	if ms <= 0 {
		return 1 << 30
	}
	return ms
}

func containsCandidate(list []exitCandidate, id string) bool {
	for _, c := range list {
		if c.id == id {
			return true
		}
	}
	return false
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

func cloneRelayProxy(p model.Proxy) model.Proxy {
	cp := p
	if len(p.RelayExitPool) > 0 {
		cp.RelayExitPool = append([]string(nil), p.RelayExitPool...)
	}
	if len(p.RelayTagFilter) > 0 {
		cp.RelayTagFilter = append([]string(nil), p.RelayTagFilter...)
	}
	return cp
}
