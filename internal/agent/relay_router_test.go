package agent

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
	"v6node/internal/relaytunnel"
)

type mockRelayBackend struct {
	mu       sync.Mutex
	statuses map[string]relaytunnel.ExitConnStatus
	dialErr  map[string]error
	dials    []mockDialRecord
}

type mockDialRecord struct {
	exitID string
	slotID string
	host   string
	port   int
}

func newMockRelayBackend() *mockRelayBackend {
	return &mockRelayBackend{
		statuses: make(map[string]relaytunnel.ExitConnStatus),
		dialErr:  make(map[string]error),
	}
}

func (m *mockRelayBackend) setStatus(id string, connected bool, transport string, latencyMs int64) {
	m.mu.Lock()
	m.statuses[id] = relaytunnel.ExitConnStatus{
		ExitNodeID: id,
		Connected:  connected,
		Transport:  transport,
		LatencyMs:  latencyMs,
	}
	m.mu.Unlock()
}

func (m *mockRelayBackend) setDialErr(id string, err error) {
	m.mu.Lock()
	if err == nil {
		delete(m.dialErr, id)
	} else {
		m.dialErr[id] = err
	}
	m.mu.Unlock()
}

func (m *mockRelayBackend) lastDial() mockDialRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.dials) == 0 {
		return mockDialRecord{}
	}
	return m.dials[len(m.dials)-1]
}

func (m *mockRelayBackend) dialCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.dials)
}

func (m *mockRelayBackend) DialRelay(ctx context.Context, exitNodeID, slotID, host string, port int) (net.Conn, error) {
	m.mu.Lock()
	m.dials = append(m.dials, mockDialRecord{exitID: exitNodeID, slotID: slotID, host: host, port: port})
	st := m.statuses[exitNodeID]
	err := m.dialErr[exitNodeID]
	m.mu.Unlock()
	if !st.Connected {
		return nil, relaytunnel.ErrExitOffline
	}
	if err != nil {
		return nil, err
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (m *mockRelayBackend) ExitStatus(exitNodeID string) relaytunnel.ExitConnStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.statuses[exitNodeID]; ok {
		return st
	}
	return relaytunnel.ExitConnStatus{ExitNodeID: exitNodeID}
}

func (m *mockRelayBackend) AllExitStatuses() []relaytunnel.ExitConnStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []relaytunnel.ExitConnStatus
	for _, st := range m.statuses {
		if st.Connected {
			out = append(out, st)
		}
	}
	return out
}

func TestRelayRouterPinnedAndFailoverAutoSticky(t *testing.T) {
	ctx := context.Background()
	mb := newMockRelayBackend()
	mb.setStatus("exit-1", true, relaytunnel.TransportQUIC, 15)
	mb.setStatus("exit-2", true, relaytunnel.TransportQUIC, 25)

	curTime := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	r := NewRelayRouter(mb, "relay-01")
	r.nowFn = func() time.Time { return curTime }
	r.failbackDebounce = 10 * time.Second
	r.SetPeers([]model.RelayPeerSyncItem{
		{ExitNodeID: "exit-1", Name: "win-1"},
		{ExitNodeID: "exit-2", Name: "win-2"},
	})

	// 1. Pinned port strictly stays on exit-1 and never fails over to exit-2
	r.UpsertPort(model.Proxy{
		Port:            50000,
		Backend:         model.BackendRelay,
		RelayExitNodeID: "exit-1",
		RelayExitSlotID: "slot_primary",
		RelayStrategy:   model.RelayStrategyPinned,
		EgressFamily:    model.FamilyIPv6,
		IPv4Fallback:    true,
	})
	conn, err := r.DialRelay(ctx, 50000, "exit-1", "slot_primary", "example.com", 443)
	if err != nil {
		t.Fatalf("pinned dial expected OK: %v", err)
	}
	_ = conn.Close()
	if last := mb.lastDial(); last.exitID != "exit-1" || last.slotID != "slot_primary" {
		t.Fatalf("unexpected pinned dial: %+v", last)
	}

	mb.setStatus("exit-1", false, "", 0)
	if _, err := r.DialRelay(ctx, 50000, "exit-1", "slot_primary", "example.com", 443); !errors.Is(err, relaytunnel.ErrExitOffline) {
		t.Fatalf("expected ErrExitOffline on pinned offline primary, got %v", err)
	}

	// 2. Failover (auto) switches immediately to exit-2 using Dynamic Auto-Slot
	mb.setStatus("exit-1", true, relaytunnel.TransportQUIC, 15)
	r.UpsertPort(model.Proxy{
		Port:              50001,
		Backend:           model.BackendRelay,
		RelayExitNodeID:   "exit-1",
		RelayExitSlotID:   "slot_p1",
		RelayStrategy:     model.RelayStrategyFailover,
		RelayPoolScope:    model.RelayPoolExplicit,
		RelayExitPool:     []string{"exit-1", "exit-2"},
		RelayFailbackMode: model.RelayFailbackAuto,
		EgressFamily:      model.FamilyIPv6,
		IPv4Fallback:      true,
	})

	// Primary online -> uses exit-1 + pre-allocated slot_p1
	c, err := r.DialRelay(ctx, 50001, "exit-1", "slot_p1", "example.com", 443)
	if err != nil {
		t.Fatalf("failover primary dial failed: %v", err)
	}
	_ = c.Close()
	if last := mb.lastDial(); last.exitID != "exit-1" || last.slotID != "slot_p1" {
		t.Fatalf("expected exit-1/slot_p1, got %+v", last)
	}

	// Drop exit-1 -> seamlessly fails over to exit-2 with Dynamic Auto-Slot!
	mb.setStatus("exit-1", false, "", 0)
	r.OnExitChanged("exit-1", false)
	c, err = r.DialRelay(ctx, 50001, "exit-1", "slot_p1", "example.com", 443)
	if err != nil {
		t.Fatalf("failover backup dial failed: %v", err)
	}
	_ = c.Close()
	if last := mb.lastDial(); last.exitID != "exit-2" || last.slotID != "auto:relay-01:50001:64" {
		t.Fatalf("expected exit-2 with Dynamic Auto-Slot, got %+v", last)
	}
	st := r.PortRuntimeStatus(50001)
	if st.RelayState != model.RelayStateFailover || st.ActiveExitNodeID != "exit-2" || st.OnlineExitCount != 1 || st.TotalExitCount != 2 {
		t.Fatalf("unexpected failover runtime status: %+v", st)
	}

	// Bring exit-1 back online: within 10s debounce window, MUST stay on exit-2
	mb.setStatus("exit-1", true, relaytunnel.TransportQUIC, 15)
	r.OnExitChanged("exit-1", true)
	curTime = curTime.Add(5 * time.Second)
	c, err = r.DialRelay(ctx, 50001, "exit-1", "slot_p1", "example.com", 443)
	if err != nil {
		t.Fatalf("debounce dial failed: %v", err)
	}
	_ = c.Close()
	if mb.lastDial().exitID != "exit-2" {
		t.Fatalf("expected router to stay on exit-2 during 10s debounce, got %s", mb.lastDial().exitID)
	}

	// Advance past 10s debounce -> auto failback returns cleanly to exit-1!
	curTime = curTime.Add(6 * time.Second)
	c, err = r.DialRelay(ctx, 50001, "exit-1", "slot_p1", "example.com", 443)
	if err != nil {
		t.Fatalf("failback dial failed: %v", err)
	}
	_ = c.Close()
	if mb.lastDial().exitID != "exit-1" {
		t.Fatalf("expected auto failback to exit-1 after 10s, got %s", mb.lastDial().exitID)
	}
	if st := r.PortRuntimeStatus(50001); st.RelayState != model.RelayStateOnline || st.ActiveExitNodeID != "exit-1" {
		t.Fatalf("expected online on exit-1 after failback, got %+v", st)
	}

	// 3. Failover (sticky) stays on exit-2 even 60s after exit-1 recovers!
	r.UpsertPort(model.Proxy{
		Port:              50002,
		Backend:           model.BackendRelay,
		RelayExitNodeID:   "exit-1",
		RelayExitSlotID:   "slot_p2",
		RelayStrategy:     model.RelayStrategyFailover,
		RelayPoolScope:    model.RelayPoolExplicit,
		RelayExitPool:     []string{"exit-1", "exit-2"},
		RelayFailbackMode: model.RelayFailbackSticky,
		EgressFamily:      model.FamilyIPv4,
	})
	mb.setStatus("exit-1", false, "", 0)
	r.OnExitChanged("exit-1", false)
	c, err = r.DialRelay(ctx, 50002, "exit-1", "slot_p2", "example.com", 443)
	if err != nil {
		t.Fatalf("sticky failover dial failed: %v", err)
	}
	_ = c.Close()
	if mb.lastDial().exitID != "exit-2" {
		t.Fatalf("expected exit-2, got %s", mb.lastDial().exitID)
	}
	mb.setStatus("exit-1", true, relaytunnel.TransportQUIC, 15)
	r.OnExitChanged("exit-1", true)
	curTime = curTime.Add(2 * time.Minute)
	c, err = r.DialRelay(ctx, 50002, "exit-1", "slot_p2", "example.com", 443)
	if err != nil {
		t.Fatalf("sticky hold dial failed: %v", err)
	}
	_ = c.Close()
	if mb.lastDial().exitID != "exit-2" {
		t.Fatalf("expected sticky failover to stay on exit-2 after primary recovery, got %s", mb.lastDial().exitID)
	}
}

func TestRelayRouterLoadBalancingPoolsAndMaxConnsOverflow(t *testing.T) {
	ctx := context.Background()
	mb := newMockRelayBackend()
	mb.setStatus("exit-a", true, relaytunnel.TransportTCP, 40)
	mb.setStatus("exit-b", true, relaytunnel.TransportQUIC, 10)
	mb.setStatus("exit-c", true, relaytunnel.TransportQUIC, 10)

	r := NewRelayRouter(mb, "relay-01")
	r.SetPeers([]model.RelayPeerSyncItem{
		{ExitNodeID: "exit-a", Name: "A", Tags: []string{"vn", "fpt"}, MaxConns: 1},
		{ExitNodeID: "exit-b", Name: "B", Tags: []string{"vn", "vnpt"}, MaxConns: 2},
		{ExitNodeID: "exit-c", Name: "C", Tags: []string{"us"}, MaxConns: 0},
	})

	// 1. Round-Robin + all_attached cycles exit-a -> exit-b -> exit-c -> exit-a
	r.UpsertPort(model.Proxy{
		Port:           51000,
		Backend:        model.BackendRelay,
		RelayStrategy:  model.RelayStrategyRoundRobin,
		RelayPoolScope: model.RelayPoolAllAttached,
		EgressFamily:   model.FamilyIPv4,
	})
	var rrOrder []string
	for i := 0; i < 6; i++ {
		c, err := r.DialRelay(ctx, 51000, "", "", "example.com", 443)
		if err != nil {
			t.Fatalf("rr dial %d: %v", i, err)
		}
		rrOrder = append(rrOrder, mb.lastDial().exitID)
		_ = c.Close()
	}
	wantRR := "exit-a,exit-b,exit-c,exit-a,exit-b,exit-c"
	if got := strings.Join(rrOrder, ","); got != wantRR {
		t.Fatalf("round_robin mismatch: got %s want %s", got, wantRR)
	}

	// 2. Tag pool ("vn") only uses exit-a and exit-b, never exit-c ("us")
	r.UpsertPort(model.Proxy{
		Port:           51001,
		Backend:        model.BackendRelay,
		RelayStrategy:  model.RelayStrategyRoundRobin,
		RelayPoolScope: model.RelayPoolTag,
		RelayTagFilter: []string{"VN"}, // case-insensitive
		EgressFamily:   model.FamilyIPv4,
	})
	for i := 0; i < 4; i++ {
		c, err := r.DialRelay(ctx, 51001, "", "", "example.com", 443)
		if err != nil {
			t.Fatalf("tag pool dial %d: %v", i, err)
		}
		if mb.lastDial().exitID == "exit-c" {
			t.Fatalf("tag filter 'VN' leaked to exit-c ('us')")
		}
		_ = c.Close()
	}

	// 3. Lowest Latency prefers 10ms QUIC over 40ms TCP
	r.UpsertPort(model.Proxy{
		Port:           51002,
		Backend:        model.BackendRelay,
		RelayStrategy:  model.RelayStrategyLowestLatency,
		RelayPoolScope: model.RelayPoolExplicit,
		RelayExitPool:  []string{"exit-a", "exit-b"},
		EgressFamily:   model.FamilyIPv4,
	})
	cLat, err := r.DialRelay(ctx, 51002, "", "", "example.com", 443)
	if err != nil {
		t.Fatalf("lowest_latency dial: %v", err)
	}
	if mb.lastDial().exitID != "exit-b" {
		t.Fatalf("expected lowest_latency to pick exit-b (10ms QUIC), got %s", mb.lastDial().exitID)
	}
	_ = cLat.Close()

	// 4. Per-Exit max_conns overflow + least_conns + ErrExitOverloaded when all saturated
	r.UpsertPort(model.Proxy{
		Port:           51003,
		Backend:        model.BackendRelay,
		RelayStrategy:  model.RelayStrategyFailover,
		RelayPoolScope: model.RelayPoolExplicit,
		RelayExitPool:  []string{"exit-a", "exit-b"},
		EgressFamily:   model.FamilyIPv4,
	})
	// Hold 1 active conn on exit-a (max_conns = 1)
	cA1, err := r.DialRelay(ctx, 51003, "", "", "example.com", 443)
	if err != nil || mb.lastDial().exitID != "exit-a" {
		t.Fatalf("expected 1st conn on exit-a, got err=%v exit=%s", err, mb.lastDial().exitID)
	}
	// 2nd concurrent conn MUST overflow immediately to exit-b!
	cB1, err := r.DialRelay(ctx, 51003, "", "", "example.com", 443)
	if err != nil || mb.lastDial().exitID != "exit-b" {
		t.Fatalf("expected 2nd conn to overflow to exit-b, got err=%v exit=%s", err, mb.lastDial().exitID)
	}
	// 3rd concurrent conn also goes to exit-b (max_conns = 2)
	cB2, err := r.DialRelay(ctx, 51003, "", "", "example.com", 443)
	if err != nil || mb.lastDial().exitID != "exit-b" {
		t.Fatalf("expected 3rd conn on exit-b (2/2), got err=%v exit=%s", err, mb.lastDial().exitID)
	}
	// 4th concurrent conn: both exit-a (1/1) & exit-b (2/2) saturated -> MUST return ErrExitOverloaded!
	if _, err := r.DialRelay(ctx, 51003, "", "", "example.com", 443); !errors.Is(err, proxyengine.ErrExitOverloaded) {
		t.Fatalf("expected ErrExitOverloaded when all exits full, got %v", err)
	}
	if st := r.PortRuntimeStatus(51003); st.RelayState != model.RelayStateOverloaded {
		t.Fatalf("expected RelayStateOverloaded, got %+v", st)
	}
	_ = cA1.Close()
	_ = cB1.Close()
	_ = cB2.Close()
	if r.ExitActiveConns("exit-a") != 0 || r.ExitActiveConns("exit-b") != 0 {
		t.Fatalf("active conn leak after close: a=%d b=%d", r.ExitActiveConns("exit-a"), r.ExitActiveConns("exit-b"))
	}

	// 5. Least Conns prefers lower active/max ratio
	r.UpsertPort(model.Proxy{
		Port:           51004,
		Backend:        model.BackendRelay,
		RelayStrategy:  model.RelayStrategyLeastConns,
		RelayPoolScope: model.RelayPoolExplicit,
		RelayExitPool:  []string{"exit-b", "exit-c"},
		EgressFamily:   model.FamilyIPv4,
	})
	// Hold 1 conn on exit-b -> least_conns MUST pick exit-c (0 conns)
	cHoldB, _ := r.DialRelay(ctx, 51002, "", "", "example.com", 443)
	cLC, err := r.DialRelay(ctx, 51004, "", "", "example.com", 443)
	if err != nil || mb.lastDial().exitID != "exit-c" {
		t.Fatalf("expected least_conns to pick exit-c (0 conns), got err=%v exit=%s", err, mb.lastDial().exitID)
	}
	_ = cLC.Close()
	_ = cHoldB.Close()
}

func TestRelayRouterRetryCircuitBreakerAndSwitchNextExit(t *testing.T) {
	ctx := context.Background()
	mb := newMockRelayBackend()
	mb.setStatus("exit-1", true, relaytunnel.TransportQUIC, 10)
	mb.setStatus("exit-2", true, relaytunnel.TransportQUIC, 15)

	r := NewRelayRouter(mb, "relay-01")
	r.SetPeers([]model.RelayPeerSyncItem{
		{ExitNodeID: "exit-1", Name: "win-1"},
		{ExitNodeID: "exit-2", Name: "win-2"},
	})
	r.UpsertPort(model.Proxy{
		Port:            52000,
		Backend:         model.BackendRelay,
		RelayExitNodeID: "exit-1",
		RelayStrategy:   model.RelayStrategyFailover,
		RelayPoolScope:  model.RelayPoolExplicit,
		RelayExitPool:   []string{"exit-1", "exit-2"},
		EgressFamily:    model.FamilyIPv4,
	})

	// Layer-2 StatusErrOverloaded from exit-1 MUST retry transparently onto exit-2!
	mb.setDialErr("exit-1", &relaytunnel.DialError{Status: relaytunnel.StatusErrOverloaded, Message: "full"})
	c, err := r.DialRelay(ctx, 52000, "exit-1", "", "example.com", 443)
	if err != nil {
		t.Fatalf("expected seamless retry onto exit-2 on StatusErrOverloaded, got %v", err)
	}
	_ = c.Close()
	if mb.lastDial().exitID != "exit-2" {
		t.Fatalf("expected retry target exit-2, got %s", mb.lastDial().exitID)
	}

	// SECURITY: StatusErrSSRF and StatusErrPort25 MUST NEVER retry onto another Exit!
	mb.setDialErr("exit-1", &relaytunnel.DialError{Status: relaytunnel.StatusErrSSRF, Message: "lan blocked"})
	before := mb.dialCount()
	_, err = r.DialRelay(ctx, 52000, "exit-1", "", "192.168.1.1", 80)
	if !errors.Is(err, proxyengine.ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked, got %v", err)
	}
	if mb.dialCount()-before != 1 {
		t.Fatalf("SSRF error MUST NOT retry onto backup Exit (attempts=%d)", mb.dialCount()-before)
	}

	mb.setDialErr("exit-1", &relaytunnel.DialError{Status: relaytunnel.StatusErrPort25, Message: "smtp blocked"})
	before = mb.dialCount()
	_, err = r.DialRelay(ctx, 52000, "exit-1", "", "mail.example.com", 25)
	if !errors.Is(err, proxyengine.ErrPort25Blocked) {
		t.Fatalf("expected ErrPort25Blocked, got %v", err)
	}
	if mb.dialCount()-before != 1 {
		t.Fatalf("Port 25 error MUST NOT retry onto backup Exit (attempts=%d)", mb.dialCount()-before)
	}

	// SwitchNextExit explicitly cycles exit-1 -> exit-2 -> exit-1
	mb.setDialErr("exit-1", nil)
	oldID, newID, err := r.SwitchNextExit(52000)
	if err != nil || oldID != "exit-1" || newID != "exit-2" {
		t.Fatalf("expected SwitchNextExit exit-1 -> exit-2, got %s -> %s err=%v", oldID, newID, err)
	}
	c, err = r.DialRelay(ctx, 52000, "exit-1", "", "example.com", 443)
	if err != nil || mb.lastDial().exitID != "exit-2" {
		t.Fatalf("expected dialed exit-2 after SwitchNextExit, got err=%v exit=%s", err, mb.lastDial().exitID)
	}
	_ = c.Close()

	oldID, newID, err = r.SwitchNextExit(52000)
	if err != nil || oldID != "exit-2" || newID != "exit-1" {
		t.Fatalf("expected 2nd SwitchNextExit exit-2 -> exit-1, got %s -> %s err=%v", oldID, newID, err)
	}
}
