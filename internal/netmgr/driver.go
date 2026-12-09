package netmgr

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
)

// NetInfo holds detected or configured interface and IPv6 prefix details.
type NetInfo struct {
	DriverMode string
	Iface      string
	IPv4LAN    string
	IPv6Base   netip.Addr
	IPv6Subnet netip.Prefix
	GatewayV6  netip.Addr
	PrefixLen  int
}

// NetDriver abstracts Linux netlink operations for routed, onlink, and mock modes.
type NetDriver interface {
	Mode() string
	Info() NetInfo
	Setup(ctx context.Context) error
	RefreshInfo() (NetInfo, bool, error)
	AddIP(ip netip.Addr) error
	DelIP(ip netip.Addr) error
	ListGlobalIPv6() ([]netip.Addr, error)
	ListLocalIPs() ([]netip.Addr, error)
	SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error
	UsesFreebind() bool
	Close() error
}

// BatchNetDriver is an optional interface implemented by OS drivers capable of pipelined
// chunked IPv6 additions/deletions (avoiding serial per-IP DAD sleeps on Windows).
type BatchNetDriver interface {
	AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error)
	DelIPBatch(ctx context.Context, ips []netip.Addr) error
}

// AddIPs adds a batch of IPv6 addresses using BatchNetDriver if supported, otherwise sequentially.
// Returns the exact slice of addresses that were added before any error so callers can roll back cleanly.
func AddIPs(ctx context.Context, drv NetDriver, ips []netip.Addr) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, nil
	}
	if bd, ok := drv.(BatchNetDriver); ok {
		return bd.AddIPBatch(ctx, ips)
	}
	added := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return added, err
		}
		if err := drv.AddIP(ip); err != nil {
			return added, err
		}
		added = append(added, ip.Unmap())
	}
	return added, nil
}

// DelIPs removes a batch of IPv6 addresses using BatchNetDriver if supported, otherwise sequentially.
func DelIPs(ctx context.Context, drv NetDriver, ips []netip.Addr) error {
	if len(ips) == 0 {
		return nil
	}
	if bd, ok := drv.(BatchNetDriver); ok {
		return bd.DelIPBatch(ctx, ips)
	}
	var firstErr error
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return firstErr
		}
		if err := drv.DelIP(ip); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// MockNetDriver is a thread-safe in-memory NetDriver for Windows dev, demos, and unit tests.
type MockNetDriver struct {
	mu            sync.RWMutex
	info          NetInfo
	subnetChanged bool
	ips           map[netip.Addr]struct{}
	localIPs      []netip.Addr
	delSubs       []chan<- netip.Addr
	addHook       func(ip netip.Addr) error
	delHook       func(ip netip.Addr) error
	setupCalled   bool
}

// NewMockNetDriver creates a MockNetDriver initialized with a realistic documentation prefix.
func NewMockNetDriver(subnetStr, baseStr, ipv4LAN string) (*MockNetDriver, error) {
	if subnetStr == "" {
		subnetStr = "2001:db8:v6::/64" // fallback replaced below
	}
	if subnetStr == "2001:db8:v6::/64" {
		subnetStr = "2001:db8:100::/64"
	}
	pfx, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		return nil, fmt.Errorf("invalid mock subnet %q: %w", subnetStr, err)
	}
	pfx = pfx.Masked()
	if err := ValidatePrefix(pfx); err != nil {
		return nil, err
	}

	var base netip.Addr
	if baseStr != "" {
		base, err = netip.ParseAddr(baseStr)
		if err != nil {
			return nil, fmt.Errorf("invalid mock base %q: %w", baseStr, err)
		}
	} else {
		b := pfx.Addr().As16()
		b[15] = 1
		base = netip.AddrFrom16(b)
	}
	if ipv4LAN == "" {
		ipv4LAN = "127.0.0.1"
	}

	m := &MockNetDriver{
		info: NetInfo{
			DriverMode: "mock",
			Iface:      "mock0",
			IPv4LAN:    ipv4LAN,
			IPv6Base:   base,
			IPv6Subnet: pfx,
			PrefixLen:  pfx.Bits(),
		},
		ips: map[netip.Addr]struct{}{
			base: {},
		},
		localIPs: []netip.Addr{base},
	}
	if v4, err := netip.ParseAddr(ipv4LAN); err == nil {
		m.localIPs = append(m.localIPs, v4)
	}
	return m, nil
}

func (m *MockNetDriver) Mode() string { return "mock" }

func (m *MockNetDriver) Info() NetInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.info
}

func (m *MockNetDriver) Setup(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setupCalled = true
	return nil
}

// RefreshInfo reports whether SimulateSubnetChange updated the mock subnet since the last check.
func (m *MockNetDriver) RefreshInfo() (NetInfo, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.subnetChanged
	m.subnetChanged = false
	return m.info, changed, nil
}

// SimulateSubnetChange simulates an ISP/router reset assigning a new dynamic IPv6 prefix.
func (m *MockNetDriver) SimulateSubnetChange(newSubnetStr, newBaseStr string) error {
	pfx, err := netip.ParsePrefix(newSubnetStr)
	if err != nil {
		return err
	}
	pfx = pfx.Masked()
	if err := ValidatePrefix(pfx); err != nil {
		return err
	}
	var base netip.Addr
	if newBaseStr != "" {
		base, err = netip.ParseAddr(newBaseStr)
		if err != nil {
			return err
		}
	} else {
		b := pfx.Addr().As16()
		b[15] = 1
		base = netip.AddrFrom16(b)
	}
	m.mu.Lock()
	oldBase := m.info.IPv6Base
	delete(m.ips, oldBase)
	m.ips[base] = struct{}{}
	m.info.IPv6Base = base
	m.info.IPv6Subnet = pfx
	m.info.PrefixLen = pfx.Bits()
	m.subnetChanged = true
	m.mu.Unlock()
	return nil
}

func (m *MockNetDriver) SetAddHook(fn func(ip netip.Addr) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addHook = fn
}

func (m *MockNetDriver) SetDelHook(fn func(ip netip.Addr) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delHook = fn
}

func (m *MockNetDriver) AddIP(ip netip.Addr) error {
	ip = ip.Unmap()
	m.mu.Lock()
	hook := m.addHook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ip); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ips[ip] = struct{}{}
	return nil
}

func (m *MockNetDriver) DelIP(ip netip.Addr) error {
	ip = ip.Unmap()
	m.mu.Lock()
	hook := m.delHook
	m.mu.Unlock()
	if hook != nil {
		if err := hook(ip); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.ips, ip)
	return nil
}

func (m *MockNetDriver) HasIP(ip netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.ips[ip.Unmap()]
	return ok
}

func (m *MockNetDriver) SimulateExternalDel(ip netip.Addr) {
	ip = ip.Unmap()
	m.mu.Lock()
	delete(m.ips, ip)
	subs := append([]chan<- netip.Addr(nil), m.delSubs...)
	m.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- ip:
		default:
		}
	}
}

func (m *MockNetDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]netip.Addr, 0, len(m.ips))
	for ip := range m.ips {
		if ip.Is6() {
			out = append(out, ip)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out, nil
}

func (m *MockNetDriver) ListLocalIPs() ([]netip.Addr, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := make(map[netip.Addr]struct{}, len(m.ips)+len(m.localIPs))
	var out []netip.Addr
	for _, ip := range m.localIPs {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	for ip := range m.ips {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out, nil
}

func (m *MockNetDriver) SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error {
	m.mu.Lock()
	m.delSubs = append(m.delSubs, ch)
	m.mu.Unlock()
	return nil
}

func (m *MockNetDriver) UsesFreebind() bool { return false }
func (m *MockNetDriver) Close() error       { return nil }
