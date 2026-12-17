package netmgr

import (
	"context"
	"net/netip"
	"sync"
)

// SwappableDriver is a concurrency-safe NetDriver wrapper that supports atomic hot-upgrading
// (e.g., from IPv4OnlyDriver at boot to LinuxNetlinkDriver once a routable IPv6 /64 arrives)
// while keeping Reconciler and Service references live with zero restarts or data races.
type SwappableDriver struct {
	mu     sync.RWMutex
	inner  NetDriver
	swapCh chan struct{}
}

// NewSwappableDriver wraps an initial NetDriver.
func NewSwappableDriver(initial NetDriver) *SwappableDriver {
	return &SwappableDriver{
		inner:  initial,
		swapCh: make(chan struct{}),
	}
}

// Inner returns the current underlying NetDriver.
func (s *SwappableDriver) Inner() NetDriver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner
}

// Swap atomically replaces the underlying NetDriver, wakes any SubscribeAddrDeletes loop so it
// re-subscribes on the new driver, and returns the previous driver for cleanup.
func (s *SwappableDriver) Swap(next NetDriver) NetDriver {
	s.mu.Lock()
	old := s.inner
	s.inner = next
	oldCh := s.swapCh
	s.swapCh = make(chan struct{})
	s.mu.Unlock()
	close(oldCh)
	return old
}

func (s *SwappableDriver) Mode() string                      { return s.Inner().Mode() }
func (s *SwappableDriver) Info() NetInfo                     { return s.Inner().Info() }
func (s *SwappableDriver) Setup(ctx context.Context) error   { return s.Inner().Setup(ctx) }
func (s *SwappableDriver) RefreshInfo() (NetInfo, bool, error) { return s.Inner().RefreshInfo() }
func (s *SwappableDriver) AddIP(ip netip.Addr) error         { return s.Inner().AddIP(ip) }
func (s *SwappableDriver) DelIP(ip netip.Addr) error         { return s.Inner().DelIP(ip) }
func (s *SwappableDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	return s.Inner().ListGlobalIPv6()
}
func (s *SwappableDriver) ListLocalIPs() ([]netip.Addr, error) {
	return s.Inner().ListLocalIPs()
}
func (s *SwappableDriver) UsesFreebind() bool { return s.Inner().UsesFreebind() }
func (s *SwappableDriver) Close() error       { return s.Inner().Close() }

// AddIPBatch forwards batch IP additions to the underlying driver.
func (s *SwappableDriver) AddIPBatch(ctx context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	return AddIPs(ctx, s.Inner(), ips)
}

// DelIPBatch forwards batch IP deletions to the underlying driver.
func (s *SwappableDriver) DelIPBatch(ctx context.Context, ips []netip.Addr) error {
	return DelIPs(ctx, s.Inner(), ips)
}

// SubscribeAddrDeletes forwards RTM_DELADDR notifications and automatically re-subscribes
// whenever Swap() upgrades the underlying driver (e.g. IPv4OnlyDriver -> LinuxNetlinkDriver).
func (s *SwappableDriver) SubscribeAddrDeletes(ctx context.Context, ch chan<- netip.Addr) error {
	for {
		s.mu.RLock()
		cur := s.inner
		swCh := s.swapCh
		s.mu.RUnlock()

		subCtx, subCancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-swCh:
				subCancel()
			case <-subCtx.Done():
			}
		}()
		err := cur.SubscribeAddrDeletes(subCtx, ch)
		subCancel()

		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-swCh:
			// Driver was swapped (e.g. hot-upgraded to LinuxNetlinkDriver); re-subscribe on the new driver.
			continue
		default:
			return err
		}
	}
}
