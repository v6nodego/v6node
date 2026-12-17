package netmgr

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"v6node/internal/model"
)

// ManagedAddrStore is the write-ahead SQLite persistence interface for managed IPv6 addresses.
type ManagedAddrStore interface {
	ListManagedAddrs(ctx context.Context) ([]model.ManagedAddr, error)
	UpsertManagedAddr(ctx context.Context, addr model.ManagedAddr) error
	DeleteManagedAddr(ctx context.Context, ip string) error
}

// BatchManagedAddrStore is an optional batch extension of ManagedAddrStore that commits
// N managed_addrs rows in a single SQLite transaction instead of N individual fsyncs.
type BatchManagedAddrStore interface {
	UpsertManagedAddrsBatch(ctx context.Context, addrs []model.ManagedAddr) error
	DeleteManagedAddrsBatch(ctx context.Context, ips []string) error
}

// ManagedAddrAcquire pairs a port with an IPv6 address for batch acquire/draining operations.
type ManagedAddrAcquire struct {
	Port int
	IP   netip.Addr
}

// Reconciler enforces desired-state Linux IPv6 address management (C2, F4, M4).
// Write-ahead invariant:
//   - AcquireIP: DB INSERT (pending) -> netlink AddIP -> DB UPDATE (active)
//   - ReleaseIP: netlink DelIP -> DB DELETE
// Never deletes any IP not present in managed_addrs or equal to ipv6_base.
type Reconciler struct {
	driver   NetDriver
	store    ManagedAddrStore
	logger   *slog.Logger
	interval time.Duration
	nowFunc  func() time.Time
	mu       sync.Mutex
}

// NewReconciler creates a desired-state reconciler with default 30s period.
func NewReconciler(driver NetDriver, store ManagedAddrStore, logger *slog.Logger) *Reconciler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Reconciler{
		driver:   driver,
		store:    store,
		logger:   logger,
		interval: 30 * time.Second,
		nowFunc:  time.Now,
	}
}

// SetInterval overrides the periodic reconcile interval (useful in tests).
func (r *Reconciler) SetInterval(d time.Duration) {
	r.interval = d
}

// SetNowFunc overrides time.Now (useful in unit tests).
func (r *Reconciler) SetNowFunc(fn func() time.Time) {
	r.nowFunc = fn
}

// AcquireIP persists write-ahead intent BEFORE touching netlink, then marks active.
func (r *Reconciler) AcquireIP(ctx context.Context, port int, ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.Is6() {
		return fmt.Errorf("AcquireIP requires IPv6, got %s", ip)
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.nowFunc().UTC()
	// Step 1: Write-ahead intent in SQLite BEFORE netlink
	if err := r.store.UpsertManagedAddr(ctx, model.ManagedAddr{
		IP:        ip.String(),
		Port:      port,
		State:     model.AddrStatePending,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		return fmt.Errorf("write-ahead pending managed_addr %s: %w", ip, err)
	}

	// Step 2: Apply to Linux netlink
	if err := r.driver.AddIP(ip); err != nil {
		return fmt.Errorf("driver AddIP %s: %w", ip, err)
	}

	// Step 3: Mark active
	if err := r.store.UpsertManagedAddr(ctx, model.ManagedAddr{
		IP:        ip.String(),
		Port:      port,
		State:     model.AddrStateActive,
		CreatedAt: now,
		UpdatedAt: r.nowFunc().UTC(),
	}); err != nil {
		return fmt.Errorf("mark managed_addr active %s: %w", ip, err)
	}
	return nil
}

// MarkDraining transitions an IP to draining state with a grace deadline.
func (r *Reconciler) MarkDraining(ctx context.Context, port int, ip netip.Addr, deleteAt time.Time) error {
	ip = ip.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()
	dt := deleteAt.UTC()
	now := r.nowFunc().UTC()
	return r.store.UpsertManagedAddr(ctx, model.ManagedAddr{
		IP:        ip.String(),
		Port:      port,
		State:     model.AddrStateDraining,
		DeleteAt:  &dt,
		CreatedAt: now,
		UpdatedAt: now,
	})
}

// ReleaseIP removes the IP from Linux netlink FIRST, then deletes the SQLite intent row (F4).
func (r *Reconciler) ReleaseIP(ctx context.Context, ip netip.Addr) error {
	ip = ip.Unmap()
	r.mu.Lock()
	defer r.mu.Unlock()

	info := r.driver.Info()
	if info.IPv6Base.IsValid() && ip == info.IPv6Base {
		// Never remove ipv6_base from OS interface; only drop tracking row if present.
		return r.store.DeleteManagedAddr(ctx, ip.String())
	}

	// Step 1: Remove from Linux netlink FIRST
	if err := r.driver.DelIP(ip); err != nil {
		return fmt.Errorf("driver DelIP %s: %w", ip, err)
	}
	// Step 2: Delete SQLite tracking row AFTER netlink confirms removal
	if err := r.store.DeleteManagedAddr(ctx, ip.String()); err != nil {
		return fmt.Errorf("delete managed_addr %s: %w", ip, err)
	}
	return nil
}

func (r *Reconciler) upsertBatch(ctx context.Context, addrs []model.ManagedAddr) error {
	if len(addrs) == 0 {
		return nil
	}
	if bs, ok := r.store.(BatchManagedAddrStore); ok {
		return bs.UpsertManagedAddrsBatch(ctx, addrs)
	}
	for _, a := range addrs {
		if err := r.store.UpsertManagedAddr(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reconciler) deleteBatch(ctx context.Context, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	if bs, ok := r.store.(BatchManagedAddrStore); ok {
		return bs.DeleteManagedAddrsBatch(ctx, ips)
	}
	for _, ip := range ips {
		if err := r.store.DeleteManagedAddr(ctx, ip); err != nil {
			return err
		}
	}
	return nil
}

// AcquireIPBatch persists write-ahead pending intents in 1 SQLite TX, applies all IPv6 addresses
// via pipelined AddIPs (outside r.mu so Reconciler/Tray never stall), then marks all active in 1 TX.
func (r *Reconciler) AcquireIPBatch(ctx context.Context, entries []ManagedAddrAcquire) error {
	if len(entries) == 0 {
		return nil
	}
	now := r.nowFunc().UTC()
	pendingRows := make([]model.ManagedAddr, 0, len(entries))
	ips := make([]netip.Addr, 0, len(entries))
	ipStrs := make([]string, 0, len(entries))
	for _, e := range entries {
		ip := e.IP.Unmap()
		if !ip.Is6() {
			return fmt.Errorf("AcquireIPBatch requires IPv6, got %s", ip)
		}
		ips = append(ips, ip)
		ipStrs = append(ipStrs, ip.String())
		pendingRows = append(pendingRows, model.ManagedAddr{
			IP:        ip.String(),
			Port:      e.Port,
			State:     model.AddrStatePending,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}

	// Step 1: Write-ahead batch pending in SQLite
	if err := r.upsertBatch(ctx, pendingRows); err != nil {
		return fmt.Errorf("write-ahead batch pending managed_addrs: %w", err)
	}

	// Step 2: Apply to OS driver via chunked pipelined batch (outside r.mu!)
	added, addErr := AddIPs(ctx, r.driver, ips)
	if addErr != nil {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer rbCancel()
		if len(added) > 0 {
			_ = DelIPs(rbCtx, r.driver, added)
		}
		_ = r.deleteBatch(rbCtx, ipStrs)
		return fmt.Errorf("driver AddIPBatch: %w", addErr)
	}

	// Step 3: Mark batch active in SQLite
	activeNow := r.nowFunc().UTC()
	activeRows := make([]model.ManagedAddr, len(pendingRows))
	for i, p := range pendingRows {
		p.State = model.AddrStateActive
		p.UpdatedAt = activeNow
		activeRows[i] = p
	}
	if err := r.upsertBatch(ctx, activeRows); err != nil {
		return fmt.Errorf("mark batch managed_addrs active: %w", err)
	}
	return nil
}

// MarkDrainingBatch transitions multiple IPv6 addresses to draining state in a single SQLite TX.
func (r *Reconciler) MarkDrainingBatch(ctx context.Context, entries []ManagedAddrAcquire, deleteAt time.Time) error {
	if len(entries) == 0 {
		return nil
	}
	dt := deleteAt.UTC()
	now := r.nowFunc().UTC()
	rows := make([]model.ManagedAddr, 0, len(entries))
	for _, e := range entries {
		ip := e.IP.Unmap()
		if !ip.Is6() {
			continue
		}
		rows = append(rows, model.ManagedAddr{
			IP:        ip.String(),
			Port:      e.Port,
			State:     model.AddrStateDraining,
			DeleteAt:  &dt,
			CreatedAt: now,
			UpdatedAt: now,
		})
	}
	return r.upsertBatch(ctx, rows)
}

// ReleaseIPBatch removes multiple IPv6 addresses from the OS FIRST (never removing ipv6_base),
// then deletes their managed_addrs tracking rows in a single SQLite TX.
func (r *Reconciler) ReleaseIPBatch(ctx context.Context, ips []netip.Addr) error {
	if len(ips) == 0 {
		return nil
	}
	base := r.driver.Info().IPv6Base
	toDel := make([]netip.Addr, 0, len(ips))
	toDropRows := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if !ip.Is6() {
			continue
		}
		toDropRows = append(toDropRows, ip.String())
		if !base.IsValid() || ip != base {
			toDel = append(toDel, ip)
		}
	}
	if len(toDel) > 0 {
		if err := DelIPs(ctx, r.driver, toDel); err != nil {
			return fmt.Errorf("driver DelIPBatch: %w", err)
		}
	}
	if err := r.deleteBatch(ctx, toDropRows); err != nil {
		return fmt.Errorf("delete batch managed_addrs: %w", err)
	}
	return nil
}

// ReconcileOnce converges kernel state with managed_addrs:
//   - Snapshots currently present OS IPv6s ONCE via ListGlobalIPv6() so healthy active IPs incur ZERO syscalls!
//   - desired missing = (active U {draining | now < delete_at}) \ presentSet -> AddIPs batch
//   - expired = {draining | now >= delete_at} U stale pending (>120s) -> DelIPs batch then DeleteManagedAddrsBatch
// Never touches IPs outside managed_addrs or ipv6_base.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.driver.Mode() == model.DriverIPv4Only {
		return nil
	}

	addrs, err := r.store.ListManagedAddrs(ctx)
	if err != nil {
		return fmt.Errorf("list managed_addrs: %w", err)
	}
	if len(addrs) == 0 {
		return nil
	}

	// Snapshot currently present global IPv6s once to avoid redundant AddIP syscalls on healthy NICs.
	var presentSet map[netip.Addr]struct{}
	if r.driver.Mode() != model.DriverRouted {
		if curIPs, lerr := r.driver.ListGlobalIPv6(); lerr == nil {
			presentSet = make(map[netip.Addr]struct{}, len(curIPs))
			for _, cip := range curIPs {
				presentSet[cip.Unmap()] = struct{}{}
			}
		}
	}

	now := r.nowFunc().UTC()
	base := r.driver.Info().IPv6Base
	var (
		firstErr       error
		invalidRows    []string
		missingActive  []netip.Addr
		expiredDelIPs  []netip.Addr
		expiredDelRows []string
	)

	for _, ma := range addrs {
		ip, err := netip.ParseAddr(ma.IP)
		if err != nil {
			r.logger.Warn("invalid IP in managed_addrs, removing", "ip", ma.IP)
			invalidRows = append(invalidRows, ma.IP)
			continue
		}
		ip = ip.Unmap()

		switch ma.State {
		case model.AddrStateActive:
			if base.IsValid() && ip == base {
				continue
			}
			if presentSet != nil {
				if _, exists := presentSet[ip]; exists {
					continue
				}
			}
			missingActive = append(missingActive, ip)

		case model.AddrStateDraining:
			expired := ma.DeleteAt == nil || !now.Before(*ma.DeleteAt)
			if expired {
				if !base.IsValid() || ip != base {
					expiredDelIPs = append(expiredDelIPs, ip)
				}
				expiredDelRows = append(expiredDelRows, ma.IP)
			} else if !base.IsValid() || ip != base {
				if presentSet != nil {
					if _, exists := presentSet[ip]; exists {
						continue
					}
				}
				missingActive = append(missingActive, ip)
			}

		case model.AddrStatePending:
			// A pending row left over from an earlier crash (>30s old) is cleaned up safely.
			if now.Sub(ma.UpdatedAt) >= 30*time.Second {
				if !base.IsValid() || ip != base {
					expiredDelIPs = append(expiredDelIPs, ip)
				}
				expiredDelRows = append(expiredDelRows, ma.IP)
			}
		}
	}

	if len(invalidRows) > 0 {
		_ = r.deleteBatch(ctx, invalidRows)
	}
	if len(missingActive) > 0 {
		if _, err := AddIPs(ctx, r.driver, missingActive); err != nil {
			r.logger.Error("reconcile AddIPBatch failed", "count", len(missingActive), "err", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if len(expiredDelIPs) > 0 {
		if err := DelIPs(ctx, r.driver, expiredDelIPs); err != nil {
			r.logger.Error("reconcile DelIPBatch failed", "count", len(expiredDelIPs), "err", err)
			if firstErr == nil {
				firstErr = err
			}
		} else if len(expiredDelRows) > 0 {
			if derr := r.deleteBatch(ctx, expiredDelRows); derr != nil && firstErr == nil {
				firstErr = derr
			}
		}
	} else if len(expiredDelRows) > 0 {
		if derr := r.deleteBatch(ctx, expiredDelRows); derr != nil && firstErr == nil {
			firstErr = derr
		}
	}
	return firstErr
}

// Run starts the background reconciliation loop (periodic + RTM_DELADDR events).
func (r *Reconciler) Run(ctx context.Context) {
	delCh := make(chan netip.Addr, 128)
	if err := r.driver.SubscribeAddrDeletes(ctx, delCh); err != nil {
		r.logger.Warn("failed to subscribe to netlink addr deletes; relying on periodic reconcile", "err", err)
	}

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = r.ReconcileOnce(ctx)
		case deletedIP := <-delCh:
			r.handleAddrDeleted(ctx, deletedIP)
		}
	}
}

func (r *Reconciler) handleAddrDeleted(ctx context.Context, ip netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.driver.Mode() == model.DriverIPv4Only {
		return
	}

	addrs, err := r.store.ListManagedAddrs(ctx)
	if err != nil {
		return
	}
	now := r.nowFunc().UTC()
	target := ip.Unmap().String()
	for _, ma := range addrs {
		if ma.IP != target {
			continue
		}
		shouldExist := ma.State == model.AddrStateActive ||
			(ma.State == model.AddrStateDraining && ma.DeleteAt != nil && now.Before(*ma.DeleteAt))
		if shouldExist {
			r.logger.Info("RTM_DELADDR detected for managed IP; re-applying", "ip", target, "port", ma.Port)
			if err := r.driver.AddIP(ip); err != nil {
				r.logger.Error("re-apply after RTM_DELADDR failed", "ip", target, "err", err)
			}
		}
		return
	}
}
