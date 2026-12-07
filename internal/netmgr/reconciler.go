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

// ReconcileOnce converges kernel state with managed_addrs:
//   - desired = active U {draining | now < delete_at} -> ensure present via AddIP (AddrReplace)
//   - expired = {draining | now >= delete_at} U stale pending -> DelIP then DeleteManagedAddr
// Never touches IPs outside managed_addrs or ipv6_base.
func (r *Reconciler) ReconcileOnce(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	addrs, err := r.store.ListManagedAddrs(ctx)
	if err != nil {
		return fmt.Errorf("list managed_addrs: %w", err)
	}

	now := r.nowFunc().UTC()
	base := r.driver.Info().IPv6Base
	var firstErr error

	for _, ma := range addrs {
		ip, err := netip.ParseAddr(ma.IP)
		if err != nil {
			r.logger.Warn("invalid IP in managed_addrs, removing", "ip", ma.IP)
			_ = r.store.DeleteManagedAddr(ctx, ma.IP)
			continue
		}
		ip = ip.Unmap()

		switch ma.State {
		case model.AddrStateActive:
			if base.IsValid() && ip == base {
				continue
			}
			if err := r.driver.AddIP(ip); err != nil {
				r.logger.Error("reconcile AddIP failed", "ip", ip, "err", err)
				if firstErr == nil {
					firstErr = err
				}
			}

		case model.AddrStateDraining:
			expired := ma.DeleteAt == nil || !now.Before(*ma.DeleteAt)
			if expired {
				if !base.IsValid() || ip != base {
					if err := r.driver.DelIP(ip); err != nil {
						r.logger.Error("reconcile DelIP failed", "ip", ip, "err", err)
						if firstErr == nil {
							firstErr = err
						}
						continue
					}
				}
				if err := r.store.DeleteManagedAddr(ctx, ma.IP); err != nil && firstErr == nil {
					firstErr = err
				}
			} else if !base.IsValid() || ip != base {
				if err := r.driver.AddIP(ip); err != nil && firstErr == nil {
					firstErr = err
				}
			}

		case model.AddrStatePending:
			// A pending row left over from an earlier crash (>30s old) is cleaned up safely.
			if now.Sub(ma.UpdatedAt) >= 30*time.Second {
				if !base.IsValid() || ip != base {
					if err := r.driver.DelIP(ip); err != nil {
						r.logger.Error("reconcile cleanup pending DelIP failed", "ip", ip, "err", err)
						if firstErr == nil {
							firstErr = err
						}
						continue
					}
				}
				if err := r.store.DeleteManagedAddr(ctx, ma.IP); err != nil && firstErr == nil {
					firstErr = err
				}
			}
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
