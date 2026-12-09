package netmgr

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"v6node/internal/model"
)

type memManagedStore struct {
	mu    sync.Mutex
	addrs map[string]model.ManagedAddr
}

func newMemManagedStore() *memManagedStore {
	return &memManagedStore{addrs: make(map[string]model.ManagedAddr)}
}

func (s *memManagedStore) ListManagedAddrs(ctx context.Context) ([]model.ManagedAddr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ManagedAddr, 0, len(s.addrs))
	for _, v := range s.addrs {
		out = append(out, v)
	}
	return out, nil
}

func (s *memManagedStore) UpsertManagedAddr(ctx context.Context, addr model.ManagedAddr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addrs[addr.IP] = addr
	return nil
}

func (s *memManagedStore) DeleteManagedAddr(ctx context.Context, ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.addrs, ip)
	return nil
}

func TestValidatePrefixAndRoutedSafety(t *testing.T) {
	// Reject /124 - /128
	for _, s := range []string{"2001:db8::/124", "2001:db8::/128", "10.0.0.0/24"} {
		pfx := netip.MustParsePrefix(s)
		if err := ValidatePrefix(pfx); err == nil {
			t.Fatalf("expected error for prefix %s", s)
		}
	}
	// Accept /48, /56, /64
	for _, s := range []string{"2001:db8:abcd::/48", "2001:db8:abcd:100::/56", "2001:db8:1::/64"} {
		pfx := netip.MustParsePrefix(s)
		if err := ValidatePrefix(pfx); err != nil {
			t.Fatalf("unexpected error for prefix %s: %v", s, err)
		}
	}

	// F3: Reject routed if gateway is inside prefix
	pfx := netip.MustParsePrefix("2001:db8:1::/64")
	gwInside := netip.MustParseAddr("2001:db8:1::1")
	if err := ValidateRoutedSafe(pfx, gwInside); err == nil {
		t.Fatal("expected ValidateRoutedSafe to reject gateway inside prefix")
	}
	// Allow routed if gateway is link-local or outside prefix
	gwLinkLocal := netip.MustParseAddr("fe80::1")
	if err := ValidateRoutedSafe(pfx, gwLinkLocal); err != nil {
		t.Fatalf("expected link-local gateway to be allowed: %v", err)
	}
}

func TestIPv6GenerationExclusions(t *testing.T) {
	prefixes := []string{"2001:db8:1::/64", "2001:db8:ab00::/56", "2001:db8:48::/48"}
	for _, ps := range prefixes {
		pfx := netip.MustParsePrefix(ps)
		exclude := map[netip.Addr]struct{}{
			netip.MustParseAddr("2001:db8:1::1"): {},
		}
		seen := make(map[netip.Addr]struct{})
		for i := 0; i < 200; i++ {
			ip, err := GenerateRandom(pfx, exclude)
			if err != nil {
				t.Fatalf("GenerateRandom(%s) failed: %v", ps, err)
			}
			if !pfx.Contains(ip) {
				t.Fatalf("generated IP %s outside %s", ip, ps)
			}
			if IsReservedIID(ip) {
				t.Fatalf("generated reserved IID: %s", ip)
			}
			if _, dup := seen[ip]; dup {
				t.Fatalf("duplicate random IP: %s", ip)
			}
			seen[ip] = struct{}{}
			exclude[ip] = struct{}{}
		}
	}

	// Verify reserved IID detection
	if !IsReservedIID(netip.MustParseAddr("2001:db8:1::")) {
		t.Fatal("expected subnet-router anycast (::0) to be reserved")
	}
	if !IsReservedIID(netip.MustParseAddr("2001:db8:1:0:fdff:ffff:ffff:ffff")) {
		t.Fatal("expected RFC 5453 reserved IID to be rejected")
	}

	// Sequential skips excluded addresses
	pfx := netip.MustParsePrefix("2001:db8:2::/64")
	excl := map[netip.Addr]struct{}{
		netip.MustParseAddr("2001:db8:2::1"): {},
		netip.MustParseAddr("2001:db8:2::2"): {},
	}
	ip, next, err := GenerateSequential(pfx, 1, excl)
	if err != nil {
		t.Fatalf("GenerateSequential: %v", err)
	}
	if ip != netip.MustParseAddr("2001:db8:2::3") || next != 4 {
		t.Fatalf("got %s (next=%d), want 2001:db8:2::3 (next=4)", ip, next)
	}
}

func TestSysctlMergeReservedPorts(t *testing.T) {
	if err := ValidatePortRange(60000, 6000); err == nil {
		t.Fatal("expected error for port range exceeding 65535")
	}
	if err := ValidatePortRange(80, 10); err == nil {
		t.Fatal("expected error for port_start < 1024")
	}

	merged, err := MergeReservedPorts("8080, 59990-60010, 62000", 60000, 1000)
	if err != nil {
		t.Fatalf("MergeReservedPorts: %v", err)
	}
	want := "8080,59990-60999,62000"
	if merged != want {
		t.Fatalf("got %q, want %q", merged, want)
	}

	dir := t.TempDir()
	confPath := filepath.Join(dir, "90-v6node.conf")
	procPath := filepath.Join(dir, "proc_reserved")
	_ = os.WriteFile(procPath, []byte("50000-50010\n"), 0o644)

	res, err := WriteSysctlReservedPorts(confPath, procPath, 60000, 100)
	if err != nil {
		t.Fatalf("WriteSysctlReservedPorts: %v", err)
	}
	if res != "50000-50010,60000-60099" {
		t.Fatalf("unexpected merged value: %q", res)
	}
	b, _ := os.ReadFile(confPath)
	if !strings.Contains(string(b), "net.ipv4.ip_local_reserved_ports = 50000-50010,60000-60099") {
		t.Fatalf("unexpected sysctl conf content: %s", string(b))
	}
}

func TestReconcilerWriteAheadCrashRecoveryAndRTMDelAddr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	drv, err := NewMockNetDriver("2001:db8:100::/64", "2001:db8:100::1", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	store := newMemManagedStore()
	rec := NewReconciler(drv, store, nil)

	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	rec.SetNowFunc(func() time.Time { return now })

	// 1. Acquire IP -> write-ahead pending -> AddIP -> active
	ip1 := netip.MustParseAddr("2001:db8:100::10")
	if err := rec.AcquireIP(ctx, 60001, ip1); err != nil {
		t.Fatalf("AcquireIP: %v", err)
	}
	if !drv.HasIP(ip1) {
		t.Fatal("expected ip1 in driver")
	}

	// 2. Simulate crash mid-AcquireIP (AddIP returns error AFTER write-ahead pending was written)
	ipCrash := netip.MustParseAddr("2001:db8:100::99")
	drv.SetAddHook(func(ip netip.Addr) error {
		if ip == ipCrash {
			return errors.New("simulated crash during netlink AddIP")
		}
		return nil
	})
	if err := rec.AcquireIP(ctx, 60002, ipCrash); err == nil {
		t.Fatal("expected AcquireIP error")
	}
	drv.SetAddHook(nil)
	// Confirm write-ahead row exists in pending state so crash recovery knows to clean it up
	if store.addrs[ipCrash.String()].State != model.AddrStatePending {
		t.Fatalf("expected pending write-ahead row, got %+v", store.addrs[ipCrash.String()])
	}

	// Advance clock 35s and reconcile -> stale pending cleaned up, active ip1 stays
	now = now.Add(35 * time.Second)
	if err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if _, exists := store.addrs[ipCrash.String()]; exists {
		t.Fatal("expected stale pending row to be cleaned up")
	}
	if !drv.HasIP(ip1) {
		t.Fatal("expected active ip1 to remain")
	}

	// 3. Simulate external RTM_DELADDR -> background reconciler re-adds ip1
	rec.SetInterval(1 * time.Hour)
	go rec.Run(ctx)
	time.Sleep(30 * time.Millisecond)

	drv.SimulateExternalDel(ip1)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if drv.HasIP(ip1) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !drv.HasIP(ip1) {
		t.Fatal("expected reconciler to restore ip1 after RTM_DELADDR")
	}

	// 4. MarkDraining -> remains before deadline, removed after deadline
	deleteAt := now.Add(10 * time.Second)
	if err := rec.MarkDraining(ctx, 60001, ip1, deleteAt); err != nil {
		t.Fatal(err)
	}
	now = now.Add(5 * time.Second)
	_ = rec.ReconcileOnce(ctx)
	if !drv.HasIP(ip1) {
		t.Fatal("draining IP should stay before delete_at")
	}
	now = now.Add(6 * time.Second)
	_ = rec.ReconcileOnce(ctx)
	if drv.HasIP(ip1) {
		t.Fatal("draining IP should be deleted after delete_at")
	}
	if _, exists := store.addrs[ip1.String()]; exists {
		t.Fatal("managed_addr row should be deleted after DelIP succeeds")
	}

	// 5. Foreign IP and ipv6_base are NEVER deleted by reconciler
	foreign := netip.MustParseAddr("2001:db8:100::7777")
	_ = drv.AddIP(foreign)
	_ = rec.ReconcileOnce(ctx)
	if !drv.HasIP(foreign) || !drv.HasIP(drv.Info().IPv6Base) {
		t.Fatal("reconciler must never touch foreign IPs or ipv6_base")
	}
}

func TestParse3ProxyConfig(t *testing.T) {
	cfg := `
# 3proxy configuration - Separated groups
maxconn 10000
nserver 8.8.8.8

# --- Group for user0 (IPv4) ---
auth strong
users user0:CL:pass:with:colon and space
allow user0
deny *
socks -4 -p60000 -i10.0.0.5 -e10.0.0.5
flush

# --- Group for user1 (base+0 shared_base) ---
auth strong
users user1:CL:simplepass123
allow user1
deny *
socks -64 -p60001 -i10.0.0.5 -e2001:db8:100::1
flush

# --- Group for user2 ---
auth strong
users user2:CL:p@ss:2
allow user2
deny *
socks -64 -p60002 -i10.0.0.5 -e2001:db8:100::2
flush

# --- HTTP proxy ---
auth strong
users httpu:CL:httppass
allow httpu
deny *
proxy -6 -p60003 -i10.0.0.5 -e2001:db8:100::3
flush
`
	base := netip.MustParseAddr("2001:db8:100::1")
	entries, err := Parse3ProxyConfig(strings.NewReader(cfg), base)
	if err != nil {
		t.Fatalf("Parse3ProxyConfig: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4", len(entries))
	}

	// Port 60000: IPv4, password with colons and spaces
	e0 := entries[0]
	if e0.Port != 60000 || e0.Username != "user0" || e0.Password != "pass:with:colon and space" || e0.EgressFamily != model.FamilyIPv4 {
		t.Fatalf("unexpected entry 0: %+v", e0)
	}
	// Port 60001: IPv6 base+0 -> SharedBase=true
	e1 := entries[1]
	if e1.Port != 60001 || e1.EgressIP != "2001:db8:100::1" || !e1.SharedBase || !e1.IPv4Fallback {
		t.Fatalf("unexpected entry 1: %+v", e1)
	}
	// Port 60002: IPv6 non-base
	e2 := entries[2]
	if e2.Port != 60002 || e2.EgressIP != "2001:db8:100::2" || e2.SharedBase || e2.Password != "p@ss:2" {
		t.Fatalf("unexpected entry 2: %+v", e2)
	}
	// Port 60003: HTTP -6 (ipv6_only -> IPv4Fallback=false)
	e3 := entries[3]
	if e3.Port != 60003 || e3.Protocol != model.ProtoHTTP || e3.IPv4Fallback {
		t.Fatalf("unexpected entry 3: %+v", e3)
	}
}

func FuzzParse3ProxyConfig(f *testing.F) {
	f.Add("auth strong\nusers u1:CL:p:1 2\nallow u1\nsocks -64 -p60001 -i10.0.0.1 -e2001:db8::2\nflush\n")
	f.Add("users a:CL:\"hello world\"\nproxy -4 -p8080 -e1.2.3.4\nflush\n")
	f.Fuzz(func(t *testing.T, data string) {
		_, _ = Parse3ProxyConfig(strings.NewReader(data), netip.MustParseAddr("2001:db8::1"))
	})
}

type countingBatchDriver struct {
	*MockNetDriver
	addCalls      int
	delCalls      int
	batchAddCalls int
	batchDelCalls int
	listCalls     int
}

func (d *countingBatchDriver) AddIP(ip netip.Addr) error {
	d.addCalls++
	return d.MockNetDriver.AddIP(ip)
}

func (d *countingBatchDriver) DelIP(ip netip.Addr) error {
	d.delCalls++
	return d.MockNetDriver.DelIP(ip)
}

func (d *countingBatchDriver) ListGlobalIPv6() ([]netip.Addr, error) {
	d.listCalls++
	return d.MockNetDriver.ListGlobalIPv6()
}

func (d *countingBatchDriver) AddIPBatch(_ context.Context, ips []netip.Addr) ([]netip.Addr, error) {
	d.batchAddCalls++
	added := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if err := d.MockNetDriver.AddIP(ip); err != nil {
			return added, err
		}
		added = append(added, ip)
	}
	return added, nil
}

func (d *countingBatchDriver) DelIPBatch(_ context.Context, ips []netip.Addr) error {
	d.batchDelCalls++
	for _, ip := range ips {
		if err := d.MockNetDriver.DelIP(ip); err != nil {
			return err
		}
	}
	return nil
}

func TestReconcilerBatchAndZeroSyscallReconcile(t *testing.T) {
	baseDrv, err := NewMockNetDriver("2001:db8:200::/64", "2001:db8:200::1", "10.0.0.2")
	if err != nil {
		t.Fatalf("NewMockNetDriver: %v", err)
	}
	drv := &countingBatchDriver{MockNetDriver: baseDrv}
	store := newMemManagedStore()
	rec := NewReconciler(drv, store, nil)
	now := time.Now().UTC()
	rec.SetNowFunc(func() time.Time { return now })
	ctx := context.Background()

	// 1. AcquireIPBatch with 40 IPs uses 1 batch call (0 individual AddIP calls)
	entries := make([]ManagedAddrAcquire, 0, 40)
	ips := make([]netip.Addr, 0, 40)
	for i := 0; i < 40; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:200::%x", 0x100+i))
		entries = append(entries, ManagedAddrAcquire{Port: 60000 + i, IP: ip})
		ips = append(ips, ip)
	}
	if err := rec.AcquireIPBatch(ctx, entries); err != nil {
		t.Fatalf("AcquireIPBatch: %v", err)
	}
	if drv.batchAddCalls != 1 || drv.addCalls != 0 {
		t.Fatalf("expected 1 AddIPBatch call and 0 AddIP calls, got batch=%d single=%d", drv.batchAddCalls, drv.addCalls)
	}
	for _, ip := range ips {
		if !drv.HasIP(ip) {
			t.Fatalf("expected %s to exist on NIC", ip)
		}
	}

	// 2. Smart ReconcileOnce when all 40 active IPs are healthy -> 1 ListGlobalIPv6, 0 AddIP/AddIPBatch syscalls!
	drv.batchAddCalls, drv.addCalls, drv.batchDelCalls, drv.delCalls, drv.listCalls = 0, 0, 0, 0, 0
	if err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce healthy: %v", err)
	}
	if drv.listCalls != 1 || drv.batchAddCalls != 0 || drv.addCalls != 0 || drv.batchDelCalls != 0 || drv.delCalls != 0 {
		t.Fatalf("expected 0 mutating syscalls on healthy reconcile, got list=%d addB=%d add=%d delB=%d del=%d",
			drv.listCalls, drv.batchAddCalls, drv.addCalls, drv.batchDelCalls, drv.delCalls)
	}

	// 3. Simulate kernel dropping 5 IPs -> ReconcileOnce restores all 5 in ONE batch AddIPBatch call!
	for i := 0; i < 5; i++ {
		_ = drv.MockNetDriver.DelIP(ips[i])
	}
	drv.batchAddCalls, drv.addCalls = 0, 0
	if err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce restore: %v", err)
	}
	if drv.batchAddCalls != 1 || drv.addCalls != 0 {
		t.Fatalf("expected 1 AddIPBatch call to restore 5 missing IPs, got batch=%d single=%d", drv.batchAddCalls, drv.addCalls)
	}
	for i := 0; i < 5; i++ {
		if !drv.HasIP(ips[i]) {
			t.Fatalf("expected %s to be restored", ips[i])
		}
	}

	// 4. MarkDrainingBatch -> ReconcileOnce deletes all expired draining IPs in ONE DelIPBatch call!
	if err := rec.MarkDrainingBatch(ctx, entries[:10], now.Add(5*time.Second)); err != nil {
		t.Fatalf("MarkDrainingBatch: %v", err)
	}
	now = now.Add(6 * time.Second)
	drv.batchDelCalls, drv.delCalls = 0, 0
	if err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce drain: %v", err)
	}
	if drv.batchDelCalls != 1 || drv.delCalls != 0 {
		t.Fatalf("expected 1 DelIPBatch call for 10 expired IPs, got batch=%d single=%d", drv.batchDelCalls, drv.delCalls)
	}
	for i := 0; i < 10; i++ {
		if drv.HasIP(ips[i]) {
			t.Fatalf("expected drained IP %s to be removed", ips[i])
		}
	}
}
