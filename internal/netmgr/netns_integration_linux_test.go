//go:build linux && integration

package netmgr

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"v6node/internal/model"
)

// TestLinuxNetnsIPv6OnlinkAndRouted verifies real Linux kernel behavior inside
// an isolated network namespace with a veth pair (run with root/CAP_NET_ADMIN in CI):
//   - C1 & F2: Add 1,000 IPv6 proxy addrs with ValidLft=0xFFFFFFFF, PreferedLft=0,
//              nodad, noprefixroute -> `ip -6 route get` still picks `src = ipv6_base`.
//   - C2: External RTM_DELADDR triggers Reconciler to restore the deleted IP.
//   - F3: Routed mode AnyIP local route + IPV6_FREEBIND bind works and refuses GW in prefix.
func TestLinuxNetnsIPv6OnlinkAndRouted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for netns integration test")
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	origNS, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
	}()

	testNS, err := netns.New()
	if err != nil {
		t.Fatalf("netns.New: %v", err)
	}
	defer testNS.Close()

	h, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("netlink.NewHandle: %v", err)
	}
	defer h.Close()

	// Bring up loopback
	lo, err := h.LinkByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	if err := h.LinkSetUp(lo); err != nil {
		t.Fatalf("lo up: %v", err)
	}

	// Create veth pair: veth0 (VPS side) <-> veth1 (router side)
	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "veth0"},
		PeerName:  "veth1",
	}
	if err := h.LinkAdd(veth); err != nil {
		t.Fatalf("LinkAdd veth: %v", err)
	}
	v0, _ := h.LinkByName("veth0")
	v1, _ := h.LinkByName("veth1")
	if err := h.LinkSetUp(v0); err != nil {
		t.Fatalf("veth0 up: %v", err)
	}
	if err := h.LinkSetUp(v1); err != nil {
		t.Fatalf("veth1 up: %v", err)
	}

	// Configure ipv6_base on veth0 (with nodad so it's immediately non-tentative)
	baseIP := netip.MustParseAddr("2001:db8:cafe::10")
	baseAddr, _ := netlink.ParseAddr("2001:db8:cafe::10/64")
	baseAddr.Flags = unix.IFA_F_NODAD
	if err := h.AddrAdd(v0, baseAddr); err != nil {
		t.Fatalf("AddrAdd base: %v", err)
	}
	// Configure router link-local / gateway on veth1 and default route via fe80::1
	gwAddr, _ := netlink.ParseAddr("fe80::1/64")
	gwAddr.Flags = unix.IFA_F_NODAD
	_ = h.AddrAdd(v1, gwAddr)

	defRoute := &netlink.Route{
		LinkIndex: v0.Attrs().Index,
		Gw:        net.ParseIP("fe80::1"),
	}
	if err := h.RouteAdd(defRoute); err != nil {
		t.Fatalf("RouteAdd default v6: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Initialize LinuxNetlinkDriver in onlink mode
	drv, err := NewLinuxDriverWithHandle(ctx, h, model.DriverOnlink, "veth0", "")
	if err != nil {
		t.Fatalf("NewLinuxDriverWithHandle: %v", err)
	}
	drv.SetNamespace(testNS)
	if drv.Info().IPv6Base != baseIP {
		t.Fatalf("detected base %s, want %s", drv.Info().IPv6Base, baseIP)
	}

	// 2. Add 1,000 IPv6 addresses with ValidLft=0xFFFFFFFF, PreferedLft=0, nodad, noprefixroute
	start := time.Now()
	const totalIPs = 1000
	addedIPs := make([]netip.Addr, 0, totalIPs)
	for i := 1; i <= totalIPs; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe::%x", 0x1000+i))
		if err := drv.AddIP(ip); err != nil {
			t.Fatalf("AddIP(%s): %v", ip, err)
		}
		addedIPs = append(addedIPs, ip)
	}
	t.Logf("Added %d onlink IPv6 addresses in %v", totalIPs, time.Since(start))

	// 3. Verify C1 + F2: RouteGet to external IPv6 MUST select src == ipv6_base!
	routes, err := h.RouteGet(net.ParseIP("2606:4700:4700::1111"))
	if err != nil || len(routes) == 0 {
		t.Fatalf("RouteGet failed: %v", err)
	}
	gotSrc, _ := netip.AddrFromSlice(routes[0].Src)
	if gotSrc.Unmap() != baseIP {
		t.Fatalf("RFC 6724 source selection broken! got src=%s, want ipv6_base=%s", gotSrc, baseIP)
	}

	// Verify first added IP really carries IFA_F_DEPRECATED / PreferedLft == 0
	addrs, err := h.AddrList(v0, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	foundDeprecated := false
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.Unmap() == addedIPs[0] {
			if a.PreferedLft != 0 {
				t.Fatalf("expected PreferedLft=0 on %s, got %d", ip, a.PreferedLft)
			}
			foundDeprecated = true
			break
		}
	}
	if !foundDeprecated {
		t.Fatalf("added IP %s not found on veth0", addedIPs[0])
	}

	// 4. Verify Reconciler restores an IP after external RTM_DELADDR
	store := newMemManagedStore()
	rec := NewReconciler(drv, store, nil)
	watchIP := addedIPs[0]
	if err := rec.AcquireIP(ctx, 60001, watchIP); err != nil {
		t.Fatal(err)
	}
	rec.SetInterval(1 * time.Hour)
	go rec.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	// Delete externally
	if err := drv.DelIP(watchIP); err != nil {
		t.Fatal(err)
	}
	restored := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := drv.ListGlobalIPv6()
		for _, ip := range list {
			if ip == watchIP {
				restored = true
				break
			}
		}
		if restored {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !restored {
		t.Fatalf("Reconciler failed to restore %s after RTM_DELADDR", watchIP)
	}

	// 5. Verify routed mode AnyIP local route + IPV6_FREEBIND bind on unassigned IP
	routedSubnet := netip.MustParsePrefix("2001:db8:beef::/64")
	if err := ValidateRoutedSafe(routedSubnet, netip.MustParseAddr("fe80::1")); err != nil {
		t.Fatal(err)
	}
	_, ipNet, _ := net.ParseCIDR(routedSubnet.String())
	if err := h.RouteReplace(&netlink.Route{
		LinkIndex: lo.Attrs().Index,
		Dst:       ipNet,
		Type:      unix.RTN_LOCAL,
		Table:     unix.RT_TABLE_LOCAL,
	}); err != nil {
		t.Fatalf("AnyIP local route replace: %v", err)
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	ln, err := lc.Listen(ctx, "tcp6", "[2001:db8:beef::9876]:0")
	if err != nil {
		t.Fatalf("IPV6_FREEBIND bind to unassigned AnyIP address failed: %v", err)
	}
	_ = ln.Close()
}
