//go:build windows

package netmgr

import (
	"context"
	"net/netip"
	"testing"
	"unsafe"
)

func TestWindowsMIBRowLayoutAndIPv4OnlyDriver(t *testing.T) {
	// Verify exact Windows ABI struct sizes & offsets so iphlpapi.dll calls never corrupt memory!
	if got := unsafe.Sizeof(sockaddrInet{}); got != 28 {
		t.Fatalf("expected sizeof(sockaddrInet)==28, got %d", got)
	}
	if got := unsafe.Sizeof(mibUnicastIPAddressRow{}); got != 80 {
		t.Fatalf("expected sizeof(mibUnicastIPAddressRow)==80, got %d", got)
	}
	if got := unsafe.Offsetof(mibUnicastIPAddressTable{}.Table); got != 8 {
		t.Fatalf("expected offsetof(mibUnicastIPAddressTable.Table)==8, got %d", got)
	}

	// Verify live GetUnicastIpAddressTable + FreeMibTable works cleanly on this Windows host
	var tbl *mibUnicastIPAddressTable
	r1, _, _ := procGetUnicastIpAddressTable.Call(uintptr(winAFInet6), uintptr(unsafe.Pointer(&tbl)))
	if r1 != winErrSuccess || tbl == nil {
		t.Fatalf("GetUnicastIpAddressTable(AF_INET6) failed: code=%d tbl=%v", r1, tbl)
	}
	if tbl.NumEntries > 0 {
		rows := unsafe.Slice(&tbl.Table[0], int(tbl.NumEntries))
		foundValidAF := false
		for _, r := range rows {
			if r.Address.Family == winAFInet6 && r.InterfaceLuid != 0 {
				foundValidAF = true
				break
			}
		}
		if !foundValidAF {
			t.Fatalf("expected at least one valid AF_INET6 row with non-zero InterfaceLuid in GetUnicastIpAddressTable (NumEntries=%d)", tbl.NumEntries)
		}
	}
	_, _, _ = procFreeMibTable.Call(uintptr(unsafe.Pointer(tbl)))

	// Verify InitializeUnicastIpAddressEntry runs cleanly on real Windows iphlpapi.dll
	var row mibUnicastIPAddressRow
	_, _, _ = procInitializeUnicastIpAddress.Call(uintptr(unsafe.Pointer(&row)))
	if row.ValidLifetime != 0xFFFFFFFF {
		t.Fatalf("expected InitializeUnicastIpAddressEntry to set ValidLifetime=0xFFFFFFFF, got 0x%x", row.ValidLifetime)
	}

	// Verify IPv4OnlyDriver works cleanly without Admin privileges
	drv := NewIPv4OnlyDriver("", "test reason")
	if err := drv.Setup(context.Background()); err != nil {
		t.Fatalf("IPv4OnlyDriver.Setup: %v", err)
	}
	if drv.Mode() != "ipv4-only" {
		t.Fatalf("unexpected mode: %s", drv.Mode())
	}
	caps := ProbeIPv6Multi(context.Background(), drv, false, "need admin", "")
	if !caps.IPv4Ready || caps.IPv6MultiReady || caps.IPv6MultiReason != "need admin" {
		t.Fatalf("unexpected caps: %+v", caps)
	}

	// Verify Mock mode reports IPv6MultiReady=true
	mockDrv, canManage, _, err := NewExitNetDriver(context.Background(), "mock", "", "2001:db8:200::/64")
	if err != nil || !canManage {
		t.Fatalf("NewExitNetDriver mock failed: canManage=%v err=%v", canManage, err)
	}
	mockCaps := ProbeIPv6Multi(context.Background(), mockDrv, canManage, "", "")
	if !mockCaps.IPv6MultiReady || mockCaps.IPv6Subnet != "2001:db8:200::/64" {
		t.Fatalf("expected mock IPv6MultiReady=true, got %+v", mockCaps)
	}
}

func TestSelectBestWindowsIPv6CandidateDynamicISP(t *testing.T) {
	// Scenario 1: 50 old managed proxy IPs (SkipAsSource=1, Manual, PreferredLifetime=0, old prefix 2001:db8:1111::/64)
	// plus a brand-new RouterAdvertisement prefix 2402:800:2222::10/64 (lexicographically HIGHER than 2001:...!)
	// Must ignore all managed proxy IPs and pick the new ISP RouterAdvertisement prefix!
	cands := []winIPv6Candidate{
		{
			ip:           netip.MustParseAddr("fe80::1"),
			ones:         64,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginRouterAdvertisement,
			prefLft:      3600,
			createdTS:    9000,
		},
		{
			ip:           netip.MustParseAddr("fd00:1234::1"), // private ULA
			ones:         64,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginRouterAdvertisement,
			prefLft:      7200,
			createdTS:    9500,
		},
		{
			ip:           netip.MustParseAddr("2001:db8:1111::aaaa"), // old managed proxy IP (SkipAsSource=1)
			ones:         64,
			skipAsSource: true,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginManual,
			prefLft:      0,
			validLft:     0xFFFFFFFF,
			createdTS:    5000,
		},
		{
			ip:           netip.MustParseAddr("2001:db8:1111::1"), // old ISP RA (router rebooted without deprecating it!)
			ones:         64,
			skipAsSource: false,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginRouterAdvertisement,
			prefLft:      1800,
			validLft:     3600,
			createdTS:    1000,
		},
		{
			ip:           netip.MustParseAddr("2402:800:2222::10"), // NEW ISP RA after router power outage!
			ones:         64,
			skipAsSource: false,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginRouterAdvertisement,
			prefLft:      3600,
			validLft:     7200,
			createdTS:    2000,
		},
	}

	best, ok := selectBestWindowsIPv6Candidate(cands)
	if !ok {
		t.Fatalf("expected valid IPv6 candidate")
	}
	if best.ip.String() != "2402:800:2222::10" {
		t.Fatalf("expected newest ISP RA prefix 2402:800:2222::10, got %s", best.ip)
	}

	// Scenario 2: If only our own managed proxy IPs remain (SkipAsSource=1 or Manual+PrefLft=0), return false!
	onlyManaged := []winIPv6Candidate{
		{
			ip:           netip.MustParseAddr("2001:db8:dead::2"),
			ones:         64,
			skipAsSource: true,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginManual,
			prefLft:      0,
		},
		{
			ip:           netip.MustParseAddr("2001:db8:dead::3"),
			ones:         64,
			skipAsSource: false,
			dadState:     winDadStatePreferred,
			prefixOrigin: winPrefixOriginManual,
			prefLft:      0,
		},
	}
	if _, ok := selectBestWindowsIPv6Candidate(onlyManaged); ok {
		t.Fatalf("expected managed proxy IPs to be excluded from base subnet detection")
	}
}
