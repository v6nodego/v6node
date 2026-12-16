package netmgr

import (
	"errors"
	"net/netip"
	"testing"
)

func TestSelectBestLinuxIPv6CandidateRealProxyaLXC(t *testing.T) {
	// Reproduces exact real-world Proxmox LXC / dynamic ISP router NIC state:
	// - Live router-advertised prefix: 2405:4803:c747:ce0::/64 (proto ra) with dynamic mngtmpaddr valid_lft 9651sec
	// - Stale/orphan permanent (`valid_lft forever preferred_lft forever`) addresses from previous dead prefixes
	//   (2405:4803:c60f:ad80::/64 and 2405:4803:c75c:1d70::/64) — note c60f is lexicographically SMALLER than c747!
	// - Managed proxy addresses (both /128 and /64 nodad deprecated noprefixroute valid_lft forever preferred_lft 0)
	raPrefixes := []netip.Prefix{
		netip.MustParsePrefix("2405:4803:c747:ce0::/64"),
	}
	cands := []linuxIPv6Candidate{
		{
			addr:            netip.MustParseAddr("2405:4803:c60f:ad80:57ab:2c4b:67bc:e3f1"),
			prefixLen:       128,
			preferedLft:     0,
			validLft:        0x7fffffff,
			isDeprecated:    true,
			isNoPrefixRoute: true,
			isManagedProxy:  true,
		},
		{
			addr:            netip.MustParseAddr("2405:4803:c747:ce0:9931:2e2a:143:a4e3"),
			prefixLen:       64,
			preferedLft:     0,
			validLft:        0x7fffffff,
			isDeprecated:    true,
			isNoPrefixRoute: true,
			isManagedProxy:  true,
		},
		{
			addr:        netip.MustParseAddr("2405:4803:c60f:ad80:446:b6ec:cec4:2ee8"),
			prefixLen:   64,
			preferedLft: 0x7fffffff, // forever
			validLft:    0x7fffffff, // forever
			isDynamic:   false,
		},
		{
			addr:        netip.MustParseAddr("2405:4803:c75c:1d70:a7:2026:71d3:4acf"),
			prefixLen:   64,
			preferedLft: 0x7fffffff, // forever
			validLft:    0x7fffffff, // forever
			isDynamic:   false,
		},
		{
			addr:            netip.MustParseAddr("2405:4803:c747:ce0:be24:11ff:fef1:28c9"),
			prefixLen:       64,
			preferedLft:     9651,
			validLft:        9651,
			isDynamic:       true,
			isNoPrefixRoute: true,
		},
	}

	best, ok := selectBestLinuxIPv6Candidate(cands, raPrefixes)
	if !ok {
		t.Fatalf("expected valid Linux IPv6 selection")
	}
	if best.subnet.String() != "2405:4803:c747:ce0::/64" {
		t.Fatalf("expected live proto-ra subnet 2405:4803:c747:ce0::/64, got %s (addr=%s)", best.subnet, best.addr)
	}
	if best.addr.String() != "2405:4803:c747:ce0:be24:11ff:fef1:28c9" {
		t.Fatalf("expected dynamic SLAAC base addr, got %s", best.addr)
	}
}

func TestSelectBestLinuxIPv6CandidateDualDynamicAndStaticAndDHCPv6(t *testing.T) {
	// Case 1: Two non-deprecated dynamic RA prefixes on NIC -> newest (highest PreferedLft) wins even if hex is larger!
	raBoth := []netip.Prefix{
		netip.MustParsePrefix("2405:4803:c600:1000::/64"),
		netip.MustParsePrefix("2405:4803:c900:2000::/64"),
	}
	dual := []linuxIPv6Candidate{
		{
			addr:        netip.MustParseAddr("2405:4803:c600:1000::10"),
			prefixLen:   64,
			preferedLft: 1200,
			validLft:    3600,
			isDynamic:   true,
		},
		{
			addr:        netip.MustParseAddr("2405:4803:c900:2000::20"),
			prefixLen:   64,
			preferedLft: 9651,
			validLft:    9651,
			isDynamic:   true,
		},
	}
	bestDual, ok := selectBestLinuxIPv6Candidate(dual, raBoth)
	if !ok || bestDual.subnet.String() != "2405:4803:c900:2000::/64" {
		t.Fatalf("expected newest dynamic prefix 2405:4803:c900:2000::/64, got ok=%v subnet=%s", ok, bestDual.subnet)
	}

	// Case 2: Static VPS (no proto ra, permanent static /64 + managed proxy /128) -> picks static /64 cleanly!
	staticVPS := []linuxIPv6Candidate{
		{
			addr:           netip.MustParseAddr("2001:db8:abcd::1"),
			prefixLen:      64,
			preferedLft:    0x7fffffff,
			validLft:       0x7fffffff,
			isDynamic:      false,
			isManagedProxy: false,
		},
		{
			addr:            netip.MustParseAddr("2001:db8:abcd::9999"),
			prefixLen:       128,
			preferedLft:     0,
			validLft:        0x7fffffff,
			isDeprecated:    true,
			isNoPrefixRoute: true,
			isManagedProxy:  true,
		},
	}
	bestStatic, ok := selectBestLinuxIPv6Candidate(staticVPS, nil)
	if !ok || bestStatic.subnet.String() != "2001:db8:abcd::/64" {
		t.Fatalf("expected static VPS subnet 2001:db8:abcd::/64, got ok=%v subnet=%s", ok, bestStatic.subnet)
	}

	// Case 3: DHCPv6 /128 address paired with proto ra /64 route -> resolves /64 subnet!
	dhcpRA := []netip.Prefix{netip.MustParsePrefix("2402:800:7777:8888::/64")}
	dhcpCands := []linuxIPv6Candidate{
		{
			addr:        netip.MustParseAddr("2402:800:7777:8888::42"),
			prefixLen:   128,
			preferedLft: 7200,
			validLft:    7200,
			isDynamic:   true,
		},
	}
	bestDHCP, ok := selectBestLinuxIPv6Candidate(dhcpCands, dhcpRA)
	if !ok || bestDHCP.subnet.String() != "2402:800:7777:8888::/64" {
		t.Fatalf("expected DHCPv6 /128 to resolve RA /64 subnet, got ok=%v subnet=%s", ok, bestDHCP.subnet)
	}
}

func TestSelectLinuxIPv6ForRefreshAntiDowngradeGuard(t *testing.T) {
	staleStatic := linuxIPv6Candidate{
		addr:        netip.MustParseAddr("2405:4803:c60f:ad80:446:b6ec:cec4:2ee8"),
		prefixLen:   64,
		preferedLft: 0x7fffffff,
		validLft:    0x7fffffff,
		isDynamic:   false,
	}

	// Step 1: Normal live RA prefix alongside stale permanent address -> picks live RA and reports dynamic=true.
	raOld := []netip.Prefix{netip.MustParsePrefix("2405:4803:c747:ce0::/64")}
	candsNormal := []linuxIPv6Candidate{
		staleStatic,
		{
			addr:        netip.MustParseAddr("2405:4803:c747:ce0:be24:11ff:fef1:28c9"),
			prefixLen:   64,
			preferedLft: 7200,
			validLft:    7200,
			isDynamic:   true,
		},
	}
	sel1, ok, err := selectLinuxIPv6ForRefresh(candsNormal, raOld, false)
	if err != nil || !ok || sel1.subnet.String() != "2405:4803:c747:ce0::/64" || !isDynamicISPSelection(sel1) {
		t.Fatalf("step 1 failed: sel=%+v ok=%v err=%v", sel1, ok, err)
	}

	// Step 2: Router mid-reset blackout — RA route & dynamic addr disappear, ONLY stale forever ad80 remains!
	// With previouslyDynamic=true, Anti-Downgrade Guard MUST refuse to fall back to ad80!
	_, _, err = selectLinuxIPv6ForRefresh([]linuxIPv6Candidate{staleStatic}, nil, true)
	if !errors.Is(err, ErrWaitingForDynamicRA) {
		t.Fatalf("expected ErrWaitingForDynamicRA during router blackout, got err=%v", err)
	}

	// Step 3: Router finishes PPPoE & delivers new RA prefix ...510::/64 -> accepted cleanly!
	raNew := []netip.Prefix{netip.MustParsePrefix("2405:4803:c75c:510::/64")}
	candsRecovered := []linuxIPv6Candidate{
		staleStatic,
		{
			addr:        netip.MustParseAddr("2405:4803:c75c:510:be24:11ff:fef1:28c9"),
			prefixLen:   64,
			preferedLft: 9600,
			validLft:    9600,
			isDynamic:   true,
		},
	}
	sel3, ok, err := selectLinuxIPv6ForRefresh(candsRecovered, raNew, true)
	if err != nil || !ok || sel3.subnet.String() != "2405:4803:c75c:510::/64" {
		t.Fatalf("step 3 recovery failed: sel=%+v ok=%v err=%v", sel3, ok, err)
	}

	// Step 4: Static-only VPS (previouslyDynamic=false) continues selecting permanent static prefix normally.
	selStatic, ok, err := selectLinuxIPv6ForRefresh([]linuxIPv6Candidate{staleStatic}, nil, false)
	if err != nil || !ok || selStatic.subnet.String() != "2405:4803:c60f:ad80::/64" {
		t.Fatalf("static VPS should still work when previouslyDynamic=false: sel=%+v ok=%v err=%v", selStatic, ok, err)
	}
}
