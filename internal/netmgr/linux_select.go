package netmgr

import (
	"net/netip"
	"sort"
)

type linuxIPv6Candidate struct {
	addr            netip.Addr
	prefixLen       int
	preferedLft     int
	validLft        int
	isTentative     bool
	isDeprecated    bool
	isTemporary     bool
	isDynamic       bool // IFA_F_PERMANENT == 0 (SLAAC / RA / DHCPv6)
	isNoPrefixRoute bool // IFA_F_NOPREFIXROUTE != 0
	isManagedProxy  bool // our own nodad/deprecated/noprefixroute proxy IPv6
}

type linuxIPv6Selection struct {
	addr   netip.Addr
	subnet netip.Prefix
	cand   linuxIPv6Candidate
}

// selectBestLinuxIPv6Candidate picks the authoritative live ISP/VPS IPv6 base address & subnet on Linux.
//
// Critical real-world cases handled:
//  1. Proxmox LXC / Home ISP router with dynamic IPv6 PD (SLAAC/RA) where stale static/orphan `forever`
//     addresses from previous prefixes or legacy scripts still linger on eth0:
//     live `proto ra` prefix + dynamic (`!IFA_F_PERMANENT`) addresses ALWAYS beat stale `forever` addresses!
//  2. ISP router rebooted without sending a 0-lifetime RA for the old dynamic prefix:
//     among dynamic addresses, the newest advertised prefix has the largest remaining PreferedLft / ValidLft.
//  3. Static VPS (no `proto ra`, no dynamic addresses): falls back cleanly to the permanent static /64 (or <= /64).
//  4. DHCPv6 /128 address paired with a live `proto ra` /64 on-link route: resolves the /64 from `raPrefixes`.
func selectBestLinuxIPv6Candidate(cands []linuxIPv6Candidate, raPrefixes []netip.Prefix) (linuxIPv6Selection, bool) {
	type scored struct {
		cand            linuxIPv6Candidate
		inRARoute       bool
		effectiveSubnet netip.Prefix
		hasUsablePrefix bool
		score           [6]int
	}

	matchRAPrefix := func(ip netip.Addr) (netip.Prefix, bool) {
		var best netip.Prefix
		for _, pfx := range raPrefixes {
			if !pfx.IsValid() || pfx.Bits() <= 0 || pfx.Bits() > 64 {
				continue
			}
			if pfx.Contains(ip) {
				if !best.IsValid() || pfx.Bits() > best.Bits() {
					best = pfx.Masked()
				}
			}
		}
		return best, best.IsValid()
	}

	var list []scored
	for _, c := range cands {
		ip := c.addr.Unmap()
		if !ip.Is6() || ip.IsLinkLocalUnicast() || ip.IsLoopback() || ip.IsMulticast() || ip.IsPrivate() {
			continue
		}
		if c.isManagedProxy {
			continue
		}

		raPfx, inRA := matchRAPrefix(ip)
		var effSubnet netip.Prefix
		if c.prefixLen > 0 && c.prefixLen <= 64 {
			effSubnet = netip.PrefixFrom(ip, c.prefixLen).Masked()
		} else if inRA {
			// DHCPv6 IA_NA assigns /128 while router RA advertises the usable /64 on-link prefix
			effSubnet = raPfx
		} else if c.prefixLen > 0 && c.prefixLen <= 128 {
			effSubnet = netip.PrefixFrom(ip, c.prefixLen).Masked()
		}
		usable := effSubnet.IsValid() && effSubnet.Bits() > 0 && effSubnet.Bits() <= 64

		sc := [6]int{
			boolToIntCommon(c.isTentative),
			boolToIntCommon(c.isDeprecated),
			boolToIntCommon(!inRA),       // live proto-ra prefix beats orphan/stale prefixes
			boolToIntCommon(!c.isDynamic), // dynamic SLAAC/DHCPv6 beats stale permanent/forever leftovers
			boolToIntCommon(c.isTemporary),
			boolToIntCommon(!usable),
		}
		c.addr = ip
		list = append(list, scored{
			cand:            c,
			inRARoute:       inRA,
			effectiveSubnet: effSubnet,
			hasUsablePrefix: usable,
			score:           sc,
		})
	}
	if len(list) == 0 {
		return linuxIPv6Selection{}, false
	}

	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		for k := range a.score {
			if a.score[k] != b.score[k] {
				return a.score[k] < b.score[k]
			}
		}
		// Among dynamic ISP addresses (same score), the newly advertised RA prefix always has
		// the largest remaining PreferedLft / ValidLft!
		if a.cand.preferedLft != b.cand.preferedLft {
			return a.cand.preferedLft > b.cand.preferedLft
		}
		if a.cand.validLft != b.cand.validLft {
			return a.cand.validLft > b.cand.validLft
		}
		if a.effectiveSubnet.IsValid() && b.effectiveSubnet.IsValid() && a.effectiveSubnet.Bits() != b.effectiveSubnet.Bits() {
			return a.effectiveSubnet.Bits() < b.effectiveSubnet.Bits()
		}
		return a.cand.addr.Compare(b.cand.addr) < 0
	})

	top := list[0]
	return linuxIPv6Selection{
		addr:   top.cand.addr,
		subnet: top.effectiveSubnet,
		cand:   top.cand,
	}, true
}

func boolToIntCommon(b bool) int {
	if b {
		return 1
	}
	return 0
}
