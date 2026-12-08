package proxyengine

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
)

var (
	// ErrSSRFBlocked is returned when an outbound target violates the SSRF deny-list.
	ErrSSRFBlocked = errors.New("outbound destination blocked by SSRF policy")
	// ErrPort25Blocked is returned when SMTP port 25 outbound is disabled.
	ErrPort25Blocked = errors.New("outbound port 25 (SMTP) is blocked")
)

var defaultDeniedPrefixes = []netip.Prefix{
	// IPv4 reserved, private, link-local, metadata, multicast, broadcast
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),

	// IPv6 unspecified, loopback, link-local, ULA, multicast, documentation
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001:db8::/32"),
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// DefaultDeniedCIDRs returns the canonical SSRF deny-list CIDR strings (including NAT64 & 6to4)
// so both native SSRFGuard and sing-box route rules enforce identical destination restrictions (M8).
func DefaultDeniedCIDRs() []string {
	out := make([]string, 0, len(defaultDeniedPrefixes)+2)
	for _, p := range defaultDeniedPrefixes {
		out = append(out, p.String())
	}
	out = append(out, nat64Prefix.String(), sixToFour.String())
	return out
}

// SSRFGuard enforces post-resolution outbound destination filtering across all protocols (C3).
type SSRFGuard struct {
	mu                 sync.RWMutex
	localIPs           map[netip.Addr]struct{}
	blockPort25        bool
	allowLoopbackTests bool
}

// NewSSRFGuard creates an SSRFGuard with port 25 blocked by default.
func NewSSRFGuard(blockPort25 bool) *SSRFGuard {
	return &SSRFGuard{
		localIPs:    make(map[netip.Addr]struct{}),
		blockPort25: blockPort25,
	}
}

// SetBlockPort25 toggles outbound SMTP port 25 blocking.
func (g *SSRFGuard) SetBlockPort25(block bool) {
	g.mu.Lock()
	g.blockPort25 = block
	g.mu.Unlock()
}

// SetAllowLoopbackForTests permits 127.0.0.1/::1 in local unit tests only.
func (g *SSRFGuard) SetAllowLoopbackForTests(allow bool) {
	g.mu.Lock()
	g.allowLoopbackTests = allow
	g.mu.Unlock()
}

// SetLocalIPs updates the set of VPS host IPs (LAN, public, managed IPv6) to deny.
func (g *SSRFGuard) SetLocalIPs(ips []netip.Addr) {
	m := make(map[netip.Addr]struct{}, len(ips))
	for _, ip := range ips {
		if ip.IsValid() {
			m[ip.Unmap()] = struct{}{}
		}
	}
	g.mu.Lock()
	g.localIPs = m
	g.mu.Unlock()
}

// CheckRawAddr validates an "ip:port" string as passed to net.Dialer.Control.
func (g *SSRFGuard) CheckRawAddr(address string) error {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, address)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: invalid port %q", ErrSSRFBlocked, portStr)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: invalid IP %q", ErrSSRFBlocked, host)
	}
	return g.CheckAddr(addr, port)
}

// CheckAddr checks addr (after Unmap + embedded NAT64/6to4 extraction) and port.
func (g *SSRFGuard) CheckAddr(addr netip.Addr, port int) error {
	g.mu.RLock()
	block25 := g.blockPort25
	allowLoop := g.allowLoopbackTests
	localIPs := g.localIPs
	g.mu.RUnlock()

	if block25 && port == 25 {
		return ErrPort25Blocked
	}
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrSSRFBlocked)
	}
	// Strip zone and unmap ::ffff:0:0/96 to native IPv4 before checking
	addr = addr.WithZone("").Unmap()

	if allowLoop && addr.IsLoopback() {
		return nil
	}

	if err := checkDenied(addr, localIPs); err != nil {
		return err
	}

	// Check embedded IPv4 inside NAT64 (64:ff9b::/96) and 6to4 (2002::/16)
	if addr.Is6() {
		b := addr.As16()
		if nat64Prefix.Contains(addr) {
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if err := checkDenied(v4, localIPs); err != nil {
				return fmt.Errorf("%w (NAT64 embedded %s)", err, v4)
			}
		}
		if sixToFour.Contains(addr) {
			v4 := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
			if err := checkDenied(v4, localIPs); err != nil {
				return fmt.Errorf("%w (6to4 embedded %s)", err, v4)
			}
		}
	}
	return nil
}

func checkDenied(addr netip.Addr, localIPs map[netip.Addr]struct{}) error {
	for _, pfx := range defaultDeniedPrefixes {
		if pfx.Contains(addr) {
			return fmt.Errorf("%w: %s matches %s", ErrSSRFBlocked, addr, pfx)
		}
	}
	if _, isHost := localIPs[addr]; isHost {
		return fmt.Errorf("%w: %s belongs to local VPS host", ErrSSRFBlocked, addr)
	}
	return nil
}
