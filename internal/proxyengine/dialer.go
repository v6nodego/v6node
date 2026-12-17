package proxyengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"v6node/internal/model"
)

// EgressDialer performs outbound TCP dialing with SSRF control-hook enforcement,
// IPv6 source binding (with optional per-socket IPV6_FREEBIND), -64 fallback, and DNS caching.
type EgressDialer struct {
	SSRF            *SSRFGuard
	DNS             *DNSCache
	ConnectTimeout  time.Duration
	KeepAlive       time.Duration
	UseFreebind     bool
	freebindDyn     atomic.Bool
	MockLocalBypass bool // When true (--driver=mock), skips binding unowned mock IPv6 addresses
}

// SetFreebind dynamically updates whether IPV6_FREEBIND is enabled (e.g. after hot-upgrading from ipv4-only).
func (d *EgressDialer) SetFreebind(v bool) {
	d.freebindDyn.Store(v)
}

// NewEgressDialer builds an EgressDialer with recommended defaults.
func NewEgressDialer(ssrf *SSRFGuard, dns *DNSCache, useFreebind bool) *EgressDialer {
	if ssrf == nil {
		ssrf = NewSSRFGuard(true)
	}
	if dns == nil {
		dns = NewDNSCache(65536, 60*time.Second, 5*time.Second)
	}
	return &EgressDialer{
		SSRF:           ssrf,
		DNS:            dns,
		ConnectTimeout: 10 * time.Second,
		KeepAlive:      60 * time.Second,
		UseFreebind:    useFreebind,
	}
}

// DialTarget dials host:port according to the proxy's egress configuration.
func (d *EgressDialer) DialTarget(ctx context.Context, host string, port int, family, egressIP string, ipv4Fallback bool) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}
	if d.SSRF != nil {
		// Fast-fail port 25 before DNS lookup
		if d.SSRF.blockPort25 && port == 25 {
			return nil, ErrPort25Blocked
		}
	}

	v6Addrs, v4Addrs, err := d.DNS.Lookup(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("dns lookup %q: %w", host, err)
	}
	if len(v6Addrs) == 0 && len(v4Addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %q", host)
	}

	var srcV6 netip.Addr
	if egressIP != "" {
		if a, parseErr := netip.ParseAddr(egressIP); parseErr == nil && a.Unmap().Is6() {
			srcV6 = a.Unmap()
		}
	}

	// Build candidate list in priority order for all 4 modes:
	// - -64 (family=ipv6, ipv4Fallback=true):  IPv6 (bound to egressIP) -> fallback IPv4 (LocalAddr=nil)
	// - -6  (family=ipv6, ipv4Fallback=false): IPv6 only (bound to egressIP)
	// - -4  (family=ipv4, ipv4Fallback=false): IPv4 only (LocalAddr=nil)
	// - -46 (family=ipv4, ipv4Fallback=true):  IPv4 (LocalAddr=nil) -> fallback IPv6 (bound to egressIP if set)
	type attempt struct {
		network   string
		dst       netip.Addr
		localAddr net.Addr
		freebind  bool
	}
	var attempts []attempt

	appendV6 := func() {
		// When a node is temporarily in ipv4-only fallback mode, a -64/-46 proxy has no IPv6
		// egressIP yet; skip unreachable tcp6 attempts and go straight to tcp4 with zero latency!
		if !srcV6.IsValid() && !d.MockLocalBypass && ipv4Fallback {
			return
		}
		useFB := d.UseFreebind || d.freebindDyn.Load()
		for _, ip := range v6Addrs {
			var la net.Addr
			fb := false
			if srcV6.IsValid() && !d.MockLocalBypass {
				la = &net.TCPAddr{IP: net.IP(srcV6.AsSlice()), Port: 0}
				fb = useFB
			}
			attempts = append(attempts, attempt{network: "tcp6", dst: ip, localAddr: la, freebind: fb})
		}
	}
	appendV4 := func() {
		for _, ip := range v4Addrs {
			attempts = append(attempts, attempt{network: "tcp4", dst: ip, localAddr: nil})
		}
	}

	if family == model.FamilyIPv4 {
		appendV4()
		if ipv4Fallback { // -46: IPv4 preferred, IPv6 fallback
			appendV6()
		}
		if len(attempts) == 0 {
			return nil, fmt.Errorf("destination %q has no IPv4 address for IPv4-only (-4) proxy", host)
		}
	} else {
		appendV6()
		if ipv4Fallback { // -64: IPv6 preferred, IPv4 fallback
			appendV4()
		}
		if len(attempts) == 0 {
			return nil, fmt.Errorf("destination %q is IPv4-only and IPv6-only (-6) mode is enabled", host)
		}
	}

	var lastErr error
	for _, a := range attempts {
		// Pre-check SSRF before opening socket (Control hook also enforces right before connect)
		if d.SSRF != nil {
			if err := d.SSRF.CheckAddr(a.dst, port); err != nil {
				lastErr = err
				continue
			}
		}

		dialer := &net.Dialer{
			Timeout:   d.ConnectTimeout,
			KeepAlive: d.KeepAlive,
			LocalAddr: a.localAddr,
			Control: func(network, address string, c syscall.RawConn) error {
				if d.SSRF != nil {
					if err := d.SSRF.CheckRawAddr(address); err != nil {
						return err
					}
				}
				if a.freebind && network == "tcp6" {
					if err := applyIPv6Freebind(c); err != nil {
						return err
					}
				}
				return nil
			},
		}

		targetAddr := net.JoinHostPort(a.dst.String(), strconv.Itoa(port))
		conn, err := dialer.DialContext(ctx, a.network, targetAddr)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrPort25Blocked) {
			continue
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all dial attempts failed")
	}
	return nil, lastErr
}
