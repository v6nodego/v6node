package proxyengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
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
	MockLocalBypass bool // When true (--driver=mock), skips binding unowned mock IPv6 addresses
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
	if family == model.FamilyIPv6 && egressIP != "" {
		if a, parseErr := netip.ParseAddr(egressIP); parseErr == nil && a.Unmap().Is6() {
			srcV6 = a.Unmap()
		}
	}

	// Build candidate list in priority order:
	// - family == ipv4: IPv4 only, LocalAddr = nil
	// - family == ipv6: IPv6 first (bound to egressIP), then IPv4 fallback (LocalAddr = nil) if ipv4Fallback == true
	type attempt struct {
		network   string
		dst       netip.Addr
		localAddr net.Addr
		freebind  bool
	}
	var attempts []attempt

	if family == model.FamilyIPv4 {
		for _, ip := range v4Addrs {
			attempts = append(attempts, attempt{network: "tcp4", dst: ip, localAddr: nil})
		}
		if len(attempts) == 0 {
			return nil, fmt.Errorf("destination %q has no IPv4 address for IPv4-only proxy", host)
		}
	} else {
		for _, ip := range v6Addrs {
			var la net.Addr
			fb := false
			if srcV6.IsValid() && !d.MockLocalBypass {
				la = &net.TCPAddr{IP: net.IP(srcV6.AsSlice()), Port: 0}
				fb = d.UseFreebind
			}
			attempts = append(attempts, attempt{network: "tcp6", dst: ip, localAddr: la, freebind: fb})
		}
		if ipv4Fallback {
			for _, ip := range v4Addrs {
				attempts = append(attempts, attempt{network: "tcp4", dst: ip, localAddr: nil})
			}
		} else if len(attempts) == 0 {
			return nil, fmt.Errorf("destination %q is IPv4-only and ipv6_only mode is enabled", host)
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
