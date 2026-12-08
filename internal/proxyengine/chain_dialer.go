package proxyengine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

// UpstreamTarget specifies an upstream VPN transport that a VPN-backed port chains through.
// When DialContext is set, ChainDialer dials host:port directly through an in-process VPN tunnel
// (e.g. Pure-Go WireGuard + netstack with 0 sing-box child processes).
// Otherwise Addr (+ optional Username/Password) points to a loopback SOCKS5 server (sing-box / MicroWARP sidecar).
type UpstreamTarget struct {
	Addr        string // e.g. "127.66.0.1:19080"
	Username    string // random per-process auth (M2)
	Password    string
	DialContext func(ctx context.Context, host string, port int) (net.Conn, error)
}

// ChainDialer dials an upstream VPN transport WITHOUT ever resolving domain names on the VPS host
// (ATYP=0x03 for SOCKS5 upstreams, or in-tunnel DNS for DialContext upstreams — prevents DNS leaks, C1).
// It still enforces port-25 blocking and SSRF checks on literal IP destinations before chaining.
type ChainDialer struct {
	SSRF           *SSRFGuard
	ConnectTimeout time.Duration
	KeepAlive      time.Duration
}

// NewChainDialer constructs a ChainDialer sharing the node's SSRF policy.
func NewChainDialer(ssrf *SSRFGuard) *ChainDialer {
	if ssrf == nil {
		ssrf = NewSSRFGuard(true)
	}
	return &ChainDialer{
		SSRF:           ssrf,
		ConnectTimeout: 15 * time.Second,
		KeepAlive:      60 * time.Second,
	}
}

// DialThrough connects through upstream (either via in-process DialContext or loopback SOCKS5 CONNECT).
// Hostnames are passed verbatim so DNS resolves strictly inside the VPN tunnel.
func (d *ChainDialer) DialThrough(ctx context.Context, upstream *UpstreamTarget, host string, port int) (net.Conn, error) {
	if upstream == nil || (upstream.DialContext == nil && upstream.Addr == "") {
		return nil, errors.New("vpn upstream is not ready")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}
	if host == "" {
		return nil, errors.New("empty destination host")
	}

	// Pre-check port 25 and literal IP SSRF before forwarding into the VPN tunnel (C1).
	// Notice: hostnames are NOT resolved here — the tunnel resolves them inside the VPN and enforces C4 ip_is_private!
	if d.SSRF != nil {
		d.SSRF.mu.RLock()
		block25 := d.SSRF.blockPort25
		d.SSRF.mu.RUnlock()
		if block25 && port == 25 {
			return nil, ErrPort25Blocked
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if err := d.SSRF.CheckAddr(ip, port); err != nil {
				return nil, err
			}
		}
	}

	if upstream.DialContext != nil {
		return upstream.DialContext(ctx, host, port)
	}

	dialer := &net.Dialer{
		Timeout:   d.ConnectTimeout,
		KeepAlive: d.KeepAlive,
	}
	conn, err := dialer.DialContext(ctx, "tcp4", upstream.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial vpn upstream %s: %w", upstream.Addr, err)
	}

	if err := socks5ClientHandshake(ctx, conn, upstream.Username, upstream.Password, host, port, d.ConnectTimeout); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func socks5ClientHandshake(ctx context.Context, c net.Conn, user, pass, dstHost string, dstPort int, timeout time.Duration) error {
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.SetDeadline(dl)

	// 1. Greeting
	useAuth := user != "" || pass != ""
	if useAuth {
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}

	var methodRep [2]byte
	if _, err := io.ReadFull(c, methodRep[:]); err != nil {
		return fmt.Errorf("upstream socks5 greeting reply: %w", err)
	}
	wantMethod := byte(0x00)
	if useAuth {
		wantMethod = 0x02
	}
	if methodRep[0] != 0x05 || methodRep[1] != wantMethod {
		return fmt.Errorf("upstream socks5 unexpected auth method: 0x%02x (want 0x%02x)", methodRep[1], wantMethod)
	}

	// 2. Username/Password auth (RFC 1929)
	if methodRep[1] == 0x02 {
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("upstream auth credentials too long")
		}
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, []byte(user)...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, []byte(pass)...)
		if _, err := c.Write(buf); err != nil {
			return err
		}
		var authRep [2]byte
		if _, err := io.ReadFull(c, authRep[:]); err != nil || authRep[1] != 0x00 {
			return fmt.Errorf("upstream socks5 auth failed (status=0x%02x err=%v)", authRep[1], err)
		}
	}

	// 3. CONNECT request — ALWAYS ATYP=0x03 for domain names (zero host DNS resolution!)
	req := make([]byte, 0, 7+len(dstHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(dstHost); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, b4[:]...)
		} else {
			b16 := ip.As16()
			req = append(req, 0x04)
			req = append(req, b16[:]...)
		}
	} else {
		if len(dstHost) > 255 {
			return errors.New("destination domain exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(dstHost)))
		req = append(req, []byte(dstHost)...)
	}
	req = binary.BigEndian.AppendUint16(req, uint16(dstPort))
	if _, err := c.Write(req); err != nil {
		return err
	}

	// 4. Read CONNECT reply
	var repHdr [4]byte
	if _, err := io.ReadFull(c, repHdr[:]); err != nil {
		return fmt.Errorf("upstream socks5 connect reply: %w", err)
	}
	if repHdr[0] != 0x05 {
		return fmt.Errorf("upstream socks5 bad reply version 0x%02x", repHdr[0])
	}
	// Drain BND.ADDR + BND.PORT
	switch repHdr[3] {
	case 0x01:
		if _, err := io.CopyN(io.Discard, c, 6); err != nil {
			return err
		}
	case 0x04:
		if _, err := io.CopyN(io.Discard, c, 18); err != nil {
			return err
		}
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return err
		}
		if _, err := io.CopyN(io.Discard, c, int64(lb[0])+2); err != nil {
			return err
		}
	default:
		return fmt.Errorf("upstream socks5 unsupported reply atyp 0x%02x", repHdr[3])
	}

	if repHdr[1] != 0x00 {
		if repHdr[1] == 0x02 {
			return fmt.Errorf("%w: blocked by vpn tunnel ruleset", ErrSSRFBlocked)
		}
		return fmt.Errorf("upstream socks5 connect failed (rep=0x%02x)", repHdr[1])
	}
	_ = c.SetDeadline(time.Time{})
	return nil
}
