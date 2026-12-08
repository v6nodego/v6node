package warp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"v6node/internal/proxyengine"
)

const (
	DefaultMTU            = 1280
	defaultConnectTimeout = 15 * time.Second
	defaultDNSCacheTTL    = 60 * time.Second
	maxDNSCacheEntries    = 2048
	maxTunnelLogLines     = 64
)

// DefaultTunnelDNSServers are Cloudflare's IPv4 DNS resolvers queried strictly inside the WARP tunnel.
var DefaultTunnelDNSServers = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("1.0.0.1"),
}

// NativeTunnelConfig configures an in-process Pure-Go Cloudflare WARP WireGuard tunnel
// (0 sing-box child processes, 0 CAP_NET_ADMIN, CGO_ENABLED=0).
type NativeTunnelConfig struct {
	Secret         *WARPSecret
	ServerAddr     string                 // e.g. "162.159.192.1:2408"; empty falls back to CustomEndpoint / DefaultAnycastEndpoints[0]
	SSRF           *proxyengine.SSRFGuard // Enforces post-DNS SSRF + SMTP port 25 blocking inside the tunnel
	ExtraDenied    []string               // Additional denied IPs/CIDRs (e.g. VPS host's own public IPv4)
	DNSServers     []netip.Addr           // Defaults to 1.1.1.1, 1.0.0.1 (queried strictly inside netstack TUN)
	MTU            int                    // Defaults to 1280
	ConnectTimeout time.Duration          // Defaults to 15s
	Bind           conn.Bind              // Optional override for tests; defaults to conn.NewDefaultBind()
}

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// NativeTunnel runs a complete userspace WireGuard + gVisor netstack Cloudflare WARP tunnel
// inside the v6node-vpn process with zero sing-box child processes (~1-3 MB RAM per tunnel).
// It implements vpnbackend.TunnelProcess so VPNService manages its lifecycle identically to sing-box slots.
type NativeTunnel struct {
	dev            *device.Device
	tnet           *netstack.Net
	ssrf           *proxyengine.SSRFGuard
	extraDeniedIP  map[netip.Addr]struct{}
	extraDeniedNet []netip.Prefix
	connectTimeout time.Duration
	endpoint       string

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry

	logMu sync.Mutex
	logs  []string

	closed   atomic.Bool
	done     chan error
	stopOnce sync.Once
}

// StartNativeTunnel boots an in-process WireGuard + netstack tunnel to Cloudflare WARP
// with 3-byte reserved header stamping, in-tunnel DNS resolution, and post-DNS SSRF enforcement.
func StartNativeTunnel(cfg NativeTunnelConfig) (*NativeTunnel, error) {
	if cfg.Secret == nil {
		return nil, errors.New("warp: thiếu WARPSecret")
	}
	privHex, err := wgKeyBase64ToHex(cfg.Secret.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("warp: private_key không hợp lệ: %w", err)
	}
	peerPub := cfg.Secret.PeerPublicKey
	if peerPub == "" {
		peerPub = DefaultPeerPublicKey
	}
	peerHex, err := wgKeyBase64ToHex(peerPub)
	if err != nil {
		return nil, fmt.Errorf("warp: peer_public_key không hợp lệ: %w", err)
	}
	if len(cfg.Secret.Reserved) != 3 {
		return nil, errors.New("warp: reserved phải gồm đúng 3 byte")
	}
	var reserved [3]byte
	for i := 0; i < 3; i++ {
		if cfg.Secret.Reserved[i] < 0 || cfg.Secret.Reserved[i] > 255 {
			return nil, fmt.Errorf("warp: reserved byte thứ %d ngoài khoảng 0..255", i)
		}
		reserved[i] = byte(cfg.Secret.Reserved[i])
	}

	endpoint, err := resolveWARPEndpoint(cfg.Secret, cfg.ServerAddr)
	if err != nil {
		return nil, err
	}

	localAddr, err := parseLocalIPv4(cfg.Secret.AddressV4)
	if err != nil {
		return nil, err
	}

	dnsServers := cfg.DNSServers
	if len(dnsServers) == 0 {
		dnsServers = DefaultTunnelDNSServers
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultConnectTimeout
	}

	deniedIPs, deniedNets := parseExtraDenied(cfg.ExtraDenied)
	ssrf := cfg.SSRF
	if ssrf == nil {
		ssrf = proxyengine.NewSSRFGuard(true)
	}

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localAddr}, dnsServers, mtu)
	if err != nil {
		return nil, fmt.Errorf("warp: tạo netstack TUN thất bại: %w", err)
	}

	nt := &NativeTunnel{
		tnet:           tnet,
		ssrf:           ssrf,
		extraDeniedIP:  deniedIPs,
		extraDeniedNet: deniedNets,
		connectTimeout: timeout,
		endpoint:       endpoint,
		dnsCache:       make(map[string]dnsCacheEntry),
		done:           make(chan error, 1),
	}

	baseBind := cfg.Bind
	if baseBind == nil {
		baseBind = conn.NewDefaultBind()
	}
	wrappedBind := newWARPReservedBind(baseBind, reserved)

	wgLogger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			if strings.Contains(format, "handshake") ||
				strings.Contains(format, "Handshake") ||
				strings.Contains(format, "Failed") ||
				strings.Contains(format, "invalid") ||
				strings.Contains(format, "cookie") {
				nt.appendLog(fmt.Sprintf(format, args...))
			}
		},
		Errorf: func(format string, args ...any) {
			nt.appendLog(fmt.Sprintf(format, args...))
		},
	}

	dev := device.NewDevice(tunDev, wrappedBind, wgLogger)
	uapiCfg := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		privHex, peerHex, endpoint,
	)
	if err := dev.IpcSet(uapiCfg); err != nil {
		dev.Close()
		return nil, fmt.Errorf("warp: cấu hình WireGuard UAPI thất bại: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("warp: bật thiết bị WireGuard thất bại: %w", err)
	}
	nt.dev = dev
	return nt, nil
}

// Endpoint returns the resolved Cloudflare WARP UDP endpoint ("ip:port") for this tunnel.
func (t *NativeTunnel) Endpoint() string {
	return t.endpoint
}

// PID returns 0 because NativeTunnel runs in-process with zero child processes.
func (t *NativeTunnel) PID() int { return 0 }

// Wait returns a channel closed when Stop() terminates this tunnel.
func (t *NativeTunnel) Wait() <-chan error { return t.done }

// Logs returns recent WireGuard device error log lines (never containing private keys).
func (t *NativeTunnel) Logs() []string {
	t.logMu.Lock()
	defer t.logMu.Unlock()
	if len(t.logs) == 0 {
		return nil
	}
	cp := make([]string, len(t.logs))
	copy(cp, t.logs)
	return cp
}

// Stop tears down the in-process WireGuard device, UDP socket, and netstack TUN cleanly.
func (t *NativeTunnel) Stop() error {
	t.stopOnce.Do(func() {
		t.closed.Store(true)
		if t.dev != nil {
			t.dev.Close()
		}
		close(t.done)
	})
	return nil
}

func (t *NativeTunnel) appendLog(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	t.logMu.Lock()
	if len(t.logs) >= maxTunnelLogLines {
		copy(t.logs, t.logs[1:])
		t.logs[len(t.logs)-1] = line
	} else {
		t.logs = append(t.logs, line)
	}
	t.logMu.Unlock()
}

// DialContext opens a TCP connection to host:port strictly through the in-process WARP tunnel.
// Domain names are resolved exclusively inside the tunnel via netstack's DNS resolver (zero host DNS leak, C1),
// and every resolved IP is filtered through SSRFGuard + ExtraDenied + port-25 blocking before dialing (C4).
func (t *NativeTunnel) DialContext(ctx context.Context, host string, port int) (net.Conn, error) {
	if t.closed.Load() {
		return nil, errors.New("warp: tunnel đã đóng")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("empty destination host")
	}

	// Enforce SMTP port 25 policy up front even before DNS resolution.
	if t.ssrf != nil && port == 25 {
		if err := t.ssrf.CheckAddr(netip.MustParseAddr("1.1.1.1"), 25); err != nil {
			return nil, err
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if _, hasDL := ctx.Deadline(); !hasDL && t.connectTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, t.connectTimeout)
		defer cancel()
	}

	// Literal IP path (no DNS lookup needed)
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if err := t.checkDestIP(ip, port); err != nil {
			return nil, err
		}
		return t.tnet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, uint16(port)))
	}

	// Domain path: resolve strictly inside the WARP netstack TUN (C1 — zero host DNS leak!)
	addrs, err := t.resolveInTunnel(dialCtx, host)
	if err != nil {
		return nil, fmt.Errorf("warp dns %s: %w", host, err)
	}

	var (
		lastErr     error
		ssrfBlocked bool
	)
	for _, ip := range addrs {
		ip = ip.Unmap()
		if err := t.checkDestIP(ip, port); err != nil {
			ssrfBlocked = true
			lastErr = err
			continue
		}
		c, derr := t.tnet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(ip, uint16(port)))
		if derr == nil {
			return c, nil
		}
		lastErr = derr
	}
	if lastErr == nil {
		return nil, fmt.Errorf("warp: không tìm thấy địa chỉ IP khả dụng cho %s", host)
	}
	if ssrfBlocked && errors.Is(lastErr, proxyengine.ErrSSRFBlocked) {
		return nil, lastErr
	}
	return nil, lastErr
}

func (t *NativeTunnel) checkDestIP(ip netip.Addr, port int) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid ip", proxyengine.ErrSSRFBlocked)
	}
	ip = ip.Unmap()
	if t.ssrf != nil {
		if err := t.ssrf.CheckAddr(ip, port); err != nil {
			return err
		}
	}
	if _, denied := t.extraDeniedIP[ip]; denied {
		return fmt.Errorf("%w: destination %s is host/denied IP", proxyengine.ErrSSRFBlocked, ip)
	}
	for _, pfx := range t.extraDeniedNet {
		if pfx.Contains(ip) {
			return fmt.Errorf("%w: destination %s in denied CIDR %s", proxyengine.ErrSSRFBlocked, ip, pfx)
		}
	}
	return nil
}

func (t *NativeTunnel) resolveInTunnel(ctx context.Context, host string) ([]netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if key == "" {
		return nil, errors.New("empty hostname")
	}

	now := time.Now()
	t.dnsMu.RLock()
	if ent, ok := t.dnsCache[key]; ok && now.Before(ent.expiresAt) {
		out := append([]netip.Addr(nil), ent.addrs...)
		t.dnsMu.RUnlock()
		return out, nil
	}
	t.dnsMu.RUnlock()

	rawAddrs, err := t.tnet.LookupContextHost(ctx, key)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(rawAddrs))
	for _, s := range rawAddrs {
		if a, perr := netip.ParseAddr(strings.TrimSpace(s)); perr == nil {
			addrs = append(addrs, a.Unmap())
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no valid IP records for %s", key)
	}

	t.dnsMu.Lock()
	if len(t.dnsCache) >= maxDNSCacheEntries {
		// Evict expired entries first; if still full, clear map to keep RAM bounded.
		for k, v := range t.dnsCache {
			if !now.Before(v.expiresAt) {
				delete(t.dnsCache, k)
			}
		}
		if len(t.dnsCache) >= maxDNSCacheEntries {
			t.dnsCache = make(map[string]dnsCacheEntry)
		}
	}
	t.dnsCache[key] = dnsCacheEntry{
		addrs:     append([]netip.Addr(nil), addrs...),
		expiresAt: now.Add(defaultDNSCacheTTL),
	}
	t.dnsMu.Unlock()

	return addrs, nil
}

// warpReservedBind wraps a WireGuard conn.Bind to stamp Cloudflare WARP's 3-byte client_id
// into bytes [1..3] of outgoing WireGuard packets (types 1..4) and clear them on incoming packets.
type warpReservedBind struct {
	inner    conn.Bind
	reserved [3]byte
	hasRes   bool
}

func newWARPReservedBind(inner conn.Bind, reserved [3]byte) *warpReservedBind {
	return &warpReservedBind{
		inner:    inner,
		reserved: reserved,
		hasRes:   reserved[0] != 0 || reserved[1] != 0 || reserved[2] != 0,
	}
}

func (b *warpReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		orig := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, rerr := orig(packets, sizes, eps)
			for j := 0; j < n; j++ {
				if sizes[j] >= 4 && len(packets[j]) >= 4 {
					t := packets[j][0]
					if t >= 1 && t <= 4 {
						packets[j][1] = 0
						packets[j][2] = 0
						packets[j][3] = 0
					}
				}
			}
			return n, rerr
		}
	}
	return wrapped, actualPort, nil
}

func (b *warpReservedBind) Close() error                       { return b.inner.Close() }
func (b *warpReservedBind) SetMark(mark uint32) error          { return b.inner.SetMark(mark) }
func (b *warpReservedBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *warpReservedBind) BatchSize() int                     { return b.inner.BatchSize() }

func (b *warpReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if b.hasRes {
		for _, pkt := range bufs {
			if len(pkt) >= 4 && pkt[0] >= 1 && pkt[0] <= 4 {
				pkt[1] = b.reserved[0]
				pkt[2] = b.reserved[1]
				pkt[3] = b.reserved[2]
			}
		}
	}
	return b.inner.Send(bufs, ep)
}

func wgKeyBase64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func resolveWARPEndpoint(s *WARPSecret, serverAddr string) (string, error) {
	target := strings.TrimSpace(serverAddr)
	if target == "" {
		if s.CustomEndpoint != "" {
			target = s.CustomEndpoint
		} else if len(s.Endpoints) > 0 {
			target = s.Endpoints[0]
		} else {
			target = DefaultAnycastEndpoints[0]
		}
	}
	host := target
	port := DefaultPort
	if strings.Contains(target, ":") {
		h, pStr, err := net.SplitHostPort(target)
		if err != nil {
			return "", fmt.Errorf("warp: endpoint không hợp lệ %q", target)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("warp: port endpoint không hợp lệ %q", pStr)
		}
		host = h
		port = p
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return "", fmt.Errorf("warp: địa chỉ IP endpoint không hợp lệ %q", host)
	}
	return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)), nil
}

func parseLocalIPv4(cidr string) (netip.Addr, error) {
	v4 := strings.TrimSpace(cidr)
	if v4 == "" {
		v4 = DefaultAddressV4
	}
	if strings.Contains(v4, "/") {
		pfx, err := netip.ParsePrefix(v4)
		if err != nil || !pfx.Addr().Unmap().Is4() {
			return netip.Addr{}, fmt.Errorf("warp: address_v4 không hợp lệ %q", cidr)
		}
		return pfx.Addr().Unmap(), nil
	}
	ip, err := netip.ParseAddr(v4)
	if err != nil || !ip.Unmap().Is4() {
		return netip.Addr{}, fmt.Errorf("warp: address_v4 không hợp lệ %q", cidr)
	}
	return ip.Unmap(), nil
}

func parseExtraDenied(list []string) (map[netip.Addr]struct{}, []netip.Prefix) {
	if len(list) == 0 {
		return nil, nil
	}
	ips := make(map[netip.Addr]struct{})
	var nets []netip.Prefix
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				nets = append(nets, pfx)
			}
			continue
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			ips[ip.Unmap()] = struct{}{}
		}
	}
	return ips, nets
}
