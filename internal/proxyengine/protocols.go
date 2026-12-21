package proxyengine

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"v6node/internal/model"
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 16*1024)
		return &b
	},
}

// Hop-by-hop headers stripped on HTTP Forward (RFC 7230 + Proxy-Authorization).
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"TE",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type bufConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// handleClient dispatches SOCKS5, HTTP CONNECT/Forward, or Mixed mode.
func (e *Engine) handleClient(ctx context.Context, slot *portSlot, rawConn net.Conn) {
	cfg := slot.cfg.Load()
	if cfg == nil || !cfg.Enabled {
		_ = rawConn.Close()
		return
	}
	if cfg.isExpired(time.Now().UTC()) || slot.quotaExceeded(cfg) {
		_ = rawConn.Close()
		return
	}

	// Enforce global client IP allowlist if configured
	srcIP := extractRemoteIP(rawConn.RemoteAddr())
	if !e.isClientAllowed(srcIP) {
		_ = rawConn.Close()
		return
	}

	// Enforce per-port IP whitelist & determine whether credentials can be bypassed
	bypassAuth := false
	switch cfg.AuthMode {
	case model.AuthModeWhitelistOnly:
		if !cfg.matchWhitelist(srcIP) {
			_ = rawConn.Close()
			return
		}
		bypassAuth = true
	case model.AuthModeWhitelistAndPass:
		if !cfg.matchWhitelist(srcIP) {
			_ = rawConn.Close()
			return
		}
	case model.AuthModeWhitelistOrPass:
		if cfg.matchWhitelist(srcIP) {
			bypassAuth = true
		}
	}

	// Reject immediately if source IP is currently auth-throttled
	if !bypassAuth && e.authLimiter.IsBlocked(srcIP) {
		_ = rawConn.Close()
		return
	}

	// Enforce global and per-port connection caps
	if !e.acquireConnSlot(slot) {
		_ = rawConn.Close()
		return
	}
	defer e.releaseConnSlot(slot)

	// Track connection under (port, egress_generation) for Generation Drain
	connHolder := &trackedPair{client: rawConn}
	if !slot.registerConn(cfg.Generation, connHolder) {
		connHolder.CloseAll()
		return
	}
	defer func() {
		connHolder.CloseAll()
		slot.unregisterConn(cfg.Generation, connHolder)
	}()

	bc := &bufConn{Conn: rawConn, br: bufio.NewReaderSize(rawConn, 4096)}
	_ = rawConn.SetDeadline(time.Now().Add(e.handshakeTimeout))

	proto := cfg.Protocol
	if proto == model.ProtoMixed {
		first, err := bc.br.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x05 {
			proto = model.ProtoSOCKS5
		} else {
			proto = model.ProtoHTTP
		}
	}

	switch proto {
	case model.ProtoSOCKS5:
		e.serveSOCKS5(ctx, slot, cfg, bc, connHolder, srcIP, bypassAuth)
	case model.ProtoHTTP:
		e.serveHTTP(ctx, slot, cfg, bc, connHolder, srcIP, bypassAuth)
	default:
		return
	}
}

// serveSOCKS5 implements RFC 1928 & RFC 1929 (TCP CONNECT only at v1).
func (e *Engine) serveSOCKS5(ctx context.Context, slot *portSlot, cfg *portConfig, c *bufConn, pair *trackedPair, srcIP string, bypassAuth bool) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(c.br, methods); err != nil {
		return
	}

	hasCreds := cfg.Username != "" || cfg.Password != ""
	requireAuth := !bypassAuth && hasCreds
	var chosen byte = 0xFF
	if requireAuth {
		for _, m := range methods {
			if m == 0x02 {
				chosen = 0x02
				break
			}
		}
	} else {
		// Prefer NO AUTH (0x00), but still tolerate clients that only offer 0x02 when creds are configured.
		for _, m := range methods {
			if m == 0x00 {
				chosen = 0x00
				break
			}
		}
		if chosen == 0xFF && hasCreds {
			for _, m := range methods {
				if m == 0x02 {
					chosen = 0x02
					break
				}
			}
		}
	}
	if _, err := c.Write([]byte{0x05, chosen}); err != nil || chosen == 0xFF {
		return
	}

	if chosen == 0x02 {
		// RFC 1929 username/password subnegotiation
		var verBuf [2]byte
		if _, err := io.ReadFull(c.br, verBuf[:]); err != nil || verBuf[0] != 0x01 {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		uLen := int(verBuf[1])
		uBuf := make([]byte, uLen)
		if _, err := io.ReadFull(c.br, uBuf); err != nil {
			return
		}
		pLenByte, err := c.br.ReadByte()
		if err != nil {
			return
		}
		pBuf := make([]byte, int(pLenByte))
		if _, err := io.ReadFull(c.br, pBuf); err != nil {
			return
		}
		if !constantTimeEqual(string(uBuf), cfg.Username) || !constantTimeEqual(string(pBuf), cfg.Password) {
			e.authLimiter.RecordFailure(srcIP)
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	// Read CONNECT request: VER CMD RSV ATYP DST.ADDR DST.PORT
	var req [4]byte
	if _, err := io.ReadFull(c.br, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 {
		// TCP-only at v1: reject BIND (0x02) & UDP ASSOCIATE (0x03)
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	host, port, err := readSOCKS5Target(c.br, req[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	if cfg.Upstream == nil && cfg.Backend == model.BackendVPN {
		_ = c.SetDeadline(time.Now().Add(35 * time.Second))
	}
	upstream, err := e.dialForPort(ctx, cfg, host, port)
	if err != nil {
		rep := byte(0x05) // connection refused
		if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrPort25Blocked) {
			rep = 0x02 // connection not allowed by ruleset
		} else if errors.Is(err, ErrExitOverloaded) {
			rep = 0x01 // general SOCKS server failure (overloaded)
		}
		_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	pair.SetUpstream(upstream)

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	e.relayBidirectional(ctx, slot, cfg, pair, c, upstream)
}

func readSOCKS5Target(r *bufio.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(b).String()
	case 0x03: // Domain
		l, err := r.ReadByte()
		if err != nil {
			return "", 0, err
		}
		if l == 0 {
			return "", 0, errors.New("empty domain")
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(b).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp 0x%02x", atyp)
	}
	var pBuf [2]byte
	if _, err := io.ReadFull(r, pBuf[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pBuf[:])), nil
}

// serveHTTP handles HTTP CONNECT tunneling and HTTP Forward absolute-URI (Connection: close at v1).
func (e *Engine) serveHTTP(ctx context.Context, slot *portSlot, cfg *portConfig, c *bufConn, pair *trackedPair, srcIP string, bypassAuth bool) {
	req, err := http.ReadRequest(c.br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	// Authenticate Proxy-Authorization if credentials are required for this source IP
	if !bypassAuth && (cfg.Username != "" || cfg.Password != "") {
		if !checkProxyBasicAuth(req.Header.Get("Proxy-Authorization"), cfg.Username, cfg.Password) {
			e.authLimiter.RecordFailure(srcIP)
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"v6node\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		if cfg.Upstream == nil && cfg.Backend == model.BackendVPN {
			_ = c.SetDeadline(time.Now().Add(35 * time.Second))
		}
		upstream, err := e.dialForPort(ctx, cfg, host, port)
		if err != nil {
			status := "502 Bad Gateway"
			if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrPort25Blocked) {
				status = "403 Forbidden"
			} else if errors.Is(err, ErrExitOverloaded) {
				status = "503 Service Unavailable"
			}
			_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		pair.SetUpstream(upstream)
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		_ = c.SetDeadline(time.Time{})
		e.relayBidirectional(ctx, slot, cfg, pair, c, upstream)
		return
	}

	// Plain HTTP Forward (absolute-URI): strip hop-by-hop + Proxy-Authorization, force Connection: close (M7)
	targetHost := req.URL.Host
	if targetHost == "" {
		targetHost = req.Host
	}
	if targetHost == "" {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	host, portStr, err := net.SplitHostPort(targetHost)
	if err != nil {
		host = targetHost
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	if cfg.Upstream == nil && cfg.Backend == model.BackendVPN {
		_ = c.SetDeadline(time.Now().Add(35 * time.Second))
	}
	upstream, err := e.dialForPort(ctx, cfg, host, port)
	if err != nil {
		status := "502 Bad Gateway"
		if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, ErrPort25Blocked) {
			status = "403 Forbidden"
		} else if errors.Is(err, ErrExitOverloaded) {
			status = "503 Service Unavailable"
		}
		_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	pair.SetUpstream(upstream)

	// Clean headers: remove Connection-nominated headers + all hop-by-hop + Proxy-Authorization
	cleanHopByHopHeaders(req.Header)
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	if req.URL.Path == "" {
		req.URL.Path = "/"
	}
	req.Host = targetHost
	req.Close = true
	req.Header.Set("Connection", "close")

	_ = c.SetDeadline(time.Now().Add(e.idleTimeout))
	_ = upstream.SetDeadline(time.Now().Add(e.idleTimeout))

	if err := req.Write(upstream); err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}

	// Read upstream response and force Connection: close on client response
	upBR := bufio.NewReaderSize(upstream, 16*1024)
	resp, err := http.ReadResponse(upBR, req)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer resp.Body.Close()

	cleanHopByHopHeaders(resp.Header)
	resp.Close = true
	resp.Header.Set("Connection", "close")

	cw := &countingWriter{
		ctx:     ctx,
		w:       c,
		slot:    slot,
		cfg:     cfg,
		lim:     slot.getSpeedLimiter(cfg.SpeedLimitKbps),
		inbound: false,
	}
	_ = resp.Write(cw)
}

func cleanHopByHopHeaders(h http.Header) {
	// Strip headers listed in Connection: ...
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func checkProxyBasicAuth(headerVal, expectedUser, expectedPass string) bool {
	if !strings.HasPrefix(headerVal, "Basic ") && !strings.HasPrefix(headerVal, "basic ") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(headerVal[6:]))
	if err != nil {
		return false
	}
	idx := strings.IndexByte(string(decoded), ':')
	if idx < 0 {
		return false
	}
	u := string(decoded[:idx])
	p := string(decoded[idx+1:])
	return constantTimeEqual(u, expectedUser) && constantTimeEqual(p, expectedPass)
}

var errQuotaExceeded = errors.New("proxy bandwidth quota exceeded")

type countingWriter struct {
	ctx     context.Context
	w       io.Writer
	slot    *portSlot
	cfg     *portConfig
	lim     *rate.Limiter
	inbound bool
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.cfg != nil && c.slot.quotaExceeded(c.cfg) {
		return 0, errQuotaExceeded
	}
	written := 0
	for written < len(p) {
		chunk := p[written:]
		if c.lim != nil {
			b := c.lim.Burst()
			if b > 0 && len(chunk) > b {
				chunk = chunk[:b]
			}
			if err := c.lim.WaitN(c.ctx, len(chunk)); err != nil {
				return written, err
			}
		}
		n, err := c.w.Write(chunk)
		if n > 0 {
			written += n
			if c.inbound {
				c.slot.bytesIn.Add(int64(n))
			} else {
				c.slot.bytesOut.Add(int64(n))
			}
			c.slot.dirty.Store(true)
			if c.cfg != nil && c.slot.quotaExceeded(c.cfg) {
				return written, errQuotaExceeded
			}
		}
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// relayBidirectional copies traffic in both directions with idle timeout, optional per-port speed/quota enforcement, and TCP half-close.
func (e *Engine) relayBidirectional(ctx context.Context, slot *portSlot, cfg *portConfig, pair *trackedPair, client *bufConn, upstream net.Conn) {
	lim := slot.getSpeedLimiter(cfg.SpeedLimitKbps)
	useLimitedCopy := lim != nil || cfg.BandwidthLimitBytes > 0

	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn, isClientToUpstream bool) {
		defer wg.Done()
		if useLimitedCopy {
			if exceeded := e.copyWithLimits(ctx, slot, cfg, dst, src, isClientToUpstream, lim); exceeded {
				pair.CloseAll()
				return
			}
		} else {
			var n int64
			if e.zeroCopy {
				// Allows Linux splice(2) via TCPConn.ReadFrom when buffers are drained
				var r io.Reader = src
				if bc, ok := src.(*bufConn); ok && bc.br.Buffered() == 0 {
					r = bc.Conn
				}
				var w io.Writer = dst
				if bc, ok := dst.(*bufConn); ok {
					w = bc.Conn
				}
				n, _ = io.Copy(w, r)
			} else {
				n = e.copyWithIdleTimeout(dst, src)
			}
			if n > 0 {
				if isClientToUpstream {
					slot.bytesIn.Add(n)
				} else {
					slot.bytesOut.Add(n)
				}
				slot.dirty.Store(true)
			}
		}
		// Half-close write side cleanly so the peer finishes flushing
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}

	go copySide(upstream, client, true)
	go copySide(client, upstream, false)
	wg.Wait()
}

// copyWithLimits relays traffic with real-time per-port bandwidth quota cutoff and shared Token Bucket speed limiting.
func (e *Engine) copyWithLimits(ctx context.Context, slot *portSlot, cfg *portConfig, dst, src net.Conn, isClientToUpstream bool, lim *rate.Limiter) bool {
	bufPtr := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufPtr)
	buf := *bufPtr
	if lim != nil {
		if b := lim.Burst(); b > 0 && b < len(buf) {
			buf = buf[:b]
		}
	}

	idle := e.idleTimeout
	for {
		curCfg := slot.cfg.Load()
		if curCfg == nil || !curCfg.Enabled || curCfg.isExpired(time.Now().UTC()) || slot.quotaExceeded(curCfg) {
			return true
		}
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if curLim := slot.getSpeedLimiter(curCfg.SpeedLimitKbps); curLim != nil {
				rem := nr
				for rem > 0 {
					take := rem
					if b := curLim.Burst(); b > 0 && take > b {
						take = b
					}
					if err := curLim.WaitN(ctx, take); err != nil {
						return false
					}
					rem -= take
				}
			}
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				if isClientToUpstream {
					slot.bytesIn.Add(int64(nw))
				} else {
					slot.bytesOut.Add(int64(nw))
				}
				slot.lastActivityUnix.Store(time.Now().Unix())
				slot.dirty.Store(true)
				if slot.quotaExceeded(curCfg) {
					return true
				}
			}
			if wErr != nil || nw != nr {
				return false
			}
		}
		if rErr != nil {
			return false
		}
	}
}

func (e *Engine) copyWithIdleTimeout(dst, src net.Conn) int64 {
	bufPtr := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bufPtr)
	buf := *bufPtr

	var total int64
	idle := e.idleTimeout
	for {
		if idle > 0 {
			_ = src.SetReadDeadline(time.Now().Add(idle))
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			if idle > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, wErr := dst.Write(buf[:nr])
			total += int64(nw)
			if wErr != nil || nw != nr {
				return total
			}
		}
		if rErr != nil {
			return total
		}
	}
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}
