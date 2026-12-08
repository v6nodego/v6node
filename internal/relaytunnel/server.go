package relaytunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// ErrExitOffline is returned when no active QUIC or TCP relay tunnel exists for the target Exit Node.
var ErrExitOffline = errors.New("exit node tunnel is offline")

// AuthorizedExit describes an Exit Node permitted by the Central Hub to connect to this Relay.
type AuthorizedExit struct {
	ExitNodeID string
	PubKey     ed25519.PublicKey
	Name       string
}

// ExitConnStatus summarizes the live tunnel state of an Exit Node connected to this Relay.
type ExitConnStatus struct {
	ExitNodeID   string `json:"exit_node_id"`
	Connected    bool   `json:"connected"`
	Transport    string `json:"transport,omitempty"` // quic | tcp
	LatencyMs    int64  `json:"latency_ms,omitempty"`
	SessionCount int    `json:"session_count"`
	ActiveConns  int64  `json:"active_conns,omitempty"`
	RemoteIP     string `json:"remote_ip,omitempty"`
}

// ServerConfig configures the Dual-Stack (QUIC UDP + TLS/yamux TCP) tunnel listener on a Relay Node.
type ServerConfig struct {
	ListenAddr   string // e.g. "0.0.0.0:8443" (uses same port for UDP QUIC and TCP TLS)
	RelayNodeID  string
	PrivKey      ed25519.PrivateKey
	EnableQUIC   *bool // default true
	EnableTCP    *bool // default true
	DialTimeout  time.Duration
	PingInterval time.Duration
	Logger       *slog.Logger
	OnChange     func(exitNodeID string, connected bool)
}

type registeredSession struct {
	id          uint64
	exitNodeID  string
	poolIndex   int
	epoch       int64
	mux         MuxSession
	connectedAt time.Time
	latencyMs   atomic.Int64
}

// Server accepts outbound QUIC (UDP) and TLS 1.3 + yamux (TCP) connections from authorized Exit Nodes.
type Server struct {
	cfg      ServerConfig
	logger   *slog.Logger
	tlsCfg   *tls.Config
	nextID   atomic.Uint64
	rrCursor atomic.Uint64

	authMu sync.RWMutex
	peers  map[string]AuthorizedExit

	sessMu   sync.RWMutex
	sessions map[string][]*registeredSession // exitNodeID -> active sessions

	lnMu    sync.Mutex
	tcpLn   net.Listener
	quicLn  *quic.Listener
	udpConn *net.UDPConn
	tcpAddr string
	udpAddr string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewServer creates a Dual-Stack Relay tunnel Server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:8443"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 20 * time.Second
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tlsCfg, err := GenerateSelfSignedTLSConfig(cfg.PrivKey)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:      cfg,
		logger:   logger,
		tlsCfg:   tlsCfg,
		peers:    make(map[string]AuthorizedExit),
		sessions: make(map[string][]*registeredSession),
	}, nil
}

// SetRelayNodeID updates the Relay Node's ID (called once enrolled with Hub).
func (s *Server) SetRelayNodeID(id string) {
	s.authMu.Lock()
	s.cfg.RelayNodeID = id
	s.authMu.Unlock()
}

func (s *Server) relayNodeID() string {
	s.authMu.RLock()
	defer s.authMu.RUnlock()
	return s.cfg.RelayNodeID
}

// SetAuthorizedExits atomically replaces the Exit Node allowlist and disconnects revoked or rekeyed exits.
func (s *Server) SetAuthorizedExits(peers []AuthorizedExit) {
	newMap := make(map[string]AuthorizedExit, len(peers))
	for _, p := range peers {
		if p.ExitNodeID != "" && len(p.PubKey) == ed25519.PublicKeySize {
			pk := make(ed25519.PublicKey, ed25519.PublicKeySize)
			copy(pk, p.PubKey)
			p.PubKey = pk
			newMap[p.ExitNodeID] = p
		}
	}

	var toDisconnect []string
	s.authMu.Lock()
	for id, old := range s.peers {
		nw, ok := newMap[id]
		if !ok || !bytes.Equal(old.PubKey, nw.PubKey) {
			toDisconnect = append(toDisconnect, id)
		}
	}
	s.peers = newMap
	s.authMu.Unlock()

	for _, id := range toDisconnect {
		s.DisconnectExit(id)
	}
}

func (s *Server) lookupPeer(exitNodeID string) (ed25519.PublicKey, bool) {
	s.authMu.RLock()
	defer s.authMu.RUnlock()
	p, ok := s.peers[exitNodeID]
	if !ok {
		return nil, false
	}
	return p.PubKey, true
}

// DisconnectExit closes all active sessions for exitNodeID.
func (s *Server) DisconnectExit(exitNodeID string) {
	s.sessMu.Lock()
	list := s.sessions[exitNodeID]
	delete(s.sessions, exitNodeID)
	s.sessMu.Unlock()
	for _, rs := range list {
		_ = rs.mux.Close()
	}
	if len(list) > 0 && s.cfg.OnChange != nil {
		go s.cfg.OnChange(exitNodeID, false)
	}
}

// Start binds the TCP (TLS+yamux) and UDP (QUIC) listeners and begins accepting Exit Nodes.
func (s *Server) Start(parent context.Context) error {
	enableTCP := s.cfg.EnableTCP == nil || *s.cfg.EnableTCP
	enableQUIC := s.cfg.EnableQUIC == nil || *s.cfg.EnableQUIC
	if !enableTCP && !enableQUIC {
		return errors.New("relay tunnel server requires at least one of TCP or QUIC enabled")
	}

	s.ctx, s.cancel = context.WithCancel(parent)
	listenAddr := s.cfg.ListenAddr

	s.lnMu.Lock()
	defer s.lnMu.Unlock()

	if enableTCP {
		rawTCP, err := net.Listen("tcp", listenAddr)
		if err != nil {
			s.cancel()
			return fmt.Errorf("relay tcp listen %s: %w", listenAddr, err)
		}
		s.tcpLn = rawTCP
		s.tcpAddr = rawTCP.Addr().String()
		// If ListenAddr used ephemeral port :0, reuse the exact bound port for UDP QUIC!
		listenAddr = s.tcpAddr
	}

	if enableQUIC {
		udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
		if err != nil {
			s.closeListenersLocked()
			s.cancel()
			return fmt.Errorf("relay udp resolve %s: %w", listenAddr, err)
		}
		uc, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			s.closeListenersLocked()
			s.cancel()
			return fmt.Errorf("relay udp listen %s: %w", listenAddr, err)
		}
		ql, err := quic.Listen(uc, s.tlsCfg.Clone(), DefaultQUICConfig())
		if err != nil {
			_ = uc.Close()
			s.closeListenersLocked()
			s.cancel()
			return fmt.Errorf("relay quic listen %s: %w", listenAddr, err)
		}
		s.udpConn = uc
		s.quicLn = ql
		s.udpAddr = ql.Addr().String()
	}

	if s.tcpLn != nil {
		tcpLn := s.tcpLn
		runCtx := s.ctx
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptTCPLoop(runCtx, tcpLn)
		}()
	}
	if s.quicLn != nil {
		quicLn := s.quicLn
		runCtx := s.ctx
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.acceptQUICLoop(runCtx, quicLn)
		}()
	}

	runCtx := s.ctx
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.pingLoop(runCtx)
	}()

	s.logger.Info("relay tunnel server started", "tcp", s.tcpAddr, "quic", s.udpAddr)
	return nil
}

// Addr returns the bound listener address (TCP or QUIC).
func (s *Server) Addr() string {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.udpAddr != "" {
		return s.udpAddr
	}
	return s.tcpAddr
}

func (s *Server) closeListenersLocked() {
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
		s.tcpLn = nil
	}
	if s.quicLn != nil {
		_ = s.quicLn.Close()
		s.quicLn = nil
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
		s.udpConn = nil
	}
}

// Close shuts down all listeners and active Exit Node sessions.
func (s *Server) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	s.lnMu.Lock()
	s.closeListenersLocked()
	s.lnMu.Unlock()

	s.sessMu.Lock()
	all := s.sessions
	s.sessions = make(map[string][]*registeredSession)
	s.sessMu.Unlock()
	for _, list := range all {
		for _, rs := range list {
			_ = rs.mux.Close()
		}
	}
	s.wg.Wait()
	return nil
}

func (s *Server) acceptQUICLoop(ctx context.Context, ql *quic.Listener) {
	for {
		conn, err := ql.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleQUICConn(ctx, conn)
	}
}

func (s *Server) handleQUICConn(ctx context.Context, conn quic.Connection) {
	authCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// Control stream opened by Relay Server (writes RelayChallenge first, triggering Client AcceptStream with 0 deadlock)
	ctrlStream, err := conn.OpenStreamSync(authCtx)
	if err != nil {
		_ = conn.CloseWithError(1, "open auth stream failed")
		return
	}
	ekm, err := ExportChannelBinding(conn.ConnectionState().TLS)
	if err != nil {
		_ = ctrlStream.Close()
		_ = conn.CloseWithError(1, "channel binding failed")
		return
	}
	ea, err := ServerHandshake(ctrlStream, ekm, s.relayNodeID(), s.cfg.PrivKey, s.lookupPeer)
	_ = ctrlStream.Close()
	if err != nil {
		s.logger.Warn("relay quic auth rejected", "remote", conn.RemoteAddr().String(), "err", err)
		_ = conn.CloseWithError(2, "auth rejected")
		return
	}

	mux := newQUICMuxSession(conn)
	s.registerAndWait(ctx, ea, mux)
}

func (s *Server) acceptTCPLoop(ctx context.Context, ln net.Listener) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.handleTCPConn(ctx, rawConn)
	}
}

func (s *Server) handleTCPConn(ctx context.Context, rawConn net.Conn) {
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Server(rawConn, s.tlsCfg.Clone())
	authCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	err := tlsConn.HandshakeContext(authCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	ekm, err := ExportChannelBinding(tlsConn.ConnectionState())
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	ea, err := ServerHandshake(tlsConn, ekm, s.relayNodeID(), s.cfg.PrivKey, s.lookupPeer)
	if err != nil {
		s.logger.Warn("relay tcp auth rejected", "remote", rawConn.RemoteAddr().String(), "err", err)
		_ = tlsConn.Close()
		return
	}

	ys, err := yamux.Client(tlsConn, DefaultYamuxConfig())
	if err != nil {
		_ = tlsConn.Close()
		return
	}
	mux := newYamuxMuxSession(ys)
	s.registerAndWait(ctx, ea, mux)
}

func (s *Server) registerAndWait(ctx context.Context, ea ExitAuth, mux MuxSession) {
	rs := &registeredSession{
		id:          s.nextID.Add(1),
		exitNodeID:  ea.ExitNodeID,
		poolIndex:   ea.PoolIndex,
		epoch:       ea.SessionEpoch,
		mux:         mux,
		connectedAt: time.Now().UTC(),
	}

	var toClose []*registeredSession
	wasOnline := false

	s.sessMu.Lock()
	existing := s.sessions[ea.ExitNodeID]
	wasOnline = len(existing) > 0
	var kept []*registeredSession
	for _, old := range existing {
		// Supersede older sessions sharing the same (transport, poolIndex) or older epoch with same transport
		if old.mux.IsClosed() {
			continue
		}
		if old.mux.Transport() == mux.Transport() && old.poolIndex == ea.PoolIndex {
			if old.epoch > ea.SessionEpoch {
				// Incoming session is stale
				s.sessMu.Unlock()
				_ = mux.Close()
				return
			}
			toClose = append(toClose, old)
			continue
		}
		kept = append(kept, old)
	}
	kept = append(kept, rs)
	s.sessions[ea.ExitNodeID] = kept
	s.sessMu.Unlock()

	for _, old := range toClose {
		_ = old.mux.Close()
	}

	s.logger.Info("exit node tunnel connected",
		"exit_node_id", ea.ExitNodeID,
		"transport", mux.Transport(),
		"pool_idx", ea.PoolIndex,
		"remote", mux.RemoteAddr().String())

	// Initial ping to populate RTT latency quickly
	go s.pingSession(ctx, rs)

	if !wasOnline && s.cfg.OnChange != nil {
		go s.cfg.OnChange(ea.ExitNodeID, true)
	}

	select {
	case <-mux.Done():
	case <-ctx.Done():
	}

	// Clean up this session
	stillOnline := false
	s.sessMu.Lock()
	cur := s.sessions[ea.ExitNodeID]
	var rem []*registeredSession
	for _, item := range cur {
		if item.id != rs.id && !item.mux.IsClosed() {
			rem = append(rem, item)
		}
	}
	if len(rem) == 0 {
		delete(s.sessions, ea.ExitNodeID)
	} else {
		s.sessions[ea.ExitNodeID] = rem
		stillOnline = true
	}
	s.sessMu.Unlock()
	_ = mux.Close()

	s.logger.Info("exit node tunnel disconnected",
		"exit_node_id", ea.ExitNodeID,
		"transport", mux.Transport(),
		"remaining_sessions", len(rem))

	if !stillOnline && s.cfg.OnChange != nil {
		go s.cfg.OnChange(ea.ExitNodeID, false)
	}
}

func (s *Server) pickSession(exitNodeID string) *registeredSession {
	s.sessMu.RLock()
	list := s.sessions[exitNodeID]
	if len(list) == 0 {
		s.sessMu.RUnlock()
		return nil
	}
	var quicSess, tcpSess []*registeredSession
	for _, rs := range list {
		if rs.mux.IsClosed() {
			continue
		}
		if rs.mux.Transport() == TransportQUIC {
			quicSess = append(quicSess, rs)
		} else {
			tcpSess = append(tcpSess, rs)
		}
	}
	s.sessMu.RUnlock()

	// Prefer QUIC sessions (no HoL blocking); fall back to TCP pool round-robin.
	pool := quicSess
	if len(pool) == 0 {
		pool = tcpSess
	}
	if len(pool) == 0 {
		return nil
	}
	idx := s.rrCursor.Add(1) % uint64(len(pool))
	return pool[idx]
}

// DialRelay implements proxyengine.RelayDialer: opens a fresh stream to exitNodeID and sends a DIAL frame.
// Target domain names are passed verbatim so DNS is NEVER resolved on the Relay Node.
func (s *Server) DialRelay(ctx context.Context, exitNodeID, slotID, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid destination port %d", port)
	}
	if host == "" {
		return nil, errors.New("empty destination host")
	}

	rs := s.pickSession(exitNodeID)
	if rs == nil {
		return nil, ErrExitOffline
	}

	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.DialTimeout)
	defer cancel()

	st, err := rs.mux.OpenStream(dialCtx)
	if err != nil {
		// Retry once on another session in the pool if available
		if rs2 := s.pickSession(exitNodeID); rs2 != nil && rs2.id != rs.id {
			st, err = rs2.mux.OpenStream(dialCtx)
		}
		if err != nil {
			return nil, fmt.Errorf("open relay stream to %s: %w", exitNodeID, err)
		}
	}

	if dl, ok := dialCtx.Deadline(); ok {
		_ = st.SetDeadline(dl)
	}
	if err := WriteDialRequest(st, DialRequest{
		Cmd:    CmdDial,
		SlotID: slotID,
		Host:   host,
		Port:   uint16(port),
	}); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("write dial request: %w", err)
	}

	resp, err := ReadDialResponse(st)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("read dial response: %w", err)
	}
	_ = st.SetDeadline(time.Time{})

	if resp.Status != StatusOK {
		_ = st.Close()
		return nil, &DialError{Status: resp.Status, Message: resp.Message}
	}
	return st, nil
}

func (s *Server) pingLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sessMu.RLock()
			var list []*registeredSession
			for _, arr := range s.sessions {
				list = append(list, arr...)
			}
			s.sessMu.RUnlock()
			for _, rs := range list {
				go s.pingSession(ctx, rs)
			}
		}
	}
}

func (s *Server) pingSession(parentCtx context.Context, rs *registeredSession) {
	if rs.mux.IsClosed() {
		return
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	start := time.Now()
	st, err := rs.mux.OpenStream(ctx)
	if err != nil {
		return
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	if err := WriteDialRequest(st, DialRequest{Cmd: CmdPing}); err != nil {
		return
	}
	if resp, err := ReadDialResponse(st); err == nil && resp.Status == StatusOK {
		ms := time.Since(start).Milliseconds()
		if ms <= 0 {
			ms = 1
		}
		rs.latencyMs.Store(ms)
	}
}

// ExitStatus returns live connectivity metrics for exitNodeID.
func (s *Server) ExitStatus(exitNodeID string) ExitConnStatus {
	st := ExitConnStatus{ExitNodeID: exitNodeID}
	s.sessMu.RLock()
	list := s.sessions[exitNodeID]
	var active []*registeredSession
	for _, rs := range list {
		if !rs.mux.IsClosed() {
			active = append(active, rs)
		}
	}
	s.sessMu.RUnlock()

	if len(active) == 0 {
		return st
	}
	st.Connected = true
	st.SessionCount = len(active)
	best := active[0]
	for _, rs := range active {
		if rs.mux.Transport() == TransportQUIC {
			best = rs
			break
		}
	}
	st.Transport = best.mux.Transport()
	st.LatencyMs = best.latencyMs.Load()
	if best.mux.RemoteAddr() != nil {
		host, _, err := net.SplitHostPort(best.mux.RemoteAddr().String())
		if err == nil {
			st.RemoteIP = host
		} else {
			st.RemoteIP = best.mux.RemoteAddr().String()
		}
	}
	return st
}

// AllExitStatuses returns live status for all currently connected Exit Nodes.
func (s *Server) AllExitStatuses() []ExitConnStatus {
	s.sessMu.RLock()
	ids := make([]string, 0, len(s.sessions))
	for id := range s.sessions {
		ids = append(ids, id)
	}
	s.sessMu.RUnlock()
	sort.Strings(ids)
	out := make([]ExitConnStatus, 0, len(ids))
	for _, id := range ids {
		if st := s.ExitStatus(id); st.Connected {
			out = append(out, st)
		}
	}
	return out
}

// ConnectedExitCount returns the number of distinct Exit Nodes currently connected.
func (s *Server) ConnectedExitCount() int {
	return len(s.AllExitStatuses())
}
