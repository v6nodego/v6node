package relaytunnel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// AssignedRelay defines a Relay Node that an Exit Node should maintain an outbound tunnel to.
type AssignedRelay struct {
	RelayNodeID string
	RelayAddr   string // e.g. "103.1.2.3:8443" or "relay01.domain.com:8443"
	RelayPubKey ed25519.PublicKey
}

// DialHandler dials the target internet host:port from the Exit Node's NIC according to req.SlotID.
// On failure, it returns a non-zero relaytunnel StatusErr* code and human-readable message.
type DialHandler func(ctx context.Context, req DialRequest) (net.Conn, byte, string)

// ClientStatus summarizes the Exit Node's current outbound tunnel connectivity to Relay Node(s).
type ClientStatus struct {
	Connected   bool   `json:"connected"`
	RelayNodeID string `json:"relay_node_id,omitempty"`
	RelayAddr   string `json:"relay_addr,omitempty"`
	Transport   string `json:"transport,omitempty"` // quic | tcp
	LastError   string `json:"last_error,omitempty"`
}

// ClientConfig configures the Exit Node's Dual-Stack (QUIC-first + TCP Pooled yamux fallback) client.
type ClientConfig struct {
	ExitNodeID          string
	PrivKey             ed25519.PrivateKey
	TransportMode       string // auto (default) | quic | tcp
	TCPPoolSize         int    // default 2 (parallel TLS+yamux sessions when in TCP fallback)
	QUICProbeTimeout    time.Duration
	QUICUpgradeInterval time.Duration
	IdleTimeout         time.Duration
	DialHandler         DialHandler
	Logger              *slog.Logger
}

type relayWorker struct {
	relay  AssignedRelay
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.RWMutex
	connected bool
	transport string
	lastErr   string
}

// Client manages persistent outbound Dual-Stack tunnels from an Exit Node to assigned Relay Nodes.
type Client struct {
	cfg    ClientConfig
	logger *slog.Logger
	epoch  atomic.Int64

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	workers map[string]*relayWorker
}

// NewClient constructs a Dual-Stack Relay tunnel client for an Exit Node.
func NewClient(cfg ClientConfig) *Client {
	mode := strings.ToLower(strings.TrimSpace(cfg.TransportMode))
	if mode != TransportQUIC && mode != TransportTCP {
		mode = TransportAuto
	}
	cfg.TransportMode = mode
	if cfg.TCPPoolSize <= 0 {
		cfg.TCPPoolSize = 2
	}
	if cfg.TCPPoolSize > 4 {
		cfg.TCPPoolSize = 4
	}
	if cfg.QUICProbeTimeout <= 0 {
		cfg.QUICProbeTimeout = 2500 * time.Millisecond
	}
	if cfg.QUICUpgradeInterval <= 0 {
		cfg.QUICUpgradeInterval = 5 * time.Minute
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Client{
		cfg:     cfg,
		logger:  logger,
		workers: make(map[string]*relayWorker),
	}
}

// SetExitNodeID updates the Exit Node ID after enrollment.
func (c *Client) SetExitNodeID(id string) {
	c.mu.Lock()
	c.cfg.ExitNodeID = id
	c.mu.Unlock()
}

func (c *Client) exitNodeID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.ExitNodeID
}

// Start initializes the client lifecycle context. Call SetRelays before or after Start.
func (c *Client) Start(parent context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx != nil {
		return
	}
	c.ctx, c.cancel = context.WithCancel(parent)
	for _, w := range c.workers {
		if w.cancel == nil {
			wctx, wcancel := context.WithCancel(c.ctx)
			w.cancel = wcancel
			w.done = make(chan struct{})
			go c.runRelayWorker(wctx, w)
		}
	}
}

// Close terminates all outbound relay workers and waits for clean shutdown.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.cancel != nil {
		c.cancel()
	}
	list := make([]*relayWorker, 0, len(c.workers))
	for _, w := range c.workers {
		if w.cancel != nil {
			w.cancel()
		}
		list = append(list, w)
	}
	c.workers = make(map[string]*relayWorker)
	c.mu.Unlock()

	for _, w := range list {
		if w.done != nil {
			<-w.done
		}
	}
	return nil
}

// SetRelays reconciles the active outbound Relay tunnels without disrupting unchanged relays.
func (c *Client) SetRelays(relays []AssignedRelay) {
	desired := make(map[string]AssignedRelay, len(relays))
	for _, r := range relays {
		if r.RelayNodeID == "" || strings.TrimSpace(r.RelayAddr) == "" || len(r.RelayPubKey) != ed25519.PublicKeySize {
			continue
		}
		pk := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pk, r.RelayPubKey)
		r.RelayPubKey = pk
		desired[r.RelayNodeID] = r
	}

	var toStop []*relayWorker

	c.mu.Lock()
	for id, w := range c.workers {
		nr, ok := desired[id]
		if !ok || w.relay.RelayAddr != nr.RelayAddr || !bytes.Equal(w.relay.RelayPubKey, nr.RelayPubKey) {
			if w.cancel != nil {
				w.cancel()
			}
			toStop = append(toStop, w)
			delete(c.workers, id)
		}
	}
	for id, r := range desired {
		if _, exists := c.workers[id]; exists {
			continue
		}
		w := &relayWorker{relay: r}
		c.workers[id] = w
		if c.ctx != nil {
			wctx, wcancel := context.WithCancel(c.ctx)
			w.cancel = wcancel
			w.done = make(chan struct{})
			go c.runRelayWorker(wctx, w)
		}
	}
	c.mu.Unlock()

	for _, w := range toStop {
		if w.done != nil {
			<-w.done
		}
	}
}

// Status returns the primary live relay tunnel status.
func (c *Client) Status() ClientStatus {
	c.mu.Lock()
	workers := make([]*relayWorker, 0, len(c.workers))
	for _, w := range c.workers {
		workers = append(workers, w)
	}
	c.mu.Unlock()

	var fallback ClientStatus
	for _, w := range workers {
		w.mu.RLock()
		st := ClientStatus{
			Connected:   w.connected,
			RelayNodeID: w.relay.RelayNodeID,
			RelayAddr:   w.relay.RelayAddr,
			Transport:   w.transport,
			LastError:   w.lastErr,
		}
		w.mu.RUnlock()
		if st.Connected {
			return st
		}
		if fallback.RelayNodeID == "" {
			fallback = st
		}
	}
	return fallback
}

func (c *Client) nextEpoch() int64 {
	now := time.Now().UnixNano()
	for {
		prev := c.epoch.Load()
		next := now
		if next <= prev {
			next = prev + 1
		}
		if c.epoch.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func (c *Client) setWorkerState(w *relayWorker, connected bool, transport, lastErr string) {
	w.mu.Lock()
	w.connected = connected
	w.transport = transport
	w.lastErr = lastErr
	w.mu.Unlock()
}

func (c *Client) runRelayWorker(ctx context.Context, w *relayWorker) {
	defer close(w.done)

	backoff := 1 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		if ctx.Err() != nil {
			c.setWorkerState(w, false, "", "")
			return
		}
		if c.exitNodeID() == "" {
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}

		start := time.Now()
		var err error
		switch c.cfg.TransportMode {
		case TransportQUIC:
			err = c.connectAndServeQUIC(ctx, w, 10*time.Second)
		case TransportTCP:
			err = c.connectAndServeTCPPool(ctx, w, false)
		default: // TransportAuto: try QUIC UDP first (fast probe), auto-fallback to TCP TLS+Pooled yamux!
			err = c.connectAndServeQUIC(ctx, w, c.cfg.QUICProbeTimeout)
			if err != nil && ctx.Err() == nil && time.Since(start) < c.cfg.QUICProbeTimeout+2*time.Second {
				c.logger.Info("QUIC unavailable; falling back to TLS 1.3 + Pooled yamux (TCP)",
					"relay_id", w.relay.RelayNodeID, "relay_addr", w.relay.RelayAddr, "quic_err", err)
				err = c.connectAndServeTCPPool(ctx, w, true)
			}
		}

		c.setWorkerState(w, false, "", errString(err))
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 20*time.Second {
			backoff = 1 * time.Second
		}
		jitter := time.Duration(float64(backoff) * (0.7 + rand.Float64()*0.6))
		c.logger.Warn("relay tunnel disconnected; reconnecting",
			"relay_id", w.relay.RelayNodeID, "err", err, "retry_in", jitter.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return
		case <-time.After(jitter):
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) connectAndServeQUIC(ctx context.Context, w *relayWorker, dialTimeout time.Duration) error {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	qCfg := DefaultQUICConfig()
	qCfg.HandshakeIdleTimeout = dialTimeout
	conn, err := quic.DialAddr(dialCtx, w.relay.RelayAddr, BuildClientTLSConfig(), qCfg)
	if err != nil {
		return fmt.Errorf("quic dial %s: %w", w.relay.RelayAddr, err)
	}
	defer conn.CloseWithError(0, "exit closing")

	// Relay Server opens the control stream and writes RelayChallenge immediately
	ctrlStream, err := conn.AcceptStream(dialCtx)
	if err != nil {
		return fmt.Errorf("quic accept auth stream: %w", err)
	}
	ekm, err := ExportChannelBinding(conn.ConnectionState().TLS)
	if err != nil {
		_ = ctrlStream.Close()
		return err
	}
	if err := ClientHandshake(ctrlStream, ekm, w.relay.RelayNodeID, w.relay.RelayPubKey, c.exitNodeID(), c.cfg.PrivKey, TransportQUIC, 0, c.nextEpoch()); err != nil {
		_ = ctrlStream.Close()
		return err
	}
	_ = ctrlStream.Close()

	mux := newQUICMuxSession(conn)
	c.setWorkerState(w, true, TransportQUIC, "")
	c.logger.Info("connected to relay via QUIC (UDP)", "relay_id", w.relay.RelayNodeID, "relay_addr", w.relay.RelayAddr)
	return c.serveMuxStreams(ctx, mux)
}

func (c *Client) dialOneTCPSession(ctx context.Context, w *relayWorker, poolIdx int) (MuxSession, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", w.relay.RelayAddr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", w.relay.RelayAddr, err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tlsConn := tls.Client(rawConn, BuildClientTLSConfig())
	hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", w.relay.RelayAddr, err)
	}
	ekm, err := ExportChannelBinding(tlsConn.ConnectionState())
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if err := ClientHandshake(tlsConn, ekm, w.relay.RelayNodeID, w.relay.RelayPubKey, c.exitNodeID(), c.cfg.PrivKey, TransportTCP, poolIdx, c.nextEpoch()); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	ys, err := yamux.Server(tlsConn, DefaultYamuxConfig())
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	return newYamuxMuxSession(ys), nil
}

// connectAndServeTCPPool establishes K parallel TLS 1.3 + yamux connections to mitigate TCP HoL blocking.
// When periodicQUICProbe is true (auto mode), it exits cleanly once QUIC becomes reachable again so the
// outer loop upgrades back to QUIC seamlessly.
func (c *Client) connectAndServeTCPPool(ctx context.Context, w *relayWorker, periodicQUICProbe bool) error {
	// Establish slot #0 first so we fail fast if relay is completely unreachable or auth fails
	first, err := c.dialOneTCPSession(ctx, w, 0)
	if err != nil {
		return err
	}
	c.setWorkerState(w, true, TransportTCP, "")
	c.logger.Info("connected to relay via TLS 1.3 + Pooled yamux (TCP)",
		"relay_id", w.relay.RelayNodeID, "relay_addr", w.relay.RelayAddr, "pool_size", c.cfg.TCPPoolSize)

	poolCtx, poolCancel := context.WithCancel(ctx)
	defer poolCancel()

	var wg sync.WaitGroup
	var active atomic.Int32
	active.Store(1)

	// Slot #0 runner
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer first.Close()
		_ = c.serveMuxStreams(poolCtx, first)
		if active.Add(-1) == 0 {
			poolCancel()
		}
	}()

	// Auxiliary pool slots (1..K-1) for HoL reduction
	for i := 1; i < c.cfg.TCPPoolSize; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			for poolCtx.Err() == nil {
				sess, err := c.dialOneTCPSession(poolCtx, w, idx)
				if err != nil {
					select {
					case <-poolCtx.Done():
						return
					case <-time.After(3 * time.Second):
						continue
					}
				}
				active.Add(1)
				_ = c.serveMuxStreams(poolCtx, sess)
				_ = sess.Close()
				if active.Add(-1) == 0 {
					poolCancel()
					return
				}
				select {
				case <-poolCtx.Done():
					return
				case <-time.After(2 * time.Second):
				}
			}
		}()
	}

	// Optional periodic upgrade probe back to QUIC (only in auto mode)
	if periodicQUICProbe && c.cfg.QUICUpgradeInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(c.cfg.QUICUpgradeInterval)
			defer t.Stop()
			for {
				select {
				case <-poolCtx.Done():
					return
				case <-t.C:
					// Cancel TCP pool cleanly so outer loop retries QUIC first
					c.logger.Debug("probing upgrade from TCP fallback back to QUIC", "relay_id", w.relay.RelayNodeID)
					poolCancel()
					return
				}
			}
		}()
	}

	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("tcp relay pool closed")
}

func (c *Client) serveMuxStreams(ctx context.Context, mux MuxSession) error {
	for {
		st, err := mux.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go c.handleStream(ctx, st)
	}
}

func (c *Client) handleStream(ctx context.Context, st net.Conn) {
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(15 * time.Second))
	req, err := ReadDialRequest(st)
	if err != nil {
		return
	}

	switch req.Cmd {
	case CmdPing:
		_ = WriteDialResponse(st, StatusOK, "")
		return

	case CmdDial:
		if c.cfg.DialHandler == nil {
			_ = WriteDialResponse(st, StatusErrGeneric, "dial handler not configured")
			return
		}
		dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		upstream, status, errMsg := c.cfg.DialHandler(dialCtx, req)
		cancel()
		if status != StatusOK || upstream == nil {
			if status == StatusOK {
				status = StatusErrDialFailed
			}
			_ = WriteDialResponse(st, status, errMsg)
			return
		}
		defer upstream.Close()
		if err := WriteDialResponse(st, StatusOK, ""); err != nil {
			return
		}
		_ = st.SetDeadline(time.Time{})
		bidirectionalCopy(st, upstream, c.cfg.IdleTimeout)
	default:
		_ = WriteDialResponse(st, StatusErrGeneric, "unknown command")
	}
}

func bidirectionalCopy(a, b net.Conn, idleTimeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if idleTimeout > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				if idleTimeout > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
