package relaytunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"
)

// MuxSession unifies QUIC (UDP) and TLS+yamux (TCP) multiplexed sessions behind one clean interface.
type MuxSession interface {
	OpenStream(ctx context.Context) (net.Conn, error)
	AcceptStream(ctx context.Context) (net.Conn, error)
	Transport() string
	RemoteAddr() net.Addr
	Close() error
	IsClosed() bool
	Done() <-chan struct{}
}

// DefaultQUICConfig returns production QUIC parameters tuned for NAT/Wi-Fi/4G relay tunnels.
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       45 * time.Second,
		KeepAlivePeriod:      15 * time.Second,
		MaxIncomingStreams:   4096,
		EnableDatagrams:      false,
	}
}

// DefaultYamuxConfig returns production yamux parameters for TCP TLS 1.3 fallback sessions.
func DefaultYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.ConnectionWriteTimeout = 15 * time.Second
	cfg.MaxStreamWindowSize = 512 * 1024
	cfg.LogOutput = io.Discard
	return cfg
}

// quicStreamConn adapts a quic.Stream into a full net.Conn with half-close (CloseWrite) support.
type quicStreamConn struct {
	stream    quic.Stream
	local     net.Addr
	remote    net.Addr
	closeOnce sync.Once
}

func newQUICStreamConn(s quic.Stream, local, remote net.Addr) *quicStreamConn {
	return &quicStreamConn{stream: s, local: local, remote: remote}
}

func (c *quicStreamConn) Read(p []byte) (int, error)         { return c.stream.Read(p) }
func (c *quicStreamConn) Write(p []byte) (int, error)        { return c.stream.Write(p) }
func (c *quicStreamConn) LocalAddr() net.Addr                { return c.local }
func (c *quicStreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *quicStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *quicStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *quicStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// CloseWrite sends FIN on the write half of the QUIC stream without cancelling reads.
func (c *quicStreamConn) CloseWrite() error {
	return c.stream.Close()
}

// Close terminates both send and receive directions of the QUIC stream so no goroutine blocks.
func (c *quicStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.stream.CancelRead(0)
		err = c.stream.Close()
	})
	return err
}

// quicMuxSession wraps a quic.Connection as a MuxSession.
type quicMuxSession struct {
	conn   quic.Connection
	closed atomic.Bool
}

func newQUICMuxSession(conn quic.Connection) *quicMuxSession {
	return &quicMuxSession{conn: conn}
}

func (s *quicMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return newQUICStreamConn(st, s.conn.LocalAddr(), s.conn.RemoteAddr()), nil
}

func (s *quicMuxSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	st, err := s.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return newQUICStreamConn(st, s.conn.LocalAddr(), s.conn.RemoteAddr()), nil
}

func (s *quicMuxSession) Transport() string    { return TransportQUIC }
func (s *quicMuxSession) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s *quicMuxSession) Done() <-chan struct{} {
	return s.conn.Context().Done()
}

func (s *quicMuxSession) IsClosed() bool {
	if s.closed.Load() {
		return true
	}
	select {
	case <-s.conn.Context().Done():
		return true
	default:
		return false
	}
}

func (s *quicMuxSession) Close() error {
	s.closed.Store(true)
	return s.conn.CloseWithError(0, "session closed")
}

// yamuxMuxSession wraps a *yamux.Session over TLS 1.3 TCP as a MuxSession.
type yamuxMuxSession struct {
	sess *yamux.Session
}

func newYamuxMuxSession(sess *yamux.Session) *yamuxMuxSession {
	return &yamuxMuxSession{sess: sess}
}

func (s *yamuxMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := s.sess.Open()
		ch <- res{c: c, err: err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (s *yamuxMuxSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := s.sess.Accept()
		ch <- res{c: c, err: err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *yamuxMuxSession) Transport() string     { return TransportTCP }
func (s *yamuxMuxSession) RemoteAddr() net.Addr  { return s.sess.RemoteAddr() }
func (s *yamuxMuxSession) Done() <-chan struct{} { return s.sess.CloseChan() }
func (s *yamuxMuxSession) IsClosed() bool        { return s.sess.IsClosed() }
func (s *yamuxMuxSession) Close() error          { return s.sess.Close() }
