package relaytunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	return pub, priv
}

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestDualStackQUICAndTCPFallbackAndAuth(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	relayPub, relayPriv := genKey(t)
	exitPub, exitPriv := genKey(t)
	_, roguePriv := genKey(t)

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	// 1. Start Dual-Stack Relay Server (QUIC UDP + TLS/yamux TCP on same ephemeral port)
	srv, err := NewServer(ServerConfig{
		ListenAddr:   "127.0.0.1:0",
		RelayNodeID:  "relay_01",
		PrivKey:      relayPriv,
		PingInterval: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.SetAuthorizedExits([]AuthorizedExit{{
		ExitNodeID: "exit_win1",
		PubKey:     exitPub,
		Name:       "windows-1",
	}})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	var observedHost atomic.Value
	dialHandler := func(ctx context.Context, req DialRequest) (net.Conn, byte, string) {
		observedHost.Store(req.Host)
		if req.Host == "192.168.1.1" {
			return nil, StatusErrSSRF, "LAN target blocked"
		}
		if req.SlotID != "slot_50000" {
			return nil, StatusErrSlotNotFound, "unknown slot"
		}
		c, err := net.DialTimeout("tcp4", echoAddr, 2*time.Second)
		if err != nil {
			return nil, StatusErrDialFailed, err.Error()
		}
		return c, StatusOK, ""
	}

	// 2. Exit Client in AUTO mode -> MUST connect via QUIC (UDP) first!
	cli := NewClient(ClientConfig{
		ExitNodeID:       "exit_win1",
		PrivKey:          exitPriv,
		TransportMode:    TransportAuto,
		QUICProbeTimeout: 2 * time.Second,
		DialHandler:      dialHandler,
	})
	cli.SetRelays([]AssignedRelay{{
		RelayNodeID: "relay_01",
		RelayAddr:   srv.Addr(),
		RelayPubKey: relayPub,
	}})
	cli.Start(ctx)
	defer cli.Close()

	waitUntil := func(desc string, cond func() bool) {
		t.Helper()
		for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); {
			if cond() {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for: %s", desc)
	}

	waitUntil("exit_win1 online over QUIC", func() bool {
		st := srv.ExitStatus("exit_win1")
		return st.Connected && st.Transport == TransportQUIC
	})

	// Test bidirectional data over QUIC + verify unresolved hostname passed verbatim (zero DNS leak on Relay!)
	conn, err := srv.DialRelay(ctx, "exit_win1", "slot_50000", "unresolved-target.example.test", 443)
	if err != nil {
		t.Fatalf("DialRelay over QUIC: %v", err)
	}
	payload := "hello-over-quic-relay!"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write over quic: %v", err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(got) != payload {
		t.Fatalf("echo mismatch over QUIC: got %q want %q", string(got), payload)
	}
	if h, _ := observedHost.Load().(string); h != "unresolved-target.example.test" {
		t.Fatalf("expected verbatim domain on Exit, got %q", h)
	}

	// Verify SSRF error propagation from Exit Node
	_, err = srv.DialRelay(ctx, "exit_win1", "slot_50000", "192.168.1.1", 80)
	var de *DialError
	if !errors.As(err, &de) || de.Status != StatusErrSSRF {
		t.Fatalf("expected StatusErrSSRF from Exit, got: %v", err)
	}

	// 3. Test Auto-Fallback to TCP Pooled yamux when Relay only serves TCP (simulating UDP-blocked firewall!)
	enableQUICFalse := false
	srvTCPOnly, err := NewServer(ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		RelayNodeID: "relay_tcp",
		PrivKey:     relayPriv,
		EnableQUIC:  &enableQUICFalse,
	})
	if err != nil {
		t.Fatalf("NewServer TCP-only: %v", err)
	}
	srvTCPOnly.SetAuthorizedExits([]AuthorizedExit{{
		ExitNodeID: "exit_tcp_fb",
		PubKey:     exitPub,
	}})
	if err := srvTCPOnly.Start(ctx); err != nil {
		t.Fatalf("srvTCPOnly.Start: %v", err)
	}
	defer srvTCPOnly.Close()

	cliFB := NewClient(ClientConfig{
		ExitNodeID:       "exit_tcp_fb",
		PrivKey:          exitPriv,
		TransportMode:    TransportAuto,
		TCPPoolSize:      2,
		QUICProbeTimeout: 400 * time.Millisecond, // fast fallback in test
		DialHandler:      dialHandler,
	})
	cliFB.SetRelays([]AssignedRelay{{
		RelayNodeID: "relay_tcp",
		RelayAddr:   srvTCPOnly.Addr(),
		RelayPubKey: relayPub,
	}})
	cliFB.Start(ctx)
	defer cliFB.Close()

	waitUntil("exit_tcp_fb fallback to TCP pool", func() bool {
		st := srvTCPOnly.ExitStatus("exit_tcp_fb")
		return st.Connected && st.Transport == TransportTCP && st.SessionCount >= 2
	})

	conn2, err := srvTCPOnly.DialRelay(ctx, "exit_tcp_fb", "slot_50000", "fallback.example.test", 80)
	if err != nil {
		t.Fatalf("DialRelay over TCP fallback: %v", err)
	}
	msg2 := "hello-tcp-fallback"
	_, _ = conn2.Write([]byte(msg2))
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn2, got2); err != nil {
		t.Fatalf("read echo over TCP fallback: %v", err)
	}
	_ = conn2.Close()
	if string(got2) != msg2 {
		t.Fatalf("echo mismatch over TCP fallback: got %q", string(got2))
	}

	// 4. Security: Wrong pinned Relay public key MUST fail (anti-MITM)
	wrongPub, _ := genKey(t)
	cliMITM := NewClient(ClientConfig{
		ExitNodeID:       "exit_win1",
		PrivKey:          exitPriv,
		TransportMode:    TransportQUIC,
		QUICProbeTimeout: 1 * time.Second,
	})
	if err := cliMITM.connectAndServeQUIC(ctx, &relayWorker{
		relay: AssignedRelay{RelayNodeID: "relay_01", RelayAddr: srv.Addr(), RelayPubKey: wrongPub},
	}, 2*time.Second); err == nil || !strings.Contains(err.Error(), "MITM") {
		t.Fatalf("expected MITM rejection on wrong relay pubkey, got: %v", err)
	}

	// 5. Security: Unauthorized / Rogue Exit private key MUST be rejected by Relay
	cliRogue := NewClient(ClientConfig{
		ExitNodeID:       "exit_win1",
		PrivKey:          roguePriv,
		TransportMode:    TransportQUIC,
		QUICProbeTimeout: 1 * time.Second,
	})
	if err := cliRogue.connectAndServeQUIC(ctx, &relayWorker{
		relay: AssignedRelay{RelayNodeID: "relay_01", RelayAddr: srv.Addr(), RelayPubKey: relayPub},
	}, 2*time.Second); err == nil {
		t.Fatalf("expected rogue exit private key to be rejected")
	}

	// 6. Revoking exit from SetAuthorizedExits immediately disconnects it
	srv.SetAuthorizedExits(nil)
	waitUntil("revoked exit disconnected", func() bool {
		return !srv.ExitStatus("exit_win1").Connected
	})
}
