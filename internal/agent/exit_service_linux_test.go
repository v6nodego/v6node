//go:build linux

package agent

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"v6node/internal/model"
)

func TestExitIPv4OnlySocketStartup(t *testing.T) {
	// Force discovery to fail even on dual-stack CI hosts. Allow one 3s
	// discovery window plus startup overhead, but not two consecutive waits.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	svc, err := NewExitService(ctx, ExitConfig{DataDir: dir, Iface: "v6node-missing0"})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "agent.sock")
	ln, err := svc.ServeLocalSocket(ctx, sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var st model.NodeStatus
	if _, err := callDaemon(sock, http.MethodGet, "/agent/v1/status", nil, &st); err != nil {
		t.Fatal(err)
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("Exit socket startup exceeded budget: %v", err)
	}
	if st.Driver != "ipv4-only" || !st.IPv4Ready || st.IPv6MultiReady {
		t.Fatalf("unexpected fallback: driver=%s ipv4=%t multi=%t", st.Driver, st.IPv4Ready, st.IPv6MultiReady)
	}
}
