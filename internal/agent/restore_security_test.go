package agent_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"v6node/internal/agent"
)

func TestVPNRestorePreservesIdentityKeyOnFailureAndAcceptsRestoreToken(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	var seenRestoreToken string
	hubMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/agent/restore" {
			var b bytes.Buffer
			_, _ = b.ReadFrom(r.Body)
			seenRestoreToken = b.String()
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid restore token"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer hubMock.Close()

	svc, err := agent.NewVPNService(ctx, agent.VPNConfig{
		DataDir:          dataDir,
		ListenHost:       "127.0.0.1",
		PortStart:        57000,
		MaxProxies:       5,
		ProcessRunner:    noopTunnelRunner{},
		SkipVersionCheck: true,
	})
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	defer svc.Close()

	origPub := svc.PublicKeyB64()
	origKeyDisk, err := os.ReadFile(filepath.Join(dataDir, "identity.key"))
	if err != nil {
		t.Fatalf("read identity.key: %v", err)
	}

	// Send restore via local HTTP handler using CLI's "restore_token" JSON key (M6)
	payload := `{"hub_url":"` + hubMock.URL + `","node_id":"node_test","restore_token":"tok_abc123"}`
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/restore", bytes.NewBufferString(payload))
	rec := httptest.NewRecorder()
	svc.LocalCLIHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on rejected restore, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !bytes.Contains([]byte(seenRestoreToken), []byte("tok_abc123")) {
		t.Fatalf("expected handler to forward restore_token to Hub, Hub saw: %q", seenRestoreToken)
	}

	// Verify identity.key in memory and on disk was NOT overwritten on failed restore (M6)
	if svc.PublicKeyB64() != origPub {
		t.Fatalf("in-memory pubKey changed after failed restore: before=%s after=%s", origPub, svc.PublicKeyB64())
	}
	afterKeyDisk, err := os.ReadFile(filepath.Join(dataDir, "identity.key"))
	if err != nil {
		t.Fatalf("read identity.key after: %v", err)
	}
	if !bytes.Equal(origKeyDisk, afterKeyDisk) {
		t.Fatalf("identity.key on disk was overwritten despite failed restore")
	}
}
