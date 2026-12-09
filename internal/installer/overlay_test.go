package installer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOverlayStampReadAndCleanCopy(t *testing.T) {
	dir := t.TempDir()
	baseData := append([]byte("MZ\x90\x00FAKE_PE_BINARY_PAYLOAD_"), bytes.Repeat([]byte{0xAB}, 4096)...)
	basePath := filepath.Join(dir, "base.exe")
	if err := os.WriteFile(basePath, baseData, 0o755); err != nil {
		t.Fatalf("write base: %v", err)
	}

	// Base binary has no trailer
	cfg0, clean0, err := ReadSelfConfig(basePath)
	if err != nil || cfg0 != nil || clean0 != int64(len(baseData)) {
		t.Fatalf("expected no trailer on base binary, got cfg=%+v clean=%d err=%v", cfg0, clean0, err)
	}

	wantCfg := EmbeddedExitConfig{
		HubURL:         "https://hub.example.com/",
		EnrollToken:    "tok_secret_reusable_12345",
		RelayTransport: "quic",
		InstallMode:    "auto",
		InstallerName:  "Van-phong-HN",
	}

	// Stamp twice -> identical deterministic SHA-256!
	stampOnce := func() []byte {
		f, err := os.Open(basePath)
		if err != nil {
			t.Fatalf("open base: %v", err)
		}
		defer f.Close()
		wantSize, err := StampedSize(f, wantCfg)
		if err != nil {
			t.Fatalf("StampedSize: %v", err)
		}
		var out bytes.Buffer
		n, err := StampStream(&out, f, wantCfg)
		if err != nil {
			t.Fatalf("StampStream: %v", err)
		}
		if n != wantSize || int64(out.Len()) != wantSize {
			t.Fatalf("size mismatch: wrote=%d buf=%d want=%d", n, out.Len(), wantSize)
		}
		return out.Bytes()
	}

	b1 := stampOnce()
	b2 := stampOnce()
	if sha256.Sum256(b1) != sha256.Sum256(b2) {
		t.Fatalf("expected deterministic identical SHA-256 across re-stamps")
	}

	stampedPath := filepath.Join(dir, "v6node-exit-hn.exe")
	if err := os.WriteFile(stampedPath, b1, 0o755); err != nil {
		t.Fatalf("write stamped: %v", err)
	}

	// Read back embedded config
	gotCfg, cleanSize, err := ReadSelfConfig(stampedPath)
	if err != nil || gotCfg == nil {
		t.Fatalf("ReadSelfConfig failed: cfg=%+v err=%v", gotCfg, err)
	}
	if cleanSize != int64(len(baseData)) {
		t.Fatalf("expected cleanSize=%d, got %d", len(baseData), cleanSize)
	}
	if gotCfg.HubURL != "https://hub.example.com" || gotCfg.EnrollToken != wantCfg.EnrollToken ||
		gotCfg.RelayTransport != "quic" || gotCfg.InstallMode != "auto" || gotCfg.InstallerName != "Van-phong-HN" {
		t.Fatalf("unexpected decoded config: %+v", gotCfg)
	}

	// CopyCleanBinary MUST strip the token trailer completely!
	installedPath := filepath.Join(dir, "installed", "v6node.exe")
	if err := CopyCleanBinary(stampedPath, installedPath, cleanSize); err != nil {
		t.Fatalf("CopyCleanBinary: %v", err)
	}
	cleanBytes, err := os.ReadFile(installedPath)
	if err != nil {
		t.Fatalf("read installed: %v", err)
	}
	if !bytes.Equal(cleanBytes, baseData) {
		t.Fatalf("installed binary differs from original clean base binary")
	}
	if bytes.Contains(cleanBytes, []byte(wantCfg.EnrollToken)) {
		t.Fatalf("installed binary leaked enroll_token!")
	}

	// Re-stamping an already-stamped binary replaces old trailer (never doubles it)
	var restamped bytes.Buffer
	newCfg := EmbeddedExitConfig{
		HubURL:      "https://hub2.example.com",
		EnrollToken: "tok_new_999",
	}
	if _, err := StampStream(&restamped, bytes.NewReader(b1), newCfg); err != nil {
		t.Fatalf("re-stamp failed: %v", err)
	}
	rsClean, rsCfg, err := InspectCleanSize(bytes.NewReader(restamped.Bytes()))
	if err != nil || rsCfg == nil {
		t.Fatalf("InspectCleanSize after re-stamp: cfg=%+v err=%v", rsCfg, err)
	}
	if rsClean != int64(len(baseData)) || rsCfg.EnrollToken != "tok_new_999" {
		t.Fatalf("re-stamp did not replace cleanly: clean=%d cfg=%+v", rsClean, rsCfg)
	}

	// Corrupt 1 byte inside JSON payload -> MUST detect SHA-256 mismatch!
	corrupted := append([]byte(nil), b1...)
	corrupted[len(baseData)+5] ^= 0xFF
	if _, _, err := InspectCleanSize(bytes.NewReader(corrupted)); !errors.Is(err, ErrCorruptOverlay) {
		t.Fatalf("expected ErrCorruptOverlay on tampered payload, got %v", err)
	}
}
