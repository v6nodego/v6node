package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"v6node/internal/model"
)

func makeMinimalPEBytes(tag string) []byte {
	buf := make([]byte, 512)
	buf[0] = 'M'
	buf[1] = 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:0x40], 0x80)
	copy(buf[0x80:0x84], []byte{'P', 'E', 0, 0})
	copy(buf[0x100:], []byte(tag))
	return buf
}

func TestSemverCompareAndOutdated(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.8.0", "1.9.0", -1},
		{"v1.9.0", "1.9.0", 0},
		{"v1.10.0", "v1.9.9", 1},
		{"dev", "1.0.0", -1},
		{"1.9.0-rc1", "1.9.0", -1},
		{"2.0.0", "1.99.99", 1},
	}
	for _, tc := range cases {
		if got := model.CompareSemver(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if !model.IsOutdatedVersion("1.8.0", "1.9.0") {
		t.Fatal("expected 1.8.0 to be outdated vs 1.9.0")
	}
	if model.IsOutdatedVersion("1.9.0", "1.9.0") {
		t.Fatal("expected 1.9.0 not outdated vs 1.9.0")
	}
	if model.IsOutdatedVersion("1.9.0", "dev") {
		t.Fatal("expected target=dev never to mark release as outdated")
	}
}

func TestValidateWindowsPEFile(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.exe")
	if err := os.WriteFile(validPath, makeMinimalPEBytes("v1.9.0"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateWindowsPEFile(validPath); err != nil {
		t.Fatalf("expected valid PE to pass, got: %v", err)
	}

	htmlPath := filepath.Join(dir, "error.html")
	_ = os.WriteFile(htmlPath, bytes.Repeat([]byte("<html>502 Bad Gateway</html>"), 10), 0o600)
	if err := ValidateWindowsPEFile(htmlPath); err == nil {
		t.Fatal("expected HTML file to fail PE validation")
	}

	badSigPath := filepath.Join(dir, "badsig.exe")
	bad := makeMinimalPEBytes("bad")
	bad[0x80] = 'X'
	_ = os.WriteFile(badSigPath, bad, 0o600)
	if err := ValidateWindowsPEFile(badSigPath); err == nil {
		t.Fatal("expected corrupt PE signature to fail validation")
	}
}

func TestApplyBinarySwapWithRollback(t *testing.T) {
	t.Run("HappyPath", func(t *testing.T) {
		dir := t.TempDir()
		dataDir := filepath.Join(dir, "data")
		target := filepath.Join(dir, "v6node.exe")
		staging := filepath.Join(dir, "v6node.new.exe")

		oldBytes := makeMinimalPEBytes("OLD-v1.8.0")
		newBytes := makeMinimalPEBytes("NEW-v1.9.0")
		_ = os.WriteFile(target, oldBytes, 0o700)
		_ = os.WriteFile(staging, newBytes, 0o700)

		var stoppedOld, startedNew bool
		err := applyBinarySwapWithRollback(context.Background(), target, staging, dataDir, "1.8.0", "1.9.0", binarySwapHooks{
			StopOld:      func() error { stoppedOld = true; return nil },
			StartNew:     func() error { startedNew = true; return nil },
			VerifyHealth: func(context.Context) error { return nil },
		})
		if err != nil {
			t.Fatalf("expected happy path swap to succeed, got: %v", err)
		}
		if !stoppedOld || !startedNew {
			t.Fatalf("expected StopOld & StartNew called, got stop=%v start=%v", stoppedOld, startedNew)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, newBytes) {
			t.Fatalf("expected target binary to contain new bytes")
		}
		if _, err := os.Stat(filepath.Join(dir, "v6node.old.exe")); !os.IsNotExist(err) {
			t.Fatalf("expected v6node.old.exe cleaned up after healthy start")
		}
		if mk := consumeRollbackMarker(dataDir); mk != nil {
			t.Fatalf("unexpected rollback marker on happy path: %+v", mk)
		}
	})

	t.Run("AutoRollbackOnHealthFailure", func(t *testing.T) {
		dir := t.TempDir()
		dataDir := filepath.Join(dir, "data")
		target := filepath.Join(dir, "v6node.exe")
		staging := filepath.Join(dir, "v6node.new.exe")

		oldBytes := makeMinimalPEBytes("OLD-v1.8.0")
		newBytes := makeMinimalPEBytes("BROKEN-v1.9.0")
		_ = os.WriteFile(target, oldBytes, 0o700)
		_ = os.WriteFile(staging, newBytes, 0o700)

		var stoppedBroken, startedOld bool
		err := applyBinarySwapWithRollback(context.Background(), target, staging, dataDir, "1.8.0", "1.9.0", binarySwapHooks{
			StopOld:       func() error { return nil },
			StartNew:      func() error { return nil },
			StopBrokenNew: func() error { stoppedBroken = true; return nil },
			StartOld:      func() error { startedOld = true; return nil },
			VerifyHealth:  func(context.Context) error { return errors.New("watchdog timeout 25s") },
		})
		if err == nil {
			t.Fatal("expected rollback error to be returned")
		}
		if !stoppedBroken || !startedOld {
			t.Fatalf("expected StopBrokenNew & StartOld called on rollback, got stopBroken=%v startOld=%v", stoppedBroken, startedOld)
		}
		got, err := os.ReadFile(target)
		if err != nil || !bytes.Equal(got, oldBytes) {
			t.Fatalf("expected target binary to be restored to exact old bytes after rollback!")
		}
		mk := consumeRollbackMarker(dataDir)
		if mk == nil || mk.FromVersion != "1.8.0" || mk.TargetVersion != "1.9.0" {
			t.Fatalf("expected rollback marker written, got %+v", mk)
		}
		// Consuming a second time returns nil
		if mk2 := consumeRollbackMarker(dataDir); mk2 != nil {
			t.Fatalf("expected rollback marker removed after consume, got %+v", mk2)
		}
	})
}
