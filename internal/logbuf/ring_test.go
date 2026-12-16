package logbuf

import (
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactingRingBufferAndTeeHandler(t *testing.T) {
	base := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	logger, rb := WrapLogger(base, 5)

	if ExtractBuffer(logger) != rb {
		t.Fatalf("ExtractBuffer did not return expected ring buffer")
	}

	logger.Info("first boot line", "node", "sg01", "password", "SuperSecretPass99!")
	logger.Warn("proxy auth warning", "url", "socks5://alice:MyPass123!@1.2.3.4:60000", "api_key", "v6k_live_secret")
	logger.Error("upstream dial failed", "detail", "Authorization: Basic YWxpY2U6c2VjcmV0")
	logger.Info("line 4")
	logger.Info("line 5")
	logger.Info("line 6") // evicts line 1

	res := rb.Query(0, 100, "", "")
	if len(res.Entries) != 5 {
		t.Fatalf("expected 5 retained entries, got %d", len(res.Entries))
	}
	if res.Dropped != 1 || res.NextSeq != 6 {
		t.Fatalf("unexpected ring counters: dropped=%d next_seq=%d", res.Dropped, res.NextSeq)
	}
	for _, e := range res.Entries {
		for _, leak := range []string{"SuperSecretPass99!", "MyPass123!", "v6k_live_secret", "YWxpY2U6c2VjcmV0"} {
			if strings.Contains(e.Line, leak) || strings.Contains(e.Msg, leak) {
				t.Fatalf("secret leaked in live log entry: %+v", e)
			}
		}
	}

	// Verify cursor + level filter
	errOnly := rb.Query(0, 50, "ERROR", "")
	if len(errOnly.Entries) != 1 || errOnly.Entries[0].Level != "ERROR" {
		t.Fatalf("expected 1 ERROR entry, got %+v", errOnly.Entries)
	}
	after3 := rb.Query(3, 50, "", "")
	if len(after3.Entries) != 3 || after3.Entries[0].Seq != 4 {
		t.Fatalf("expected 3 entries after seq 3, got %+v", after3.Entries)
	}
	if !strings.Contains(errOnly.Entries[0].Line, "[REDACTED]") {
		t.Fatalf("expected redacted marker in error line, got %q", errOnly.Entries[0].Line)
	}
}
