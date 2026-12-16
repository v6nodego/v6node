package logbuf

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"v6node/internal/model"
)

const DefaultCapacity = 1000

var (
	sensitiveKeyTokens = []string{
		"password",
		"passwd",
		"secret",
		"token",
		"private_key",
		"privkey",
		"authorization",
		"api_key",
		"apikey",
		"creds",
		"credential",
		"master_key",
	}
	reURLCreds = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	reAuthHdr  = regexp.MustCompile(`(?i)(authorization|proxy-authorization)\s*[:=]\s*(basic|bearer)\s+[^\s,;"]+`)
	reKVSecret = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|private_key|cf_token|api_key|creds_enc|secret_key)\s*=\s*("[^"]*"|[^\s]+)`)
)

// RedactString scrubs credentials/tokens from free-form log strings before they enter the live ring buffer.
func RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := reURLCreds.ReplaceAllString(s, "${1}[REDACTED]@")
	out = reAuthHdr.ReplaceAllString(out, "${1}: ${2} [REDACTED]")
	out = reKVSecret.ReplaceAllString(out, "${1}=[REDACTED]")
	return out
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(lk, tok) {
			return true
		}
	}
	return false
}

// RingBuffer stores the most recent N structured log entries in fixed O(1) memory for Live Log Viewer.
type RingBuffer struct {
	mu      sync.RWMutex
	cap     int
	entries []model.LiveLogEntry
	nextSeq uint64
	dropped uint64
}

// NewRingBuffer creates a bounded in-memory log ring buffer.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &RingBuffer{
		cap:     capacity,
		entries: make([]model.LiveLogEntry, 0, min(capacity, 256)),
	}
}

// Append adds a single entry into the ring buffer, scrubbing sensitive patterns automatically.
func (rb *RingBuffer) Append(ts time.Time, level, msg, line string) uint64 {
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	level = strings.ToUpper(strings.TrimSpace(level))
	if level == "" {
		level = "INFO"
	}
	msg = RedactString(msg)
	line = RedactString(line)
	if len(line) > 2048 {
		line = line[:2045] + "..."
	}

	rb.mu.Lock()
	rb.nextSeq++
	seq := rb.nextSeq
	entry := model.LiveLogEntry{
		Seq:   seq,
		Time:  ts.UTC(),
		Level: level,
		Msg:   msg,
		Line:  line,
	}
	if len(rb.entries) >= rb.cap {
		copy(rb.entries, rb.entries[1:])
		rb.entries[len(rb.entries)-1] = entry
		rb.dropped++
	} else {
		rb.entries = append(rb.entries, entry)
	}
	rb.mu.Unlock()
	return seq
}

// PreloadTail reads up to maxLines from the end of a log file (e.g. Windows exit-agent.log) into the buffer.
func (rb *RingBuffer) PreloadTail(path string, maxLines int) {
	if path == "" || maxLines <= 0 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	// Read at most the last 128 KiB so huge historical logs never stall boot.
	if st, err := f.Stat(); err == nil && st.Size() > 128*1024 {
		_, _ = f.Seek(st.Size()-128*1024, 0)
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8192), 64*1024)
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" {
			continue
		}
		lines = append(lines, ln)
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
	}
	now := time.Now().UTC()
	for _, ln := range lines {
		lvl := detectLineLevel(ln)
		rb.Append(now, lvl, ln, ln)
	}
}

func detectLineLevel(line string) string {
	u := strings.ToUpper(line)
	switch {
	case strings.Contains(u, "LEVEL=ERROR") || strings.Contains(u, " ERROR "):
		return "ERROR"
	case strings.Contains(u, "LEVEL=WARN") || strings.Contains(u, " WARN "):
		return "WARN"
	case strings.Contains(u, "LEVEL=DEBUG") || strings.Contains(u, " DEBUG "):
		return "DEBUG"
	default:
		return "INFO"
	}
}

// Query returns log entries with Seq > sinceSeq matching optional level & substring query.
func (rb *RingBuffer) Query(sinceSeq uint64, limit int, level, q string) model.LiveLogsResponse {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	level = strings.ToUpper(strings.TrimSpace(level))
	if level == "ALL" {
		level = ""
	}
	q = strings.ToLower(strings.TrimSpace(q))

	rb.mu.RLock()
	defer rb.mu.RUnlock()

	out := make([]model.LiveLogEntry, 0, min(limit, len(rb.entries)))
	for _, e := range rb.entries {
		if e.Seq <= sinceSeq {
			continue
		}
		if level != "" && !levelMatches(e.Level, level) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Line), q) && !strings.Contains(strings.ToLower(e.Msg), q) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return model.LiveLogsResponse{
		Entries:    out,
		NextSeq:    rb.nextSeq,
		Dropped:    rb.dropped,
		BufferSize: rb.cap,
	}
}

func levelMatches(entryLevel, filter string) bool {
	switch filter {
	case "ERROR":
		return entryLevel == "ERROR"
	case "WARN":
		return entryLevel == "WARN" || entryLevel == "ERROR"
	case "INFO":
		return entryLevel == "INFO" || entryLevel == "WARN" || entryLevel == "ERROR"
	default:
		return true
	}
}

// TeeHandler wraps any slog.Handler and copies every handled record (with secrets redacted) into a RingBuffer.
type TeeHandler struct {
	next   slog.Handler
	buf    *RingBuffer
	attrs  []slog.Attr
	groups []string
}

// WrapLogger wraps base logger with a TeeHandler backed by buf (returning a new *slog.Logger & RingBuffer).
// If base already wraps a TeeHandler, it reuses its existing RingBuffer so callers can extract it seamlessly.
func WrapLogger(base *slog.Logger, capacity int) (*slog.Logger, *RingBuffer) {
	if base == nil {
		base = slog.Default()
	}
	if existing := ExtractBuffer(base); existing != nil {
		return base, existing
	}
	rb := NewRingBuffer(capacity)
	h := &TeeHandler{
		next: base.Handler(),
		buf:  rb,
	}
	return slog.New(h), rb
}

// ExtractBuffer returns the underlying *RingBuffer if logger was created via WrapLogger.
func ExtractBuffer(logger *slog.Logger) *RingBuffer {
	if logger == nil {
		return nil
	}
	if th, ok := logger.Handler().(*TeeHandler); ok {
		return th.buf
	}
	return nil
}

func (h *TeeHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	if h.next != nil {
		return h.next.Enabled(ctx, lvl)
	}
	return lvl >= slog.LevelInfo
}

func (h *TeeHandler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.next != nil {
		err = h.next.Handle(ctx, r)
	}
	if h.buf != nil {
		ts := r.Time
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		var sb strings.Builder
		sb.WriteString(ts.UTC().Format("15:04:05"))
		sb.WriteByte(' ')
		sb.WriteString(r.Level.String())
		sb.WriteByte(' ')
		sb.WriteString(RedactString(r.Message))

		prefix := ""
		if len(h.groups) > 0 {
			prefix = strings.Join(h.groups, ".") + "."
		}
		writeAttr := func(a slog.Attr) {
			if a.Equal(slog.Attr{}) {
				return
			}
			key := prefix + a.Key
			if isSensitiveKey(key) {
				fmt.Fprintf(&sb, " %s=[REDACTED]", key)
				return
			}
			val := RedactString(a.Value.Resolve().String())
			if strings.ContainsAny(val, " \t\n") {
				fmt.Fprintf(&sb, " %s=%q", key, val)
			} else {
				fmt.Fprintf(&sb, " %s=%s", key, val)
			}
		}
		for _, a := range h.attrs {
			writeAttr(a)
		}
		r.Attrs(func(a slog.Attr) bool {
			writeAttr(a)
			return true
		})
		h.buf.Append(ts, r.Level.String(), r.Message, sb.String())
	}
	return err
}

func (h *TeeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cp := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	cp = append(cp, h.attrs...)
	cp = append(cp, attrs...)
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithAttrs(attrs)
	}
	return &TeeHandler{
		next:   next,
		buf:    h.buf,
		attrs:  cp,
		groups: append([]string(nil), h.groups...),
	}
}

func (h *TeeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	gr := append([]string(nil), h.groups...)
	gr = append(gr, name)
	var next slog.Handler
	if h.next != nil {
		next = h.next.WithGroup(name)
	}
	return &TeeHandler{
		next:   next,
		buf:    h.buf,
		attrs:  append([]slog.Attr(nil), h.attrs...),
		groups: gr,
	}
}
