package vpnbackend

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RequiredSingBoxPrefix enforces pinned sing-box 1.14.x compatibility (H2).
const RequiredSingBoxPrefix = "1.14."

var semverRe = regexp.MustCompile(`sing-box version\s+([0-9]+\.[0-9]+\.[0-9A-Za-z.-]+)`)

// VerifySingBoxVersion invokes `sing-box version` and checks that it matches 1.14.x (H2).
func VerifySingBoxVersion(ctx context.Context, binPath string) (string, error) {
	if binPath == "" {
		binPath = "sing-box"
	}
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cCtx, binPath, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sing-box binary check (%s) failed: %w (%s)", binPath, err, strings.TrimSpace(string(out)))
	}
	m := semverRe.FindStringSubmatch(string(out))
	if len(m) < 2 {
		return "", fmt.Errorf("unable to parse sing-box version from: %s", strings.TrimSpace(string(out)))
	}
	ver := m[1]
	if !strings.HasPrefix(ver, RequiredSingBoxPrefix) {
		return ver, fmt.Errorf("unsupported sing-box version %s (require %sx)", ver, RequiredSingBoxPrefix)
	}
	return ver, nil
}

// BackoffDuration computes exponential retry backoff from 30s up to 30m with ±20% jitter (H6).
func BackoffDuration(failures int) time.Duration {
	if failures <= 0 {
		return 30 * time.Second
	}
	steps := []time.Duration{
		30 * time.Second,
		1 * time.Minute,
		2 * time.Minute,
		5 * time.Minute,
		10 * time.Minute,
		30 * time.Minute,
	}
	idx := failures - 1
	if idx >= len(steps) {
		idx = len(steps) - 1
	}
	base := steps[idx]
	jitter := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(base) * jitter)
}

// StartQueue throttles concurrent VPN tunnel startups (max 3 concurrent, 2-5s stagger)
// to prevent thundering-herd bans after node restart/upgrade (H6).
type StartQueue struct {
	sem        chan struct{}
	minStagger time.Duration
	maxStagger time.Duration
	mu         sync.Mutex
	lastStart  time.Time
}

// NewStartQueue creates a StartQueue with default maxConcurrent=3 and 2-5s stagger.
func NewStartQueue(maxConcurrent int, minStagger, maxStagger time.Duration) *StartQueue {
	if maxConcurrent <= 0 {
		maxConcurrent = 3
	}
	if minStagger < 0 {
		minStagger = 0
	}
	if maxStagger < minStagger {
		maxStagger = minStagger
	}
	return &StartQueue{
		sem:        make(chan struct{}, maxConcurrent),
		minStagger: minStagger,
		maxStagger: maxStagger,
	}
}

// Acquire blocks until a concurrency slot AND stagger interval are available.
// Caller MUST invoke the returned release function once startup/handshake completes.
func (q *StartQueue) Acquire(ctx context.Context) (func(), error) {
	select {
	case q.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	var wait time.Duration
	q.mu.Lock()
	if q.maxStagger > 0 && !q.lastStart.IsZero() {
		gap := q.minStagger
		if q.maxStagger > q.minStagger {
			gap += time.Duration(rand.Int64N(int64(q.maxStagger - q.minStagger)))
		}
		nextAt := q.lastStart.Add(gap)
		if now := time.Now(); now.Before(nextAt) {
			wait = nextAt.Sub(now)
		}
	}
	q.lastStart = time.Now().Add(wait)
	q.mu.Unlock()

	if wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			<-q.sem
			return nil, ctx.Err()
		}
	}

	var once sync.Once
	return func() {
		once.Do(func() { <-q.sem })
	}, nil
}

// TunnelProcess abstracts a running sing-box child process (mockable for unit & E2E tests).
type TunnelProcess interface {
	PID() int
	Wait() <-chan error
	Logs() []string
	Stop() error
}

// ProcessRunner spawns a sing-box tunnel given verified JSON config bytes.
type ProcessRunner interface {
	Start(ctx context.Context, configJSON []byte) (TunnelProcess, error)
}

// SingBoxRunner launches unmodified sing-box subprocesses reading config strictly from stdin (H2/M5).
type SingBoxRunner struct {
	BinPath    string
	GoMemLimit string // e.g. "32MiB"
	MinMemMB   int64  // refuse spawn if MemAvailable < MinMemMB (default 96 MiB)
}

// NewSingBoxRunner creates a hardened subprocess runner for sing-box.
func NewSingBoxRunner(binPath string) *SingBoxRunner {
	if binPath == "" {
		binPath = "/usr/local/bin/sing-box"
	}
	return &SingBoxRunner{
		BinPath:    binPath,
		GoMemLimit: "32MiB",
		MinMemMB:   96,
	}
}

func (r *SingBoxRunner) Start(ctx context.Context, configJSON []byte) (TunnelProcess, error) {
	// Always re-verify invariants before spawning (defense in depth)
	if err := AssertConfigInvariants(configJSON); err != nil {
		return nil, err
	}
	if r.MinMemMB > 0 {
		if avail := MemAvailableMB(); avail >= 0 && avail < r.MinMemMB {
			return nil, fmt.Errorf("insufficient memory to start sing-box tunnel (MemAvailable=%dMiB < %dMiB)", avail, r.MinMemMB)
		}
	}

	cmd := exec.Command(r.BinPath, "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(configJSON)
	// Pass a minimal environment instead of inheriting v6node-vpn's full process environment.
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"GOMEMLIMIT=" + r.GoMemLimit,
	}
	configureChildSysProcAttr(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start sing-box: %w", err)
	}

	// Preferentially mark sing-box children for OOM kill over v6node daemon (H2)
	setOOMScoreAdj(cmd.Process.Pid, 500)

	proc := &realSingBoxProcess{
		cmd:    cmd,
		doneCh: make(chan error, 1),
		ring:   make([]string, 0, 100),
	}

	var logWG sync.WaitGroup
	logWG.Add(2)
	go proc.captureLogs(stdout, &logWG)
	go proc.captureLogs(stderr, &logWG)

	go func() {
		logWG.Wait()
		proc.doneCh <- cmd.Wait()
		close(proc.doneCh)
	}()

	return proc, nil
}

type realSingBoxProcess struct {
	cmd      *exec.Cmd
	doneCh   chan error
	stopOnce sync.Once
	mu       sync.Mutex
	ring     []string
}

func (p *realSingBoxProcess) PID() int {
	if p.cmd != nil && p.cmd.Process != nil {
		return p.cmd.Process.Pid
	}
	return 0
}

func (p *realSingBoxProcess) Wait() <-chan error { return p.doneCh }

func (p *realSingBoxProcess) captureLogs(r io.Reader, wg *sync.WaitGroup) {
	defer wg.Done()
	const maxStoredLineBytes = 4096
	br := bufio.NewReaderSize(r, 16*1024)
	for {
		var buf bytes.Buffer
		for {
			chunk, isPrefix, err := br.ReadLine()
			if len(chunk) > 0 && buf.Len() < maxStoredLineBytes {
				remain := maxStoredLineBytes - buf.Len()
				if len(chunk) > remain {
					chunk = chunk[:remain]
				}
				buf.Write(chunk)
			}
			if err != nil {
				if buf.Len() > 0 {
					p.appendLogLine(sanitizeLogLine(buf.String()))
				}
				return
			}
			if !isPrefix {
				break
			}
		}
		p.appendLogLine(sanitizeLogLine(buf.String()))
	}
}

func (p *realSingBoxProcess) appendLogLine(line string) {
	p.mu.Lock()
	if len(p.ring) >= 100 {
		p.ring = p.ring[1:]
	}
	p.ring = append(p.ring, line)
	p.mu.Unlock()
}

func (p *realSingBoxProcess) Logs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.ring))
	copy(out, p.ring)
	return out
}

func (p *realSingBoxProcess) Stop() error {
	var stopErr error
	p.stopOnce.Do(func() {
		if p.cmd == nil || p.cmd.Process == nil {
			return
		}
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.doneCh:
			return
		case <-time.After(3 * time.Second):
			stopErr = p.cmd.Process.Kill()
			<-p.doneCh
		}
	})
	return stopErr
}

// sanitizeLogLine strips accidental secrets (private keys / passwords) from ring-buffer logs.
func sanitizeLogLine(s string) string {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "private_key") || strings.Contains(lower, "password") {
		return "[redacted sensitive log line]"
	}
	return s
}

// IsAuthFailureLog checks sing-box OpenVPN/WG log lines for terminal authentication failure.
func IsAuthFailureLog(lines []string) bool {
	for _, l := range lines {
		low := strings.ToLower(l)
		if strings.Contains(low, "authentication failed") || strings.Contains(low, "auth_failed") {
			return true
		}
	}
	return false
}

// ErrProcessExitedEarly is returned if sing-box dies during startup verification.
var ErrProcessExitedEarly = errors.New("sing-box process exited before tunnel became healthy")
