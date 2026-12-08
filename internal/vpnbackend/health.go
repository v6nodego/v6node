package vpnbackend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"v6node/internal/proxyengine"
)

// ProbeResult captures live tunnel health, exit IP, country code, and round-trip latency.
type ProbeResult struct {
	OK        bool
	ExitIP    string
	Country   string
	LatencyMs int64
	Err       error
}

// Prober verifies a sing-box loopback SOCKS5 inbound directly (no clash_api — M1)
// with an offline-safe exit-IP fallback chain (Hub echo -> ipify -> ifconfig.co — H5).
type Prober struct {
	ChainDialer   *proxyengine.ChainDialer
	Connectivity  string   // Default: https://www.gstatic.com/generate_204
	FallbackEchos []string // Default: ipify, ifconfig.co
	Timeout       time.Duration
}

// NewProber creates a Prober using ChainDialer (ATYP=0x03 so probes resolve inside the VPN tunnel!).
func NewProber(ssrf *proxyengine.SSRFGuard) *Prober {
	return &Prober{
		ChainDialer:  proxyengine.NewChainDialer(ssrf),
		Connectivity: "https://www.gstatic.com/generate_204",
		FallbackEchos: []string{
			"https://api.ipify.org?format=json",
			"https://ifconfig.co/json",
		},
		Timeout: 10 * time.Second,
	}
}

func (p *Prober) newTunnelHTTPClient(upstream *proxyengine.UpstreamTarget) *http.Client {
	return &http.Client{
		Timeout: p.Timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, portStr, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				port, err := strconv.Atoi(portStr)
				if err != nil {
					return nil, err
				}
				return p.ChainDialer.DialThrough(ctx, upstream, host, port)
			},
			DisableKeepAlives: true,
		},
	}
}

// ProbeConnectivity checks basic tunnel liveness + latency via generate_204 (lightweight 30s health check).
func (p *Prober) ProbeConnectivity(ctx context.Context, upstream *proxyengine.UpstreamTarget) (int64, error) {
	cli := p.newTunnelHTTPClient(upstream)
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Connectivity, nil)
	if err != nil {
		return 0, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("connectivity probe returned HTTP %d", resp.StatusCode)
	}
	return time.Since(start).Milliseconds(), nil
}

// ProbeExitIP verifies tunnel liveness and observes the VPN exit IP & country using fallback chain (H5):
//   1. hubEchoURL (if provided and reachable)
//   2. FallbackEchos (api.ipify.org, ifconfig.co) — guarantees verification succeeds even when Hub is offline!
func (p *Prober) ProbeExitIP(ctx context.Context, upstream *proxyengine.UpstreamTarget, hubEchoURL string) ProbeResult {
	cli := p.newTunnelHTTPClient(upstream)

	urls := make([]string, 0, len(p.FallbackEchos)+1)
	if hubEchoURL != "" {
		urls = append(urls, hubEchoURL)
	}
	urls = append(urls, p.FallbackEchos...)

	var lastErr error
	for _, u := range urls {
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/json")
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("echo %s status=%d err=%v", u, resp.StatusCode, readErr)
			continue
		}

		ipStr, country := parseEchoPayload(body)
		if ipStr != "" {
			return ProbeResult{
				OK:        true,
				ExitIP:    ipStr,
				Country:   country,
				LatencyMs: time.Since(start).Milliseconds(),
			}
		}
		lastErr = fmt.Errorf("echo %s returned unparseable IP", u)
	}

	if lastErr == nil {
		lastErr = errors.New("no echo endpoints configured")
	}
	return ProbeResult{OK: false, Err: lastErr}
}

func parseEchoPayload(body []byte) (string, string) {
	var obj struct {
		IP         string `json:"ip"`
		CountryISO string `json:"country_iso"`
		Country    string `json:"country"`
	}
	if json.Unmarshal(body, &obj) == nil && obj.IP != "" {
		if a, err := netip.ParseAddr(strings.TrimSpace(obj.IP)); err == nil {
			cc := strings.ToUpper(strings.TrimSpace(obj.CountryISO))
			if cc == "" && len(strings.TrimSpace(obj.Country)) == 2 {
				cc = strings.ToUpper(strings.TrimSpace(obj.Country))
			}
			return a.Unmap().String(), cc
		}
	}
	plain := strings.TrimSpace(string(body))
	if a, err := netip.ParseAddr(plain); err == nil {
		return a.Unmap().String(), ""
	}
	return "", ""
}
