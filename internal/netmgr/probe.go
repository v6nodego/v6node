package netmgr

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"time"
)

// ExitCapabilities reports the verified networking capabilities of a NAT Exit Node.
type ExitCapabilities struct {
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	DriverMode      string `json:"driver_mode"`
	Iface           string `json:"iface"`
	IPv4Ready       bool   `json:"ipv4_ready"`
	IPv6BaseReady   bool   `json:"ipv6_base_ready"`
	IPv6MultiReady  bool   `json:"ipv6_multi_ready"`
	IPv6MultiReason string `json:"ipv6_multi_reason,omitempty"`
	IPv6Base        string `json:"ipv6_base,omitempty"`
	IPv6Subnet      string `json:"ipv6_subnet,omitempty"`
}

// ProbeIPv6Multi verifies whether a NAT Exit Node can genuinely add and egress via an extra IPv6
// inside its router-assigned /64 prefix. It temporarily adds 1 test IPv6 (with SkipAsSource / preferred_lft 0),
// performs a real tcp6 HTTP check against probeURL (e.g. Hub /api/v1/echo or api6.ipify.org), and removes it immediately.
func ProbeIPv6Multi(ctx context.Context, driver NetDriver, canManageIPv6 bool, initReason, probeURL string) ExitCapabilities {
	info := driver.Info()
	caps := ExitCapabilities{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		DriverMode:    driver.Mode(),
		Iface:         info.Iface,
		IPv4Ready:     true,
		IPv6BaseReady: info.IPv6Base.IsValid(),
	}
	if info.IPv6Base.IsValid() {
		caps.IPv6Base = info.IPv6Base.String()
	}
	if info.IPv6Subnet.IsValid() {
		caps.IPv6Subnet = info.IPv6Subnet.String()
	}

	if !canManageIPv6 {
		caps.IPv6MultiReady = false
		if initReason != "" {
			caps.IPv6MultiReason = initReason
		} else {
			caps.IPv6MultiReason = "Không có quyền quản trị mạng hoặc router chưa cấp prefix IPv6 /64"
		}
		return caps
	}
	if !info.IPv6Subnet.IsValid() || info.IPv6Subnet.Bits() > 64 {
		caps.IPv6MultiReady = false
		caps.IPv6MultiReason = "Router không cấp prefix IPv6 /64 (hoặc rộng hơn)"
		return caps
	}

	// Mock driver succeeds without hitting external network
	if driver.Mode() == "mock" {
		caps.IPv6MultiReady = true
		return caps
	}

	// Generate 1 random test IPv6 in the /64 prefix and add it temporarily
	testIP, err := GenerateRandom(info.IPv6Subnet, map[netip.Addr]struct{}{info.IPv6Base: {}})
	if err != nil {
		caps.IPv6MultiReason = fmt.Sprintf("Không sinh được IPv6 thử nghiệm: %v", err)
		return caps
	}
	if err := driver.AddIP(testIP); err != nil {
		caps.IPv6MultiReason = fmt.Sprintf("Không thể gắn IPv6 phụ vào card mạng: %v", err)
		return caps
	}
	defer func() {
		_ = driver.DelIP(testIP)
	}()

	urls := []string{}
	if strings.TrimSpace(probeURL) != "" {
		urls = append(urls, strings.TrimSpace(probeURL))
	}
	urls = append(urls, "https://api6.ipify.org?format=json", "https://v6.ident.me")

	var lastErr error
	for _, u := range urls {
		obsIP, err := probeHTTPFromIPv6(ctx, testIP, u)
		if err != nil {
			lastErr = err
			continue
		}
		if obsIP == testIP {
			caps.IPv6MultiReady = true
			caps.IPv6MultiReason = ""
			return caps
		}
		lastErr = fmt.Errorf("IPv6 đầu ra quan sát được (%s) khác với IPv6 phụ (%s) — router có thể đang NAT66", obsIP, testIP)
	}

	caps.IPv6MultiReady = false
	if lastErr != nil {
		caps.IPv6MultiReason = fmt.Sprintf("Router không định tuyến IPv6 phụ ra Internet (%v) — chỉ dùng được IPv4 / Base IPv6", lastErr)
	} else {
		caps.IPv6MultiReason = "Không thể xác minh kết nối IPv6 phụ ra Internet"
	}
	return caps
}

func probeHTTPFromIPv6(ctx context.Context, srcIP netip.Addr, targetURL string) (netip.Addr, error) {
	pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	d := &net.Dialer{
		Timeout:   4 * time.Second,
		LocalAddr: &net.TCPAddr{IP: net.IP(srcIP.AsSlice()), Port: 0},
	}
	tr := &http.Transport{
		DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(c, "tcp6", addr)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	cli := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return netip.Addr{}, err
	}
	if resp.StatusCode >= 300 {
		return netip.Addr{}, fmt.Errorf("http %d", resp.StatusCode)
	}
	raw := strings.TrimSpace(string(body))
	var js struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal([]byte(raw), &js) == nil && js.IP != "" {
		raw = strings.TrimSpace(js.IP)
	}
	parsed, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid echo IP %q", raw)
	}
	return parsed.Unmap(), nil
}
