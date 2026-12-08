package vpnbackend

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"v6node/internal/proxyengine"
)

// RenderInput holds everything required to produce one verified sing-box 1.14.2 stdin JSON config.
type RenderInput struct {
	ListenHost       string         // Must be in 127.0.0.0/8 (e.g. 127.66.x.y)
	ListenPort       int            // e.g. 19080
	AuthUser         string         // Random per-process username (M2)
	AuthPass         string         // Random per-process password (M2)
	Endpoint         map[string]any // WireGuard or OpenVPN endpoint fields (keys/certs inlined, never paths)
	ExtraDeniedCIDRs []string       // Optional additional CIDRs to reject (e.g. host public IPv4/32 — M8)
}

// RenderSingBoxConfig builds a hardened sing-box 1.14.2 JSON configuration using pure Go maps
// (zero GPL sing-box library imports — M5) and runs AssertConfigInvariants before returning.
func RenderSingBoxConfig(in RenderInput) ([]byte, error) {
	if !IsLoopbackIPv4(in.ListenHost) {
		return nil, fmt.Errorf("vpn sing-box inbound listen host must be loopback IPv4, got %q", in.ListenHost)
	}
	if in.ListenPort < 1 || in.ListenPort > 65535 {
		return nil, fmt.Errorf("invalid sing-box listen port %d", in.ListenPort)
	}
	if in.AuthUser == "" || in.AuthPass == "" {
		return nil, errors.New("per-process random auth user/pass is mandatory for loopback sing-box inbound (M2)")
	}
	if len(in.Endpoint) == 0 {
		return nil, errors.New("endpoint spec is required")
	}

	// Copy endpoint and enforce tag="ep", system=false (userspace gVisor only)
	ep := make(map[string]any, len(in.Endpoint)+2)
	for k, v := range in.Endpoint {
		ep[k] = v
	}
	ep["tag"] = EndpointTag
	ep["system"] = false

	// Build canonical SSRF ip_cidr deny list: DefaultDeniedCIDRs + optional host public IP CIDRs (M8)
	baseCIDRs := proxyengine.DefaultDeniedCIDRs()
	deniedCIDRs := make([]string, 0, len(baseCIDRs)+len(in.ExtraDeniedCIDRs))
	seenCIDR := make(map[string]bool, len(baseCIDRs)+len(in.ExtraDeniedCIDRs))
	for _, c := range baseCIDRs {
		if !seenCIDR[c] {
			seenCIDR[c] = true
			deniedCIDRs = append(deniedCIDRs, c)
		}
	}
	for _, rawC := range in.ExtraDeniedCIDRs {
		c := strings.TrimSpace(rawC)
		if c == "" {
			continue
		}
		if pfx, perr := netip.ParsePrefix(c); perr == nil {
			cs := pfx.Masked().String()
			if !seenCIDR[cs] {
				seenCIDR[cs] = true
				deniedCIDRs = append(deniedCIDRs, cs)
			}
		} else if addr, aerr := netip.ParseAddr(c); aerr == nil {
			addr = addr.Unmap()
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			cs := netip.PrefixFrom(addr, bits).String()
			if !seenCIDR[cs] {
				seenCIDR[cs] = true
				deniedCIDRs = append(deniedCIDRs, cs)
			}
		}
	}

	cfg := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"type":   "https",
					"server": "1.1.1.1",
					"tag":    DNSServerTag,
					"detour": EndpointTag,
				},
			},
			"final":    DNSServerTag,
			"strategy": "ipv4_only",
		},
		"endpoints": []map[string]any{ep},
		"inbounds": []map[string]any{
			{
				"type":        "mixed",
				"tag":         InboundTag,
				"listen":      in.ListenHost,
				"listen_port": in.ListenPort,
				"users": []map[string]string{
					{
						"username": in.AuthUser,
						"password": in.AuthPass,
					},
				},
			},
		},
		"outbounds": []map[string]any{
			{
				"type": BlockTag,
				"tag":  BlockTag,
			},
		},
		// C4/M8: Resolve inside tunnel first, then reject private/CGNAT/reserved/host CIDRs & SMTP port 25 BEFORE routing to ep!
		"route": map[string]any{
			"rules": []map[string]any{
				{
					"action":   "resolve",
					"strategy": "ipv4_only",
				},
				{
					"ip_is_private": true,
					"action":        "reject",
				},
				{
					"ip_cidr": deniedCIDRs,
					"action":  "reject",
				},
				{
					"port":   []int{25},
					"action": "reject",
				},
				{
					"inbound":  []string{InboundTag},
					"outbound": EndpointTag,
				},
			},
			"final": BlockTag,
		},
	}

	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal sing-box config: %w", err)
	}
	if err := AssertConfigInvariants(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
