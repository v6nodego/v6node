package model

import (
	"fmt"
	"net/netip"
	"strings"
)

// NormalizeAuthMode normalizes a proxy auth_mode to one of the 4 supported modes (defaults to userpass).
func NormalizeAuthMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case AuthModeWhitelistOnly:
		return AuthModeWhitelistOnly
	case AuthModeWhitelistAndPass:
		return AuthModeWhitelistAndPass
	case AuthModeWhitelistOrPass:
		return AuthModeWhitelistOrPass
	default:
		return AuthModeUserPass
	}
}

// ParseAndValidateWhitelist parses IP addresses or CIDR ranges and returns a deduplicated canonical list.
func ParseAndValidateWhitelist(entries []string) ([]string, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	if len(entries) > 128 {
		return nil, fmt.Errorf("ip_whitelist tối đa 128 địa chỉ/CIDR mỗi port")
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var canonical string
		if pfx, err := netip.ParsePrefix(s); err == nil {
			canonical = pfx.Masked().String()
		} else if addr, err := netip.ParseAddr(s); err == nil {
			canonical = addr.Unmap().String()
		} else {
			return nil, fmt.Errorf("địa chỉ IP/CIDR không hợp lệ trong ip_whitelist: %q", s)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

// ValidateProxyAccessPolicy validates auth_mode, ip_whitelist, bandwidth limit, and speed limit together.
func ValidateProxyAccessPolicy(authMode string, whitelist []string, bandwidthLimitBytes int64, speedLimitKbps int) (string, []string, error) {
	if bandwidthLimitBytes < 0 {
		return "", nil, fmt.Errorf("bandwidth_limit_bytes không được âm")
	}
	if speedLimitKbps < 0 {
		return "", nil, fmt.Errorf("speed_limit_kbps không được âm")
	}
	if speedLimitKbps > 10_000_000 { // 10 Gbps sanity cap
		return "", nil, fmt.Errorf("speed_limit_kbps vượt quá giới hạn cho phép (tối đa 10000 Mbps)")
	}
	cleanList, err := ParseAndValidateWhitelist(whitelist)
	if err != nil {
		return "", nil, err
	}
	norm := NormalizeAuthMode(authMode)
	if (norm == AuthModeWhitelistOnly || norm == AuthModeWhitelistAndPass) && len(cleanList) == 0 {
		return "", nil, fmt.Errorf("chế độ %q yêu cầu ít nhất 1 IP hoặc CIDR trong ip_whitelist", norm)
	}
	return norm, cleanList, nil
}
