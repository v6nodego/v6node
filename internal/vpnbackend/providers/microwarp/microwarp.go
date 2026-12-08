package microwarp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"v6node/internal/model"
)

// MicroWARPSecret configures a direct local SOCKS5 upstream sidecar (such as ccbkkb/MicroWARP
// running kernel WireGuard ~800KB RAM or MASQUE HTTP/3 via usque on loopback 127.0.0.1:1080).
// v6node-vpn chains ChainDialer directly to SocksAddr with zero sing-box child processes!
type MicroWARPSecret struct {
	SocksAddr string `json:"socks_addr"` // Loopback IPv4 host:port, e.g. 127.0.0.1:1080
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	Protocol  string `json:"protocol,omitempty"` // wg | masque (informational)
	Country   string `json:"country,omitempty"`
	City      string `json:"city,omitempty"`
}

// Validate normalizes and validates a local MicroWARP SOCKS5 upstream configuration.
// Restricts SocksAddr to loopback IPv4 (127.0.0.0/8) to guarantee sidecar isolation and zero SSRF abuse.
func Validate(socksAddr, username, password, protocol, country, city string) (*MicroWARPSecret, error) {
	raw := strings.TrimSpace(socksAddr)
	if raw == "" {
		raw = "127.0.0.1:1080"
	}
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "socks5://"), "socks5h://")
	h, pStr, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, fmt.Errorf("microwarp: địa chỉ SOCKS5 phải có dạng host:port (vd 127.0.0.1:1080), nhận %q", socksAddr)
	}
	if strings.EqualFold(h, "localhost") {
		h = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(h))
	if err != nil || !ip.Unmap().Is4() || !ip.Unmap().IsLoopback() {
		return nil, fmt.Errorf("microwarp: vì lý do bảo mật, upstream MicroWARP chỉ cho phép loopback IPv4 (127.0.0.0/8), nhận %q", h)
	}
	port, err := strconv.Atoi(pStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("microwarp: port SOCKS5 không hợp lệ: %q", pStr)
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = "wg"
	}
	if proto != "wg" && proto != "masque" && proto != "socks5" {
		return nil, fmt.Errorf("microwarp: giao thức không hợp lệ %q (hỗ trợ: wg, masque, socks5)", protocol)
	}
	return &MicroWARPSecret{
		SocksAddr: fmt.Sprintf("%s:%d", ip.Unmap().String(), port),
		Username:  strings.TrimSpace(username),
		Password:  password,
		Protocol:  proto,
		Country:   strings.ToUpper(strings.TrimSpace(country)),
		City:      strings.TrimSpace(city),
	}, nil
}

// DecodeMicroWARPSecret unmarshals a JSON-encoded MicroWARPSecret.
func DecodeMicroWARPSecret(raw string) (*MicroWARPSecret, error) {
	var sec MicroWARPSecret
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return nil, err
	}
	if sec.SocksAddr == "" {
		return nil, errors.New("microwarp: thiếu socks_addr")
	}
	return &sec, nil
}

// Location returns the VPNLocation descriptor for this MicroWARP sidecar upstream.
func (s *MicroWARPSecret) Location(accountID, name string) model.VPNLocation {
	cc := s.Country
	if cc == "" {
		cc = "CF"
	}
	city := s.City
	if city == "" {
		city = s.SocksAddr
	}
	protoTag := strings.ToUpper(s.Protocol)
	if protoTag == "" {
		protoTag = "WG"
	}
	return model.VPNLocation{
		Key:         "microwarp:" + accountID,
		Provider:    model.VPNProviderMicroWARP,
		Country:     cc,
		CountryName: "MicroWARP Sidecar",
		City:        city,
		Label:       fmt.Sprintf("%s (MicroWARP %s · %s)", name, protoTag, s.SocksAddr),
		ServerCount: 1,
		Servers:     []string{s.SocksAddr},
	}
}
