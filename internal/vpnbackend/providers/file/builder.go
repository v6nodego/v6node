package fileprovider

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
)

var fileEndpointSSRF = proxyengine.NewSSRFGuard(false)

func validateEndpointHost(host string, port int) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return errors.New("file: endpoint host không được để trống")
	}
	low := strings.ToLower(h)
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || strings.HasSuffix(low, ".local") {
		return fmt.Errorf("file: endpoint host %q bị chặn bởi chính sách SSRF", h)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if err := fileEndpointSSRF.CheckAddr(ip.Unmap(), port); err != nil {
			return fmt.Errorf("file: endpoint IP %q bị chặn bởi chính sách SSRF: %w", h, err)
		}
	}
	return nil
}

// FileSecret is the minimal derived payload persisted encrypted at Hub & leased to a VPN Node.
type FileSecret struct {
	Kind     string           `json:"kind"` // "wireguard" | "openvpn"
	Country  string           `json:"country,omitempty"`
	City     string           `json:"city,omitempty"`
	Username string           `json:"username,omitempty"`
	Password string           `json:"password,omitempty"`
	WG       *ParsedWireGuard `json:"wg,omitempty"`
	OVPN     *ParsedOvpn      `json:"ovpn,omitempty"`
}

// ParseConfigAuto parses either a WireGuard .conf or OpenVPN .ovpn string into a FileSecret.
func ParseConfigAuto(rawContent, username, password, country, city string) (*FileSecret, error) {
	trimmed := strings.TrimSpace(rawContent)
	if trimmed == "" {
		return nil, errors.New("file: empty config content")
	}
	sec := &FileSecret{
		Country:  strings.ToUpper(strings.TrimSpace(country)),
		City:     strings.TrimSpace(city),
		Username: username,
		Password: password,
	}
	if strings.Contains(trimmed, "[Interface]") && strings.Contains(trimmed, "[Peer]") {
		wg, err := ParseWireGuardConf(trimmed)
		if err != nil {
			return nil, err
		}
		if err := validateEndpointHost(wg.EndpointHost, wg.EndpointPort); err != nil {
			return nil, err
		}
		sec.Kind = "wireguard"
		sec.WG = wg
		return sec, nil
	}
	ovpn, err := ParseOvpn(trimmed)
	if err != nil {
		return nil, err
	}
	for _, srv := range ovpn.Servers {
		if err := validateEndpointHost(srv, ovpn.RemotePort); err != nil {
			return nil, err
		}
	}
	if err := validateEndpointHost(ovpn.RemoteHost, ovpn.RemotePort); err != nil {
		return nil, err
	}
	if ovpn.NeedsAuthUserPass && (username == "" || password == "") {
		return nil, errors.New("file: .ovpn yêu cầu auth-user-pass nhưng chưa nhập username/password")
	}
	sec.Kind = "openvpn"
	sec.OVPN = ovpn
	return sec, nil
}

// Location returns the VPNLocation descriptor for this file config.
func (s *FileSecret) Location(accountID, name string) model.VPNLocation {
	cc := s.Country
	if cc == "" {
		cc = "XX"
	}
	city := s.City
	if city == "" {
		city = name
	}
	var servers []string
	if s.Kind == "wireguard" && s.WG != nil {
		servers = []string{s.WG.EndpointHost}
	} else if s.Kind == "openvpn" && s.OVPN != nil {
		servers = append([]string(nil), s.OVPN.Servers...)
	}
	return model.VPNLocation{
		Key:         fmt.Sprintf("file:%s", accountID),
		Provider:    model.VPNProviderFile,
		Country:     cc,
		CountryName: cc,
		City:        city,
		Label:       fmt.Sprintf("%s (%s)", name, strings.ToUpper(s.Kind)),
		ServerCount: len(servers),
		Servers:     servers,
	}
}

// BuildEndpoint builds the sing-box 1.14.2 endpoint map (wireguard or openvpn-client) for serverHost.
func (s *FileSecret) BuildEndpoint(serverHost string) (map[string]any, error) {
	switch s.Kind {
	case "wireguard":
		if s.WG == nil {
			return nil, errors.New("file: missing wireguard spec")
		}
		target := serverHost
		if target == "" {
			target = s.WG.EndpointHost
		}
		if err := validateEndpointHost(target, s.WG.EndpointPort); err != nil {
			return nil, err
		}
		mtu := s.WG.MTU
		if mtu <= 0 {
			mtu = 1280
		}
		peer := map[string]any{
			"address":     target,
			"port":        s.WG.EndpointPort,
			"public_key":  s.WG.PeerPublicKey,
			"allowed_ips": s.WG.AllowedIPs,
		}
		if s.WG.PresharedKey != "" {
			peer["pre_shared_key"] = s.WG.PresharedKey
		}
		if s.WG.Keepalive > 0 {
			peer["persistent_keepalive_interval"] = s.WG.Keepalive
		}
		return map[string]any{
			"type":        "wireguard",
			"address":     s.WG.Address,
			"private_key": s.WG.PrivateKey,
			"mtu":         mtu,
			"peers":       []map[string]any{peer},
		}, nil

	case "openvpn":
		if s.OVPN == nil {
			return nil, errors.New("file: missing openvpn spec")
		}
		target := serverHost
		if target == "" {
			target = s.OVPN.RemoteHost
		}
		if err := validateEndpointHost(target, s.OVPN.RemotePort); err != nil {
			return nil, err
		}
		mtu := s.OVPN.TunMTU
		if mtu <= 0 {
			mtu = 1400
		} else if mtu < 1280 {
			mtu = 1280
		} else if mtu > 1500 {
			mtu = 1500
		}
		tlsCfg := map[string]any{
			"certificate":            s.OVPN.CALines,
			"remote_certificate_tls": "server",
		}
		if s.OVPN.ServerName != "" {
			tlsCfg["server_name"] = s.OVPN.ServerName
			if s.OVPN.ServerNameType != "" {
				tlsCfg["server_name_type"] = s.OVPN.ServerNameType
			}
		}
		if len(s.OVPN.ClientCertLines) > 0 && len(s.OVPN.ClientKeyLines) > 0 {
			tlsCfg["client_certificate"] = s.OVPN.ClientCertLines
			tlsCfg["client_key"] = s.OVPN.ClientKeyLines
		}
		if s.OVPN.NSCertType != "" {
			tlsCfg["ns_certificate_type"] = s.OVPN.NSCertType
		}
		if len(s.OVPN.TLSAuthLines) > 0 {
			cw := map[string]any{"type": "tls_auth", "key": s.OVPN.TLSAuthLines}
			if s.OVPN.ControlWrapDirection != "" {
				cw["direction"] = s.OVPN.ControlWrapDirection
			}
			tlsCfg["control_wrap"] = cw
		} else if len(s.OVPN.TLSCryptLines) > 0 {
			cw := map[string]any{"type": "tls_crypt", "key": s.OVPN.TLSCryptLines}
			if s.OVPN.ControlWrapDirection != "" {
				cw["direction"] = s.OVPN.ControlWrapDirection
			}
			tlsCfg["control_wrap"] = cw
		}

		cipher := s.OVPN.Cipher
		if cipher == "" {
			cipher = "AES-256-GCM"
		}
		ep := map[string]any{
			"type":          "openvpn-client",
			"server":        target,
			"server_port":   s.OVPN.RemotePort,
			"network":       s.OVPN.Proto,
			"tls":           tlsCfg,
			"data_ciphers":  []string{cipher},
			"route_no_pull": true,
			"mtu":           mtu,
		}
		if s.Username != "" {
			ep["username"] = s.Username
		}
		if s.Password != "" {
			ep["password"] = s.Password
		}
		if s.OVPN.Auth != "" {
			ep["auth"] = s.OVPN.Auth
		}
		if s.OVPN.Fragment > 0 {
			ep["fragment"] = s.OVPN.Fragment
		}
		if s.OVPN.MssFix > 0 {
			ep["mss_fix"] = s.OVPN.MssFix
		}
		if s.OVPN.MssFixMode != "" {
			ep["mss_fix_mode"] = s.OVPN.MssFixMode
		}
		if s.OVPN.MssFixDisabled {
			ep["mss_fix_disabled"] = true
		}
		if s.OVPN.CompressionLzo != "" {
			ep["compression_lzo"] = s.OVPN.CompressionLzo
		}
		return ep, nil

	default:
		return nil, fmt.Errorf("file: unsupported kind %q", s.Kind)
	}
}

// DecodeFileSecret unmarshals a derived lease secret JSON into FileSecret.
func DecodeFileSecret(raw string) (*FileSecret, error) {
	var s FileSecret
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, err
	}
	return &s, nil
}
