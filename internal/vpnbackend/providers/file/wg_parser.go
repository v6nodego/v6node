package fileprovider

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ParsedWireGuard holds validated wg-quick fields ready for sing-box WireGuard endpoint rendering.
type ParsedWireGuard struct {
	Address       []string `json:"address"`
	PrivateKey    string   `json:"private_key"`
	MTU           int      `json:"mtu,omitempty"`
	PeerPublicKey string   `json:"peer_public_key"`
	PresharedKey  string   `json:"preshared_key,omitempty"`
	EndpointHost  string   `json:"endpoint_host"`
	EndpointPort  int      `json:"endpoint_port"`
	AllowedIPs    []string `json:"allowed_ips"`
	Keepalive     int      `json:"keepalive,omitempty"`
}

var ignorableWGInterfaceKeys = map[string]bool{
	"dns":        true,
	"table":      true,
	"saveconfig": true,
	"fwmark":     true,
}

// ParseWireGuardConf strictly parses a single-peer wg-quick .conf file.
// Rejects hook directives (PreUp/PostUp/PreDown/PostDown), multi-peer configs, and unknown keys.
func ParseWireGuardConf(content string) (*ParsedWireGuard, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	var (
		section    string
		sawPeer    bool
		out        ParsedWireGuard
	)

	for idx, rawLine := range lines {
		lineNum := idx + 1
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch sec {
			case "interface":
				section = "interface"
			case "peer":
				if sawPeer {
					return nil, errors.New("file: multiple [Peer] sections are unsupported")
				}
				sawPeer = true
				section = "peer"
			default:
				return nil, fmt.Errorf("file: unsupported WireGuard section [%s]", sec)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			// Never echo raw line contents so malformed PrivateKey/PresharedKey lines cannot leak secrets into errors.
			return nil, fmt.Errorf("file: malformed WireGuard syntax at line %d (expected key = value)", lineNum)
		}
		key := strings.TrimSpace(line[:eq])
		keyLow := strings.ToLower(key)
		val := strings.TrimSpace(line[eq+1:])
		if section == "" {
			return nil, fmt.Errorf("file: key at line %d appears before [Interface]/[Peer]", lineNum)
		}

		if section == "interface" {
			switch keyLow {
			case "privatekey":
				out.PrivateKey = val
			case "address":
				out.Address = splitCSVTrim(val)
			case "mtu":
				n, err := strconv.Atoi(val)
				if err != nil || n < 576 || n > 65535 {
					return nil, fmt.Errorf("file: invalid WireGuard MTU at line %d", lineNum)
				}
				out.MTU = n
			default:
				if !ignorableWGInterfaceKeys[keyLow] {
					return nil, fmt.Errorf("file: unsupported WireGuard [Interface] directive %q (line %d)", truncateSafeKey(key), lineNum)
				}
			}
		} else {
			switch keyLow {
			case "publickey":
				out.PeerPublicKey = val
			case "presharedkey":
				out.PresharedKey = val
			case "allowedips":
				out.AllowedIPs = splitCSVTrim(val)
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil {
					return nil, fmt.Errorf("file: invalid WireGuard Endpoint %q: %w", val, err)
				}
				p, err := strconv.Atoi(portStr)
				if err != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("file: invalid WireGuard Endpoint port %q", portStr)
				}
				out.EndpointHost = host
				out.EndpointPort = p
			case "persistentkeepalive":
				n, err := strconv.Atoi(val)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("file: invalid PersistentKeepalive %q", val)
				}
				out.Keepalive = n
			default:
				return nil, fmt.Errorf("file: unsupported WireGuard [Peer] directive %q (line %d)", truncateSafeKey(key), lineNum)
			}
		}
	}

	if out.PrivateKey == "" {
		return nil, errors.New("file: WireGuard .conf missing [Interface] PrivateKey")
	}
	if len(out.Address) == 0 {
		return nil, errors.New("file: WireGuard .conf missing [Interface] Address")
	}
	if out.PeerPublicKey == "" {
		return nil, errors.New("file: WireGuard .conf missing [Peer] PublicKey")
	}
	if out.EndpointHost == "" || out.EndpointPort == 0 {
		return nil, errors.New("file: WireGuard .conf missing [Peer] Endpoint")
	}
	if len(out.AllowedIPs) == 0 {
		out.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return &out, nil
}

func splitCSVTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func truncateSafeKey(k string) string {
	if idx := strings.IndexAny(k, " \t"); idx > 0 {
		k = k[:idx]
	}
	if len(k) > 32 {
		return k[:32] + "…"
	}
	return k
}
