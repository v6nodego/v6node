package fileprovider

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// OvpnRemote represents a single `remote <host> [port] [proto]` line.
type OvpnRemote struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Proto string `json:"proto"` // udp | tcp
}

// ParsedOvpn holds strictly parsed OpenVPN inline configuration fields.
type ParsedOvpn struct {
	RemoteHost           string       `json:"remote_host"`
	RemotePort           int          `json:"remote_port"`
	Proto                string       `json:"proto"`
	Remotes              []OvpnRemote `json:"remotes"`
	Servers              []string     `json:"servers"`
	Cipher               string       `json:"cipher,omitempty"`
	Auth                 string       `json:"auth,omitempty"`
	CALines              []string     `json:"ca_lines"`
	TLSAuthLines         []string     `json:"tls_auth_lines,omitempty"`
	TLSCryptLines        []string     `json:"tls_crypt_lines,omitempty"`
	ControlWrapDirection string       `json:"control_wrap_direction,omitempty"`
	ClientCertLines      []string     `json:"client_cert_lines,omitempty"`
	ClientKeyLines       []string     `json:"client_key_lines,omitempty"`
	NeedsAuthUserPass    bool         `json:"needs_auth_user_pass"`
	TunMTU               int          `json:"tun_mtu,omitempty"`
	Fragment             int          `json:"fragment,omitempty"`
	MssFix               int          `json:"mss_fix,omitempty"`
	MssFixMode           string       `json:"mss_fix_mode,omitempty"`
	MssFixDisabled       bool         `json:"mss_fix_disabled,omitempty"`
	CompressionLzo       string       `json:"compression_lzo,omitempty"`
	ServerName           string       `json:"server_name,omitempty"`
	ServerNameType       string       `json:"server_name_type,omitempty"`
	NSCertType           string       `json:"ns_cert_type,omitempty"`
}

var ignorableOvpnDirectives = map[string]bool{
	"client":               true,
	"dev":                  true,
	"dev-type":             true,
	"resolv-retry":         true,
	"nobind":               true,
	"persist-key":          true,
	"persist-tun":          true,
	"persist-remote-ip":    true,
	"fast-io":              true,
	"reneg-sec":            true,
	"reneg-bytes":          true,
	"verb":                 true,
	"auth-nocache":         true,
	"explicit-exit-notify": true,
	"remote-cert-tls":      true,
	"compress":             true,
	"float":                true,
	"tls-client":           true,
	"tls-version-min":      true,
	"remote-random":        true,
	"pull":                 true,
	"route-method":         true,
	"route-delay":          true,
	"sndbuf":               true,
	"rcvbuf":               true,
	"mute":                 true,
	"mute-replay-warnings": true,
}

var supportedOvpnBlocks = map[string]bool{
	"ca":        true,
	"tls-auth":  true,
	"tls-crypt": true,
	"cert":      true,
	"key":       true,
}

// ParseOvpn strictly parses an inline OpenVPN .ovpn file.
// Rejects shell hooks (up/down/script-security), external key paths (ca/cert/key file refs), and PKCS#12.
func ParseOvpn(content string) (*ParsedOvpn, error) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	type rawRemote struct {
		host  string
		port  int
		proto string
	}
	var (
		rawRemotes []rawRemote
		fileProto  = "udp"
		out        ParsedOvpn
		inBlock    string
		blockLines []string
	)

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if inBlock != "" {
			endTag := "</" + inBlock + ">"
			if strings.EqualFold(trimmed, endTag) {
				switch inBlock {
				case "ca":
					out.CALines = append([]string(nil), blockLines...)
				case "tls-auth":
					out.TLSAuthLines = append([]string(nil), blockLines...)
				case "tls-crypt":
					out.TLSCryptLines = append([]string(nil), blockLines...)
				case "cert":
					out.ClientCertLines = append([]string(nil), blockLines...)
				case "key":
					out.ClientKeyLines = append([]string(nil), blockLines...)
				}
				inBlock = ""
				blockLines = nil
				continue
			}
			if trimmed != "" {
				blockLines = append(blockLines, trimmed)
			}
			continue
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}

		// Inline XML block start (<ca>, <tls-auth>, <tls-crypt>, <cert>, <key>)
		if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") && !strings.HasPrefix(trimmed, "</") {
			tag := strings.ToLower(strings.TrimSpace(trimmed[1 : len(trimmed)-1]))
			if !supportedOvpnBlocks[tag] {
				return nil, fmt.Errorf("file: unsupported inline block <%s>", tag)
			}
			inBlock = tag
			blockLines = nil
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		dir := strings.ToLower(fields[0])
		args := fields[1:]

		switch dir {
		case "remote":
			if len(args) < 1 {
				return nil, errors.New("file: remote directive missing host")
			}
			r := rawRemote{host: args[0], port: 1194}
			if len(args) >= 2 {
				p, err := strconv.Atoi(args[1])
				if err != nil || p < 1 || p > 65535 {
					return nil, fmt.Errorf("file: invalid remote port %q", args[1])
				}
				r.port = p
			}
			if len(args) >= 3 {
				pr, err := normalizeOvpnProto(args[2])
				if err != nil {
					return nil, err
				}
				r.proto = pr
			}
			rawRemotes = append(rawRemotes, r)

		case "proto":
			if len(args) < 1 {
				return nil, errors.New("file: proto missing value")
			}
			pr, err := normalizeOvpnProto(args[0])
			if err != nil {
				return nil, err
			}
			fileProto = pr

		case "cipher":
			if len(args) >= 1 {
				c, err := validateOvpnCipher(args[0])
				if err != nil {
					return nil, err
				}
				out.Cipher = c
			}
		case "data-ciphers", "ncp-ciphers":
			if len(args) >= 1 && out.Cipher == "" {
				first := strings.Split(args[0], ":")[0]
				c, err := validateOvpnCipher(first)
				if err != nil {
					return nil, err
				}
				out.Cipher = c
			}
		case "auth":
			if len(args) >= 1 {
				a, err := validateOvpnAuth(args[0])
				if err != nil {
					return nil, err
				}
				out.Auth = a
			}
		case "key-direction":
			if len(args) >= 1 && args[0] == "1" {
				out.ControlWrapDirection = "client"
			}
		case "auth-user-pass":
			if len(args) > 0 {
				return nil, errors.New("file: external auth-user-pass file path is forbidden; supply credentials inline")
			}
			out.NeedsAuthUserPass = true
		case "tun-mtu":
			if len(args) >= 1 {
				if n, err := strconv.Atoi(args[0]); err == nil && n > 0 {
					out.TunMTU = n
				}
			}
		case "fragment":
			if len(args) != 1 {
				return nil, fmt.Errorf("file: unsupported fragment args %q", strings.Join(args, " "))
			}
			n, err := strconv.Atoi(args[0])
			if err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("file: invalid fragment %q", args[0])
			}
			if n > 0 && n < 68 {
				return nil, fmt.Errorf("file: fragment %d below 68 bytes", n)
			}
			out.Fragment = n
		case "mssfix":
			if len(args) >= 1 {
				n, err := strconv.Atoi(args[0])
				if err != nil || n < 0 || n > 65535 {
					return nil, fmt.Errorf("file: invalid mssfix %q", args[0])
				}
				if n == 0 {
					out.MssFixDisabled = true
				} else {
					out.MssFix = n
					if len(args) >= 2 && (args[1] == "mtu" || args[1] == "fixed") {
						out.MssFixMode = args[1]
					}
				}
			}
		case "comp-lzo":
			if len(args) >= 1 && strings.EqualFold(args[0], "no") {
				out.CompressionLzo = "no"
			}
		case "verify-x509-name":
			rest := strings.TrimSpace(trimmed[len(fields[0]):])
			name, ntype, err := parseX509Name(rest)
			if err != nil {
				return nil, err
			}
			out.ServerName = name
			out.ServerNameType = ntype
		case "ns-cert-type":
			if len(args) >= 1 && strings.EqualFold(args[0], "server") {
				out.NSCertType = "server"
			}
		default:
			if !ignorableOvpnDirectives[dir] {
				return nil, fmt.Errorf("file: unsupported or unsafe OpenVPN directive %q", fields[0])
			}
		}
	}

	if inBlock != "" {
		return nil, fmt.Errorf("file: unclosed <%s> block", inBlock)
	}
	if len(rawRemotes) == 0 {
		return nil, errors.New("file: .ovpn missing remote directive")
	}
	if len(out.CALines) == 0 {
		return nil, errors.New("file: .ovpn missing inline <ca> block")
	}
	if (len(out.ClientCertLines) > 0) != (len(out.ClientKeyLines) > 0) {
		return nil, errors.New("file: .ovpn must include both <cert> and <key> or neither")
	}

	seen := make(map[string]bool)
	for i, rr := range rawRemotes {
		pr := rr.proto
		if pr == "" {
			pr = fileProto
		}
		rem := OvpnRemote{Host: rr.host, Port: rr.port, Proto: pr}
		out.Remotes = append(out.Remotes, rem)
		if i == 0 {
			out.RemoteHost = rem.Host
			out.RemotePort = rem.Port
			out.Proto = rem.Proto
		}
		if rem.Port == out.RemotePort && rem.Proto == out.Proto && !seen[rem.Host] {
			seen[rem.Host] = true
			out.Servers = append(out.Servers, rem.Host)
		}
	}
	return &out, nil
}

func normalizeOvpnProto(s string) (string, error) {
	low := strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.HasPrefix(low, "udp"):
		return "udp", nil
	case strings.HasPrefix(low, "tcp"):
		return "tcp", nil
	default:
		return "", fmt.Errorf("file: unsupported OpenVPN proto %q", s)
	}
}

func parseX509Name(rest string) (string, string, error) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", errors.New("file: verify-x509-name missing name")
	}
	var name, remainder string
	if rest[0] == '"' || rest[0] == '\'' {
		q := rest[0]
		end := strings.IndexByte(rest[1:], q)
		if end < 0 {
			return "", "", errors.New("file: unclosed quote in verify-x509-name")
		}
		name = rest[1 : 1+end]
		remainder = strings.TrimSpace(rest[2+end:])
	} else {
		parts := strings.Fields(rest)
		name = parts[0]
		if len(parts) > 1 {
			remainder = parts[1]
		}
	}
	ntype := "subject"
	if remainder != "" {
		switch remainder {
		case "subject", "name", "name-prefix":
			ntype = remainder
		default:
			return "", "", fmt.Errorf("file: unsupported verify-x509-name type %q", remainder)
		}
	}
	return name, ntype, nil
}

var allowedOvpnCiphers = map[string]bool{
	"AES-256-GCM":       true,
	"AES-128-GCM":       true,
	"CHACHA20-POLY1305": true,
	"AES-256-CBC":       true,
	"AES-128-CBC":       true,
}

var allowedOvpnAuths = map[string]bool{
	"SHA256": true,
	"SHA384": true,
	"SHA512": true,
	"SHA1":   true,
}

func validateOvpnCipher(raw string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(raw))
	if !allowedOvpnCiphers[c] {
		return "", fmt.Errorf("file: cipher .ovpn không được phép %q (chỉ cho phép AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305, AES-256-CBC, AES-128-CBC)", raw)
	}
	return c, nil
}

func validateOvpnAuth(raw string) (string, error) {
	a := strings.ToUpper(strings.TrimSpace(raw))
	if !allowedOvpnAuths[a] {
		return "", fmt.Errorf("file: auth digest .ovpn không được phép %q (chỉ cho phép SHA256, SHA384, SHA512, SHA1)", raw)
	}
	return a, nil
}
