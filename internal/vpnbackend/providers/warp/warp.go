package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"v6node/internal/model"
)

const (
	DefaultAPIBase       = "https://api.cloudflareclient.com/v0a2158"
	DefaultPeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	DefaultAddressV4     = "172.16.0.2/32"
	DefaultPort          = 2408
)

var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// DefaultAnycastEndpoints is a curated pool of Cloudflare WARP Anycast IPv4 endpoints & UDP ports.
var DefaultAnycastEndpoints = []string{
	"162.159.192.1:2408",
	"162.159.192.2:2408",
	"162.159.192.3:2408",
	"162.159.192.4:500",
	"162.159.192.5:1701",
	"162.159.192.6:4500",
	"162.159.193.1:2408",
	"162.159.193.2:2408",
	"162.159.193.3:500",
	"162.159.193.4:4500",
	"162.159.195.1:2408",
	"162.159.195.2:2408",
}

// WARPSecret stores the derived Cloudflare WARP WireGuard credentials (encrypted at Hub & leased to VPN Node).
type WARPSecret struct {
	DeviceID       string   `json:"device_id,omitempty"`
	AccessToken    string   `json:"access_token,omitempty"`
	LicenseKey     string   `json:"license_key,omitempty"`
	AccountType    string   `json:"account_type,omitempty"` // free | unlimited (WARP+)
	PrivateKey     string   `json:"private_key"`
	PublicKey      string   `json:"public_key,omitempty"`
	PeerPublicKey  string   `json:"peer_public_key"`
	AddressV4      string   `json:"address_v4"`
	AddressV6      string   `json:"address_v6,omitempty"`
	ClientID       string   `json:"client_id,omitempty"` // base64 3-byte client_id
	Reserved       []int    `json:"reserved"`            // 3-byte reserved header for Cloudflare WARP
	CustomEndpoint string   `json:"custom_endpoint,omitempty"`
	Endpoints      []string `json:"endpoints,omitempty"`
}

// IsWGKey reports whether s is a valid 44-char base64 Curve25519 WireGuard key.
func IsWGKey(s string) bool {
	return wgKeyRe.MatchString(strings.TrimSpace(s))
}

// GenerateWGKeyPair generates a fresh Curve25519 WireGuard keypair using Go stdlib crypto/ecdh.
func GenerateWGKeyPair() (privB64, pubB64 string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()),
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		nil
}

// ParseReserved parses Cloudflare WARP reserved bytes from either:
//   - base64 client_id (e.g. "6hHy" -> [234, 17, 242])
//   - comma-separated integers (e.g. "234,17,242" or "[234, 17, 242]")
func ParseReserved(raw string) ([]int, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, "", errors.New("warp: thiếu client_id / reserved bytes")
	}
	cleaned := strings.Trim(s, "[] ")
	if strings.Contains(cleaned, ",") {
		parts := strings.Split(cleaned, ",")
		if len(parts) != 3 {
			return nil, "", fmt.Errorf("warp: reserved phải gồm đúng 3 byte, nhận %d", len(parts))
		}
		res := make([]int, 3)
		rawBytes := make([]byte, 3)
		for i, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				return nil, "", fmt.Errorf("warp: byte reserved không hợp lệ: %q", p)
			}
			res[i] = n
			rawBytes[i] = byte(n)
		}
		return res, base64.StdEncoding.EncodeToString(rawBytes), nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(b) != 3 {
		return nil, "", fmt.Errorf("warp: client_id/reserved base64 không hợp lệ (%q)", raw)
	}
	return []int{int(b[0]), int(b[1]), int(b[2])}, base64.StdEncoding.EncodeToString(b), nil
}

// NormalizeEndpoint validates and normalizes an IPv4 endpoint ("162.159.192.1" or "162.159.192.1:2408").
func NormalizeEndpoint(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	host := s
	port := DefaultPort
	if strings.Contains(s, ":") {
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return "", fmt.Errorf("warp: endpoint không hợp lệ %q (dùng dạng IP:PORT, vd 162.159.192.1:2408)", raw)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("warp: port endpoint không hợp lệ %q", pStr)
		}
		host = h
		port = p
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil || !ip.Unmap().Is4() {
		return "", fmt.Errorf("warp: endpoint phải là địa chỉ IPv4 hợp lệ (%q)", host)
	}
	return fmt.Sprintf("%s:%d", ip.Unmap().String(), port), nil
}

// RegisterDevice registers a brand-new Cloudflare WARP Free device using pure Go (no external wgcf binary),
// and optionally attaches a WARP+ licenseKey and custom endpoint IP:port.
func RegisterDevice(ctx context.Context, httpClient *http.Client, apiBase, licenseKey, customEndpoint string) (*WARPSecret, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = DefaultAPIBase
	}

	epNorm, err := NormalizeEndpoint(customEndpoint)
	if err != nil {
		return nil, err
	}

	privB64, pubB64, err := GenerateWGKeyPair()
	if err != nil {
		return nil, fmt.Errorf("warp keygen: %w", err)
	}

	payload := map[string]any{
		"key":        pubB64,
		"install_id": "",
		"fcm_token":  "",
		"tos":        time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"model":      "PC",
		"type":       "Android",
		"locale":     "en_US",
	}
	bodyBytes, _ := json.Marshal(payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/reg", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	setCFHeaders(req, "")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("warp: không kết nối được Cloudflare registration API: %w", err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("warp: Cloudflare API trả về HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var regResp struct {
		ID      string `json:"id"`
		Token   string `json:"token"`
		Account struct {
			AccountType string `json:"account_type"`
			License     string `json:"license"`
		} `json:"account"`
		Config struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					V4 string `json:"v4"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(rawResp, &regResp); err != nil {
		return nil, fmt.Errorf("warp: parse Cloudflare response thất bại: %w", err)
	}
	if regResp.ID == "" || regResp.Config.ClientID == "" {
		return nil, errors.New("warp: phản hồi Cloudflare thiếu id hoặc client_id")
	}

	reserved, clientIDNorm, err := ParseReserved(regResp.Config.ClientID)
	if err != nil {
		return nil, err
	}

	addrV4 := strings.TrimSpace(regResp.Config.Interface.Addresses.V4)
	if addrV4 == "" {
		addrV4 = DefaultAddressV4
	} else if !strings.Contains(addrV4, "/") {
		addrV4 += "/32"
	}
	addrV6 := strings.TrimSpace(regResp.Config.Interface.Addresses.V6)
	if addrV6 != "" && !strings.Contains(addrV6, "/") {
		addrV6 += "/128"
	}

	peerPub := DefaultPeerPublicKey
	if len(regResp.Config.Peers) > 0 && IsWGKey(regResp.Config.Peers[0].PublicKey) {
		peerPub = regResp.Config.Peers[0].PublicKey
	}

	accType := regResp.Account.AccountType
	if accType == "" {
		accType = "free"
	}
	licTrim := strings.TrimSpace(licenseKey)
	if licTrim != "" && regResp.Token != "" {
		if err := applyLicenseKey(ctx, httpClient, base, regResp.ID, regResp.Token, licTrim); err != nil {
			return nil, err
		}
		accType = "unlimited"
	}

	endpoints := buildEndpointPool(epNorm, regResp.Config.Peers)
	return &WARPSecret{
		DeviceID:       regResp.ID,
		AccessToken:    regResp.Token,
		LicenseKey:     licTrim,
		AccountType:    accType,
		PrivateKey:     privB64,
		PublicKey:      pubB64,
		PeerPublicKey:  peerPub,
		AddressV4:      addrV4,
		AddressV6:      addrV6,
		ClientID:       clientIDNorm,
		Reserved:       reserved,
		CustomEndpoint: epNorm,
		Endpoints:      endpoints,
	}, nil
}

func applyLicenseKey(ctx context.Context, httpClient *http.Client, base, deviceID, token, licenseKey string) error {
	b, _ := json.Marshal(map[string]string{"license": licenseKey})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/reg/"+deviceID+"/account", bytes.NewReader(b))
	if err != nil {
		return err
	}
	setCFHeaders(req, token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("warp: gắn license WARP+ thất bại: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("warp: license WARP+ không hợp lệ hoặc hết slot (HTTP %d: %s)", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func setCFHeaders(req *http.Request, bearerToken string) {
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.11-2223")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
}

func buildEndpointPool(customEp string, peers []struct {
	PublicKey string `json:"public_key"`
	Endpoint  struct {
		V4 string `json:"v4"`
	} `json:"endpoint"`
}) []string {
	if customEp != "" {
		return []string{customEp}
	}
	seen := make(map[string]bool)
	var out []string
	for _, p := range peers {
		if norm, err := NormalizeEndpoint(p.Endpoint.V4); err == nil && norm != "" && !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	for _, ep := range DefaultAnycastEndpoints {
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

// ParseManual creates a WARPSecret from manually supplied WireGuard private key + client_id/reserved bytes.
func ParseManual(privateKey, reservedRaw, addressV4, customEndpoint string) (*WARPSecret, error) {
	priv := strings.TrimSpace(privateKey)
	if !IsWGKey(priv) {
		return nil, errors.New("warp: WireGuard PrivateKey không hợp lệ (cần 44 ký tự base64)")
	}
	res, cid, err := ParseReserved(reservedRaw)
	if err != nil {
		return nil, err
	}
	epNorm, err := NormalizeEndpoint(customEndpoint)
	if err != nil {
		return nil, err
	}
	v4 := strings.TrimSpace(addressV4)
	if v4 == "" {
		v4 = DefaultAddressV4
	} else if !strings.Contains(v4, "/") {
		v4 += "/32"
	}
	if _, err := netip.ParsePrefix(v4); err != nil {
		return nil, fmt.Errorf("warp: địa chỉ IPv4 không hợp lệ: %q", v4)
	}
	eps := DefaultAnycastEndpoints
	if epNorm != "" {
		eps = []string{epNorm}
	}
	return &WARPSecret{
		AccountType:    "manual",
		PrivateKey:     priv,
		PeerPublicKey:  DefaultPeerPublicKey,
		AddressV4:      v4,
		ClientID:       cid,
		Reserved:       res,
		CustomEndpoint: epNorm,
		Endpoints:      append([]string(nil), eps...),
	}, nil
}

// DecodeWARPSecret parses a JSON-encoded WARPSecret.
func DecodeWARPSecret(raw string) (*WARPSecret, error) {
	var sec WARPSecret
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return nil, err
	}
	if !IsWGKey(sec.PrivateKey) {
		return nil, errors.New("warp: secret thiếu private_key hợp lệ")
	}
	if len(sec.Reserved) != 3 {
		return nil, errors.New("warp: secret thiếu reserved 3 byte")
	}
	if sec.PeerPublicKey == "" {
		sec.PeerPublicKey = DefaultPeerPublicKey
	}
	if sec.AddressV4 == "" {
		sec.AddressV4 = DefaultAddressV4
	}
	if len(sec.Endpoints) == 0 {
		if sec.CustomEndpoint != "" {
			sec.Endpoints = []string{sec.CustomEndpoint}
		} else {
			sec.Endpoints = append([]string(nil), DefaultAnycastEndpoints...)
		}
	}
	return &sec, nil
}

// Location returns the VPNLocation descriptor for this Cloudflare WARP account.
func (s *WARPSecret) Location(accountID, name string) model.VPNLocation {
	eps := s.Endpoints
	if len(eps) == 0 {
		eps = DefaultAnycastEndpoints
	}
	modeLabel := "Cloudflare WARP Anycast"
	if s.CustomEndpoint != "" {
		modeLabel = fmt.Sprintf("Cloudflare WARP (%s)", s.CustomEndpoint)
	} else if s.AccountType == "unlimited" {
		modeLabel = "Cloudflare WARP+ Anycast"
	}
	return model.VPNLocation{
		Key:         "warp:" + accountID,
		Provider:    model.VPNProviderWARP,
		Country:     "CF",
		CountryName: "Cloudflare Anycast",
		City:        name,
		Label:       fmt.Sprintf("%s — %s", name, modeLabel),
		ServerCount: len(eps),
		Servers:     append([]string(nil), eps...),
	}
}

// BuildEndpoint produces a sing-box 1.14.2 WireGuard endpoint map with Cloudflare WARP reserved bytes.
func (s *WARPSecret) BuildEndpoint(serverAddr string) (map[string]any, error) {
	if s == nil || !IsWGKey(s.PrivateKey) {
		return nil, errors.New("warp: private_key không hợp lệ")
	}
	if len(s.Reserved) != 3 {
		return nil, errors.New("warp: reserved phải gồm đúng 3 byte")
	}
	target := strings.TrimSpace(serverAddr)
	if target == "" {
		if s.CustomEndpoint != "" {
			target = s.CustomEndpoint
		} else {
			target = DefaultAnycastEndpoints[0]
		}
	}
	host := target
	port := DefaultPort
	if strings.Contains(target, ":") {
		h, pStr, err := net.SplitHostPort(target)
		if err != nil {
			return nil, fmt.Errorf("warp: endpoint không hợp lệ %q", target)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("warp: port endpoint không hợp lệ %q", pStr)
		}
		host = h
		port = p
	}
	peerPub := s.PeerPublicKey
	if peerPub == "" {
		peerPub = DefaultPeerPublicKey
	}
	addrV4 := s.AddressV4
	if addrV4 == "" {
		addrV4 = DefaultAddressV4
	}
	return map[string]any{
		"type":        "wireguard",
		"address":     []string{addrV4},
		"private_key": s.PrivateKey,
		"mtu":         1280,
		"peers": []map[string]any{
			{
				"address":                       host,
				"port":                          port,
				"public_key":                    peerPub,
				"allowed_ips":                   []string{"0.0.0.0/0"},
				"reserved":                      s.Reserved,
				"persistent_keepalive_interval": 25,
			},
		},
	}, nil
}
