package expressvpn

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
)

const (
	ServerPort         = 1195
	MaxCredentialBytes = 128
	dnsCacheTTL        = 15 * time.Minute
)

var (
	//go:embed assets/expressvpn-ca.pem
	caPEM string
	//go:embed assets/expressvpn-client.crt
	clientCertPEM string
	//go:embed assets/expressvpn-client.key
	clientKeyPEM string
	//go:embed assets/expressvpn-tls-auth.key
	tlsAuthPEM string
	//go:embed assets/expressvpn-servers.json
	serversJSON []byte
)

// ExpressSecret holds ExpressVPN manual-configuration OpenVPN credentials (never account email/password).
type ExpressSecret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// ExpressServer matches one entry in expressvpn-servers.json.
type ExpressServer struct {
	Host        string `json:"host"`
	Country     string `json:"country"`
	CountryName string `json:"countryName"`
	City        string `json:"city"`
	Via         string `json:"via,omitempty"`
}

type serversFile struct {
	Servers []ExpressServer `json:"servers"`
}

// ExpressLocation groups bundled ExpressVPN hostnames by geographic location.
type ExpressLocation struct {
	Key         string
	Country     string
	CountryName string
	City        string
	Label       string
	Virtual     bool
	Hosts       []string
}

type sharedProfile struct {
	caLines      []string
	certLines    []string
	keyLines     []string
	tlsAuthLines []string
}

var (
	profileOnce sync.Once
	profileData sharedProfile
	profileErr  error
)

func loadSharedProfile() (sharedProfile, error) {
	profileOnce.Do(func() {
		var err error
		if profileData.caLines, err = linesOfPEMBlock(caPEM, "expressvpn ca"); err != nil {
			profileErr = err
			return
		}
		if profileData.certLines, err = linesOfPEMBlock(clientCertPEM, "expressvpn cert"); err != nil {
			profileErr = err
			return
		}
		if profileData.keyLines, err = linesOfPEMBlock(clientKeyPEM, "expressvpn key"); err != nil {
			profileErr = err
			return
		}
		if profileData.tlsAuthLines, err = linesOfPEMBlock(tlsAuthPEM, "expressvpn tls-auth"); err != nil {
			profileErr = err
			return
		}
	})
	return profileData, profileErr
}

func linesOfPEMBlock(text, owner string) ([]string, error) {
	raw := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	start, end := -1, -1
	for i, l := range lines {
		if start == -1 && strings.HasPrefix(l, "-----BEGIN") {
			start = i
		}
		if strings.HasPrefix(l, "-----END") {
			end = i
			break
		}
	}
	if start == -1 || end == -1 || end < start {
		return nil, fmt.Errorf("%s: missing -----BEGIN/-----END PEM block", owner)
	}
	out := make([]string, 0, end-start+1)
	for i := start; i <= end; i++ {
		out = append(out, strings.TrimRight(lines[i], "\r"))
	}
	return out, nil
}

// ValidateCredentials verifies ExpressVPN manual-config OpenVPN username/password.
func ValidateCredentials(username, password string) (*ExpressSecret, string, error) {
	u := strings.TrimSpace(username)
	p := strings.TrimSpace(password)
	if u == "" {
		return nil, "", errors.New("expressvpn: vui lòng nhập Manual OpenVPN Username")
	}
	if p == "" {
		return nil, "", errors.New("expressvpn: vui lòng nhập Manual OpenVPN Password")
	}
	if strings.Contains(u, "@") {
		return nil, "", errors.New("expressvpn: không dùng email tài khoản — hãy lấy Username/Password trong mục Manual configuration → OpenVPN")
	}
	if len(u) > MaxCredentialBytes || len(p) > MaxCredentialBytes {
		return nil, "", fmt.Errorf("expressvpn: username/password vượt quá giới hạn %d bytes", MaxCredentialBytes)
	}
	hint := "••••"
	if len(u) > 6 {
		hint = "…" + u[len(u)-4:]
	}
	return &ExpressSecret{Username: u, Password: p}, "user " + hint, nil
}

// DecodeExpressSecret parses a JSON-encoded ExpressSecret.
func DecodeExpressSecret(raw string) (*ExpressSecret, error) {
	var sec ExpressSecret
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return nil, err
	}
	if sec.Username == "" || sec.Password == "" {
		return nil, errors.New("expressvpn: secret thiếu username/password")
	}
	return &sec, nil
}

// BuildEndpoint constructs the sing-box 1.14.2 openvpn-client endpoint map for serverIP.
func (s *ExpressSecret) BuildEndpoint(serverIP string) (map[string]any, error) {
	if s == nil || s.Username == "" || s.Password == "" {
		return nil, errors.New("expressvpn: thiếu username/password")
	}
	target := strings.TrimSpace(serverIP)
	if target == "" {
		return nil, errors.New("expressvpn: thiếu server IP")
	}
	prof, err := loadSharedProfile()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"type":        "openvpn-client",
		"server":      target,
		"server_port": ServerPort,
		"network":     "udp",
		"username":    s.Username,
		"password":    s.Password,
		"tls": map[string]any{
			"server_name":         "Server",
			"server_name_type":    "name-prefix",
			"certificate":         prof.caLines,
			"client_certificate":  prof.certLines,
			"client_key":          prof.keyLines,
			"ns_certificate_type": "server",
			"control_wrap": map[string]any{
				"type":      "tls_auth",
				"key":       prof.tlsAuthLines,
				"direction": "client",
			},
		},
		"data_ciphers":    []string{"AES-256-GCM"},
		"auth":            "SHA512",
		"fragment":        1300,
		"mss_fix":         1200,
		"compression_lzo": "no",
		"route_no_pull":   true,
		"mtu":             1500,
	}, nil
}

type dnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

// Catalog holds the bundled ExpressVPN locations and caches DNS A-record pool resolution.
type Catalog struct {
	locations  []ExpressLocation
	byKey      map[string]ExpressLocation
	lookupIPv4 func(ctx context.Context, host string) ([]string, error)

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
}

// NewCatalog initializes the embedded ExpressVPN server catalog.
func NewCatalog() *Catalog {
	var sf serversFile
	_ = json.Unmarshal(serversJSON, &sf)
	locs := groupLocations(sf.Servers)
	byKey := make(map[string]ExpressLocation, len(locs))
	for _, l := range locs {
		byKey[l.Key] = l
	}
	return &Catalog{
		locations:  locs,
		byKey:      byKey,
		lookupIPv4: defaultLookupIPv4,
		dnsCache:   make(map[string]dnsCacheEntry),
	}
}

// SetLookupFunc overrides DNS resolution (used in unit tests).
func (c *Catalog) SetLookupFunc(fn func(ctx context.Context, host string) ([]string, error)) {
	c.dnsMu.Lock()
	c.lookupIPv4 = fn
	c.dnsCache = make(map[string]dnsCacheEntry)
	c.dnsMu.Unlock()
}

// ModelLocations returns all bundled ExpressVPN locations in shared model.VPNLocation format.
func (c *Catalog) ModelLocations() []model.VPNLocation {
	out := make([]model.VPNLocation, 0, len(c.locations))
	for _, l := range c.locations {
		out = append(out, model.VPNLocation{
			Key:         l.Key,
			Provider:    model.VPNProviderExpressVPN,
			Country:     l.Country,
			CountryName: l.CountryName,
			City:        l.City,
			Label:       l.Label,
			ServerCount: len(l.Hosts),
			Servers:     append([]string(nil), l.Hosts...),
			Virtual:     l.Virtual,
		})
	}
	return out
}

// LookupLocation returns a bundled location by key.
func (c *Catalog) LookupLocation(locKey string) (*ExpressLocation, error) {
	loc, ok := c.byKey[locKey]
	if !ok {
		return nil, fmt.Errorf("expressvpn: không tìm thấy location %q", locKey)
	}
	return &loc, nil
}

// ResolveServerIPs resolves the location's hostnames to unique IPv4 A records (cached 15m).
func (c *Catalog) ResolveServerIPs(ctx context.Context, locKey string) ([]string, error) {
	loc, err := c.LookupLocation(locKey)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var ips []string
	for _, host := range loc.Hosts {
		resolved := c.resolveHostIPv4(ctx, host)
		for _, ip := range resolved {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("expressvpn: không phân giải được IPv4 cho location %s (%s)", locKey, strings.Join(loc.Hosts, ","))
	}
	sort.Strings(ips)
	return ips, nil
}

var endpointSSRFGuard = proxyengine.NewSSRFGuard(false)

func (c *Catalog) resolveHostIPv4(ctx context.Context, host string) []string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().Is4() {
		u := addr.Unmap()
		if endpointSSRFGuard.CheckAddr(u, ServerPort) != nil {
			return nil
		}
		return []string{u.String()}
	}
	now := time.Now()
	c.dnsMu.RLock()
	ent, ok := c.dnsCache[host]
	lookup := c.lookupIPv4
	c.dnsMu.RUnlock()
	if ok && now.Before(ent.expiresAt) && len(ent.ips) > 0 {
		return ent.ips
	}

	seen := make(map[string]bool)
	var out []string
	// 2 rounds capture round-robin A records cleanly without slowing startup.
	for round := 0; round < 2; round++ {
		rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		res, err := lookup(rCtx, host)
		cancel()
		if err != nil {
			continue
		}
		for _, raw := range res {
			if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.Unmap().Is4() {
				u := ip.Unmap()
				if endpointSSRFGuard.CheckAddr(u, ServerPort) != nil {
					continue
				}
				s := u.String()
				if !seen[s] {
					seen[s] = true
					out = append(out, s)
				}
			}
		}
	}
	if len(out) > 0 {
		c.dnsMu.Lock()
		c.dnsCache[host] = dnsCacheEntry{ips: out, expiresAt: now.Add(dnsCacheTTL)}
		c.dnsMu.Unlock()
		return out
	}
	if ok && len(ent.ips) > 0 {
		return ent.ips
	}
	return nil
}

func defaultLookupIPv4(ctx context.Context, host string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			out = append(out, ip4.String())
		}
	}
	return out, nil
}

func locationKey(s ExpressServer) string {
	cc := strings.ToUpper(strings.TrimSpace(s.Country))
	if s.City == "" && s.Via == "" {
		return "expressvpn:" + cc
	}
	city := s.City
	if s.Via != "" {
		city = "via " + s.Via
	}
	return fmt.Sprintf("expressvpn:%s-%s", cc, slugify(city))
}

func groupLocations(servers []ExpressServer) []ExpressLocation {
	byKey := make(map[string]*ExpressLocation)
	var order []string
	for _, s := range servers {
		key := locationKey(s)
		loc := byKey[key]
		if loc == nil {
			city := s.City
			if s.Via != "" {
				city = "via " + s.Via
			} else if city == "" {
				city = s.CountryName
			}
			label := s.CountryName
			if s.Via != "" {
				label = fmt.Sprintf("%s (via %s)", s.CountryName, s.Via)
			} else if s.City != "" {
				label = fmt.Sprintf("%s — %s", s.CountryName, s.City)
			}
			loc = &ExpressLocation{
				Key:         key,
				Country:     strings.ToUpper(strings.TrimSpace(s.Country)),
				CountryName: s.CountryName,
				City:        city,
				Label:       label,
				Virtual:     s.Via != "",
				Hosts:       []string{s.Host},
			}
			byKey[key] = loc
			order = append(order, key)
		} else {
			dup := false
			for _, h := range loc.Hosts {
				if h == s.Host {
					dup = true
					break
				}
			}
			if !dup {
				loc.Hosts = append(loc.Hosts, s.Host)
			}
		}
	}
	sort.Strings(order)
	out := make([]ExpressLocation, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out
}

func slugify(raw string) string {
	var sb strings.Builder
	prevDash := true
	for _, r := range strings.ToUpper(raw) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
			prevDash = false
		} else if unicode.IsSpace(r) || r == '-' || r == '_' || !unicode.IsLetter(r) {
			if !prevDash {
				sb.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(sb.String(), "-")
}
