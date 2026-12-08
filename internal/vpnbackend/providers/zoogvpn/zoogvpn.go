package zoogvpn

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
	ServerPort  = 1194
	dnsCacheTTL = 15 * time.Minute
)

var (
	//go:embed assets/zoogvpn-ca.pem
	caPEM string
	//go:embed assets/zoogvpn-tls-auth.key
	tlsAuthPEM string
	//go:embed assets/zoogvpn-servers.json
	serversJSON []byte
)

// ZoogSecret holds ZoogVPN OpenVPN username/password credentials.
type ZoogSecret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// ZoogServer matches one entry in zoogvpn-servers.json.
type ZoogServer struct {
	Host        string `json:"host"`
	Country     string `json:"country"`
	CountryName string `json:"countryName"`
	City        string `json:"city"`
	Protos      struct {
		UDP int `json:"udp,omitempty"`
		TCP int `json:"tcp,omitempty"`
	} `json:"protos"`
}

type serversFile struct {
	Scanned string       `json:"scanned,omitempty"`
	Servers []ZoogServer `json:"servers"`
}

// ZoogLocation groups bundled ZoogVPN hostnames by (country, city).
type ZoogLocation struct {
	Key         string
	Country     string
	CountryName string
	City        string
	Label       string
	Hosts       []string
	FreeHosts   []string
}

type sharedProfile struct {
	caLines      []string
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
		if profileData.caLines, err = linesOfPEMBlock(caPEM, "zoogvpn ca"); err != nil {
			profileErr = err
			return
		}
		if profileData.tlsAuthLines, err = linesOfPEMBlock(tlsAuthPEM, "zoogvpn tls-auth"); err != nil {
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

// IsFreeTierHost reports whether host is one of ZoogVPN's free-tier servers (*.zgfree.info).
func IsFreeTierHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), ".zgfree.info")
}

// ValidateCredentials validates ZoogVPN account username/password.
func ValidateCredentials(username, password string) (*ZoogSecret, error) {
	u := strings.TrimSpace(username)
	if u == "" {
		return nil, errors.New("zoogvpn: vui lòng nhập Username")
	}
	if password == "" {
		return nil, errors.New("zoogvpn: vui lòng nhập Password")
	}
	return &ZoogSecret{Username: u, Password: password}, nil
}

// DecodeZoogSecret decodes a JSON-encoded ZoogSecret.
func DecodeZoogSecret(raw string) (*ZoogSecret, error) {
	var sec ZoogSecret
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return nil, err
	}
	if sec.Username == "" || sec.Password == "" {
		return nil, errors.New("zoogvpn: secret thiếu username/password")
	}
	return &sec, nil
}

// BuildEndpoint constructs the sing-box 1.14.2 openvpn-client endpoint map for serverIP.
func (s *ZoogSecret) BuildEndpoint(serverIP string) (map[string]any, error) {
	if s == nil || s.Username == "" || s.Password == "" {
		return nil, errors.New("zoogvpn: thiếu username/password")
	}
	target := strings.TrimSpace(serverIP)
	if target == "" {
		return nil, errors.New("zoogvpn: thiếu server IP")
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
			"certificate":            prof.caLines,
			"remote_certificate_tls": "server",
			"control_wrap": map[string]any{
				"type":      "tls_auth",
				"key":       prof.tlsAuthLines,
				"direction": "client",
			},
		},
		"data_ciphers":         []string{"AES-256-GCM"},
		"auth":                 "SHA256",
		"route_no_pull":        true,
		"explicit_exit_notify": 2,
		"mtu":                  1400,
	}, nil
}

type dnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

// Catalog holds the bundled ZoogVPN locations and caches DNS IPv4 resolution.
type Catalog struct {
	locations  []ZoogLocation
	byKey      map[string]ZoogLocation
	lookupIPv4 func(ctx context.Context, host string) ([]string, error)

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
}

// NewCatalog initializes the embedded ZoogVPN server catalog.
func NewCatalog() *Catalog {
	var sf serversFile
	_ = json.Unmarshal(serversJSON, &sf)
	locs := groupLocations(sf.Servers)
	byKey := make(map[string]ZoogLocation, len(locs))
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

// ModelLocations returns all bundled ZoogVPN locations in shared model.VPNLocation format.
func (c *Catalog) ModelLocations() []model.VPNLocation {
	out := make([]model.VPNLocation, 0, len(c.locations))
	for _, l := range c.locations {
		out = append(out, model.VPNLocation{
			Key:         l.Key,
			Provider:    model.VPNProviderZoogVPN,
			Country:     l.Country,
			CountryName: l.CountryName,
			City:        l.City,
			Label:       l.Label,
			ServerCount: len(l.Hosts),
			Servers:     append([]string(nil), l.Hosts...),
		})
	}
	return out
}

// LookupLocation returns a bundled location by key.
func (c *Catalog) LookupLocation(locKey string) (*ZoogLocation, error) {
	loc, ok := c.byKey[locKey]
	if !ok {
		return nil, fmt.Errorf("zoogvpn: không tìm thấy location %q", locKey)
	}
	return &loc, nil
}

// ResolveServerIPs resolves the location's hostnames to unique IPv4 addresses (cached 15m).
func (c *Catalog) ResolveServerIPs(ctx context.Context, locKey string) ([]string, error) {
	loc, err := c.LookupLocation(locKey)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var ips []string
	for _, host := range loc.Hosts {
		for _, ip := range c.resolveHostIPv4(ctx, host) {
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("zoogvpn: không phân giải được IPv4 cho location %s", locKey)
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

	rCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	res, err := lookup(rCtx, host)
	cancel()
	if err == nil {
		seen := make(map[string]bool)
		var out []string
		for _, raw := range res {
			if ip, perr := netip.ParseAddr(strings.TrimSpace(raw)); perr == nil && ip.Unmap().Is4() {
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
		if len(out) > 0 {
			c.dnsMu.Lock()
			c.dnsCache[host] = dnsCacheEntry{ips: out, expiresAt: now.Add(dnsCacheTTL)}
			c.dnsMu.Unlock()
			return out
		}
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

func locationKey(country, city, countryName string) string {
	cc := strings.ToUpper(strings.TrimSpace(country))
	if city == "" || city == countryName {
		return "zoogvpn:" + cc
	}
	return fmt.Sprintf("zoogvpn:%s-%s", cc, slugify(city))
}

func groupLocations(servers []ZoogServer) []ZoogLocation {
	byKey := make(map[string]*ZoogLocation)
	var order []string
	for _, s := range servers {
		key := locationKey(s.Country, s.City, s.CountryName)
		loc := byKey[key]
		if loc == nil {
			countryWide := s.City == "" || s.City == s.CountryName
			city := s.City
			if city == "" {
				city = s.CountryName
			}
			label := s.CountryName
			if !countryWide {
				label = fmt.Sprintf("%s — %s", s.CountryName, s.City)
			}
			loc = &ZoogLocation{
				Key:         key,
				Country:     strings.ToUpper(strings.TrimSpace(s.Country)),
				CountryName: s.CountryName,
				City:        city,
				Label:       label,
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
		if IsFreeTierHost(s.Host) {
			dupFree := false
			for _, fh := range loc.FreeHosts {
				if fh == s.Host {
					dupFree = true
					break
				}
			}
			if !dupFree {
				loc.FreeHosts = append(loc.FreeHosts, s.Host)
			}
		}
	}
	sort.Strings(order)
	out := make([]ZoogLocation, 0, len(order))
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
