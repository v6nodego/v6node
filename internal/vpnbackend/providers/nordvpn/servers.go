package nordvpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"v6node/internal/model"
)

const (
	ServersCacheTTL = 12 * time.Hour
	StandardGroupID = 11
	DefaultServersURL = "https://api.nordvpn.com/v1/servers?limit=16384" +
		"&filters[servers_technologies][identifier]=wireguard_udp" +
		"&filters[servers_groups][id]=11" +
		"&fields[servers.hostname]&fields[servers.station]&fields[servers.load]&fields[servers.status]" +
		"&fields[servers.groups.id]&fields[servers.locations.country.id]&fields[servers.locations.country.city.id]" +
		"&fields[servers.locations.country.code]&fields[servers.locations.country.name]&fields[servers.locations.country.city.name]" +
		"&fields[servers.technologies.identifier]&fields[servers.technologies.metadata]&fields[servers.technologies.pivot.status]" +
		"&fields[servers.specifications.identifier]&fields[servers.specifications.values]"
)

// NordServer holds one NordLynx standard-group WireGuard server.
type NordServer struct {
	IP        string `json:"ip"`
	Hostname  string `json:"hostname"`
	Load      int    `json:"load"`
	PublicKey string `json:"public_key"`
	Virtual   bool   `json:"virtual,omitempty"`
}

// NordLocation groups online NordLynx servers by (country, city).
type NordLocation struct {
	Key         string       `json:"key"`
	Country     string       `json:"country"`
	CountryName string       `json:"country_name"`
	City        string       `json:"city"`
	CountryID   int          `json:"country_id,omitempty"`
	CityID      int          `json:"city_id,omitempty"`
	Servers     []NordServer `json:"servers"`
	Virtual     bool         `json:"virtual,omitempty"`
}

type serversCacheFile struct {
	Version   int            `json:"version"`
	FetchedAt time.Time      `json:"fetched_at"`
	Locations []NordLocation `json:"locations"`
}

// Catalog caches NordVPN's public WireGuard server list on disk for 12h (offline resilient!).
type Catalog struct {
	mu         sync.RWMutex
	cachePath  string
	serversURL string
	httpClient *http.Client
	fetchedAt  time.Time
	locations  []NordLocation
	byKey      map[string]NordLocation
	byServerIP map[string]NordServer
}

// NewCatalog creates a NordVPN server catalog backed by a 12h atomic disk cache.
func NewCatalog(cachePath string, httpClient *http.Client) *Catalog {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	c := &Catalog{
		cachePath:  cachePath,
		serversURL: DefaultServersURL,
		httpClient: httpClient,
		byKey:      make(map[string]NordLocation),
		byServerIP: make(map[string]NordServer),
	}
	c.loadFromDisk()
	return c
}

// SetServersURL overrides the upstream API URL (used in tests).
func (c *Catalog) SetServersURL(u string) {
	c.mu.Lock()
	c.serversURL = u
	c.mu.Unlock()
}

func (c *Catalog) loadFromDisk() {
	if c.cachePath == "" {
		return
	}
	b, err := os.ReadFile(c.cachePath)
	if err != nil {
		return
	}
	var cf serversCacheFile
	if err := json.Unmarshal(b, &cf); err != nil || cf.Version != 2 {
		return
	}
	c.setLocations(cf.Locations, cf.FetchedAt)
}

func (c *Catalog) setLocations(locs []NordLocation, fetchedAt time.Time) {
	byKey := make(map[string]NordLocation, len(locs))
	byIP := make(map[string]NordServer, len(locs)*4)
	for _, l := range locs {
		byKey[l.Key] = l
		for _, s := range l.Servers {
			byIP[s.IP] = s
		}
	}
	c.mu.Lock()
	c.locations = locs
	c.fetchedAt = fetchedAt
	c.byKey = byKey
	c.byServerIP = byIP
	c.mu.Unlock()
}

// Locations returns cached locations, fetching from NordVPN's public API if stale (>12h) or empty.
func (c *Catalog) Locations(ctx context.Context) ([]NordLocation, error) {
	c.mu.RLock()
	fresh := len(c.locations) > 0 && time.Since(c.fetchedAt) < ServersCacheTTL
	cached := append([]NordLocation(nil), c.locations...)
	c.mu.RUnlock()
	if fresh {
		return cached, nil
	}

	locs, err := c.fetchFresh(ctx)
	if err != nil {
		if len(cached) > 0 {
			// Offline resilience: serve stale cache rather than failing!
			return cached, nil
		}
		return nil, err
	}
	return locs, nil
}

// ModelLocations converts cached NordLocations into shared model.VPNLocation DTOs.
func (c *Catalog) ModelLocations(ctx context.Context) ([]model.VPNLocation, error) {
	locs, err := c.Locations(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.VPNLocation, 0, len(locs))
	for _, l := range locs {
		ips := make([]string, len(l.Servers))
		for i, s := range l.Servers {
			ips[i] = s.IP
		}
		out = append(out, model.VPNLocation{
			Key:         l.Key,
			Provider:    model.VPNProviderNordVPN,
			Country:     l.Country,
			CountryName: l.CountryName,
			City:        l.City,
			Label:       fmt.Sprintf("%s — %s", l.CountryName, l.City),
			ServerCount: len(ips),
			Servers:     ips,
			Virtual:     l.Virtual,
		})
	}
	return out, nil
}

// LookupLocation returns a location by key from the catalog (auto-fetching if empty).
func (c *Catalog) LookupLocation(ctx context.Context, key string) (*NordLocation, error) {
	c.mu.RLock()
	loc, ok := c.byKey[key]
	c.mu.RUnlock()
	if ok {
		return &loc, nil
	}
	if _, err := c.Locations(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	loc, ok = c.byKey[key]
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("nordvpn: location %q not found", key)
	}
	return &loc, nil
}

// BuildEndpoint produces a sing-box WireGuard endpoint map for a specific NordLynx server IP.
func (c *Catalog) BuildEndpoint(ctx context.Context, privateKey, serverIP string) (map[string]any, error) {
	if !IsWGKey(privateKey) {
		return nil, errors.New("nordvpn: invalid WireGuard private key")
	}
	c.mu.RLock()
	srv, ok := c.byServerIP[serverIP]
	c.mu.RUnlock()
	if !ok {
		if _, err := c.Locations(ctx); err != nil {
			return nil, err
		}
		c.mu.RLock()
		srv, ok = c.byServerIP[serverIP]
		c.mu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("nordvpn: server %q not found in catalog", serverIP)
		}
	}
	return map[string]any{
		"type":        "wireguard",
		"address":     []string{NordLynxAddress},
		"private_key": privateKey,
		"mtu":         1280,
		"peers": []map[string]any{
			{
				"address":                       srv.IP,
				"port":                          NordLynxPort,
				"public_key":                    srv.PublicKey,
				"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
				"persistent_keepalive_interval": 25,
			},
		},
	}, nil
}

func (c *Catalog) fetchFresh(ctx context.Context) ([]NordLocation, error) {
	c.mu.RLock()
	u := c.serversURL
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nordvpn fetch servers: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("nordvpn servers API returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}

	locs, err := ParseNordServersJSON(body)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	c.setLocations(locs, now)
	c.saveToDisk(locs, now)
	return locs, nil
}

func (c *Catalog) saveToDisk(locs []NordLocation, fetchedAt time.Time) {
	if c.cachePath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.cachePath), 0o750); err != nil {
		return
	}
	b, err := json.Marshal(serversCacheFile{Version: 2, FetchedAt: fetchedAt, Locations: locs})
	if err != nil {
		return
	}
	tmp := c.cachePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.cachePath)
	}
}

type rawNordServer struct {
	Hostname string `json:"hostname"`
	Station  string `json:"station"`
	Load     int    `json:"load"`
	Status   string `json:"status"`
	Groups   []struct {
		ID int `json:"id"`
	} `json:"groups"`
	Locations []struct {
		Country struct {
			ID   int    `json:"id"`
			Code string `json:"code"`
			Name string `json:"name"`
			City struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"city"`
		} `json:"country"`
	} `json:"locations"`
	Technologies []struct {
		Identifier string `json:"identifier"`
		Pivot      struct {
			Status string `json:"status"`
		} `json:"pivot"`
		Metadata []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"metadata"`
	} `json:"technologies"`
	Specifications []struct {
		Identifier string `json:"identifier"`
		Values     []struct {
			Value any `json:"value"`
		} `json:"values"`
	} `json:"specifications"`
}

// ParseNordServersJSON filters raw NordVPN v1/servers JSON down to online Standard WireGuard servers.
func ParseNordServersJSON(raw []byte) ([]NordLocation, error) {
	var list []rawNordServer
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("nordvpn parse servers json: %w", err)
	}

	locMap := make(map[string]*NordLocation)
	for _, s := range list {
		if s.Status != "online" {
			continue
		}
		if ip, err := netip.ParseAddr(strings.TrimSpace(s.Station)); err != nil || !ip.Unmap().Is4() {
			continue
		}
		// Must belong to Standard VPN servers (group 11)
		inStd := len(s.Groups) == 0
		for _, g := range s.Groups {
			if g.ID == StandardGroupID {
				inStd = true
				break
			}
		}
		if !inStd {
			continue
		}
		// Extract online wireguard_udp public key
		pubKey := ""
		for _, t := range s.Technologies {
			if t.Identifier != "wireguard_udp" || (t.Pivot.Status != "" && t.Pivot.Status != "online") {
				continue
			}
			for _, m := range t.Metadata {
				if m.Name == "public_key" && IsWGKey(m.Value) {
					pubKey = m.Value
					break
				}
			}
		}
		if pubKey == "" || len(s.Locations) == 0 {
			continue
		}

		cInfo := s.Locations[0].Country
		cc := strings.ToUpper(strings.TrimSpace(cInfo.Code))
		city := strings.TrimSpace(cInfo.City.Name)
		if cc == "" || city == "" {
			continue
		}

		isVirtual := false
		for _, sp := range s.Specifications {
			if sp.Identifier == "virtual_location" {
				for _, v := range sp.Values {
					if b, ok := v.Value.(bool); ok && b {
						isVirtual = true
					} else if str, ok := v.Value.(string); ok && strings.EqualFold(str, "true") {
						isVirtual = true
					}
				}
			}
		}

		key := fmt.Sprintf("nordvpn:%s-%s", cc, citySlug(city))
		loc := locMap[key]
		if loc == nil {
			loc = &NordLocation{
				Key:         key,
				Country:     cc,
				CountryName: cInfo.Name,
				City:        city,
				CountryID:   cInfo.ID,
				CityID:      cInfo.City.ID,
				Virtual:     true,
			}
			locMap[key] = loc
		}
		if !isVirtual {
			loc.Virtual = false
		}
		loc.Servers = append(loc.Servers, NordServer{
			IP:        strings.TrimSpace(s.Station),
			Hostname:  s.Hostname,
			Load:      s.Load,
			PublicKey: pubKey,
			Virtual:   isVirtual,
		})
	}

	out := make([]NordLocation, 0, len(locMap))
	for _, l := range locMap {
		sort.Slice(l.Servers, func(i, j int) bool {
			if l.Servers[i].Load != l.Servers[j].Load {
				return l.Servers[i].Load < l.Servers[j].Load
			}
			return l.Servers[i].IP < l.Servers[j].IP
		})
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func citySlug(city string) string {
	var sb strings.Builder
	prevDash := true
	for _, r := range strings.ToUpper(city) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
			prevDash = false
		} else if unicode.IsSpace(r) || r == '-' || r == '_' {
			if !prevDash {
				sb.WriteByte('-')
				prevDash = true
			}
		}
	}
	return strings.Trim(sb.String(), "-")
}
