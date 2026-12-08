package surfshark

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"v6node/internal/model"
	"v6node/internal/proxyengine"
)

const (
	DefaultClustersURL = "https://api.surfshark.com/v4/server/clusters/all"
	DefaultAddress     = "10.14.0.2/16"
	WGPort             = 51820
	ClustersCacheTTL   = 12 * time.Hour
	dnsCacheTTL        = 15 * time.Minute
)

var wgKeyRe = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)

// SurfsharkSecret stores the WireGuard private key and interface CIDR for a Surfshark account.
type SurfsharkSecret struct {
	PrivateKey string `json:"private_key"`
	Address    string `json:"address"`
}

// SurfsharkCluster represents one WireGuard cluster from Surfshark's public v4 clusters API.
type SurfsharkCluster struct {
	Type           string `json:"type"` // generic | static
	Key            string `json:"key"`  // surfshark:<shortCode>
	CountryCode    string `json:"country_code"`
	Country        string `json:"country"`
	Location       string `json:"location"`
	ConnectionName string `json:"connection_name"`
	PubKey         string `json:"pub_key"`
	Virtual        bool   `json:"virtual,omitempty"`
}

type clustersCacheFile struct {
	Version   int                `json:"version"`
	FetchedAt time.Time          `json:"fetched_at"`
	Clusters  []SurfsharkCluster `json:"clusters"`
}

// IsWGKey checks whether s is a valid 44-char base64 WireGuard key.
func IsWGKey(s string) bool {
	return wgKeyRe.MatchString(strings.TrimSpace(s))
}

// ParseIPv4CIDR normalizes an IPv4 CIDR (or bare IPv4 -> /32).
func ParseIPv4CIDR(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty address")
	}
	if !strings.Contains(trimmed, "/") {
		trimmed += "/32"
	}
	p, err := netip.ParsePrefix(trimmed)
	if err != nil || !p.Addr().Unmap().Is4() {
		return "", fmt.Errorf("surfshark: địa chỉ interface IPv4 CIDR không hợp lệ: %q", raw)
	}
	return fmt.Sprintf("%s/%d", p.Addr().Unmap().String(), p.Bits()), nil
}

// ParseCredential accepts EITHER a bare 44-char WireGuard private key OR a full pasted Surfshark `.conf`,
// plus an optional interface CIDR override (defaults to 10.14.0.2/16).
func ParseCredential(rawKeyOrConf, optionalAddress string) (*SurfsharkSecret, string, error) {
	pasted := strings.TrimSpace(rawKeyOrConf)
	if pasted == "" {
		return nil, "", errors.New("surfshark: vui lòng nhập WireGuard Private Key hoặc dán file .conf của Surfshark")
	}

	privKey := pasted
	addr := ""

	if strings.Contains(strings.ToLower(pasted), "[interface]") {
		var section string
		for _, rawLine := range strings.Split(strings.ReplaceAll(pasted, "\r\n", "\n"), "\n") {
			line := rawLine
			if idx := strings.IndexAny(line, "#;"); idx >= 0 {
				line = line[:idx]
			}
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				continue
			}
			if section != "interface" {
				continue
			}
			eq := strings.IndexByte(line, '=')
			if eq <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(line[:eq]))
			v := strings.TrimSpace(line[eq+1:])
			switch k {
			case "privatekey":
				if privKey == pasted {
					privKey = v
				}
			case "address":
				if addr == "" {
					for _, part := range strings.Split(v, ",") {
						if normalized, err := ParseIPv4CIDR(part); err == nil {
							addr = normalized
							break
						}
					}
				}
			}
		}
		if privKey == pasted {
			return nil, "", errors.New("surfshark: file .conf không chứa [Interface] PrivateKey hợp lệ")
		}
	}

	if !IsWGKey(privKey) {
		return nil, "", errors.New("surfshark: WireGuard Private Key không hợp lệ (cần khóa base64 44 ký tự kết thúc bằng '=')")
	}

	if addr == "" && strings.TrimSpace(optionalAddress) != "" {
		var err error
		addr, err = ParseIPv4CIDR(optionalAddress)
		if err != nil {
			return nil, "", err
		}
	}
	if addr == "" {
		addr = DefaultAddress
	}

	hint := "wg pub"
	if rawKey, derr := base64.StdEncoding.DecodeString(privKey); derr == nil && len(rawKey) == 32 {
		if pk, kerr := ecdh.X25519().NewPrivateKey(rawKey); kerr == nil {
			pubB64 := base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes())
			if len(pubB64) >= 6 {
				hint = "wg pub …" + pubB64[len(pubB64)-6:]
			}
		}
	}
	return &SurfsharkSecret{PrivateKey: privKey, Address: addr}, hint, nil
}

// DecodeSurfsharkSecret decodes a JSON-encoded SurfsharkSecret.
func DecodeSurfsharkSecret(raw string) (*SurfsharkSecret, error) {
	var sec SurfsharkSecret
	if err := json.Unmarshal([]byte(raw), &sec); err != nil {
		return nil, err
	}
	if !IsWGKey(sec.PrivateKey) {
		return nil, errors.New("surfshark: private_key không hợp lệ")
	}
	if sec.Address == "" {
		sec.Address = DefaultAddress
	}
	return &sec, nil
}

type dnsCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

// Catalog fetches & caches Surfshark's public WireGuard clusters on disk for 12h + caches DNS IPv4 pools.
type Catalog struct {
	mu          sync.RWMutex
	cachePath   string
	clustersURL string
	httpClient  *http.Client
	lookupIPv4  func(ctx context.Context, host string) ([]string, error)
	fetchedAt   time.Time
	clusters    []SurfsharkCluster
	byKey       map[string]SurfsharkCluster
	byHost      map[string]SurfsharkCluster

	dnsMu    sync.RWMutex
	dnsCache map[string]dnsCacheEntry
}

// NewCatalog creates a Surfshark cluster catalog backed by a 12h atomic disk cache.
func NewCatalog(cachePath string, httpClient *http.Client) *Catalog {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	c := &Catalog{
		cachePath:   cachePath,
		clustersURL: DefaultClustersURL,
		httpClient:  httpClient,
		lookupIPv4:  defaultLookupIPv4,
		byKey:       make(map[string]SurfsharkCluster),
		byHost:      make(map[string]SurfsharkCluster),
		dnsCache:    make(map[string]dnsCacheEntry),
	}
	c.loadFromDisk()
	return c
}

// SetClustersURL overrides the upstream API URL (used in tests).
func (c *Catalog) SetClustersURL(u string) {
	c.mu.Lock()
	c.clustersURL = u
	c.mu.Unlock()
}

// SetLookupFunc overrides DNS resolution (used in tests).
func (c *Catalog) SetLookupFunc(fn func(ctx context.Context, host string) ([]string, error)) {
	c.dnsMu.Lock()
	c.lookupIPv4 = fn
	c.dnsCache = make(map[string]dnsCacheEntry)
	c.dnsMu.Unlock()
}

func (c *Catalog) loadFromDisk() {
	if c.cachePath == "" {
		return
	}
	b, err := os.ReadFile(c.cachePath)
	if err != nil {
		return
	}
	var cf clustersCacheFile
	if err := json.Unmarshal(b, &cf); err != nil || cf.Version != 1 {
		return
	}
	c.setClusters(cf.Clusters, cf.FetchedAt)
}

func (c *Catalog) setClusters(list []SurfsharkCluster, fetchedAt time.Time) {
	byKey := make(map[string]SurfsharkCluster, len(list))
	byHost := make(map[string]SurfsharkCluster, len(list))
	for _, cl := range list {
		byKey[cl.Key] = cl
		byHost[cl.ConnectionName] = cl
	}
	c.mu.Lock()
	c.clusters = list
	c.fetchedAt = fetchedAt
	c.byKey = byKey
	c.byHost = byHost
	c.mu.Unlock()
}

// Clusters returns cached Surfshark clusters, refreshing from the public API when older than 12h.
func (c *Catalog) Clusters(ctx context.Context) ([]SurfsharkCluster, error) {
	c.mu.RLock()
	fresh := len(c.clusters) > 0 && time.Since(c.fetchedAt) < ClustersCacheTTL
	cached := append([]SurfsharkCluster(nil), c.clusters...)
	c.mu.RUnlock()
	if fresh {
		return cached, nil
	}

	freshList, err := c.fetchFresh(ctx)
	if err != nil {
		if len(cached) > 0 {
			return cached, nil
		}
		return nil, err
	}
	return freshList, nil
}

// ModelLocations returns Surfshark clusters formatted as model.VPNLocation DTOs.
func (c *Catalog) ModelLocations(ctx context.Context) ([]model.VPNLocation, error) {
	list, err := c.Clusters(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.VPNLocation, 0, len(list))
	for _, cl := range list {
		label := fmt.Sprintf("%s — %s", cl.Country, cl.Location)
		if cl.Location == "" || cl.Location == cl.Country {
			label = cl.Country
		}
		out = append(out, model.VPNLocation{
			Key:         cl.Key,
			Provider:    model.VPNProviderSurfshark,
			Country:     cl.CountryCode,
			CountryName: cl.Country,
			City:        cl.Location,
			Label:       label,
			ServerCount: 1,
			Servers:     []string{cl.ConnectionName},
			Virtual:     cl.Virtual,
		})
	}
	return out, nil
}

// LookupCluster finds a cluster by key (fetching if cache is empty).
func (c *Catalog) LookupCluster(ctx context.Context, locKey string) (*SurfsharkCluster, error) {
	c.mu.RLock()
	cl, ok := c.byKey[locKey]
	c.mu.RUnlock()
	if ok {
		return &cl, nil
	}
	if _, err := c.Clusters(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	cl, ok = c.byKey[locKey]
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("surfshark: không tìm thấy cluster %q", locKey)
	}
	return &cl, nil
}

// ResolveServerIPs resolves the cluster's DNS connectionName to its pool IPv4 addresses.
func (c *Catalog) ResolveServerIPs(ctx context.Context, locKey string) ([]string, error) {
	cl, err := c.LookupCluster(ctx, locKey)
	if err != nil {
		return nil, err
	}
	ips := c.resolveHostIPv4(ctx, cl.ConnectionName)
	if len(ips) == 0 {
		return nil, fmt.Errorf("surfshark: không phân giải được IPv4 cho %s (%s)", locKey, cl.ConnectionName)
	}
	sort.Strings(ips)
	return ips, nil
}

// BuildEndpoint constructs a sing-box 1.14.2 WireGuard endpoint map for a Surfshark cluster + server IP.
func (c *Catalog) BuildEndpoint(ctx context.Context, sec *SurfsharkSecret, locKey, serverIP string) (map[string]any, error) {
	if sec == nil || !IsWGKey(sec.PrivateKey) {
		return nil, errors.New("surfshark: private_key không hợp lệ")
	}
	cl, err := c.LookupCluster(ctx, locKey)
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(serverIP)
	if target == "" {
		return nil, errors.New("surfshark: thiếu server IP")
	}
	addr := sec.Address
	if addr == "" {
		addr = DefaultAddress
	}
	return map[string]any{
		"type":        "wireguard",
		"address":     []string{addr},
		"private_key": sec.PrivateKey,
		"mtu":         1280,
		"peers": []map[string]any{
			{
				"address":                       target,
				"port":                          WGPort,
				"public_key":                    cl.PubKey,
				"allowed_ips":                   []string{"0.0.0.0/0"},
				"persistent_keepalive_interval": 25,
			},
		},
	}, nil
}

func (c *Catalog) fetchFresh(ctx context.Context) ([]SurfsharkCluster, error) {
	c.mu.RLock()
	u := c.clustersURL
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("surfshark fetch clusters: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("surfshark clusters API returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	clusters, err := ParseClustersJSON(body)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	c.setClusters(clusters, now)
	c.saveToDisk(clusters, now)
	return clusters, nil
}

func (c *Catalog) saveToDisk(clusters []SurfsharkCluster, fetchedAt time.Time) {
	if c.cachePath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.cachePath), 0o750); err != nil {
		return
	}
	b, err := json.Marshal(clustersCacheFile{Version: 1, FetchedAt: fetchedAt, Clusters: clusters})
	if err != nil {
		return
	}
	tmp := c.cachePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.cachePath)
	}
}

type rawSurfsharkCluster struct {
	Type           string   `json:"type"`
	CountryCode    string   `json:"countryCode"`
	Country        string   `json:"country"`
	Location       string   `json:"location"`
	ConnectionName string   `json:"connectionName"`
	PubKey         string   `json:"pubKey"`
	Tags           []string `json:"tags"`
}

// ParseClustersJSON filters Surfshark's public v4 clusters payload down to WireGuard-capable generic/static clusters.
func ParseClustersJSON(raw []byte) ([]SurfsharkCluster, error) {
	var list []rawSurfsharkCluster
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("surfshark parse clusters json: %w", err)
	}
	seen := make(map[string]bool)
	out := make([]SurfsharkCluster, 0, len(list))
	for _, item := range list {
		if item.Type != "generic" && item.Type != "static" {
			continue
		}
		host := strings.TrimSpace(item.ConnectionName)
		pub := strings.TrimSpace(item.PubKey)
		if host == "" || !IsWGKey(pub) {
			continue
		}
		shortCode := strings.Split(host, ".")[0]
		key := "surfshark:" + shortCode
		if seen[key] {
			continue
		}
		seen[key] = true
		virt := false
		for _, t := range item.Tags {
			if strings.EqualFold(t, "virtual") {
				virt = true
				break
			}
		}
		out = append(out, SurfsharkCluster{
			Type:           item.Type,
			Key:            key,
			CountryCode:    strings.ToUpper(strings.TrimSpace(item.CountryCode)),
			Country:        strings.TrimSpace(item.Country),
			Location:       strings.TrimSpace(item.Location),
			ConnectionName: host,
			PubKey:         pub,
			Virtual:        virt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

var endpointSSRFGuard = proxyengine.NewSSRFGuard(false)

func (c *Catalog) resolveHostIPv4(ctx context.Context, host string) []string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Unmap().Is4() {
		u := addr.Unmap()
		if endpointSSRFGuard.CheckAddr(u, WGPort) != nil {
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
	// 2 rounds capture Surfshark's DNS round-robin pool cleanly.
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
				if endpointSSRFGuard.CheckAddr(u, WGPort) != nil {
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
