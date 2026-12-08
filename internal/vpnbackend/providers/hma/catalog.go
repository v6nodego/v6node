package hma

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"v6node/internal/model"
)

type cachedCatalogFile struct {
	Version   int                 `json:"version"`
	GeosAt    time.Time           `json:"geos_at"`
	Geos      []GeoCountry        `json:"geos"`
	Gateways  map[string][]string `json:"gateways"` // location_key -> accumulated OpenVPN IPs
}

// Catalog caches HMA's geos list (12h) and accumulated dynamically-discovered OpenVPN gateway IPs on disk.
type Catalog struct {
	mu        sync.RWMutex
	saveMu    sync.Mutex
	cachePath string
	client    *Client
	geosAt    time.Time
	geos      []GeoCountry
	gateways  map[string][]string // raw location_key (no "hma:" prefix) -> IPs
	minters   map[string]*TokenMinter
}

// NewCatalog creates an HMA geos + dynamic gateway pool catalog with atomic disk persistence.
func NewCatalog(cachePath string, client *Client) *Catalog {
	if client == nil {
		client = NewClient(nil, Endpoints{})
	}
	c := &Catalog{
		cachePath: cachePath,
		client:    client,
		gateways:  make(map[string][]string),
		minters:   make(map[string]*TokenMinter),
	}
	c.loadFromDisk()
	return c
}

// Client returns the underlying se-platform API client.
func (c *Catalog) Client() *Client { return c.client }

// MinterFor returns (or creates) a thread-safe TokenMinter keyed by accountID.
func (c *Catalog) MinterFor(accountID string, sec HMASecret) *TokenMinter {
	c.mu.Lock()
	defer c.mu.Unlock()
	if m, ok := c.minters[accountID]; ok {
		return m
	}
	m := NewTokenMinter(c.client, sec)
	c.minters[accountID] = m
	return m
}

// Geos returns the full HMA country/city list, fetching if cache is empty or older than 12h (offline resilient!).
func (c *Catalog) Geos(ctx context.Context, tenantID string) ([]GeoCountry, error) {
	c.mu.RLock()
	fresh := len(c.geos) > 0 && time.Since(c.geosAt) < GeosCacheTTL
	cached := append([]GeoCountry(nil), c.geos...)
	c.mu.RUnlock()
	if fresh {
		return cached, nil
	}
	geos, err := c.client.FetchGeos(ctx, tenantID)
	if err != nil {
		if len(cached) > 0 {
			return cached, nil
		}
		return nil, err
	}
	c.mu.Lock()
	c.geos = geos
	c.geosAt = time.Now().UTC()
	c.mu.Unlock()
	c.saveToDisk()
	return geos, nil
}

// ModelLocations converts HMA geos + cached gateway counts into shared model.VPNLocation DTOs.
// Note: cities with 0 cached IPs remain selectable because HMA discovers gateways dynamically on demand!
func (c *Catalog) ModelLocations(ctx context.Context, tenantID string) ([]model.VPNLocation, error) {
	geos, err := c.Geos(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	c.mu.RLock()
	gwCopy := make(map[string][]string, len(c.gateways))
	for k, v := range c.gateways {
		gwCopy[k] = append([]string(nil), v...)
	}
	c.mu.RUnlock()

	var out []model.VPNLocation
	for _, g := range geos {
		for _, ci := range g.Cities {
			if !ci.Active {
				continue
			}
			ips := gwCopy[ci.LocationKey]
			out = append(out, model.VPNLocation{
				Key:         "hma:" + ci.LocationKey,
				Provider:    model.VPNProviderHMA,
				Country:     g.CountryCode,
				CountryName: g.CountryName,
				City:        ci.City,
				Label:       fmt.Sprintf("%s — %s", g.CountryName, ci.City),
				ServerCount: len(ips),
				Servers:     ips,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, nil
}

// DiscoverOpenVPN calls se-platform `discovery/v9/discover` for locationKey, folds OpenVPN IPv4 gateways
// into the persistent pool (freshly returned IPs first so rotations get fresh IPs!), and returns the pool.
func (c *Catalog) DiscoverOpenVPN(ctx context.Context, accountID string, sec HMASecret, locationKey string) ([]string, error) {
	rawKey := StripPrefix(locationKey)
	if rawKey == "" {
		return nil, fmt.Errorf("hma: location_key không được để trống")
	}
	minter := c.MinterFor(accountID, sec)
	res, err := WithToken(ctx, minter, func(token string) (*DiscoverResult, error) {
		return c.client.Discover(ctx, rawKey, sec.TenantID, token)
	})

	var freshIPs []string
	if err == nil && res != nil {
		seen := make(map[string]bool)
		for _, gw := range res.Gateways {
			if gw.Protocol != "openvpn" {
				continue
			}
			ip, perr := netip.ParseAddr(strings.TrimSpace(gw.IP))
			if perr != nil || !ip.Unmap().Is4() {
				continue
			}
			ipStr := ip.Unmap().String()
			if !seen[ipStr] {
				seen[ipStr] = true
				freshIPs = append(freshIPs, ipStr)
			}
		}
	}

	c.mu.Lock()
	existing := c.gateways[rawKey]
	if len(freshIPs) > 0 {
		merged := make([]string, 0, len(freshIPs)+len(existing))
		seen := make(map[string]bool, len(freshIPs)+len(existing))
		// Put freshly discovered IPs first!
		for _, ip := range freshIPs {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
		for _, ip := range existing {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
		// Cap accumulated history per city at 64 IPs
		if len(merged) > 64 {
			merged = merged[:64]
		}
		c.gateways[rawKey] = merged
		existing = merged
	}
	out := append([]string(nil), existing...)
	c.mu.Unlock()

	if len(freshIPs) > 0 {
		c.saveToDisk()
	}
	if len(out) == 0 {
		if err != nil {
			return nil, fmt.Errorf("hma discover %s failed: %w", rawKey, err)
		}
		return nil, fmt.Errorf("hma: không tìm thấy OpenVPN gateway khả dụng cho vị trí %s", rawKey)
	}
	return out, nil
}

// MergeCachedOpenVPN merges freshly discovered OpenVPN IPv4 gateways (e.g. fetched by Hub)
// into the local persistent pool for offline resilience, returning the merged pool.
func (c *Catalog) MergeCachedOpenVPN(locationKey string, freshIPs []string) []string {
	rawKey := StripPrefix(locationKey)
	if rawKey == "" {
		return nil
	}
	validFresh := make([]string, 0, len(freshIPs))
	seenFresh := make(map[string]bool, len(freshIPs))
	for _, raw := range freshIPs {
		ip, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !ip.Unmap().Is4() {
			continue
		}
		ipStr := ip.Unmap().String()
		if !seenFresh[ipStr] {
			seenFresh[ipStr] = true
			validFresh = append(validFresh, ipStr)
		}
	}

	c.mu.Lock()
	existing := c.gateways[rawKey]
	if len(validFresh) > 0 {
		merged := make([]string, 0, len(validFresh)+len(existing))
		seen := make(map[string]bool, len(validFresh)+len(existing))
		for _, ip := range validFresh {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
		for _, ip := range existing {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
		if len(merged) > 64 {
			merged = merged[:64]
		}
		c.gateways[rawKey] = merged
		existing = merged
	}
	out := append([]string(nil), existing...)
	c.mu.Unlock()

	if len(validFresh) > 0 {
		c.saveToDisk()
	}
	return out
}

// CachedOpenVPN returns the locally cached OpenVPN gateway IPs for locationKey (offline fallback).
func (c *Catalog) CachedOpenVPN(locationKey string) []string {
	rawKey := StripPrefix(locationKey)
	if rawKey == "" {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.gateways[rawKey]...)
}

func (c *Catalog) loadFromDisk() {
	if c.cachePath == "" {
		return
	}
	b, err := os.ReadFile(c.cachePath)
	if err != nil {
		return
	}
	var cf cachedCatalogFile
	if err := json.Unmarshal(b, &cf); err != nil || cf.Version != 1 {
		return
	}
	c.mu.Lock()
	c.geos = cf.Geos
	c.geosAt = cf.GeosAt
	if cf.Gateways != nil {
		c.gateways = cf.Gateways
	}
	c.mu.Unlock()
}

func (c *Catalog) saveToDisk() {
	if c.cachePath == "" {
		return
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(c.cachePath), 0o750); err != nil {
		return
	}
	c.mu.RLock()
	geosCopy := make([]GeoCountry, len(c.geos))
	for i, g := range c.geos {
		g.Cities = append([]GeoCity(nil), g.Cities...)
		geosCopy[i] = g
	}
	gwCopy := make(map[string][]string, len(c.gateways))
	for k, v := range c.gateways {
		gwCopy[k] = append([]string(nil), v...)
	}
	cf := cachedCatalogFile{
		Version:  1,
		GeosAt:   c.geosAt,
		Geos:     geosCopy,
		Gateways: gwCopy,
	}
	c.mu.RUnlock()
	b, err := json.Marshal(cf)
	if err != nil {
		return
	}
	tmp := c.cachePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, c.cachePath)
	}
}
