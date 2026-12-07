package proxyengine

import (
	"container/list"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type dnsEntry struct {
	host      string
	v6        []netip.Addr
	v4        []netip.Addr
	err       error
	expiresAt time.Time
}

// DNSCache is a bounded in-process A+AAAA resolver cache (max 65536 entries,
// fixed 60s positive TTL and 5s negative TTL as specified in H6 + Note #3).
type DNSCache struct {
	mu         sync.Mutex
	maxEntries int
	posTTL     time.Duration
	negTTL     time.Duration
	ll         *list.List
	items      map[string]*list.Element
	lookupFn   func(ctx context.Context, host string) ([]netip.Addr, error)
	nowFunc    func() time.Time
}

// NewDNSCache creates a DNSCache using the system resolver.
func NewDNSCache(maxEntries int, posTTL, negTTL time.Duration) *DNSCache {
	if maxEntries <= 0 {
		maxEntries = 65536
	}
	if posTTL <= 0 {
		posTTL = 60 * time.Second
	}
	if negTTL <= 0 {
		negTTL = 5 * time.Second
	}
	resolver := &net.Resolver{}
	return &DNSCache{
		maxEntries: maxEntries,
		posTTL:     posTTL,
		negTTL:     negTTL,
		ll:         list.New(),
		items:      make(map[string]*list.Element, 1024),
		lookupFn: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return resolver.LookupNetIP(ctx, "ip", host)
		},
		nowFunc: time.Now,
	}
}

// SetLookupFunc overrides DNS resolution (for unit tests).
func (c *DNSCache) SetLookupFunc(fn func(ctx context.Context, host string) ([]netip.Addr, error)) {
	c.mu.Lock()
	c.lookupFn = fn
	c.mu.Unlock()
}

// SetNowFunc overrides time.Now (for unit tests).
func (c *DNSCache) SetNowFunc(fn func() time.Time) {
	c.mu.Lock()
	c.nowFunc = fn
	c.mu.Unlock()
}

// Lookup resolves host into IPv6 and IPv4 slices, returning cached results when fresh.
func (c *DNSCache) Lookup(ctx context.Context, host string) ([]netip.Addr, []netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			return []netip.Addr{ip}, nil, nil
		}
		return nil, []netip.Addr{ip}, nil
	}

	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := c.nowFunc()

	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*dnsEntry)
		if now.Before(ent.expiresAt) {
			c.ll.MoveToFront(el)
			v6 := append([]netip.Addr(nil), ent.v6...)
			v4 := append([]netip.Addr(nil), ent.v4...)
			err := ent.err
			c.mu.Unlock()
			return v6, v4, err
		}
		c.ll.Remove(el)
		delete(c.items, key)
	}
	lookup := c.lookupFn
	c.mu.Unlock()

	ips, err := lookup(ctx, key)
	var v6, v4 []netip.Addr
	if err == nil {
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.Is6() {
				v6 = append(v6, ip)
			} else if ip.Is4() {
				v4 = append(v4, ip)
			}
		}
	}

	ttl := c.posTTL
	if err != nil || (len(v6) == 0 && len(v4) == 0) {
		ttl = c.negTTL
	}
	exp := c.nowFunc().Add(ttl)

	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*dnsEntry)
		ent.v6 = v6
		ent.v4 = v4
		ent.err = err
		ent.expiresAt = exp
		c.ll.MoveToFront(el)
	} else {
		for c.ll.Len() >= c.maxEntries {
			back := c.ll.Back()
			if back == nil {
				break
			}
			delete(c.items, back.Value.(*dnsEntry).host)
			c.ll.Remove(back)
		}
		ent := &dnsEntry{host: key, v6: v6, v4: v4, err: err, expiresAt: exp}
		c.items[key] = c.ll.PushFront(ent)
	}
	c.mu.Unlock()

	return append([]netip.Addr(nil), v6...), append([]netip.Addr(nil), v4...), err
}

// Len returns the number of cached hostnames.
func (c *DNSCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
