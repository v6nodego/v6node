package auth

import (
	"container/list"
	"sync"
	"time"
)

type rateEntry struct {
	key        string
	count      int
	windowEnd  time.Time
	blockedTil time.Time
}

// BoundedLimiter is a fixed-capacity LRU+TTL throttle/rate-limiter keyed by source IP
// or token. It guarantees O(1) memory even under internet-wide brute-force scans.
type BoundedLimiter struct {
	mu           sync.Mutex
	maxEntries   int
	limit        int
	window       time.Duration
	blockFor     time.Duration
	ll           *list.List
	items        map[string]*list.Element
	nowFunc      func() time.Time
}

// NewBoundedLimiter creates an LRU-bounded sliding/fixed window limiter.
// maxEntries caps RAM usage; after limit hits within window, key is blocked for blockFor.
func NewBoundedLimiter(maxEntries, limit int, window, blockFor time.Duration) *BoundedLimiter {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if limit <= 0 {
		limit = 20
	}
	if window <= 0 {
		window = time.Minute
	}
	if blockFor <= 0 {
		blockFor = window
	}
	return &BoundedLimiter{
		maxEntries: maxEntries,
		limit:      limit,
		window:     window,
		blockFor:   blockFor,
		ll:         list.New(),
		items:      make(map[string]*list.Element, min(maxEntries, 1024)),
		nowFunc:    time.Now,
	}
}

// SetNowFunc overrides the clock for deterministic testing.
func (l *BoundedLimiter) SetNowFunc(fn func() time.Time) {
	l.mu.Lock()
	l.nowFunc = fn
	l.mu.Unlock()
}

// IsBlocked returns true if key is currently throttled without incrementing its counter.
func (l *BoundedLimiter) IsBlocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFunc()
	el, ok := l.items[key]
	if !ok {
		return false
	}
	ent := el.Value.(*rateEntry)
	if now.Before(ent.blockedTil) {
		l.ll.MoveToFront(el)
		return true
	}
	if !now.Before(ent.windowEnd) {
		l.ll.Remove(el)
		delete(l.items, key)
	}
	return false
}

// RecordFailure records one auth failure and returns true if the key is now blocked.
func (l *BoundedLimiter) RecordFailure(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hitLocked(key)
}

// Allow checks and consumes 1 request token; returns false if rate-limited.
func (l *BoundedLimiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFunc()
	if el, ok := l.items[key]; ok {
		ent := el.Value.(*rateEntry)
		if now.Before(ent.blockedTil) {
			l.ll.MoveToFront(el)
			return false
		}
		if !now.Before(ent.windowEnd) {
			ent.count = 0
			ent.windowEnd = now.Add(l.window)
		}
		ent.count++
		l.ll.MoveToFront(el)
		if ent.count > l.limit {
			ent.blockedTil = now.Add(l.blockFor)
			return false
		}
		return true
	}
	l.evictIfNeededLocked()
	ent := &rateEntry{
		key:       key,
		count:     1,
		windowEnd: now.Add(l.window),
	}
	if ent.count > l.limit {
		ent.blockedTil = now.Add(l.blockFor)
		l.items[key] = l.ll.PushFront(ent)
		return false
	}
	l.items[key] = l.ll.PushFront(ent)
	return true
}

func (l *BoundedLimiter) hitLocked(key string) bool {
	now := l.nowFunc()
	if el, ok := l.items[key]; ok {
		ent := el.Value.(*rateEntry)
		if now.Before(ent.blockedTil) {
			l.ll.MoveToFront(el)
			return true
		}
		if !now.Before(ent.windowEnd) {
			ent.count = 0
			ent.windowEnd = now.Add(l.window)
		}
		ent.count++
		l.ll.MoveToFront(el)
		if ent.count >= l.limit {
			ent.blockedTil = now.Add(l.blockFor)
			return true
		}
		return false
	}
	l.evictIfNeededLocked()
	ent := &rateEntry{
		key:       key,
		count:     1,
		windowEnd: now.Add(l.window),
	}
	blocked := ent.count >= l.limit
	if blocked {
		ent.blockedTil = now.Add(l.blockFor)
	}
	l.items[key] = l.ll.PushFront(ent)
	return blocked
}

func (l *BoundedLimiter) evictIfNeededLocked() {
	for l.ll.Len() >= l.maxEntries {
		back := l.ll.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*rateEntry)
		delete(l.items, ent.key)
		l.ll.Remove(back)
	}
}

// Len returns current tracked entries (always <= maxEntries).
func (l *BoundedLimiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.ll.Len()
}
