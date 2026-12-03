// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Limiter is a per-key token bucket with bounded memory. It is safe for
// concurrent use.
//
// Memory bound: at most maxClients buckets exist. When the table is full the
// least recently used bucket is evicted, so an attacker who rotates keys can
// reset only their own state, never grow memory. Buckets idle for longer than
// the TTL (never shorter than the time to refill a full bucket) are dropped.
type Limiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	max     int
	ttl     time.Duration
	now     func() time.Time
	entries map[string]*bucket
	newest  *bucket // most recently used
	oldest  *bucket // least recently used
}

// bucket is a node in the intrusive LRU list as well as a token bucket.
type bucket struct {
	key        string
	tokens     float64
	last       time.Time
	newer, old *bucket
}

// NewLimiter creates a limiter allowing rate requests per second per key
// with the given burst. now supplies the clock (defaultClock in production).
func NewLimiter(rate float64, burst, maxClients int, idleTTL time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = defaultClock
	}
	if refill := time.Duration(math.Ceil(float64(burst)/rate)) * time.Second; idleTTL < refill {
		idleTTL = refill // evicting earlier would hand out free tokens
	}
	return &Limiter{
		rate: rate, burst: float64(burst), max: maxClients, ttl: idleTTL, now: now,
		entries: make(map[string]*bucket),
	}
}

// unlink removes b from the LRU list.
func (l *Limiter) unlink(b *bucket) {
	if b.newer != nil {
		b.newer.old = b.old
	} else {
		l.newest = b.old
	}
	if b.old != nil {
		b.old.newer = b.newer
	} else {
		l.oldest = b.newer
	}
	b.newer, b.old = nil, nil
}

// pushNewest inserts b at the most-recently-used end.
func (l *Limiter) pushNewest(b *bucket) {
	b.old, b.newer = l.newest, nil
	if l.newest != nil {
		l.newest.newer = b
	}
	l.newest = b
	if l.oldest == nil {
		l.oldest = b
	}
}

// Allow consumes one token for key. When it returns false, retryAfter says
// how long until a token is available.
func (l *Limiter) Allow(key string) (ok bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	b, found := l.entries[key]
	if found {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 { // a backwards clock adds nothing
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		}
		b.last = now
		l.unlink(b)
		l.pushNewest(b)
	} else {
		l.evict(now)
		b = &bucket{key: key, tokens: l.burst, last: now}
		l.entries[key] = b
		l.pushNewest(b)
	}

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
	return false, wait
}

// evict makes room for one new entry: expired buckets first, then LRU.
func (l *Limiter) evict(now time.Time) {
	for b := l.oldest; b != nil; b = l.oldest {
		if now.Sub(b.last) <= l.ttl && len(l.entries) < l.max {
			return
		}
		l.unlink(b)
		delete(l.entries, b.key)
	}
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// ClientKey derives a rate-limit key from an http.Request RemoteAddr. IPv4
// addresses are used whole; IPv6 addresses are grouped by /64 so one host
// cannot mint unlimited keys. Unparsable addresses share one key.
func ClientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "invalid"
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}
