// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiterBurstAndRefill(t *testing.T) {
	t.Parallel()
	clk := newClock()
	l := NewLimiter(2, 3, 100, time.Minute, clk.Now)
	for i := range 3 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d within burst denied", i)
		}
	}
	ok, wait := l.Allow("a")
	if ok {
		t.Fatal("4th request should be denied")
	}
	if wait != 500*time.Millisecond {
		t.Errorf("retryAfter = %v, want 500ms", wait)
	}
	clk.Advance(500 * time.Millisecond)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("token should have refilled after 500ms")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Error("only one token should have refilled")
	}
	clk.Advance(time.Hour) // refill is capped at burst
	for i := range 3 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("after long idle, request %d denied", i)
		}
	}
	if ok, _ := l.Allow("a"); ok {
		t.Error("refill must be capped at burst")
	}
}

func TestLimiterKeysAreIndependent(t *testing.T) {
	t.Parallel()
	l := NewLimiter(1, 1, 100, time.Minute, newClock().Now)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a first")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("a second should be denied")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b must have its own bucket")
	}
}

func TestLimiterBackwardsClockAddsNoTokens(t *testing.T) {
	t.Parallel()
	clk := newClock()
	l := NewLimiter(1, 1, 100, time.Minute, clk.Now)
	l.Allow("a")
	clk.Advance(-time.Hour)
	if ok, _ := l.Allow("a"); ok {
		t.Error("backwards clock must not grant tokens")
	}
}

func TestLimiterBoundedMemoryLRU(t *testing.T) {
	t.Parallel()
	clk := newClock()
	l := NewLimiter(1, 1, 100, time.Hour, clk.Now)
	for i := range 10000 {
		l.Allow(fmt.Sprintf("k%d", i))
		clk.Advance(time.Millisecond)
		if l.Len() > 100 {
			t.Fatalf("table grew to %d", l.Len())
		}
	}
	if l.Len() != 100 {
		t.Errorf("Len = %d, want 100", l.Len())
	}
	// The most recent key survives; the oldest was evicted (fresh bucket).
	if ok, _ := l.Allow("k9999"); ok {
		t.Error("recent key should still be rate limited")
	}
	if ok, _ := l.Allow("k0"); !ok {
		t.Error("evicted key starts fresh")
	}
}

func TestLimiterExpiresIdleEntries(t *testing.T) {
	t.Parallel()
	clk := newClock()
	l := NewLimiter(1, 1, 100, 10*time.Second, clk.Now)
	l.Allow("old")
	clk.Advance(11 * time.Second)
	l.Allow("new") // insertion sweeps expired entries
	if l.Len() != 1 {
		t.Errorf("Len = %d, want 1 after expiry sweep", l.Len())
	}
}

func TestLimiterTTLNeverShorterThanRefill(t *testing.T) {
	t.Parallel()
	clk := newClock()
	// Refill of a full bucket takes 100s; a 1s TTL must be raised or an
	// attacker could reset their bucket by waiting.
	l := NewLimiter(1, 100, 100, time.Second, clk.Now)
	for range 100 {
		l.Allow("a")
	}
	clk.Advance(5 * time.Second)
	l.Allow("b")
	if l.Len() != 2 {
		t.Errorf("Len = %d: drained bucket evicted before it could refill", l.Len())
	}
}

func TestLimiterDefaultClock(t *testing.T) {
	t.Parallel()
	l := NewLimiter(1, 1, 10, time.Minute, nil)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("first request denied")
	}
}

func TestClientKey(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"192.0.2.10:4321":        "192.0.2.10",
		"192.0.2.10":             "192.0.2.10",
		"[2001:db8::1]:80":       "2001:db8::/64",
		"[2001:db8::ffff:1]:80":  "2001:db8::/64",
		"[2001:db8:0:1::1]:80":   "2001:db8:0:1::/64",
		"[::ffff:192.0.2.10]:80": "192.0.2.10",
		"[fe80::1%eth0]:80":      "fe80::/64",
		"garbage":                "invalid",
		"":                       "invalid",
		"[::1]:80":               "::/64",
	}
	for in, want := range cases {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q) = %q, want %q", in, got, want)
		}
	}
}
