// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"sync"
	"time"
)

// Clock supplies the current time. Logic in this package never reads the wall
// clock directly, so tests are reproducible.
type Clock interface {
	Now() time.Time
}

// ClockFunc adapts a function to Clock.
type ClockFunc func() time.Time

// Now implements Clock.
func (f ClockFunc) Now() time.Time { return f() }

// TickerClock is a Clock that can also make tickers, so timers in this
// package run on the clock the caller supplied. Clocks that do not implement
// it get a wall-clock ticker. ManualClock implements it: its tickers fire
// when Advance (or Set) moves time past their next tick.
type TickerClock interface {
	Clock
	// NewTicker returns a channel that receives about every d, and a function
	// that stops it.
	NewTicker(d time.Duration) (ticks <-chan time.Time, stop func())
}

// newTicker makes a ticker on c, or on the wall clock if c has none. It is
// the only place in this package that reads the wall clock for a timer.
func newTicker(c Clock, d time.Duration) (<-chan time.Time, func()) {
	if tc, ok := c.(TickerClock); ok {
		return tc.NewTicker(d)
	}
	t := time.NewTicker(d)
	return t.C, t.Stop
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// SystemClock returns a Clock backed by the wall clock.
func SystemClock() Clock { return systemClock{} }

// ManualClock is a Clock that only moves when told to. It is safe for
// concurrent use and intended for tests and replay.
type ManualClock struct {
	mu      sync.Mutex
	t       time.Time
	tickers map[*manualTicker]struct{}
}

type manualTicker struct {
	ch     chan time.Time
	period time.Duration
	next   time.Time
}

// NewManualClock returns a ManualClock set to t.
func NewManualClock(t time.Time) *ManualClock { return &ManualClock{t: t} }

// Now implements Clock.
func (c *ManualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance moves the clock forward by d.
func (c *ManualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	c.fireLocked()
}

// Set moves the clock to t.
func (c *ManualClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
	c.fireLocked()
}

// NewTicker implements TickerClock. The ticker sends once (never blocking, so
// a slow reader misses ticks as with time.Ticker) each time the clock moves
// past its next tick.
func (c *ManualClock) NewTicker(d time.Duration) (<-chan time.Time, func()) {
	if d <= 0 {
		d = time.Nanosecond
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	tk := &manualTicker{ch: make(chan time.Time, 1), period: d, next: c.t.Add(d)}
	if c.tickers == nil {
		c.tickers = map[*manualTicker]struct{}{}
	}
	c.tickers[tk] = struct{}{}
	return tk.ch, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.tickers, tk)
	}
}

func (c *ManualClock) fireLocked() {
	for tk := range c.tickers {
		if c.t.Before(tk.next) {
			continue
		}
		select {
		case tk.ch <- c.t:
		default:
		}
		for !c.t.Before(tk.next) {
			tk.next = tk.next.Add(tk.period)
		}
	}
}

// utc strips the monotonic reading and zone so marshaling is deterministic.
func utc(t time.Time) time.Time { return t.Round(0).UTC() }
