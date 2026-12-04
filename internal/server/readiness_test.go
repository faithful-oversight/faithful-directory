// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
)

// Tests in this file count goroutines, so they do not run in parallel with
// the rest of the package.

func readyCode(f *fixture) int {
	return serve(f.srv.Handler(), "GET", "/readyz", nil, nil).Code
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// FD-PR1-R7-02: a check that never returns costs one goroutine, however many
// times the readiness cache expires, and the check is reported not ready
// without a new execution until it returns.
func TestReadinessStuckCheckIsNotRestarted(t *testing.T) { //nolint:paralleltest // counts goroutines
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(100 * time.Millisecond) })
	release := make(chan struct{})
	var released atomic.Bool
	t.Cleanup(func() {
		if released.CompareAndSwap(false, true) {
			close(release)
		}
	})
	var calls atomic.Int32
	f.srv.AddReadinessCheck("hung", func(context.Context) error {
		calls.Add(1)
		<-release // ignores ctx on purpose
		return nil
	})

	if code := readyCode(f); code != http.StatusServiceUnavailable {
		t.Fatalf("first call: %d, want 503", code)
	}
	base := runtime.NumGoroutine()
	start := time.Now()
	for range 200 {
		f.clock.Advance(2 * readinessCacheTTL) // expire the cache
		if code := readyCode(f); code != http.StatusServiceUnavailable {
			t.Fatalf("stuck check reported %d, want 503", code)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("check started %d times, want 1", got)
	}
	if got := runtime.NumGoroutine(); got > base {
		t.Errorf("goroutines grew from %d to %d across 200 cache expiries", base, got)
	}
	// 200 calls that each waited the 100 ms timeout would take 20 s; a stuck
	// check must be refused at once.
	if el := time.Since(start); el > 5*time.Second {
		t.Errorf("200 calls took %v; a stuck check should fail fast", el)
	}
	if !strings.Contains(f.logs.String(), "still running from an earlier request") {
		t.Errorf("no stuck-check log: %s", f.logs.String())
	}

	// Recovery: once the check returns, the next evaluation runs it again
	// and reports ready. Wait until the stuck execution has fully finished, so
	// the next evaluation cannot pick up its late result instead of starting a
	// fresh run; which of the two happens otherwise depends on scheduling (it
	// differed on Windows).
	released.Store(true)
	close(release)
	var hung *registeredCheck
	f.srv.checksMu.RLock()
	for _, c := range f.srv.checks {
		if c.name == "hung" {
			hung = c
		}
	}
	f.srv.checksMu.RUnlock()
	if hung == nil {
		t.Fatal("the hung check is not registered")
	}
	waitFor(t, "the stuck execution to finish", func() bool {
		hung.mu.Lock()
		defer hung.mu.Unlock()
		return hung.run == nil
	})
	waitFor(t, "the check to report ready", func() bool {
		f.clock.Advance(2 * readinessCacheTTL)
		return readyCode(f) == http.StatusOK
	})
	if got := calls.Load(); got != 2 {
		t.Errorf("check ran %d times, want 2 (the stuck run and one fresh run)", got)
	}
}

// A check that honors its context is not abandoned: it returns at the
// readiness timeout and is run again at the next cache expiry.
func TestReadinessCooperativeCheckRunsAgain(t *testing.T) { //nolint:paralleltest // counts goroutines
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(50 * time.Millisecond) })
	var calls atomic.Int32
	f.srv.AddReadinessCheck("slow", func(ctx context.Context) error {
		calls.Add(1)
		<-ctx.Done()
		return ctx.Err()
	})
	for range 3 {
		if code := readyCode(f); code != http.StatusServiceUnavailable {
			t.Fatalf("code %d", code)
		}
		time.Sleep(80 * time.Millisecond) // let the check observe its deadline and return
		f.clock.Advance(2 * readinessCacheTTL)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("calls = %d, want 3", got)
	}
}

// Many registered checks never run more than maxConcurrentChecks at once, and
// the goroutines held are bounded by the number of checks.
func TestReadinessBoundsConcurrency(t *testing.T) { //nolint:paralleltest // counts goroutines
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(300 * time.Millisecond) })
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	const n = 3 * maxConcurrentChecks
	var running, peak atomic.Int32
	for i := range n {
		f.srv.AddReadinessCheck(fmt.Sprintf("c%d", i), func(context.Context) error {
			cur := running.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			<-release
			running.Add(-1)
			return nil
		})
	}
	before := runtime.NumGoroutine()
	for range 5 {
		if code := readyCode(f); code != http.StatusServiceUnavailable {
			t.Fatalf("code %d", code)
		}
		f.clock.Advance(2 * readinessCacheTTL)
	}
	if got := peak.Load(); got > maxConcurrentChecks {
		t.Errorf("peak concurrency %d exceeds %d", got, maxConcurrentChecks)
	}
	if got := runtime.NumGoroutine() - before; got > n {
		t.Errorf("readiness holds %d extra goroutines for %d checks", got, n)
	}
}

// A caller that goes away does not get a cached answer and does not leave
// extra work behind.
func TestReadinessCallerCancellation(t *testing.T) { //nolint:paralleltest // counts goroutines
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(10 * time.Second) })
	started := make(chan struct{})
	var calls atomic.Int32
	f.srv.AddReadinessCheck("slow", func(ctx context.Context) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-ctx.Done()
		return ctx.Err()
	})
	ctx, cancel := context.WithCancel(t.Context())
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", http.NoBody)
	r.RemoteAddr, r.Host = "192.0.2.10:4321", "localhost"
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { f.srv.Handler().ServeHTTP(w, r); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not return after the caller canceled")
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("code %d, want 503", w.Code)
	}
	f.srv.readyMu.Lock()
	cached := !f.srv.readyAt.IsZero()
	f.srv.readyMu.Unlock()
	if cached {
		t.Error("a canceled caller's result was cached")
	}
	// A second caller joins the same execution instead of starting another.
	ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel2()
	r2 := httptest.NewRequestWithContext(ctx2, http.MethodGet, "/readyz", http.NoBody)
	r2.RemoteAddr, r2.Host = "192.0.2.10:4321", "localhost"
	f.srv.Handler().ServeHTTP(httptest.NewRecorder(), r2)
	if got := calls.Load(); got != 1 {
		t.Errorf("check started %d times, want 1", got)
	}
}

// Shutdown cancels the context of a check that is running.
func TestReadinessChecksCanceledOnShutdown(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(c *config.Config) { c.Server.ReadinessTimeout = config.Duration(time.Minute) })
	started, ended := make(chan struct{}), make(chan struct{})
	f.srv.AddReadinessCheck("slow", func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		close(ended)
		return ctx.Err()
	})
	addr, cancel, done := startServer(t, f.srv)
	go func() {
		resp, err := get(t, http.DefaultClient, "http://"+addr+"/readyz")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	<-started
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("check context was not canceled by shutdown")
	}
	_ = waitDone(t, done)
}

// A check that returns in time is run once per cache window, and a panic in
// one check does not stop the others from being evaluated.
func TestReadinessPanicDoesNotLeakRun(t *testing.T) { //nolint:paralleltest // counts goroutines
	f := newFixture(t, nil)
	var okCalls atomic.Int32
	f.srv.AddReadinessCheck("panics", func(context.Context) error { panic("boom") })
	f.srv.AddReadinessCheck("ok", func(context.Context) error { okCalls.Add(1); return nil })
	for range 3 {
		if code := readyCode(f); code != http.StatusServiceUnavailable {
			t.Fatalf("code %d", code)
		}
		f.clock.Advance(2 * readinessCacheTTL)
	}
	if got := okCalls.Load(); got != 3 {
		t.Errorf("healthy check ran %d times, want 3", got)
	}
}
