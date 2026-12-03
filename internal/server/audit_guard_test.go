// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
)

// stuckSink is a durable sink that can be made to block. While blocking is
// false it records normally. While true, Record blocks until released; a
// context-aware sink also returns when its context ends, one that ignores
// cancellation does not.
type stuckSink struct {
	inner     recSink
	ignoreCtx bool
	blocking  atomic.Bool
	release   chan struct{}
	calls     atomic.Int32
}

func newStuckSink(ignoreCtx bool) *stuckSink {
	return &stuckSink{ignoreCtx: ignoreCtx, release: make(chan struct{})}
}

func (*stuckSink) Durable() bool { return true }

func (s *stuckSink) Record(ctx context.Context, e AuditEvent) error {
	s.calls.Add(1)
	if !s.blocking.Load() {
		return s.inner.Record(ctx, e)
	}
	if s.ignoreCtx {
		<-s.release
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return nil
	}
}

func (s *stuckSink) unblock() {
	s.blocking.Store(false)
	select {
	case <-s.release:
	default:
		close(s.release)
	}
}

func newServerWithSink(t *testing.T, sink AuditSink, mutate func(*config.Config)) (*Server, *syncBuffer) {
	t.Helper()
	cfg := testConfig()
	cfg.Audit.RecordTimeout = config.Duration(200 * time.Millisecond)
	if mutate != nil {
		mutate(cfg)
	}
	logs := &syncBuffer{}
	srv, err := New(Options{
		Config: cfg, Logger: logging.New(logging.Options{Writer: logs, Level: slog.LevelDebug}),
		Audit: sink, Clock: newClock().Now,
		Rand: strings.NewReader(strings.Repeat("0123456789abcdef", 4096)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, logs
}

func TestGuardedSinkContextAwareSinkTimesOut(t *testing.T) {
	t.Parallel()
	sink := newStuckSink(false)
	sink.blocking.Store(true)
	t.Cleanup(sink.unblock)
	g := newGuardedSink(sink, 100*time.Millisecond)
	for i := range 3 { // a sink that honors cancellation is never "stalled"
		start := time.Now()
		err := g.Record(t.Context(), AuditEvent{Action: ActionStart})
		if !errors.Is(err, ErrAuditTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("call %d: err = %v, want ErrAuditTimeout", i, err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Fatalf("call %d took %v", i, el)
		}
	}
	st := g.Stats()
	if st.TimedOut != 3 || st.Abandoned != 0 || st.Refused != 0 || st.Stalled {
		t.Errorf("stats = %+v", st)
	}
	if got := sink.calls.Load(); got != 3 {
		t.Errorf("sink saw %d calls, want 3", got)
	}
}

func TestGuardedSinkContainsSinkThatIgnoresCancellation(t *testing.T) {
	t.Parallel()
	sink := newStuckSink(true)
	sink.blocking.Store(true)
	t.Cleanup(sink.unblock)
	g := newGuardedSink(sink, 50*time.Millisecond)

	err := g.Record(t.Context(), AuditEvent{Action: ActionStart})
	if !errors.Is(err, ErrAuditTimeout) {
		t.Fatalf("first call: %v, want ErrAuditTimeout", err)
	}
	if st := g.Stats(); st.Abandoned != 1 || !st.Stalled {
		t.Fatalf("stats after first call = %+v", st)
	}

	// Every later delivery fails fast and never reaches the sink: one
	// abandoned call, not one per delivery.
	start := time.Now()
	for range 500 {
		if err := g.Record(t.Context(), AuditEvent{Action: ActionStart}); !errors.Is(err, ErrAuditStalled) {
			t.Fatalf("err = %v, want ErrAuditStalled", err)
		}
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("500 refused deliveries took %v", el)
	}
	if got := sink.calls.Load(); got != 1 {
		t.Errorf("sink saw %d calls, want exactly the one abandoned call", got)
	}
	if st := g.Stats(); st.Abandoned != 1 || st.Refused != 500 || !st.Stalled {
		t.Errorf("stats = %+v", st)
	}

	// The sink recovers when the stuck call returns.
	sink.unblock()
	waitFor(t, "the sink to recover", func() bool { return !g.Stats().Stalled })
	if err := g.Record(t.Context(), AuditEvent{Action: ActionStart}); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	if st := g.Stats(); st.Delivered != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestGuardedSinkQueuesBehindSlowCallUpToItsDeadline(t *testing.T) {
	t.Parallel()
	sink := newStuckSink(false)
	sink.blocking.Store(true)
	t.Cleanup(sink.unblock)
	g := newGuardedSink(sink, time.Second)
	first := make(chan error, 1)
	go func() { first <- g.Record(t.Context(), AuditEvent{}) }()
	waitFor(t, "the first call to reach the sink", func() bool { return sink.calls.Load() == 1 })

	// The second call finds the slot taken and gives up at its own deadline.
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if err := g.Record(ctx, AuditEvent{}); !errors.Is(err, ErrAuditTimeout) {
		t.Fatalf("queued call: %v", err)
	}
	if got := sink.calls.Load(); got != 1 {
		t.Errorf("queued call reached the sink (%d calls)", got)
	}
	sink.unblock()
	if err := <-first; err != nil {
		t.Errorf("first call: %v", err)
	}
}

func TestGuardedSinkCanceledContextAndPanicAndErrors(t *testing.T) {
	t.Parallel()
	sink := &recSink{}
	g := newGuardedSink(sink, time.Second)
	if !g.Durable() || newGuardedSink(NopAuditSink{}, time.Second).Durable() {
		t.Error("durability must pass through")
	}
	if newGuardedSink(g, time.Hour) != g {
		t.Error("a guarded sink must not be wrapped twice")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.Record(ctx, AuditEvent{}); !errors.Is(err, context.Canceled) || errors.Is(err, ErrAuditTimeout) {
		t.Errorf("canceled: %v", err)
	}
	if sink.count() != 0 {
		t.Error("a canceled delivery reached the sink")
	}

	sink.err = errors.New("ledger refused")
	if err := g.Record(t.Context(), AuditEvent{}); err == nil || err.Error() != "ledger refused" {
		t.Errorf("sink error must pass through unchanged: %v", err)
	}
	if st := g.Stats(); st.Failed != 1 {
		t.Errorf("stats = %+v", st)
	}

	pg := newGuardedSink(panicSink{}, time.Second)
	if err := pg.Record(t.Context(), AuditEvent{}); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Errorf("panic: %v", err)
	}
	// The panic released the sink's slot.
	if err := pg.Record(t.Context(), AuditEvent{}); err == nil || errors.Is(err, ErrAuditStalled) {
		t.Errorf("second call after a panic: %v", err)
	}
}

type panicSink struct{}

func (panicSink) Record(context.Context, AuditEvent) error { panic("sink bug") }

// A sink that returns just after its deadline, having done the work, counts
// as delivered, and a late error is reported as a timeout.
func TestGuardedSinkLateReturn(t *testing.T) {
	t.Parallel()
	g := &guardedSink{}
	if err := g.finishLate(nil, context.DeadlineExceeded); err != nil || g.Stats().Delivered != 1 {
		t.Errorf("late success: %v %+v", err, g.Stats())
	}
	err := g.finishLate(errors.New("boom"), context.DeadlineExceeded)
	if !errors.Is(err, ErrAuditTimeout) || !strings.Contains(err.Error(), "boom") {
		t.Errorf("late error: %v", err)
	}
}

func TestStartupFailsClosedWhenSinkBlocks(t *testing.T) {
	t.Parallel()
	for name, ignore := range map[string]bool{"context-aware sink": false, "sink that ignores cancellation": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sink := newStuckSink(ignore)
			sink.blocking.Store(true)
			t.Cleanup(sink.unblock)
			srv, _ := newServerWithSink(t, sink, nil)
			ln, err := listenLocal(t)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			err = srv.Serve(t.Context(), ln)
			if !errors.Is(err, ErrAuditTimeout) || !strings.Contains(err.Error(), "refusing to start") {
				t.Fatalf("err = %v, want ErrAuditTimeout and refusing to start", err)
			}
			if el := time.Since(start); el > 3*time.Second {
				t.Errorf("startup took %v with a 200ms audit timeout", el)
			}
			dialer := net.Dialer{Timeout: 200 * time.Millisecond}
			if c, derr := dialer.DialContext(t.Context(), "tcp", ln.Addr().String()); derr == nil {
				_ = c.Close()
				t.Error("listener left open after refusing to start")
			}
			if st := srv.AuditStats(); st.TimedOut == 0 || st.Abandoned != btoi(ignore) {
				t.Errorf("stats = %+v", st)
			}
		})
	}
}

func btoi(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

func TestStartupCancellation(t *testing.T) {
	t.Parallel()
	t.Run("already canceled", func(t *testing.T) {
		t.Parallel()
		sink := &recSink{}
		srv, _ := newServerWithSink(t, sink, nil)
		ln, err := listenLocal(t)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := srv.Serve(ctx, ln); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "refusing to start") {
			t.Fatalf("err = %v", err)
		}
		if sink.count() != 0 {
			t.Error("startup events recorded after cancellation")
		}
	})
	t.Run("canceled while the sink is blocked", func(t *testing.T) {
		t.Parallel()
		sink := newStuckSink(false)
		sink.blocking.Store(true)
		t.Cleanup(sink.unblock)
		srv, _ := newServerWithSink(t, sink, func(c *config.Config) { c.Audit.RecordTimeout = config.Duration(time.Minute) })
		ln, err := listenLocal(t)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		errc := make(chan error, 1)
		go func() { errc <- srv.Serve(ctx, ln) }()
		waitFor(t, "startup to reach the sink", func() bool { return sink.calls.Load() == 1 })
		cancel()
		select {
		case err := <-errc:
			if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "refusing to start") {
				t.Fatalf("err = %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("startup did not honor cancellation")
		}
	})
}

// Shutdown never outlasts server.shutdown_timeout because of the audit sink,
// and it reports an unrecorded stop event instead of claiming a clean stop.
func TestShutdownBoundedWhenStopEventBlocks(t *testing.T) {
	t.Parallel()
	for name, ignore := range map[string]bool{"context-aware sink": false, "sink that ignores cancellation": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sink := newStuckSink(ignore)
			t.Cleanup(sink.unblock)
			const shutdown = 2 * time.Second
			srv, logs := newServerWithSink(t, sink, func(c *config.Config) {
				c.Server.ShutdownTimeout = config.Duration(shutdown)
				c.Audit.RecordTimeout = config.Duration(time.Minute) // longer than shutdown: the shutdown deadline must win
			})
			_, cancel, done := startServer(t, srv)
			waitFor(t, "startup events", func() bool { return sink.inner.count() == 2 })
			sink.blocking.Store(true)
			start := time.Now()
			cancel()
			err := waitDone(t, done)
			if !errors.Is(err, ErrStopNotRecorded) || !errors.Is(err, ErrAuditTimeout) {
				t.Fatalf("err = %v, want ErrStopNotRecorded wrapping ErrAuditTimeout", err)
			}
			// The record timeout is a minute, so only the shutdown deadline can
			// have ended this; allow scheduler jitter on a loaded machine.
			if el := time.Since(start); el > shutdown+250*time.Millisecond {
				t.Errorf("shutdown took %v, more than server.shutdown_timeout %v", el, shutdown)
			}
			if !strings.Contains(logs.String(), "did not record the stop event") {
				t.Errorf("failure not logged: %s", logs.String())
			}
			if strings.Contains(logs.String(), "shutdown complete") {
				t.Error("logged a clean shutdown although the stop event was not recorded")
			}
			if ignore != srv.AuditStats().Stalled {
				t.Errorf("stats = %+v", srv.AuditStats())
			}
		})
	}
}

func TestShutdownReportsRejectedStopEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	_, cancel, done := startServer(t, f.srv)
	waitFor(t, "startup events", func() bool { return f.sink.count() == 2 })
	f.sink.mu.Lock()
	f.sink.err = errors.New("ledger unavailable")
	f.sink.mu.Unlock()
	cancel()
	err := waitDone(t, done)
	if !errors.Is(err, ErrStopNotRecorded) || !strings.Contains(err.Error(), "ledger unavailable") {
		t.Fatalf("err = %v", err)
	}
}

func TestServeFailureJoinsStopAuditError(t *testing.T) {
	t.Parallel()
	// Listener failure after startup: the serve error and the stop-event
	// error are both reported.
	f := newFixture(t, nil)
	ln, err := listenLocal(t)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- f.srv.Serve(t.Context(), ln) }()
	waitFor(t, "startup events", func() bool { return f.sink.count() == 2 })
	f.sink.mu.Lock()
	f.sink.err = errors.New("ledger unavailable")
	f.sink.mu.Unlock()
	_ = ln.Close() // makes Serve fail with a non-ErrServerClosed error
	err = waitDone(t, errc)
	if err == nil || !errors.Is(err, ErrStopNotRecorded) || !strings.Contains(err.Error(), "serve") {
		t.Fatalf("err = %v, want serve error joined with ErrStopNotRecorded", err)
	}
}

// A TLS handshake never waits for the audit sink, even when the sink is
// stuck; the reload events are delivered in the background and the queue is
// bounded.
func TestTLSReloadAuditIsOffTheHandshakePath(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	clk := newClock()
	sink := newStuckSink(true)
	sink.blocking.Store(true)
	t.Cleanup(sink.unblock)
	cert, key := dir+"/cert.pem", dir+"/key.pem"
	rl, err := NewCertReloader(cert, key, 30*time.Second, ReloaderOptions{
		Clock: clk.Now, Logger: logging.New(logging.Options{Writer: &syncBuffer{}}), Audit: sink,
		AuditTimeout: 10 * time.Second, // a synchronous call would block this long
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	for serial := int64(2); serial < 2+3*maxPendingReloadAudits; serial++ {
		writeCertPair(t, dir, serial, time.Now().Add(90*24*time.Hour))
		clk.Advance(time.Minute)
		if got := serialOf2(t, rl); got != "" && got != fmt.Sprintf("%x", serial) {
			t.Fatalf("serial %s, want %d", got, serial)
		}
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("handshakes were held up by the audit sink: %v", el)
	}
	// One call is stuck inside the sink; the queue holds at most
	// maxPendingReloadAudits; the rest were dropped and counted.
	waitFor(t, "the first event to reach the sink", func() bool { return sink.calls.Load() == 1 })
	if got := rl.auditDropped.Load(); got == 0 {
		t.Error("no events dropped although the sink never returned")
	}
	sink.unblock()
	rl.flushAudit()
	if got := sink.inner.count(); got != maxPendingReloadAudits {
		t.Errorf("sink recorded %d events after recovery, want the %d queued", got, maxPendingReloadAudits)
	}
}

// serialOf2 is serialOf without waiting for the audit queue.
func serialOf2(t *testing.T, rl *CertReloader) string {
	t.Helper()
	c, err := rl.GetCertificate(nil)
	if err != nil || c == nil || c.Leaf == nil {
		t.Fatalf("GetCertificate: %v %v", c, err)
	}
	return c.Leaf.SerialNumber.Text(16)
}

// The server shares one bounded sink with its reloader, so a stuck sink is
// abandoned once for the whole process.
func TestServerAndReloaderShareOneGuard(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	certPath, keyPath, _ := writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	sink := &recSink{}
	srv, _ := newServerWithSink(t, sink, func(c *config.Config) {
		c.Server.DevMode = false
		c.TLS.CertFile, c.TLS.KeyFile = certPath, keyPath
	})
	if srv.reloader.audit != AuditSink(srv.guard) {
		t.Error("reloader does not use the server's guarded sink")
	}
	if st := srv.AuditStats(); st.TLSReloadDropped != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestConfigReloaderUsesConfiguredAuditTimeout(t *testing.T) {
	skipWindows(t)
	dir := t.TempDir()
	certPath, keyPath, _ := writeCertPair(t, dir, 1, time.Now().Add(90*24*time.Hour))
	cfg := testConfig()
	cfg.Server.DevMode = false
	cfg.TLS.CertFile, cfg.TLS.KeyFile = certPath, keyPath
	cfg.Audit.RecordTimeout = config.Duration(7 * time.Second)
	rl, err := NewConfigCertReloader(cfg, ReloaderOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := rl.audit.(*guardedSink); !ok || g.timeout != 7*time.Second {
		t.Errorf("audit sink = %#v", rl.audit)
	}
}
