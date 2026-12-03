// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// auditGrace is how long a delivery that has hit its deadline waits for a
// context-aware sink to notice the cancellation and return before the call
// is declared abandoned. A delivery therefore takes at most the configured
// record timeout plus this grace.
const auditGrace = 50 * time.Millisecond

// Errors returned by a guarded sink. Both mean the event was NOT recorded.
var (
	// ErrAuditTimeout means the sink did not record the event before the
	// delivery deadline.
	ErrAuditTimeout = errors.New("server: audit delivery timed out")
	// ErrAuditStalled means an earlier delivery is still stuck inside the
	// sink (it ignored cancellation), so this one was refused without
	// calling the sink.
	ErrAuditStalled = errors.New("server: audit sink is stalled")
)

// AuditStats are the delivery counters of the server's audit sink. They are
// cumulative since the server was built.
type AuditStats struct {
	// Delivered counts events the sink accepted.
	Delivered uint64
	// Failed counts events the sink itself rejected with an error (this
	// includes a recovered panic).
	Failed uint64
	// TimedOut counts deliveries cut short before the sink answered, by the
	// deadline or by cancellation, whether waiting for the sink or inside it.
	TimedOut uint64
	// Abandoned counts calls left running inside a sink that ignored
	// cancellation. At most one is ever outstanding at a time.
	Abandoned uint64
	// Refused counts deliveries that failed fast because a call was still
	// abandoned inside the sink.
	Refused uint64
	// Stalled reports whether an abandoned call is outstanding now.
	Stalled bool
	// TLSReloadDropped counts certificate reload events discarded because
	// the reload audit queue was full. Filled in by Server.AuditStats.
	TLSReloadDropped uint64
}

// guardedSink bounds every delivery to an AuditSink.
//
//   - Every Record has a deadline (the configured record timeout, or the
//     caller's own if sooner) and returns by then, whatever the sink does.
//   - The sink sees one call at a time. Calls queue only up to their own
//     deadline.
//   - A sink that ignores cancellation is contained: its call is abandoned
//     and still holds the sink's only slot, so there is at most one abandoned
//     call per sink, one goroutine, and no pile-up. While it is outstanding
//     every delivery fails fast with ErrAuditStalled and is counted. The
//     sink recovers by returning from the stuck call.
//
// The wrapper keeps the sink's durability declaration.
type guardedSink struct {
	inner   AuditSink
	timeout time.Duration
	slot    chan struct{} // capacity 1: the single in-flight call

	mu      sync.Mutex
	stalled bool

	delivered, failed, timedOut, abandoned, refused atomic.Uint64
}

// newGuardedSink wraps sink. A sink that is already guarded is returned
// unchanged, so the server and the certificate reloader share one slot.
func newGuardedSink(sink AuditSink, timeout time.Duration) *guardedSink {
	if g, ok := sink.(*guardedSink); ok {
		return g
	}
	return &guardedSink{inner: sink, timeout: timeout, slot: make(chan struct{}, 1)}
}

// Durable reports the wrapped sink's declaration.
func (g *guardedSink) Durable() bool { return IsDurable(g.inner) }

// Stats returns the delivery counters.
func (g *guardedSink) Stats() AuditStats {
	g.mu.Lock()
	stalled := g.stalled
	g.mu.Unlock()
	return AuditStats{
		Delivered: g.delivered.Load(), Failed: g.failed.Load(), TimedOut: g.timedOut.Load(),
		Abandoned: g.abandoned.Load(), Refused: g.refused.Load(), Stalled: stalled,
	}
}

func (g *guardedSink) isStalled() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stalled
}

// Record implements AuditSink.
func (g *guardedSink) Record(ctx context.Context, e AuditEvent) error {
	if err := ctx.Err(); err != nil {
		g.timedOut.Add(1)
		return cutShort(err, "before delivery started")
	}
	if g.isStalled() {
		g.refused.Add(1)
		return ErrAuditStalled
	}
	dctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()

	select {
	case g.slot <- struct{}{}:
	case <-dctx.Done():
		g.timedOut.Add(1)
		return cutShort(dctx.Err(), "waiting for the sink")
	}

	done := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("server: audit sink panicked: %v", p)
			}
			done <- err
			g.mu.Lock()
			g.stalled = false
			<-g.slot
			g.mu.Unlock()
		}()
		err = g.inner.Record(dctx, e)
	}()

	select {
	case err := <-done:
		return g.finish(err)
	case <-dctx.Done():
	}
	// The deadline passed. Give a context-aware sink a moment to notice.
	timer := newGraceTimer(auditGrace)
	defer timer.Stop()
	select {
	case err := <-done:
		return g.finishLate(err, dctx.Err())
	case <-timer.C:
	}
	g.mu.Lock()
	select {
	case err := <-done: // returned while we were taking the lock
		g.mu.Unlock()
		return g.finishLate(err, dctx.Err())
	default:
		g.stalled = true
	}
	g.mu.Unlock()
	g.timedOut.Add(1)
	g.abandoned.Add(1)
	return cutShort(dctx.Err(), "the sink ignored cancellation and the call was abandoned")
}

func (g *guardedSink) finish(err error) error {
	if err != nil {
		g.failed.Add(1)
		return err
	}
	g.delivered.Add(1)
	return nil
}

// finishLate classifies a call that returned after its deadline. A nil error
// means the sink did record the event, even though it was late; report it as
// delivered.
func (g *guardedSink) finishLate(err, ctxErr error) error {
	if err == nil {
		g.delivered.Add(1)
		return nil
	}
	g.timedOut.Add(1)
	return fmt.Errorf("%w (sink: %w)", cutShort(ctxErr, "the sink returned after the deadline"), err)
}

// cutShort describes a delivery that ended before the sink answered: a
// missed deadline wraps ErrAuditTimeout, a canceled context wraps
// context.Canceled.
func cutShort(ctxErr error, detail string) error {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %s: %w", ErrAuditTimeout, detail, ctxErr)
	}
	return fmt.Errorf("server: audit delivery canceled: %s: %w", detail, ctxErr)
}
