// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

// FD-PR1-R6-01 and FD-PR1-G2-01: the replay of owed audit events never
// delays monitoring or undo, has one total budget per operation, stops for a
// rollback request or a cancellation, and an operator's rollback request is
// never dropped. Every test goes through the public entry points with an
// accumulated backlog: six Hold/Release pairs whose completions could not be
// delivered, behind a sink that takes 30 simulated seconds to fail each one.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// backlogSink fails completions slowly while slow is on: each delivery takes
// 30 simulated seconds and then fails, as in the review's reproduction. block,
// when set, is called for a completion instead (to hold one delivery open).
type backlogSink struct {
	inner    *recSink
	clk      *fakeClock
	slow     atomic.Bool
	attempts atomic.Int64 // completion deliveries tried
	mu       sync.Mutex
	block    func(ctx context.Context) error
}

func (s *backlogSink) Emit(ctx context.Context, e Event) error {
	if claimKindOf(e.Type) == "done" {
		s.attempts.Add(1)
		s.mu.Lock()
		block := s.block
		s.mu.Unlock()
		if block != nil {
			return block(ctx)
		}
		if s.slow.Load() {
			s.clk.Advance(30 * time.Second)
			return errors.New("audit sink timed out")
		}
	}
	return s.inner.Emit(ctx, e)
}

func (s *backlogSink) setBlock(f func(ctx context.Context) error) {
	s.mu.Lock()
	s.block = f
	s.mu.Unlock()
}

// backlogRig is a started flight (in Observe) whose record owes the trail 12
// completions, with the slow failing sink still on.
func backlogRig(t *testing.T) (*rig, *Runner, *backlogSink, *Flight) {
	t.Helper()
	r := newRig(t, nil)
	sink := &backlogSink{inner: r.sink, clk: r.clk}
	eng, err := NewEngine(allowAll, r.clk, sink)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: r.store, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	sink.slow.Store(true)
	for i := range 6 {
		if err := run.Hold(bg, f.ID, "sam", "look "+string(rune('a'+i))); !errors.Is(err, ErrSink) {
			t.Fatalf("hold %d: %v", i, err)
		}
		if err := run.Release(bg, f.ID, "sam", "go on "+string(rune('a'+i))); !errors.Is(err, ErrSink) {
			t.Fatalf("release %d: %v", i, err)
		}
	}
	if n := len(r.load(f.ID).PendingEvents); n != 12 {
		t.Fatalf("backlog of %d, want 12", n)
	}
	return r, run, sink, f
}

// drainAndCheck lets the sink recover and requires the backlog to drain and
// every recorded completion to stand for a committed record.
func drainAndCheck(t *testing.T, r *rig, run *Runner, sink *backlogSink, id string) {
	t.Helper()
	sink.slow.Store(false)
	sink.setBlock(nil)
	for range 3 {
		if len(r.load(id).PendingEvents) == 0 {
			break
		}
		_, _ = run.Resume(bg, id, "mchen", "drain")
	}
	got := r.load(id)
	if len(got.PendingEvents) != 0 {
		t.Fatalf("backlog did not drain after recovery: %d left", len(got.PendingEvents))
	}
	committed := map[string]bool{}
	for _, h := range got.History {
		committed[h.AttemptID] = h.AttemptID != ""
	}
	for _, e := range r.sink.events {
		if claimKindOf(e.Type) == "done" && !committed[e.AttemptID] {
			t.Fatalf("a completion for %s, which was never committed", e.AttemptID)
		}
	}
}

// Watch samples at once and catches a breach that lasts two minutes, however
// long the backlog would take to replay (12 × 30s). The replay comes after
// the first evaluation, within one budget.
func TestWatchSamplesBeforeReplayingTheBacklog(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	sink.attempts.Store(0)
	start := r.clk.Now()
	var first time.Time
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		if first.IsZero() {
			first = now
		}
		if now.Before(start.Add(2 * time.Minute)) {
			return breachSamples(now), nil
		}
		return healthy(now, 0)
	}
	out, err := run.Watch(bg, f.ID)
	if out != OutcomeRolledBack || errors.Is(err, ErrRollbackPending) {
		t.Fatalf("the short breach was missed: %v %v (first sample %v after the start)", out, err, first.Sub(start))
	}
	if first.Sub(start) > time.Second {
		t.Fatalf("first sample %v after the start", first.Sub(start))
	}
	if n := sink.attempts.Load(); n > 1 { // 30s each, one 30s budget per operation
		t.Fatalf("%d completion deliveries in one operation", n)
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// The replay of one operation has one total budget (AuditTimeout, here 30s)
// however long the queue: with every delivery taking 30s and failing, one
// operation tries one owed event and leaves the rest pending.
func TestReplayHasOneBudgetPerOperation(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	sink.attempts.Store(0)
	if _, err := run.Resume(bg, f.ID, "mchen", "look"); errors.Is(err, ErrRollbackPending) {
		t.Fatalf("resume: %v", err)
	}
	if n := sink.attempts.Load(); n != 1 {
		t.Fatalf("%d replay deliveries in one operation, want 1 (budget 30s, 30s each)", n)
	}
	if n := len(r.load(f.ID).PendingEvents); n != 12 {
		t.Fatalf("pending %d, want 12 still owed", n)
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// Resume with a pending rollback undoes at once, before any replay.
func TestResumeUndoesBeforeReplayingTheBacklog(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	r.exec.mu.Lock()
	r.exec.failRoll["c2"] = 1
	r.exec.mu.Unlock()
	sink.slow.Store(false)
	if err := run.Rollback(bg, f.ID, "sam", "stop"); !errors.Is(err, ErrRollbackPending) {
		t.Fatalf("setup rollback: %v", err)
	}
	sink.slow.Store(true)
	start := r.clk.Now()
	var firstUndo time.Time
	r.exec.onRollback = func(context.Context, Step) {
		if firstUndo.IsZero() {
			firstUndo = r.clk.Now()
		}
	}
	out, err := run.Resume(bg, f.ID, "mchen", "finish")
	if out != OutcomeRolledBack {
		t.Fatalf("resume: %v %v", out, err)
	}
	if firstUndo.IsZero() || firstUndo.Sub(start) > time.Second {
		t.Fatalf("first undo %v after the start", firstUndo.Sub(start))
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// A manual Rollback undoes at once, before any replay.
func TestManualRollbackUndoesBeforeReplayingTheBacklog(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	start := r.clk.Now()
	var firstUndo time.Time
	r.exec.onRollback = func(context.Context, Step) {
		if firstUndo.IsZero() {
			firstUndo = r.clk.Now()
		}
	}
	if err := run.Rollback(bg, f.ID, "sam", "stop"); err != nil && !errors.Is(err, ErrSink) {
		t.Fatalf("rollback: %v", err)
	}
	if !rolledBack(r.load(f.ID)) {
		t.Fatal("not rolled back")
	}
	if firstUndo.IsZero() || firstUndo.Sub(start) > time.Second {
		t.Fatalf("first undo %v after the start", firstUndo.Sub(start))
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// FD-PR1-G2-01: an operator's Rollback while a Watch holds the lease and is
// replaying the backlog. The holder sees the request before its next
// delivery, stops the replay, and carries the request out itself; the
// request is never cleared unperformed, and the operator's call returns
// nil (its request was carried out) or says the request stands.
func TestRollbackDuringReplayIsHonored(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	sink.slow.Store(false)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	sink.setBlock(func(context.Context) error {
		once.Do(func() { close(entered) })
		<-proceed
		return errors.New("audit sink timed out")
	})
	sink.attempts.Store(0)
	var atUndo atomic.Int64
	atUndo.Store(-1)
	r.exec.onRollback = func(context.Context, Step) { atUndo.CompareAndSwap(-1, sink.attempts.Load()) }
	out := make(chan Outcome, 1)
	go func() {
		o, _ := run.Watch(bg, f.ID)
		out <- o
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the watch never started its replay")
	}
	rb := make(chan error, 1)
	go func() { rb <- r.runner.Rollback(bg, f.ID, "sam", "emergency") }()
	deadline := time.Now().Add(10 * time.Second)
	for r.load(f.ID).PreemptBy == "" {
		if time.Now().After(deadline) {
			t.Fatal("the request was never recorded")
		}
		time.Sleep(time.Millisecond)
	}
	close(proceed)
	var rbErr error
	select {
	case rbErr = <-rb:
	case <-time.After(10 * time.Second):
		t.Fatal("the operator's call did not return")
	}
	var o Outcome
	select {
	case o = <-out:
	case <-time.After(10 * time.Second):
		t.Fatal("the watch did not return")
	}
	got := r.load(f.ID)
	if !rolledBack(got) || got.Rollback.Actor != "sam" || got.Rollback.Reason != "emergency" || got.PreemptBy != "" {
		t.Fatalf("the request was not honored: %s %+v preempt %q (watch %s, rollback %v)", got.Stage, got.Rollback, got.PreemptBy, o, rbErr)
	}
	standing := errors.Is(rbErr, ErrLeased) && strings.Contains(rbErr.Error(), "recorded")
	if rbErr != nil && !errors.Is(rbErr, ErrRollbackPending) && !standing {
		t.Fatalf("operator's call: %v", rbErr)
	}
	if n := atUndo.Load(); n != 1 {
		t.Fatalf("the replay went on after the request: %d deliveries before the first undo", n)
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// Caller cancellation stops the replay at once, releases the lease and
// leaves the undelivered events pending.
func TestCancellationStopsTheReplay(t *testing.T) {
	t.Parallel()
	r, run, sink, f := backlogRig(t)
	sink.slow.Store(false)
	entered := make(chan struct{})
	var once sync.Once
	sink.setBlock(func(ctx context.Context) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return ctx.Err()
	})
	sink.attempts.Store(0)
	ctx, cancel := context.WithCancel(bg)
	res := make(chan error, 1)
	r.met.gen = healthy
	go func() {
		_, err := run.Watch(ctx, f.ID)
		res <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the watch never started its replay")
	}
	cancel()
	select {
	case err := <-res:
		t.Logf("watch after cancellation: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("cancellation did not stop the replay")
	}
	got := r.load(f.ID)
	if got.LeaseToken != "" || len(got.PendingEvents) != 12 || sink.attempts.Load() != 1 {
		t.Fatalf("lease %q, pending %d, deliveries %d", got.LeaseToken, len(got.PendingEvents), sink.attempts.Load())
	}
	drainAndCheck(t, r, run, sink, f.ID)
}

// A recorded rollback request blocks every forward move, as a hold does, but
// never a safety move. It also closes the race in which the request lands
// after a run's last check: here the operator's request is written while the
// terminal promotion's attempt is being delivered, so the commit conflicts,
// the retry is refused, the attempt is retracted, and the next run carries
// the request out.
func TestRollbackRequestBlocksForwardMoves(t *testing.T) {
	t.Parallel()
	f, err := New(testSpec(), t0)
	if err != nil {
		t.Fatal(err)
	}
	f.ApprovedBy, f.PreemptBy, f.PreemptReason = "sam", "kim", "stop"
	if err := CheckTransition(f, StageCanary, t0); !errors.Is(err, ErrRollbackRequested) {
		t.Fatalf("forward move past a request: %v", err)
	}
	if err := CheckTransition(f, StageFailed, t0); err != nil {
		t.Fatalf("a safety move must stay allowed: %v", err)
	}

	r, g := observeReady(t, nil)
	sink := &hookSink{inner: r.sink}
	run := runnerWithSink(t, r, sink, 0)
	var once sync.Once
	sink.hook = func(e Event) {
		if e.Type == EventFlightTransition && e.To == StagePromoted {
			once.Do(func() {
				stored := r.load(g.ID)
				stored.PreemptBy, stored.PreemptReason = "sam", "emergency"
				if err := r.store.Save(bg, stored, Precondition{}); err != nil {
					t.Error(err)
				}
			})
		}
	}
	err = run.Promote(bg, g.ID, "mchen", "go")
	if !errors.Is(err, ErrRollbackRequested) && !errors.Is(err, ErrRolledBack) {
		t.Fatalf("promote past a request: %v", err)
	}
	got := r.load(g.ID)
	if got.Stage == StagePromoted {
		t.Fatal("promoted while a rollback was requested")
	}
	if _, _, ab := transitionEvents(r.sink, StagePromoted); len(ab) != 1 {
		t.Fatalf("the promotion attempt was not retracted: %v", r.sink.types())
	}
	if !rolledBack(got) {
		if out, err := r.runner.Watch(bg, g.ID); out != OutcomeRolledBack {
			t.Fatalf("the next run did not carry the request out: %v %v", out, err)
		}
		got = r.load(g.ID)
	}
	if got.Rollback.Actor != "sam" || got.PreemptBy != "" {
		t.Fatalf("rollback %+v, request %q", got.Rollback, got.PreemptBy)
	}
}
