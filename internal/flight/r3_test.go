// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// FD-PR1-R3-01: the rollback set only grows. An earlier attempt applied p1 and
// stopped on a post-Apply audit error; a stale retry then performs no write,
// and a later breach must still undo and read back p1.
func TestStaleRetryKeepsEarlierAppliedStepInRollbackSet(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	r.met.step = 0
	failApplied := true
	r.sink.fail = func(e Event) error {
		if e.Type == EventStepApplied && e.StepID == "p1" && failApplied {
			return errors.New("audit down after the write")
		}
		return nil
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrSink) {
		t.Fatalf("first attempt: %v", err)
	}
	if !r.exec.state["p1"] || contains(r.load(f.ID).Verified, "p1") {
		t.Fatal("setup: p1 should be applied and unverified")
	}
	// The retry's pre-Apply audit is slow enough to age the samples out.
	failApplied = false
	r.sink.fail = func(e Event) error {
		if e.Type == EventStepApplying {
			r.clk.Advance(3 * time.Minute)
		}
		return nil
	}
	applies := len(r.exec.only("apply:p1"))
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "retry"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("retry: %v", err)
	}
	eq(t, len(r.exec.only("apply:p1")), applies) // no new write
	if !contains(r.load(f.ID).Applied, "p1") {
		t.Fatalf("p1 left the rollback set: %v", r.load(f.ID).Applied)
	}
	// A breach now rolls everything back, p1 included.
	r.sink.fail = nil
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	out, err := r.runner.Watch(bg, f.ID)
	if out != OutcomeRolledBack || err != nil {
		t.Fatalf("%s %v", out, err)
	}
	got := r.load(f.ID)
	if got.Stage != StageRolledBack || !got.RollbackVerified {
		t.Fatalf("%+v", got)
	}
	for _, id := range []string{"c1", "c2", "p1"} {
		if r.exec.state[id] {
			t.Fatalf("step %s is still applied after a verified rollback", id)
		}
	}
}

// FD-PR1-R3-01: a first attempt that stops before Apply leaves a marker whose
// undo is a harmless no-op, and the rollback still verifies.
func TestMarkerWithoutApplyIsSafeToUndo(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	r.met.step = 0
	r.sink.fail = func(e Event) error {
		if e.Type == EventStepApplying {
			r.clk.Advance(3 * time.Minute)
		}
		return nil
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	eq(t, len(r.exec.only("apply:p")), 0)
	r.sink.fail = nil
	if err := r.runner.Rollback(bg, f.ID, "sam", "back it out"); err != nil {
		t.Fatal(err)
	}
	got := r.load(f.ID)
	if got.Stage != StageRolledBack || !got.RollbackVerified || r.exec.state["p1"] {
		t.Fatalf("%+v", got)
	}
}

// slotSink ignores cancellation and records its peak concurrency.
type slotSink struct {
	release chan struct{}
	cur     atomic.Int64
	peak    atomic.Int64
}

func (s *slotSink) Emit(context.Context, Event) error {
	n := s.cur.Add(1)
	for {
		p := s.peak.Load()
		if n <= p || s.peak.CompareAndSwap(p, n) {
			break
		}
	}
	<-s.release
	s.cur.Add(-1)
	return errors.New("late")
}

// FD-PR1-R3-03: concurrent deliveries against a sink that ignores
// cancellation never exceed the cap, and capacity returns once it is released.
func TestConcurrentDeliveriesRespectTheCap(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &slotSink{release: make(chan struct{})}
	run := runnerWithSink(t, r, sink, time.Millisecond)
	f := r.create(testSpec())
	const callers = 4 * maxOutstandingDeliveries
	var wg sync.WaitGroup
	start := make(chan struct{})
	var saturated atomic.Int64
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := run.emit(bg, f, EventFlightHeld, nil); err == nil {
				t.Error("a stalled delivery reported success")
			} else if errors.Is(err, errSinkSaturated) {
				saturated.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if p := sink.peak.Load(); p > maxOutstandingDeliveries {
		t.Fatalf("peak %d sink calls, cap %d", p, maxOutstandingDeliveries)
	}
	if saturated.Load() == 0 {
		t.Fatal("no caller was refused although callers outnumber the cap")
	}
	eq(t, run.cfg.Engine.outstanding.Load(), int64(maxOutstandingDeliveries))
	close(sink.release)
	for run.cfg.Engine.outstanding.Load() != 0 {
		time.Sleep(time.Millisecond)
	}
	// Capacity is back: the next delivery reaches the sink again.
	before := sink.cur.Load()
	if err := run.emit(bg, f, EventFlightHeld, nil); errors.Is(err, errSinkSaturated) || before != 0 {
		t.Fatalf("no recovery: %v", err)
	}
}

// FD-PR1-R3-04: every Resume branch reports its outcome from committed state.
func TestResumeOfStartedPromotionSettlesItsOutcome(t *testing.T) {
	t.Parallel()
	breach := func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	t.Run("complete rollback", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		r.met.gen = breach
		out, err := r.runner.Resume(bg, f.ID, "mchen", "go")
		if out != OutcomeRolledBack || !errors.Is(err, ErrRolledBack) {
			t.Fatalf("%s %v", out, err)
		}
		got := r.load(f.ID)
		if got.Stage != StageRolledBack || !got.RollbackVerified {
			t.Fatalf("%+v", got)
		}
	})
	pending := func(name string, setup func(*rig)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, f := partiallyPromoted(t)
			r.met.gen = breach
			setup(r)
			out, err := r.runner.Resume(bg, f.ID, "mchen", "go")
			if out != OutcomeRollbackPending || !errors.Is(err, ErrRollbackPending) || errors.Is(err, ErrRolledBack) {
				t.Fatalf("%s %v", out, err)
			}
			if got := r.load(f.ID); got.Stage != StageObserve || got.Rollback == nil || got.RollbackVerified {
				t.Fatalf("%+v", got)
			}
		})
	}
	pending("undo failure", func(r *rig) { r.exec.failRoll["p1"] = 1 })
	pending("read-back failure", func(r *rig) { r.exec.verifyErr["c1"] = errors.New("read failed") })
	t.Run("save failure", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		r.met.gen = breach
		fs := &failSaveStore{Store: r.store}
		run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: fs, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		fs.on.Store(true)
		out, err := run.Resume(bg, f.ID, "mchen", "go")
		if out != OutcomeRollbackPending || !errors.Is(err, ErrRollbackPending) || errors.Is(err, ErrRolledBack) {
			t.Fatalf("%s %v", out, err)
		}
	})
	t.Run("ordinary refusal is unchanged", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		r.met.gen = oldSamples(time.Hour)
		out, err := r.runner.Resume(bg, f.ID, "mchen", "go")
		if out != "" || !errors.Is(err, ErrNotEligible) {
			t.Fatalf("%q %v", out, err)
		}
		eq(t, r.stage(f.ID), StageObserve)
	})
}

// boundaryRunner builds a runner whose timeouts are the largest the validator
// accepts: AuditTimeout + MetricsTimeout + Interval just below the lease TTL.
func boundaryRunner(t *testing.T, r *rig) (run *Runner, wait time.Duration) {
	t.Helper()
	const interval, ttl, metrics = time.Minute, 3 * time.Minute, 59 * time.Second
	audit := ttl - interval - metrics - time.Millisecond
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met,
		Interval: interval, LeaseTTL: ttl, MetricsTimeout: metrics, AuditTimeout: audit})
	if err != nil {
		t.Fatal(err)
	}
	// Every audit delivery and every metrics read "waits" its full timeout.
	r.sink.fail = func(Event) error { r.clk.Advance(audit); return errors.New("sink stalled") }
	r.met.step = metrics
	return run, audit
}

// FD-PR1-R3-02: the validator rejects a budget that cannot fit one lease.
func TestTimeoutBudgetMustFitInsideTheLease(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	base := RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met, Interval: time.Minute, LeaseTTL: 3 * time.Minute}
	// The review's combination: 2m45s + 30s + 1m > 3m.
	bad := base
	bad.AuditTimeout, bad.MetricsTimeout = 2*time.Minute+45*time.Second, 30*time.Second
	if _, err := NewRunner(bad); err == nil {
		t.Fatal("the review's combination was accepted")
	}
	edge := base
	edge.MetricsTimeout = 59 * time.Second
	edge.AuditTimeout = 3*time.Minute - time.Minute - 59*time.Second - time.Millisecond
	if _, err := NewRunner(edge); err != nil {
		t.Fatalf("the largest fitting combination was refused: %v", err)
	}
	edge.AuditTimeout++ // one nanosecond too much
	edge.AuditTimeout += time.Millisecond
	if _, err := NewRunner(edge); err == nil {
		t.Fatal("a combination over the lease was accepted")
	}
}

// FD-PR1-R3-02: with the largest accepted timeouts every wait takes its full
// time, and no safety path loses its lease.
func TestMaximumTimeoutsNeverLoseTheLease(t *testing.T) {
	t.Parallel()
	breach := func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	notLost := func(t *testing.T, err error) {
		t.Helper()
		if errors.Is(err, ErrLeaseLost) {
			t.Fatalf("lease lost: %v", err)
		}
	}
	t.Run("watch", func(t *testing.T) {
		t.Parallel()
		r, f := startedRig(t, nil)
		run, _ := boundaryRunner(t, r)
		r.met.gen = breach
		out, err := run.Watch(bg, f.ID)
		notLost(t, err)
		if out != OutcomeRolledBack || !errors.Is(err, ErrSink) {
			t.Fatalf("%s %v", out, err)
		}
		if got := r.load(f.ID); got.Stage != StageRolledBack || !got.RollbackVerified {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("promotion in progress", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		run, _ := boundaryRunner(t, r)
		r.met.gen = breach
		out, err := run.Resume(bg, f.ID, "mchen", "go")
		notLost(t, err)
		if out != OutcomeRolledBack {
			t.Fatalf("%s %v", out, err)
		}
		if got := r.load(f.ID); got.Stage != StageRolledBack || r.exec.state["p1"] {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("promotion in progress with a failing metrics read", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		run, _ := boundaryRunner(t, r)
		r.met.gen = func(time.Time, int) ([]Sample, error) { return nil, errors.New("503") }
		_, err := run.Resume(bg, f.ID, "mchen", "go")
		notLost(t, err)
		// The marker the earlier attempt left is still there for a later rollback.
		if !contains(r.load(f.ID).Applied, "p1") {
			t.Fatal("rollback set lost p1")
		}
	})
	t.Run("pending rollback", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, nil)
		f := r.create(testSpec())
		r.exec.failApply["c2"] = errors.New("boom")
		r.exec.failRoll["c1"] = 1
		if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrRollbackPending) {
			t.Fatal(err)
		}
		run, _ := boundaryRunner(t, r)
		out, err := run.Resume(bg, f.ID, "sam", "retry")
		notLost(t, err)
		if out != OutcomeRolledBack {
			t.Fatalf("%s %v", out, err)
		}
	})
}

// The lease budget renews the lease before a wait it would not cover, caps a
// wait at what the lease still allows, and refuses a wait when nothing is left.
func TestLeaseBudgetRenewsCapsAndRefuses(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	sink := &stallSink{honoring: true}
	run := runnerWithSink(t, r, sink, 2*time.Second)
	lctx, release, err := run.claim(bg, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	b := budgetFrom(lctx)
	// Nearly spent: the next emit renews first.
	r.clk.Advance(DefaultLeaseTTL - run.cfg.Interval - 10*time.Millisecond)
	before := r.load(f.ID).LeaseExpires
	_ = run.emit(lctx, f, EventFlightHeld, nil)
	if !r.load(f.ID).LeaseExpires.After(before) || b.left() < DefaultLeaseTTL-time.Second {
		t.Fatalf("lease not renewed: %s", b.left())
	}
	// Capped: the wait follows the unspent lease, not the 2s timeout.
	b.set(r.clk.Now().Add(run.cfg.Interval + 40*time.Millisecond))
	start := time.Now()
	if err := run.cfg.Engine.deliver(lctx, eventFor(EventFlightHeld, f, r.clk.Now())); err == nil {
		t.Fatal("a stalled delivery succeeded")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the wait ignored the lease budget: %s", took)
	}
	// Nothing left: refused at once, without calling the sink.
	calls := sink.calls.Load()
	b.set(r.clk.Now().Add(run.cfg.Interval / 2))
	if err := run.cfg.Engine.deliver(lctx, eventFor(EventFlightHeld, f, r.clk.Now())); !errors.Is(err, errNoLeaseBudget) {
		t.Fatalf("got %v", err)
	}
	eq(t, sink.calls.Load(), calls)
	// The metrics read is capped the same way (a context without a token cannot renew).
	spent := &leaseBudget{clock: r.clk, margin: time.Hour}
	spent.set(r.clk.Now().Add(time.Minute))
	if _, err := run.readMetrics(context.WithValue(bg, budgetKey{}, spent), f.ID, nil); !errors.Is(err, errNoLeaseBudget) {
		t.Fatalf("got %v", err)
	}
}
