// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stallSink blocks every delivery until its context ends (honoring=true) or
// until released (honoring=false: it ignores its context entirely).
type stallSink struct {
	honoring bool
	release  chan struct{}
	calls    atomic.Int64
}

func (s *stallSink) Emit(ctx context.Context, _ Event) error {
	s.calls.Add(1)
	if s.honoring {
		<-ctx.Done()
		return ctx.Err()
	}
	<-s.release
	return errors.New("late")
}

// runnerWithSink builds a second runner over r's store, executor and metrics
// whose events go to sink, with a short audit timeout.
func runnerWithSink(t *testing.T, r *rig, sink EventSink, timeout time.Duration) *Runner {
	t.Helper()
	eng, err := NewEngine(allowAll, r.clk, sink)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: r.store, Executor: r.exec, Metrics: r.met,
		Interval: time.Minute, AuditTimeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// partiallyPromoted returns a rig whose flight is in Observe with p1 applied,
// Promoting set, and the run interrupted.
func partiallyPromoted(t *testing.T) (*rig, *Flight) {
	t.Helper()
	r, f := observeReady(t, nil)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "p2" {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	if err := r.runner.Promote(ctx, f.ID, "mchen", "go"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.exec.onApply = nil
	got := r.load(f.ID)
	if !got.Promoting || !contains(got.Applied, "p1") {
		t.Fatalf("setup: %+v", got)
	}
	return r, f
}

// FD-PR1-R2-01: a partially promoted resume still finds a breach and rolls
// back when the audit is failing; forward execution is denied.
func TestPartiallyPromotedResumeDuringAuditOutage(t *testing.T) {
	t.Parallel()
	t.Run("breach rolls back", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		r.sink.fail = func(Event) error { return errors.New("audit down") }
		r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
		out, err := r.runner.Resume(bg, f.ID, "mchen", "restart")
		if out != OutcomeRolledBack || !errors.Is(err, ErrSink) || errors.Is(err, ErrRollbackPending) {
			t.Fatalf("%s %v", out, err)
		}
		got := r.load(f.ID)
		eq(t, got.Stage, StageRolledBack)
		eq(t, got.RollbackVerified, true)
		eq(t, len(r.exec.only("rollback:p1")), 1)
	})
	t.Run("healthy data does not go forward", func(t *testing.T) {
		t.Parallel()
		r, f := partiallyPromoted(t)
		applied := len(r.exec.only("apply:p")) // the interrupted attempt already tried p2 once
		r.sink.fail = func(Event) error { return errors.New("audit down") }
		out, err := r.runner.Resume(bg, f.ID, "mchen", "restart")
		if out != "" || !errors.Is(err, ErrSink) {
			t.Fatalf("%s %v", out, err)
		}
		eq(t, r.stage(f.ID), StageObserve)
		eq(t, len(r.exec.only("apply:p")), applied)
	})
}

// FD-PR1-R2-01: a sink that never answers cannot stop a rollback.
func TestStalledSinkDoesNotBlockSafetyWork(t *testing.T) {
	t.Parallel()
	for _, honoring := range []bool{true, false} {
		name := "ignores context"
		if honoring {
			name = "honors context"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, f := partiallyPromoted(t)
			sink := &stallSink{honoring: honoring, release: make(chan struct{})}
			run := runnerWithSink(t, r, sink, 20*time.Millisecond)
			r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
			type result struct {
				out Outcome
				err error
			}
			done := make(chan result, 1)
			go func() { o, e := run.Resume(bg, f.ID, "mchen", "restart"); done <- result{o, e} }()
			select {
			case res := <-done:
				if res.out != OutcomeRolledBack || !errors.Is(res.err, ErrSink) {
					t.Fatalf("%s %v", res.out, res.err)
				}
			case <-time.After(30 * time.Second):
				t.Fatal("a stalled sink blocked the rollback")
			}
			got := r.load(f.ID)
			eq(t, got.Stage, StageRolledBack)
			eq(t, got.RollbackVerified, true)
			if run.AuditFailures() == 0 {
				t.Fatal("stalled deliveries are not counted")
			}
			close(sink.release)
		})
	}
}

// A sink that ignores its context leaves a bounded number of goroutines; past
// the cap deliveries fail at once without calling the sink.
func TestStalledDeliveriesAreCapped(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &stallSink{release: make(chan struct{})}
	run := runnerWithSink(t, r, sink, time.Millisecond)
	f := r.create(testSpec())
	for range maxOutstandingDeliveries + 5 {
		_ = run.emit(bg, f, EventFlightHeld, nil)
	}
	if got := sink.calls.Load(); got != maxOutstandingDeliveries {
		t.Fatalf("%d sink calls for %d attempts", got, maxOutstandingDeliveries+5)
	}
	err := run.emit(bg, f, EventFlightHeld, nil)
	if !errors.Is(err, ErrSink) || !errors.Is(err, errSinkSaturated) {
		t.Fatalf("%v", err)
	}
	close(sink.release) // the abandoned deliveries drain
	for run.cfg.Engine.outstanding.Load() != 0 {
		time.Sleep(time.Millisecond)
	}
	if err := run.emit(bg, f, EventFlightHeld, nil); err == nil || errors.Is(err, errSinkSaturated) {
		t.Fatalf("after the drain a delivery should reach the sink: %v", err)
	}
}

func TestAuditTimeoutValidation(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	cfg := RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met, Interval: time.Minute}
	for _, d := range []time.Duration{-1, DefaultLeaseTTL, 2 * DefaultLeaseTTL} {
		c := cfg
		c.AuditTimeout = d
		if _, err := NewRunner(c); err == nil {
			t.Fatalf("audit timeout %s accepted", d)
		}
	}
	if r.runner.cfg.AuditTimeout != 30*time.Second {
		t.Fatalf("default %s", r.runner.cfg.AuditTimeout)
	}
}

// FD-PR1-R2-02: a slow metrics read carries a fresh sample past its limit.
func TestSlowMetricsReadBlocksPromotion(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	r.met.step = 3 * time.Minute // sampled at T, returned at T+3m, limit 2m
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	if len(r.exec.only("apply:p")) != 0 || r.load(f.ID).Promoting {
		t.Fatal("promotion went ahead on an aged sample")
	}
}

// FD-PR1-R2-02: a slow audit write between the check and Apply.
func TestSlowAuditBeforeApplyBlocksTheStep(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	r.met.step = 0
	r.sink.fail = func(e Event) error {
		if e.Type == EventStepApplying {
			r.clk.Advance(3 * time.Minute) // the audit call is slow
		}
		return nil
	}
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrNotEligible) || !strings.Contains(err.Error(), "went stale") {
		t.Fatalf("got %v", err)
	}
	if len(r.exec.only("apply:p")) != 0 {
		t.Fatal("Apply ran with a stale sample")
	}
	// The marker is kept: the rollback set only grows. p1 never ran, and
	// undo of a step that never ran is a no-op.
	if got := r.load(f.ID); !contains(got.Applied, "p1") {
		t.Fatalf("the rollback set lost a marker: %v", got.Applied)
	}
	// Once the audit is quick again and the data is fresh, the promotion finishes.
	r.sink.fail = nil
	r.met.step = time.Minute
	if out, err := r.runner.Resume(bg, f.ID, "mchen", "retry"); err != nil || out != OutcomePromoted {
		t.Fatalf("%v %v", out, err)
	}
}

// failSaveStore refuses to save a flight that has reached RolledBack.
type failSaveStore struct {
	Store
	on atomic.Bool
}

func (s *failSaveStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if s.on.Load() && f.Stage == StageRolledBack {
		return errors.New("disk full")
	}
	return s.Store.Save(ctx, f, pre)
}

// FD-PR1-R2-03: only committed, verified state is reported as rolled back.
func TestFailedRollbackIsNotReportedComplete(t *testing.T) {
	t.Parallel()
	breach := func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 3 {
			return breachSamples(now), nil
		}
		return healthy(now, calls)
	}
	check := func(t *testing.T, r *rig, id string, out Outcome, err error) {
		t.Helper()
		if out != OutcomeRollbackPending || !errors.Is(err, ErrRollbackPending) || errors.Is(err, ErrRolledBack) {
			t.Fatalf("%s %v", out, err)
		}
		got := r.load(id)
		if got.Stage != StageObserve || got.Rollback == nil || got.RollbackVerified {
			t.Fatalf("flight should stay pending in observe: %+v", got)
		}
	}
	t.Run("failed undo", func(t *testing.T) {
		t.Parallel()
		r, f := startedRig(t, nil)
		r.met.gen = breach
		r.exec.failRoll["c2"] = 1
		out, err := r.runner.Watch(bg, f.ID)
		check(t, r, f.ID, out, err)
		out, err = r.runner.Resume(bg, f.ID, "sam", "retry")
		if out != OutcomeRolledBack || err != nil {
			t.Fatalf("%s %v", out, err)
		}
	})
	t.Run("failed read-back", func(t *testing.T) {
		t.Parallel()
		r, f := startedRig(t, nil)
		r.met.gen = breach
		r.exec.verifyErr["c1"] = errors.New("read failed")
		out, err := r.runner.Watch(bg, f.ID)
		check(t, r, f.ID, out, err)
		if !errors.Is(err, ErrRollbackUnverified) {
			t.Fatal(err)
		}
		// A pending-rollback resume that fails again is still pending.
		out, err = r.runner.Resume(bg, f.ID, "sam", "retry")
		check(t, r, f.ID, out, err)
		delete(r.exec.verifyErr, "c1")
		if out, err = r.runner.Resume(bg, f.ID, "sam", "again"); out != OutcomeRolledBack || err != nil {
			t.Fatalf("%s %v", out, err)
		}
	})
	t.Run("failed save", func(t *testing.T) {
		t.Parallel()
		r, f := startedRig(t, nil)
		fs := &failSaveStore{Store: r.store}
		run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: fs, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		r.met.gen = breach
		fs.on.Store(true)
		out, err := run.Watch(bg, f.ID)
		check(t, r, f.ID, out, err)
		fs.on.Store(false)
		if out, err = run.Resume(bg, f.ID, "sam", "retry"); out != OutcomeRolledBack || err != nil {
			t.Fatalf("%s %v", out, err)
		}
	})
	t.Run("promotion breach with failed undo", func(t *testing.T) {
		t.Parallel()
		r, f := observeReady(t, nil)
		base := r.met.calls
		r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
			if calls-base >= 3 {
				return breachSamples(now), nil
			}
			return healthy(now, calls)
		}
		r.exec.failRoll["p1"] = 1
		err := r.runner.Promote(bg, f.ID, "mchen", "go")
		if errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrRollbackPending) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("committed with only an audit failure", func(t *testing.T) {
		t.Parallel()
		r, f := startedRig(t, nil)
		r.met.gen = breach
		r.sink.fail = func(Event) error { return errors.New("audit down") }
		out, err := r.runner.Watch(bg, f.ID)
		if out != OutcomeRolledBack || !errors.Is(err, ErrSink) || errors.Is(err, ErrRollbackPending) {
			t.Fatalf("%s %v", out, err)
		}
		eq(t, r.load(f.ID).RollbackVerified, true)
	})
}

// A load failure while settling is reported as pending, not as success.
func TestSettleWithUnreadableStateIsPending(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	fs := &flakyStore{Store: r.store}
	run, _ := NewRunner(RunnerConfig{Engine: r.eng, Store: fs, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	out, err := run.settle(bg, f.ID, nil) // flakyStore with n == 0 fails every Load
	if out != OutcomeRollbackPending || !errors.Is(err, ErrRollbackPending) {
		t.Fatalf("%s %v", out, err)
	}
	// With no rollback started there is no outcome and the error stands.
	out, err = r.runner.settle(bg, f.ID, errors.New("lease lost"))
	if out != "" || err == nil || errors.Is(err, ErrRollbackPending) {
		t.Fatalf("%s %v", out, err)
	}
}

// FD-PR1-R2-04: a denied promotion touches nothing.
func TestDeniedPromotionLeavesStateUntouched(t *testing.T) {
	t.Parallel()
	pol := policyFunc(func(q AuthzRequest) error {
		if q.To == StagePromoted && q.Actor == "mallory" {
			return errors.New("not a promoter")
		}
		return nil
	})
	r, f := observeReady(t, pol)
	// Data that would trigger an automatic rollback if it were read.
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	before := r.load(f.ID)
	reads := r.met.calls
	err := r.runner.Promote(bg, f.ID, "mallory", "let me in")
	if !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v", err)
	}
	if r.met.calls != reads {
		t.Fatal("the metrics source was read for an unauthorized request")
	}
	after := r.load(f.ID)
	if after.Rollback != nil || after.Promoting || after.Stage != StageObserve ||
		len(after.Applied) != len(before.Applied) || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("state changed: %+v", after)
	}
	for i := range before.Gates {
		if before.Gates[i] != after.Gates[i] && (before.Gates[i].WarnLimit == nil) {
			t.Fatalf("gate %d changed", i)
		}
		if before.Gates[i].Status != after.Gates[i].Status || before.Gates[i].LastSample != after.Gates[i].LastSample {
			t.Fatalf("gate %d changed", i)
		}
	}
	if len(r.exec.only("apply:p")) != 0 || len(r.exec.only("rollback:")) != 0 {
		t.Fatal("executor touched")
	}
	// A reserved actor and a missing reason are refused the same way.
	for _, who := range []string{RunnerActor, ""} {
		if err := r.runner.Promote(bg, f.ID, who, "x"); err == nil {
			t.Fatalf("actor %q accepted", who)
		}
	}
	if r.met.calls != reads {
		t.Fatal("metrics read for an invalid actor")
	}
}
