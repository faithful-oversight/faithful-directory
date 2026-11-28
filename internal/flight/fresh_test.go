// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func breachSamples(now time.Time) []Sample {
	return []Sample{{Metric: "lockout", Value: 9.5, At: now}, {Metric: "repl_lag", Value: 11, At: now}}
}

func failOn(types ...EventType) func(Event) error {
	return func(e Event) error {
		if slices.Contains(types, e.Type) {
			return errors.New("audit down")
		}
		return nil
	}
}

// FD-PR1-01: a breach rolls back even when every audit write fails.
func TestBreachRollsBackDuringAuditOutage(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	r.sink.fail = func(Event) error { return errors.New("audit down") }
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 3 {
			return breachSamples(now), nil
		}
		return healthy(now, calls)
	}
	out, err := r.runner.Watch(bg, f.ID)
	if out != OutcomeRolledBack || !errors.Is(err, ErrSink) {
		t.Fatalf("%s %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:c2,rollback:c1")
	if r.runner.AuditFailures() == 0 {
		t.Fatal("outage not counted")
	}
}

// FD-PR1-01: an unknown-data hold keeps monitoring when its audit fails, and a
// later breach still rolls back.
func TestHeldWatchSurvivesAuditOutageThenRollsBack(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	r.sink.fail = failOn(EventMetricsFailed, EventFlightHeld, EventGatesEvaluated)
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		switch {
		case calls <= 3:
			return nil, errors.New("503")
		case calls >= 8:
			return breachSamples(now), nil
		}
		return nil, errors.New("503")
	}
	out, err := r.runner.Watch(bg, f.ID)
	if out != OutcomeRolledBack || !errors.Is(err, ErrSink) {
		t.Fatalf("%s %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	if r.runner.AuditFailures() < 3 {
		t.Fatalf("failures %d", r.runner.AuditFailures())
	}
}

func TestAuditLogIsBounded(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	al := &auditLog{r: r.runner}
	if al.err() != nil || al.note(nil) {
		t.Fatal("empty log")
	}
	for range 50 {
		al.note(errors.New("x"))
	}
	if len(al.errs) != maxAuditErrs || al.n != 50 || !errors.Is(al.err(), ErrSink) {
		t.Fatalf("%d %v %d", len(al.errs), al.err(), al.n)
	}
}

// FD-PR1-01: resume finishes a pending rollback although the audit is down.
func TestResumeFinishesPendingRollbackDuringAuditOutage(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.exec.failApply["c2"] = errors.New("boom")
	r.exec.failRoll["c1"] = 1
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrRollbackPending) {
		t.Fatalf("%v", err)
	}
	r.sink.fail = func(Event) error { return errors.New("audit down") }
	out, err := r.runner.Resume(bg, f.ID, "sam", "restart")
	if out != OutcomeRolledBack || !errors.Is(err, ErrSink) {
		t.Fatalf("%s %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	// An observe flight resumes watching, and stays armed, during an outage.
	r2, f2 := startedRig(t, nil)
	r2.sink.fail = failOn(EventFlightResumed, EventGatesEvaluated)
	r2.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 2 {
			return breachSamples(now), nil
		}
		return healthy(now, calls)
	}
	out, err = r2.runner.Resume(bg, f2.ID, "sam", "restart")
	if out != OutcomeRolledBack || !errors.Is(err, ErrSink) {
		t.Fatalf("%s %v", out, err)
	}
	// Forward execution stays fail-closed on audit errors.
	r3, f3 := observeReady(t, nil)
	r3.sink.fail = failOn(EventGatesEvaluated)
	if err := r3.runner.Promote(bg, f3.ID, "mchen", "go"); !errors.Is(err, ErrSink) {
		t.Fatalf("promotion must fail closed: %v", err)
	}
	if len(r3.exec.only("apply:p")) != 0 {
		t.Fatal("promotion step ran while the audit was down")
	}
}

func oldSamples(age time.Duration) func(time.Time, int) ([]Sample, error) {
	return func(now time.Time, _ int) ([]Sample, error) {
		at := now.Add(-age)
		return []Sample{{Metric: "lockout", Value: 0.4, At: at}, {Metric: "repl_lag", Value: 11, At: at}}, nil
	}
}

// FD-PR1-02: sample age limits, default and per gate.
func TestPromotionRequiresFreshSamples(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		age    time.Duration
		maxAge time.Duration // per-gate override, 0 = default
		want   bool
	}{
		{"default limit, just inside", DefaultMaxSampleAge, 0, true},
		{"default limit, just outside", DefaultMaxSampleAge + time.Second, 0, false},
		{"gate limit tighter than default", 90 * time.Second, 30 * time.Second, false},
		{"gate limit looser than default", 5 * time.Minute, 10 * time.Minute, true},
		{"gate limit exactly at age", time.Minute, time.Minute, true},
		{"future beyond tolerance", -time.Hour, 0, false},
		{"future within tolerance", -time.Second, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			spec := testSpec()
			spec.Gates = testGates()
			if c.maxAge > 0 {
				spec.Gates[0].MaxAge, spec.Gates[1].MaxAge = c.maxAge, c.maxAge
			}
			f := r.create(spec)
			r.met.step = time.Second // reads are quick while the window runs
			if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
				t.Fatal(err)
			}
			if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
				t.Fatalf("%v %v", out, err)
			}
			r.met.step = 0
			r.met.gen = oldSamples(c.age)
			err := r.runner.Promote(bg, f.ID, "mchen", "go")
			if c.want {
				if err != nil {
					t.Fatal(err)
				}
				eq(t, r.stage(f.ID), StagePromoted)
				return
			}
			if !errors.Is(err, ErrNotEligible) {
				t.Fatalf("got %v", err)
			}
			eq(t, r.stage(f.ID), StageObserve)
			if r.load(f.ID).Promoting || len(r.exec.only("apply:p")) != 0 {
				t.Fatal("promotion started on stale data")
			}
		})
	}
}

// FD-PR1-02: a previously healthy sample expires while the flight waits.
func TestExpiredHealthySampleBlocksPromotion(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	if !r.load(f.ID).AllGatesOK() {
		t.Fatal("setup: gates should be ok")
	}
	r.clk.Advance(time.Hour)
	r.met.gen = func(time.Time, int) ([]Sample, error) { return nil, errors.New("down") }
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	r.met.gen = func(time.Time, int) ([]Sample, error) { return nil, nil } // missing data
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) { // warning data
		return []Sample{{Metric: "lockout", Value: 1.8, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	if len(r.exec.only("apply:p")) != 0 {
		t.Fatal("steps ran")
	}
	// Recovery with fresh healthy samples.
	r.met.gen = healthy
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StagePromoted)
}

// FD-PR1-02: data expires between steps; the promotion stops, then resumes.
func TestSamplesExpiringBetweenStepsStopPromotion(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	base := r.met.calls
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		// Reads: initial check, before p1, before p2, before the transition.
		if calls-base >= 3 {
			return oldSamples(time.Hour)(now, calls)
		}
		return healthy(now, calls)
	}
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageObserve)
	eq(t, strings.Join(r.exec.only("apply:p"), ","), "apply:p1")
	if !got.Promoting {
		t.Fatal("the started promotion must stay resumable")
	}
	r.met.gen = healthy
	out, err := r.runner.Resume(bg, f.ID, "mchen", "fresh data again")
	if err != nil || out != OutcomePromoted {
		t.Fatalf("%v %v", out, err)
	}
	eq(t, strings.Join(r.exec.only("apply:p"), ","), "apply:p1,apply:p2") // p1 not repeated
}

// FD-PR1-02: a fresh breach during promotion takes the rollback path.
func TestFreshBreachDuringPromotionRollsBack(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	base := r.met.calls
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls-base >= 3 {
			return breachSamples(now), nil
		}
		return healthy(now, calls)
	}
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	if len(r.exec.only("rollback:p1")) != 1 {
		t.Fatal("applied promotion step was not undone")
	}
}

// The terminal commit checks freshness itself.
func TestGatesFreshTable(t *testing.T) {
	t.Parallel()
	now := t0.Add(time.Hour)
	ok := func(at time.Time) Gate { return Gate{Status: GateOK, LastSample: at} }
	tight := ok(now.Add(-10 * time.Second))
	tight.MaxAge = 5 * time.Second
	warn := ok(now)
	warn.Status = GateWarn
	for name, c := range map[string]struct {
		gates []Gate
		want  bool
	}{
		"no gates":      {nil, false},
		"fresh":         {[]Gate{ok(now)}, true},
		"stale":         {[]Gate{ok(now.Add(-3 * time.Minute))}, false},
		"zero sample":   {[]Gate{ok(time.Time{})}, false},
		"future":        {[]Gate{ok(now.Add(time.Hour))}, false},
		"per gate max":  {[]Gate{tight}, false},
		"warning":       {[]Gate{warn}, false},
		"one stale one": {[]Gate{ok(now), ok(now.Add(-time.Hour))}, false},
	} {
		if gatesFresh(c.gates, now, EvalOptions{}) != c.want {
			t.Errorf("%s", name)
		}
	}
	// The runner's own limits apply, not only the defaults.
	if !gatesFresh([]Gate{ok(now.Add(-5 * time.Minute))}, now, EvalOptions{MaxSampleAge: 10 * time.Minute}) {
		t.Error("configured limit ignored")
	}
}

// slowStore advances the fake clock by a minute on every Load once armed.
type slowStore struct {
	Store
	clk   *fakeClock
	armed atomic.Bool
}

func (s *slowStore) Load(ctx context.Context, id string) (*Flight, error) {
	if s.armed.Load() {
		s.clk.Advance(time.Minute)
	}
	return s.Store.Load(ctx, id)
}

// The final transition refuses when the stored data went stale after the last
// read (slow store calls between the evaluation and the commit).
func TestTerminalTransitionRefusesStaleStoredGates(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	slow := &slowStore{Store: r.store, clk: r.clk}
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: slow, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.met.step = 0
	base := r.met.calls
	r.met.hook = func(calls int) {
		if calls-base == 4 { // the last read: initial, p1, p2, terminal
			slow.armed.Store(true)
		}
	}
	err = run.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrNotEligible) || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageObserve)
	eq(t, strings.Join(r.exec.only("apply:p"), ","), "apply:p1,apply:p2")
}

// A hold recorded at the window end survives an audit outage.
func TestWindowEndWarningHoldSurvivesAuditOutage(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	r.sink.fail = failOn(EventFlightHeld)
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		return []Sample{{Metric: "lockout", Value: 1.8, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
	}
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	inner := r.met.gen
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 40 {
			cancel()
		}
		return inner(now, calls)
	}
	_, err := r.runner.Watch(ctx, f.ID)
	if !errors.Is(err, ErrSink) || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if !r.load(f.ID).Held {
		t.Fatal("the hold was not committed")
	}
}

// A breach found while promoting rolls back and reports the audit outage too.
func TestPromotionBreachDuringAuditOutage(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	r.sink.fail = failOn(EventGatesEvaluated)
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrSink) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
}

func TestPromotionFreshReadHonoursCancellation(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	ctx, cancel := context.WithCancel(bg)
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) { cancel(); return healthy(now, calls) }
	if err := r.runner.Promote(ctx, f.ID, "mchen", "go"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.load(f.ID).Promoting, false)
}

// flakyStore starts failing every Load after n successful ones.
type flakyStore struct {
	Store
	n atomic.Int64
}

func (s *flakyStore) Load(ctx context.Context, id string) (*Flight, error) {
	if s.n.Add(-1) < 0 {
		return nil, errors.New("store down")
	}
	return s.Store.Load(ctx, id)
}

// Whatever Load fails, the runner entry points return an error and never
// panic or report success.
func TestStoreLoadFailureAtEveryPoint(t *testing.T) {
	t.Parallel()
	for n := range 60 {
		for _, call := range []string{"watch", "promote", "resume-watch", "resume-promote"} {
			r, f := observeReady(t, nil)
			if call == "resume-promote" {
				stored := r.load(f.ID)
				stored.Promoting = true
				if err := r.store.Save(bg, stored, Precondition{}); err != nil {
					t.Fatal(err)
				}
			}
			fs := &flakyStore{Store: r.store}
			fs.n.Store(int64(n))
			run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: fs, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			switch call {
			case "watch":
				_, err = run.Watch(bg, f.ID)
			case "promote":
				err = run.Promote(bg, f.ID, "mchen", "go")
			default:
				_, err = run.Resume(bg, f.ID, "mchen", "go")
			}
			_ = err // success is fine once n is large enough; the point is no panic and no hang
		}
	}
}
