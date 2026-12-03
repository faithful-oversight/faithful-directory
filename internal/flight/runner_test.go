// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

var bg = context.Background()

func TestNewRunnerValidation(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	good := RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met}
	for name, mod := range map[string]func(*RunnerConfig){
		"engine": func(c *RunnerConfig) { c.Engine = nil }, "store": func(c *RunnerConfig) { c.Store = nil },
		"executor": func(c *RunnerConfig) { c.Executor = nil }, "metrics": func(c *RunnerConfig) { c.Metrics = nil },
		"interval": func(c *RunnerConfig) { c.Interval = -1 },
	} {
		c := good
		mod(&c)
		if _, err := NewRunner(c); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	run, err := NewRunner(good)
	if err != nil || run.cfg.Interval != DefaultInterval {
		t.Fatalf("default interval: %v", err)
	}
}

func TestHappyPathStaged(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "approved by CAB-114"); err != nil {
		t.Fatal(err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageObserve)
	eq(t, strings.Join(got.Applied, ","), "c1,c2")
	if r.exec.state["p1"] {
		t.Fatal("promotion steps ran during canary")
	}
	out, err := r.runner.Watch(bg, f.ID)
	if err != nil || out != OutcomeEligible {
		t.Fatalf("watch: %v %v", out, err)
	}
	if r.stage(f.ID) != StageObserve {
		t.Fatal("advancing must stay explicit")
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "window clean"); err != nil {
		t.Fatal(err)
	}
	got = r.load(f.ID)
	eq(t, got.Stage, StagePromoted)
	eq(t, strings.Join(got.Applied, ","), "c1,c2,p1,p2")
	seq := make([]string, 0, len(got.History))
	for _, h := range got.History {
		seq = append(seq, h.Event+":"+string(h.To))
	}
	eq(t, strings.Join(seq, " "), "approve:draft transition:canary transition:observe transition:promoted")
	if got.History[2].Actor != RunnerActor || got.History[1].Actor != "mchen" || got.History[3].Actor != "mchen" {
		t.Fatalf("actors: %+v", got.History)
	}
	if !got.AllGatesOK() {
		t.Fatal("gates not recorded as ok")
	}
	for _, ev := range r.sink.events {
		if ev.FlightID != f.ID || ev.CorrelationID != "FD-24088" || ev.IntentID != "INT-014" || ev.IntentVersion != 12 {
			t.Fatalf("event lacks identity: %+v", ev)
		}
	}
	for _, typ := range []EventType{EventFlightCreated, EventFlightApproved, EventStepApplied, EventStepVerified, EventGatesEvaluated, EventFlightTransition} {
		if r.sink.count(typ) == 0 {
			t.Fatalf("no %s event", typ)
		}
	}
	// A terminal flight cannot be resumed or started again.
	if _, err := r.runner.Resume(bg, f.ID, "x", "y"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("resume terminal: %v", err)
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "again"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("restart: %v", err)
	}
}

func TestStartNeedsApprovalAndPolicy(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f, _ := New(testSpec(), r.clk.Now())
	if err := r.runner.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	if err := r.runner.Create(bg, f); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate create: %v", err)
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("got %v", err)
	}
	if err := r.runner.Approve(bg, f.ID, "mchen", "self"); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("got %v", err)
	}
	if len(r.exec.callList()) != 0 {
		t.Fatal("side effects before approval")
	}
	r2 := newRig(t, policyFunc(func(q AuthzRequest) error {
		if q.Action == ActionTransition && q.Actor != "lead" {
			return errors.New("only the lead starts flights")
		}
		return nil
	}))
	g := r2.create(testSpec())
	if err := r2.runner.Start(bg, g.ID, "intern", "go"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v", err)
	}
	if len(r2.exec.callList()) != 0 || r2.stage(g.ID) != StageDraft {
		t.Fatal("denied start had effects")
	}
	if err := r2.runner.Start(bg, g.ID, "lead", "go"); err != nil {
		t.Fatal(err)
	}
}

func TestCreateValidation(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f, _ := New(testSpec(), t0)
	f.Stage = StageCanary
	if err := r.runner.Create(bg, f); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-draft: %v", err)
	}
	f.Stage = StageDraft
	f.Title = ""
	if err := r.runner.Create(bg, f); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid: %v", err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	g, _ := New(testSpec(), t0)
	if err := r.runner.Create(ctx, g); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled create: %v", err)
	}
}

func TestStartInvalidPlanFails(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	spec := testSpec()
	spec.RequiresApproval = false
	f, _ := New(spec, t0)
	if err := r.runner.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	// Corrupt the stored flight (as a bad migration might).
	stored := r.load(f.ID)
	stored.Plan[0].Target = ""
	if err := r.store.Save(bg, stored, Precondition{}); err != nil {
		t.Fatal(err)
	}
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageFailed)
	if got.History[0].Actor != RunnerActor || len(r.exec.callList()) != 0 {
		t.Fatal("failed flight executed something or lacks history")
	}
}

func TestCanaryExecutionErrorRollsBackInReverse(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	spec := testSpec()
	spec.Plan = append([]Step(nil), spec.Plan...)
	spec.Plan[2].Canary = true // c1, c2, p1 are canary steps
	f := r.create(spec)
	r.exec.failApply["p1"] = errors.New("LDAP busy")
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), "LDAP busy") {
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	if !got.RollbackVerified {
		t.Fatal("rollback not verified")
	}
	// Reverse order, including the step whose Apply failed (it may have half-applied).
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:p1,rollback:c2,rollback:c1")
	calls := r.exec.callList()
	lastRollback := -1
	for i, c := range calls {
		if strings.HasPrefix(c, "rollback:") {
			lastRollback = i
		}
	}
	verifyAfter := 0
	for _, c := range calls[lastRollback+1:] {
		if strings.HasPrefix(c, "verify:") {
			verifyAfter++
		}
	}
	eq(t, verifyAfter, 3) // read-back of every rolled back step
	for id, applied := range r.exec.state {
		if applied {
			t.Fatalf("%s left applied", id)
		}
	}
	last := got.History[len(got.History)-1]
	if last.To != StageRolledBack || last.Actor != RunnerActor || !strings.Contains(last.Reason, "p1") {
		t.Fatalf("history %+v", last)
	}
	for _, typ := range []EventType{EventStepFailed, EventRollbackStarted, EventStepRolledBack, EventRollbackVerified} {
		if r.sink.count(typ) == 0 {
			t.Fatalf("missing %s", typ)
		}
	}
}

func TestCanaryVerifyFailureRollsBack(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(*fakeExec){
		"verify mismatch": func(x *fakeExec) { x.verifyFalse["c1"] = true },
		"verify error":    func(x *fakeExec) { x.verifyErr["c1"] = errors.New("read failed") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			f := r.create(testSpec())
			setup(r.exec)
			err := r.runner.Start(bg, f.ID, "mchen", "go")
			// After the rollback the read-back must show the change gone; the verifyErr
			// case keeps erroring, which must keep the rollback pending (unknown is not a pass).
			if name == "verify mismatch" {
				if !errors.Is(err, ErrRolledBack) {
					t.Fatalf("got %v", err)
				}
				eq(t, r.stage(f.ID), StageRolledBack)
				return
			}
			// FD-PR1-R2-03: an incomplete rollback is never reported as done.
			if errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrRollbackPending) {
				t.Fatalf("got %v", err)
			}
			got := r.load(f.ID)
			eq(t, got.Stage, StageCanary)
			if got.Rollback == nil || !errors.Is(err, ErrRollbackUnverified) {
				t.Fatalf("rollback must stay pending: %v", err)
			}
			delete(r.exec.verifyErr, "c1")
			if out, err := r.runner.Resume(bg, f.ID, "mchen", "retry"); err != nil || out != OutcomeRolledBack {
				t.Fatalf("%v %v", out, err)
			}
			eq(t, r.stage(f.ID), StageRolledBack)
		})
	}
}

func TestBreachDuringWatchRollsBackAutomatically(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 4 {
			return []Sample{{Metric: "lockout", Value: 4.8, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
		}
		return healthy(now, calls)
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	out, err := r.runner.Watch(bg, f.ID)
	if err != nil || out != OutcomeRolledBack {
		t.Fatalf("watch: %v %v", out, err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	eq(t, r.met.calls, 4)
	last := got.History[len(got.History)-1]
	if last.Actor != RunnerActor || !strings.Contains(last.Reason, "Lockout rate") {
		t.Fatalf("reason: %+v", last)
	}
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:c2,rollback:c1")
	// The breaching gate is visible on the stored flight.
	if got.Gates[0].Status != GateBreach || got.Gates[0].Current != 4.8 {
		t.Fatalf("gates: %+v", got.Gates)
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "x"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("promote after rollback: %v", err)
	}
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeRolledBack {
		t.Fatalf("watch after rollback: %v %v", out, err)
	}
}

// watchHeldPastWindow runs Watch on a flight that holds, cancels it after n
// metrics calls and returns the stored flight. A held flight is watched past
// its window until released, so the only way out here is the cancellation.
func watchHeldPastWindow(t *testing.T, r *rig, id string, n int) *Flight {
	t.Helper()
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	inner := r.met.gen
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= n {
			cancel()
		}
		return inner(now, calls)
	}
	if _, err := r.runner.Watch(ctx, id); !errors.Is(err, context.Canceled) {
		t.Fatalf("a held watch must run until canceled, got %v", err)
	}
	r.met.gen = inner
	got := r.load(id)
	if !got.Held || !got.WatchComplete(r.clk.Now()) || got.Stage != StageObserve {
		t.Fatalf("expected a held flight past its window in observe: %+v", got)
	}
	return got
}

func TestStaleDataHoldsAndNeverPasses(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	// repl_lag never reports.
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		return []Sample{{Metric: "lockout", Value: 0.4, At: now}}, nil
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	got := watchHeldPastWindow(t, r, f.ID, 40)
	if !got.Held || got.HeldBy != RunnerActor || got.Stage != StageObserve {
		t.Fatalf("not held: %+v", got)
	}
	if got.Gates[1].Status != GateUnknown {
		t.Fatalf("gate: %+v", got.Gates[1])
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "x"); !errors.Is(err, ErrHeld) {
		t.Fatalf("promote while held: %v", err)
	}
	// A held flight can still be rolled back by an operator.
	if err := r.runner.Rollback(bg, f.ID, "sam", "no telemetry, back it out"); err != nil {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, r.sink.count(EventFlightHeld), 1)
}

func TestMetricsFailureHolds(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	r.met.gen = func(time.Time, int) ([]Sample, error) { return nil, errors.New("prometheus unreachable") }
	watchHeldPastWindow(t, r, f.ID, 40)
	if r.sink.count(EventMetricsFailed) == 0 {
		t.Fatal("metrics failure not reported")
	}
}

func TestWarnAtWindowEndHolds(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		return []Sample{{Metric: "lockout", Value: 1.8, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	watchHeldPastWindow(t, r, f.ID, 40)
	if !strings.Contains(r.load(f.ID).HeldReason, "warning") {
		t.Fatal("hold reason")
	}
}

func TestOperatorHoldThenReleaseThenEligible(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := r.runner.Hold(bg, f.ID, "sam", "maintenance window"); err != nil {
		t.Fatal(err)
	}
	watchHeldPastWindow(t, r, f.ID, 40)
	if err := r.runner.Release(bg, f.ID, "sam", "window over"); err != nil {
		t.Fatal(err)
	}
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("after release: %v %v", out, err)
	}
	if err := r.runner.Release(bg, f.ID, "sam", "again"); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("release of unheld: %v", err)
	}
}

func TestPromoteBeforeWindowIsRefused(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := r.runner.Promote(bg, f.ID, "mchen", "eager"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	if r.exec.state["p1"] {
		t.Fatal("promotion steps ran")
	}
	if err := r.runner.Promote(bg, "FLT-404", "mchen", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown flight: %v", err)
	}
	g := r.create(func() Spec { s := testSpec(); s.ID = "FLT-2"; return s }())
	if err := r.runner.Promote(bg, g.ID, "mchen", "x"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("promote draft: %v", err)
	}
}

func TestPromotionStepFailureRollsBackEverything(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
	r.exec.failApply["p2"] = errors.New("access denied")
	err := r.runner.Promote(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:p2,rollback:p1,rollback:c2,rollback:c1")
}

func TestCancelDuringCanaryIsResumable(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "c2" {
			cancel()
			return ctx.Err() // the call was interrupted before it took effect
		}
		return nil
	}
	err := r.runner.Start(ctx, f.ID, "mchen", "go")
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageCanary)
	eq(t, strings.Join(got.Applied, ","), "c1,c2") // c2 was in flight: recorded before the call
	eq(t, strings.Join(got.Verified, ","), "c1")
	if got.Rollback != nil || len(r.exec.only("rollback:")) != 0 {
		t.Fatal("cancellation must not roll back")
	}
	r.exec.onApply = nil
	out, err := r.runner.Resume(bg, f.ID, "mchen", "resume after restart")
	if err != nil || out != OutcomeEligible {
		t.Fatalf("resume: %v %v", out, err)
	}
	got = r.load(f.ID)
	eq(t, got.Stage, StageObserve)
	eq(t, strings.Join(got.Verified, ","), "c1,c2")
	// c1 was not applied twice; the interrupted c2 was retried.
	eq(t, len(r.exec.only("apply:c1")), 1)
	eq(t, len(r.exec.only("apply:c2")), 2)
	eq(t, r.sink.count(EventFlightResumed), 1)
}

func TestCanceledContextBeforeAnythingHappens(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := r.runner.Start(ctx, f.ID, "mchen", "go"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := r.runner.Resume(ctx, f.ID, "mchen", "x"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := r.runner.Promote(ctx, f.ID, "mchen", "x"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := r.runner.Watch(ctx, f.ID); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StageDraft)
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "x"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("resume of an unstarted flight: %v", err)
	}
}

func TestCancelDuringWatchResumesWithPersistedWindow(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	started := r.load(f.ID).WatchStart
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.met.hook = func(calls int) {
		if calls == 5 {
			cancel()
		}
	}
	out, err := r.runner.Watch(ctx, f.ID)
	if !errors.Is(err, context.Canceled) || out != "" {
		t.Fatalf("watch: %v %v", out, err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageObserve)
	if !got.WatchStart.Equal(started) {
		t.Fatal("watch start changed")
	}
	callsBefore := r.met.calls
	r.met.hook = nil
	out, err = r.runner.Resume(bg, f.ID, "mchen", "resume")
	if err != nil || out != OutcomeEligible {
		t.Fatalf("resume: %v %v", out, err)
	}
	// 15 minute window, 1 minute steps: the window started at call 1 time, so
	// the resumed watch needs only the remaining ~10 evaluations, not 15 more.
	if more := r.met.calls - callsBefore; more > 11 || more < 9 {
		t.Fatalf("resumed watch ran %d evaluations; the window should have carried over", more)
	}
}

func TestCancelDuringRollbackStillCompletes(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.exec.failApply["c2"] = errors.New("boom")
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.exec.onRollback = func(context.Context, Step) { cancel() }
	err := r.runner.Start(ctx, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:c2,rollback:c1")
}

func TestRollbackFailureStaysPendingAndResumes(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.exec.failApply["c2"] = errors.New("boom")
	r.exec.failRoll["c1"] = 1
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrRollbackPending) {
		t.Fatalf("a pending rollback must not claim completion: %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageCanary) // not rolled back until proven
	eq(t, strings.Join(got.Rollback.Done, ","), "c2")
	if err := r.runner.Hold(bg, f.ID, "sam", "x"); err != nil {
		t.Fatal(err)
	}
	out, err := r.runner.Resume(bg, f.ID, "sam", "retry rollback")
	if err != nil || out != OutcomeRolledBack {
		t.Fatalf("resume: %v %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, len(r.exec.only("rollback:c2")), 1) // finished steps are not repeated
	eq(t, len(r.exec.only("rollback:c1")), 2)
}

func TestRollbackReadBackStillAppliedIsRetried(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.exec.failApply["c2"] = errors.New("boom")
	r.exec.stuck["c1"] = true
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrRollbackUnverified) {
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageCanary)
	eq(t, strings.Join(got.Rollback.Done, ","), "c2") // c1 removed so it is retried
	if r.sink.count(EventRollbackUnverified) != 1 {
		t.Fatal("unverified rollback not reported")
	}
	r.exec.stuck["c1"] = false
	if err := r.runner.Rollback(bg, f.ID, "sam", "retry"); err != nil {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
}

func TestIrreversibleStepsAreSkippedOnRollback(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	spec := testSpec()
	spec.Plan = clonePlan(spec.Plan)
	spec.Plan[0].Irreversible, spec.Plan[0].InverseOp, spec.Plan[0].InverseParams = true, "", nil
	f := r.create(spec)
	r.exec.failApply["c2"] = errors.New("boom")
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:c2")
	eq(t, r.sink.count(EventStepIrreversible), 1)
}

func TestManualRollbackRules(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Rollback(bg, f.ID, "sam", "x"); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("rollback of draft: %v", err)
	}
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := r.runner.Rollback(bg, f.ID, "", "x"); !errors.Is(err, ErrActorRequired) {
		t.Fatalf("no actor: %v", err)
	}
	if err := r.runner.Rollback(bg, f.ID, "sam", "customer escalation"); err != nil {
		t.Fatal(err)
	}
	last := r.load(f.ID).History
	eq(t, last[len(last)-1].Actor, "sam")
	if err := r.runner.Rollback(bg, f.ID, "sam", "again"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("rollback of finished: %v", err)
	}
	if err := r.runner.Rollback(bg, "FLT-404", "sam", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	// Policy applies to manual rollback.
	r2 := newRig(t, policyFunc(func(q AuthzRequest) error {
		if q.To == StageRolledBack {
			return errors.New("nope")
		}
		return nil
	}))
	g := r2.create(testSpec())
	if err := r2.runner.Start(bg, g.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := r2.runner.Rollback(bg, g.ID, "sam", "x"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v", err)
	}
	if len(r2.exec.only("rollback:")) != 0 {
		t.Fatal("unauthorized rollback executed")
	}
	// ...but automatic rollback does not depend on the Policy.
	r2.exec.failApply["p1"] = errors.New("x")
	r2.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		return []Sample{{Metric: "lockout", Value: 9, At: now}, {Metric: "repl_lag", Value: 1, At: now}}, nil
	}
	if out, err := r2.runner.Watch(bg, g.ID); err != nil || out != OutcomeRolledBack {
		t.Fatalf("auto rollback under a denying policy: %v %v", out, err)
	}
}

func TestOneStepFlight(t *testing.T) {
	t.Parallel()
	spec := Spec{ID: "FLT-1828", Kind: KindDirectory, Title: "Add Marcus Lee to FIN-Budget-RO", IntentID: "INT-021", IntentVersion: 7,
		Plan: testPlan()[:1], CreatedBy: "mchen", OneStep: true, RequiresApproval: true}
	spec.Plan = clonePlan(spec.Plan)
	spec.Plan[0].Canary = false
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, nil)
		f := r.create(spec)
		if err := r.runner.Start(bg, f.ID, "mchen", "approved request"); err != nil {
			t.Fatal(err)
		}
		got := r.load(f.ID)
		eq(t, got.Stage, StagePromoted)
		if !got.ReadBackOK || len(got.History) != 2 {
			t.Fatalf("%+v", got)
		}
		eq(t, r.met.calls, 0) // no watch window
	})
	t.Run("read-back mismatch rolls back", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, nil)
		f := r.create(spec)
		r.exec.verifyFalse["c1"] = true
		err := r.runner.Start(bg, f.ID, "mchen", "go")
		if !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrVerifyFailed) {
			t.Fatalf("got %v", err)
		}
		eq(t, r.stage(f.ID), StageRolledBack)
		eq(t, strings.Join(r.exec.only("rollback:"), ","), "rollback:c1")
	})
	t.Run("approval enforced before any side effect", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, nil)
		f, _ := New(spec, t0)
		if err := r.runner.Create(bg, f); err != nil {
			t.Fatal(err)
		}
		if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrApprovalRequired) {
			t.Fatalf("got %v", err)
		}
		if len(r.exec.callList()) != 0 {
			t.Fatal("side effects without approval")
		}
	})
	t.Run("policy enforced before any side effect", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, policyFunc(func(AuthzRequest) error { return errors.New("no") }))
		f := r.create(func() Spec { s := spec; s.RequiresApproval = false; return s }())
		if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("got %v", err)
		}
		if len(r.exec.callList()) != 0 {
			t.Fatal("side effects without authorization")
		}
	})
	t.Run("resume after interruption", func(t *testing.T) {
		t.Parallel()
		r := newRig(t, nil)
		f := r.create(spec)
		ctx, cancel := context.WithCancel(bg)
		defer cancel()
		r.exec.onApply = func(ctx context.Context, _ Step) error { cancel(); return ctx.Err() }
		if err := r.runner.Start(ctx, f.ID, "mchen", "go"); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		eq(t, r.stage(f.ID), StageDraft)
		r.exec.onApply = nil
		out, err := r.runner.Resume(bg, f.ID, "mchen", "resume")
		if err != nil || out != OutcomePromoted {
			t.Fatalf("%v %v", out, err)
		}
		eq(t, r.stage(f.ID), StagePromoted)
	})
}

func TestResumeFinishesPromotionAfterCancel(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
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
		t.Fatalf("got %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StageObserve || !got.Promoting {
		t.Fatalf("not resumable: %s promoting=%v", got.Stage, got.Promoting)
	}
	r.exec.onApply = nil
	out, err := r.runner.Resume(bg, f.ID, "mchen", "finish")
	if err != nil || out != OutcomePromoted {
		t.Fatalf("resume: %v %v", out, err)
	}
	eq(t, r.stage(f.ID), StagePromoted)
	eq(t, len(r.exec.only("apply:p1")), 1)
	// A Held promotion in progress stops at the next step boundary.
	r2 := newRig(t, nil)
	g := r2.create(testSpec())
	if err := r2.runner.Start(bg, g.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.runner.Watch(bg, g.ID); err != nil {
		t.Fatal(err)
	}
	r2.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "p1" {
			return r2.runner.Hold(ctx, g.ID, "sam", "stop the line")
		}
		return nil
	}
	if err := r2.runner.Promote(bg, g.ID, "mchen", "go"); !errors.Is(err, ErrHeld) {
		t.Fatalf("got %v", err)
	}
	if r2.exec.state["p2"] {
		t.Fatal("held promotion kept going")
	}
	r2.exec.onApply = nil
	if err := r2.runner.Release(bg, g.ID, "sam", "ok"); err != nil {
		t.Fatal(err)
	}
	if out, err := r2.runner.Resume(bg, g.ID, "mchen", "go on"); err != nil || out != OutcomePromoted {
		t.Fatalf("%v %v", out, err)
	}
}

func TestSinkFailureFailsClosedButNotRollback(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.sink.fail = func(e Event) error {
		if e.Type == EventStepApplying {
			return errors.New("audit down")
		}
		return nil
	}
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrSink) || errors.Is(err, ErrRolledBack) {
		t.Fatalf("got %v", err)
	}
	if len(r.exec.only("apply:")) != 0 {
		t.Fatal("step ran although its audit record could not be written")
	}
	eq(t, r.stage(f.ID), StageCanary)
	// Rollback proceeds even with the sink down.
	r.sink.fail = func(Event) error { return errors.New("audit down") }
	err = r.runner.Rollback(bg, f.ID, "sam", "audit outage, undo")
	if !errors.Is(err, ErrSink) {
		t.Fatalf("expected the sink error to be reported: %v", err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
}

func TestSinkFailureOnLaterEventsStopsForwardProgress(t *testing.T) {
	t.Parallel()
	for _, typ := range []EventType{EventStepApplied, EventStepVerified, EventFlightResumed, EventGatesEvaluated, EventMetricsFailed} {
		t.Run(string(typ), func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			f := r.create(testSpec())
			if typ == EventMetricsFailed {
				r.met.gen = func(time.Time, int) ([]Sample, error) { return nil, errors.New("x") }
			}
			r.sink.fail = func(e Event) error {
				if e.Type == typ {
					return errors.New("audit down")
				}
				return nil
			}
			err := r.runner.Start(bg, f.ID, "mchen", "go")
			if typ == EventStepApplied || typ == EventStepVerified {
				if !errors.Is(err, ErrSink) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if typ == EventFlightResumed {
				if _, err := r.runner.Resume(bg, f.ID, "mchen", "x"); !errors.Is(err, ErrSink) {
					t.Fatalf("got %v", err)
				}
				return
			}
			// FD-PR1-01: an audit outage never ends a watch early; it is
			// reported when the watch ends. Metrics failures hold the flight
			// and the watch goes on, so cancel it after a few ticks.
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			inner := r.met.gen
			r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
				if typ == EventMetricsFailed && calls >= 12 {
					cancel()
				}
				return inner(now, calls)
			}
			out, err := r.runner.Watch(ctx, f.ID)
			if !errors.Is(err, ErrSink) {
				t.Fatalf("got %v %v", out, err)
			}
			if typ == EventGatesEvaluated && out != OutcomeEligible {
				t.Fatalf("a healthy flight should still reach eligible: %s", out)
			}
			if typ == EventMetricsFailed && !errors.Is(err, context.Canceled) {
				t.Fatalf("the held watch must have kept monitoring until canceled: %v", err)
			}
			if r.runner.AuditFailures() == 0 {
				t.Fatal("audit failures are not counted")
			}
		})
	}
}

func TestStoreConflictRetries(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	cs := &conflictStore{Store: r.store, failures: 2}
	run, _ := NewRunner(RunnerConfig{Engine: r.eng, Store: cs, Executor: r.exec, Metrics: r.met})
	if err := run.Hold(bg, f.ID, "sam", "x"); err != nil {
		t.Fatal(err)
	}
	cs.failures = 99
	if err := run.Release(bg, f.ID, "sam", "x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v", err)
	}
	cs.failures, cs.err = 0, errors.New("disk full")
	if err := run.Release(bg, f.ID, "sam", "x"); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("got %v", err)
	}
}

type conflictStore struct {
	Store
	failures int
	err      error
}

func (c *conflictStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if c.err != nil {
		return c.err
	}
	if c.failures > 0 {
		c.failures--
		return ErrConflict
	}
	return c.Store.Save(ctx, f, pre)
}

func TestMemoryStore(t *testing.T) {
	t.Parallel()
	s := NewMemoryStore()
	f, _ := New(testSpec(), t0)
	if _, err := s.Load(bg, f.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Save(bg, f, Precondition{}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Create(bg, f); err != nil || f.Rev != 1 {
		t.Fatalf("create: %v rev=%d", err, f.Rev)
	}
	if err := s.Create(bg, f); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	a, _ := s.Load(bg, f.ID)
	b, _ := s.Load(bg, f.ID)
	a.Title = "A"
	if err := s.Save(bg, a, Precondition{}); err != nil || a.Rev != 2 {
		t.Fatalf("save: %v", err)
	}
	b.Title = "B"
	if err := s.Save(bg, b, Precondition{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save: %v", err)
	}
	c, _ := s.Load(bg, f.ID)
	eq(t, c.Title, "A")
	c.Plan[0].Target = "tampered" // copies, not shared memory
	d, _ := s.Load(bg, f.ID)
	if d.Plan[0].Target == "tampered" {
		t.Fatal("store returns shared memory")
	}
	g, _ := New(func() Spec { sp := testSpec(); sp.ID = "FLT-1"; return sp }(), t0)
	_ = s.Create(bg, g)
	g.Stage = StageCanary
	_ = s.Save(bg, g, Precondition{})
	list, err := s.ListByStage(bg, StageDraft, StageCanary)
	if err != nil || len(list) != 2 || list[0].ID != "FLT-1" {
		t.Fatalf("list: %v %v", list, err)
	}
	if l, _ := s.ListByStage(bg, StagePromoted); len(l) != 0 {
		t.Fatal("stage filter")
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if err := s.Create(ctx, f); err == nil {
		t.Fatal("canceled create")
	}
	if _, err := s.Load(ctx, f.ID); err == nil {
		t.Fatal("canceled load")
	}
	if err := s.Save(ctx, f, Precondition{}); err == nil {
		t.Fatal("canceled save")
	}
	if _, err := s.ListByStage(ctx, StageDraft); err == nil {
		t.Fatal("canceled list")
	}
}

func TestResumeFromStoreWithFreshRunner(t *testing.T) {
	t.Parallel()
	// Simulates a process restart: a brand new runner, engine and executor
	// continue a flight that only exists in the store.
	r := newRig(t, nil)
	f := r.create(testSpec())
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "c2" {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	_ = r.runner.Start(ctx, f.ID, "mchen", "go")
	pending, err := r.store.ListByStage(bg, StageCanary, StageObserve)
	if err != nil || len(pending) != 1 {
		t.Fatalf("list: %v %v", pending, err)
	}
	r2 := newRigOver(t, nil, r.clk, r.store)
	out, err := r2.runner.Resume(bg, pending[0].ID, "mchen", "restart")
	if err != nil || out != OutcomeEligible {
		t.Fatalf("resume: %v %v", out, err)
	}
	if !reflect.DeepEqual(r2.exec.only("apply:"), []string{"apply:c2"}) {
		t.Fatalf("fresh executor should only redo c2: %v", r2.exec.callList())
	}
}

func TestRealClock(t *testing.T) {
	t.Parallel()
	var c Clock = RealClock{}
	if time.Since(c.Now()) > time.Minute || c.Now().Location() != time.UTC {
		t.Fatal("now")
	}
	tk := c.NewTicker(time.Millisecond)
	defer tk.Stop()
	select {
	case <-tk.C():
	case <-time.After(5 * time.Second):
		t.Fatal("ticker did not fire")
	}
}

func TestNopSink(t *testing.T) {
	t.Parallel()
	if err := (NopSink{}).Emit(bg, Event{}); err != nil {
		t.Fatal(err)
	}
}
