// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// observeReady returns a rig with a flight in Observe whose window completed.
func observeReady(t *testing.T, pol Policy) (*rig, *Flight) {
	t.Helper()
	r := newRig(t, pol)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
	return r, f
}

// Finding 3: Resume must re-authorize the resuming actor and reject the
// reserved runner actor.
func TestResumeCannotFinishPromotionWithoutAuthorization(t *testing.T) {
	t.Parallel()
	pol := policyFunc(func(q AuthzRequest) error {
		if q.To == StagePromoted && q.Actor != "ops-lead" {
			return errors.New("only ops-lead promotes")
		}
		return nil
	})
	r, f := observeReady(t, pol)
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "p2" {
			cancel()
			return ctx.Err()
		}
		return nil
	}
	if err := r.runner.Promote(ctx, f.ID, "ops-lead", "go"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	r.exec.onApply = nil
	applied := len(r.exec.only("apply:"))
	for _, who := range []string{"mallory", RunnerActor, "SYSTEM:Flight-Runner"} {
		_, err := r.runner.Resume(bg, f.ID, who, "finish it")
		if !errors.Is(err, ErrNotAuthorized) && !errors.Is(err, ErrReservedActor) {
			t.Fatalf("%s: got %v", who, err)
		}
	}
	if r.stage(f.ID) != StageObserve || len(r.exec.only("apply:")) != applied {
		t.Fatal("an unauthorized actor changed the flight")
	}
	if _, err := r.runner.Resume(bg, f.ID, RunnerActor, "x"); !errors.Is(err, ErrReservedActor) {
		t.Fatalf("reserved actor: %v", err)
	}
	if out, err := r.runner.Resume(bg, f.ID, "ops-lead", "finish"); err != nil || out != OutcomePromoted {
		t.Fatalf("%v %v", out, err)
	}
	last := r.load(f.ID).History
	eq(t, last[len(last)-1].Actor, "ops-lead")
}

func TestPromoteAndRollbackRejectReservedActor(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	if err := r.runner.Promote(bg, f.ID, RunnerActor, "x"); !errors.Is(err, ErrReservedActor) {
		t.Fatalf("promote: %v", err)
	}
	if err := r.runner.Rollback(bg, f.ID, RunnerActor, "x"); !errors.Is(err, ErrReservedActor) {
		t.Fatalf("rollback: %v", err)
	}
	if r.stage(f.ID) != StageObserve || r.load(f.ID).LeaseToken != "" {
		t.Fatal("state changed or lease leaked")
	}
}

// Finding 6: concurrent runs must not apply a step twice.
func TestConcurrentPromoteAppliesEachStepOnce(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.exec.onApply = func(_ context.Context, s Step) error {
		if s.ID == "p1" {
			once.Do(func() { close(entered) })
			<-proceed
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- r.runner.Promote(bg, f.ID, "mchen", "go") }()
	<-entered
	if err := r.runner.Promote(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrLeased) {
		t.Fatalf("second Promote: %v", err)
	}
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrLeased) {
		t.Fatalf("Resume: %v", err)
	}
	if _, err := r.runner.Watch(bg, f.ID); !errors.Is(err, ErrLeased) {
		t.Fatalf("Watch: %v", err)
	}
	// FD-PR1-G2-01: an operator's rollback while the promotion holds the
	// lease is not dropped when its wait ends. It stays recorded, and the
	// promotion carries it out at its next step boundary instead of
	// promoting.
	if err := r.runner.Rollback(bg, f.ID, "sam", "x"); !errors.Is(err, ErrLeased) || !strings.Contains(err.Error(), "recorded") {
		t.Fatalf("Rollback: %v", err)
	}
	eq(t, r.load(f.ID).PreemptBy, "sam")
	close(proceed)
	if err := <-done; !errors.Is(err, ErrRolledBack) || !errors.Is(err, ErrRollbackRequested) {
		t.Fatalf("promote carried out the request: %v", err)
	}
	eq(t, len(r.exec.only("apply:p1")), 1)
	eq(t, len(r.exec.only("apply:p2")), 0)
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	eq(t, got.Rollback.Actor, "sam")
	eq(t, got.PreemptBy, "")
	if got.LeaseToken != "" {
		t.Fatal("lease not released")
	}
	// The operator's repeated call finds its request carried out.
	if err := r.runner.Rollback(bg, f.ID, "sam", "x"); err != nil {
		t.Fatalf("repeated request: %v", err)
	}
}

func TestManyConcurrentPromotesRace(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_ = r.runner.Promote(bg, f.ID, "mchen", "go")
			} else {
				_, _ = r.runner.Resume(bg, f.ID, "mchen", "go")
			}
		}(i)
	}
	wg.Wait()
	// A Resume that wins the lease only watches, so the flight may still be in
	// Observe here; the invariant under test is that no step ran twice.
	if r.stage(f.ID) == StageObserve {
		if err := r.runner.Promote(bg, f.ID, "mchen", "go"); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"p1", "p2"} {
		if n := len(r.exec.only("apply:" + id)); n > 1 {
			t.Fatalf("%s applied %d times", id, n)
		}
	}
	eq(t, r.stage(f.ID), StagePromoted)
}

func TestConcurrentStartAppliesCanaryOnce(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	entered, proceed := make(chan struct{}), make(chan struct{})
	r.exec.onApply = func(_ context.Context, s Step) error {
		if s.ID == "c1" {
			close(entered)
			<-proceed
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- r.runner.Start(bg, f.ID, "mchen", "go") }()
	<-entered
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrLeased) {
		t.Fatalf("got %v", err)
	}
	close(proceed)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	eq(t, len(r.exec.only("apply:c1")), 1)
}

func TestLeaseExpiryTakeoverAndLoss(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	entered, proceed := make(chan struct{}), make(chan struct{})
	r.exec.mu.Lock()
	first := true
	r.exec.onApply = func(_ context.Context, s Step) error {
		if s.ID == "p1" && first {
			first = false
			close(entered)
			<-proceed
		}
		return nil
	}
	r.exec.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- r.runner.Promote(bg, f.ID, "mchen", "go") }()
	<-entered
	r.clk.Advance(DefaultLeaseTTL + time.Second) // the first run is presumed dead
	if out, err := r.runner.Resume(bg, f.ID, "mchen", "takeover"); err != nil || out != OutcomePromoted {
		t.Fatalf("takeover: %v %v", out, err)
	}
	close(proceed)
	if err := <-done; !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("the stale run must stop: %v", err)
	}
	eq(t, r.stage(f.ID), StagePromoted)
	eq(t, len(r.exec.only("apply:p2")), 1)
}

func TestLeaseConfigDefaults(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	if r.runner.cfg.LeaseTTL != DefaultLeaseTTL || r.runner.cfg.Owner != "runner" {
		t.Fatalf("%+v", r.runner.cfg)
	}
	if _, _, err := r.runner.claim(bg, "FLT-404"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// Actor IDs: immutable, exact ASCII IDs; case variants count as the same
// person for separation of duties.
func TestActorIDRules(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"mchen": true, "MChen": true, "m.chen@example.org": true, "svc:flight-runner": true,
		"": false, " mchen": false, "mchen ": false, "m chen": false, "mchen\n": false,
		"m chen": false, "mchеn": false /* cyrillic e */, "-lead": false,
	} {
		if ValidActor(s) != want {
			t.Fatalf("ValidActor(%q) != %v", s, want)
		}
	}
	ctx := context.Background()
	e, _ := newEngine(t, allowAll, &recSink{})
	for _, who := range []string{"MChen", "MCHEN", "mChen"} {
		f, _ := New(testSpec(), t0) // created by mchen
		if err := e.Approve(ctx, f, who, "own work"); !errors.Is(err, ErrSelfApproval) {
			t.Fatalf("%s: self approval via case variant: %v", who, err)
		}
	}
	for _, who := range []string{" sam", "sam ", "s am", "sam\u200b"} {
		f, _ := New(testSpec(), t0)
		if err := e.Approve(ctx, f, who, "ok"); !errors.Is(err, ErrActorRequired) {
			t.Fatalf("%q: %v", who, err)
		}
	}
	f := readyFlight(t, StageDraft, false)
	f.ApprovedBy = "MCHEN" // a stored approval that differs only by case
	if err := CheckTransition(f, StageCanary, t0); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("got %v", err)
	}
	g := readyFlight(t, StageDraft, false)
	if err := e.Transition(ctx, g, StageCanary, "System:Flight-Runner", "x"); !errors.Is(err, ErrReservedActor) {
		t.Fatalf("reserved by case: %v", err)
	}
	spec := testSpec()
	spec.CreatedBy = "m chen"
	if _, err := New(spec, t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("creator with whitespace: %v", err)
	}
}

// ---- round 2 ----

// N2: a run that lost its lease must never roll back a flight another run owns.
func TestStaleRunnerCannotRollBackPromotedFlight(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	calls := 0
	r.exec.onApply = func(_ context.Context, s Step) error {
		if s.ID != "p2" {
			return nil
		}
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			close(entered)
			<-proceed
			return errors.New("directory timeout") // the stale run's Apply finally fails
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- r.runner.Promote(bg, f.ID, "mchen", "go") }()
	<-entered
	r.clk.Advance(DefaultLeaseTTL + time.Second)
	if out, err := r.runner.Resume(bg, f.ID, "mchen", "takeover"); err != nil || out != OutcomePromoted {
		t.Fatalf("takeover: %v %v", out, err)
	}
	close(proceed)
	if err := <-done; !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale run: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StagePromoted || got.Rollback != nil || len(r.exec.only("rollback:")) != 0 {
		t.Fatalf("stale run rolled back a promoted flight: %s rollback=%v calls=%v", got.Stage, got.Rollback, r.exec.callList())
	}
}

func TestStaleRunnerStopsMidRollbackBeforeEachUndo(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	r.exec.failApply["c2"] = errors.New("boom")
	r.exec.onRollback = func(context.Context, Step) { r.clk.Advance(DefaultLeaseTTL + time.Second) } // lease expires during the first undo
	err := r.runner.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("got %v", err)
	}
	eq(t, len(r.exec.only("rollback:")), 1) // c1's undo never ran
	eq(t, r.stage(f.ID), StageCanary)
}

// N3: Hold stops a running Watch and frees the lease; Rollback preempts.
func gatedWatch(t *testing.T, r *rig, id string, at int) (hit, cont chan struct{}, out chan Outcome) {
	t.Helper()
	hit, cont, out = make(chan struct{}), make(chan struct{}), make(chan Outcome, 1)
	r.met.hook = func(calls int) {
		if calls == at {
			close(hit)
			<-cont
		}
	}
	go func() {
		o, err := r.runner.Watch(bg, id)
		if err != nil {
			t.Error(err)
		}
		out <- o
	}()
	return hit, cont, out
}

func startedRig(t *testing.T, pol Policy) (*rig, *Flight) {
	t.Helper()
	r := newRig(t, pol)
	f := r.create(testSpec())
	if err := r.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	return r, f
}

// R3-2: a hold pauses forward progress but never disarms automatic rollback.
func TestHeldWatchKeepsEvaluatingAndRollsBackOnBreach(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 6 {
			return []Sample{{Metric: "lockout", Value: 9.5, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
		}
		return healthy(now, calls)
	}
	hit, cont, out := gatedWatch(t, r, f.ID, 3)
	<-hit
	if err := r.runner.Hold(bg, f.ID, "sam", "something odd"); err != nil {
		t.Fatal(err)
	}
	close(cont)
	if o := <-out; o != OutcomeRolledBack {
		t.Fatalf("a breach while held must roll back, got %s", o)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	eq(t, got.LeaseToken, "")
}

func TestMetricsBlipThenBreachStillRollsBack(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		switch {
		case calls == 2:
			return nil, errors.New("HTTP 503")
		case calls >= 3:
			return []Sample{{Metric: "lockout", Value: 9.5, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
		}
		return healthy(now, calls)
	}
	out, err := r.runner.Watch(bg, f.ID)
	if err != nil || out != OutcomeRolledBack {
		t.Fatalf("%v %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	if r.sink.count(EventFlightHeld) != 1 {
		t.Fatal("the blip should have held the flight first")
	}
}

func TestOperatorHoldThenBreachStillRollsBack(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	if err := r.runner.Hold(bg, f.ID, "sam", "maintenance"); err != nil {
		t.Fatal(err)
	}
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls >= 4 {
			return []Sample{{Metric: "lockout", Value: 9.5, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
		}
		return healthy(now, calls)
	}
	// Resume of a held flight resumes watching.
	out, err := r.runner.Resume(bg, f.ID, "sam", "resume")
	if err != nil || out != OutcomeRolledBack {
		t.Fatalf("%v %v", out, err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	if r.met.calls < 4 {
		t.Fatalf("held flight was not evaluated: %d calls", r.met.calls)
	}
}

// hangSource blocks every read until released, ignoring its context.
type hangSource struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (h *hangSource) Samples(context.Context, []string) ([]Sample, error) {
	h.once.Do(func() { close(h.entered) })
	<-h.release
	return nil, errors.New("late")
}

func TestHungMetricsSourceDoesNotBlockOperatorRollback(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	h := &hangSource{entered: make(chan struct{}), release: make(chan struct{})}
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: h,
		Interval: time.Minute, MetricsTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan Outcome, 1)
	go func() {
		o, err := run.Watch(bg, f.ID)
		if err != nil {
			t.Error(err)
		}
		out <- o
	}()
	<-h.entered
	done := make(chan error, 1)
	go func() { done <- run.Rollback(bg, f.ID, "sam", "emergency") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("rollback: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("operator rollback blocked behind a hung metrics source")
	}
	eq(t, r.stage(f.ID), StageRolledBack)
	if o := <-out; o != OutcomeRolledBack && o != OutcomeEligible {
		t.Fatalf("watch outcome %s", o)
	}
	close(h.release)
}

func TestMetricsTimeoutValidation(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	cfg := RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met, Interval: time.Minute}
	for _, to := range []time.Duration{-1, time.Minute, 2 * time.Minute} {
		c := cfg
		c.MetricsTimeout = to
		if _, err := NewRunner(c); err == nil {
			t.Fatalf("timeout %s accepted", to)
		}
	}
	if r.runner.cfg.MetricsTimeout != 30*time.Second {
		t.Fatalf("default %s", r.runner.cfg.MetricsTimeout)
	}
}

// A metrics read that is still outstanding is not repeated; once its late
// answer arrives the next read starts afresh. Driven by synchronization only,
// with no timing: the first read ends because its caller cancels.
func TestOutstandingMetricsReadIsNotRepeated(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	h := &hangSource{entered: make(chan struct{}), release: make(chan struct{})}
	var reads atomic.Int64
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec,
		Metrics: &countingSource{inner: h, n: &reads}, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	first := make(chan error, 1)
	go func() { _, err := run.readMetrics(ctx, "FLT-1", nil); first <- err }()
	<-h.entered
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("first read: %v", err)
	}
	if _, err := run.readMetrics(bg, "FLT-1", nil); err == nil || !strings.Contains(err.Error(), "outstanding") {
		t.Fatalf("second read must not start: %v", err)
	}
	eq(t, reads.Load(), int64(1))
	close(h.release)
	// The late answer lands on its own; yield until the guard lets a read start.
	for {
		_, err := run.readMetrics(bg, "FLT-1", nil)
		if err == nil || !strings.Contains(err.Error(), "outstanding") {
			if err == nil || err.Error() != "late" {
				t.Fatalf("a fresh read should return the source's own error: %v", err)
			}
			break
		}
		runtime.Gosched()
	}
	eq(t, reads.Load(), int64(2))
}

func TestHoldThenRollbackSucceedsWhileWatching(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	hit, cont, out := gatedWatch(t, r, f.ID, 3)
	<-hit
	if err := r.runner.Hold(bg, f.ID, "sam", "stop"); err != nil {
		t.Fatal(err)
	}
	rb := make(chan error, 1)
	go func() { rb <- r.runner.Rollback(bg, f.ID, "sam", "emergency") }()
	time.Sleep(10 * time.Millisecond) // let the rollback start waiting for the lease
	close(cont)
	if err := <-rb; err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if o := <-out; o != OutcomeRolledBack {
		t.Fatalf("watch outcome %s: the watcher carries the request out", o)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	eq(t, got.PreemptBy, "")
	eq(t, got.History[len(got.History)-1].Actor, "sam")
}

func TestRollbackPreemptsWatchWithoutHold(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	hit, cont, out := gatedWatch(t, r, f.ID, 3)
	<-hit
	rb := make(chan error, 1)
	go func() { rb <- r.runner.Rollback(bg, f.ID, "sam", "emergency") }()
	for r.load(f.ID).PreemptBy == "" { // the request is recorded through the store
		time.Sleep(time.Millisecond)
	}
	close(cont)
	if err := <-rb; err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if o := <-out; o != OutcomeRolledBack {
		t.Fatalf("watch outcome %s: the watcher carries the request out", o)
	}
	got := r.load(f.ID)
	eq(t, got.Stage, StageRolledBack)
	eq(t, got.Rollback.Actor, "sam")
	eq(t, got.PreemptBy, "")
}

func TestPreemptRequiresAuthorization(t *testing.T) {
	t.Parallel()
	pol := policyFunc(func(q AuthzRequest) error {
		if q.To == StageRolledBack && q.Actor == "mallory" {
			return errors.New("no")
		}
		return nil
	})
	r, f := startedRig(t, pol)
	hit, cont, out := gatedWatch(t, r, f.ID, 3)
	<-hit
	if err := r.runner.Rollback(bg, f.ID, "mallory", "dos"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("got %v", err)
	}
	if r.load(f.ID).PreemptBy != "" {
		t.Fatal("an unauthorized actor stopped the watch")
	}
	close(cont)
	if o := <-out; o != OutcomeEligible {
		t.Fatalf("outcome %s", o)
	}
}

// R3-11, revised for FD-PR1-G2-01: a rollback request whose wait times out
// is not cleared (that dropped the operator's request). It stays recorded
// and the holder carries it out at its next step boundary; rolling back is
// always safe, so a request outliving its caller does no harm.
func TestTimedOutRollbackRequestIsCarriedOut(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	entered, proceed := make(chan struct{}), make(chan struct{})
	r.exec.onApply = func(_ context.Context, s Step) error {
		if s.ID == "p1" {
			close(entered)
			<-proceed
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- r.runner.Promote(bg, f.ID, "mchen", "go") }() // a holder that never checks for preemption
	<-entered
	if err := r.runner.Rollback(bg, f.ID, "sam", "emergency"); !errors.Is(err, ErrLeased) {
		t.Fatalf("got %v", err)
	}
	if got := r.load(f.ID).PreemptBy; got != "sam" {
		t.Fatalf("the request was dropped when its wait timed out: %q", got)
	}
	close(proceed)
	if err := <-done; !errors.Is(err, ErrRolledBack) {
		t.Fatalf("the holder did not carry the request out: %v", err)
	}
	if got := r.load(f.ID); got.Stage != StageRolledBack || got.Rollback.Actor != "sam" || got.PreemptBy != "" {
		t.Fatalf("after the holder: %s %+v %q", got.Stage, got.Rollback, got.PreemptBy)
	}
	// Preempting a missing or finished flight is refused.
	if err := r.runner.Rollback(bg, "FLT-404", "sam", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := r.runner.preempt(bg, "FLT-404", "sam", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := r.runner.preempt(bg, f.ID, "sam", "x"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("preempt of an ended flight: %v", err)
	}
	// A canceled wait keeps its request too: it is the wait that ended,
	// not the request.
	g := r.create(func() Spec { s := testSpec(); s.ID = "FLT-9"; return s }())
	_, release, err := r.runner.claim(bg, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, _, err := r.runner.preempt(ctx, g.ID, "sam", "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled preempt: %v", err)
	}
	if r.load(g.ID).PreemptBy != "sam" {
		t.Fatal("canceled wait dropped the request")
	}
}

// A request left in the store (here by other means, with no reason, and one
// with an unusable actor) is carried out by the next run: a claim never
// clears it, and nothing about it can block the flight.
func TestLeftoverRequestIsCarriedOutByTheNextRun(t *testing.T) {
	t.Parallel()
	for _, by := range []string{"sam", "not an actor"} {
		r, f := startedRig(t, nil)
		stored := r.load(f.ID)
		stored.PreemptBy = by
		if err := r.store.Save(bg, stored, Precondition{}); err != nil {
			t.Fatal(err)
		}
		if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeRolledBack {
			t.Fatalf("%q: %v %v", by, out, err)
		}
		got := r.load(f.ID)
		if got.PreemptBy != "" || got.Rollback == nil || got.Rollback.Reason == "" {
			t.Fatalf("%q: %+v", by, got.Rollback)
		}
	}
}

// N10: the tick must fit inside the lease, and every tick renews it.
func TestIntervalMustFitInsideLease(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	cfg := RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: r.met}
	for iv, ttl := range map[time.Duration]time.Duration{6 * time.Minute: 0, 2 * time.Minute: 5 * time.Minute, time.Minute: 2 * time.Minute} {
		c := cfg
		c.Interval, c.LeaseTTL = iv, ttl
		if _, err := NewRunner(c); err == nil {
			t.Fatalf("interval %s ttl %s accepted", iv, ttl)
		}
	}
	c := cfg
	c.Interval, c.LeaseTTL = 100*time.Second, 5*time.Minute
	if _, err := NewRunner(c); err != nil {
		t.Fatal(err)
	}
}

func TestEveryTickRenewsTheLease(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	var seen []time.Time
	r.met.hook = func(int) { seen = append(seen, r.load(f.ID).LeaseExpires) }
	if out, err := r.runner.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
	if len(seen) < 10 {
		t.Fatalf("only %d ticks", len(seen))
	}
	for i := 1; i < len(seen); i++ {
		if !seen[i].After(seen[i-1]) {
			t.Fatalf("lease not renewed at tick %d", i)
		}
	}
}

// Round-1 #3 residual: an interrupted promotion is re-checked on resume.
func TestResumeRechecksPromotionEligibility(t *testing.T) {
	t.Parallel()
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
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) {
		return []Sample{{Metric: "lockout", Value: 1.8, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
	}
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageObserve)
	r.met.gen = healthy
	if out, err := r.runner.Resume(bg, f.ID, "mchen", "go"); err != nil || out != OutcomePromoted {
		t.Fatalf("%v %v", out, err)
	}
}

// EventTypes must list every EventType constant declared in events.go.
func TestEventTypesIsComplete(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "events.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		if id, ok := vs.Type.(*ast.Ident); ok && id.Name == "EventType" {
			for i, name := range vs.Names {
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok {
					declared = append(declared, strings.Trim(lit.Value, `"`))
				} else {
					t.Fatalf("%s is not a literal", name.Name)
				}
			}
		}
		return true
	})
	listed := make([]string, 0, len(EventTypes()))
	for _, e := range EventTypes() {
		listed = append(listed, string(e))
	}
	slices.Sort(declared)
	slices.Sort(listed)
	if !slices.Equal(declared, listed) || len(declared) < 18 {
		t.Fatalf("EventTypes is out of date:\n declared %v\n listed   %v", declared, listed)
	}
}

// Info: the fencing token is a monotonic lease epoch handed to the executor.
func TestFencingTokenOfStaleRunIsLower(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	var mu sync.Mutex
	tokens := map[string]int64{}
	record := func(key string, ctx context.Context) {
		tok, ok := FencingToken(ctx)
		if !ok {
			t.Errorf("%s: no fencing token in context", key)
		}
		mu.Lock()
		tokens[key] = tok
		mu.Unlock()
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	r.exec.onApply = func(ctx context.Context, s Step) error {
		if s.ID == "p1" {
			record("stale-apply", ctx)
			close(entered)
			<-proceed
		}
		return nil
	}
	r.exec.onRollback = func(ctx context.Context, _ Step) { record("takeover-rollback", ctx) }
	done := make(chan error, 1)
	go func() { done <- r.runner.Promote(bg, f.ID, "mchen", "go") }()
	<-entered
	r.clk.Advance(DefaultLeaseTTL + time.Minute) // the stale run's lease lapses
	if err := r.runner.Rollback(bg, f.ID, "sam", "takeover"); err != nil {
		t.Fatal(err)
	}
	close(proceed)
	if err := <-done; err == nil {
		t.Fatal("stale run kept going after takeover")
	}
	mu.Lock()
	defer mu.Unlock()
	if tokens["stale-apply"] <= 0 || tokens["takeover-rollback"] <= tokens["stale-apply"] {
		t.Fatalf("tokens not monotonic: %v", tokens)
	}
	if got := r.load(f.ID).LeaseEpoch; got < tokens["takeover-rollback"] {
		t.Fatalf("stored epoch %d behind %d", got, tokens["takeover-rollback"])
	}
	if _, ok := FencingToken(bg); ok {
		t.Fatal("token on a bare context")
	}
}

// R3-12: the reserved runner identity cannot be a creator or an approver.
func TestReservedIdentityCannotCreateOrApprove(t *testing.T) {
	t.Parallel()
	for _, who := range []string{RunnerActor, "System:Flight-Runner", "system:anything"} {
		spec := testSpec()
		spec.CreatedBy = who
		if _, err := New(spec, t0); !errors.Is(err, ErrInvalid) {
			t.Fatalf("creator %q: %v", who, err)
		}
	}
	r := newRig(t, nil)
	f := r.create(func() Spec { s := testSpec(); s.RequiresApproval = false; return s }())
	for _, who := range []string{RunnerActor, "system:other"} {
		if err := r.runner.Approve(bg, f.ID, who, "x"); err == nil {
			t.Fatalf("approver %q accepted", who)
		}
	}
	if !IsReservedActor("SYSTEM:x") || IsReservedActor("flight-runner") || IsReservedActor("") {
		t.Fatal("IsReservedActor")
	}
}

// R3-13: the intent ID uses the intent package's rule.
func TestIntentIDValidation(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{"INT-014": true, "INT-123456": true, "INT-14": false, "INT-1234567": false,
		"int-014": false, "INT-01x": false, "INT-014\n": false, "": false, "x INT-014": false} {
		if ValidIntentID(id) != want {
			t.Errorf("ValidIntentID(%q) != %v", id, want)
		}
		spec := testSpec()
		spec.IntentID = id
		_, err := New(spec, t0)
		if want != (err == nil) {
			t.Errorf("New with IntentID %q: %v", id, err)
		}
	}
}

// R4-8: runtime-owned fields set by a caller are refused at Create.
func TestCreateRejectsPresetRuntimeFields(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	mods := map[string]func(*Flight){
		"lease token":   func(f *Flight) { f.LeaseToken = "ghost#1" },
		"lease epoch":   func(f *Flight) { f.LeaseEpoch = math.MaxInt64 },
		"lease expiry":  func(f *Flight) { f.LeaseExpires = t0.Add(100 * 365 * 24 * time.Hour) },
		"preempt by":    func(f *Flight) { f.PreemptBy = "sam" },
		"preempt why":   func(f *Flight) { f.PreemptReason = "x" },
		"held":          func(f *Flight) { f.Held = true },
		"held by":       func(f *Flight) { f.HeldBy = "sam" },
		"approved by":   func(f *Flight) { f.ApprovedBy = "sam" },
		"approved at":   func(f *Flight) { f.ApprovedAt = t0 },
		"read back":     func(f *Flight) { f.ReadBackOK = true },
		"watch start":   func(f *Flight) { f.WatchStart = t0 },
		"applied":       func(f *Flight) { f.Applied = []string{"c1"} },
		"verified":      func(f *Flight) { f.Verified = []string{"c1"} },
		"promoting":     func(f *Flight) { f.Promoting = true },
		"rollback":      func(f *Flight) { f.Rollback = &RollbackState{} },
		"rollback done": func(f *Flight) { f.RollbackVerified = true },
	}
	i := 0
	for name, mod := range mods {
		i++
		s := testSpec()
		s.ID = fmt.Sprintf("FLT-%d", 100+i)
		f, err := New(s, r.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		mod(f)
		if err := r.runner.Create(bg, f); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := r.store.Load(bg, s.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: flight was stored", name)
		}
	}
	// A preset revision is reset, not trusted.
	f, _ := New(testSpec(), r.clk.Now())
	f.Rev = 99
	if err := r.runner.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	eq(t, r.load(f.ID).Rev, int64(1))
}

func TestLeaseEpochOverflowIsRefused(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	stored := r.load(f.ID)
	stored.LeaseEpoch = math.MaxInt64
	if err := r.store.Save(bg, stored, Precondition{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.runner.claim(bg, f.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("claim at max epoch: %v", err)
	}
	if _, err := r.runner.Watch(bg, f.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("watch at max epoch: %v", err)
	}
	eq(t, r.load(f.ID).LeaseEpoch, int64(math.MaxInt64))
}

// R4-12: a hold released while the watch runs ends it; the flight is eligible.
func TestReleaseDuringHeldWatchEndsIt(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	if err := r.runner.Hold(bg, f.ID, "sam", "maintenance"); err != nil {
		t.Fatal(err)
	}
	inner := r.met.gen
	released := false
	r.met.gen = func(now time.Time, calls int) ([]Sample, error) {
		if calls == 30 && !released {
			released = true
			if err := r.runner.Release(bg, f.ID, "sam", "done"); err != nil {
				t.Error(err)
			}
		}
		return inner(now, calls)
	}
	out, err := r.runner.Watch(bg, f.ID)
	if err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
	if !released {
		t.Fatal("the held watch ended before the release")
	}
}

// R4-13: a source that ignores cancellation costs one goroutine per flight,
// however many watches are canceled.
func TestCanceledWatchesLeakAtMostOneReadPerFlight(t *testing.T) {
	r, f := startedRig(t, nil)
	h := &hangSource{entered: make(chan struct{}), release: make(chan struct{})}
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: r.store, Executor: r.exec, Metrics: h,
		Interval: time.Minute, MetricsTimeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int64
	counting := &countingSource{inner: h, n: &reads}
	run.cfg.Metrics = counting
	for range 20 {
		ctx, cancel := context.WithCancel(bg)
		go func() { <-h.entered; time.Sleep(time.Millisecond); cancel() }()
		_, _ = run.Watch(ctx, f.ID)
		cancel()
	}
	if got := reads.Load(); got != 1 {
		t.Fatalf("%d reads started against one hung source, want 1", got)
	}
	// One tracked outstanding read, however many watches were canceled; this
	// is exact, unlike a process-wide goroutine count.
	run.metricsMu.Lock()
	tracked := len(run.metricsPending)
	run.metricsMu.Unlock()
	eq(t, tracked, 1)
	close(h.release)
}

type countingSource struct {
	inner MetricsSource
	n     *atomic.Int64
}

func (c *countingSource) Samples(ctx context.Context, m []string) ([]Sample, error) {
	c.n.Add(1)
	return c.inner.Samples(ctx, m)
}
