// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"sync"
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
	if err := r.runner.Rollback(bg, f.ID, "sam", "x"); !errors.Is(err, ErrLeased) {
		t.Fatalf("Rollback: %v", err)
	}
	close(proceed)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	eq(t, len(r.exec.only("apply:p1")), 1)
	eq(t, len(r.exec.only("apply:p2")), 1)
	eq(t, r.stage(f.ID), StagePromoted)
	if r.load(f.ID).LeaseToken != "" {
		t.Fatal("lease not released")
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

func TestHoldStopsWatchAndFreesLease(t *testing.T) {
	t.Parallel()
	r, f := startedRig(t, nil)
	hit, cont, out := gatedWatch(t, r, f.ID, 3)
	<-hit
	if err := r.runner.Hold(bg, f.ID, "sam", "something odd"); err != nil {
		t.Fatal(err)
	}
	close(cont)
	if o := <-out; o != OutcomeHeld {
		t.Fatalf("outcome %s", o)
	}
	if r.met.calls > 4 {
		t.Fatalf("watch kept evaluating after the hold: %d calls", r.met.calls)
	}
	if r.load(f.ID).LeaseToken != "" {
		t.Fatal("lease still held")
	}
	if err := r.runner.Rollback(bg, f.ID, "sam", "back it out"); err != nil {
		t.Fatal(err)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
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
	if o := <-out; o != OutcomeHeld && o != OutcomePreempted {
		t.Fatalf("watch outcome %s", o)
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
	if o := <-out; o != OutcomePreempted {
		t.Fatalf("watch outcome %s", o)
	}
	eq(t, r.stage(f.ID), StageRolledBack)
}

func TestPreemptRequiresAuthorizationAndBoundsTheWait(t *testing.T) {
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
	// A wedged holder: the authorized request is recorded but the wait ends.
	if err := r.runner.Rollback(bg, f.ID, "sam", "emergency"); !errors.Is(err, ErrLeased) {
		t.Fatalf("got %v", err)
	}
	if r.load(f.ID).PreemptBy != "sam" {
		t.Fatal("request not recorded")
	}
	close(cont)
	if o := <-out; o != OutcomePreempted {
		t.Fatalf("outcome %s", o)
	}
	// The next claim clears a stale request.
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "go on"); err != nil {
		t.Fatal(err)
	}
	if r.load(f.ID).PreemptBy != "" {
		t.Fatal("stale preempt request survived a new claim")
	}
	// Preempting a finished flight is refused; so is a missing one.
	if err := r.runner.Rollback(bg, "FLT-404", "sam", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := r.runner.preempt(bg, "FLT-404", "sam", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := r.runner.Rollback(bg, f.ID, "sam", "again"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.runner.preempt(bg, f.ID, "sam", "x"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("preempt of an ended flight: %v", err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	g := r.create(func() Spec { s := testSpec(); s.ID = "FLT-9"; return s }())
	if _, release, err := r.runner.claim(bg, g.ID); err == nil {
		defer func() { _ = release() }()
		if _, _, err := r.runner.preempt(ctx, g.ID, "sam", "x"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled preempt: %v", err)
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
	stored := r.load(f.ID)
	stored.Gates[0].Status = GateWarn
	if err := r.store.Save(bg, stored); err != nil {
		t.Fatal(err)
	}
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("got %v", err)
	}
	eq(t, r.stage(f.ID), StageObserve)
	stored = r.load(f.ID)
	stored.Gates[0].Status = GateOK
	if err := r.store.Save(bg, stored); err != nil {
		t.Fatal(err)
	}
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
