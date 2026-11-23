// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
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
