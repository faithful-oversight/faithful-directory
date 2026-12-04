// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// Regression tests for Grok's final security pass on PR #1 (G3s-03, G3s-04).

// tickClock is the fake clock, except that a ticker shorter than limit (the
// requester's poll while it waits for a lease) moves the clock by its period
// at every tick, as time passes for a real requester. Nothing else moves it.
type tickClock struct {
	*fakeClock
	limit time.Duration
}

func (c tickClock) NewTicker(d time.Duration) Ticker {
	if d >= c.limit {
		return c.fakeClock.NewTicker(d)
	}
	return advTicker{c.fakeClock, d}
}

// deadStore is a store shared by processes, some of which have died: a call
// that carries the claim of a dead run fails and changes nothing.
type deadStore struct {
	Store
	mu   sync.Mutex
	dead map[string]bool // claim tokens of dead runs
}

func (s *deadStore) kill(ctx context.Context) {
	if c, ok := claimFrom(ctx); ok {
		s.mu.Lock()
		s.dead[c.token] = true
		s.mu.Unlock()
	}
}

func (s *deadStore) gone(ctx context.Context) error {
	c, ok := claimFrom(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok && s.dead[c.token] {
		return errors.New("the calling process is gone")
	}
	return nil
}

func (s *deadStore) Load(ctx context.Context, id string) (*Flight, error) {
	if err := s.gone(ctx); err != nil {
		return nil, err
	}
	return s.Store.Load(ctx, id)
}

func (s *deadStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if err := s.gone(ctx); err != nil {
		return err
	}
	return s.Store.Save(ctx, f, pre)
}

// killSink fails completions while failing is set (to build a backlog the
// next run replays), and kills the run that delivers the first completion
// once armed: that run dies in the middle of its replay.
type killSink struct {
	inner          *recSink
	store          *deadStore
	mu             sync.Mutex
	failing, armed bool
	killed         int
}

func (s *killSink) Emit(ctx context.Context, e Event) error {
	if err := s.store.gone(ctx); err != nil {
		return err
	}
	if claimKindOf(e.Type) == "done" {
		s.mu.Lock()
		failing, armed := s.failing, s.armed
		if armed {
			s.armed = false
			s.killed++
		}
		s.mu.Unlock()
		if armed {
			s.store.kill(ctx)
			return errors.New("the process died during the delivery")
		}
		if failing {
			return errors.New("audit sink refused the completion")
		}
	}
	return s.inner.Emit(ctx, e)
}

type deadRig struct {
	*rig
	ds   *deadStore
	sink *killSink
}

// newDeadRig builds a rig whose store and sink can kill a run, over a clock
// on which the requester's poll moves time.
func newDeadRig(t *testing.T) *deadRig {
	t.Helper()
	r := newRig(t, nil)
	ds := &deadStore{Store: r.store, dead: map[string]bool{}}
	sink := &killSink{inner: r.sink, store: ds}
	eng, err := NewEngine(allowAll, tickClock{r.clk, time.Minute}, sink)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: ds, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.eng, r.runner = eng, run
	return &deadRig{rig: r, ds: ds, sink: sink}
}

// holderDiesMidReplay starts a flight, builds an audit backlog, and lets a
// Watch die in the middle of replaying it, without releasing its lease. It
// returns the flight as the dead holder left it.
func (d *deadRig) holderDiesMidReplay(t *testing.T) (*Flight, *Flight) {
	t.Helper()
	f := d.create(testSpec())
	if err := d.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	d.sink.mu.Lock()
	d.sink.failing = true
	d.sink.mu.Unlock()
	for i := range 3 {
		if err := d.runner.Hold(bg, f.ID, "sam", "look "+string(rune('a'+i))); !errors.Is(err, ErrSink) {
			t.Fatalf("hold %d: %v", i, err)
		}
		if err := d.runner.Release(bg, f.ID, "sam", "go on "+string(rune('a'+i))); !errors.Is(err, ErrSink) {
			t.Fatalf("release %d: %v", i, err)
		}
	}
	d.sink.mu.Lock()
	d.sink.failing, d.sink.armed = false, true
	d.sink.mu.Unlock()
	if len(d.load(f.ID).PendingEvents) == 0 {
		t.Fatal("no backlog to replay")
	}
	if _, err := d.runner.Watch(bg, f.ID); err == nil {
		t.Fatal("the holder's watch went on after it died")
	}
	if d.sink.killed != 1 {
		t.Fatalf("the holder did not die in its replay (%d)", d.sink.killed)
	}
	dead := d.load(f.ID)
	if dead.LeaseToken == "" || !d.clk.Now().Before(dead.LeaseExpires) || dead.Stage.Terminal() || !d.exec.state["c1"] {
		t.Fatalf("the dead holder left lease %q until %v (now %v), stage %s", dead.LeaseToken, dead.LeaseExpires, d.clk.Now(), dead.Stage)
	}
	return f, dead
}

// G3s-03: a holder dies in the middle of its replay, holding its lease. The
// operator's Rollback, with no other caller, waits the dead lease out, claims
// the flight itself and rolls it back: RolledBack within LeaseTTL + Interval
// of the request, never before the dead lease expired.
func TestDeadHolderRequestIsCarriedOutByTheRequester(t *testing.T) {
	t.Parallel()
	d := newDeadRig(t)
	f, dead := d.holderDiesMidReplay(t)
	cfg := d.runner.cfg
	requested := d.clk.Now()
	if err := d.runner.Rollback(bg, f.ID, "sam", "holder died"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	got := d.load(f.ID)
	if !rolledBack(got) || got.Rollback.Actor != "sam" || got.Rollback.Reason != "holder died" || got.PreemptBy != "" || got.LeaseToken != "" {
		t.Fatalf("after the requester: %s verified=%v %+v preempt %q lease %q", got.Stage, got.RollbackVerified, got.Rollback, got.PreemptBy, got.LeaseToken)
	}
	if got.LeaseEpoch <= dead.LeaseEpoch {
		t.Fatalf("the requester never claimed the flight: epoch %d, dead holder's %d", got.LeaseEpoch, dead.LeaseEpoch)
	}
	at := got.History[len(got.History)-1].At
	if bound := requested.Add(cfg.LeaseTTL + cfg.Interval); at.After(bound) {
		t.Fatalf("rolled back at %v, after the bound %v", at.Sub(requested), bound.Sub(requested))
	}
	if at.Before(dead.LeaseExpires) {
		t.Fatalf("rolled back at %v, before the dead holder's lease expired (%v)", at, dead.LeaseExpires)
	}
	for _, s := range testPlan() {
		if d.exec.state[s.ID] {
			t.Fatalf("step %s is still applied", s.ID)
		}
	}
}

// G3s-03: a holder that began the rollback and then died is waited out the
// same way, and the requester finishes the rollback.
func TestDeadHolderMidRollbackIsFinishedByTheRequester(t *testing.T) {
	t.Parallel()
	d := newDeadRig(t)
	f := d.create(testSpec())
	if err := d.runner.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	// The holder begins a rollback and dies at its first undo.
	d.exec.onRollback = func(ctx context.Context, _ Step) {
		d.exec.mu.Lock()
		d.exec.onRollback = nil
		d.exec.mu.Unlock()
		d.ds.kill(ctx)
	}
	d.exec.failRoll["c2"] = 1 // the dead process's undo (c2 is undone first) has no effect
	if err := d.runner.Rollback(bg, f.ID, "mchen", "first try"); err == nil {
		t.Fatal("the dying holder reported success")
	}
	dead := d.load(f.ID)
	if dead.Rollback == nil || dead.LeaseToken == "" || !d.exec.state["c2"] {
		t.Fatalf("the dead holder left %+v, lease %q", dead.Rollback, dead.LeaseToken)
	}
	requested := d.clk.Now()
	if err := d.runner.Rollback(bg, f.ID, "sam", "holder died mid-rollback"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	got := d.load(f.ID)
	if !rolledBack(got) || d.exec.state["c1"] || d.exec.state["c2"] {
		t.Fatalf("after the requester: %s verified=%v, applied %v", got.Stage, got.RollbackVerified, d.exec.state)
	}
	if at := got.History[len(got.History)-1].At; at.After(requested.Add(d.runner.cfg.LeaseTTL+d.runner.cfg.Interval)) || at.Before(dead.LeaseExpires) {
		t.Fatalf("rolled back at %v (request at %v, dead lease until %v)", at, requested, dead.LeaseExpires)
	}
}

// G3s-03: if the caller's context ends before the dead lease expires, the
// call returns ErrLeased (and the context's error) with the request still
// recorded, and the next run to claim the flight carries it out.
func TestRequesterThatGivesUpLeavesTheRequest(t *testing.T) {
	t.Parallel()
	d := newDeadRig(t)
	f, dead := d.holderDiesMidReplay(t)
	ctx, cancel := context.WithCancel(bg)
	cancel() // the caller has given up by the time the wait begins
	d.exec.onRollback = func(context.Context, Step) { t.Error("the requester undid a step after its caller gave up") }
	err := d.runner.Rollback(ctx, f.ID, "sam", "holder died")
	if !errors.Is(err, ErrLeased) || !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "recorded") {
		t.Fatalf("Rollback after its caller gave up: %v", err)
	}
	if got := d.load(f.ID); got.PreemptBy != "sam" || got.LeaseToken != dead.LeaseToken || got.Rollback != nil {
		t.Fatalf("the request or the lease changed: %q %q %+v", got.PreemptBy, got.LeaseToken, got.Rollback)
	}
	d.exec.mu.Lock()
	d.exec.onRollback = nil
	d.exec.mu.Unlock()
	d.clk.Advance(d.runner.cfg.LeaseTTL)
	if out, err := d.runner.Watch(bg, f.ID); out != OutcomeRolledBack {
		t.Fatalf("the next run did not carry the request out: %s %v", out, err)
	}
	if got := d.load(f.ID); got.Rollback.Actor != "sam" {
		t.Fatalf("carried out as %q", got.Rollback.Actor)
	}
}

// The requester's wait, decision by decision.
func TestLeaseWaitDecisions(t *testing.T) {
	t.Parallel()
	start := t0
	newWait := func() *leaseWait {
		w := &leaseWait{interval: time.Minute, ttl: 5 * time.Minute, floor: start.Add(2 * time.Minute)}
		w.deadline = w.floor
		return w
	}
	standing := &Flight{Stage: StageObserve, PreemptBy: "sam", LeaseExpires: start.Add(5 * time.Minute)}
	w := newWait()
	if !w.keepWaiting(standing, start.Add(5*time.Minute)) || w.deadline != start.Add(6*time.Minute) {
		t.Fatalf("a standing request on a live lease: deadline %v", w.deadline)
	}
	if w.keepWaiting(standing, start.Add(6*time.Minute)) {
		t.Fatal("waited past the dead lease plus one interval")
	}
	// A lease further out than LeaseTTL from when it was first seen (a
	// forged expiry, or a runner with a longer lease) is followed for
	// LeaseTTL + Interval and no further; each renewal seen starts that
	// limit again, since its writer was alive when it wrote it.
	far := &Flight{Stage: StageObserve, PreemptBy: "sam", LeaseExpires: start.Add(100 * 24 * time.Hour)}
	w = newWait()
	if !w.keepWaiting(far, start) || w.deadline != start.Add(6*time.Minute) || w.keepWaiting(far, start.Add(6*time.Minute)) {
		t.Fatalf("followed a lease past the limit: deadline %v", w.deadline)
	}
	renewedFar := *far
	renewedFar.LeaseExpires = far.LeaseExpires.Add(time.Second)
	if !w.keepWaiting(&renewedFar, start.Add(6*time.Minute)) || w.deadline != start.Add(12*time.Minute) {
		t.Fatalf("a renewal did not restart the limit: deadline %v", w.deadline)
	}
	short := &Flight{Stage: StageObserve, PreemptBy: "sam", LeaseExpires: start}
	if w := newWait(); !w.keepWaiting(short, start.Add(time.Minute)) || w.deadline != w.floor {
		t.Fatal("the floor of two intervals does not hold")
	}
	if newWait().keepWaiting(&Flight{Stage: StageRolledBack}, start) {
		t.Fatal("waited on an ended flight")
	}
	if newWait().keepWaiting(&Flight{Stage: StageObserve}, start) {
		t.Fatal("waited with nothing standing")
	}
	// A holder that began the rollback: waited out while it does not renew
	// (it may be dead), and left to finish once it renewed (it is alive).
	begun := &Flight{Stage: StageObserve, Rollback: &RollbackState{Actor: "sam"}, LeaseExpires: start.Add(5 * time.Minute)}
	w = newWait()
	if !w.keepWaiting(begun, start) || !w.keepWaiting(begun, start.Add(3*time.Minute)) {
		t.Fatal("did not wait out a holder that may be dead")
	}
	renewed := *begun
	renewed.LeaseExpires = start.Add(8 * time.Minute)
	if !w.keepWaiting(&renewed, start.Add(time.Minute)) {
		t.Fatal("stopped before the floor")
	}
	if w.keepWaiting(&renewed, start.Add(3*time.Minute)) {
		t.Fatal("kept waiting on a live holder that is rolling back")
	}
}

// A store that fails while the requester waits does not end the wait before
// its deadline, and the request is carried out once the store answers.
func TestRequesterRetriesTheStoreWhileWaiting(t *testing.T) {
	t.Parallel()
	d := newDeadRig(t)
	f, _ := d.holderDiesMidReplay(t)
	flaky := &flakyLoads{Store: d.ds, failFor: 6}
	run, err := NewRunner(RunnerConfig{Engine: d.eng, Store: flaky, Executor: d.exec, Metrics: d.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Rollback(bg, f.ID, "sam", "holder died"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !rolledBack(d.load(f.ID)) || flaky.failed() == 0 {
		t.Fatalf("stage %s, store failures %d", d.load(f.ID).Stage, flaky.failed())
	}
}

// flakyLoads fails failFor loads of a flight that carries a rollback
// request: the loads of a requester's wait for the lease.
type flakyLoads struct {
	Store
	mu       sync.Mutex
	failFor  int
	failures int
}

func (s *flakyLoads) Load(ctx context.Context, id string) (*Flight, error) {
	f, err := s.Store.Load(ctx, id)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.PreemptBy != "" && s.failures < s.failFor {
		s.failures++
		return nil, errors.New("store unavailable")
	}
	return f, nil
}

func (s *flakyLoads) failed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures
}

// G3s-04: no returned error shows the random half of a lease token. Each
// leased operation, refused because another run holds the flight, names the
// holder's owner and epoch only.
func TestLeaseErrorsDoNotShowTheToken(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	_, release, err := r.runner.claim(bg, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	held := r.load(f.ID)
	owner, secret, ok := strings.Cut(held.LeaseToken, "#")
	if !ok || len(secret) < 20 {
		t.Fatalf("token %q", held.LeaseToken)
	}
	ops := map[string]func() error{
		"start":    func() error { return r.runner.Start(bg, f.ID, "mchen", "go") },
		"promote":  func() error { return r.runner.Promote(bg, f.ID, "mchen", "go") },
		"resume":   func() error { _, err := r.runner.Resume(bg, f.ID, "mchen", "go"); return err },
		"watch":    func() error { _, err := r.runner.Watch(bg, f.ID); return err },
		"rollback": func() error { return r.runner.Rollback(bg, f.ID, "sam", "x") },
	}
	for name, op := range ops {
		err := op()
		if !errors.Is(err, ErrLeased) {
			t.Fatalf("%s: %v", name, err)
		}
		msg := err.Error()
		if strings.Contains(msg, secret) || strings.Contains(msg, held.LeaseToken) {
			t.Fatalf("%s: the error shows the lease token: %s", name, msg)
		}
		if want := "held by " + owner + " (epoch "; !strings.Contains(msg, want) {
			t.Fatalf("%s: %q does not name the holder (%q)", name, msg, want)
		}
	}
	if got := tokenOwner("no-separator"); got != "another run" {
		t.Fatalf("tokenOwner without a separator: %q", got)
	}
	if got := tokenOwner("ops#team#SECRET"); got != "ops#team" {
		t.Fatalf("tokenOwner with # in the owner: %q", got)
	}
}
