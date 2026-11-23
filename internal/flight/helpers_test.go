// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 22, 8, 0, 0, 0, time.UTC)

// fakeClock only moves when a test (or a fake collaborator) advances it. Its
// tickers fire immediately, so loops run without wall-clock waits.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock { return &fakeClock{now: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) NewTicker(time.Duration) Ticker {
	ch := make(chan time.Time)
	close(ch)
	return closedTicker{ch}
}

type closedTicker struct{ ch chan time.Time }

func (t closedTicker) C() <-chan time.Time { return t.ch }
func (closedTicker) Stop()                 {}

type policyFunc func(AuthzRequest) error

func (p policyFunc) Authorize(_ context.Context, r AuthzRequest) error { return p(r) }

var allowAll = policyFunc(func(AuthzRequest) error { return nil })

type recSink struct {
	mu     sync.Mutex
	events []Event
	fail   func(Event) error
}

func (s *recSink) Emit(_ context.Context, e Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		if err := s.fail(e); err != nil {
			return err
		}
	}
	s.events = append(s.events, e)
	return nil
}

func (s *recSink) types() []EventType {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EventType, len(s.events))
	for i, e := range s.events {
		out[i] = e.Type
	}
	return out
}

func (s *recSink) count(t EventType) int {
	n := 0
	for _, x := range s.types() {
		if x == t {
			n++
		}
	}
	return n
}

// fakeExec models a directory: Apply sets, Rollback clears, Verify reads.
type fakeExec struct {
	mu          sync.Mutex
	state       map[string]bool
	calls       []string
	failApply   map[string]error
	failRoll    map[string]int // remaining failures
	verifyErr   map[string]error
	stuck       map[string]bool // Rollback "succeeds" but state stays applied
	onApply     func(ctx context.Context, s Step) error
	onRollback  func(ctx context.Context, s Step)
	verifyFalse map[string]bool // Verify says false right after Apply
}

func newExec() *fakeExec {
	return &fakeExec{state: map[string]bool{}, failApply: map[string]error{}, failRoll: map[string]int{},
		verifyErr: map[string]error{}, stuck: map[string]bool{}, verifyFalse: map[string]bool{}}
}

func (x *fakeExec) Apply(ctx context.Context, s Step) error {
	x.mu.Lock()
	x.calls = append(x.calls, "apply:"+s.ID)
	hook := x.onApply
	x.mu.Unlock()
	if hook != nil {
		if err := hook(ctx, s); err != nil {
			return err
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if err := x.failApply[s.ID]; err != nil {
		return err
	}
	x.state[s.ID] = true
	return nil
}

func (x *fakeExec) Rollback(ctx context.Context, s Step) error {
	x.mu.Lock()
	x.calls = append(x.calls, "rollback:"+s.ID)
	hook := x.onRollback
	x.mu.Unlock()
	if hook != nil {
		hook(ctx, s)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.failRoll[s.ID] > 0 {
		x.failRoll[s.ID]--
		return errors.New("rollback refused")
	}
	if !x.stuck[s.ID] {
		x.state[s.ID] = false
	}
	return nil
}

func (x *fakeExec) Verify(_ context.Context, s Step) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.calls = append(x.calls, "verify:"+s.ID)
	if err := x.verifyErr[s.ID]; err != nil {
		return false, err
	}
	if x.verifyFalse[s.ID] && x.state[s.ID] {
		return false, nil
	}
	return x.state[s.ID], nil
}

func (x *fakeExec) callList() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]string(nil), x.calls...)
}

func (x *fakeExec) only(prefix string) []string {
	var out []string
	for _, c := range x.callList() {
		if len(c) >= len(prefix) && c[:len(prefix)] == prefix {
			out = append(out, c)
		}
	}
	return out
}

// fakeMetrics returns samples computed from the fake clock, then advances the
// clock by step, which is how simulated time passes during Watch.
type fakeMetrics struct {
	clk   *fakeClock
	step  time.Duration
	gen   func(now time.Time, calls int) ([]Sample, error)
	calls int
	hook  func(calls int)
}

func (m *fakeMetrics) Samples(_ context.Context, _ []string) ([]Sample, error) {
	m.calls++
	now := m.clk.Now()
	s, err := m.gen(now, m.calls)
	if m.hook != nil {
		m.hook(m.calls)
	}
	m.clk.Advance(m.step)
	return s, err
}

func healthy(now time.Time, _ int) ([]Sample, error) {
	return []Sample{{Metric: "lockout", Value: 0.4, At: now}, {Metric: "repl_lag", Value: 11, At: now}}, nil
}

func testGates() []Gate {
	warn := 1.5
	return []Gate{
		{Name: "Lockout rate", Metric: "lockout", Comparator: LE, Limit: 2.0, WarnLimit: &warn, Unit: "%"},
		{Name: "Replication lag", Metric: "repl_lag", Comparator: LT, Limit: 60, Unit: "s"},
	}
}

func testPlan() []Step {
	mk := func(id string, canary bool) Step {
		return Step{ID: id, Description: "set " + id, Target: "CN=" + id, Operation: "expire", Params: map[string]string{"days": "14"},
			InverseOp: "unexpire", InverseParams: map[string]string{"days": "0"}, Canary: canary}
	}
	return []Step{mk("c1", true), mk("c2", true), mk("p1", false), mk("p2", false)}
}

func testSpec() Spec {
	return Spec{ID: "FLT-1842", Kind: KindDirectory, Title: "Expire plant passwords", IntentID: "INT-014", IntentVersion: 12,
		CorrelationID: "FD-24088", Plan: testPlan(), Gates: testGates(), WatchWindow: 15 * time.Minute,
		CreatedBy: "mchen", RequiresApproval: true}
}

type rig struct {
	t      *testing.T
	clk    *fakeClock
	sink   *recSink
	store  *MemoryStore
	exec   *fakeExec
	met    *fakeMetrics
	eng    *Engine
	runner *Runner
	policy Policy
}

func newRig(t *testing.T, pol Policy) *rig {
	t.Helper()
	return newRigOver(t, pol, newClock(), NewMemoryStore())
}

// newRigOver builds a rig with a fresh engine, runner, sink and executor over
// the given clock and store. Passing an existing rig's clock and store
// simulates a process restart.
func newRigOver(t *testing.T, pol Policy, clk *fakeClock, store *MemoryStore) *rig {
	t.Helper()
	if pol == nil {
		pol = allowAll
	}
	r := &rig{t: t, clk: clk, sink: &recSink{}, store: store, exec: newExec(), policy: pol}
	r.met = &fakeMetrics{clk: r.clk, step: time.Minute, gen: healthy}
	eng, err := NewEngine(pol, r.clk, r.sink)
	if err != nil {
		t.Fatal(err)
	}
	r.eng = eng
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: r.store, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.runner = run
	return r
}

// create stores a staged flight and approves it.
func (r *rig) create(spec Spec) *Flight {
	r.t.Helper()
	f, err := New(spec, r.clk.Now())
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.runner.Create(context.Background(), f); err != nil {
		r.t.Fatal(err)
	}
	if spec.RequiresApproval {
		if err := r.runner.Approve(context.Background(), f.ID, "sam", "reviewed the preview"); err != nil {
			r.t.Fatal(err)
		}
	}
	return f
}

func (r *rig) load(id string) *Flight {
	r.t.Helper()
	f, err := r.store.Load(context.Background(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return f
}

func (r *rig) stage(id string) Stage { return r.load(id).Stage }

func eq(t *testing.T, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
