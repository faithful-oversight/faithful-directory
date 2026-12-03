// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// secondRunner builds another Runner over r's store, engine, executor and
// metrics, with the same (default) owner: a separately constructed instance,
// as a second process would have.
func secondRunner(t *testing.T, r *rig, exec Executor) *Runner {
	t.Helper()
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: r.store, Executor: exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// FD-PR1-R4-01: two runners with the same default owner never hold the same
// claim, and the stale one can neither renew nor release over the newer one.
func TestSameOwnerRunnersHaveDistinctClaims(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	f := r.create(testSpec())
	a, b := r.runner, secondRunner(t, r, r.exec)
	if a.cfg.Owner != b.cfg.Owner {
		t.Fatalf("setup: owners differ: %q %q", a.cfg.Owner, b.cfg.Owner)
	}
	ctxA, releaseA, err := a.claim(bg, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	r.clk.Advance(DefaultLeaseTTL + time.Second) // A's lease runs out
	ctxB, releaseB, err := b.claim(bg, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := claimFrom(ctxA)
	cb, _ := claimFrom(ctxB)
	if ca.token == cb.token || !strings.HasPrefix(ca.token, "runner#") || !strings.HasPrefix(cb.token, "runner#") || cb.epoch <= ca.epoch {
		t.Fatalf("claims are not distinct: %+v %+v", ca, cb)
	}
	held := r.load(f.ID)

	// A late renewal fails and leaves the stored lease alone.
	if _, err := a.mutateOwned(ctxA, f.ID, func(*Flight) error { return nil }); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("late renewal: %v", err)
	}
	budgetFrom(ctxA).set(r.clk.Now())
	if err := a.ensureBudget(ctxA, f.ID, time.Second); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("late budget renewal: %v", err)
	}
	// A late release is a no-op: no error, no write, B's lease intact.
	if err := releaseA(); err != nil {
		t.Fatal(err)
	}
	got := r.load(f.ID)
	if got.Rev != held.Rev || got.LeaseToken != cb.token || got.LeaseEpoch != cb.epoch || !got.LeaseExpires.Equal(held.LeaseExpires) {
		t.Fatalf("stale claim changed the lease: before %+v after %+v", held, got)
	}
	// B is unaffected and releases normally.
	if _, err := b.mutateOwned(ctxB, f.ID, func(*Flight) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := releaseB(); err != nil {
		t.Fatal(err)
	}
	eq(t, r.load(f.ID).LeaseToken, "")
}

// A claim is the pair (token, epoch): the token alone, or an expired claim,
// does not hold.
func TestClaimNeedsTokenEpochAndExpiry(t *testing.T) {
	t.Parallel()
	exp := t0.Add(time.Minute)
	f := &Flight{LeaseToken: "o#x", LeaseEpoch: 4, LeaseExpires: exp}
	for name, tc := range map[string]struct {
		c    claim
		now  time.Time
		want bool
	}{
		"same":          {claim{"o#x", 4}, t0, true},
		"old epoch":     {claim{"o#x", 3}, t0, false},
		"other token":   {claim{"o#y", 4}, t0, false},
		"empty":         {claim{"", 4}, t0, false},
		"expired":       {claim{"o#x", 4}, exp, false},
		"just in time":  {claim{"o#x", 4}, exp.Add(-1), true},
		"zero identity": {claim{}, t0, false},
	} {
		if got := tc.c.holds(f, tc.now); got != tc.want {
			t.Errorf("%s: holds = %v, want %v", name, got, tc.want)
		}
	}
	a, b := newToken("o"), newToken("o")
	if a == b || !strings.HasPrefix(a, "o#") || len(a) < 20 {
		t.Fatalf("tokens: %q %q", a, b)
	}
	if _, err := (&Runner{}).mutateOwned(bg, "x", func(*Flight) error { return nil }); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("no claim: %v", err)
	}
}

// verifyHookExec runs a hook before every Verify.
type verifyHookExec struct {
	*fakeExec
	mu       sync.Mutex
	onVerify func(ctx context.Context, s Step)
}

func (x *verifyHookExec) Verify(ctx context.Context, s Step) (bool, error) {
	x.mu.Lock()
	h := x.onVerify
	x.mu.Unlock()
	if h != nil {
		h(ctx, s)
	}
	return x.fakeExec.Verify(ctx, s)
}

// FD-PR1-R4-02: a run whose lease is taken over during the rollback read-back
// writes nothing afterwards, whether the read-back succeeds or fails, and the
// new owner verifies and finishes from the preserved marker.
func TestReadBackAcrossTakeover(t *testing.T) {
	t.Parallel()
	for _, stuck := range []bool{false, true} {
		name := "read-back succeeds"
		if stuck {
			name = "read-back fails"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			f := r.create(testSpec())
			hx := &verifyHookExec{fakeExec: r.exec}
			a, b := secondRunner(t, r, hx), r.runner
			if err := a.Start(bg, f.ID, "mchen", "go"); err != nil {
				t.Fatal(err)
			}
			if stuck {
				r.exec.stuck["c1"] = true
			}
			var lctxB context.Context
			var releaseB func() error
			var revAtTakeover int64
			var doneAtTakeover []string
			hx.onVerify = func(ctx context.Context, _ Step) {
				hx.mu.Lock()
				hx.onVerify = nil // once
				hx.mu.Unlock()
				r.clk.Advance(DefaultLeaseTTL + time.Second)
				var err error
				if lctxB, releaseB, err = b.claim(bg, f.ID); err != nil {
					t.Error(err)
					return
				}
				got, err := r.store.Load(ctx, f.ID)
				if err != nil {
					t.Error(err)
					return
				}
				revAtTakeover, doneAtTakeover = got.Rev, slices.Clone(got.Rollback.Done)
			}
			err := a.Rollback(bg, f.ID, "sam", "stop")
			if !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("stale run: %v", err)
			}
			if lctxB == nil {
				t.Fatal("takeover never happened")
			}
			got := r.load(f.ID)
			if got.Rev != revAtTakeover || got.Stage != StageObserve || got.RollbackVerified || got.Rollback == nil ||
				!slices.Equal(got.Rollback.Done, doneAtTakeover) {
				t.Fatalf("the stale run changed the flight: %+v", got)
			}
			defer func() { _ = releaseB() }()
			if stuck {
				if err := b.finishRollback(lctxB, f.ID); !errors.Is(err, ErrRollbackUnverified) {
					t.Fatalf("new owner, first try: %v", err)
				}
				r.exec.stuck["c1"] = false
			}
			if err := b.finishRollback(lctxB, f.ID); err != nil {
				t.Fatalf("new owner: %v", err)
			}
			got = r.load(f.ID)
			if got.Stage != StageRolledBack || !got.RollbackVerified {
				t.Fatalf("not finished: %+v", got)
			}
			// The trail: every transition to rolled_back that was published
			// either committed or was retracted, and exactly one committed.
			published, aborted := r.sink.count(EventFlightTransition), r.sink.count(EventFlightTransitionAborted)
			var toRolledBack int
			for _, e := range r.sink.events {
				if e.Type == EventFlightTransition && e.To == StageRolledBack {
					toRolledBack++
				}
			}
			if toRolledBack-aborted != 1 || published < 1 {
				t.Fatalf("audit trail: %d transitions to rolled_back, %d aborted", toRolledBack, aborted)
			}
		})
	}
}

// hookSink calls a hook before each delivery.
type hookSink struct {
	inner *recSink
	hook  func(Event)
}

func (s *hookSink) Emit(ctx context.Context, e Event) error {
	if s.hook != nil {
		s.hook(e)
	}
	return s.inner.Emit(ctx, e)
}

// FD-PR1-R4-03: the audit write for the terminal promotion succeeds but takes
// the gate samples past their freshness limit. The flight must not be
// committed as Promoted; the published event is retracted, the flight stays
// resumable, and a resume on fresh data promotes it.
func TestTerminalAuditCrossingFreshnessDeadline(t *testing.T) {
	t.Parallel()
	r, f := observeReady(t, nil)
	var armed bool
	sink := &hookSink{inner: r.sink}
	sink.hook = func(e Event) {
		if armed && e.Type == EventFlightTransition && e.To == StagePromoted {
			armed = false
			r.clk.Advance(90 * time.Second) // the sample was 1m old; now it is past 2m
		}
	}
	run := runnerWithSink(t, r, sink, 0)
	armed = true
	err := run.Promote(bg, f.ID, "mchen", "go")
	var te *TransitionError
	if !errors.Is(err, ErrNotEligible) || !errors.As(err, &te) || errors.Is(err, ErrSink) || errors.Is(err, ErrLeaseLost) {
		t.Fatalf("promote: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StageObserve || !got.Promoting || got.Rollback != nil {
		t.Fatalf("not resumable: %s promoting=%v", got.Stage, got.Promoting)
	}
	if r.sink.count(EventFlightTransitionAborted) != 1 {
		t.Fatalf("events: %v", r.sink.types())
	}
	last := r.sink.events[len(r.sink.events)-1]
	if last.Type != EventFlightTransitionAborted || last.To != StagePromoted || last.Err == "" {
		t.Fatalf("the abort does not retract the promotion: %+v", last)
	}
	// Resume on fresh data finishes the promotion.
	if out, err := run.Resume(bg, f.ID, "mchen", "go on"); err != nil || out != OutcomePromoted {
		t.Fatalf("resume: %v %v", out, err)
	}
	got = r.load(f.ID)
	eq(t, got.Stage, StagePromoted)
	eq(t, got.LeaseToken, "")
	var promoted int
	for _, e := range r.sink.events {
		if e.Type == EventFlightTransition && e.To == StagePromoted {
			promoted++
		}
	}
	eq(t, promoted, 2)
}

// FD-PR1-R4-02, FD-PR1-R5-01: runner code writes only through the fenced
// helpers. Store.Save may be called only by attempt (one try of mutate), and
// only with the precondition attempt built; mutate only by the fenced and
// operator helpers and by claim and release; the fenced helper only by
// mutateOwned and by the completion delivery that clears its own marker; the
// unfenced operator path only by the operator actions, the rollback request and
// the delivery that clears what it delivered; and the write that records an
// undeliverable abort (recordQueued) only adds audit records. A new write path
// has to be added here on purpose. TestEveryClaimedSaveCarriesItsClaim checks what
// the precondition holds.
func TestRunnerWritesOnlyThroughFencedPaths(t *testing.T) {
	t.Parallel()
	allowed := map[string][]string{
		"Save":           {"attempt"},
		"attempt":        {"mutateTries"},
		"mutateTries":    {"mutate"},
		"mutate":         {"claim", "mutateOperator", "fenced", "releaseClaim", "recordQueued"},
		"fenced":         {"mutateOwned", "deliverPending"},
		"mutateOperator": {"operatorWrite", "preempt", "deliverPending"},
		"operatorWrite":  {"Approve", "Hold", "Release"},
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				callers, guarded := allowed[sel.Sel.Name]
				if !guarded {
					return true
				}
				if seen[sel.Sel.Name] == nil {
					seen[sel.Sel.Name] = map[string]bool{}
				}
				seen[sel.Sel.Name][fd.Name.Name] = true
				if !slices.Contains(callers, fd.Name.Name) {
					t.Errorf("%s: %s calls %s, which only %v may call", fset.Position(call.Pos()), fd.Name.Name, sel.Sel.Name, callers)
				}
				// The one Save hands the store the precondition it built from
				// the claim and the guards (FD-PR1-R5-01): never a literal.
				if sel.Sel.Name == "Save" {
					if id, ok := call.Args[len(call.Args)-1].(*ast.Ident); len(call.Args) != 3 || !ok || id.Name != "pre" {
						t.Errorf("%s: Store.Save must be passed the precondition pre", fset.Position(call.Pos()))
					}
				}
				return true
			})
		}
	}
	// The check must not pass by looking at nothing.
	for callee, callers := range allowed {
		for _, c := range callers {
			if !seen[callee][c] {
				t.Errorf("expected %s to call %s: the scan is out of date", c, callee)
			}
		}
	}
}

// FD-PR1-R4-02: the claim is checked again at the commit, after the audit
// wait. A delivery that outlives the lease commits nothing (forward or
// safety move), is retracted in the trail, and leaves the marker for the next
// owner.
func TestAuditWaitOutlivingTheLeaseCommitsNothing(t *testing.T) {
	t.Parallel()
	for _, to := range []Stage{StageObserve, StageRolledBack} {
		t.Run(string(to), func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			f := r.create(testSpec())
			var armed bool
			sink := &hookSink{inner: r.sink}
			sink.hook = func(e Event) {
				if armed && e.Type == EventFlightTransition && e.To == to {
					armed = false
					r.clk.Advance(DefaultLeaseTTL + time.Second)
				}
			}
			run := runnerWithSink(t, r, sink, 0)
			armed = true
			var err error
			if to == StageObserve {
				err = run.Start(bg, f.ID, "mchen", "go")
			} else {
				if err = run.Start(bg, f.ID, "mchen", "go"); err != nil {
					t.Fatal(err)
				}
				err = run.Rollback(bg, f.ID, "sam", "stop")
			}
			if !errors.Is(err, ErrLeaseLost) {
				t.Fatalf("got %v", err)
			}
			got := r.load(f.ID)
			if got.Stage == to || got.RollbackVerified {
				t.Fatalf("committed after the lease ran out: %+v", got)
			}
			if to == StageRolledBack && (got.Rollback == nil || len(got.Rollback.Done) != 2) {
				t.Fatalf("rollback marker lost: %+v", got.Rollback)
			}
			if r.sink.count(EventFlightTransitionAborted) != 1 {
				t.Fatalf("events: %v", r.sink.types())
			}
			// The next owner finishes the work.
			if to == StageRolledBack {
				if out, err := r.runner.Resume(bg, f.ID, "mchen", "recover"); err != nil || out != OutcomeRolledBack {
					t.Fatalf("recover: %v %v", out, err)
				}
				eq(t, r.stage(f.ID), StageRolledBack)
			}
		})
	}
}
