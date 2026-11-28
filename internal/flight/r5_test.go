// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// delayStore wraps a store and, for a save that armed selects, runs before
// inside Save, before delegating to the inner store (which takes its lock
// only then). That is time passing inside Save, or another runner getting in,
// after the runner made its last check.
type delayStore struct {
	Store
	mu     sync.Mutex
	armed  func(f *Flight) bool
	before func()
	fired  int
}

func (s *delayStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	s.mu.Lock()
	hit := s.armed != nil && s.armed(f)
	if hit {
		s.armed = nil
		s.fired++
	}
	before := s.before
	s.mu.Unlock()
	if hit && before != nil {
		before()
	}
	return s.Store.Save(ctx, f, pre)
}

func runnerOver(t *testing.T, r *rig, store Store) *Runner {
	t.Helper()
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: store, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// transitionEvents returns the attempt, completion and abort events for the
// transition into to.
func transitionEvents(s *recSink, to Stage) (attempts, completions, aborts []Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		if e.To != to {
			continue
		}
		switch e.Type {
		case EventFlightTransition:
			attempts = append(attempts, e)
		case EventFlightTransitionCompleted:
			completions = append(completions, e)
		case EventFlightTransitionAborted:
			aborts = append(aborts, e)
		default:
		}
	}
	return attempts, completions, aborts
}

// sameAttempt requires every event to carry one non-empty attempt ID.
func sameAttempt(t *testing.T, evs ...[]Event) string {
	t.Helper()
	id := ""
	for _, list := range evs {
		for _, e := range list {
			if e.AttemptID == "" || id != "" && e.AttemptID != id {
				t.Fatalf("attempt IDs differ or are empty: %q vs %q (%s)", id, e.AttemptID, e.Type)
			}
			id = e.AttemptID
		}
	}
	return id
}

// FD-PR1-R5-01: the claim, the lease expiry and the terminal freshness
// deadline are judged at the store's commit point, not before Save is called.
// Each case lets time pass, or another runner claim the flight, inside Save
// before the store takes its lock; the runner's own checks all passed. The
// store must refuse, nothing must be saved, the attempt must be retracted, and
// a later Resume (by the rig's other runner, on fresh data) must finish the
// move with a completion carrying the same attempt ID.
func TestStoreJudgesPreconditionsAtItsCommit(t *testing.T) {
	t.Parallel()
	type fault int
	const (
		staleSamples fault = iota // the samples expire inside Save, the lease holds
		leaseExpiry               // the lease expires inside Save, nobody takes over
		competing                 // the lease expires and another runner claims the flight
	)
	cases := []struct {
		name  string
		to    Stage
		fault fault
		want  error
	}{
		{"promotion/stale samples", StagePromoted, staleSamples, ErrNotEligible},
		{"promotion/lease expiry", StagePromoted, leaseExpiry, ErrLeaseLost},
		{"promotion/competing claim", StagePromoted, competing, ErrLeaseLost},
		{"rollback/lease expiry", StageRolledBack, leaseExpiry, ErrLeaseLost},
		{"rollback/competing claim", StageRolledBack, competing, ErrLeaseLost},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, f := observeReady(t, nil)
			ds := &delayStore{Store: r.store}
			run := runnerOver(t, r, ds)
			other := secondRunner(t, r, r.exec)
			ds.before = func() {
				switch tc.fault {
				case staleSamples:
					r.clk.Advance(90 * time.Second) // 1m-old samples pass the 2m limit; the 5m lease holds
				case leaseExpiry:
					r.clk.Advance(DefaultLeaseTTL + time.Second)
				case competing:
					r.clk.Advance(DefaultLeaseTTL + time.Second)
					_, release, err := other.claim(bg, f.ID)
					if err != nil {
						t.Errorf("the competing claim failed: %v", err)
						return
					}
					if err := release(); err != nil {
						t.Errorf("release: %v", err)
					}
				}
			}
			ds.armed = func(g *Flight) bool { return g.Stage == tc.to }
			var err error
			if tc.to == StagePromoted {
				err = run.Promote(bg, f.ID, "mchen", "go")
			} else {
				err = run.Rollback(bg, f.ID, "sam", "stop")
			}
			if ds.fired != 1 || !errors.Is(err, tc.want) || errors.Is(err, ErrSink) {
				t.Fatalf("fired=%d err=%v, want %v", ds.fired, err, tc.want)
			}
			if tc.fault == staleSamples {
				var te *TransitionError
				if !errors.As(err, &te) || !strings.Contains(err.Error(), "went stale before the commit") {
					t.Fatalf("not the guard's refusal: %v", err)
				}
			}
			got := r.load(f.ID)
			if got.Stage == tc.to || got.RollbackVerified || len(got.PendingCompletions) != 0 {
				t.Fatalf("committed at the store although the precondition failed: %s verified=%v pending=%v",
					got.Stage, got.RollbackVerified, got.PendingCompletions)
			}
			if tc.to == StagePromoted && (got.Stage != StageObserve || !got.Promoting) {
				t.Fatalf("promotion not resumable: %s promoting=%v", got.Stage, got.Promoting)
			}
			if tc.to == StageRolledBack && (got.Rollback == nil || len(got.Rollback.Done) != 2) {
				t.Fatalf("rollback marker lost: %+v", got.Rollback)
			}
			at, done, ab := transitionEvents(r.sink, tc.to)
			if len(at) != 1 || len(ab) != 1 || len(done) != 0 {
				t.Fatalf("trail: %d attempts, %d completions, %d aborts: %v", len(at), len(done), len(ab), r.sink.types())
			}
			id := sameAttempt(t, at, ab)
			// Another runner finishes the move on fresh data.
			want := OutcomePromoted
			if tc.to == StageRolledBack {
				want = OutcomeRolledBack
			}
			if out, err := r.runner.Resume(bg, f.ID, "mchen", "recover"); err != nil || out != want {
				t.Fatalf("recover: %v %v", out, err)
			}
			got = r.load(f.ID)
			if got.Stage != tc.to || len(got.PendingCompletions) != 0 || got.History[len(got.History)-1].AttemptID != id {
				t.Fatalf("recovered: %s pending=%v history=%+v", got.Stage, got.PendingCompletions, got.History)
			}
			at, done, _ = transitionEvents(r.sink, tc.to)
			if len(at) != 2 || len(done) != 1 || sameAttempt(t, at, done) != id {
				t.Fatalf("trail after recovery: %d attempts, %d completions", len(at), len(done))
			}
		})
	}
}

// FD-PR1-R5-01 at the storage boundary itself: MemoryStore evaluates the
// precondition under its lock with the time it reads there, and a refusal
// writes nothing.
func TestMemoryStorePreconditionAtTheBoundary(t *testing.T) {
	t.Parallel()
	clk := newClock()
	s := NewMemoryStore()
	f, err := New(testSpec(), clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	f.LeaseToken, f.LeaseEpoch, f.LeaseExpires = "runner#A", 3, clk.Now().Add(time.Minute)
	if err := s.Save(bg, f, Precondition{}); err != nil {
		t.Fatal(err)
	}
	mine := Precondition{Token: "runner#A", Epoch: 3, Clock: clk}
	try := func(name string, pre Precondition, want error) {
		t.Helper()
		before, _ := s.Load(bg, f.ID)
		g := before.Clone()
		g.Title = "changed"
		err := s.Save(bg, g, pre)
		after, _ := s.Load(bg, f.ID)
		switch {
		case want == nil && err != nil:
			t.Fatalf("%s: refused: %v", name, err)
		case want != nil && !errors.Is(err, want):
			t.Fatalf("%s: got %v, want %v", name, err, want)
		case want != nil && (after.Rev != before.Rev || after.Title != before.Title || g.Rev != before.Rev):
			t.Fatalf("%s: a refused save wrote: rev %d -> %d", name, before.Rev, after.Rev)
		case want == nil && after.Rev != before.Rev+1:
			t.Fatalf("%s: not saved", name)
		}
	}
	try("held, no deadline", mine, nil)
	withThrough := mine
	withThrough.Through = clk.Now()
	try("deadline is inclusive", withThrough, nil)
	withThrough.Through = clk.Now().Add(-time.Nanosecond)
	try("expired telemetry", withThrough, ErrNotEligible)
	other := mine
	other.Token = "runner#B"
	try("another token", other, ErrLeaseLost)
	older := mine
	older.Epoch = 2
	try("an older epoch", older, ErrLeaseLost)
	clk.Advance(time.Minute)
	try("lease expires at its instant", mine, ErrLeaseLost)
	try("a write without a claim ignores the lease", Precondition{}, nil)
	// A competing claim moves the revision: the stale writer conflicts.
	stale, _ := s.Load(bg, f.ID)
	cur := stale.Clone()
	cur.LeaseToken, cur.LeaseEpoch, cur.LeaseExpires = "runner#B", 4, clk.Now().Add(time.Minute)
	if err := s.Save(bg, cur, Precondition{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(bg, stale, Precondition{Token: "runner#B", Epoch: 4, Clock: clk}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	// With no clock the wall clock decides: the fake lease (in 2026) is long
	// past or far ahead, but a deadline in the past is past either way.
	if err := (Precondition{Through: time.Unix(0, 0)}).Check(cur, RealClock{}.Now()); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("wall clock: %v", err)
	}
	if !(Precondition{}).Empty() || (Precondition{Token: "x"}).Empty() || (Precondition{Through: clk.Now()}).Empty() {
		t.Fatal("Empty")
	}
	if got := (Precondition{}).now(); got.IsZero() {
		t.Fatal("nil clock reads no time")
	}
	if err := s.Save(bg, &Flight{ID: "nope"}, mine); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent: %v", err)
	}
}

// claimRecorder checks, for every save made by a run that carries a claim,
// that the claim itself is handed to the store as the precondition.
type claimRecorder struct {
	Store
	mu       sync.Mutex
	claimed  int
	through  int
	problems []string
}

func (s *claimRecorder) Save(ctx context.Context, f *Flight, pre Precondition) error {
	s.mu.Lock()
	if c, ok := claimFrom(ctx); ok {
		s.claimed++
		if pre.Token != c.token || pre.Epoch != c.epoch || pre.Clock == nil {
			s.problems = append(s.problems, string(f.Stage)+": claim not passed to the store")
		}
	} else if pre.Token != "" {
		s.problems = append(s.problems, "a precondition claim on a write without one")
	}
	if !pre.Through.IsZero() {
		s.through++
		if f.Stage != StagePromoted {
			s.problems = append(s.problems, "a deadline on a non-terminal write")
		}
	}
	s.mu.Unlock()
	return s.Store.Save(ctx, f, pre)
}

// Every save a run makes under a claim hands that claim (token and epoch) and
// a clock to the store, and the terminal promotion hands it the freshness
// deadline: the store, not the runner, has the last word.
func TestEveryClaimedSaveCarriesItsClaim(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	rec := &claimRecorder{Store: r.store}
	run := runnerOver(t, r, rec)
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if out, err := run.Watch(bg, f.ID); err != nil || out != OutcomeEligible {
		t.Fatalf("%v %v", out, err)
	}
	if err := run.Promote(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	g := r.create(func() Spec { s := testSpec(); s.ID = "FLT-2"; return s }())
	if err := run.Start(bg, g.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := run.Rollback(bg, g.ID, "sam", "stop"); err != nil {
		t.Fatal(err)
	}
	if len(rec.problems) > 0 || rec.claimed < 20 || rec.through != 1 {
		t.Fatalf("claimed=%d through=%d problems=%v", rec.claimed, rec.through, rec.problems)
	}
}

// sealSink records an event and then, for the events fail selects, answers
// with an error, as a ledger does that wrote the event and then could not
// answer in time.
type sealSink struct {
	inner *recSink
	mu    sync.Mutex
	fail  func(Event) bool
}

func (s *sealSink) Emit(ctx context.Context, e Event) error {
	err := s.inner.Emit(ctx, e)
	s.mu.Lock()
	f := s.fail
	s.mu.Unlock()
	if err == nil && f != nil && f(e) {
		return errors.New("sealed, then the response timed out")
	}
	return err
}

func (s *sealSink) set(f func(Event) bool) { s.mu.Lock(); s.fail = f; s.mu.Unlock() }

func oneStepSpec() Spec {
	s := testSpec()
	s.ID, s.OneStep, s.RequiresApproval, s.Gates, s.WatchWindow = "FLT-9", true, false, nil, 0
	s.Plan = s.Plan[:1]
	s.Plan[0].Canary = false
	return s
}

// FD-PR1-R5-02: the attempt of a forward move was recorded, but the sink's
// answer did not come (a timeout after the seal). The move is not committed,
// and the attempt is retracted even though the delivery "failed": the trail
// has attempt + abort and no success. A later Resume makes the same move with
// the same attempt ID, and the trail resolves it with a completion.
func TestForwardAttemptSealedThenTimedOutIsRetracted(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &sealSink{inner: r.sink}
	run := runnerWithSink(t, r, sink, 0)
	f := r.create(oneStepSpec())
	sink.set(func(e Event) bool { return e.Type == EventFlightTransition && e.To == StagePromoted })
	err := run.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrSink) {
		t.Fatalf("start: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StageDraft || len(got.PendingCompletions) != 0 {
		t.Fatalf("committed without an acknowledged attempt: %s %v", got.Stage, got.PendingCompletions)
	}
	at, done, ab := transitionEvents(r.sink, StagePromoted)
	if len(at) != 1 || len(ab) != 1 || len(done) != 0 || !strings.Contains(ab[0].Err, "not committed") {
		t.Fatalf("trail: %v", r.sink.types())
	}
	id := sameAttempt(t, at, ab)
	if id != AttemptID(got, StageDraft, StagePromoted) {
		t.Fatal("the attempt ID is not the flight's")
	}
	sink.set(nil)
	if out, err := run.Resume(bg, f.ID, "mchen", "again"); err != nil || out != OutcomePromoted {
		t.Fatalf("resume: %v %v", out, err)
	}
	at, done, _ = transitionEvents(r.sink, StagePromoted)
	if len(at) != 2 || len(done) != 1 || sameAttempt(t, at, done) != id {
		t.Fatalf("trail after resume: %v", r.sink.types())
	}
	if got := r.load(f.ID); got.Stage != StagePromoted || len(got.PendingCompletions) != 0 {
		t.Fatalf("after resume: %s %v", got.Stage, got.PendingCompletions)
	}
}

// FD-PR1-R5-02 for a safety move: the rollback's attempt was recorded and its
// answer timed out, so the move is committed anyway (safety does not wait for
// the sink), but the store then refuses the save. The attempt is retracted,
// the rollback marker stays, and the next run commits it with a completion.
func TestSafetyAttemptSealedThenStoreRefusesIsRetracted(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &sealSink{inner: r.sink}
	fs := &failSaveStore{Store: r.store}
	eng, err := NewEngine(allowAll, r.clk, sink)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: fs, Executor: r.exec, Metrics: r.met, Interval: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	sink.set(func(e Event) bool { return e.Type == EventFlightTransition && e.To == StageRolledBack })
	fs.on.Store(true)
	if err := run.Rollback(bg, f.ID, "sam", "stop"); err == nil || !errors.Is(err, ErrSink) {
		t.Fatalf("rollback: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage == StageRolledBack || got.Rollback == nil || len(got.PendingCompletions) != 0 {
		t.Fatalf("after the refused save: %s marker=%v pending=%v", got.Stage, got.Rollback != nil, got.PendingCompletions)
	}
	at, done, ab := transitionEvents(r.sink, StageRolledBack)
	if len(at) != 1 || len(ab) != 1 || len(done) != 0 {
		t.Fatalf("trail: %v", r.sink.types())
	}
	id := sameAttempt(t, at, ab)
	sink.set(nil)
	fs.on.Store(false)
	if out, err := r.runner.Resume(bg, f.ID, "mchen", "recover"); err != nil || out != OutcomeRolledBack {
		t.Fatalf("recover: %v %v", out, err)
	}
	at, done, _ = transitionEvents(r.sink, StageRolledBack)
	if len(at) != 2 || len(done) != 1 || sameAttempt(t, at, done) != id {
		t.Fatalf("trail after recovery: %v", r.sink.types())
	}
}

// FD-PR1-R5-02: the commit succeeded but its completion could not be
// delivered. The flight record keeps the completion pending, and the next
// operation of another runner delivers it and clears the marker, even on a
// flight that has ended.
func TestPendingCompletionIsDeliveredByTheNextRunner(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &recSink{fail: failOn(EventFlightTransitionCompleted)}
	run := runnerWithSink(t, r, sink, 0)
	f := r.create(oneStepSpec())
	err := run.Start(bg, f.ID, "mchen", "go")
	if !errors.Is(err, ErrSink) {
		t.Fatalf("start: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StagePromoted || len(got.PendingCompletions) != 1 {
		t.Fatalf("after the commit: %s pending=%v", got.Stage, got.PendingCompletions)
	}
	p := got.PendingCompletions[0]
	if p.AttemptID != got.History[len(got.History)-1].AttemptID || p.From != StageDraft || p.To != StagePromoted || p.Actor != "mchen" {
		t.Fatalf("pending completion: %+v", p)
	}
	// The other runner's operation on the (terminal) flight delivers it.
	if _, err := r.runner.Watch(bg, f.ID); err != nil {
		t.Fatalf("watch: %v", err)
	}
	_, done, _ := transitionEvents(r.sink, StagePromoted)
	if len(done) != 1 || done[0].AttemptID != p.AttemptID || done[0].Actor != "mchen" || done[0].From != StageDraft {
		t.Fatalf("completion: %+v", done)
	}
	if got := r.load(f.ID); len(got.PendingCompletions) != 0 {
		t.Fatalf("marker not cleared: %v", got.PendingCompletions)
	}
	// Once cleared, nothing is delivered again.
	if _, err := r.runner.Watch(bg, f.ID); err != nil {
		t.Fatal(err)
	}
	if _, done, _ := transitionEvents(r.sink, StagePromoted); len(done) != 1 {
		t.Fatalf("delivered twice: %d", len(done))
	}
}

// conflictOnce makes the first save into a given stage fail with a revision
// conflict, as if another writer had moved the revision.
type conflictOnce struct {
	Store
	mu   sync.Mutex
	to   Stage
	done bool
}

func (s *conflictOnce) Save(ctx context.Context, f *Flight, pre Precondition) error {
	s.mu.Lock()
	hit := !s.done && f.Stage == s.to
	if hit {
		s.done = true
	}
	s.mu.Unlock()
	if hit {
		return ErrConflict
	}
	return s.Store.Save(ctx, f, pre)
}

// FD-PR1-R5-02: a store conflict after an acknowledged attempt. The try is
// retracted and retried; the retry carries the same attempt ID and commits,
// so the trail reads attempt, abort, attempt, completion for one ID, and the
// completion (which only follows a commit) decides it.
func TestConflictAfterAcknowledgedAttemptKeepsTheAttemptID(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	cs := &conflictOnce{Store: r.store, to: StageCanary}
	run := runnerOver(t, r, cs)
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	at, done, ab := transitionEvents(r.sink, StageCanary)
	if len(at) != 2 || len(ab) != 1 || len(done) != 1 {
		t.Fatalf("trail: %v", r.sink.types())
	}
	id := sameAttempt(t, at, ab, done)
	got := r.load(f.ID)
	if got.History[len(got.History)-2].AttemptID != id && got.History[len(got.History)-1].AttemptID != id {
		t.Fatalf("history: %+v", got.History)
	}
	var order []EventType
	for _, e := range r.sink.events {
		if e.AttemptID == id {
			order = append(order, e.Type)
		}
	}
	eq(t, order, []EventType{EventFlightTransition, EventFlightTransitionAborted, EventFlightTransition, EventFlightTransitionCompleted})
}

// Attempt IDs are stable for one move of one flight record and differ for
// any other move, flight or record.
func TestAttemptIDIdentity(t *testing.T) {
	t.Parallel()
	a := &Flight{ID: "FLT-1", AuditNonce: "n1"}
	id := AttemptID(a, StageDraft, StageCanary)
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" || id != AttemptID(a.Clone(), StageDraft, StageCanary) {
		t.Fatalf("id %q", id)
	}
	for _, other := range []string{
		AttemptID(a, StageCanary, StageObserve),
		AttemptID(a, StageDraft, StageFailed),
		AttemptID(&Flight{ID: "FLT-2", AuditNonce: "n1"}, StageDraft, StageCanary),
		AttemptID(&Flight{ID: "FLT-1", AuditNonce: "n2"}, StageDraft, StageCanary),
		AttemptID(&Flight{ID: "FLT-1n", AuditNonce: "1"}, StageDraft, StageCanary), // no ambiguity at the joins
	} {
		if other == id {
			t.Fatal("attempt IDs collide")
		}
	}
	// Create gives the stored record a nonce and leaves the caller's draft as
	// it was, so the same value can be offered again (and is refused as taken).
	r := newRig(t, nil)
	f, err := New(testSpec(), r.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.runner.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	if f.AuditNonce != "" || r.load(f.ID).AuditNonce == "" {
		t.Fatalf("nonce: caller %q, stored %q", f.AuditNonce, r.load(f.ID).AuditNonce)
	}
	if err := r.runner.Create(bg, f); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	for _, mod := range []func(*Flight){
		func(g *Flight) { g.AuditNonce = "chosen" },
		func(g *Flight) { g.PendingCompletions = []Completion{{AttemptID: "x"}} },
	} {
		g, _ := New(func() Spec { s := testSpec(); s.ID = "FLT-3"; return s }(), r.clk.Now())
		mod(g)
		if err := r.runner.Create(bg, g); !errors.Is(err, ErrInvalid) {
			t.Fatalf("preset audit state accepted: %v", err)
		}
	}
}

// freshThrough is gatesFresh as a deadline: the last instant at which every
// gate is still fresh, under each gate's own MaxAge, and never for a gate that
// is not ok or has no sample. refusedAtCommit names the guard whose deadline
// passed, and leaves other store errors alone.
func TestFreshnessDeadline(t *testing.T) {
	t.Parallel()
	opts := EvalOptions{MaxSampleAge: 2 * time.Minute}
	g := func(at time.Time, maxAge time.Duration, st GateStatus) Gate {
		return Gate{Name: "g", Status: st, LastSample: at, MaxAge: maxAge}
	}
	if _, ok := freshThrough(nil, opts); ok {
		t.Fatal("no gates is never fresh")
	}
	if _, ok := freshThrough([]Gate{g(t0, 0, GateWarn)}, opts); ok {
		t.Fatal("a gate in warning is never fresh")
	}
	if _, ok := freshThrough([]Gate{g(time.Time{}, 0, GateOK)}, opts); ok {
		t.Fatal("a gate with no sample is never fresh")
	}
	gates := []Gate{g(t0, 0, GateOK), g(t0.Add(30*time.Second), time.Minute, GateOK)}
	through, ok := freshThrough(gates, opts)
	if !ok || !through.Equal(t0.Add(90*time.Second)) {
		t.Fatalf("through %v %v", through, ok)
	}
	for _, d := range []time.Duration{30 * time.Second, 90 * time.Second, 90*time.Second + 1} { // from the newest sample on (before it, gatesFresh refuses a future date)
		if gatesFresh(gates, t0.Add(d), opts) != !t0.Add(d).After(through) {
			t.Fatalf("freshThrough and gatesFresh disagree at +%v", d)
		}
	}
	guard := commitGuard{
		through: func(*Flight) (time.Time, bool) { return through, true },
		refusal: func() error { return errors.New("the guard refused") },
	}
	none := commitGuard{through: func(*Flight) (time.Time, bool) { return time.Time{}, false }, refusal: guard.refusal}
	stale := fmt.Errorf("%w: past", ErrNotEligible)
	if err := refusedAtCommit(stale, &Flight{}, []commitGuard{none, guard}); !strings.Contains(err.Error(), "the guard refused") || !errors.Is(err, ErrNotEligible) {
		t.Fatalf("refusal: %v", err)
	}
	if err := refusedAtCommit(stale, &Flight{}, []commitGuard{none}); !errors.Is(err, ErrNotEligible) || strings.Contains(err.Error(), "guard") {
		t.Fatalf("no guard with a deadline: %v", err)
	}
	if err := refusedAtCommit(ErrLeaseLost, &Flight{}, []commitGuard{guard}); !errors.Is(err, ErrLeaseLost) || strings.Contains(err.Error(), "guard") {
		t.Fatalf("other errors pass through: %v", err)
	}
	if _, err := commitCheck(writeAs{}, time.Time{}, &Flight{}, t0, []commitGuard{none}); err == nil {
		t.Fatal("a guard with no deadline must refuse")
	}
}

// Found by TestRunnerInvariantsUnderFaults (invariant f) during the R5 work: a
// completion stuck behind an audit outage must never disarm a safety path.
// Every completion delivery fails here, so every committed transition leaves
// a pending marker; a breach must still roll the flight back.
func TestStuckCompletionDoesNotDisarmRollback(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &recSink{fail: failOn(EventFlightTransitionCompleted)}
	run := runnerWithSink(t, r, sink, 0)
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrSink) {
		t.Fatalf("start: %v", err)
	}
	for range 4 {
		if r.stage(f.ID) == StageObserve {
			break
		}
		if _, err := run.Resume(bg, f.ID, "mchen", "go on"); !errors.Is(err, ErrSink) {
			t.Fatalf("resume: %v", err)
		}
	}
	got := r.load(f.ID)
	if got.Stage != StageObserve || len(got.PendingCompletions) == 0 {
		t.Fatalf("setup: %s pending=%v", got.Stage, got.PendingCompletions)
	}
	r.met.gen = func(now time.Time, _ int) ([]Sample, error) { return breachSamples(now), nil }
	out, err := run.Watch(bg, f.ID)
	if out != OutcomeRolledBack || !rolledBack(r.load(f.ID)) {
		t.Fatalf("a breach behind a stuck completion was not rolled back: %v %v (stage %s)", out, err, r.stage(f.ID))
	}
	if !errors.Is(err, ErrSink) || errors.Is(err, ErrRollbackPending) {
		t.Fatalf("the audit failure must be reported, and only that: %v", err)
	}
}
