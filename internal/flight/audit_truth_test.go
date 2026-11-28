// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

// The audit truth rule beyond transitions: approvals, holds and releases are
// audited as attempts with completions and aborts, and an abort whose own
// delivery fails is kept (in the record, or by the runner until it can write
// the record) and delivered later.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// recordEventsOf returns the attempt, completion and abort events of one
// record kind in the sink, in order.
func recordEventsOf(s *recSink, rec string) (attempts, completions, aborts []Event) {
	evs := ClaimingEvents()[rec]
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.events {
		switch e.Type {
		case evs.Attempt:
			attempts = append(attempts, e)
		case evs.Completed:
			completions = append(completions, e)
		case evs.Aborted:
			aborts = append(aborts, e)
		default:
		}
	}
	return attempts, completions, aborts
}

// saveFails makes saves that match fail with a store error while on.
type saveFails struct {
	Store
	on    atomic.Bool
	match func(*Flight) bool
}

func (s *saveFails) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if s.on.Load() && (s.match == nil || s.match(f)) {
		return errors.New("disk full")
	}
	return s.Store.Save(ctx, f, pre)
}

// An approval whose attempt was recorded but not acknowledged is not
// committed and is retracted; the retry of the same request carries the same
// attempt ID and gets a completion.
func TestApprovalAttemptSealedThenTimedOut(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &sealSink{inner: r.sink}
	run := runnerWithSink(t, r, sink, 0)
	spec := testSpec()
	f, err := New(spec, r.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Create(bg, f); err != nil {
		t.Fatal(err)
	}
	sink.set(func(e Event) bool { return e.Type == EventFlightApproved })
	if err := run.Approve(bg, f.ID, "sam", "reviewed"); !errors.Is(err, ErrSink) {
		t.Fatalf("approve: %v", err)
	}
	if got := r.load(f.ID); got.ApprovedBy != "" || len(got.PendingEvents) != 0 {
		t.Fatalf("approved without an acknowledged attempt: %+v", got)
	}
	at, done, ab := recordEventsOf(r.sink, EventApprove)
	if len(at) != 1 || len(ab) != 1 || len(done) != 0 {
		t.Fatalf("trail: %v", r.sink.types())
	}
	id := sameAttempt(t, at, ab)
	sink.set(nil)
	if err := run.Approve(bg, f.ID, "sam", "reviewed"); err != nil {
		t.Fatal(err)
	}
	at, done, _ = recordEventsOf(r.sink, EventApprove)
	if len(at) != 2 || len(done) != 1 || sameAttempt(t, at, done) != id {
		t.Fatalf("trail after retry: %v", r.sink.types())
	}
	got := r.load(f.ID)
	if got.ApprovedBy != "sam" || len(got.PendingEvents) != 0 || got.History[len(got.History)-1].AttemptID != id {
		t.Fatalf("after retry: %+v", got)
	}
}

// A release (forward) and an operator hold (safety) whose save the store
// refuses: nothing is committed, the hold is retracted even though it was
// installed, and the release's attempt is retracted. A committed hold gets a
// completion.
func TestHoldAndReleaseAttemptsFollowTheirWrite(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	fs := &saveFails{Store: r.store}
	run, err := NewRunner(RunnerConfig{Engine: r.eng, Store: fs, Executor: r.exec, Metrics: r.met})
	if err != nil {
		t.Fatal(err)
	}
	f := r.create(testSpec())
	fs.on.Store(true)
	if err := run.Hold(bg, f.ID, "sam", "look"); err == nil {
		t.Fatal("hold saved on a failing store")
	}
	if r.load(f.ID).Held {
		t.Fatal("held")
	}
	at, done, ab := recordEventsOf(r.sink, EventHold)
	if len(at) != 1 || len(ab) != 1 || len(done) != 0 || ab[0].AttemptID != at[0].AttemptID {
		t.Fatalf("refused hold: %v", r.sink.types())
	}
	fs.on.Store(false)
	if err := run.Hold(bg, f.ID, "sam", "look"); err != nil {
		t.Fatal(err)
	}
	if _, done, _ := recordEventsOf(r.sink, EventHold); len(done) != 1 {
		t.Fatalf("committed hold: %v", r.sink.types())
	}
	fs.on.Store(true)
	if err := run.Release(bg, f.ID, "sam", "ok"); err == nil || !r.load(f.ID).Held {
		t.Fatalf("release on a failing store: %v", err)
	}
	at, done, ab = recordEventsOf(r.sink, EventRelease)
	if len(at) != 1 || len(ab) != 1 || len(done) != 0 {
		t.Fatalf("refused release: %v", r.sink.types())
	}
	fs.on.Store(false)
	if err := run.Release(bg, f.ID, "sam", "ok"); err != nil || r.load(f.ID).Held {
		t.Fatalf("release: %v", err)
	}
	at, done, _ = recordEventsOf(r.sink, EventRelease)
	if len(done) != 1 || sameAttempt(t, at, done) == "" {
		t.Fatalf("committed release: %v", r.sink.types())
	}
	if len(r.load(f.ID).PendingEvents) != 0 {
		t.Fatalf("left pending: %v", r.load(f.ID).PendingEvents)
	}
}

// failingAborts is a sink whose abort deliveries fail while on.
type failingAborts struct {
	inner *recSink
	on    atomic.Bool
}

func (s *failingAborts) Emit(ctx context.Context, e Event) error {
	if s.on.Load() && claimKindOf(e.Type) == "abort" {
		return errors.New("audit down for aborts")
	}
	return s.inner.Emit(ctx, e)
}

func claimKindOf(t EventType) string {
	for _, evs := range ClaimingEvents() {
		switch t {
		case evs.Attempt:
			return "attempt"
		case evs.Completed:
			return "done"
		case evs.Aborted:
			return "abort"
		default:
		}
	}
	return ""
}

// The store refuses a transition after its attempt was acknowledged, and the
// abort cannot be delivered either. The runner writes the abort into the
// flight record (an audit-only write), and the next operation, by another
// runner, delivers it and clears it.
func TestUndeliveredAbortIsRecordedThenDelivered(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	sink := &failingAborts{inner: r.sink}
	fs := &saveFails{Store: r.store, match: func(f *Flight) bool { return f.Stage == StageCanary }}
	eng, err := NewEngine(allowAll, r.clk, sink)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: fs, Executor: r.exec, Metrics: r.met})
	if err != nil {
		t.Fatal(err)
	}
	f := r.create(testSpec())
	sink.on.Store(true)
	fs.on.Store(true)
	if err := run.Start(bg, f.ID, "mchen", "go"); !errors.Is(err, ErrSink) {
		t.Fatalf("start: %v", err)
	}
	got := r.load(f.ID)
	if got.Stage != StageDraft || len(got.PendingEvents) != 1 || got.PendingEvents[0].Type != EventFlightTransitionAborted {
		t.Fatalf("abort not recorded: %s %+v", got.Stage, got.PendingEvents)
	}
	at, _, ab := transitionEvents(r.sink, StageCanary)
	if len(at) != 1 || len(ab) != 0 || got.PendingEvents[0].AttemptID != at[0].AttemptID || got.PendingEvents[0].Err == "" {
		t.Fatalf("trail %v, pending %+v", r.sink.types(), got.PendingEvents)
	}
	if run.hasQueued(f.ID) {
		t.Fatal("still queued after it was recorded")
	}
	sink.on.Store(false)
	fs.on.Store(false)
	// The other runner's next operation delivers it.
	if _, err := r.runner.Resume(bg, f.ID, "mchen", "look"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("resume: %v", err)
	}
	_, _, ab = transitionEvents(r.sink, StageCanary)
	if len(ab) != 1 || ab[0].AttemptID != at[0].AttemptID || ab[0].Actor != "mchen" {
		t.Fatalf("abort not delivered: %v", r.sink.types())
	}
	if got := r.load(f.ID); len(got.PendingEvents) != 0 {
		t.Fatalf("not cleared: %v", got.PendingEvents)
	}
}

// downStore refuses every save while on.
type downStore struct {
	Store
	on atomic.Bool
}

func (s *downStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if s.on.Load() {
		return errors.New("store down")
	}
	return s.Store.Save(ctx, f, pre)
}

// With the store down, the abort can be neither delivered nor recorded. The
// runner keeps it and writes it with its next successful write of the
// flight; if the same request then commits, the abort is dropped, not sent.
func TestUndeliveredAbortWaitsForTheNextWrite(t *testing.T) {
	t.Parallel()
	for _, commitLater := range []bool{false, true} {
		t.Run(map[bool]string{false: "recorded", true: "dropped"}[commitLater], func(t *testing.T) {
			t.Parallel()
			r := newRig(t, nil)
			sink := &failingAborts{inner: r.sink}
			ds := &downStore{Store: r.store}
			eng, err := NewEngine(allowAll, r.clk, sink)
			if err != nil {
				t.Fatal(err)
			}
			run, err := NewRunner(RunnerConfig{Engine: eng, Store: ds, Executor: r.exec, Metrics: r.met})
			if err != nil {
				t.Fatal(err)
			}
			f := r.create(testSpec())
			sink.on.Store(true)
			ds.on.Store(true)
			if err := run.Hold(bg, f.ID, "sam", "look"); err == nil {
				t.Fatal("hold on a down store")
			}
			if !run.hasQueued(f.ID) || len(r.load(f.ID).PendingEvents) != 0 {
				t.Fatalf("queued=%v pending=%v", run.hasQueued(f.ID), r.load(f.ID).PendingEvents)
			}
			_, _, ab := recordEventsOf(r.sink, EventHold)
			if len(ab) != 0 {
				t.Fatal("delivered")
			}
			ds.on.Store(false)
			sink.on.Store(false)
			if commitLater {
				// The same request again, at the same point: the same attempt
				// ID commits, and the queued abort is dropped.
				if err := run.Hold(bg, f.ID, "sam", "look"); err != nil {
					t.Fatal(err)
				}
				if run.hasQueued(f.ID) || len(r.load(f.ID).PendingEvents) != 0 {
					t.Fatalf("queued=%v pending=%v", run.hasQueued(f.ID), r.load(f.ID).PendingEvents)
				}
				at, done, ab := recordEventsOf(r.sink, EventHold)
				if len(ab) != 0 || len(done) != 1 || sameAttempt(t, at, done) == "" {
					t.Fatalf("trail: %v", r.sink.types())
				}
				return
			}
			// Any write of this runner carries it: here the claim of a resume.
			if _, err := run.Resume(bg, f.ID, "mchen", "look"); !errors.Is(err, ErrWrongStage) {
				t.Fatalf("resume: %v", err)
			}
			if run.hasQueued(f.ID) || len(r.load(f.ID).PendingEvents) != 0 {
				t.Fatalf("queued=%v pending=%v", run.hasQueued(f.ID), r.load(f.ID).PendingEvents)
			}
			at, _, ab := recordEventsOf(r.sink, EventHold)
			if len(ab) != 1 || ab[0].AttemptID != at[0].AttemptID {
				t.Fatalf("trail: %v", r.sink.types())
			}
		})
	}
}

// Stable attempt IDs for operator records: the same request at the same
// point has the same ID; another actor, reason or position has another.
func TestRecordAttemptIDs(t *testing.T) {
	t.Parallel()
	f := &Flight{ID: "FLT-1", AuditNonce: "n", Stage: StageObserve}
	id := recordAttemptID(f, EventHold, "sam", "look")
	if id != recordAttemptID(f.Clone(), EventHold, "sam", "look") || len(id) != 32 {
		t.Fatal("unstable")
	}
	g := f.Clone()
	g.History = append(g.History, Transition{})
	for _, other := range []string{
		recordAttemptID(f, EventRelease, "sam", "look"),
		recordAttemptID(f, EventHold, "kim", "look"),
		recordAttemptID(f, EventHold, "sam", "other"),
		recordAttemptID(g, EventHold, "sam", "look"),
		AttemptID(f, StageObserve, StageObserve),
	} {
		if other == id {
			t.Fatal("collision")
		}
	}
	if len(ClaimingEvents()) != 4 {
		t.Fatal("claiming records")
	}
}

// Found by TestRunnerInvariantsUnderFaults (invariant g) during this work: an
// abort must not overrun a lease that is still live. Here an automatic hold's
// attempt takes the run to the edge of its lease budget and the store refuses
// the save. The abort does not fit, so it is not sent then: it is recorded,
// and sent only once the run has renewed its lease. The run never loses it.
func TestAbortWaitsFitInsideALiveLease(t *testing.T) {
	t.Parallel()
	r := newRig(t, nil)
	fs := &saveFails{Store: r.store, match: func(f *Flight) bool { return f.Held }}
	hs := &hookSink{inner: r.sink}
	eng, err := NewEngine(allowAll, r.clk, hs)
	if err != nil {
		t.Fatal(err)
	}
	run, err := NewRunner(RunnerConfig{Engine: eng, Store: fs, Executor: r.exec, Metrics: r.met})
	if err != nil {
		t.Fatal(err)
	}
	f := r.create(testSpec())
	if err := run.Start(bg, f.ID, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	var live bool
	var leftAtAbort []time.Duration
	err = run.withLease(bg, f.ID, func(ctx context.Context) error {
		b := budgetFrom(ctx)
		hs.hook = func(e Event) {
			switch e.Type {
			case EventFlightHeld:
				r.clk.Advance(b.left() - b.margin/2) // the attempt used the budget up
				fs.on.Store(true)
			case EventFlightHeldAborted:
				fs.on.Store(false)
				leftAtAbort = append(leftAtAbort, b.left())
			default:
			}
		}
		herr := run.autoHold(ctx, f.ID, "gate data unknown")
		hs.hook = nil
		live = b.left() > 0
		return herr
	})
	if errors.Is(err, ErrLeaseLost) || !live {
		t.Fatalf("err=%v, lease still live=%v", err, live)
	}
	if len(leftAtAbort) != 1 || leftAtAbort[0] < DefaultLeaseTTL/2 {
		t.Fatalf("the abort was sent with %v of lease left (want a renewed lease)", leftAtAbort)
	}
	got := r.load(f.ID)
	if got.Held || len(got.PendingEvents) != 0 {
		t.Fatalf("held %v, pending %+v", got.Held, got.PendingEvents)
	}
}
