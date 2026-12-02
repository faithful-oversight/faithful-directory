// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flightaudit

// FD-PR1-R5-02 against the real thing: the flight runner, this package's
// sink, FromLedger and an audit.Ledger that signs a checkpoint after every
// event. The ledger seals an event before it calls its checkpoint callback,
// and the callback runs inside Append, so a callback that is slow holds up
// the answer to an event that is already sealed. That is the "timed out after
// the seal" case: the runner sees a failed delivery for an event the ledger
// holds. Each test reads the sealed ledger back and resolves every attempt by
// its request ID.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

// waitLimit bounds every wait of these tests on the ledger or on a goroutine
// it started. It only guards against a hang; nothing depends on it in time.
const waitLimit = 30 * time.Second

// errAnswerLost is what the fixture answers for the event it holds: the
// ledger sealed it, and the answer never came back to the caller in time.
var errAnswerLost = errors.New("ledger sealed the event, then its answer was lost (simulated)")

// realLedger is an audit.Ledger whose checkpoint callback can be made to
// block after a chosen event was sealed.
//
// The lost answer is produced by the fixture itself, not by the runner's
// audit timeout: Append runs the held event's append in the background, waits
// for proof that the ledger sealed it (its checkpoint callback, which runs
// only after the seal, has been entered for that very event), and then
// answers errAnswerLost. So the deliberately delayed response never depends
// on scheduling, and every other append keeps the runner's ordinary, generous
// timeout.
type realLedger struct {
	t     *testing.T
	store *audit.MemoryStore
	l     *audit.Ledger

	last    atomic.Pointer[audit.Event] // the event being appended
	mu      sync.Mutex
	hold    func(audit.Event) bool // hold the answer of the next matching event once
	armed   string                 // event ID of the held event, until its callback starts
	held    chan struct{}          // closed when the held event's callback starts (proof of seal)
	release chan struct{}
	late    sync.WaitGroup
	fail    func(audit.Event) bool // refuse before the ledger: nothing sealed
}

func newRealLedger(t *testing.T) *realLedger {
	t.Helper()
	signer, err := audit.NewEd25519Signer("k1", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	pseud, err := audit.NewPseudonymizer("p1", key)
	if err != nil {
		t.Fatal(err)
	}
	rl := &realLedger{t: t, store: audit.NewMemoryStore(), release: make(chan struct{}), held: make(chan struct{})}
	rl.l, err = audit.Open(context.Background(), audit.Config{
		Store: rl.store, Signer: signer, Pseudonymizer: pseud, Clock: audit.NewManualClock(at),
		CheckpointEvery: 1, CheckpointInterval: -1,
		OnCheckpoint: rl.onCheckpoint,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rl.unblock()
		rl.waitLate()
	})
	return rl
}

func (rl *realLedger) onCheckpoint(audit.Checkpoint) {
	e := rl.last.Load()
	rl.mu.Lock()
	hit := e != nil && rl.armed != "" && e.EventID == rl.armed
	if hit {
		rl.armed = ""
	}
	rl.mu.Unlock()
	if !hit {
		return
	}
	close(rl.held)
	<-rl.release
}

func (rl *realLedger) unblock() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	select {
	case <-rl.release:
	default:
		close(rl.release)
	}
}

// waitLate waits, bounded, for the held append to finish once released.
func (rl *realLedger) waitLate() {
	done := make(chan struct{})
	go func() { rl.late.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(waitLimit):
		rl.t.Errorf("the held append did not finish within %s after its release; trail %v", waitLimit, rl.summary(context.Background()))
	}
}

// waitHeld waits, bounded, for the proof that the held event was sealed.
func (rl *realLedger) waitHeld(t *testing.T) {
	t.Helper()
	select {
	case <-rl.held:
	case <-time.After(waitLimit):
		t.Fatalf("no held event was sealed within %s; trail %v", waitLimit, rl.summary(context.Background()))
	}
}

// Append implements Appender: it goes through FromLedger, as production does.
func (rl *realLedger) Append(ctx context.Context, e audit.Event) error {
	rl.mu.Lock()
	hold := rl.hold != nil && rl.hold(e)
	fail := !hold && rl.fail != nil && rl.fail(e)
	if hold {
		rl.hold, rl.armed = nil, e.EventID
	}
	rl.mu.Unlock()
	if fail {
		return errors.New("ledger unavailable")
	}
	rl.last.Store(&e)
	if !hold {
		return FromLedger(rl.l).Append(ctx, e)
	}
	res := make(chan error, 1)
	rl.late.Add(1)
	go func() {
		defer rl.late.Done()
		res <- FromLedger(rl.l).Append(context.WithoutCancel(ctx), e)
	}()
	select {
	case <-rl.held:
		return errAnswerLost
	case err := <-res:
		rl.t.Errorf("the event to hold (%s %s) was answered before its seal could be held: %v", e.Action, e.Status, err)
		return fmt.Errorf("fixture: event not held: %w", err)
	case <-time.After(waitLimit):
		rl.t.Errorf("the event to hold (%s %s) was not sealed within %s; trail %v", e.Action, e.Status, waitLimit, rl.summary(ctx))
		return errors.New("fixture: seal not observed")
	}
}

func (rl *realLedger) holdAfterSeal(f func(audit.Event) bool) {
	rl.mu.Lock()
	rl.hold = f
	rl.mu.Unlock()
}

// failWhile refuses matching events, before the ledger, until stopFailing.
func (rl *realLedger) failWhile(f func(audit.Event) bool) {
	rl.mu.Lock()
	rl.fail = f
	rl.mu.Unlock()
}

func (rl *realLedger) stopFailing() { rl.failWhile(nil) }

// summary lists what the ledger has sealed, for diagnostics.
func (rl *realLedger) summary(ctx context.Context) []string {
	var out []string
	_ = rl.store.ReadEvents(ctx, func(e audit.Event) error {
		out = append(out, fmt.Sprintf("%s/%s/%.8s", e.Action, e.Status, e.Correlation.RequestID))
		return nil
	})
	return out
}

// trail returns the statuses the ledger sealed for action, per request ID,
// in order.
func (rl *realLedger) trail(action audit.Action) map[string][]audit.Status {
	rl.t.Helper()
	out := map[string][]audit.Status{}
	err := rl.store.ReadEvents(context.Background(), func(e audit.Event) error {
		if e.Action == action {
			out[e.Correlation.RequestID] = append(out[e.Correlation.RequestID], e.Status)
		}
		return nil
	})
	if err != nil {
		rl.t.Fatal(err)
	}
	return out
}

// resolve is how a reader decides an attempt from the sealed trail: Success
// means committed (whatever else is there); otherwise Failure means not
// committed; Pending alone means unresolved.
func resolve(statuses []audit.Status) audit.Status {
	switch {
	case slices.Contains(statuses, audit.StatusSuccess):
		return audit.StatusSuccess
	case slices.Contains(statuses, audit.StatusFailure):
		return audit.StatusFailure
	default:
		return audit.StatusPending
	}
}

type flightClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *flightClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *flightClock) NewTicker(time.Duration) flight.Ticker {
	ch := make(chan time.Time)
	close(ch)
	return closedTicker{ch}
}

type closedTicker struct{ ch chan time.Time }

func (t closedTicker) C() <-chan time.Time { return t.ch }
func (closedTicker) Stop()                 {}

type dirExec struct {
	mu        sync.Mutex
	state     map[string]bool
	verifyBad bool
}

func (x *dirExec) Apply(_ context.Context, s flight.Step) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.state[s.ID] = true
	return nil
}

func (x *dirExec) Rollback(_ context.Context, s flight.Step) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.state[s.ID] = false
	return nil
}

func (x *dirExec) Verify(_ context.Context, s flight.Step) (bool, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.verifyBad && x.state[s.ID] {
		x.verifyBad = false
		return false, nil // the first read-back fails: automatic rollback
	}
	return x.state[s.ID], nil
}

type healthyMetrics struct{ clk *flightClock }

func (m healthyMetrics) Samples(context.Context, []string) ([]flight.Sample, error) {
	return []flight.Sample{{Metric: "m", Value: 0, At: m.clk.Now()}}, nil
}

// refusingStore makes the next save into a chosen stage fail with err.
type refusingStore struct {
	flight.Store
	mu    sync.Mutex
	to    flight.Stage
	match func(*flight.Flight) bool // instead of to, when set
	err   error
}

func (s *refusingStore) refuseNext(match func(*flight.Flight) bool, err error) {
	s.mu.Lock()
	s.match, s.err = match, err
	s.mu.Unlock()
}

func (s *refusingStore) Save(ctx context.Context, f *flight.Flight, pre flight.Precondition) error {
	s.mu.Lock()
	err := s.err
	hit := err != nil && (s.match == nil && f.Stage == s.to || s.match != nil && s.match(f))
	if hit {
		s.err = nil
	}
	s.mu.Unlock()
	if hit {
		return err
	}
	return s.Store.Save(ctx, f, pre)
}

type world struct {
	t     *testing.T
	led   *realLedger
	clk   *flightClock
	exec  *dirExec
	store *refusingStore
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return &world{t: t, led: newRealLedger(t), clk: &flightClock{now: at}, exec: &dirExec{state: map[string]bool{}},
		store: &refusingStore{Store: flight.NewMemoryStore()}}
}

// runner builds a separately constructed runner (its own engine and sink, as
// another process would have) over the shared ledger, store and executor.
func (w *world) runner() *flight.Runner {
	w.t.Helper()
	s, _ := newSink(w.t, func(c *Config) { c.Appender = w.led })
	eng, err := flight.NewEngine(allow{}, w.clk, s)
	if err != nil {
		w.t.Fatal(err)
	}
	run, err := flight.NewRunner(flight.RunnerConfig{Engine: eng, Store: w.store, Executor: w.exec, Metrics: healthyMetrics{w.clk},
		Interval: 10 * time.Second, LeaseTTL: 5 * time.Minute, AuditTimeout: 30 * time.Second})
	if err != nil {
		w.t.Fatal(err)
	}
	return run
}

func (w *world) oneStep(run *flight.Runner) *flight.Flight { return w.oneStepApproval(run, false) }

func (w *world) oneStepApproval(run *flight.Runner, approval bool) *flight.Flight {
	w.t.Helper()
	f, err := flight.New(flight.Spec{
		ID: "FLT-501", Kind: flight.KindDirectory, Title: "set one attribute", IntentID: "INT-014", IntentVersion: 12, CorrelationID: "FD-501",
		Plan:      []flight.Step{{ID: "s1", Target: "CN=x", Operation: "op", InverseOp: "inv"}},
		CreatedBy: "mchen", OneStep: true, RequiresApproval: approval}, at)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := run.Create(context.Background(), f); err != nil {
		w.t.Fatal(err)
	}
	return f
}

func (w *world) stage(id string) *flight.Flight {
	w.t.Helper()
	f, err := w.store.Load(context.Background(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return f
}

// only returns the one attempt in a trail, failing otherwise.
func only(t *testing.T, tr map[string][]audit.Status) (string, []audit.Status) {
	t.Helper()
	if len(tr) != 1 {
		t.Fatalf("want one attempt, got %v", tr)
	}
	for id, st := range tr {
		if len(id) != 32 {
			t.Fatalf("request ID %q is not an attempt ID", id)
		}
		return id, st
	}
	return "", nil
}

func isPending(e audit.Event) bool { return e.Status == audit.StatusPending }

// The case of the review: a one-step promotion whose attempt the ledger
// sealed, with the answer held up past the runner's audit timeout. The flight
// stays in Draft, and the sealed trail has the attempt and its abort, never a
// success. Then the eventual successful resume: the same attempt ID gets its
// completion.
func TestRealLedgerTimeoutAfterSealIsRetractedThenCompleted(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	run := w.runner()
	f := w.oneStep(run)
	w.led.holdAfterSeal(func(e audit.Event) bool { return e.Action == audit.ActionFlightPromote && isPending(e) })
	err := run.Start(context.Background(), f.ID, "mchen", "go")
	if !errors.Is(err, flight.ErrSink) {
		t.Fatalf("start: %v", err)
	}
	w.led.waitHeld(t)
	if got := w.stage(f.ID); got.Stage != flight.StageDraft {
		t.Fatalf("stage %s", got.Stage)
	}
	id, st := only(t, w.led.trail(audit.ActionFlightPromote))
	if !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusFailure}) || resolve(st) != audit.StatusFailure {
		t.Fatalf("sealed trail: %v", st)
	}
	w.led.unblock()
	w.led.waitLate()
	if out, err := run.Resume(context.Background(), f.ID, "mchen", "again"); err != nil || out != flight.OutcomePromoted {
		t.Fatalf("resume: %v %v", out, err)
	}
	id2, st := only(t, w.led.trail(audit.ActionFlightPromote))
	if id2 != id || resolve(st) != audit.StatusSuccess || st[len(st)-1] != audit.StatusSuccess {
		t.Fatalf("after resume: %s %v", id2, st)
	}
	if got := w.stage(f.ID); got.Stage != flight.StagePromoted || len(got.PendingEvents) != 0 {
		t.Fatalf("after resume: %s %v", got.Stage, got.PendingEvents)
	}
}

// A safety move: the rollback's attempt is sealed and its answer held up, so
// the move goes ahead (safety does not wait for the audit), and then the
// store refuses the save. The trail has attempt and abort; the rollback stays
// pending; the next run commits it and the trail gets the completion.
func TestRealLedgerSealedRollbackThenStoreRefuses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	run := w.runner()
	f := w.oneStep(run)
	w.exec.verifyBad = true
	w.store.mu.Lock()
	w.store.to, w.store.err = flight.StageRolledBack, errors.New("disk full")
	w.store.mu.Unlock()
	w.led.holdAfterSeal(func(e audit.Event) bool { return e.Action == audit.ActionFlightRollback && isPending(e) })
	err := run.Start(context.Background(), f.ID, "mchen", "go")
	if err == nil || errors.Is(err, flight.ErrRolledBack) {
		t.Fatalf("start: %v", err)
	}
	got := w.stage(f.ID)
	if got.Stage == flight.StageRolledBack || got.Rollback == nil {
		t.Fatalf("stage %s marker=%v", got.Stage, got.Rollback != nil)
	}
	id, st := only(t, w.led.trail(audit.ActionFlightRollback))
	if !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusFailure}) {
		t.Fatalf("sealed trail: %v", st)
	}
	w.led.unblock()
	w.led.waitLate()
	if out, err := w.runner().Resume(context.Background(), f.ID, "mchen", "recover"); err != nil || out != flight.OutcomeRolledBack {
		t.Fatalf("resume: %v %v", out, err)
	}
	id2, st := only(t, w.led.trail(audit.ActionFlightRollback))
	if id2 != id || resolve(st) != audit.StatusSuccess {
		t.Fatalf("after resume: %v", st)
	}
}

// A store conflict after an acknowledged attempt: the try is aborted and the
// retry, with the same attempt ID, commits. The trail reads pending, failure,
// pending, success for one request ID and resolves to success.
func TestRealLedgerConflictAfterAcknowledgedAttempt(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	run := w.runner()
	f := w.oneStep(run)
	w.store.mu.Lock()
	w.store.to, w.store.err = flight.StagePromoted, flight.ErrConflict
	w.store.mu.Unlock()
	if err := run.Start(context.Background(), f.ID, "mchen", "go"); err != nil {
		t.Fatalf("start: %v", err)
	}
	_, st := only(t, w.led.trail(audit.ActionFlightPromote))
	want := []audit.Status{audit.StatusPending, audit.StatusFailure, audit.StatusPending, audit.StatusSuccess}
	if !slices.Equal(st, want) || resolve(st) != audit.StatusSuccess {
		t.Fatalf("sealed trail: %v", st)
	}
}

// The commit happened but the completion did not reach the ledger (refused
// before sealing, or sealed with the answer lost). The flight record keeps it
// pending; another runner's next operation delivers it and clears the
// marker. A duplicate success for the same attempt ID is harmless.
func TestRealLedgerPendingCompletionDeliveredByAnotherRunner(t *testing.T) {
	t.Parallel()
	for _, sealed := range []bool{false, true} {
		name := "refused"
		if sealed {
			name = "sealed, answer lost"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			run := w.runner()
			f := w.oneStep(run)
			completion := func(e audit.Event) bool {
				return e.Action == audit.ActionFlightPromote && e.Status == audit.StatusSuccess
			}
			// The completion is lost (sealed with its answer lost, or
			// refused), and so is every retry within this operation.
			if sealed {
				w.led.holdAfterSeal(completion)
			}
			w.led.failWhile(completion)
			if err := run.Start(context.Background(), f.ID, "mchen", "go"); !errors.Is(err, flight.ErrSink) {
				t.Fatalf("start: %v", err)
			}
			got := w.stage(f.ID)
			if got.Stage != flight.StagePromoted || len(got.PendingEvents) != 1 {
				t.Fatalf("after commit: %s %v", got.Stage, got.PendingEvents)
			}
			if sealed {
				w.led.waitHeld(t)
				w.led.unblock()
				w.led.waitLate()
			}
			w.led.stopFailing()
			if out, err := w.runner().Watch(context.Background(), f.ID); err != nil || out != flight.OutcomePromoted {
				t.Fatalf("watch by another runner: %v %v", out, err)
			}
			if got := w.stage(f.ID); len(got.PendingEvents) != 0 {
				t.Fatalf("marker not cleared: %v", got.PendingEvents)
			}
			_, st := only(t, w.led.trail(audit.ActionFlightPromote))
			want := []audit.Status{audit.StatusPending, audit.StatusSuccess}
			if sealed {
				want = append(want, audit.StatusSuccess)
			}
			if !slices.Equal(st, want) {
				t.Fatalf("sealed trail: %v", st)
			}
		})
	}
}

// Approvals, holds and releases against the real ledger. An approval whose
// attempt is sealed and whose answer is held up is not committed, and the
// trail has its attempt and abort; the retry of the same request gets the
// completion under the same request ID. A release the store refuses is
// retracted. A hold that commits is completed.
func TestRealLedgerOperatorRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	run := w.runner()
	f := w.oneStepApproval(run, true)
	ctx := context.Background()
	w.led.holdAfterSeal(func(e audit.Event) bool { return e.Action == audit.ActionFlightApprove && isPending(e) })
	if err := run.Approve(ctx, f.ID, "sam", "reviewed"); !errors.Is(err, flight.ErrSink) {
		t.Fatalf("approve: %v", err)
	}
	w.led.waitHeld(t)
	if got := w.stage(f.ID); got.ApprovedBy != "" {
		t.Fatal("approved without an acknowledged attempt")
	}
	id, st := only(t, w.led.trail(audit.ActionFlightApprove))
	if !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusFailure}) {
		t.Fatalf("approval trail: %v", st)
	}
	w.led.unblock()
	w.led.waitLate()
	if err := run.Approve(ctx, f.ID, "sam", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if id2, st := only(t, w.led.trail(audit.ActionFlightApprove)); id2 != id || resolve(st) != audit.StatusSuccess {
		t.Fatalf("approval after retry: %v", st)
	}
	if err := run.Hold(ctx, f.ID, "sam", "look"); err != nil {
		t.Fatal(err)
	}
	if _, st := only(t, w.led.trail(audit.ActionFlightHold)); !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusSuccess}) {
		t.Fatalf("hold trail: %v", st)
	}
	w.store.refuseNext(func(g *flight.Flight) bool { return !g.Held }, errors.New("disk full"))
	if err := run.Release(ctx, f.ID, "sam", "ok"); err == nil || !w.stage(f.ID).Held {
		t.Fatalf("release on a refusing store: %v", err)
	}
	if _, st := only(t, w.led.trail(audit.ActionFlightRelease)); !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusFailure}) {
		t.Fatalf("release trail: %v", st)
	}
	if got := w.stage(f.ID); len(got.PendingEvents) != 0 {
		t.Fatalf("left pending: %v", got.PendingEvents)
	}
}

// The store refuses the promotion and the ledger refuses the abort too, for as
// long as this operation lasts (when it is first sent, when the run tries
// again right after writing it into the flight record, and in the replay at
// the end of the operation). The record keeps the abort, so the trail shows
// the attempt unresolved (Pending, never Success) until another runner's next
// operation delivers it.
func TestRealLedgerUndeliveredAbortIsDeliveredLater(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	run := w.runner()
	f := w.oneStep(run)
	w.store.refuseNext(func(g *flight.Flight) bool { return g.Stage == flight.StagePromoted }, errors.New("disk full"))
	w.led.failWhile(func(e audit.Event) bool {
		return e.Action == audit.ActionFlightPromote && e.Status == audit.StatusFailure
	})
	if err := run.Start(context.Background(), f.ID, "mchen", "go"); err == nil {
		t.Fatal("start on a refusing store")
	}
	w.led.stopFailing()
	got := w.stage(f.ID)
	if got.Stage != flight.StageDraft || len(got.PendingEvents) != 1 || got.PendingEvents[0].Type != flight.EventFlightTransitionAborted {
		t.Fatalf("after the refusal: %s %+v", got.Stage, got.PendingEvents)
	}
	id, st := only(t, w.led.trail(audit.ActionFlightPromote))
	if !slices.Equal(st, []audit.Status{audit.StatusPending}) || resolve(st) != audit.StatusPending {
		t.Fatalf("sealed trail before delivery: %v", st)
	}
	if out, err := w.runner().Watch(context.Background(), f.ID); err == nil {
		t.Fatalf("watch of a draft: %v", out)
	}
	if id2, st := only(t, w.led.trail(audit.ActionFlightPromote)); id2 != id || !slices.Equal(st, []audit.Status{audit.StatusPending, audit.StatusFailure}) {
		t.Fatalf("sealed trail after delivery: %v", st)
	}
	if got := w.stage(f.ID); len(got.PendingEvents) != 0 {
		t.Fatalf("not cleared: %v", got.PendingEvents)
	}
}
