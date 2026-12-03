// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

// A model-based fault-injection test. A seeded scheduler drives one flight
// through random operations (Start, Watch, Promote, Resume, Rollback, Hold,
// Release, interrupted at random points, with random clock jumps in between)
// against synthetic collaborators that fail, stall and lie at random. One to
// three separately constructed runners share the store and the executor, some
// with the same default owner, some with different ones. At random points of
// an operation (any store call, any executor call) the scheduler lets the
// lease run out and another runner take the flight over, and between
// operations runners whose claims are long gone make late renewals and
// releases. After every operation the persisted flight is compared with the
// model executor's ground truth, and the structural invariants of the runner
// are asserted:
//
//	(a) every step the executor applied and did not undo is in the persisted
//	    rollback set (Flight.Applied), which only ever grows;
//	(b) the reported outcome agrees with the persisted state;
//	(c) RolledBack with RollbackVerified is never persisted while the executor
//	    still holds an applied step;
//	(d) outstanding sink calls never exceed the cap;
//	(e) a promotion Apply never happens on stale gate data, and never without
//	    a successful audit of its "applying" event;
//	(f) a breach that was persisted always leads to a rollback marker;
//	(g) no operation loses its lease;
//	(h) a pending rollback or an applied step is always recoverable once the
//	    collaborators behave;
//	(i) no save is made by a run whose claim (token and epoch) is not the
//	    stored one, unexpired, at the moment of the save: each save is
//	    attributed to the claim carried by its context and compared with the
//	    persisted state, under the store's lock at the instant of the write
//	    (after any delay the store took before taking the lock);
//	(j) a stale claim never renews, releases or displaces a newer lease: a
//	    late renewal or release leaves the stored flight untouched, and a new
//	    claim is only ever written over an empty or expired lease;
//	(k) no flight is committed as Promoted on gate data that is stale at the
//	    moment of the save (measured at the store's write instant, not at
//	    Apply and not when the runner called Save);
//	(l) per attempt ID, for every claiming record (transition, approval,
//	    hold, release), the audit trail tells the truth: a completion is
//	    recorded only for a committed record; every committed record has a
//	    recorded completion or still lists it as pending in the stored flight;
//	    and every recorded attempt that was not committed has a recorded
//	    abort, or one pending in the stored flight, or one queued by the
//	    runner that saw the failure (to go into its next write of the flight).
//	    Once every collaborator behaves, one operation per runner leaves
//	    nothing pending or queued and every attempt resolved. "Recorded" means
//	    what the sink wrote, which includes events it wrote and then failed to
//	    acknowledge (sealed, then the response timed out).
//	(s) a rollback request made while the holder of the flight is dead (it
//	    stopped without releasing its lease) is carried out by the requester
//	    itself, with no other caller: its Rollback claims the flight no later
//	    than one interval after the dead holder's lease expires, and begins
//	    (or finishes) the rollback, unless its caller gave up first.
//
// A holder can die: at any store or executor call of a top-level operation
// the run may stop for good, with its lease still stored. Nothing it tries
// afterwards reaches the store, the executor, the metrics source or the sink
// (a dead process does nothing), so its lease lingers until it expires. A
// Rollback often follows. Its wait for the lease polls on a ticker of a
// tenth of an interval, and in the model each of those ticks moves the fake
// clock by its period, as time would pass for a real requester.
//
// The executor in the model honors the fencing token: a call from a run whose
// epoch is older than the stored one is refused, as the Executor contract
// asks.
//
// The store can stall before it takes its lock (time passes inside Save with
// no competing revision), and the sink can record an event and then fail to
// answer in time.
//
// Durations are small and real time and fake time share one scale: a stalled
// wait advances the fake clock by exactly what its deadline allowed.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// The timeouts are the largest the validator accepts: audit + metrics +
	// interval = 79ms, just below the 80ms lease.
	invInterval  = 20 * time.Millisecond
	invLease     = 80 * time.Millisecond
	invMetricsTO = 19 * time.Millisecond
	invAuditTO   = 40 * time.Millisecond
	invMaxAge    = 25 * time.Millisecond
	invWindow    = 30 * time.Millisecond
)

type faultCfg struct {
	sinkErr, sinkStallHonor, sinkStallIgnore, storeErr float64
	applyPre, applyPost, undoErr, undoPost, verifyErr  float64
	metErr, metStale, metBreach, metStall, metPartial  float64
	metFuture, jump, sinkSlow, outage                  float64
	takeover, late, pause, undoStuck                   float64
	saveDelay, sealLost, completionErr, abortErr       float64
	die                                                float64
}

func drawFaults(rng *rand.Rand) faultCfg {
	k := rng.Float64()
	if rng.Intn(6) == 0 {
		k = 0 // some seeds are fault free
	}
	p := func(ceiling float64) float64 { return k * ceiling * rng.Float64() }
	return faultCfg{
		sinkErr: p(0.30), sinkStallHonor: p(0.02), sinkStallIgnore: p(0.015), storeErr: p(0.06),
		applyPre: p(0.20), applyPost: p(0.15), undoErr: p(0.25), undoPost: p(0.10), verifyErr: p(0.20),
		metErr: p(0.20), metStale: p(0.20), metBreach: p(0.15), metStall: p(0.03), metPartial: p(0.10),
		metFuture: p(0.05), jump: p(0.5), sinkSlow: p(0.4), outage: p(0.15),
		takeover: p(0.02), late: p(1), pause: p(0.15), undoStuck: p(0.06),
		saveDelay: p(0.12), sealLost: p(0.10), completionErr: p(0.6), abortErr: p(0.7),
		die: p(0.03),
	}
}

// invCover counts how often the scheduler reached interesting states, so a
// green run can be shown to have exercised them.
var invCover = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

func cover(name string) {
	invCover.Lock()
	invCover.n[name]++
	invCover.Unlock()
}

type invModel struct {
	seed int64
	cfg  faultCfg
	clk  *fakeClock
	mem  *MemoryStore
	run  *Runner   // the first of runs, used for setup and the final drain
	runs []*Runner // separately constructed, sharing store, engine and executor
	id   string

	mu        sync.Mutex // guards rng, truth and the counters below (collaborators run on several goroutines)
	rng       *rand.Rand
	truth     map[string]bool
	applyCall map[string]int
	applyOK   map[string]int // successful audits of "step applying", per step
	faultsOn  bool
	outage    bool // every audit delivery and metrics read stalls for its whole allowance
	countdown int
	cancel    context.CancelFunc
	release   chan struct{}
	cur, peak int64

	storeFaults atomic.Int64
	violations  []string
	trace       []string
	prev        *Flight
	seq         int
	tl          []string      // timeline of the current operation, for diagnosis
	burst       chan struct{} // while non-nil, the sink ignores its context and blocks on it

	depth     int  // 1 while a takeover or late action runs inside an operation
	hooksLeft int  // takeovers still allowed in the current operation
	tookOver  bool // the current operation was overtaken: lease loss is expected
	paused    bool // a pause moved the clock during the current operation (idem)
	ended     bool // the flight reached a terminal stage; the next step starts another
	seen      map[claim]bool
	led       map[string]*ledger // the audit trail, per flight

	backlog bool    // while set, completions and aborts fail slowly (the churn op)
	lat     latency // the running top-level operation's audit waits (m, n)

	dead     map[claim]bool // claims of runs that died without releasing (s)
	died     bool           // the current top-level operation's run died
	canceled bool           // the countdown canceled a context during the current top-level operation
}

// latency measures, for the running top-level operation, how long it waited
// on the audit sink before its first gate sample and before its first
// rollback progress (a rollback marker, an undo, the flight stopped).
type latency struct {
	active, sampled, progressed bool
	claimed                     bool      // the operation wrote its own claim
	claimAt                     time.Time // when the store wrote that claim
	preSample, preRB, doneWait  time.Duration
}

// ledger is what the model's sink recorded for one flight, per attempt ID:
// attempts, completions and aborts it wrote (acknowledged or not), and the
// aborts the runner tried to deliver.
type ledger struct {
	attempt, done, abort map[string]int
	kind                 map[string]string
}

func newLedger() *ledger {
	return &ledger{attempt: map[string]int{}, done: map[string]int{}, abort: map[string]int{}, kind: map[string]string{}}
}

// claimKinds classifies the claiming events: the record kind and which of
// attempt, completion and abort an event is.
var claimKinds = func() map[EventType][2]string {
	out := map[EventType][2]string{}
	for rec, evs := range ClaimingEvents() {
		out[evs.Attempt], out[evs.Completed], out[evs.Aborted] = [2]string{rec, "attempt"}, [2]string{rec, "done"}, [2]string{rec, "abort"}
	}
	return out
}()

func (m *invModel) roll(p float64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.faultsOn && m.rng.Float64() < p
}

func (m *invModel) intn(n int) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rng.Intn(n)
}

// tick counts one collaborator call toward canceling the running operation.
func (m *invModel) tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.countdown > 0 {
		m.countdown--
		if m.countdown == 0 && m.cancel != nil {
			m.cancel()
			m.canceled = true // the top-level operation's, or a nested one's (then it was overtaken)
		}
	}
}

func (m *invModel) fail(format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.violations = append(m.violations, fmt.Sprintf(format, args...))
}

// note adds a line to the current operation's timeline.
func (m *invModel) note(format string, args ...any) {
	line := fmt.Sprintf("t=%7.2fms ", float64(m.clk.Now().Sub(t0))/1e6) + fmt.Sprintf(format, args...)
	m.mu.Lock()
	m.tl = append(m.tl, line)
	m.mu.Unlock()
}

// stall simulates a wait that lasts until ctx's deadline: the fake clock moves
// by what the deadline allowed, then the call blocks (or returns when ctx ends).
func (m *invModel) stall(ctx context.Context, honoring bool, kind string) error {
	m.account(kind, m.waited(ctx, func(until time.Duration) time.Duration { return until }))
	if honoring {
		<-ctx.Done()
		return ctx.Err()
	}
	<-m.release
	return errors.New("late answer")
}

// waited moves the fake clock by how long the caller waits on this call: some
// share (chosen by how) of the time left until its deadline. A call whose
// caller has already given up (its context ended) takes no more of the
// caller's time, so a late goroutine cannot jump the clock under later work.
func (m *invModel) waited(ctx context.Context, how func(untilDeadline time.Duration) time.Duration) time.Duration {
	dl, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return 0
	}
	d := max(0, how(time.Until(dl)))
	m.clk.Advance(d)
	return d
}

// account adds a wait on the audit sink (kind is "" for a wait that is not
// on the sink, "done" for a completion's delivery, anything else for other
// events) to the latency measures of the running top-level operation
// (invariants m, n and o).
func (m *invModel) account(kind string, d time.Duration) {
	if kind == "" || d <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lat.active || m.depth > 0 {
		return
	}
	if kind == "done" {
		m.lat.doneWait += d
	}
	if !m.lat.sampled {
		m.lat.preSample += d
	}
	if !m.lat.progressed {
		m.lat.preRB += d
	}
}

// markSample and markProgress note the first gate sample and the first
// rollback progress of the running top-level operation.
func (m *invModel) markSample() {
	m.mu.Lock()
	if m.lat.active && m.depth == 0 {
		m.lat.sampled = true
	}
	m.mu.Unlock()
}

func (m *invModel) markProgress() {
	m.mu.Lock()
	if m.lat.active && m.depth == 0 && !m.lat.progressed {
		m.lat.progressed = true
		cover("rollback progress measured")
	}
	m.mu.Unlock()
}

// simulatedStall is a wait that uses up the whole allowance of ctx's deadline
// in fake time and then fails, without blocking in real time.
func (m *invModel) simulatedStall(ctx context.Context, kind string) error {
	m.account(kind, m.waited(ctx, func(until time.Duration) time.Duration { return until }))
	return errors.New("stalled (simulated)")
}

func (m *invModel) inOutage() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.faultsOn && m.outage
}

// --- store ---

type invStore struct {
	Store
	m *invModel
}

func (s *invStore) fault() error {
	s.m.tick()
	if s.m.roll(s.m.cfg.storeErr) {
		s.m.storeFaults.Add(1)
		return errors.New("store unavailable")
	}
	return nil
}

func (s *invStore) Load(ctx context.Context, id string) (*Flight, error) {
	if err := s.fault(); err != nil {
		return nil, err
	}
	s.m.hook(ctx)
	if err := s.m.gone(ctx); err != nil {
		return nil, err
	}
	return s.Store.Load(ctx, id)
}

func (s *invStore) Save(ctx context.Context, f *Flight, pre Precondition) error {
	if err := s.fault(); err != nil {
		s.m.note("save FAILED")
		return err
	}
	if err := s.m.gone(ctx); err != nil {
		return err
	}
	if f.LeaseToken != "" {
		s.m.note("save lease %s/%d expires t=%.2fms", f.LeaseToken, f.LeaseEpoch, float64(f.LeaseExpires.Sub(t0))/1e6)
	} else {
		s.m.note("save (no lease)")
	}
	// Time passes inside Save before the store takes its lock (a queue for
	// the lock, a round trip, a slow disk), with no competing revision: the
	// lease and the samples may expire here.
	// Terminal commits are where a delay matters most, so they see it more.
	p := s.m.cfg.saveDelay
	if f.Stage.Terminal() {
		p = min(1, 4*p)
	}
	if s.m.roll(p) {
		// Half the delays are short, on the scale of sample freshness (so
		// the samples can go stale while the lease holds), half on the scale
		// of the lease.
		scale := []time.Duration{2 * invMaxAge, 2 * invLease}[s.m.intn(2)]
		s.m.clk.Advance(time.Duration(s.m.intn(int(scale))))
		s.m.mu.Lock()
		s.m.paused = true
		s.m.mu.Unlock()
		cover("store delayed a save before its lock")
	}
	// Another runner getting in between the check and the write: the
	// revision check must catch it.
	s.m.hook(ctx)
	if err := s.m.gone(ctx); err != nil {
		return err
	}
	// The write is judged at the instant the store makes it, under its lock:
	// the instant its precondition was checked, or, for a write the store did
	// not need the time for, the model's clock under the lock. (A straggling
	// collaborator goroutine may move the shared fake clock at any moment, so
	// reading it again here could be later than the commit.)
	c, claimed := claimFrom(ctx)
	err := s.m.mem.save(ctx, f, pre, func(stored, next *Flight, at time.Time) {
		if at.IsZero() {
			at = s.m.clk.Now()
		}
		s.m.auditSave(c, claimed, stored, next, at)
	})
	if err != nil && (errors.Is(err, ErrLeaseLost) || errors.Is(err, ErrNotEligible)) {
		cover("store refused a save at its commit point")
	}
	if err == nil && f.LeaseToken != "" {
		s.m.mu.Lock()
		s.m.seen[claim{f.LeaseToken, f.LeaseEpoch}] = true
		s.m.mu.Unlock()
	}
	return err
}

// current is the model's own definition of a claim that is current: the
// stored token and epoch, unexpired at the given instant. It deliberately does
// not share code with the runner.
func current(token string, epoch int64, cur *Flight, at time.Time) bool {
	return token != "" && cur.LeaseToken == token && cur.LeaseEpoch == epoch && at.Before(cur.LeaseExpires)
}

// auditSave checks invariants (i), (j) and (k) for a write the store is
// making at instant at: cur is the stored flight it replaces (the revision
// matched) and f the new one. It runs under the store's lock, so it must not
// call the store.
func (m *invModel) auditSave(c claim, claimed bool, cur, f *Flight, at time.Time) {
	if f.LeaseToken != "" && f.LeaseEpoch == cur.LeaseEpoch+1 {
		m.mu.Lock()
		if m.lat.active && m.depth == 0 && !m.lat.claimed {
			m.lat.claimed, m.lat.claimAt = true, at
		}
		m.mu.Unlock()
	}
	if cur.PreemptBy != "" && f.PreemptBy == "" && f.Rollback == nil && f.Stage != StageRolledBack && f.Stage != StageFailed {
		m.fail("(p) the rollback request by %s was cleared without being carried out (stage %s)", cur.PreemptBy, f.Stage)
	}
	if cur.PreemptBy != "" && f.Stage != cur.Stage && !isSafetyMove(f.Stage) {
		m.fail("(r) a forward move %s -> %s was committed while a rollback request by %s was recorded", cur.Stage, f.Stage, cur.PreemptBy)
	}
	if f.Rollback != nil && cur.Rollback == nil || f.Stage.Terminal() && f.Stage != StagePromoted && !cur.Stage.Terminal() {
		m.markProgress() // a rollback marker, or a flight stopped as RolledBack or Failed
	}
	if claimed {
		if !current(c.token, c.epoch, cur, at) {
			m.fail("(i) a save by claim %s/%d while the stored claim is %q/%d (expires %v, now %v)",
				c.token, c.epoch, cur.LeaseToken, cur.LeaseEpoch, cur.LeaseExpires.Sub(t0), at.Sub(t0))
		}
		if f.LeaseToken != "" && (f.LeaseToken != cur.LeaseToken || f.LeaseEpoch != cur.LeaseEpoch) {
			m.fail("(j) a save by claim %s/%d replaced the stored claim %q/%d", c.token, c.epoch, cur.LeaseToken, cur.LeaseEpoch)
		}
	} else if f.LeaseToken != cur.LeaseToken || f.LeaseEpoch != cur.LeaseEpoch || !f.LeaseExpires.Equal(cur.LeaseExpires) {
		live := cur.LeaseToken != "" && at.Before(cur.LeaseExpires)
		if live || f.LeaseToken == "" || f.LeaseEpoch != cur.LeaseEpoch+1 {
			m.fail("(j) a write without a claim changed the lease %q/%d -> %q/%d while it was live=%v",
				cur.LeaseToken, cur.LeaseEpoch, f.LeaseToken, f.LeaseEpoch, live)
		}
	}
	if f.Stage == StagePromoted && cur.Stage != StagePromoted && !gatesFresh(f.Gates, at, m.run.cfg.Eval) {
		m.fail("(k) the flight was committed as Promoted on gate data that is stale at the commit: %v", f.Gates)
	}
}

// fenced reports whether the run calling the executor has been overtaken: its
// epoch is older than the stored one. A correct executor refuses such calls.
func (m *invModel) fenced(ctx context.Context) bool {
	e, ok := FencingToken(ctx)
	if !ok {
		return false
	}
	cur, err := m.mem.Load(context.WithoutCancel(ctx), m.id)
	return err == nil && cur.LeaseEpoch > e
}

// --- executor ---

type invExec struct{ m *invModel }

func (x invExec) Apply(ctx context.Context, s Step) error {
	m := x.m
	if err := m.gone(ctx); err != nil {
		return err
	}
	m.tick()
	m.mu.Lock()
	ok := m.applyOK[s.ID] > m.applyCall[s.ID]
	m.applyCall[s.ID]++
	m.mu.Unlock()
	if !ok {
		m.fail("(e) Apply(%s) without a successful audit of its applying event", s.ID)
	}
	if m.fenced(ctx) {
		cover("executor refused a stale run")
		return errors.New("fenced: stale epoch")
	}
	if !s.Canary {
		f, err := m.mem.Load(context.WithoutCancel(ctx), m.id)
		if err != nil || f.Stage != StageObserve || !gatesFresh(f.Gates, m.clk.Now(), m.run.cfg.Eval) {
			m.fail("(e) promotion Apply(%s) on stale or unfit gate data (err %v)", s.ID, err)
		}
	}
	// Whatever happens between the runner's last check and the effect is the
	// hazard window that only the executor's fencing can close.
	m.hook(ctx)
	if err := m.gone(ctx); err != nil {
		return err
	}
	if m.fenced(ctx) {
		cover("executor refused a stale run")
		return errors.New("fenced: stale epoch")
	}
	if m.roll(m.cfg.applyPre) {
		return errors.New("apply failed before taking effect")
	}
	m.mu.Lock()
	m.truth[s.ID] = true
	m.mu.Unlock()
	if m.roll(m.cfg.applyPost) {
		return errors.New("apply failed after taking effect")
	}
	return nil
}

func (x invExec) Rollback(ctx context.Context, s Step) error {
	m := x.m
	if err := m.gone(ctx); err != nil {
		return err
	}
	m.markProgress()
	m.tick()
	m.hook(ctx)
	if err := m.gone(ctx); err != nil {
		return err
	}
	if m.fenced(ctx) {
		cover("executor refused a stale run")
		return errors.New("fenced: stale epoch")
	}
	if m.roll(m.cfg.undoErr) {
		return errors.New("undo failed")
	}
	if m.roll(m.cfg.undoStuck) {
		return nil // reports success, changes nothing: only the read-back can tell
	}
	m.mu.Lock()
	delete(m.truth, s.ID) // undo of a step that never ran is a no-op
	m.mu.Unlock()
	if m.roll(m.cfg.undoPost) {
		return errors.New("undo failed after taking effect")
	}
	return nil
}

func (x invExec) Verify(ctx context.Context, s Step) (bool, error) {
	m := x.m
	if err := m.gone(ctx); err != nil {
		return false, err
	}
	if f, err := m.mem.Load(context.WithoutCancel(ctx), m.id); err == nil && f.Rollback != nil {
		m.markProgress() // a rollback's read-back
	}
	m.tick()
	m.hook(ctx)
	if err := m.gone(ctx); err != nil {
		return false, err
	}
	if m.roll(m.cfg.verifyErr) {
		return false, errors.New("read-back failed")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.truth[s.ID], nil
}

// --- metrics ---

type invMetrics struct{ m *invModel }

func (x invMetrics) Samples(ctx context.Context, _ []string) ([]Sample, error) {
	m := x.m
	if err := m.gone(ctx); err != nil {
		return nil, err
	}
	m.tick()
	now := m.clk.Now()
	m.note("metrics read begin")
	defer m.note("metrics read end")
	m.markSample()
	if m.inOutage() {
		return nil, m.simulatedStall(ctx, "")
	}
	if m.roll(m.cfg.metStall) {
		return nil, m.stall(ctx, m.intn(2) == 0, "")
	}
	m.waited(ctx, func(until time.Duration) time.Duration {
		return min(until, time.Duration(m.intn(int(invMetricsTO/2)+1)))
	})
	at := now.Add(-time.Duration(m.intn(int(invMaxAge / 12))))
	both := func(lock, lag float64, when time.Time) []Sample {
		return []Sample{{Metric: "lockout", Value: lock, At: when}, {Metric: "repl_lag", Value: lag, At: when}}
	}
	switch {
	case m.roll(m.cfg.metErr):
		return nil, errors.New("metrics unavailable")
	case m.roll(m.cfg.metBreach):
		return both(9.5, 11, at), nil
	case m.roll(m.cfg.metStale):
		return both(0.4, 11, now.Add(-4*invMaxAge)), nil
	case m.roll(m.cfg.metFuture):
		return both(0.4, 11, now.Add(10*invMaxAge)), nil
	case m.roll(m.cfg.metPartial):
		return []Sample{{Metric: "lockout", Value: 0.4, At: at}}, nil
	}
	return both(0.4, 11, at), nil
}

// --- sink ---

type invSink struct{ m *invModel }

func (x invSink) Emit(ctx context.Context, ev Event) error { return x.emit(ctx, ev) }

// seal records ev in the model's audit trail: from here on it is in the
// ledger whether or not the caller ever hears so.
func (m *invModel) seal(ev Event) {
	k, ok := claimKinds[ev.Type]
	if !ok || ev.AttemptID == "" { // observations, and the burst's synthetic events
		return
	}
	m.ledgerOf(ev.FlightID, func(l *ledger) {
		l.kind[ev.AttemptID] = k[0]
		switch k[1] {
		case "attempt":
			l.attempt[ev.AttemptID]++
		case "done":
			l.done[ev.AttemptID]++
		default:
			l.abort[ev.AttemptID]++
		}
	})
	if k[1] == "abort" {
		cover("retracted by an aborted event: " + k[0])
	}
}

func (m *invModel) ledgerOf(id string, fn func(*ledger)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.led[id]
	if l == nil {
		l = newLedger()
		m.led[id] = l
	}
	fn(l)
}

func (x invSink) emit(ctx context.Context, ev Event) error {
	m := x.m
	if err := m.gone(ctx); err != nil {
		return err
	}
	m.tick()
	m.note("emit %s begin (deadline in %v)", ev.Type, func() time.Duration { d, _ := ctx.Deadline(); return time.Until(d).Round(time.Millisecond) }())
	defer m.note("emit %s end", ev.Type)
	m.mu.Lock()
	m.cur++
	m.peak = max(m.peak, m.cur)
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.cur--; m.mu.Unlock() }()
	m.mu.Lock()
	burst := m.burst
	m.mu.Unlock()
	if burst != nil {
		<-burst
		return errors.New("late answer")
	}
	// An evaluation's own events mark the first evaluation (it may have had
	// no sample: a read still outstanding), and a move into RolledBack or
	// Failed marks the rollback's progress: their waits are part of the
	// safety work, not a replay ahead of it.
	switch {
	case ev.Type == EventMetricsFailed || ev.Type == EventGatesEvaluated:
		m.markSample()
	case ev.Type == EventFlightTransition && (ev.To == StageRolledBack || ev.To == StageFailed),
		ev.Type == EventRollbackStarted, ev.Type == EventRollbackVerified, ev.Type == EventRollbackUnverified,
		ev.Type == EventStepRolledBack, ev.Type == EventStepIrreversible:
		m.markProgress() // the rollback's own work
	default:
	}
	m.mu.Lock()
	backlog := m.backlog
	m.mu.Unlock()
	kind := claimKinds[ev.Type][1]
	wk := kind // what the wait is accounted as
	if wk == "" {
		wk = "audit"
	}
	switch {
	case m.inOutage():
		return m.simulatedStall(ctx, wk)
	case m.roll(m.cfg.sinkStallHonor):
		return m.stall(ctx, true, wk)
	case m.roll(m.cfg.sinkStallIgnore):
		return m.stall(ctx, false, wk)
	case m.roll(m.cfg.sinkErr):
		return errors.New("audit sink error")
	case (kind == "done" || kind == "abort") && (backlog || m.roll(map[string]float64{"done": m.cfg.completionErr, "abort": m.cfg.abortErr}[kind])):
		// Completions and aborts alone fail, so the record owes the trail
		// events that outlive operations. Half the failures take the whole
		// wait the caller allows (a slow, failing retry), as in the review's
		// reproduction; while a backlog is being built, all of them fail.
		cover(kind + " delivery failed")
		if backlog || m.intn(2) == 0 {
			cover("slow failing " + kind + " delivery")
			return m.simulatedStall(ctx, wk)
		}
		return errors.New("audit sink refused the " + kind)
	case m.roll(m.cfg.sealLost):
		// The ledger seals the event, then the response is held up (a
		// checkpoint callback, a lost reply) until the caller gives up.
		m.seal(ev)
		cover("event sealed, then the response timed out: " + string(ev.Type))
		return m.simulatedStall(ctx, wk)
	}
	if m.roll(m.cfg.sinkSlow) { // slow, but it succeeds
		cover("slow audit delivery")
		m.account(wk, m.waited(ctx, func(until time.Duration) time.Duration { return time.Duration(m.intn(int(max(1, until)))) }))
	}
	// The ledger has written the event; whether the caller hears so in time
	// is another matter.
	m.seal(ev)
	if ev.Type == EventFlightTransition && m.roll(m.cfg.pause) {
		// The process stalls (a GC pause, a suspended VM) for a while after the
		// delivery was accepted: the clock moves, possibly past the lease and
		// the samples' freshness, before the caller goes on to commit.
		m.clk.Advance(time.Duration(m.intn(int(2 * invLease))))
		m.mu.Lock()
		m.paused = true
		m.mu.Unlock()
		cover("pause during a transition's audit delivery")
	}
	if err := ctx.Err(); err != nil {
		cover("event sealed after its caller gave up")
		return err // an answer that comes after the caller gave up is no acknowledgement
	}
	if ev.Type == EventStepApplying {
		m.mu.Lock()
		m.applyOK[ev.StepID]++
		m.mu.Unlock()
	}
	return nil
}

// --- the scheduler ---

func newInvModel(seed int64) (*invModel, error) {
	m := &invModel{seed: seed, rng: rand.New(rand.NewSource(seed)), clk: newClock(), mem: NewMemoryStore(), id: "FLT-1842",
		truth: map[string]bool{}, applyCall: map[string]int{}, applyOK: map[string]int{}, release: make(chan struct{}),
		seen: map[claim]bool{}, led: map[string]*ledger{}, dead: map[claim]bool{}}
	m.cfg = drawFaults(m.rng)
	eng, err := NewEngine(allowAll, invClock{m.clk}, invSink{m})
	if err != nil {
		return nil, err
	}
	// One to three runners, constructed separately. Owners: all the default
	// (so their tokens could collide if they were not random), all different,
	// or a mix.
	n := []int{1, 2, 2, 3}[m.rng.Intn(4)]
	mode := m.rng.Intn(3)
	for i := range n {
		owner := ""
		if mode == 1 || (mode == 2 && i > 0) {
			owner = fmt.Sprintf("runner-%c", 'a'+i)
		}
		run, err := NewRunner(RunnerConfig{Engine: eng, Store: &invStore{Store: m.mem, m: m}, Executor: invExec{m}, Metrics: invMetrics{m},
			Owner: owner, Interval: invInterval, LeaseTTL: invLease, MetricsTimeout: invMetricsTO, AuditTimeout: invAuditTO,
			Eval: EvalOptions{MaxSampleAge: invMaxAge, FutureTolerance: 5 * time.Millisecond}})
		if err != nil {
			return nil, err
		}
		m.runs = append(m.runs, run)
	}
	m.run = m.runs[0]
	if n > 1 && mode != 1 {
		cover("runners sharing the default owner")
	}
	spec := testSpec()
	spec.RequiresApproval, spec.WatchWindow = m.rng.Intn(2) == 0, invWindow
	f, err := New(spec, m.clk.Now())
	if err != nil {
		return nil, err
	}
	if err := m.run.Create(context.Background(), f); err != nil {
		return nil, err
	}
	m.faultsOn = true
	return m, nil
}

var invOps = []string{"start", "watch", "watch", "promote", "promote", "resume", "resume", "rollback", "hold", "release", "approve"}

// step runs one random operation and checks the invariants.
func (m *invModel) step() {
	if m.ended {
		m.ended = false
		m.nextFlight()
	}
	op := m.pickOp()
	if f := m.snapshot(context.Background()); f.LeaseToken != "" && m.clk.Now().Before(f.LeaseExpires) && m.intn(2) == 0 {
		op = "rollback" // a holder died (or failed to release): an operator steps in
	}
	if m.roll(1) && m.intn(100) < int(m.cfg.jump*100) {
		m.clk.Advance(time.Duration(m.intn(int(4 * invLease))))
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.outage = m.rng.Float64() < m.cfg.outage
	m.tookOver, m.paused, m.hooksLeft = false, false, 0
	m.died, m.canceled = false, false
	if m.cfg.takeover > 0 {
		m.hooksLeft = 1 + m.rng.Intn(2)
	}
	m.cancel, m.countdown = cancel, -1
	if op == "watch" || op == "resume" || m.rng.Intn(2) == 0 {
		m.countdown = 3 + m.rng.Intn(120)
	}
	m.mu.Unlock()
	m.storeFaults.Store(0)
	m.mu.Lock()
	m.tl = nil
	m.mu.Unlock()
	m.lateActions(ctx)
	pre := m.snapshot(ctx)
	began := m.clk.Now()
	m.mu.Lock()
	m.lat = latency{active: true}
	m.mu.Unlock()
	out, err := m.exec(ctx, m.runs[m.intn(len(m.runs))], op)
	cancel()
	m.mu.Lock()
	m.cancel = nil
	lat := m.lat
	m.lat = latency{}
	overtaken := m.tookOver || m.paused
	died, canceled := m.died, m.canceled
	if died {
		m.paused = true // check treats the dead run like an overtaken one
	}
	m.mu.Unlock()
	m.trace = append(m.trace, fmt.Sprintf("%s -> %q %v", op, out, err))
	if !overtaken && !died {
		m.checkLatency(op, pre, lat, err)
		m.checkDeadHolder(op, pre, began, lat, canceled, err)
	}
	m.check(ctx, op, pre, out, err)
}

// checkDeadHolder asserts (s): a Rollback that began while the flight was
// held by a run that is gone (its lease stored and unexpired, but no
// operation running) claims the flight itself, no later than one interval
// after that lease expires, and begins or finishes the rollback, unless its
// caller gave up first or the store failed it.
func (m *invModel) checkDeadHolder(op string, pre *Flight, began time.Time, lat latency, canceled bool, err error) {
	if op != "rollback" || pre.LeaseToken == "" || !began.Before(pre.LeaseExpires) || pre.Stage.Terminal() ||
		pre.Stage == StageDraft && (!pre.OneStep || len(pre.Applied) == 0) {
		return
	}
	cover("rollback requested while the holder is dead")
	if m.storeFaults.Load() > 0 || canceled && !lat.claimed {
		return
	}
	bound := pre.LeaseExpires.Add(invInterval)
	switch {
	case !lat.claimed:
		m.fail("(s) the holder %s/%d is dead and the requester never claimed the flight (lease expired at %v): %v",
			pre.LeaseToken, pre.LeaseEpoch, pre.LeaseExpires.Sub(t0), err)
	case lat.claimAt.After(bound):
		m.fail("(s) the requester claimed the dead holder's flight at %v, after the bound %v", lat.claimAt.Sub(t0), bound.Sub(t0))
	case !lat.progressed:
		m.fail("(s) the requester claimed the dead holder's flight and did not carry the rollback out: %v", err)
	case errors.Is(err, ErrLeased):
		m.fail("(s) the requester carried the rollback out but reported the lease held: %v", err)
	default:
		cover("dead holder's request carried out by the requester")
	}
}

// checkLatency asserts (m) and (n): an operation that monitors begins with
// its first gate sample, and one that finds a rollback pending or requested
// (or is a manual rollback) begins it, before any replay of owed audit
// events. The only audit wait allowed first is Resume's own flight.resumed
// event; Watch, Promote, Start and Rollback allow none.
func (m *invModel) checkLatency(op string, pre *Flight, lat latency, err error) {
	m.mu.Lock()
	tl := strings.Join(m.tl[max(0, len(m.tl)-30):], "\n      ")
	m.mu.Unlock()
	bound := time.Millisecond
	if op == "resume" {
		bound += invAuditTO
	}
	monitors := (op == "watch" || op == "resume" || op == "promote") &&
		pre.Stage == StageObserve && !pendingRB(pre) && pre.PreemptBy == ""
	if monitors && lat.sampled {
		cover("first-sample latency measured")
		if lat.preSample > bound {
			m.fail("(m) %s waited %v on the audit sink before its first gate sample (bound %v)\n      timeline:\n      %s", op, lat.preSample, bound, tl)
		}
	}
	requested := pre.PreemptBy != "" && !pre.Stage.Terminal()
	rollback := pendingRB(pre) || requested && op != "start" || requested && pre.Stage == StageDraft ||
		op == "rollback" && (pre.Stage == StageCanary || pre.Stage == StageObserve || pre.Stage == StageDraft && len(pre.Applied) > 0)
	leased := op == "watch" || op == "resume" || op == "promote" || op == "start" || op == "rollback"
	if leased && lat.doneWait > invAuditTO+time.Millisecond {
		m.fail("(o) %s spent %v replaying owed completions, over its one budget of %v", op, lat.doneWait, invAuditTO)
	}
	carries := leased && requested && (op != "start" || pre.Stage == StageDraft) &&
		(op != "rollback" || pre.Stage != StageDraft || len(pre.Applied) > 0)
	if carries && lat.claimed && !lat.progressed && m.storeFaults.Load() == 0 {
		m.fail("(q) %s found the rollback request by %s and did not carry it out (%v)", op, pre.PreemptBy, err)
	}
	if carries && lat.progressed {
		cover("recorded request carried out by the next run")
	}
	if rollback && leased && lat.progressed {
		if lat.preRB > bound {
			m.fail("(n) %s waited %v on the audit sink before its rollback began (bound %v; pending=%v requested=%v)\n      timeline:\n      %s", op, lat.preRB, bound, pendingRB(pre), requested, tl)
		}
	}
}

// burstDeliveries fires many concurrent deliveries at a sink that ignores its
// context. The number of sink calls in flight must stay within the cap, and
// every slot must come back once the sink answers.
func (m *invModel) burstDeliveries(ctx context.Context) error {
	f := m.snapshot(ctx)
	eng := m.run.cfg.Engine
	rel := make(chan struct{})
	base := eng.outstanding.Load() // ghosts of earlier stalls keep their slots until the seed ends
	m.mu.Lock()
	m.burst = rel
	m.mu.Unlock()
	var wg sync.WaitGroup
	for range 3 * maxOutstandingDeliveries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = eng.emit(ctx, eventFor(EventFlightHeld, f, m.clk.Now()))
		}()
	}
	wg.Wait()
	if n := eng.outstanding.Load(); n > maxOutstandingDeliveries {
		m.fail("(d) %d deliveries outstanding during a burst, cap %d", n, maxOutstandingDeliveries)
	}
	close(rel)
	for eng.outstanding.Load() > base {
		time.Sleep(time.Millisecond)
	}
	m.mu.Lock()
	m.burst = nil
	m.mu.Unlock()
	return nil
}

func (m *invModel) exec(ctx context.Context, run *Runner, op string) (Outcome, error) {
	const who, why = "mchen", "model"
	switch op {
	case "burst":
		return "", m.burstDeliveries(ctx)
	case "start":
		return "", run.Start(ctx, m.id, who, why)
	case "watch":
		return run.Watch(ctx, m.id)
	case "promote":
		return "", run.Promote(ctx, m.id, who, why)
	case "resume":
		return run.Resume(ctx, m.id, who, why)
	case "rollback":
		return "", run.Rollback(ctx, m.id, "sam", why)
	case "hold":
		return "", run.Hold(ctx, m.id, "sam", why)
	case "churn":
		return "", m.churn(ctx)
	case "approve":
		return "", run.Approve(ctx, m.id, "sam", why)
	default:
		return "", run.Release(ctx, m.id, "sam", why)
	}
}

// churn builds an audit backlog: several hold/release pairs whose completions
// all fail slowly, so the record owes the trail a run of events that later
// operations must not let stand in the way of monitoring or undo.
func (m *invModel) churn(ctx context.Context) error {
	m.mu.Lock()
	m.backlog = true
	n := 2 + m.rng.Intn(4)
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.backlog = false; m.mu.Unlock() }()
	cover("audit backlog built")
	for i := range n {
		run := m.runs[m.intn(len(m.runs))]
		if run.Hold(ctx, m.id, "sam", fmt.Sprintf("churn %d", i)) != nil && !m.snapshot(ctx).Held {
			return nil
		}
		_ = run.Release(ctx, m.id, "sam", fmt.Sprintf("churn %d done", i))
	}
	return nil
}

// bare is ctx without cancellation and without any run's claim or lease
// budget: the context of an operator or of another process.
func bare(ctx context.Context) context.Context {
	return context.WithValue(context.WithValue(context.WithoutCancel(ctx), claimKey{}, nil), budgetKey{}, nil)
}

// hook is called at every store and executor call of a run. Now and then it
// lets the lease of whoever is running expire and another runner act on the
// flight, to completion, before the call proceeds: a takeover in the middle of
// an operation. The interrupted run then continues with a claim that is no
// longer current.
func (m *invModel) hook(ctx context.Context) {
	m.maybeDie(ctx)
	m.mu.Lock()
	ok := m.depth == 0 && m.hooksLeft > 0 && m.faultsOn && m.rng.Float64() < m.cfg.takeover
	if ok {
		m.hooksLeft--
		m.depth++
		m.tookOver = true
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	defer func() { m.mu.Lock(); m.depth--; m.mu.Unlock() }()
	cover("takeover inside an operation")
	m.clk.Advance(invLease + time.Duration(m.intn(int(invLease))))
	m.nestedOp(ctx, []string{"resume", "resume", "watch", "promote", "rollback", "start"}[m.intn(6)])
	if m.intn(3) == 0 {
		m.lateActionsLocked(ctx)
	}
}

// errDead is what every collaborator answers a run that has died.
var errDead = errors.New("the calling process is gone")

// maybeDie lets the running top-level operation's run die here, now and
// then: from this call on, nothing it does reaches a collaborator (see gone),
// so it never renews or releases its lease.
func (m *invModel) maybeDie(ctx context.Context) {
	c, ok := claimFrom(ctx)
	if !ok {
		return
	}
	m.mu.Lock()
	die := m.depth == 0 && m.faultsOn && !m.dead[c] && m.rng.Float64() < m.cfg.die
	if die {
		m.dead[c], m.died = true, true
	}
	m.mu.Unlock()
	if die {
		m.note("holder %s/%d died", c.token, c.epoch)
		cover("holder died without releasing")
	}
}

// gone refuses every call of a run that has died.
func (m *invModel) gone(ctx context.Context) error {
	c, ok := claimFrom(ctx)
	if !ok {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dead[c] {
		return errDead
	}
	return nil
}

// invClock is the model's fake clock, except that a ticker shorter than an
// interval (the requester's poll while it waits for a lease) moves the clock
// by its period at every tick, as time passes for a real requester. The
// watch ticker keeps the fake clock's behavior (it does not move time).
type invClock struct{ *fakeClock }

func (c invClock) NewTicker(d time.Duration) Ticker {
	if d >= invInterval {
		return c.fakeClock.NewTicker(d)
	}
	return advTicker{c.fakeClock, d}
}

type advTicker struct {
	clk *fakeClock
	d   time.Duration
}

func (t advTicker) C() <-chan time.Time {
	t.clk.Advance(t.d)
	ch := make(chan time.Time)
	close(ch)
	return ch
}

func (advTicker) Stop() {}

// nestedOp runs one operation of a random runner inside another's call.
func (m *invModel) nestedOp(ctx context.Context, op string) {
	nctx, cancel := context.WithCancel(bare(ctx))
	m.mu.Lock()
	oc, ocd, op0 := m.cancel, m.countdown, m.paused
	m.paused = false
	m.cancel, m.countdown = cancel, 3+m.rng.Intn(80)
	run := m.runs[m.rng.Intn(len(m.runs))]
	m.mu.Unlock()
	pre := m.snapshot(nctx)
	out, err := m.exec(nctx, run, op)
	cancel()
	m.mu.Lock()
	m.cancel, m.countdown, m.paused = oc, ocd, op0 || m.paused
	m.mu.Unlock()
	m.trace = append(m.trace, fmt.Sprintf("  (takeover) %s -> %q %v", op, out, err))
	m.check(ctx, op, pre, out, err)
}

// lateActions has runners whose claims are long gone renew and release them,
// between operations.
func (m *invModel) lateActions(ctx context.Context) {
	m.mu.Lock()
	ok := m.faultsOn && m.rng.Float64() < m.cfg.late*0.3
	if ok {
		m.depth++
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	defer func() { m.mu.Lock(); m.depth--; m.mu.Unlock() }()
	m.lateActionsLocked(ctx)
}

// lateActionsLocked performs the late renewals and releases; the caller has
// disabled hooks (depth > 0).
func (m *invModel) lateActionsLocked(ctx context.Context) {
	ctx = bare(ctx)
	m.mu.Lock()
	old := make([]claim, 0, len(m.seen))
	for c := range m.seen {
		if !m.dead[c] { // a dead run does nothing, late or not
			old = append(old, c)
		}
	}
	m.mu.Unlock()
	slices.SortFunc(old, func(a, b claim) int {
		if a.epoch != b.epoch {
			return cmp.Compare(a.epoch, b.epoch)
		}
		return strings.Compare(a.token, b.token)
	})
	for range 1 + m.intn(3) {
		if len(old) == 0 {
			return
		}
		c := old[m.intn(len(old))]
		run := m.runs[m.intn(len(m.runs))]
		before := m.snapshot(ctx)
		if current(c.token, c.epoch, before, m.clk.Now()) {
			continue // current, so not late
		}
		if m.intn(2) == 0 {
			cctx := context.WithValue(ctx, claimKey{}, c)
			if _, err := run.mutateOwned(cctx, m.id, func(*Flight) error { return nil }); err == nil {
				m.fail("(j) a late renewal by claim %s/%d succeeded", c.token, c.epoch)
			}
			cover("late renewal refused")
		} else {
			if err := run.releaseClaim(ctx, m.id, c); err != nil && !m.storeFaulty(err) {
				m.fail("(j) a late release returned %v", err)
			}
			cover("late release made")
		}
		// A stale run may add the aborts it owes the trail to the record
		// (Runner.recordQueued), and nothing else.
		if after := m.snapshot(ctx); after.Rev != before.Rev && !onlyAuditAdded(before, after) {
			m.fail("(j) a stale claim %s/%d wrote to the flight: rev %d -> %d, lease %q/%d -> %q/%d", c.token, c.epoch,
				before.Rev, after.Rev, before.LeaseToken, before.LeaseEpoch, after.LeaseToken, after.LeaseEpoch)
		} else if after.Rev != before.Rev {
			cover("stale run recorded the aborts it owed, and nothing else")
		}
	}
}

// onlyAuditAdded reports whether b differs from a only by its revision and
// by aborts added to PendingEvents.
func onlyAuditAdded(a, b *Flight) bool {
	if len(b.PendingEvents) <= len(a.PendingEvents) {
		return false
	}
	for _, p := range b.PendingEvents[len(a.PendingEvents):] {
		if claimKinds[p.Type][1] != "abort" {
			return false
		}
	}
	x, y := a.Clone(), b.Clone()
	x.Rev, y.Rev = 0, 0
	x.PendingEvents, y.PendingEvents = nil, nil
	return reflect.DeepEqual(x, y)
}

// storeFaulty reports whether err is an injected store failure.
func (m *invModel) storeFaulty(err error) bool {
	return strings.Contains(err.Error(), "store unavailable")
}

func (m *invModel) snapshot(ctx context.Context) *Flight {
	f, err := m.mem.Load(context.WithoutCancel(ctx), m.id)
	if err != nil {
		m.fail("flight vanished: %v", err)
		return &Flight{}
	}
	return f
}

func rolledBack(f *Flight) bool { return f.Stage == StageRolledBack && f.RollbackVerified }
func pendingRB(f *Flight) bool  { return f.Rollback != nil && !f.Stage.Terminal() }

func (m *invModel) check(ctx context.Context, op string, pre *Flight, out Outcome, err error) {
	f := m.snapshot(ctx)
	m.mu.Lock()
	truth := make([]string, 0, len(m.truth))
	for id := range m.truth {
		truth = append(truth, id)
	}
	peak := m.peak
	m.mu.Unlock()
	m.mu.Lock()
	nested, overtaken := m.depth > 0, (m.tookOver && m.depth == 0) || m.paused
	m.mu.Unlock()
	m.checkRollbackSet(f, truth)
	m.checkOutcome(op, pre, f, out, err, overtaken)
	if !nested {
		m.checkTrail(f, false)
	}
	if peak > maxOutstandingDeliveries {
		m.fail("(d) %d sink calls outstanding, cap %d", peak, maxOutstandingDeliveries)
	}
	if overtaken && errors.Is(err, ErrLeaseLost) {
		cover("overtaken run stopped with lease lost")
	}
	if errors.Is(err, ErrLeaseLost) && !overtaken {
		m.mu.Lock()
		tl := strings.Join(m.tl[max(0, len(m.tl)-40):], "\n      ")
		m.mu.Unlock()
		m.fail("(g) %s lost its lease: %v\n      timeline:\n      %s", op, err, tl)
	}
	// A run that was overtaken may not write the marker any more: the new
	// owner's first evaluation sees the breach again.
	if breachPersisted(f) && !sameGates(f, pre) && m.storeFaults.Load() == 0 && f.Rollback == nil && !rolledBack(f) && !overtaken {
		m.fail("(f) a breach was persisted in %s with no rollback marker (stage %s): %v", op, f.Stage, err)
	}
	m.cover(pre, f, out, err)
	m.prev = f
	if f.Stage.Terminal() && len(m.violations) == 0 && !nested {
		m.ended = true // step starts the next flight
	}
}

// nextFlight starts a fresh flight once the current one has ended, so a run
// keeps exercising early stages. The directory is reset to empty: if the last
// flight was RolledBack, check already required that nothing was left applied.
func (m *invModel) nextFlight() {
	m.seq++
	spec := testSpec()
	spec.ID = fmt.Sprintf("FLT-%d", 1842+m.seq)
	spec.RequiresApproval, spec.WatchWindow = m.intn(2) == 0, invWindow
	f, err := New(spec, m.clk.Now())
	if err == nil {
		err = m.mem.Create(context.Background(), f)
	}
	if err != nil {
		m.fail("next flight: %v", err)
		return
	}
	m.mu.Lock()
	m.id, m.prev = spec.ID, nil
	m.truth, m.applyCall, m.applyOK = map[string]bool{}, map[string]int{}, map[string]int{}
	m.seen = map[claim]bool{}
	m.mu.Unlock()
}

// pickOp mostly moves the flight along its natural path and sometimes does
// something random, so deep states are reached and the odd operation still
// lands in an awkward one.
func (m *invModel) pickOp() string {
	if m.intn(100) < 2 {
		return "burst"
	}
	if m.intn(100) < 5 {
		return "churn"
	}
	if m.intn(100) < 30 {
		return invOps[m.intn(len(invOps))]
	}
	f := m.snapshot(context.Background())
	switch {
	case f.Stage == StageDraft && f.RequiresApproval && f.ApprovedBy == "":
		return "approve"
	case f.Stage == StageDraft:
		return "start"
	case f.Stage == StageCanary || pendingRB(f):
		return "resume"
	case f.Stage != StageObserve:
		return "watch"
	case f.Promoting:
		return []string{"promote", "resume"}[m.intn(2)]
	case f.Held:
		return []string{"release", "watch", "rollback"}[m.intn(3)]
	case f.Eligible(m.clk.Now()):
		return "promote"
	}
	return "watch"
}

func (m *invModel) cover(pre, f *Flight, out Outcome, err error) {
	m.mu.Lock()
	outage := m.outage
	m.mu.Unlock()
	switch {
	case rolledBack(f) && !rolledBack(pre):
		cover("rolled back")
	case pendingRB(f) && pre.Rollback == nil:
		cover("rollback left pending")
	}
	if f.Stage == StagePromoted && pre.Stage != StagePromoted {
		cover("promoted")
	}
	if f.Stage == StageObserve && f.Promoting && contains(f.Applied, "p1") && !contains(f.Verified, "p1") {
		cover("promotion interrupted with p1 unverified")
	}
	if outage && f.Rollback != nil && pre.Rollback == nil {
		cover("rollback begun during an audit/metrics outage")
	}
	if errors.Is(err, ErrNotEligible) && strings.Contains(err.Error(), "went stale before the commit") {
		cover("terminal commit refused: samples went stale during the audit wait")
	}
	if errors.Is(err, ErrNotEligible) {
		switch {
		case strings.Contains(err.Error(), "went stale"):
			cover("step refused at the write boundary")
		case strings.Contains(err.Error(), "samples are stale"):
			cover("step refused at the marker")
		default:
			cover("promotion refused: data not ok")
		}
	}
	if breachPersisted(f) && !sameGates(f, pre) {
		cover("breach persisted")
	}
	if out != "" {
		cover("outcome " + string(out))
	}
	if errors.Is(err, ErrSink) {
		cover("audit failure reported")
	}
}

// sameGates reports whether an operation left the stored gate results alone;
// only a gate evaluation changes them.
func sameGates(a, b *Flight) bool {
	if len(a.Gates) != len(b.Gates) {
		return false
	}
	for i := range a.Gates {
		if a.Gates[i].Status != b.Gates[i].Status || !a.Gates[i].LastSample.Equal(b.Gates[i].LastSample) {
			return false
		}
	}
	return true
}

func breachPersisted(f *Flight) bool {
	for _, g := range f.Gates {
		if g.Status == GateBreach {
			return true
		}
	}
	return false
}

func (m *invModel) checkRollbackSet(f *Flight, truth []string) {
	for _, id := range truth {
		if !contains(f.Applied, id) {
			m.fail("(a) step %s is applied at the executor but not in the rollback set %v (stage %s)", id, f.Applied, f.Stage)
		}
	}
	if m.prev != nil {
		for _, id := range m.prev.Applied {
			if !contains(f.Applied, id) {
				m.fail("(a) the rollback set shrank: lost %s, now %v", id, f.Applied)
			}
		}
	}
	for _, id := range f.Verified {
		if !contains(f.Applied, id) {
			m.fail("(a) verified step %s is not in the rollback set", id)
		}
	}
	if f.RollbackVerified && f.Stage != StageRolledBack {
		m.fail("(c) RollbackVerified in stage %s", f.Stage)
	}
	if rolledBack(f) && len(truth) > 0 {
		m.fail("(c) flight is verified RolledBack while the executor still holds %v", truth)
	}
}

// checkTrail asserts (l) per attempt ID, against what the sink recorded
// (acknowledged or not). It is only meaningful when no run is in the middle of
// publishing, so nested checks skip it. strict (the drain) allows nothing to
// be left pending or queued.
func (m *invModel) checkTrail(f *Flight, strict bool) {
	committed := map[string]string{}
	for _, h := range f.History {
		if h.AttemptID != "" {
			committed[h.AttemptID] = h.Event
		}
	}
	pendingDone, pendingAbort := map[string]bool{}, map[string]bool{}
	for _, p := range f.PendingEvents {
		_, isCommitted := committed[p.AttemptID]
		switch claimKinds[p.Type][1] {
		case "done":
			pendingDone[p.AttemptID] = true
			if !isCommitted {
				m.fail("(l) %s: a pending completion %s (%s) for a record that is not in the history", f.ID, p.AttemptID, p.Record)
			}
		case "abort":
			pendingAbort[p.AttemptID] = true
			cover("abort kept in the record for later delivery")
		default:
			m.fail("(l) %s: pending event %s is neither a completion nor an abort", f.ID, p.Type)
		}
	}
	queued := map[string]bool{}
	for _, run := range m.runs {
		run.queueMu.Lock()
		for _, p := range run.queued[f.ID] {
			queued[p.AttemptID] = true
		}
		run.queueMu.Unlock()
	}
	if len(queued) > 0 {
		cover("abort queued by the runner (record write failed)")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.led[f.ID]
	if l == nil {
		l = newLedger()
	}
	bad := func(format string, args ...any) { m.violations = append(m.violations, fmt.Sprintf(format, args...)) }
	if strict && (len(f.PendingEvents) > 0 || len(queued) > 0) {
		bad("(l) %s: with every collaborator behaving, still pending %v and queued %v", f.ID, f.PendingEvents, queued)
	}
	for id, kind := range committed {
		if l.done[id] == 0 && !pendingDone[id] {
			bad("(l) %s: the %s record (attempt %s) was committed, but no completion was recorded and none is pending", f.ID, kind, id)
		}
	}
	for id, n := range l.done {
		if _, ok := committed[id]; !ok && n > 0 {
			bad("(l) %s: a completion was recorded for attempt %s (%s), which was never committed", f.ID, id, l.kind[id])
		}
	}
	for id, n := range l.attempt {
		if _, ok := committed[id]; ok || n == 0 {
			continue
		}
		if l.abort[id] == 0 && !pendingAbort[id] && !queued[id] {
			bad("(l) %s: attempt %s (%s) was recorded %d times and not committed, and no abort was recorded, pending or queued", f.ID, id, l.kind[id], n)
		}
	}
}

func (m *invModel) checkOutcome(op string, pre, f *Flight, out Outcome, err error, overtaken bool) {
	unconfirmed := errors.Is(err, errStateUnconfirmed)
	if overtaken {
		// A run that was overtaken reports what it saw when it stopped;
		// the new owner may have finished the work since.
		unconfirmed = true
	}
	switch {
	case out == OutcomeRolledBack && !rolledBack(f):
		m.fail("(b) %s reported rolled_back; persisted stage %s verified=%v", op, f.Stage, f.RollbackVerified)
	case out == OutcomeRollbackPending && !pendingRB(f) && !unconfirmed:
		m.fail("(b) %s reported rollback_pending; persisted stage %s marker=%v", op, f.Stage, f.Rollback != nil)
	case out == OutcomePromoted && f.Stage != StagePromoted:
		m.fail("(b) %s reported promoted; persisted stage %s", op, f.Stage)
	case errors.Is(err, ErrRolledBack) && !rolledBack(f):
		m.fail("(b) %s wrapped ErrRolledBack; persisted stage %s verified=%v", op, f.Stage, f.RollbackVerified)
	case errors.Is(err, ErrRollbackPending) && !pendingRB(f) && !unconfirmed:
		m.fail("(b) %s wrapped ErrRollbackPending; persisted stage %s marker=%v", op, f.Stage, f.Rollback != nil)
	case op == "rollback" && err == nil && !rolledBack(f):
		m.fail("(b) operator rollback succeeded but persisted stage is %s", f.Stage)
	}
	if (op != "watch" && op != "resume") || overtaken {
		return
	}
	switch {
	case !rolledBack(pre) && !pre.Stage.Terminal() && rolledBack(f) && out != OutcomeRolledBack:
		m.fail("(b) %s rolled the flight back but reported %q (%v)", op, out, err)
	case pre.Rollback == nil && pendingRB(f) && out != OutcomeRollbackPending:
		m.fail("(b) %s left a rollback pending but reported %q (%v)", op, out, err)
	}
}

// drain lets every collaborator behave and checks that nothing is stuck: a
// pending rollback completes, and an applied step can always be rolled back.
func (m *invModel) drain() {
	m.mu.Lock()
	m.faultsOn, m.countdown = false, -1
	m.mu.Unlock()
	for range 4 {
		m.clk.Advance(5 * invLease) // any stale lease has expired
		f := m.snapshot(context.Background())
		m.mu.Lock()
		n := len(m.truth)
		m.mu.Unlock()
		if f.Stage.Terminal() && (!rolledBack(f) || n == 0) {
			break
		}
		pre := f
		var out Outcome
		var err error
		switch {
		case pendingRB(f):
			out, err = m.run.Resume(context.Background(), m.id, "mchen", "drain")
		case n > 0 || f.Stage == StageCanary || f.Stage == StageObserve:
			err = m.run.Rollback(context.Background(), m.id, "sam", "drain")
		default:
			return
		}
		m.trace = append(m.trace, fmt.Sprintf("drain -> %q %v", out, err))
		m.check(context.Background(), "drain", pre, out, err)
	}
	f := m.snapshot(context.Background())
	m.mu.Lock()
	n := len(m.truth)
	m.mu.Unlock()
	if !f.Stage.Terminal() && (pendingRB(f) || n > 0) {
		m.fail("(h) not recoverable: stage %s marker=%v executor holds %d steps", f.Stage, f.Rollback != nil, n)
	}
	m.drainCompletions(f)
}

// drainCompletions checks the other half of (l): what a faulty run left
// pending in the record, or queued in a runner, is delivered once the sink
// and the store behave, by the next operation on the flight, whichever runner
// makes it. Each runner then makes one operation (its claim is a write, which
// carries its queue into the record, and the operation delivers what the
// record owes), and afterwards nothing may be left and every attempt must be
// resolved.
func (m *invModel) drainCompletions(f *Flight) {
	owed := len(f.PendingEvents) > 0
	for _, run := range m.runs {
		owed = owed || run.hasQueued(f.ID)
	}
	if owed {
		cover("audit events left owed until the drain")
		for i := range m.runs {
			m.clk.Advance(5 * invLease)
			run := m.runs[len(m.runs)-1-i]
			_, err := run.Resume(context.Background(), m.id, "mchen", "drain")
			m.trace = append(m.trace, fmt.Sprintf("drain audit (runner %d) -> %v", len(m.runs)-1-i, err))
		}
	}
	m.checkTrail(m.snapshot(context.Background()), true)
}

// runSeed plays one seed and returns its violations.
func runSeed(seed int64, ops int) (steps int, bad []string) {
	m, err := newInvModel(seed)
	if err != nil {
		return 0, []string{fmt.Sprintf("seed %d: setup: %v", seed, err)}
	}
	defer close(m.release)
	for range ops {
		m.step()
		steps++
		if len(m.violations) > 0 {
			break
		}
	}
	m.drain()
	if len(m.violations) > 0 {
		tail := m.trace[max(0, len(m.trace)-12):]
		return steps, []string{fmt.Sprintf("seed %d: %s\n  last operations:\n    %s", seed, strings.Join(m.violations, "; "), strings.Join(tail, "\n    "))}
	}
	return steps, nil
}

func TestRunnerInvariantsUnderFaults(t *testing.T) {
	seeds, ops := 80, 30
	if os.Getenv("FD_EXHAUSTIVE") == "1" {
		seeds = 5000
		if v, err := strconv.Atoi(os.Getenv("FD_SEEDS")); err == nil && v > 0 {
			seeds = v
		}
	}
	first := int64(1)
	if v, err := strconv.ParseInt(os.Getenv("FD_FIRST_SEED"), 10, 64); err == nil {
		first = v
	}
	var next, steps atomic.Int64
	var mu sync.Mutex
	var bad []string
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1) - 1
				if i >= int64(seeds) {
					return
				}
				n, v := runSeed(first+i, ops)
				steps.Add(int64(n))
				if len(v) > 0 {
					mu.Lock()
					bad = append(bad, v...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	t.Logf("%d seeds, %d operations, %d violations", seeds, steps.Load(), len(bad))
	invCover.Lock()
	t.Logf("coverage of states: %v", invCover.n)
	invCover.Unlock()
	for _, b := range bad[:min(len(bad), 5)] {
		t.Error(b)
	}
	if len(bad) > 5 {
		t.Errorf("... and %d more", len(bad)-5)
	}
}
