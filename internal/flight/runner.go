// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Executor performs the plan's operations against the directory (or
// certificate store, or update supervisor). All three methods must be
// idempotent: a resumed run may repeat the operation that was in flight.
//
// Rollback must also be safe for a step that never ran. The runner records a
// step as possibly applied (Flight.Applied) before it calls Apply, and that
// set only ever grows, so that undo and read-back cover every step that might
// have had an effect, including one whose Apply call was interrupted, failed
// after taking effect, or was refused at the last moment. Undoing such a step
// must be a no-op, and Verify must report false for it.
type Executor interface {
	// Apply performs the step.
	Apply(ctx context.Context, step Step) error
	// Rollback undoes the step using its inverse.
	Rollback(ctx context.Context, step Step) error
	// Verify reads back and reports whether the step's intended (applied)
	// state is present. After a rollback the expected answer is false.
	Verify(ctx context.Context, step Step) (bool, error)
}

// MetricsSource supplies gate samples.
type MetricsSource interface {
	Samples(ctx context.Context, metrics []string) ([]Sample, error)
}

// Outcome says where a watch or resume ended.
type Outcome string

// Outcomes.
const (
	// OutcomeEligible means the watch window completed with all gates ok. The
	// flight is still in Observe; Promote is an explicit step.
	OutcomeEligible Outcome = "eligible"
	// OutcomeHeld is reported when a held flight's watch ends because the hold
	// was released but a gate is still not ok. A held flight is otherwise
	// watched until released, rolled back or canceled, even past the window.
	OutcomeHeld Outcome = "held"
	// OutcomeRolledBack means the flight was rolled back: Stage is RolledBack
	// with RollbackVerified persisted. The accompanying error, if any, is an
	// audit failure (ErrSink) only.
	OutcomeRolledBack Outcome = "rolled_back"
	// OutcomeRollbackPending means a rollback began but is not complete: an
	// undo, read-back or save failed. The flight is not rolled back; the error
	// says why, and Resume or Rollback retries.
	OutcomeRollbackPending Outcome = "rollback_pending"
	// OutcomePreempted is no longer returned: a run that finds a rollback
	// request carries it out itself and reports OutcomeRolledBack (or
	// OutcomeRollbackPending). It is kept so that existing callers compile.
	OutcomePreempted Outcome = "preempted"
	// OutcomePromoted means the flight was promoted.
	OutcomePromoted Outcome = "promoted"
)

// DefaultInterval is the gate evaluation period when none is configured.
const DefaultInterval = 30 * time.Second

// RunnerConfig configures a Runner.
type RunnerConfig struct {
	Engine   *Engine
	Store    Store
	Executor Executor
	Metrics  MetricsSource
	// Interval is the gate evaluation period (default DefaultInterval).
	Interval time.Duration
	Eval     EvalOptions
	// Owner names this runner process in leases. Set it to something unique
	// per process in production; the default is "runner".
	Owner string
	// LeaseTTL is how long a claim stays valid without renewal (default 5
	// minutes). Every step and every gate evaluation renews it.
	LeaseTTL time.Duration
	// MetricsTimeout bounds each metrics read (default Interval/2, and always
	// below Interval). A read that takes longer counts as no samples for that
	// tick, so a hung source cannot stall the watch or hold the lease.
	MetricsTimeout time.Duration
	// AuditTimeout bounds each event delivery to the sink (default
	// Interval/2). AuditTimeout + MetricsTimeout + Interval must be below
	// LeaseTTL, so that the waits of a safety path fit inside one lease. A sink that blocks or ignores its
	// context makes the delivery fail with ErrSink after this long, so a
	// stalled sink cannot hold up a rollback decision, an undo or a read-back.
	// It applies to the Runner's Engine for all events: forward paths fail
	// closed on the resulting error, safety paths carry on and report it.
	AuditTimeout time.Duration
}

// DefaultLeaseTTL is the lease length when none is configured.
const DefaultLeaseTTL = 5 * time.Minute

// Runner drives flights. Every state change is persisted before the runner
// moves on, so stopping at any point leaves a resumable flight. A flight
// should have one driving goroutine; operator actions (Hold, Rollback) may run
// concurrently and are reconciled through the store's revision check.
//
// Concurrency: Start, Promote, Resume, Watch and Rollback each claim a lease
// on the flight (a compare-and-set of an owner token and expiry through the
// Store's revision check) before any side effect, and renew it as they work.
// A second concurrent call fails with ErrLeased instead of applying a step a
// second time. If a lease expires (crashed run), the next claimant takes over
// and may repeat the one step that was in flight, which is why Executor
// operations must be idempotent. An operator who needs to stop a running
// flight places a Hold; the run stops at the next step boundary.
type Runner struct {
	cfg RunnerConfig

	metricsMu      sync.Mutex
	metricsPending map[string]chan metricsResult

	// queued holds, per flight, aborts whose delivery failed and that are not
	// yet written into the flight record (see queueAbort).
	queueMu sync.Mutex
	queued  map[string][]PendingEvent
}

// claim is the identity of one run's hold on a flight: the unique token it
// wrote and the epoch that write produced. Both must match what is stored
// before the run may renew, release or change the flight. The token alone is
// not enough on a store shared by several processes, and the epoch alone does
// not say whose claim it was.
type claim struct {
	token string
	epoch int64
}

type claimKey struct{}

func claimFrom(ctx context.Context) (claim, bool) {
	c, ok := ctx.Value(claimKey{}).(claim)
	return c, ok
}

// newToken makes a claim token that cannot repeat across runners, processes or
// restarts: the owner (for people reading a stored flight) plus 128 bits from
// the system's random source.
func newToken(owner string) string { return owner + "#" + rand.Text() }

// tokenOwner is the readable half of a claim token, the owner, for error
// text. The random half is never shown: it is what makes the claim
// unguessable, so it stays in the store (FD-PR1-G3s-04).
func tokenOwner(tok string) string {
	if i := strings.LastIndexByte(tok, '#'); i >= 0 {
		return tok[:i]
	}
	return "another run"
}

// matches reports whether f carries this claim: the same token written at the
// same epoch.
func (c claim) matches(f *Flight) bool {
	return c.token != "" && f.LeaseToken == c.token && f.LeaseEpoch == c.epoch
}

// holds reports whether f carries this claim and the claim has not expired at
// now. An expired claim is stale even when nobody has taken over yet.
func (c claim) holds(f *Flight, now time.Time) bool {
	return c.matches(f) && now.Before(f.LeaseExpires)
}

// FencingToken returns the lease epoch of the run that is calling the
// Executor. It increases on every claim of the flight, so an Executor that
// remembers the highest epoch it has accepted per target can reject a stale
// writer (a run whose lease expired) with a lower one. ok is false outside a
// runner call.
func FencingToken(ctx context.Context) (epoch int64, ok bool) {
	c, ok := claimFrom(ctx)
	return c.epoch, ok
}

// leaseBudget is the part of a run's lease that is still unspent, carried in
// the run's context. Every wait on a collaborator that is not the store (an
// audit delivery, a metrics read) is capped by it, so that waiting can never
// carry the run past its lease and make the next safety write fail.
type leaseBudget struct {
	clock   Clock
	margin  time.Duration
	expires atomic.Int64 // UnixNano of the lease expiry
}

type budgetKey struct{}

var errNoLeaseBudget = errors.New("flight: no lease budget left for another wait")

func budgetFrom(ctx context.Context) *leaseBudget {
	b, _ := ctx.Value(budgetKey{}).(*leaseBudget)
	return b
}

func (b *leaseBudget) set(t time.Time) { b.expires.Store(t.UnixNano()) }

// left is the time until the lease expires.
func (b *leaseBudget) left() time.Duration {
	return time.Unix(0, b.expires.Load()).Sub(b.clock.Now())
}

// cap limits a wait of d to what the lease allows, keeping margin in hand for
// the safety write that follows. It returns 0 when nothing is left.
func (b *leaseBudget) cap(d time.Duration) time.Duration {
	return max(0, min(d, b.left()-b.margin))
}

// noteLease records the stored lease expiry of the calling run's own claim
// (token and epoch) in its budget. Flights that someone else holds, or that
// carry an older claim of the same owner, are ignored.
func noteLease(ctx context.Context, f *Flight) {
	b := budgetFrom(ctx)
	c, ok := claimFrom(ctx)
	if b == nil || !ok || !c.matches(f) {
		return
	}
	b.set(f.LeaseExpires)
}

// ensureBudget renews the run's lease before a wait of up to need if the
// unspent lease would not cover it plus the margin. Calls that hold no lease
// pass through. It must not be called from inside a store mutation.
func (r *Runner) ensureBudget(ctx context.Context, id string, need time.Duration) error {
	b := budgetFrom(ctx)
	if _, held := claimFrom(ctx); b == nil || !held || b.left()-b.margin >= need {
		return nil
	}
	_, err := r.mutateOwned(ctx, id, func(*Flight) error { return nil })
	return err
}

// claim acquires the lease and returns a context carrying the token plus a
// function that releases it.
func (r *Runner) claim(ctx context.Context, id string) (context.Context, func() error, error) {
	tok := newToken(r.cfg.Owner)
	var epoch int64
	var expires time.Time
	// The one write that is not fenced by a claim: it creates one.
	_, err := r.mutate(ctx, id, writeAs{}, func(f *Flight) error {
		now := r.cfg.Engine.clock.Now()
		if f.LeaseToken != "" && now.Before(f.LeaseExpires) {
			return fmt.Errorf("%w: held by %s (epoch %d) until %s", ErrLeased, tokenOwner(f.LeaseToken), f.LeaseEpoch, f.LeaseExpires.Format(time.RFC3339))
		}
		if f.LeaseEpoch == math.MaxInt64 {
			return fmt.Errorf("%w: lease epoch exhausted", ErrInvalid)
		}
		f.LeaseEpoch++
		epoch = f.LeaseEpoch
		f.LeaseToken, f.LeaseExpires = tok, now.Add(r.cfg.LeaseTTL)
		expires = f.LeaseExpires
		// A recorded rollback request survives the claim: the new holder
		// carries it out (see honorRequest).
		return nil
	}, nil)
	if err != nil {
		return ctx, nil, err
	}
	mine := claim{token: tok, epoch: epoch}
	release := func() error { return r.releaseClaim(ctx, id, mine) }
	b := &leaseBudget{clock: r.cfg.Engine.clock, margin: r.cfg.Interval}
	b.set(expires)
	lctx := context.WithValue(context.WithValue(ctx, claimKey{}, mine), budgetKey{}, b)
	lctx = context.WithValue(lctx, replayKey{}, r.newReplay())
	return lctx, release, nil
}

// releaseClaim clears the lease if, and only if, it is this very claim and
// still unexpired, at the load and at the store's commit. Anything else (a
// newer claim, an expired one, none) is left exactly as it is, with no write
// at all, so a late release can never undo someone else's lease. The claim
// travels in the write's context so that the author of the write is known to
// whatever audits the store.
func (r *Runner) releaseClaim(ctx context.Context, id string, mine claim) error {
	rctx := context.WithValue(context.WithoutCancel(ctx), claimKey{}, mine)
	_, err := r.mutate(rctx, id, writeAs{c: &mine, release: true}, func(f *Flight) error {
		f.LeaseToken, f.LeaseExpires = "", time.Time{}
		return nil
	}, nil)
	if errors.Is(err, ErrLeaseLost) {
		return nil // nothing of ours left to release
	}
	return err
}

// writeAs says under what authority mutate writes. With c nil the write is
// checked by the revision only (creating a claim, an operator action). With c
// set, the claim must hold at the load, before the save and at the store's
// commit; the lease is renewed in the same write unless the write is the
// release that ends the claim.
type writeAs struct {
	c        *claim
	release  bool
	annotate bool // recordQueued's own write: it does not record again
}

// withLease runs fn under a lease, releasing it afterwards.
// After fn, the events earlier runs left owed to the audit trail are
// replayed within what is left of the operation's replay budget (see
// replay). The replay never comes before fn: an operation's own safety work
// (its first gate evaluation, a pending or requested rollback) is never
// delayed by old audit events. A replay failure is reported with fn's result.
func (r *Runner) withLease(ctx context.Context, id string, fn func(context.Context) error) (err error) {
	lctx, release, err := r.claim(ctx, id)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	ferr := fn(lctx)
	_, rerr := r.replay(lctx, id, true)
	return errors.Join(ferr, rerr)
}

// NewRunner validates the configuration.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if cfg.Engine == nil || cfg.Store == nil || cfg.Executor == nil || cfg.Metrics == nil {
		return nil, errors.New("flight: runner needs an engine, a store, an executor and a metrics source")
	}
	if cfg.Interval < 0 {
		return nil, errors.New("flight: runner interval is negative")
	}
	if cfg.Interval == 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = DefaultLeaseTTL
	}
	if cfg.Owner == "" {
		cfg.Owner = "runner"
	}
	if err := cfg.timeouts(); err != nil {
		return nil, err
	}
	// The lease is renewed once per tick, so a tick must fit well inside it.
	if cfg.Interval > cfg.LeaseTTL/3 {
		return nil, fmt.Errorf("flight: interval %s must not exceed a third of the lease TTL %s", cfg.Interval, cfg.LeaseTTL)
	}
	cfg.Engine.auditTimeout.Store(int64(cfg.AuditTimeout))
	return &Runner{cfg: cfg}, nil
}

// timeouts validates the metrics and audit bounds and fills in their defaults.
// Interval and LeaseTTL are already set.
func (cfg *RunnerConfig) timeouts() error {
	if cfg.MetricsTimeout < 0 || cfg.MetricsTimeout >= cfg.Interval && cfg.MetricsTimeout != 0 {
		return errors.New("flight: metrics timeout must be positive and below the interval")
	}
	if cfg.MetricsTimeout == 0 {
		cfg.MetricsTimeout = cfg.Interval / 2
	}
	if cfg.AuditTimeout < 0 {
		return errors.New("flight: audit timeout is negative")
	}
	if cfg.AuditTimeout == 0 {
		cfg.AuditTimeout = cfg.Interval / 2
	}
	// One audit wait, one metrics read and a tick of margin must fit inside a
	// single lease, so a run that renews before each wait never outlives it.
	if cfg.AuditTimeout+cfg.MetricsTimeout+cfg.Interval >= cfg.LeaseTTL {
		return fmt.Errorf("flight: audit timeout %s + metrics timeout %s + interval %s must be below the lease TTL %s",
			cfg.AuditTimeout, cfg.MetricsTimeout, cfg.Interval, cfg.LeaseTTL)
	}
	return nil
}

// rollbackPending reports whether a rollback has begun on a flight that has
// not yet reached a terminal stage.
func rollbackPending(f *Flight) bool { return f.Rollback != nil && !f.Stage.Terminal() }

const maxMutateAttempts = 5

// errNoChange, returned by a mutation, ends it without a write.
var errNoChange = errors.New("flight: nothing to change")

// commitGuard is a precondition that depends on the time of the commit. For
// the flight as it is about to be saved, through returns the last instant at
// which the write may commit (false: not at all), and refusal is the error
// to return when the commit comes too late. The runner tests it with its own
// clock after every wait the mutation made (an audit delivery) and on every
// revision retry, and then hands the deadline to the Store, which tests it
// again at its commit point (Precondition.Through).
type commitGuard struct {
	through func(f *Flight) (time.Time, bool)
	refusal func() error
}

// mutateOwned is how a run changes a flight it holds: the only write path of
// runner code, apart from claiming and releasing the lease itself. On every
// revision retry it loads the flight, requires the caller's claim (token and
// epoch) to be the stored one and unexpired, applies fn, requires the claim
// once more (fn may have waited on the audit sink), runs the guards, renews
// the lease and saves with the claim and the guards' deadline as the Store's
// Precondition, so the store judges both at its own commit point. A caller
// that lost its claim therefore changes nothing, whatever fn did or however
// long the save took, and gets ErrLeaseLost. Calls without a claim are
// refused for the same reason.
//
// If the write made a claiming record (a transition or a hold), the events
// the flight owes the trail are delivered afterwards (flushPending), and a
// failed delivery is joined into the result. Any other write never delivers:
// what an earlier run left pending is delivered at the start of the next
// operation, so an audit outage can never turn a safety write (a gate result,
// a rollback marker) into a failure.
func (r *Runner) mutateOwned(ctx context.Context, id string, fn func(*Flight) error, guards ...commitGuard) (*Flight, error) {
	moved := false
	f, err := r.fenced(ctx, id, recording(fn, &moved), guards)
	if moved {
		err = errors.Join(err, r.flushPending(ctx, id, true))
	}
	return f, err
}

// recording wraps fn so that moved reports whether its last try added a
// claiming record.
func recording(fn func(*Flight) error, moved *bool) func(*Flight) error {
	return func(f *Flight) error {
		before := len(f.History)
		ferr := fn(f)
		*moved = len(attempted(f.History[before:], nil)) > 0
		return ferr
	}
}

// fenced is mutateOwned without the delivery of pending events. Only
// mutateOwned and deliverPending (which clears what it delivered) call it.
func (r *Runner) fenced(ctx context.Context, id string, fn func(*Flight) error, guards []commitGuard) (*Flight, error) {
	c, ok := claimFrom(ctx)
	if !ok {
		return nil, fmt.Errorf("%w: no claim on the flight", ErrLeaseLost)
	}
	return r.mutate(ctx, id, writeAs{c: &c}, fn, guards)
}

// operatorWrite is how an operator action (Approve, Hold, Release) changes a
// flight: through mutateOperator, then, like mutateOwned, the delivery of
// the events the flight owes the trail, cleared through the operator path.
func (r *Runner) operatorWrite(ctx context.Context, id string, fn func(*Flight) error) error {
	moved := false
	_, err := r.mutateOperator(ctx, id, recording(fn, &moved))
	if moved {
		err = errors.Join(err, r.flushPending(ctx, id, false))
	}
	return err
}

// mutateOperator is how a write that holds no lease (an operator action, a
// rollback request, clearing delivered audit events after one) changes a
// flight: revision-checked only. It never uses a claim, even when ctx carries
// one (an Executor that puts a hold from inside Apply passes the run's
// context): the actor is authorized by the Policy, not by the lease.
func (r *Runner) mutateOperator(ctx context.Context, id string, fn func(*Flight) error) (*Flight, error) {
	return r.mutate(ctx, id, writeAs{}, fn, nil)
}

// mutate loads the flight, applies fn and saves, retrying on revision
// conflicts. With attempt it is the one place that calls Store.Save for the
// runner; use mutateOwned or mutateOperator, except for claim and release,
// which create and end a claim, and recordQueued. Persistence ignores
// cancellation so a canceled run still saves. With a claim, the claim must
// hold at the load, again before the save, and at the store's commit (see
// mutateOwned). If an abort could not be delivered and is still queued once
// the write is over, recordQueued writes it into the flight record.
func (r *Runner) mutate(ctx context.Context, id string, w writeAs, fn func(*Flight) error, guards []commitGuard) (*Flight, error) {
	f, err := r.mutateTries(ctx, id, w, fn, guards)
	if !w.annotate && r.hasQueued(id) {
		r.recordQueued(ctx, id)
	}
	return f, err
}

func (r *Runner) mutateTries(ctx context.Context, id string, w writeAs, fn func(*Flight) error, guards []commitGuard) (*Flight, error) {
	sctx := context.WithoutCancel(ctx)
	var lastErr error
	var aborts []error
	for range maxMutateAttempts {
		f, retry, aerr, err := r.attempt(ctx, sctx, id, w, fn, guards)
		if !retry {
			if len(aborts) == 0 {
				return f, err
			}
			// A retraction that could not be delivered for an attempt that was
			// retried is still an audit failure: report it next to the result.
			return f, errors.Join(append(aborts, err)...)
		}
		lastErr = err
		aborts = append(aborts, aerr)
	}
	return nil, errors.Join(append(aborts, lastErr)...)
}

// attempt is one try of mutate. retry is true when the revision moved under it
// (err is then the conflict, and aerr the result of retracting what it
// published). Every attempt fn published, or tried to publish, is retracted
// whenever this try commits nothing. Every write also carries the aborts this
// runner could not deliver or record for the flight (see queueAbort).
func (r *Runner) attempt(ctx, sctx context.Context, id string, w writeAs, fn func(*Flight) error, guards []commitGuard) (f *Flight, retry bool, aerr, err error) {
	f, err = r.cfg.Store.Load(sctx, id)
	if err != nil {
		return nil, false, nil, err
	}
	c := w.c
	var pre Precondition
	if c != nil {
		if !c.holds(f, r.cfg.Engine.clock.Now()) {
			return f, false, nil, ErrLeaseLost
		}
		pre = Precondition{Token: c.token, Epoch: c.epoch, Clock: r.cfg.Engine.clock}
	}
	until := f.LeaseExpires
	before := len(f.History)
	ferr := fn(f)
	if errors.Is(ferr, errNoChange) {
		return f, false, nil, nil
	}
	tried := attempted(f.History[before:], ferr)
	// A failed sink on a safety record still changed the flight: save it. A
	// forward record whose attempt failed is not installed, but its attempt
	// may have been recorded all the same: retract it.
	if ferr != nil && (!errors.Is(ferr, ErrSink) || len(f.History) == before) {
		return f, false, nil, errors.Join(ferr, r.abortUnsaved(ctx, f, tried, ferr))
	}
	// Whatever fn waited for, the claim and the time-dependent preconditions
	// must hold now, or nothing is saved; the store checks them once more at
	// its commit.
	now := r.cfg.Engine.clock.Now()
	through, cerr := commitCheck(w, until, f, now, guards)
	if cerr != nil {
		return f, false, nil, errors.Join(ferr, cerr, r.abortUnsaved(ctx, f, tried, cerr))
	}
	pre.Through = through
	if c != nil && !w.release {
		f.LeaseExpires = now.Add(r.cfg.LeaseTTL)
	}
	carried := r.carryQueued(f)
	if serr := r.cfg.Store.Save(sctx, f, pre); serr != nil {
		serr = refusedAtCommit(serr, f, guards)
		aerr = r.abortUnsaved(ctx, f, tried, serr)
		if errors.Is(serr, ErrConflict) {
			return f, true, aerr, serr
		}
		return f, false, nil, errors.Join(ferr, serr, aerr)
	}
	r.dequeue(id, carried)
	// Only a saved renewal extends the budget: a write that failed did not
	// move the stored expiry, and the run must not plan on time it lacks.
	noteLease(ctx, f)
	return f, false, nil, ferr
}

// attempted lists the claiming records whose attempt event a mutation
// published or tried to publish: those it installed, and a forward record
// whose delivery failed (it may have been recorded even so).
func attempted(added []Transition, ferr error) []Transition {
	var out []Transition
	for _, t := range added {
		if t.AttemptID != "" {
			out = append(out, t)
		}
	}
	var ae *attemptError
	if errors.As(ferr, &ae) {
		out = append(out, ae.attempt)
	}
	return out
}

// commitCheck is the runner's own commit-time test in mutate: the claim, if
// any, must still be unexpired at now (until is the stored expiry it was
// loaded with) and, unless the write releases it, still be on the flight; and
// every guard must pass. It returns the earliest guard deadline, which the
// Store enforces again at its commit.
func commitCheck(w writeAs, until time.Time, f *Flight, now time.Time, guards []commitGuard) (time.Time, error) {
	if c := w.c; c != nil && (!now.Before(until) || !w.release && !c.matches(f)) {
		return time.Time{}, ErrLeaseLost
	}
	var through time.Time
	for _, g := range guards {
		t, ok := g.through(f)
		if !ok || now.After(t) {
			return time.Time{}, g.refusal()
		}
		if through.IsZero() || t.Before(through) {
			through = t
		}
	}
	return through, nil
}

// refusedAtCommit turns the store's ErrNotEligible (the commit came after the
// guards' deadline) into the refusal of the guard whose deadline passed.
func refusedAtCommit(serr error, f *Flight, guards []commitGuard) error {
	if !errors.Is(serr, ErrNotEligible) {
		return serr
	}
	var first *commitGuard
	var at time.Time
	for i, g := range guards {
		if t, ok := g.through(f); ok && (first == nil || t.Before(at)) {
			first, at = &guards[i], t
		}
	}
	if first == nil {
		return serr
	}
	return errors.Join(first.refusal(), serr)
}

// abortUnsaved makes the audit trail true when a mutation published, or tried
// to publish, the attempt of a claiming record and then did not commit it
// (the claim was lost, a guard or the store refused, the revision moved, the
// save failed, or the attempt's own delivery failed): for each one it emits
// the record's abort event with the attempt's ID. A delivery that failed or
// timed out may still have been recorded, so the abort is sent in that case
// too: a duplicate abort is harmless, a missing one is not. An abort whose
// own delivery fails is queued (queueAbort) to be written into the flight
// record and delivered by a later operation. While the run's lease is still
// live, the abort's wait is capped by the lease budget like every other wait,
// so an abort cannot use up the lease a safety path still needs (one that
// does not fit is queued). Once the lease is gone there is nothing left to
// protect, and the abort is delivered in full.
func (r *Runner) abortUnsaved(ctx context.Context, f *Flight, tried []Transition, cause error) error {
	actx := context.WithoutCancel(ctx)
	if b := budgetFrom(ctx); b != nil && b.left() <= 0 {
		actx = context.WithValue(actx, budgetKey{}, (*leaseBudget)(nil))
	}
	errs := make([]error, 0, len(tried))
	for _, t := range tried {
		p := PendingEvent{AttemptID: t.AttemptID, Type: recordEvents[t.Event].Aborted, Record: t.Event,
			From: t.From, To: t.To, Actor: t.Actor, Reason: t.Reason, Err: "not committed: " + cause.Error()}
		if err := r.cfg.Engine.emit(actx, pendingToEvent(f, p, r.cfg.Engine.clock.Now())); err != nil {
			r.queueAbort(f.ID, p)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func pendingToEvent(f *Flight, p PendingEvent, now time.Time) Event {
	ev := eventFor(p.Type, f, now)
	ev.From, ev.To, ev.Actor, ev.Reason, ev.AttemptID, ev.Err = p.From, p.To, p.Actor, p.Reason, p.AttemptID, p.Err
	return ev
}

// Aborts that could not be delivered.
//
// The write that would have committed the record failed, so the abort's
// delivery failure cannot ride on it. The runner keeps the abort in memory
// (queueAbort) and writes it into the flight's PendingEvents with the next
// write of that flight it makes, whatever that write is (carryQueued, in
// attempt), and, if no other write follows, with a write of its own at the
// end of the mutation (recordQueued). Either write is ordered by the revision
// like any other, and adds only an audit record: it changes no lease, stage,
// marker or other state that a claim fences, so it is safe without a claim
// and even from a run whose claim was lost (the owner's next save may have
// to retry once). An abort for an attempt that is in History by then (a later
// try of the same request committed it) is dropped: its completion speaks
// for it. Once written, the abort is delivered like a pending completion, by
// the next operation on the flight. If the store is down, the abort waits in
// memory for this runner's next successful write of the flight; a process
// that ends first loses it, and the attempt then stays unresolved in the
// trail (never a success), where the flight record decides.

// queueAbort remembers an abort whose delivery failed.
func (r *Runner) queueAbort(id string, p PendingEvent) {
	r.queueMu.Lock()
	defer r.queueMu.Unlock()
	for _, q := range r.queued[id] {
		if q.AttemptID == p.AttemptID && q.Type == p.Type {
			return
		}
	}
	if r.queued == nil {
		r.queued = map[string][]PendingEvent{}
	}
	r.queued[id] = append(r.queued[id], p)
}

func (r *Runner) hasQueued(id string) bool {
	r.queueMu.Lock()
	defer r.queueMu.Unlock()
	return len(r.queued[id]) > 0
}

// carryQueued adds the queued aborts for f to the write about to be saved,
// unless the flight already owes them or has committed their record. It
// returns every queued abort it dealt with, to be dropped from the queue once
// the write is saved.
func (r *Runner) carryQueued(f *Flight) []PendingEvent {
	r.queueMu.Lock()
	q := slices.Clone(r.queued[f.ID])
	r.queueMu.Unlock()
	for _, p := range q {
		if !inHistory(f, p.AttemptID) && !owes(f, p) {
			f.PendingEvents = append(f.PendingEvents, p)
		}
	}
	return q
}

func (r *Runner) dequeue(id string, done []PendingEvent) {
	if len(done) == 0 {
		return
	}
	r.queueMu.Lock()
	defer r.queueMu.Unlock()
	r.queued[id] = slices.DeleteFunc(r.queued[id], func(q PendingEvent) bool {
		return slices.ContainsFunc(done, func(d PendingEvent) bool { return d.AttemptID == q.AttemptID && d.Type == q.Type })
	})
	if len(r.queued[id]) == 0 {
		delete(r.queued, id)
	}
}

// recordQueued writes the queued aborts into the flight record, through the
// revision-checked path and as nothing but that (see above). A failure keeps
// them queued for the next write.
func (r *Runner) recordQueued(ctx context.Context, id string) {
	bctx := context.WithValue(context.WithValue(context.WithoutCancel(ctx), claimKey{}, nil), budgetKey{}, (*leaseBudget)(nil))
	_, _ = r.mutate(bctx, id, writeAs{annotate: true}, func(f *Flight) error {
		r.queueMu.Lock()
		q := slices.Clone(r.queued[id])
		r.queueMu.Unlock()
		if slices.ContainsFunc(q, func(p PendingEvent) bool { return !inHistory(f, p.AttemptID) && !owes(f, p) }) {
			return nil // attempt carries the queue into this write
		}
		r.dequeue(id, q) // all of it is already in the record
		return errNoChange
	}, nil)
}

func inHistory(f *Flight, attemptID string) bool {
	return slices.ContainsFunc(f.History, func(t Transition) bool { return t.AttemptID == attemptID })
}

func owes(f *Flight, p PendingEvent) bool {
	return slices.ContainsFunc(f.PendingEvents, func(q PendingEvent) bool { return q.AttemptID == p.AttemptID && q.Type == p.Type })
}

// The replay of owed audit events.
//
// What the record owes the trail (PendingEvents) is replayed after an
// operation's safety work, never before it, and within one total budget per
// operation: replayBudget, one AuditTimeout of waiting on the sink however
// long the queue is, shared by every replay the operation makes (after its
// first gate evaluation, after a claiming write, at its end). Each delivery
// waits at most half an interval, and also no longer than the run's lease
// allows; before each one the holder renews its lease if the wait would not
// fit, checks the caller's cancellation and reloads the flight to see whether
// a rollback has been requested. A request or a cancellation stops the
// replay at once, so a holder notices a request within half an interval
// while replaying. What is not delivered stays pending, and the next
// operation delivers more of it: the queue drains across operations.

// replayBudget is what is left of an operation's replay budget.
type replayBudget struct{ left atomic.Int64 } // nanoseconds

type replayKey struct{}

func (r *Runner) newReplay() *replayBudget {
	b := &replayBudget{}
	b.left.Store(int64(r.cfg.AuditTimeout))
	return b
}

// replayOf returns the operation's replay budget, or a fresh one for a call
// that is not part of an operation (an operator action).
func (r *Runner) replayOf(ctx context.Context) (context.Context, *replayBudget) {
	if b, ok := ctx.Value(replayKey{}).(*replayBudget); ok && b != nil {
		return ctx, b
	}
	b := r.newReplay()
	return context.WithValue(ctx, replayKey{}, b), b
}

// flushPending is replay for a caller that does not need to know whether a
// rollback request stopped it.
func (r *Runner) flushPending(ctx context.Context, id string, owned bool) error {
	_, err := r.replay(ctx, id, owned)
	return err
}

// replay delivers the events the stored flight still owes the trail: the
// completion of each committed record, and each abort written there by
// recordQueued (dropped without delivery if its record was committed since).
// It reads committed state only, so whatever run calls it reports only what
// happened. The delivered events are then cleared, through the fenced path
// when owned (the caller holds the claim) and through the operator path
// otherwise. An event whose delivery fails stays pending, and one that could
// not be cleared is delivered again later: events are identified by their
// attempt ID, so a duplicate is harmless. preempted reports that the replay
// stopped because a rollback was requested.
func (r *Runner) replay(ctx context.Context, id string, owned bool) (preempted bool, err error) {
	// A flight that cannot be read now keeps its events for the next run; a
	// store error here is not an audit failure of this operation.
	if f, lerr := r.load(ctx, id); lerr == nil && len(f.PendingEvents) > 0 {
		return r.deliverPending(ctx, id, f, owned)
	}
	return false, nil
}

// deliverPending is replay for the stored flight f.
func (r *Runner) deliverPending(ctx context.Context, id string, f *Flight, owned bool) (preempted bool, err error) {
	ctx, rb := r.replayOf(ctx)
	if !owned {
		ctx = context.WithValue(ctx, budgetKey{}, (*leaseBudget)(nil))
	}
	var settled []PendingEvent
	var errs []error
	for _, p := range f.PendingEvents {
		if p.Type == recordEvents[p.Record].Aborted && inHistory(f, p.AttemptID) {
			settled = append(settled, p) // committed since: its completion speaks for it
			continue
		}
		d, stop := r.replayWait(ctx, id, rb, owned)
		if stop != replayGo {
			preempted = stop == replayPreempted
			break
		}
		start := r.cfg.Engine.clock.Now()
		dctx, cancel := context.WithTimeout(ctx, d)
		derr := r.cfg.Engine.emit(dctx, pendingToEvent(f, p, r.cfg.Engine.clock.Now()))
		cancel()
		rb.left.Add(-int64(max(0, r.cfg.Engine.clock.Now().Sub(start))))
		if derr != nil {
			errs = append(errs, derr)
			continue
		}
		settled = append(settled, p)
	}
	if len(settled) > 0 {
		drop := func(f *Flight) error {
			left := slices.DeleteFunc(slices.Clone(f.PendingEvents), func(p PendingEvent) bool {
				return slices.ContainsFunc(settled, func(s PendingEvent) bool { return s.AttemptID == p.AttemptID && s.Type == p.Type })
			})
			if len(left) == len(f.PendingEvents) {
				return errNoChange
			}
			f.PendingEvents = left
			return nil
		}
		// A failure here (a lost claim, a store error) only means the event
		// is delivered once more later.
		if owned {
			_, _ = r.fenced(ctx, id, drop, nil)
		} else {
			_, _ = r.mutateOperator(ctx, id, drop)
		}
	}
	return preempted, errors.Join(errs...)
}

type replayStop int

const (
	replayGo replayStop = iota
	replayDone
	replayPreempted
)

// replayWait decides whether the replay may make one more delivery, and for
// how long it may wait on it.
func (r *Runner) replayWait(ctx context.Context, id string, rb *replayBudget, owned bool) (time.Duration, replayStop) {
	if ctx.Err() != nil {
		return 0, replayDone
	}
	d := min(time.Duration(rb.left.Load()), r.cfg.Interval/2)
	if d <= 0 {
		return 0, replayDone
	}
	if !owned {
		return d, replayGo
	}
	if g, err := r.load(ctx, id); err != nil || g.PreemptBy != "" && !g.Stage.Terminal() {
		if err != nil {
			return 0, replayDone
		}
		return 0, replayPreempted
	}
	if r.ensureBudget(ctx, id, d) != nil {
		return 0, replayDone // no lease for another wait: the rest stays pending
	}
	return d, replayGo
}

// honorRequest carries out a recorded rollback request (PreemptBy) on f, if
// there is one: it begins the rollback in the requester's name (or finishes
// the one already under way, which serves it), or, for a draft that has
// changed nothing, stops the flight as Failed. Every run that holds a flight
// calls it before anything else it does with it, at each watch tick and at
// each step boundary, so a request is carried out within one tick or step.
// handled reports that the operation must end with out and err, which are
// those of settle (an audit failure, or the rollback's own failure).
func (r *Runner) honorRequest(ctx context.Context, f *Flight) (out Outcome, handled bool, err error) {
	if f.PreemptBy == "" || f.Stage.Terminal() {
		return "", false, nil
	}
	actor, reason := f.PreemptBy, f.PreemptReason
	// A request written by other means than Rollback may lack what a
	// rollback record needs; it is carried out all the same, never left to
	// block the flight.
	if !ValidActor(actor) || IsReservedActor(actor) {
		actor, reason = RunnerActor, "rollback requested by an unrecognized actor: "+reason
	}
	if strings.TrimSpace(reason) == "" || checkText("reason", reason, maxText, true) != nil {
		reason = "rollback requested (no usable reason recorded)"
	}
	if f.Rollback == nil && f.Stage == StageDraft && len(f.Applied) == 0 {
		_, err := r.mutateOwned(ctx, f.ID, func(f *Flight) error {
			return r.cfg.Engine.transitionPreauthorized(ctx, f, StageFailed, actor, "rollback requested before any change: "+reason)
		})
		return "", true, err
	}
	var rbErr error
	if f.Rollback != nil {
		rbErr = r.finishRollback(ctx, f.ID)
	} else {
		rbErr = r.beginRollback(ctx, f.ID, actor, reason)
	}
	out, err = r.settle(ctx, f.ID, rbErr)
	return out, true, err
}

// requestResult is the error of an operation that returns no Outcome (Start,
// Promote, and the steps inside Resume) when it carried out a rollback
// request recorded on f.
func requestResult(f *Flight, out Outcome, err error) error {
	cause := fmt.Errorf("%w by %s: %s", ErrRollbackRequested, f.PreemptBy, f.PreemptReason)
	return rolledBackError(out, cause, err)
}

func (r *Runner) load(ctx context.Context, id string) (*Flight, error) {
	return r.cfg.Store.Load(context.WithoutCancel(ctx), id)
}

func (r *Runner) emit(ctx context.Context, f *Flight, t EventType, mod func(*Event)) error {
	if err := r.ensureBudget(ctx, f.ID, r.cfg.AuditTimeout); err != nil {
		return err
	}
	ev := eventFor(t, f, r.cfg.Engine.clock.Now())
	if mod != nil {
		mod(&ev)
	}
	return r.cfg.Engine.emit(ctx, ev)
}

// Create validates and stores a new Draft flight and records its creation.
func (r *Runner) Create(ctx context.Context, f *Flight) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.Stage != StageDraft || len(f.History) != 0 {
		return fmt.Errorf("%w: a new flight must be an untouched draft", ErrInvalid)
	}
	if err := f.Validate(); err != nil {
		return err
	}
	if err := runtimeFieldsClear(f); err != nil {
		return err
	}
	f.Rev = 0 // the Store owns the revision
	// The nonce goes into the stored record only: the caller's value stays
	// an untouched draft.
	stored := f.Clone()
	stored.AuditNonce = rand.Text()
	if err := r.cfg.Store.Create(ctx, stored); err != nil {
		return err
	}
	f.Rev = stored.Rev
	return r.emit(ctx, f, EventFlightCreated, func(e *Event) { e.Actor, e.Reason = f.CreatedBy, f.Title })
}

// runtimeFieldsClear rejects a new flight that arrives with state only the
// runner may own: lease, preempt request, progress or rollback records. The
// revision is not rejected; Create resets it because the Store owns it.
func runtimeFieldsClear(f *Flight) error {
	checks := []struct {
		dirty bool
		what  string
	}{
		{f.LeaseToken != "" || f.LeaseEpoch != 0 || !f.LeaseExpires.IsZero(), "lease fields are runner-owned"},
		{f.PreemptBy != "" || f.PreemptReason != "", "preempt fields are runner-owned"},
		{f.Held || f.HeldBy != "" || f.HeldReason != "", "hold state is engine-owned"},
		{f.ApprovedBy != "" || !f.ApprovedAt.IsZero() || f.ReadBackOK, "approval and read-back state are engine-owned"},
		{!f.WatchStart.IsZero() || len(f.Applied) != 0 || len(f.Verified) != 0 || f.Promoting, "execution progress is runner-owned"},
		{f.Rollback != nil || f.RollbackVerified, "rollback state is runner-owned"},
		{f.AuditNonce != "" || len(f.PendingEvents) != 0, "audit attempt state is runner-owned"},
	}
	for _, c := range checks {
		if c.dirty {
			return fmt.Errorf("%w: %s", ErrInvalid, c.what)
		}
	}
	return nil
}

// Approve records an approval (never by the creator).
func (r *Runner) Approve(ctx context.Context, id, actor, reason string) error {
	return r.operatorWrite(ctx, id, func(f *Flight) error { return r.cfg.Engine.Approve(ctx, f, actor, reason) })
}

// Hold blocks forward movement of the flight.
func (r *Runner) Hold(ctx context.Context, id, actor, reason string) error {
	return r.operatorWrite(ctx, id, func(f *Flight) error { return r.cfg.Engine.Hold(ctx, f, actor, reason) })
}

// Release lifts a hold.
func (r *Runner) Release(ctx context.Context, id, actor, reason string) error {
	return r.operatorWrite(ctx, id, func(f *Flight) error { return r.cfg.Engine.Release(ctx, f, actor, reason) })
}

// Start moves a Draft flight forward: Draft to Canary for a staged flight
// (applying and verifying the canary steps, then moving to Observe), or Draft
// to Promoted for a one-step flight after its read-back. An invalid plan moves
// the flight to Failed. A step or read-back failure rolls the flight back
// automatically and returns an error wrapping ErrRolledBack.
func (r *Runner) Start(ctx context.Context, id, actor, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.withLease(ctx, id, func(ctx context.Context) error { return r.start(ctx, id, actor, reason) })
}

func (r *Runner) start(ctx context.Context, id, actor, reason string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if f.Stage != StageDraft {
		return refuse(f, StageCanary, ErrWrongStage, "start applies to drafts")
	}
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return requestResult(f, out, err)
	}
	if verr := f.Validate(); verr != nil {
		_, ferr := r.mutateOwned(ctx, id, func(f *Flight) error {
			return r.cfg.Engine.transitionPreauthorized(ctx, f, StageFailed, RunnerActor, "invalid plan: "+verr.Error())
		})
		return errors.Join(verr, ferr)
	}
	if f.OneStep {
		return r.runOneStep(ctx, id, actor, reason)
	}
	if _, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		return r.cfg.Engine.Transition(ctx, f, StageCanary, actor, reason)
	}); err != nil {
		return err
	}
	return r.runCanary(ctx, id)
}

// runStep applies and verifies one step, recording progress durably before
// and after the side effect.
func (r *Runner) runStep(ctx context.Context, id string, s Step, needFresh bool) error {
	f, err := r.markApplied(ctx, id, s, needFresh)
	if err != nil {
		return err
	}
	if err := r.emit(ctx, f, EventStepApplying, func(e *Event) { e.StepID = s.ID }); err != nil {
		return err
	}
	// The audit write and the store calls above took time: check the samples
	// once more at the write boundary, as close to Apply as possible. The
	// marker stays: the rollback set only grows (see Flight.Applied), and undo
	// of a step that never ran is a no-op.
	if needFresh && !r.gatesFreshNow(f) {
		return refuse(f, StagePromoted, ErrNotEligible, "gate samples went stale before step "+s.ID)
	}
	if err := r.cfg.Executor.Apply(ctx, s); err != nil {
		return r.stepFailure(ctx, f, s, "apply", err)
	}
	if err := r.emit(ctx, f, EventStepApplied, func(e *Event) { e.StepID = s.ID }); err != nil {
		return err
	}
	ok, err := r.cfg.Executor.Verify(ctx, s)
	if err != nil {
		return r.stepFailure(ctx, f, s, "verify", err)
	}
	if !ok {
		return r.stepFailure(ctx, f, s, "verify", ErrVerifyFailed)
	}
	if err := r.markVerified(ctx, id, s); err != nil {
		return err
	}
	return r.emit(ctx, f, EventStepVerified, func(e *Event) { e.StepID = s.ID })
}

// markApplied records, before the side effect, that s is about to be applied.
// For a promotion step it first refuses stale samples.
func (r *Runner) markApplied(ctx context.Context, id string, s Step, needFresh bool) (*Flight, error) {
	return r.mutateOwned(ctx, id, func(f *Flight) error {
		if needFresh && !r.gatesFreshNow(f) {
			return refuse(f, StagePromoted, ErrNotEligible, "gate samples are stale")
		}
		if !contains(f.Applied, s.ID) {
			f.Applied = append(f.Applied, s.ID)
		}
		return nil
	})
}

// markVerified records that s was applied and read back.
func (r *Runner) markVerified(ctx context.Context, id string, s Step) error {
	_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		if !contains(f.Verified, s.ID) {
			f.Verified = append(f.Verified, s.ID)
		}
		return nil
	})
	return err
}

// gatesFreshNow reports whether f's gate samples are fresh at the clock now.
func (r *Runner) gatesFreshNow(f *Flight) bool {
	return gatesFresh(f.Gates, r.cfg.Engine.clock.Now(), r.cfg.Eval)
}

// stepError marks failures of the plan itself (as opposed to cancellation or
// audit failures), which trigger automatic rollback.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return fmt.Sprintf("step %q: %v", e.step, e.err) }
func (e *stepError) Unwrap() error { return e.err }

func (r *Runner) stepFailure(ctx context.Context, f *Flight, s Step, phase string, err error) error {
	if ctx.Err() != nil {
		// Canceled mid-step: not a plan failure. Leave the flight resumable.
		return fmt.Errorf("%s of step %q interrupted: %w", phase, s.ID, ctx.Err())
	}
	sinkErr := r.emit(ctx, f, EventStepFailed, func(e *Event) { e.StepID = s.ID; e.Err = phase + ": " + err.Error() })
	return errors.Join(&stepError{step: s.ID, err: fmt.Errorf("%s: %w", phase, err)}, sinkErr)
}

// rolledBackError wraps ErrRolledBack around cause only when the rollback
// really completed; otherwise the rollback's own error stands, with no claim
// that the flight was rolled back.
func rolledBackError(out Outcome, cause, rbErr error) error {
	if out == OutcomeRolledBack {
		return errors.Join(fmt.Errorf("%w: %w", ErrRolledBack, cause), rbErr)
	}
	return errors.Join(cause, rbErr)
}

// failStep turns a step failure into an automatic rollback.
func (r *Runner) failStep(ctx context.Context, id string, err error) error {
	var se *stepError
	if !errors.As(err, &se) {
		return err
	}
	out, rbErr := r.settle(ctx, id, r.beginRollback(ctx, id, RunnerActor, "automatic rollback: "+se.Error()))
	return rolledBackError(out, err, rbErr)
}

func (r *Runner) runCanary(ctx context.Context, id string) error {
	for {
		f, stop, err := r.canaryBoundary(ctx, id)
		if stop {
			return err
		}
		next, found := Step{}, false
		for _, s := range f.CanaryPlan() {
			if !contains(f.Verified, s.ID) {
				next, found = s, true
				break
			}
		}
		if !found {
			_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
				return r.cfg.Engine.transitionPreauthorized(ctx, f, StageObserve, RunnerActor, "canary steps applied and verified")
			})
			return err
		}
		if err := r.runStep(ctx, id, next, false); err != nil {
			return r.failStep(ctx, id, err)
		}
	}
}

// canaryBoundary is the check at each step boundary of the canary: a pending
// rollback is finished and a recorded request carried out before anything
// else; a flight that left the canary, a canceled run and a hold stop it.
// stop reports that the canary must end with err.
func (r *Runner) canaryBoundary(ctx context.Context, id string) (f *Flight, stop bool, err error) {
	if f, err = r.load(ctx, id); err != nil {
		return nil, true, err
	}
	if rollbackPending(f) {
		return f, true, r.finishRollback(ctx, id)
	}
	if out, handled, herr := r.honorRequest(ctx, f); handled {
		return f, true, requestResult(f, out, herr)
	}
	switch {
	case f.Stage != StageCanary:
		return f, true, refuse(f, StageObserve, ErrWrongStage, "not in canary")
	case ctx.Err() != nil:
		return f, true, ctx.Err()
	case f.Held:
		return f, true, refuse(f, StageObserve, ErrHeld, "held by "+f.HeldBy)
	default:
		return f, false, nil
	}
}

func (r *Runner) runOneStep(ctx context.Context, id, actor, reason string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return requestResult(f, out, err)
	}
	// Dry-run the final transition's rules before any side effect.
	probe := f.Clone()
	probe.ReadBackOK = true
	probe.Applied, probe.Verified = []string{f.Plan[0].ID}, []string{f.Plan[0].ID}
	if err := CheckTransition(probe, StagePromoted, r.cfg.Engine.clock.Now()); err != nil {
		return err
	}
	if err := r.cfg.Engine.Authorize(ctx, f, StagePromoted, actor, reason); err != nil {
		return err
	}
	if !contains(f.Verified, f.Plan[0].ID) {
		if err := r.runStep(ctx, id, f.Plan[0], false); err != nil {
			return r.failStep(ctx, id, err)
		}
		if f, err = r.load(ctx, id); err != nil {
			return err
		}
		if out, handled, err := r.honorRequest(ctx, f); handled {
			return requestResult(f, out, err)
		}
	}
	_, err = r.mutateOwned(ctx, id, func(f *Flight) error {
		f.ReadBackOK = true
		return r.cfg.Engine.transitionPreauthorized(ctx, f, StagePromoted, actor, reason)
	})
	return err
}

// settle derives the outcome of a rollback attempt from committed state, never
// from the attempt's own optimism. err is what the attempt returned: it may be
// nil, an audit failure, or a real failure. A committed rollback keeps err
// (audit only); a rollback that is started but not committed is pending and
// always carries a real error; an attempt that never started a rollback keeps
// its error and has no outcome.
func (r *Runner) settle(ctx context.Context, id string, err error) (Outcome, error) {
	var f *Flight
	var lerr error
	for range maxMutateAttempts { // a transient store error should not hide a committed outcome
		if f, lerr = r.load(ctx, id); lerr == nil {
			break
		}
	}
	switch {
	case lerr != nil:
		return OutcomeRollbackPending, errors.Join(err, fmt.Errorf("%w: %w: %w", ErrRollbackPending, errStateUnconfirmed, lerr))
	case f.Stage == StageRolledBack && f.RollbackVerified:
		return OutcomeRolledBack, err
	case f.Rollback != nil && !f.Stage.Terminal():
		if !errors.Is(err, ErrRollbackPending) {
			err = errors.Join(err, fmt.Errorf("%w: rollback is not complete", ErrRollbackPending))
		}
		return OutcomeRollbackPending, err
	}
	return "", err
}

// errStateUnconfirmed marks an outcome reported as pending only because the
// stored flight could not be read to confirm it.
var errStateUnconfirmed = errors.New("flight: cannot confirm the stored rollback state")

// beginRollback records that a rollback has started, then completes it.
func (r *Runner) beginRollback(ctx context.Context, id, actor, reason string) error {
	// Rollback must finish even if the caller's context is canceled.
	dctx := context.WithoutCancel(ctx)
	f, err := r.mutateOwned(dctx, id, func(f *Flight) error {
		// A run that lost its lease, or a flight that already ended, must
		// never start a rollback: its side effects would hit a flight that
		// someone else now owns.
		if f.Stage.Terminal() {
			return refuse(f, StageRolledBack, ErrTerminal, "flight already ended")
		}
		if f.Rollback == nil {
			f.Rollback = &RollbackState{Actor: actor, Reason: reason, Started: r.cfg.Engine.clock.Now()}
		}
		// A rollback in progress serves any recorded request.
		f.PreemptBy, f.PreemptReason = "", ""
		return nil
	})
	if err != nil {
		return err
	}
	if err := r.emit(dctx, f, EventRollbackStarted, func(e *Event) { e.Actor, e.Reason = actor, reason }); err != nil {
		// Audit failure must not stop a rollback; carry on and report it.
		return errors.Join(err, r.finishRollback(dctx, id))
	}
	return r.finishRollback(dctx, id)
}

// finishRollback undoes applied steps in reverse order, reads each back, and
// only then moves the flight to RolledBack. Any failure leaves the rollback
// pending so that Resume can retry it.
func (r *Runner) finishRollback(ctx context.Context, id string) error {
	ctx = context.WithoutCancel(ctx)
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if f.Rollback == nil {
		return refuse(f, StageRolledBack, ErrWrongStage, "no rollback in progress")
	}
	var sinkErrs []error
	for _, sid := range slices.Backward(f.Applied) {
		if contains(f.Rollback.Done, sid) {
			continue
		}
		s, ok := f.step(sid)
		if !ok {
			return fmt.Errorf("%w: applied step %q is not in the plan", ErrInvalid, sid)
		}
		if err := r.undoStep(ctx, id, f, s, &sinkErrs); err != nil {
			return err
		}
		if _, err := r.mutateOwned(ctx, id, func(f *Flight) error {
			f.Rollback.Done = append(f.Rollback.Done, sid)
			return nil
		}); err != nil {
			return err
		}
	}
	sinkErr, err := r.verifyRollback(ctx, id)
	sinkErrs = append(sinkErrs, sinkErr)
	if err != nil {
		return errors.Join(append(sinkErrs, err)...)
	}
	_, err = r.mutateOwned(ctx, id, func(f *Flight) error {
		f.RollbackVerified = true
		return r.cfg.Engine.transitionPreauthorized(ctx, f, StageRolledBack, f.Rollback.Actor, f.Rollback.Reason)
	})
	return errors.Join(append(sinkErrs, err)...)
}

// undoStep rolls one applied step back (or records that it cannot be undone),
// after renewing the lease. Audit failures are collected in sinkErrs.
func (r *Runner) undoStep(ctx context.Context, id string, f *Flight, s Step, sinkErrs *[]error) error {
	sid := s.ID
	if s.Irreversible {
		*sinkErrs = append(*sinkErrs, r.emit(ctx, f, EventStepIrreversible, func(e *Event) { e.StepID = sid }))
		return nil
	}
	if err := r.leaseCheckpoint(ctx, id); err != nil {
		return err
	}
	if err := r.cfg.Executor.Rollback(ctx, s); err != nil {
		fe := r.emit(ctx, f, EventStepFailed, func(e *Event) { e.StepID = sid; e.Err = "rollback: " + err.Error() })
		return errors.Join(fmt.Errorf("%w: step %q: %w", ErrRollbackPending, sid, err), fe)
	}
	*sinkErrs = append(*sinkErrs, r.emit(ctx, f, EventStepRolledBack, func(e *Event) { e.StepID = sid }))
	return nil
}

// leaseCheckpoint renews the caller's lease (compare-and-set through the
// store) and refuses when the lease was lost or the flight ended. Side effects
// that undo changes call it first, so a stale run does nothing.
func (r *Runner) leaseCheckpoint(ctx context.Context, id string) error {
	_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		if f.Stage.Terminal() {
			return refuse(f, StageRolledBack, ErrTerminal, "flight already ended")
		}
		return nil
	})
	return err
}

// unmarkRolledBack removes sid from the rollback's Done list so that the next
// resume undoes the step again.
func (r *Runner) unmarkRolledBack(ctx context.Context, id, sid string) error {
	_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		f.Rollback.Done = slices.DeleteFunc(slices.Clone(f.Rollback.Done), func(d string) bool { return d == sid })
		return nil
	})
	return err
}

// verifyRollback reads every reversible applied step back. A step that still
// reads as applied is removed from Done so the next resume undoes it again.
func (r *Runner) verifyRollback(ctx context.Context, id string) (sinkErr, err error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return nil, err
	}
	var failures []string
	for _, applied := range slices.Backward(f.Applied) {
		s, ok := f.step(applied)
		if !ok || s.Irreversible {
			continue
		}
		still, err := r.cfg.Executor.Verify(ctx, s)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", s.ID, err))
			continue
		}
		if !still {
			continue
		}
		failures = append(failures, s.ID+": still applied")
		if err := r.unmarkRolledBack(ctx, id, s.ID); err != nil {
			return nil, err
		}
	}
	if len(failures) > 0 {
		msg := strings.Join(failures, "; ")
		fe := r.emit(ctx, f, EventRollbackUnverified, func(e *Event) { e.Err = msg })
		return fe, fmt.Errorf("%w: %s", ErrRollbackUnverified, msg)
	}
	return r.emit(ctx, f, EventRollbackVerified, nil), nil
}

// Rollback rolls a Canary or Observe flight back on an operator's request. It
// is allowed while the flight is held. Undo begins before anything else the
// call does; the audit replay comes after it.
//
// If another run holds the lease, the operator's request is authorized and
// recorded on the flight through a revision-checked write (PreemptBy), and
// the call waits for the lease. A live holder carries the request out itself
// at its next check (each watch tick, each step boundary, between replayed
// audit events). A holder that died stops renewing: once its lease has
// expired this call claims the flight and carries the request out itself, so
// the rollback begins within LeaseTTL + Interval of the request with no
// other caller (see "Rollback requests" in the package documentation for the
// bound). It returns nil once the request was carried out to RolledBack,
// ErrRollbackPending if a live holder has begun the rollback and is still
// undoing when the call stops waiting (or this call's own undo failed), and
// ErrLeased (the request stays recorded) if the caller's context ended first,
// or in the rarer ends that "Rollback requests" lists. The request is never
// withdrawn.
func (r *Runner) Rollback(ctx context.Context, id, actor, reason string) error {
	lctx, release, err := r.claim(ctx, id)
	if errors.Is(err, ErrLeased) {
		lctx, release, err = r.preempt(ctx, id, actor, reason)
	}
	if errors.Is(err, errRequestDone) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, release()) }()
	rerr := r.rollback(lctx, id, actor, reason) // undo first, the audit replay after
	_, perr := r.replay(lctx, id, true)
	return errors.Join(rerr, perr)
}

func (r *Runner) preempt(ctx context.Context, id, actor, reason string) (context.Context, func() error, error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return ctx, nil, err
	}
	if f.Stage.Terminal() {
		return ctx, nil, refuse(f, StageRolledBack, ErrTerminal, "flight already ended")
	}
	if err := r.cfg.Engine.Authorize(ctx, f, StageRolledBack, actor, reason); err != nil {
		return ctx, nil, err
	}
	if _, err := r.mutateOperator(ctx, id, func(f *Flight) error {
		if f.Stage.Terminal() {
			return refuse(f, StageRolledBack, ErrTerminal, "flight already ended")
		}
		f.PreemptBy, f.PreemptReason = actor, reason
		return nil
	}); err != nil {
		return ctx, nil, err
	}
	lctx, release, err := r.waitForLease(ctx, id)
	if err != nil {
		// The request stays recorded whatever happened to the wait: the
		// holder, or the next run, carries it out (rolling back is always
		// safe). Say where it stands.
		return ctx, nil, r.requestStanding(ctx, id, actor, reason, err)
	}
	return lctx, release, nil
}

// requestStanding reports a rollback request whose caller could not get the
// lease in time. It is never withdrawn.
func (r *Runner) requestStanding(ctx context.Context, id, actor, reason string, waitErr error) error {
	f, err := r.load(ctx, id)
	switch {
	case err != nil:
		return errors.Join(waitErr, err)
	case requestCarriedOut(f, actor, reason):
		return errRequestDone
	case f.Rollback != nil && !f.Stage.Terminal():
		return fmt.Errorf("%w: the lease holder is rolling the flight back (requested by %s)", ErrRollbackPending, f.Rollback.Actor)
	case f.PreemptBy != "":
		return fmt.Errorf("%w: rollback request by %s recorded; the lease holder, or the next run to claim the flight, carries it out", waitErr, f.PreemptBy)
	default:
		return waitErr
	}
}

// errRequestDone ends a Rollback call whose request a holder carried out
// while it waited: Rollback returns nil for it.
var errRequestDone = errors.New("flight: rollback request carried out")

// requestCarriedOut reports whether f was rolled back on this very request.
func requestCarriedOut(f *Flight, actor, reason string) bool {
	return f.Stage == StageRolledBack && f.RollbackVerified && f.Rollback != nil && f.Rollback.Actor == actor && f.Rollback.Reason == reason
}

// preemptSpinLimit ends the wait on a clock that does not advance by itself
// (tests): after this many polls in a row at which the clock has not moved,
// the wait counts as given up. With a real clock it never binds.
const preemptSpinLimit = 5000

// leaseWait is the state of a requester's wait for the lease (waitForLease).
type leaseWait struct {
	interval, ttl time.Duration
	floor         time.Time // the wait lasts at least until here (two intervals)
	seen          time.Time // the lease expiry last seen stored
	limit         time.Time // LeaseTTL + Interval after that expiry was first seen
	deadline      time.Time // until the lease ends plus one interval, between floor and limit
	begunAt       time.Time // the lease expiry when the holder was first seen rolling back
}

// keepWaiting decides, from the stored flight f at now, whether the
// requester keeps waiting for the lease. While the request stands, the wait
// follows the holder's lease: a live holder carries the request out within a
// tick or step, and a dead one stops renewing, so its lease expires and the
// requester claims the flight. Once the holder has begun the rollback and
// renewed its lease since (it is alive and undoing), the wait ends after the
// floor with ErrRollbackPending; a holder that began it and died is waited
// out the same way as a standing request, and the requester finishes it.
func (w *leaseWait) keepWaiting(f *Flight, now time.Time) bool {
	switch {
	case f.Stage.Terminal():
		return false // carried out, or ended otherwise: the caller classifies
	case f.Rollback != nil:
		if w.begunAt.IsZero() {
			w.begunAt = f.LeaseExpires
		}
		if f.LeaseExpires.After(w.begunAt) && !now.Before(w.floor) {
			return false
		}
	case f.PreemptBy == "":
		return false // nothing stands (it cannot be cleared otherwise; see invariant p)
	}
	if !f.LeaseExpires.Equal(w.seen) {
		// A renewal (or the first look): whoever wrote this expiry was alive
		// when it did, so it cannot lie more than LeaseTTL after now unless
		// it was forged or comes from a runner with a longer lease. Such a
		// lease is followed for LeaseTTL + Interval and no further; the
		// request then stays for its holder.
		w.seen, w.limit = f.LeaseExpires, now.Add(w.ttl+w.interval)
	}
	w.deadline = f.LeaseExpires.Add(w.interval)
	if w.deadline.Before(w.floor) {
		w.deadline = w.floor
	}
	if w.deadline.After(w.limit) {
		w.deadline = w.limit
	}
	return now.Before(w.deadline)
}

// waitForLease waits, on behalf of the rollback request just recorded, for
// the run that holds the flight, and claims the flight as soon as its lease
// is free: when the holder released it, or when the lease expired because the
// holder stopped renewing (it died). The requester then carries the request
// out itself. The bound is in "Rollback requests". The wait ends early only
// when the caller's context ends (or the clock stalls, in tests), when the
// request was carried out or the flight ended, or when a live holder is
// rolling the flight back; a store error is retried until the deadline.
func (r *Runner) waitForLease(ctx context.Context, id string) (context.Context, func() error, error) {
	clk := r.cfg.Engine.clock
	start := clk.Now()
	w := &leaseWait{interval: r.cfg.Interval, ttl: r.cfg.LeaseTTL, floor: start.Add(2 * r.cfg.Interval)}
	w.deadline = w.floor
	tk := clk.NewTicker(max(r.cfg.Interval/10, time.Millisecond))
	defer tk.Stop()
	last, stalls := start, 0
	for {
		lctx, release, err := r.claim(ctx, id)
		if err == nil {
			return lctx, release, nil
		}
		now := clk.Now()
		if f, lerr := r.load(ctx, id); lerr == nil && !w.keepWaiting(f, now) || !now.Before(w.deadline) {
			return ctx, nil, err
		}
		if now.After(last) {
			last, stalls = now, 0
		}
		stalls++
		if stalls > preemptSpinLimit {
			return ctx, nil, err
		}
		if cerr := ctx.Err(); cerr != nil {
			return ctx, nil, fmt.Errorf("%w: %w", ErrLeased, cerr)
		}
		select {
		case <-ctx.Done():
			return ctx, nil, fmt.Errorf("%w: %w", ErrLeased, ctx.Err())
		case <-tk.C():
			runtime.Gosched()
			time.Sleep(20 * time.Microsecond)
		}
	}
}

func (r *Runner) rollback(ctx context.Context, id, actor, reason string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if requestCarriedOut(f, actor, reason) {
		return nil // the holder carried this request out while the caller waited
	}
	if f.Stage.Terminal() {
		return refuse(f, StageRolledBack, ErrTerminal, "flight already ended")
	}
	if f.Rollback != nil {
		return r.finishRollback(ctx, id)
	}
	if f.Stage == StageDraft && (!f.OneStep || len(f.Applied) == 0) {
		return refuse(f, StageRolledBack, ErrIllegalTransition, "nothing to roll back from draft")
	}
	if err := r.cfg.Engine.Authorize(ctx, f, StageRolledBack, actor, reason); err != nil {
		return err
	}
	return r.beginRollback(ctx, id, actor, reason)
}

func metricsOf(gates []Gate) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range gates {
		if !seen[g.Metric] {
			seen[g.Metric] = true
			out = append(out, g.Metric)
		}
	}
	return out
}

// Watch evaluates the gates on the configured interval until the watch window
// completes, a gate breaches (automatic rollback), or ctx is canceled. On
// cancellation the flight is persisted in Observe and Watch (or Resume) can
// continue it; the window is measured from the persisted WatchStart.
func (r *Runner) Watch(ctx context.Context, id string) (out Outcome, err error) {
	err = r.withLease(ctx, id, func(ctx context.Context) error {
		var werr error
		out, werr = r.watch(ctx, id)
		return werr
	})
	return out, err
}

func (r *Runner) watch(ctx context.Context, id string) (out Outcome, err error) {
	al := &auditLog{r: r}
	defer func() { err = errors.Join(err, al.err()) }()
	tk := r.cfg.Engine.clock.NewTicker(r.cfg.Interval)
	defer tk.Stop()
	replayed := false
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		out, done, err := r.watchOnce(ctx, id, al)
		if done || err != nil {
			return out, err
		}
		// The first evaluation is done: now, and only now, the audit events
		// earlier runs left owed are replayed (bounded; see replay). A
		// rollback request that stops the replay is carried out at once.
		if !replayed {
			replayed = true
			preempted, rerr := r.replay(ctx, id, true)
			al.note(rerr)
			if preempted {
				continue
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-tk.C():
		}
	}
}

func (r *Runner) watchOnce(ctx context.Context, id string, al *auditLog) (Outcome, bool, error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return "", true, err
	}
	if rollbackPending(f) {
		out, err := r.settle(ctx, id, r.finishRollback(ctx, id))
		return out, true, err
	}
	// An operator's rollback request is carried out at once, by this run. A
	// hold does not stop the watch: a held flight keeps being evaluated, so
	// a breach still rolls it back automatically; it just never advances.
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return out, true, err
	}
	if out, final, err := watchStage(f); final {
		return out, true, err
	}
	ev, err := r.evaluateGates(ctx, id, f, al)
	if err != nil {
		return "", true, err
	}
	switch ev.Decision {
	case DecisionRollback:
		reason := "automatic rollback: " + strings.Join(ev.Reasons, "; ")
		out, err := r.settle(ctx, id, r.beginRollback(ctx, id, RunnerActor, reason))
		return out, true, err
	case DecisionHold:
		if err := r.autoHold(ctx, id, "gate data unknown: "+strings.Join(ev.Reasons, "; ")); err != nil {
			if !errors.Is(err, ErrSink) || !al.note(err) {
				return "", true, err
			}
		}
	case DecisionContinue:
		// Nothing to do before the window check below.
	}
	return r.watchVerdict(ctx, id, ev, r.cfg.Engine.clock.Now(), al)
}

// watchStage maps the flight's stage to a watch result. final is false only
// for a flight in Observe, where the watch goes on.
func watchStage(f *Flight) (out Outcome, final bool, err error) {
	switch f.Stage {
	case StageObserve:
		return "", false, nil
	case StageRolledBack:
		return OutcomeRolledBack, true, nil
	case StagePromoted:
		return OutcomePromoted, true, nil
	default:
		return "", true, refuse(f, StageObserve, ErrWrongStage, "watch applies to flights in observe")
	}
}

// evaluateGates samples the metrics, evaluates every gate and stores the
// result on the flight. A failing metrics source yields no samples, so every
// gate becomes unknown, which holds the flight. An audit failure never stops
// the evaluation: the result is stored first and the failure goes to al.
func (r *Runner) evaluateGates(ctx context.Context, id string, f *Flight, al *auditLog) (Evaluation, error) {
	samples, serr := r.readMetrics(ctx, id, metricsOf(f.Gates))
	if serr != nil {
		if ctx.Err() != nil {
			return Evaluation{}, ctx.Err()
		}
		al.note(r.emit(ctx, f, EventMetricsFailed, func(e *Event) { e.Err = serr.Error() }))
		samples = nil
	}
	// The clock is read after the metrics returned: the time the read (and
	// any retry or wait inside it) took counts against the samples' age.
	now := r.cfg.Engine.clock.Now()
	ev := Evaluate(f.Gates, samples, now, r.cfg.Eval)
	f, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		f.Gates = ev.Gates
		f.UpdatedAt = now
		return nil
	})
	if err != nil {
		return Evaluation{}, err
	}
	al.note(r.emit(ctx, f, EventGatesEvaluated, func(e *Event) {
		e.Decision, e.Gates, e.Reason = ev.Decision, ev.Gates, strings.Join(ev.Reasons, "; ")
	}))
	return ev, nil
}

// auditLog collects audit (event sink) failures that must not stop a safety
// path, so they stay visible without weakening it: each is counted on the
// Runner and the first few are joined into the error the call returns.
type auditLog struct {
	r    *Runner
	errs []error
	n    int
}

const maxAuditErrs = 4

// note records err if it is a sink failure and reports whether it was one.
func (a *auditLog) note(err error) bool {
	if err == nil {
		return false
	}
	a.n++
	if len(a.errs) < maxAuditErrs {
		a.errs = append(a.errs, err)
	}
	return true
}

// err is the joined audit failure, or nil.
func (a *auditLog) err() error {
	if a.n == 0 {
		return nil
	}
	if a.n > len(a.errs) {
		return errors.Join(append(a.errs, fmt.Errorf("%w: %d audit failures in total", ErrSink, a.n))...)
	}
	return errors.Join(a.errs...)
}

// AuditFailures counts every failed or timed-out event delivery its Engine has
// seen. Forward paths fail closed on them; safety paths (automatic rollback,
// hold, watch) carry on, and the failure is reported next to the outcome and
// never as rollback state.
func (r *Runner) AuditFailures() int64 { return r.cfg.Engine.sinkFailures.Load() }

type metricsResult struct {
	samples []Sample
	err     error
}

// readMetrics reads the metrics with a deadline. The read runs in its own
// goroutine so that a source that ignores its context still cannot stall the
// watch; while an earlier read is still outstanding no new one is started and
// the tick counts as unknown.
func (r *Runner) readMetrics(ctx context.Context, id string, metrics []string) ([]Sample, error) {
	r.metricsMu.Lock()
	pending := r.metricsPending[id]
	r.metricsMu.Unlock()
	if pending != nil {
		select {
		case <-pending: // the late answer is stale; discard it and read afresh
			r.setPending(id, nil)
		default:
			return nil, errors.New("flight: a previous metrics read is still outstanding")
		}
	}
	// The read waits at most MetricsTimeout and never past the run's lease.
	d := r.cfg.MetricsTimeout
	if err := r.ensureBudget(ctx, id, d); err != nil {
		return nil, err
	}
	if b := budgetFrom(ctx); b != nil {
		if d = b.cap(d); d <= 0 {
			return nil, errNoLeaseBudget
		}
	}
	mctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	ch := make(chan metricsResult, 1)
	go func() {
		s, err := r.cfg.Metrics.Samples(mctx, metrics)
		ch <- metricsResult{s, err}
	}()
	select {
	case res := <-ch:
		return res.samples, res.err
	case <-mctx.Done():
		// Track the read even when the caller gave up, so a source that
		// ignores cancellation costs at most one goroutine per flight.
		r.setPending(id, ch)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("flight: metrics read exceeded %s: %w", d, mctx.Err())
	}
}

func (r *Runner) setPending(id string, ch chan metricsResult) {
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	if ch == nil {
		delete(r.metricsPending, id)
		return
	}
	if r.metricsPending == nil {
		r.metricsPending = map[string]chan metricsResult{}
	}
	r.metricsPending[id] = ch
}

// watchVerdict decides the outcome once the gates were evaluated and any
// automatic hold applied: keep watching, held, or eligible.
func (r *Runner) watchVerdict(ctx context.Context, id string, ev Evaluation, now time.Time, al *auditLog) (Outcome, bool, error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return "", true, err
	}
	if !f.WatchComplete(now) {
		return "", false, nil
	}
	if !f.Held && !f.AllGatesOK() {
		if err := r.autoHold(ctx, id, "watch window ended with a gate in warning: "+strings.Join(ev.Reasons, "; ")); err != nil {
			if !errors.Is(err, ErrSink) || !al.note(err) {
				return "", true, err
			}
		}
		return "", false, nil
	}
	if f.Held {
		// A hold must never disarm safety: evaluation continues past the
		// window until the hold is released (the watch then ends), a gate
		// breaches (automatic rollback), an operator rolls back, or ctx ends.
		return "", false, nil
	}
	return OutcomeEligible, true, nil
}

func (r *Runner) autoHold(ctx context.Context, id, reason string) error {
	_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
		if f.Held {
			return nil
		}
		return r.cfg.Engine.holdAuto(ctx, f, reason)
	})
	return err
}

// Promote advances an eligible Observe flight: it applies and verifies the
// remaining steps, then moves to Promoted. A failing step rolls the whole
// flight back automatically. A canceled or held promotion stays in Observe
// with Promoting set, and Resume continues it.
func (r *Runner) Promote(ctx context.Context, id, actor, reason string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.withLease(ctx, id, func(ctx context.Context) error { return r.promote(ctx, id, actor, reason) })
}

func (r *Runner) promote(ctx context.Context, id, actor, reason string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return requestResult(f, out, err)
	}
	if f.Stage != StageObserve {
		return refuse(f, StagePromoted, ErrWrongStage, "promote applies to flights in observe")
	}
	if rollbackPending(f) {
		return refuse(f, StagePromoted, ErrRollbackPending, "a rollback is in progress")
	}
	if !f.Promoting {
		if f.Held {
			return refuse(f, StagePromoted, ErrHeld, "held by "+f.HeldBy)
		}
		if !f.WatchComplete(r.cfg.Engine.clock.Now()) {
			return refuse(f, StagePromoted, ErrNotEligible, "watch window open")
		}
		// Authority first: nothing stateful (gate evaluation persists
		// telemetry and can start a rollback) happens for a caller who may not
		// promote. The watcher is the independent system safety path.
		if err := r.cfg.Engine.Authorize(ctx, f, StagePromoted, actor, reason); err != nil {
			return err
		}
		// Stored gate results may be old (or left unknown by a past outage);
		// decide from a fresh read, which also lets a recovered flight go on.
		if err := r.requireFreshGates(ctx, id); err != nil {
			return err
		}
		if f, err = r.load(ctx, id); err != nil {
			return err
		}
		if !f.Eligible(r.cfg.Engine.clock.Now()) {
			return refuse(f, StagePromoted, ErrNotEligible, "watch window open or gates not ok")
		}
		if _, err := r.mutateOwned(ctx, id, func(f *Flight) error { f.Promoting = true; return nil }); err != nil {
			return err
		}
	}
	return r.runPromotion(ctx, id, actor, reason)
}

func (r *Runner) authorizePromotion(ctx context.Context, id, actor, reason string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	if rollbackPending(f) {
		return nil // finishing a rollback needs no promotion rights
	}
	return r.cfg.Engine.Authorize(ctx, f, StagePromoted, actor, reason)
}

// runPromotion applies the remaining steps and promotes. It always asks the
// Policy about the acting human first (also when continuing a promotion that
// someone else started) and rejects the reserved runner actor.
func (r *Runner) runPromotion(ctx context.Context, id, actor, reason string) error {
	if err := r.authorizePromotion(ctx, id, actor, reason); err != nil {
		return err
	}
	for {
		done, err := r.promotionTick(ctx, id, actor, reason)
		if done || err != nil {
			return err
		}
	}
}

// promotionTick performs one iteration of runPromotion: it refreshes the
// gates, then applies the next step or commits the terminal transition.
func (r *Runner) promotionTick(ctx context.Context, id, actor, reason string) (done bool, err error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return true, err
	}
	if rollbackPending(f) {
		return true, r.finishRollback(ctx, id)
	}
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return true, requestResult(f, out, err)
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	// Stored gate results age: re-read the metrics before every side effect
	// and before the terminal transition.
	if err := r.requireFreshGates(ctx, id); err != nil {
		return true, err
	}
	if f, err = r.load(ctx, id); err != nil {
		return true, err
	}
	next, found, err := r.nextPromotionStep(f)
	if err != nil {
		return true, err
	}
	if !found {
		from := f.Stage
		_, err := r.mutateOwned(ctx, id, func(f *Flight) error {
			from = f.Stage
			// Checked once here, before the audit event, and again at the
			// commit by the guard below (by the runner, then by the store):
			// the audit wait and the save are time the samples age.
			if !gatesFresh(f.Gates, r.cfg.Engine.clock.Now(), r.cfg.Eval) {
				return refuse(f, StagePromoted, ErrNotEligible, "gate samples are stale")
			}
			return r.cfg.Engine.transitionPreauthorized(ctx, f, StagePromoted, actor, reason)
		}, commitGuard{
			through: func(f *Flight) (time.Time, bool) { return freshThrough(f.Gates, r.cfg.Eval) },
			refusal: func() error {
				return &TransitionError{From: from, To: StagePromoted, Reason: "gate samples went stale before the commit", Err: ErrNotEligible}
			},
		})
		return true, err
	}
	if err := r.runStep(ctx, id, next, true); err != nil {
		return true, r.failStep(ctx, id, err)
	}
	return false, nil
}

// requireFreshGates re-evaluates the gates from a fresh metrics read. A fresh
// breach takes the automatic rollback path; stale, missing, future-dated or
// warning data refuses forward progress (ErrNotEligible). This is a forward
// path, so an audit failure while recording the evaluation fails closed.
func (r *Runner) requireFreshGates(ctx context.Context, id string) error {
	f, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	al := &auditLog{r: r}
	ev, err := r.evaluateGates(ctx, id, f, al)
	if err != nil {
		return err
	}
	if ev.Decision == DecisionRollback {
		reason := "automatic rollback: " + strings.Join(ev.Reasons, "; ")
		out, rbErr := r.settle(ctx, id, r.beginRollback(ctx, id, RunnerActor, reason))
		cause := fmt.Errorf("gate breach before promotion finished: %s", strings.Join(ev.Reasons, "; "))
		return errors.Join(rolledBackError(out, cause, rbErr), al.err())
	}
	if aerr := al.err(); aerr != nil {
		return aerr
	}
	for _, g := range ev.Gates {
		if g.Status != GateOK {
			return refuse(f, StagePromoted, ErrNotEligible, "gate "+g.Name+" is "+string(g.Status)+": "+strings.Join(ev.Reasons, "; "))
		}
	}
	return nil
}

// gatesFresh reports whether every stored gate result rests on a sample that
// is still fresh at now under opts and the gate's own MaxAge, and is ok.
func gatesFresh(gates []Gate, now time.Time, opts EvalOptions) bool {
	opts = opts.withDefaults()
	if len(gates) == 0 {
		return false
	}
	for _, g := range gates {
		maxAge := opts.MaxSampleAge
		if g.MaxAge > 0 {
			maxAge = g.MaxAge
		}
		if g.Status != GateOK || g.LastSample.IsZero() ||
			now.Sub(g.LastSample) > maxAge || g.LastSample.After(now.Add(opts.FutureTolerance)) {
			return false
		}
	}
	return true
}

// freshThrough is the last instant at which every stored gate result is still
// fresh and ok under opts and each gate's MaxAge: the deadline form of
// gatesFresh for a commit that happens later than the check. ok is false when
// some gate is not ok or has no sample. A sample dated in the future was
// already refused by gatesFresh, and time only moves on from there.
func freshThrough(gates []Gate, opts EvalOptions) (through time.Time, ok bool) {
	opts = opts.withDefaults()
	if len(gates) == 0 {
		return time.Time{}, false
	}
	for i, g := range gates {
		maxAge := opts.MaxSampleAge
		if g.MaxAge > 0 {
			maxAge = g.MaxAge
		}
		if g.Status != GateOK || g.LastSample.IsZero() {
			return time.Time{}, false
		}
		if t := g.LastSample.Add(maxAge); i == 0 || t.Before(through) {
			through = t
		}
	}
	return through, true
}

// nextPromotionStep re-checks, before every step, that the flight is not held
// and is still eligible, and returns the first promotion step not yet verified.
func (r *Runner) nextPromotionStep(f *Flight) (Step, bool, error) {
	if f.Held {
		return Step{}, false, refuse(f, StagePromoted, ErrHeld, "held by "+f.HeldBy)
	}
	if !f.Eligible(r.cfg.Engine.clock.Now()) {
		return Step{}, false, refuse(f, StagePromoted, ErrNotEligible, "watch window open or gates not ok")
	}
	for _, s := range f.PromotePlan() {
		if !contains(f.Verified, s.ID) {
			return s, true, nil
		}
	}
	return Step{}, false, nil
}

// Resume continues a stored flight from wherever the previous run stopped:
// a pending rollback is finished; a canary is completed; an observe flight
// keeps watching (or finishes a started promotion); a partially applied
// one-step flight is completed. Terminal flights return ErrTerminal.
// actor and reason are used for the human-gated final step of a promotion or
// one-step flight, and are authorized again.
func (r *Runner) Resume(ctx context.Context, id, actor, reason string) (out Outcome, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	err = r.withLease(ctx, id, func(ctx context.Context) error {
		var rerr error
		out, rerr = r.resume(ctx, id, actor, reason)
		return rerr
	})
	return out, err
}

// resumeSafety handles the resumes that move nothing forward: finishing a
// pending rollback, and watching an observe flight. Their resume audit is
// best-effort so an outage cannot disarm them; its failure is reported next to
// the outcome. handled is false for resumes that go forward.
func (r *Runner) resumeSafety(ctx context.Context, f *Flight, resumed func(*Event)) (out Outcome, handled bool, err error) {
	pending := rollbackPending(f)
	if !pending && (f.Stage != StageObserve || f.Promoting) {
		return "", false, nil
	}
	al := &auditLog{r: r}
	al.note(r.emit(ctx, f, EventFlightResumed, resumed))
	if pending {
		// Finished first; an audit outage must not delay it.
		out, err = r.settle(ctx, f.ID, r.finishRollback(ctx, f.ID))
	} else {
		out, err = r.watch(ctx, f.ID)
	}
	return out, true, errors.Join(err, al.err())
}

// safetyOnlyResume handles a partially promoted flight whose resume could not
// be audited. Forward execution is denied (the audit write it needs failed),
// but the safety evaluation still runs: a breach rolls the applied steps back.
// The audit error is returned either way.
func (r *Runner) safetyOnlyResume(ctx context.Context, id string, auditErr error) (Outcome, error) {
	out, serr := r.settle(ctx, id, r.requireFreshGates(ctx, id))
	return out, errors.Join(auditErr, serr)
}

func (r *Runner) resume(ctx context.Context, id, actor, reason string) (Outcome, error) {
	f, err := r.load(ctx, id)
	if err != nil {
		return "", err
	}
	if f.Stage.Terminal() {
		return "", refuse(f, f.Stage, ErrTerminal, "nothing to resume")
	}
	// The resuming actor must be a real, non-reserved actor even for steps
	// that do not need a human decision.
	if err := checkActorReason(f, f.Stage, actor, reason, false); err != nil {
		return "", err
	}
	if out, handled, err := r.honorRequest(ctx, f); handled {
		return out, err
	}
	resumed := func(e *Event) { e.Actor, e.Reason = actor, reason }
	if out, handled, err := r.resumeSafety(ctx, f, resumed); handled {
		return out, err
	}
	// Whatever a forward resume returns, its outcome comes from committed
	// state: a rollback it started (or finished) is reported as such.
	out, err := r.resumeForward(ctx, f, actor, reason, resumed)
	if err != nil {
		return r.settle(ctx, id, err)
	}
	return out, nil
}

// resumeForward continues a flight that is not merely watching or finishing a
// rollback: a one-step flight, a canary, or a started promotion.
func (r *Runner) resumeForward(ctx context.Context, f *Flight, actor, reason string, resumed func(*Event)) (Outcome, error) {
	id := f.ID
	if err := r.emit(ctx, f, EventFlightResumed, resumed); err != nil {
		if f.Stage == StageObserve && f.Promoting {
			return r.safetyOnlyResume(ctx, id, err)
		}
		return "", err
	}
	switch f.Stage {
	case StageDraft:
		if !f.OneStep || len(f.Applied) == 0 {
			return "", refuse(f, StageCanary, ErrWrongStage, "flight was never started; use Start")
		}
		if err := r.runOneStep(ctx, id, actor, reason); err != nil {
			return "", err
		}
		return OutcomePromoted, nil
	case StageCanary:
		if err := r.runCanary(ctx, id); err != nil {
			return "", err
		}
		return r.watch(ctx, id)
	default: // StageObserve with a started promotion (watching returned earlier)
		if err := r.runPromotion(ctx, id, actor, reason); err != nil {
			return "", err
		}
		return OutcomePromoted, nil
	}
}
