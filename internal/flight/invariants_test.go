// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

// A model-based fault-injection test. A seeded scheduler drives one flight
// through random operations (Start, Watch, Promote, Resume, Rollback, Hold,
// Release, interrupted at random points, with random clock jumps in between)
// against synthetic collaborators that fail, stall and lie at random. After
// every operation the persisted flight is compared with the model executor's
// ground truth, and the structural invariants of the runner are asserted:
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
//	    collaborators behave.
//
// Durations are small and real time and fake time share one scale: a stalled
// wait advances the fake clock by exactly what its deadline allowed.

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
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
	run  *Runner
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
}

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
func (m *invModel) stall(ctx context.Context, honoring bool) error {
	m.waited(ctx, func(until time.Duration) time.Duration { return until })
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
func (m *invModel) waited(ctx context.Context, how func(untilDeadline time.Duration) time.Duration) {
	dl, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil {
		return
	}
	m.clk.Advance(max(0, how(time.Until(dl))))
}

// simulatedStall is a wait that uses up the whole allowance of ctx's deadline
// in fake time and then fails, without blocking in real time.
func (m *invModel) simulatedStall(ctx context.Context) error {
	m.waited(ctx, func(until time.Duration) time.Duration { return until })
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
	return s.Store.Load(ctx, id)
}

func (s *invStore) Save(ctx context.Context, f *Flight) error {
	if err := s.fault(); err != nil {
		s.m.note("save FAILED")
		return err
	}
	if f.LeaseToken != "" {
		s.m.note("save lease %s expires t=%.2fms", f.LeaseToken, float64(f.LeaseExpires.Sub(t0))/1e6)
	} else {
		s.m.note("save (no lease)")
	}
	return s.Store.Save(ctx, f)
}

// --- executor ---

type invExec struct{ m *invModel }

func (x invExec) Apply(ctx context.Context, s Step) error {
	m := x.m
	m.tick()
	m.mu.Lock()
	ok := m.applyOK[s.ID] > m.applyCall[s.ID]
	m.applyCall[s.ID]++
	m.mu.Unlock()
	if !ok {
		m.fail("(e) Apply(%s) without a successful audit of its applying event", s.ID)
	}
	if !s.Canary {
		f, err := m.mem.Load(context.WithoutCancel(ctx), m.id)
		if err != nil || f.Stage != StageObserve || !gatesFresh(f.Gates, m.clk.Now(), m.run.cfg.Eval) {
			m.fail("(e) promotion Apply(%s) on stale or unfit gate data (err %v)", s.ID, err)
		}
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

func (x invExec) Rollback(_ context.Context, s Step) error {
	m := x.m
	m.tick()
	if m.roll(m.cfg.undoErr) {
		return errors.New("undo failed")
	}
	m.mu.Lock()
	delete(m.truth, s.ID) // undo of a step that never ran is a no-op
	m.mu.Unlock()
	if m.roll(m.cfg.undoPost) {
		return errors.New("undo failed after taking effect")
	}
	return nil
}

func (x invExec) Verify(_ context.Context, s Step) (bool, error) {
	m := x.m
	m.tick()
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
	m.tick()
	now := m.clk.Now()
	m.note("metrics read begin")
	defer m.note("metrics read end")
	if m.inOutage() {
		return nil, m.simulatedStall(ctx)
	}
	if m.roll(m.cfg.metStall) {
		return nil, m.stall(ctx, m.intn(2) == 0)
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

func (x invSink) Emit(ctx context.Context, ev Event) error {
	m := x.m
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
	switch {
	case m.inOutage():
		return m.simulatedStall(ctx)
	case m.roll(m.cfg.sinkStallHonor):
		return m.stall(ctx, true)
	case m.roll(m.cfg.sinkStallIgnore):
		return m.stall(ctx, false)
	case m.roll(m.cfg.sinkErr):
		return errors.New("audit sink error")
	}
	if m.roll(m.cfg.sinkSlow) { // slow, but it succeeds
		cover("slow audit delivery")
		m.waited(ctx, func(until time.Duration) time.Duration { return time.Duration(m.intn(int(max(1, until)))) })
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
		truth: map[string]bool{}, applyCall: map[string]int{}, applyOK: map[string]int{}, release: make(chan struct{})}
	m.cfg = drawFaults(m.rng)
	eng, err := NewEngine(allowAll, m.clk, invSink{m})
	if err != nil {
		return nil, err
	}
	m.run, err = NewRunner(RunnerConfig{Engine: eng, Store: &invStore{Store: m.mem, m: m}, Executor: invExec{m}, Metrics: invMetrics{m},
		Interval: invInterval, LeaseTTL: invLease, MetricsTimeout: invMetricsTO, AuditTimeout: invAuditTO,
		Eval: EvalOptions{MaxSampleAge: invMaxAge, FutureTolerance: 5 * time.Millisecond}})
	if err != nil {
		return nil, err
	}
	spec := testSpec()
	spec.RequiresApproval, spec.WatchWindow = false, invWindow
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

var invOps = []string{"start", "watch", "watch", "promote", "promote", "resume", "resume", "rollback", "hold", "release"}

// step runs one random operation and checks the invariants.
func (m *invModel) step() {
	op := m.pickOp()
	if m.roll(1) && m.intn(100) < int(m.cfg.jump*100) {
		m.clk.Advance(time.Duration(m.intn(int(4 * invLease))))
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.outage = m.rng.Float64() < m.cfg.outage
	m.cancel, m.countdown = cancel, -1
	if op == "watch" || op == "resume" || m.rng.Intn(2) == 0 {
		m.countdown = 3 + m.rng.Intn(120)
	}
	m.mu.Unlock()
	m.storeFaults.Store(0)
	m.mu.Lock()
	m.tl = nil
	m.mu.Unlock()
	pre := m.snapshot(ctx)
	out, err := m.exec(ctx, op)
	cancel()
	m.mu.Lock()
	m.cancel = nil
	m.mu.Unlock()
	m.trace = append(m.trace, fmt.Sprintf("%s -> %q %v", op, out, err))
	m.check(op, pre, out, err)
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

func (m *invModel) exec(ctx context.Context, op string) (Outcome, error) {
	const who, why = "mchen", "model"
	switch op {
	case "burst":
		return "", m.burstDeliveries(ctx)
	case "start":
		return "", m.run.Start(ctx, m.id, who, why)
	case "watch":
		return m.run.Watch(ctx, m.id)
	case "promote":
		return "", m.run.Promote(ctx, m.id, who, why)
	case "resume":
		return m.run.Resume(ctx, m.id, who, why)
	case "rollback":
		return "", m.run.Rollback(ctx, m.id, "sam", why)
	case "hold":
		return "", m.run.Hold(ctx, m.id, "sam", why)
	default:
		return "", m.run.Release(ctx, m.id, "sam", why)
	}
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

func (m *invModel) check(op string, pre *Flight, out Outcome, err error) {
	f := m.snapshot(context.Background())
	m.mu.Lock()
	truth := make([]string, 0, len(m.truth))
	for id := range m.truth {
		truth = append(truth, id)
	}
	peak := m.peak
	m.mu.Unlock()
	m.checkRollbackSet(f, truth)
	m.checkOutcome(op, pre, f, out, err)
	if peak > maxOutstandingDeliveries {
		m.fail("(d) %d sink calls outstanding, cap %d", peak, maxOutstandingDeliveries)
	}
	if errors.Is(err, ErrLeaseLost) {
		m.mu.Lock()
		tl := strings.Join(m.tl[max(0, len(m.tl)-40):], "\n      ")
		m.mu.Unlock()
		m.fail("(g) %s lost its lease: %v\n      timeline:\n      %s", op, err, tl)
	}
	if breachPersisted(f) && !sameGates(f, pre) && m.storeFaults.Load() == 0 && f.Rollback == nil && !rolledBack(f) {
		m.fail("(f) a breach was persisted in %s with no rollback marker (stage %s): %v", op, f.Stage, err)
	}
	m.cover(pre, f, out, err)
	m.prev = f
	if f.Stage.Terminal() && len(m.violations) == 0 {
		m.nextFlight(f)
	}
}

// nextFlight starts a fresh flight once the current one has ended, so a run
// keeps exercising early stages. The directory is reset to empty: if the last
// flight was RolledBack, check already required that nothing was left applied.
func (m *invModel) nextFlight(done *Flight) {
	m.seq++
	spec := testSpec()
	spec.ID = fmt.Sprintf("FLT-%d", 1842+m.seq)
	spec.RequiresApproval, spec.WatchWindow = false, invWindow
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
	m.mu.Unlock()
	_ = done
}

// pickOp mostly moves the flight along its natural path and sometimes does
// something random, so deep states are reached and the odd operation still
// lands in an awkward one.
func (m *invModel) pickOp() string {
	if m.intn(100) < 2 {
		return "burst"
	}
	if m.intn(100) < 30 {
		return invOps[m.intn(len(invOps))]
	}
	f := m.snapshot(context.Background())
	switch {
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

func (m *invModel) checkOutcome(op string, pre, f *Flight, out Outcome, err error) {
	unconfirmed := errors.Is(err, errStateUnconfirmed)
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
	if op != "watch" && op != "resume" {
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
		m.check("drain", pre, out, err)
	}
	f := m.snapshot(context.Background())
	m.mu.Lock()
	n := len(m.truth)
	m.mu.Unlock()
	if !f.Stage.Terminal() && (pendingRB(f) || n > 0) {
		m.fail("(h) not recoverable: stage %s marker=%v executor holds %d steps", f.Stage, f.Rollback != nil, n)
	}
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
