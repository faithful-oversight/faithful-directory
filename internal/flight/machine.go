// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// RunnerActor is the actor recorded for transitions the runner makes on its
// own (gate-driven hold, automatic rollback, canary to observe). Callers
// cannot use it: Engine methods reject it with ErrReservedActor.
const RunnerActor = "system:flight-runner"

// Action is what an actor is trying to do; it is passed to the Policy.
type Action string

// Policy actions.
const (
	ActionTransition Action = "transition"
	ActionApprove    Action = "approve"
	ActionHold       Action = "hold"
	ActionRelease    Action = "release"
)

// AuthzRequest describes an attempted action. It is a value snapshot, so a
// Policy cannot mutate the flight.
type AuthzRequest struct {
	Action           Action
	Actor            string
	FlightID         string
	Kind             Kind
	IntentID         string
	CreatedBy        string
	RequiresApproval bool
	ApprovedBy       string
	From             Stage
	To               Stage
	Held             bool
}

// Policy answers whether an actor may perform an action. A nil error allows
// it; any error denies it. The engine additionally enforces separation of
// duties itself, so a permissive Policy cannot enable self-approval.
type Policy interface {
	Authorize(ctx context.Context, req AuthzRequest) error
}

// edges is the stage graph. Draft to Promoted and Draft to RolledBack are
// further restricted to one-step flights by CheckTransition.
var edges = map[Stage][]Stage{
	StageDraft:   {StageCanary, StagePromoted, StageFailed, StageRolledBack},
	StageCanary:  {StageObserve, StageRolledBack},
	StageObserve: {StagePromoted, StageRolledBack},
}

// CanTransition reports whether the stage graph has an edge from to. It is the
// pure graph only; CheckTransition adds the flight-specific rules.
func CanTransition(from, to Stage) bool {
	return slices.Contains(edges[from], to)
}

func isSafetyMove(to Stage) bool { return to == StageRolledBack || to == StageFailed }

func allIn(steps []Step, list []string) bool {
	for _, s := range steps {
		if !contains(list, s.ID) {
			return false
		}
	}
	return true
}

func rolledBackAll(f *Flight) bool {
	if len(f.Applied) == 0 {
		return true
	}
	if f.Rollback == nil {
		return false
	}
	for _, id := range f.Applied {
		if !contains(f.Rollback.Done, id) {
			return false
		}
	}
	return true
}

// CheckTransition is the pure state machine: it reports, without side
// effects, whether f may move to the given stage at now. Every refusal is a
// *TransitionError wrapping one of the package sentinels.
func CheckTransition(f *Flight, to Stage, now time.Time) error {
	if err := checkGeneralRules(f, to); err != nil {
		return err
	}
	if f.Stage == StageDraft {
		if err := checkFromDraft(f, to); err != nil {
			return err
		}
	}
	return checkTargetRules(f, to, now)
}

// checkGeneralRules holds the refusals that apply to every transition: the
// flight is live, the edge exists, no rollback is pending and no hold blocks it.
func checkGeneralRules(f *Flight, to Stage) error {
	if f.Stage.Terminal() {
		return refuse(f, to, ErrTerminal, "flight already ended")
	}
	if !to.Valid() || !CanTransition(f.Stage, to) {
		return refuse(f, to, ErrIllegalTransition, "no such edge")
	}
	if f.Rollback != nil && to != StageRolledBack {
		return refuse(f, to, ErrRollbackPending, "a rollback is in progress")
	}
	if f.Held && !isSafetyMove(to) {
		return refuse(f, to, ErrHeld, "held by "+f.HeldBy)
	}
	if f.PreemptBy != "" && !isSafetyMove(to) {
		return refuse(f, to, ErrRollbackRequested, "rollback requested by "+f.PreemptBy)
	}
	return nil
}

// checkTargetRules holds the refusals specific to the stage being entered.
func checkTargetRules(f *Flight, to Stage, now time.Time) error {
	switch to {
	case StageDraft:
		// No edge leads back to draft; checkGeneralRules already refused it.
	case StageCanary:
		if f.OneStep {
			return refuse(f, to, ErrOneStep, "one-step flights skip the canary")
		}
	case StageObserve:
		if !allIn(f.CanaryPlan(), f.Verified) {
			return refuse(f, to, ErrIllegalTransition, "canary steps are not all verified")
		}
	case StagePromoted:
		return checkPromotion(f, now)
	case StageRolledBack:
		if !rolledBackAll(f) {
			return refuse(f, to, ErrRollbackPending, "applied steps have not all been rolled back")
		}
	case StageFailed:
		if len(f.Applied) > 0 {
			return refuse(f, to, ErrIllegalTransition, "steps were applied; roll back instead")
		}
	}
	return nil
}

// checkPromotion applies the extra rules for leaving Observe for Promoted.
// Promotion straight from draft (one-step flights) is covered by checkFromDraft.
func checkPromotion(f *Flight, now time.Time) error {
	if f.Stage != StageObserve {
		return nil
	}
	if !f.Eligible(now) {
		return refuse(f, StagePromoted, ErrNotEligible, "watch window open or gates not ok")
	}
	if !allIn(f.PromotePlan(), f.Verified) {
		return refuse(f, StagePromoted, ErrIllegalTransition, "promotion steps are not all verified")
	}
	return nil
}

func checkFromDraft(f *Flight, to Stage) error {
	switch to {
	case StagePromoted:
		if !f.OneStep {
			return refuse(f, to, ErrOneStep, "only a one-step flight goes from draft to promoted")
		}
		if !f.ReadBackOK || !allIn(f.Plan, f.Verified) {
			return refuse(f, to, ErrOneStep, "one-step flights need a successful read-back first")
		}
	case StageRolledBack:
		if !f.OneStep || len(f.Applied) == 0 {
			return refuse(f, to, ErrIllegalTransition, "nothing was applied to roll back from draft")
		}
	case StageDraft, StageCanary, StageObserve, StageFailed:
		// No draft-specific rule beyond approval, below.
	}
	if (to == StageCanary || to == StagePromoted) && f.RequiresApproval {
		if f.ApprovedBy == "" {
			return refuse(f, to, ErrApprovalRequired, "flight requires approval")
		}
		if sameActor(f.ApprovedBy, f.CreatedBy) {
			return refuse(f, to, ErrSelfApproval, "approver is the creator")
		}
	}
	return nil
}

// Engine applies transitions to flights: it checks the machine, the Policy and
// the actor and reason, records history, and reports events to the sink.
type Engine struct {
	policy Policy
	clock  Clock
	sink   EventSink

	// auditTimeout bounds each sink delivery when positive (set by NewRunner
	// from RunnerConfig.AuditTimeout); zero delivers synchronously.
	auditTimeout atomic.Int64
	// outstanding counts sink calls in flight (reserved slots); sinkFailures
	// counts every failed or timed-out delivery.
	outstanding  atomic.Int64
	sinkFailures atomic.Int64
}

// NewEngine builds an Engine. All three collaborators are required; there is
// no permissive default.
func NewEngine(policy Policy, clock Clock, sink EventSink) (*Engine, error) {
	if policy == nil || clock == nil || sink == nil {
		return nil, errors.New("flight: engine needs a policy, a clock and an event sink")
	}
	return &Engine{policy: policy, clock: clock, sink: sink}, nil
}

// Clock returns the engine's clock.
func (e *Engine) Clock() Clock { return e.clock }

func (e *Engine) emit(ctx context.Context, ev Event) error {
	if err := e.deliver(ctx, ev); err != nil {
		e.sinkFailures.Add(1)
		return fmt.Errorf("%w: %w", ErrSink, err)
	}
	return nil
}

// maxOutstandingDeliveries caps the sink calls in flight at once. A sink that
// ignores its context leaves its calls running after the caller gave up; the
// cap keeps them from piling up. Capacity is reserved before a delivery starts
// and returned when the sink call exits, so the bound holds under concurrency.
const maxOutstandingDeliveries = 32

// errSinkSaturated is returned, without calling the sink, when every delivery
// slot is taken.
var errSinkSaturated = errors.New("event sink is saturated: too many deliveries outstanding")

// reserve takes a delivery slot, or reports that none is free.
func (e *Engine) reserve() bool {
	for {
		n := e.outstanding.Load()
		if n >= maxOutstandingDeliveries {
			return false
		}
		if e.outstanding.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// deliver sends ev to the sink, bounded by the audit timeout when one is set
// and by the lease budget of the calling run. A sink that blocks (or ignores
// cancellation) cannot hold the caller past that bound: the caller gets an
// error and the late delivery keeps its slot until the sink call returns.
func (e *Engine) deliver(ctx context.Context, ev Event) error {
	d := time.Duration(e.auditTimeout.Load())
	if d <= 0 {
		return e.sink.Emit(ctx, ev)
	}
	if b := budgetFrom(ctx); b != nil {
		if d = b.cap(d); d <= 0 {
			return errNoLeaseBudget
		}
	}
	if !e.reserve() {
		return errSinkSaturated
	}
	dctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	res := make(chan error, 1)
	go func() {
		err := e.sink.Emit(dctx, ev)
		e.outstanding.Add(-1)
		res <- err
	}()
	select {
	case err := <-res:
		return err
	case <-dctx.Done():
		select {
		case err := <-res: // finished at the last moment: take its answer
			return err
		default:
		}
		return fmt.Errorf("event sink did not answer within %s: %w", d, dctx.Err())
	}
}

// actorPattern is the one accepted shape of an actor ID. Actors are immutable
// internal identifiers (not display names): ASCII only, no whitespace, so two
// distinct IDs cannot look alike through spacing, Unicode normalization or
// homoglyphs. Case is the one remaining difference, and sameActor ignores it.
var actorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:+-]{0,127}$`)

// ValidActor reports whether s is an acceptable actor ID.
func ValidActor(s string) bool { return actorPattern.MatchString(s) }

// IsReservedActor reports whether actor is in the namespace the engine keeps
// for itself: any ID starting with "system:" (case-insensitive), which includes
// RunnerActor. Humans can never be creators, approvers or callers under such a
// name.
func IsReservedActor(actor string) bool {
	return len(actor) >= len(reservedPrefix) && strings.EqualFold(actor[:len(reservedPrefix)], reservedPrefix)
}

const reservedPrefix = "system:"

// sameActor compares actor IDs for separation-of-duties and reserved-name
// checks. IDs that differ only by case are the same person for these
// purposes, so "MChen" cannot approve what "mchen" created.
func sameActor(a, b string) bool { return strings.EqualFold(a, b) }

func checkActorReason(f *Flight, to Stage, actor, reason string, allowRunner bool) error {
	if actor == "" {
		return refuse(f, to, ErrActorRequired, "no actor")
	}
	if !ValidActor(actor) {
		return refuse(f, to, ErrActorRequired, "actor must be an ASCII ID without whitespace")
	}
	if !allowRunner && IsReservedActor(actor) {
		return refuse(f, to, ErrReservedActor, actor)
	}
	if reason == "" {
		return refuse(f, to, ErrReasonRequired, "no reason")
	}
	if err := checkText("reason", reason, maxText, true); err != nil {
		return refuse(f, to, ErrReasonRequired, err.Error())
	}
	return nil
}

func (e *Engine) authorize(ctx context.Context, f *Flight, act Action, to Stage, actor string) error {
	req := AuthzRequest{
		Action: act, Actor: actor, FlightID: f.ID, Kind: f.Kind, IntentID: f.IntentID,
		CreatedBy: f.CreatedBy, RequiresApproval: f.RequiresApproval, ApprovedBy: f.ApprovedBy,
		From: f.Stage, To: to, Held: f.Held,
	}
	if err := e.policy.Authorize(ctx, req); err != nil {
		ev := eventFor(EventFlightDenied, f, e.clock.Now())
		ev.To, ev.Actor, ev.Err = to, actor, err.Error()
		ev.Reason = string(act)
		sinkErr := e.emit(ctx, ev)
		denied := refuse(f, to, ErrNotAuthorized, err.Error())
		return errors.Join(denied, sinkErr)
	}
	return nil
}

// Authorize asks the Policy whether actor may move f to the given stage,
// without changing anything. The runner uses it before starting side effects.
func (e *Engine) Authorize(ctx context.Context, f *Flight, to Stage, actor, reason string) error {
	if err := checkActorReason(f, to, actor, reason, false); err != nil {
		return err
	}
	return e.authorize(ctx, f, ActionTransition, to, actor)
}

// Transition moves f to the given stage on behalf of actor. On any error f is
// unchanged (except for a sink failure on a safety move, see the package doc).
func (e *Engine) Transition(ctx context.Context, f *Flight, to Stage, actor, reason string) error {
	if err := checkActorReason(f, to, actor, reason, false); err != nil {
		return err
	}
	if err := CheckTransition(f, to, e.clock.Now()); err != nil {
		return err
	}
	if err := e.authorize(ctx, f, ActionTransition, to, actor); err != nil {
		return err
	}
	return e.commit(ctx, f, to, actor, reason)
}

// transitionPreauthorized is used by the runner after it already authorized
// the actor (or for its own automatic moves, where actor is RunnerActor).
func (e *Engine) transitionPreauthorized(ctx context.Context, f *Flight, to Stage, actor, reason string) error {
	if err := checkActorReason(f, to, actor, reason, true); err != nil {
		return err
	}
	if err := CheckTransition(f, to, e.clock.Now()); err != nil {
		return err
	}
	return e.commit(ctx, f, to, actor, reason)
}

// commit publishes the attempt of the transition and installs it into f,
// together with the pending completion that the caller emits once f is
// persisted (the Runner does; see PendingEvent). A forward move whose attempt
// was not acknowledged is not installed, and its error is an *attemptError,
// because a failed or timed-out delivery may still have been recorded.
func (e *Engine) commit(ctx context.Context, f *Flight, to Stage, actor, reason string) error {
	now := e.clock.Now()
	n := f.Clone()
	n.Stage, n.UpdatedAt = to, now
	switch to {
	case StageObserve:
		n.WatchStart = now
	case StagePromoted:
		n.Promoting = false
	case StageRolledBack, StageFailed:
		// An ended flight has nothing left to roll back: a rollback request
		// is served (or moot) once the flight is rolled back or failed.
		n.Promoting = false
		n.PreemptBy, n.PreemptReason = "", ""
	case StageDraft, StageCanary:
		// No stage-specific bookkeeping.
	}
	rec := Transition{Event: EventTransition, From: f.Stage, To: to, At: now, Actor: actor, Reason: reason, AttemptID: AttemptID(f, f.Stage, to)}
	return e.record(ctx, f, n, rec, isSafetyMove(to))
}

// record publishes the attempt of rec, a claiming record (a transition, an
// approval, a hold or a release), and installs next into f with rec appended
// to History and its completion appended to PendingEvents, for the caller to
// publish once f is persisted (the Runner does). A forward record whose
// attempt was not acknowledged is not installed, and its error is an
// *attemptError, because a failed or timed-out delivery may still have been
// recorded. A safety record (a hold, a rollback, a failure) is installed
// regardless and the sink error returned alongside.
func (e *Engine) record(ctx context.Context, f, next *Flight, rec Transition, safety bool) error {
	evs := recordEvents[rec.Event]
	next.History = append(next.History, rec)
	next.PendingEvents = append(next.PendingEvents, PendingEvent{AttemptID: rec.AttemptID, Type: evs.Completed, Record: rec.Event,
		From: rec.From, To: rec.To, Actor: rec.Actor, Reason: rec.Reason})
	ev := eventFor(evs.Attempt, f, rec.At)
	ev.From, ev.To, ev.Actor, ev.Reason, ev.AttemptID = rec.From, rec.To, rec.Actor, rec.Reason, rec.AttemptID
	err := e.finish(ctx, f, next, ev, safety)
	if err != nil && !safety {
		return &attemptError{attempt: rec, err: err}
	}
	return err
}

// attemptError is the failed delivery of a forward record's attempt. The
// record was not installed, but the sink may have recorded the attempt (it
// failed or timed out after writing), so whoever drops the move must retract
// it. It wraps the sink error (ErrSink).
type attemptError struct {
	attempt Transition
	err     error
}

func (e *attemptError) Error() string { return e.err.Error() }
func (e *attemptError) Unwrap() error { return e.err }

// finish publishes the event and installs next into f. Forward moves fail
// closed (no event, no change); safety moves are installed regardless.
func (e *Engine) finish(ctx context.Context, f, next *Flight, ev Event, safety bool) error {
	if safety {
		*f = *next
		return e.emit(ctx, ev)
	}
	if err := e.emit(ctx, ev); err != nil {
		return err
	}
	*f = *next
	return nil
}

// Approve records an approval by actor. The creator can never approve their
// own flight, whatever the Policy says.
func (e *Engine) Approve(ctx context.Context, f *Flight, actor, reason string) error {
	if err := checkActorReason(f, f.Stage, actor, reason, false); err != nil {
		return err
	}
	switch {
	case f.Stage != StageDraft:
		return refuse(f, f.Stage, ErrWrongStage, "approvals are recorded in draft")
	case !f.RequiresApproval:
		return refuse(f, f.Stage, ErrIllegalTransition, "flight does not require approval")
	case f.ApprovedBy != "":
		return refuse(f, f.Stage, ErrIllegalTransition, "already approved")
	case sameActor(actor, f.CreatedBy):
		return refuse(f, f.Stage, ErrSelfApproval, "creator cannot approve")
	}
	if err := e.authorize(ctx, f, ActionApprove, f.Stage, actor); err != nil {
		return err
	}
	now := e.clock.Now()
	n := f.Clone()
	n.ApprovedBy, n.ApprovedAt, n.UpdatedAt = actor, now, now
	rec := Transition{Event: EventApprove, From: f.Stage, To: f.Stage, At: now, Actor: actor, Reason: reason,
		AttemptID: recordAttemptID(f, EventApprove, actor, reason)}
	return e.record(ctx, f, n, rec, false)
}

// Hold blocks forward transitions. Rollback stays possible.
func (e *Engine) Hold(ctx context.Context, f *Flight, actor, reason string) error {
	return e.setHold(ctx, f, true, actor, reason, false)
}

// Release lifts a hold.
func (e *Engine) Release(ctx context.Context, f *Flight, actor, reason string) error {
	return e.setHold(ctx, f, false, actor, reason, false)
}

func (e *Engine) holdAuto(ctx context.Context, f *Flight, reason string) error {
	return e.setHold(ctx, f, true, RunnerActor, reason, true)
}

func (e *Engine) setHold(ctx context.Context, f *Flight, hold bool, actor, reason string, auto bool) error {
	if err := checkActorReason(f, f.Stage, actor, reason, auto); err != nil {
		return err
	}
	if f.Stage.Terminal() {
		return refuse(f, f.Stage, ErrTerminal, "flight already ended")
	}
	if f.Held == hold {
		if hold {
			return refuse(f, f.Stage, ErrHeld, "already held")
		}
		return refuse(f, f.Stage, ErrIllegalTransition, "not held")
	}
	act, name := ActionRelease, EventRelease
	if hold {
		act, name = ActionHold, EventHold
	}
	if !auto {
		if err := e.authorize(ctx, f, act, f.Stage, actor); err != nil {
			return err
		}
	}
	now := e.clock.Now()
	n := f.Clone()
	n.Held, n.UpdatedAt = hold, now
	n.HeldBy, n.HeldReason = "", ""
	if hold {
		n.HeldBy, n.HeldReason = actor, reason
	}
	rec := Transition{Event: name, From: f.Stage, To: f.Stage, At: now, Actor: actor, Reason: reason,
		AttemptID: recordAttemptID(f, name, actor, reason)}
	// Holding is a safety action and is committed even if the sink fails.
	return e.record(ctx, f, n, rec, hold)
}
