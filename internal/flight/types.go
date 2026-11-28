// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kind is the sort of change a flight carries.
type Kind string

// Flight kinds (ADR 0014).
const (
	KindDirectory   Kind = "directory"
	KindPosture     Kind = "posture"
	KindCertificate Kind = "certificate"
	KindRelease     Kind = "release"
)

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool {
	switch k {
	case KindDirectory, KindPosture, KindCertificate, KindRelease:
		return true
	}
	return false
}

// Stage is a flight's position in its life cycle.
type Stage string

// Flight stages.
const (
	StageDraft      Stage = "draft"
	StageCanary     Stage = "canary"
	StageObserve    Stage = "observe"
	StagePromoted   Stage = "promoted"
	StageRolledBack Stage = "rolled_back"
	// StageFailed marks an execution error before the canary started.
	StageFailed Stage = "failed"
)

// Valid reports whether s is a known stage.
func (s Stage) Valid() bool {
	switch s {
	case StageDraft, StageCanary, StageObserve, StagePromoted, StageRolledBack, StageFailed:
		return true
	}
	return false
}

// Terminal reports whether no transition leaves s.
func (s Stage) Terminal() bool {
	return s == StagePromoted || s == StageRolledBack || s == StageFailed
}

// Step is one operation of a plan. Operation and Params are opaque to this
// package; the Executor interprets them. InverseOp and InverseParams describe
// the stored way back, used by rollback and by NewUndo.
type Step struct {
	ID            string            `json:"id"`
	Description   string            `json:"description"`
	Target        string            `json:"target"`
	Operation     string            `json:"operation"`
	Params        map[string]string `json:"params,omitempty"`
	InverseOp     string            `json:"inverse_op,omitempty"`
	InverseParams map[string]string `json:"inverse_params,omitempty"`
	// Irreversible marks an operation with no safe inverse, such as a
	// password reset. Rollback skips it and records that it could not undo it.
	Irreversible bool `json:"irreversible,omitempty"`
	// Canary marks the steps executed in the Canary stage; the others run on
	// promotion.
	Canary bool `json:"canary,omitempty"`
}

// Comparator states what a healthy value looks like relative to the limit.
type Comparator string

// Comparators. A gate is healthy when "value <comparator> limit" is true.
const (
	LT Comparator = "<"
	LE Comparator = "<="
	GT Comparator = ">"
	GE Comparator = ">="
	EQ Comparator = "=="
	NE Comparator = "!="
)

// Valid reports whether c is a known comparator.
func (c Comparator) Valid() bool {
	switch c {
	case LT, LE, GT, GE, EQ, NE:
		return true
	}
	return false
}

// holds reports whether "v c limit" is true.
func (c Comparator) holds(v, limit float64) bool {
	switch c {
	case LT:
		return v < limit
	case LE:
		return v <= limit
	case GT:
		return v > limit
	case GE:
		return v >= limit
	case EQ:
		return v == limit
	case NE:
		return v != limit
	}
	return false
}

// GateStatus is the health of one gate.
type GateStatus string

// Gate statuses.
const (
	GateOK      GateStatus = "ok"
	GateWarn    GateStatus = "warn"
	GateBreach  GateStatus = "breach"
	GateUnknown GateStatus = "unknown"
)

// Gate is a health signal with a limit.
type Gate struct {
	Name       string     `json:"name"`
	Metric     string     `json:"metric"`
	Comparator Comparator `json:"comparator"`
	Limit      float64    `json:"limit"`
	// WarnLimit, when set, is an earlier threshold using the same comparator:
	// a value that fails it but still meets Limit is "warn".
	WarnLimit *float64 `json:"warn_limit,omitempty"`
	// MaxAge overrides the evaluation's default staleness limit.
	MaxAge     time.Duration `json:"max_age,omitempty"`
	Unit       string        `json:"unit,omitempty"`
	Current    float64       `json:"current"`
	LastSample time.Time     `json:"last_sample"`
	Status     GateStatus    `json:"status"`
}

// Transition is one recorded change of a flight. Hold and release are recorded
// with From equal to To and Event set accordingly.
type Transition struct {
	Event  string    `json:"event"`
	From   Stage     `json:"from"`
	To     Stage     `json:"to"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Reason string    `json:"reason"`
	// AttemptID identifies the record in the audit trail: its attempt, its
	// completion and any abort carry it (see AttemptID and recordAttemptID).
	// A record is in History if and only if its write was committed.
	AttemptID string `json:"attempt_id,omitempty"`
}

// PendingEvent is an audit event the flight record still owes the trail: the
// completion of a committed record (written in the same commit as the
// record), or the abort of an attempt whose own abort could not be delivered
// (written by a later write, see Runner). It is cleared once delivered, so an
// event whose delivery failed is delivered by the next operation on the
// flight. Type is the event to publish; Record is the History event name
// (EventTransition, EventApprove, EventHold or EventRelease).
type PendingEvent struct {
	AttemptID string    `json:"attempt_id"`
	Type      EventType `json:"type"`
	Record    string    `json:"record"`
	From      Stage     `json:"from"`
	To        Stage     `json:"to"`
	Actor     string    `json:"actor"`
	Reason    string    `json:"reason"`
	Err       string    `json:"err,omitempty"`
}

// recordAttemptID is the attempt ID of an approval, hold or release record:
// the flight ID and AuditNonce, the record's kind and stage, its place in
// History, and its actor and reason. Every try of the same request at the
// same point carries the same ID; a request that lands after another record
// gets a new one (its earlier try was aborted, so nothing is lost).
// Transitions use AttemptID, which needs no position because each move
// happens at most once.
func recordAttemptID(f *Flight, record, actor, reason string) string {
	return attemptHash(f.ID, f.AuditNonce, record, string(f.Stage), strconv.Itoa(len(f.History)), actor, reason)
}

func attemptHash(parts ...string) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// AttemptID returns the audit identity of the transition of f from one stage
// to another. It is a pure function of the flight ID, the flight's AuditNonce
// and the two stages, so every try of the same move (a retry after a revision
// conflict, a later Resume after a refused commit, another runner's take over)
// carries the same ID, and the attempt, its abort and its completion can be
// matched in the trail. The stage graph has no cycles, so a flight makes each
// (from, to) move at most once. The ID is 32 lower-case hex digits.
func AttemptID(f *Flight, from, to Stage) string {
	return attemptHash(f.ID, f.AuditNonce, string(from), string(to))
}

// Transition event names.
const (
	EventTransition = "transition"
	EventHold       = "hold"
	EventRelease    = "release"
	EventApprove    = "approve"
)

// RollbackState tracks a rollback that has begun. It makes rollback
// resumable: Done lists the step IDs already undone.
type RollbackState struct {
	Actor   string    `json:"actor"`
	Reason  string    `json:"reason"`
	Started time.Time `json:"started"`
	Done    []string  `json:"done,omitempty"`
}

// Flight is the staged execution of a change set.
type Flight struct {
	ID            string        `json:"id"`
	Kind          Kind          `json:"kind"`
	Title         string        `json:"title"`
	IntentID      string        `json:"intent_id,omitempty"`
	IntentVersion int           `json:"intent_version,omitempty"`
	CorrelationID string        `json:"correlation_id"`
	Stage         Stage         `json:"stage"`
	Plan          []Step        `json:"plan"`
	Gates         []Gate        `json:"gates,omitempty"`
	WatchWindow   time.Duration `json:"watch_window,omitempty"`
	CreatedBy     string        `json:"created_by"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
	Held          bool          `json:"held,omitempty"`
	HeldBy        string        `json:"held_by,omitempty"`
	HeldReason    string        `json:"held_reason,omitempty"`
	History       []Transition  `json:"history"`

	// OneStep marks a single low-risk object change: Draft to Promoted after
	// a successful read-back, with no canary or watch window.
	OneStep          bool      `json:"one_step,omitempty"`
	RequiresApproval bool      `json:"requires_approval,omitempty"`
	ApprovedBy       string    `json:"approved_by,omitempty"`
	ApprovedAt       time.Time `json:"approved_at"`
	// ReadBackOK records a successful Verify of the one-step change.
	ReadBackOK bool   `json:"read_back_ok,omitempty"`
	UndoOf     string `json:"undo_of,omitempty"`

	// Execution progress, persisted so a run can resume.
	WatchStart time.Time `json:"watch_start"`
	// Applied is the rollback set: every step that was attempted or may have
	// taken effect, recorded before its Apply call. It only ever grows (the
	// runner never removes a step, not even one it then declined to apply), and
	// undo and read-back iterate all of it. Verified lists the steps that were
	// applied and read back.
	Applied          []string       `json:"applied,omitempty"`
	Verified         []string       `json:"verified,omitempty"`
	Promoting        bool           `json:"promoting,omitempty"`
	Rollback         *RollbackState `json:"rollback,omitempty"`
	RollbackVerified bool           `json:"rollback_verified,omitempty"`

	// Lease: the runner call that currently drives this flight. See Runner.
	LeaseToken string `json:"lease_token,omitempty"`
	// LeaseEpoch is the fencing token: it increases by one on every claim and
	// is passed to the Executor (see FencingToken).
	LeaseEpoch   int64     `json:"lease_epoch,omitempty"`
	LeaseExpires time.Time `json:"lease_expires,omitzero"`

	// PreemptBy and PreemptReason record an authorized operator's request that
	// the run holding the lease stop at its next tick (see Runner.Rollback).
	PreemptBy     string `json:"preempt_by,omitempty"`
	PreemptReason string `json:"preempt_reason,omitempty"`

	// AuditNonce, set by Runner.Create, makes the flight's transition attempt
	// IDs unique to this flight record (see AttemptID).
	AuditNonce string `json:"audit_nonce,omitempty"`
	// PendingEvents lists the completions and aborts the record still owes
	// the audit trail (see PendingEvent).
	PendingEvents []PendingEvent `json:"pending_events,omitempty"`

	// Rev is the optimistic-concurrency revision owned by the Store.
	Rev int64 `json:"rev"`
}

// Limits on untrusted text.
const (
	maxTitle  = 200
	maxText   = 1000
	maxSteps  = 1000
	maxGates  = 64
	maxParams = 64
)

var intentIDPattern = regexp.MustCompile(`^INT-\d{3,6}$`)

// ValidIntentID reports whether id has the form INT-014. It repeats the rule of
// internal/intent (which imports this package, so it cannot be shared by
// import); a test in internal/intent keeps the two in step.
func ValidIntentID(id string) bool { return intentIDPattern.MatchString(id) }

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// Clone returns a deep copy.
func (f *Flight) Clone() *Flight {
	c := *f
	c.Plan = make([]Step, len(f.Plan))
	for i, s := range f.Plan {
		s.Params = cloneMap(s.Params)
		s.InverseParams = cloneMap(s.InverseParams)
		c.Plan[i] = s
	}
	c.Gates = append([]Gate(nil), f.Gates...)
	for i, g := range c.Gates {
		if g.WarnLimit != nil {
			w := *g.WarnLimit
			c.Gates[i].WarnLimit = &w
		}
	}
	c.History = append([]Transition(nil), f.History...)
	c.Applied = append([]string(nil), f.Applied...)
	c.Verified = append([]string(nil), f.Verified...)
	c.PendingEvents = append([]PendingEvent(nil), f.PendingEvents...)
	if f.Rollback != nil {
		r := *f.Rollback
		r.Done = append([]string(nil), f.Rollback.Done...)
		c.Rollback = &r
	}
	return &c
}

func cloneMap(m map[string]string) map[string]string {
	return maps.Clone(m)
}

// Step returns the plan step with the given ID.
func (f *Flight) step(id string) (Step, bool) {
	for _, s := range f.Plan {
		if s.ID == id {
			return s, true
		}
	}
	return Step{}, false
}

func contains(list []string, id string) bool {
	return slices.Contains(list, id)
}

// CanaryPlan returns the steps run in the Canary stage, in plan order.
func (f *Flight) CanaryPlan() []Step { return f.selectSteps(true) }

// PromotePlan returns the steps run on promotion, in plan order.
func (f *Flight) PromotePlan() []Step { return f.selectSteps(false) }

func (f *Flight) selectSteps(canary bool) []Step {
	var out []Step
	for _, s := range f.Plan {
		if s.Canary == canary {
			out = append(out, s)
		}
	}
	return out
}

// WatchComplete reports whether the watch window has elapsed at now.
func (f *Flight) WatchComplete(now time.Time) bool {
	if f.WatchStart.IsZero() {
		return false
	}
	return !now.Before(f.WatchStart.Add(f.WatchWindow))
}

// AllGatesOK reports whether every gate is ok. A flight with no gates is
// never "all ok": unknown is never a pass.
func (f *Flight) AllGatesOK() bool {
	if len(f.Gates) == 0 {
		return false
	}
	for _, g := range f.Gates {
		if g.Status != GateOK {
			return false
		}
	}
	return true
}

// Eligible reports whether the flight may be advanced from Observe to
// Promoted: in Observe, not held, window complete and all gates ok. Advancing
// is still an explicit transition.
func (f *Flight) Eligible(now time.Time) bool {
	return f.Stage == StageObserve && !f.Held && f.Rollback == nil &&
		f.WatchComplete(now) && f.AllGatesOK()
}

func checkText(field, s string, limit int, required bool) error {
	if required && strings.TrimSpace(s) == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalid, field)
	}
	if len(s) > limit {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalid, field, limit)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalid, field)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains a control character", ErrInvalid, field)
		}
	}
	return nil
}

// Validate checks a flight definition (not its progress).
func (f *Flight) Validate() error {
	if err := f.validateIdentity(); err != nil {
		return err
	}
	if err := f.validatePlan(); err != nil {
		return err
	}
	if len(f.Gates) > maxGates {
		return fmt.Errorf("%w: more than %d gates", ErrInvalid, maxGates)
	}
	for _, g := range f.Gates {
		if err := validateGate(g); err != nil {
			return err
		}
	}
	return f.validateShape()
}

// validateIdentity checks the fields that say what the flight is and who made it.
func (f *Flight) validateIdentity() error {
	if !idPattern.MatchString(f.ID) {
		return fmt.Errorf("%w: id %q", ErrInvalid, f.ID)
	}
	if !f.Kind.Valid() {
		return fmt.Errorf("%w: kind %q", ErrInvalid, f.Kind)
	}
	if err := checkText("title", f.Title, maxTitle, true); err != nil {
		return err
	}
	if !ValidActor(f.CreatedBy) || IsReservedActor(f.CreatedBy) {
		return fmt.Errorf("%w: created_by must be an ASCII actor ID without whitespace", ErrInvalid)
	}
	if f.CorrelationID != "" && !idPattern.MatchString(f.CorrelationID) {
		return fmt.Errorf("%w: correlation id %q", ErrInvalid, f.CorrelationID)
	}
	if f.IntentID != "" && !ValidIntentID(f.IntentID) {
		return fmt.Errorf("%w: intent id %q is not INT-nnn", ErrInvalid, f.IntentID)
	}
	if f.IntentVersion < 0 || (f.IntentID == "" && f.IntentVersion != 0) {
		return fmt.Errorf("%w: intent version without intent", ErrInvalid)
	}
	return nil
}

// validatePlan checks the step count, each step, and that step IDs are unique.
func (f *Flight) validatePlan() error {
	if len(f.Plan) == 0 || len(f.Plan) > maxSteps {
		return fmt.Errorf("%w: plan must have 1 to %d steps", ErrInvalid, maxSteps)
	}
	seen := map[string]bool{}
	for _, s := range f.Plan {
		if err := validateStep(s); err != nil {
			return err
		}
		if seen[s.ID] {
			return fmt.Errorf("%w: duplicate step id %q", ErrInvalid, s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}

// validateShape checks the rules that differ between one-step and staged flights.
func (f *Flight) validateShape() error {
	if f.OneStep {
		if len(f.Plan) != 1 {
			return fmt.Errorf("%w: a one-step flight has exactly one step", ErrOneStep)
		}
		return nil
	}
	if f.WatchWindow <= 0 {
		return fmt.Errorf("%w: watch window must be positive", ErrInvalid)
	}
	if len(f.Gates) == 0 {
		return fmt.Errorf("%w: a staged flight needs at least one gate", ErrInvalid)
	}
	if len(f.CanaryPlan()) == 0 {
		return fmt.Errorf("%w: a staged flight needs at least one canary step", ErrInvalid)
	}
	return nil
}

func validateStep(s Step) error {
	if !idPattern.MatchString(s.ID) {
		return fmt.Errorf("%w: step id %q", ErrInvalid, s.ID)
	}
	if err := checkText("step description", s.Description, maxText, false); err != nil {
		return err
	}
	if err := checkText("step target", s.Target, maxText, true); err != nil {
		return err
	}
	if err := checkText("step operation", s.Operation, 128, true); err != nil {
		return err
	}
	if err := checkText("step inverse operation", s.InverseOp, 128, false); err != nil {
		return err
	}
	if !s.Irreversible && s.InverseOp == "" {
		return fmt.Errorf("%w: step %q has no inverse and is not marked irreversible", ErrInvalid, s.ID)
	}
	for _, m := range []map[string]string{s.Params, s.InverseParams} {
		if len(m) > maxParams {
			return fmt.Errorf("%w: step %q has too many parameters", ErrInvalid, s.ID)
		}
		for k, v := range m {
			if err := checkText("parameter name", k, 128, true); err != nil {
				return err
			}
			if err := checkText("parameter value", v, maxText, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateGate(g Gate) error {
	if err := checkText("gate name", g.Name, 128, true); err != nil {
		return err
	}
	if err := checkText("gate metric", g.Metric, 128, true); err != nil {
		return err
	}
	if !g.Comparator.Valid() {
		return fmt.Errorf("%w: gate %q comparator %q", ErrInvalid, g.Name, g.Comparator)
	}
	if math.IsNaN(g.Limit) || math.IsInf(g.Limit, 0) {
		return fmt.Errorf("%w: gate %q limit is not finite", ErrInvalid, g.Name)
	}
	if g.WarnLimit != nil && (math.IsNaN(*g.WarnLimit) || math.IsInf(*g.WarnLimit, 0)) {
		return fmt.Errorf("%w: gate %q warn limit is not finite", ErrInvalid, g.Name)
	}
	if g.MaxAge < 0 {
		return fmt.Errorf("%w: gate %q max age is negative", ErrInvalid, g.Name)
	}
	return nil
}

// Spec is the input to New.
type Spec struct {
	ID               string
	Kind             Kind
	Title            string
	IntentID         string
	IntentVersion    int
	CorrelationID    string
	Plan             []Step
	Gates            []Gate
	WatchWindow      time.Duration
	CreatedBy        string
	OneStep          bool
	RequiresApproval bool
}

// New builds a validated Draft flight. now is supplied by the caller so the
// result is deterministic.
func New(spec Spec, now time.Time) (*Flight, error) {
	f := &Flight{
		ID: spec.ID, Kind: spec.Kind, Title: spec.Title,
		IntentID: spec.IntentID, IntentVersion: spec.IntentVersion,
		CorrelationID: spec.CorrelationID, Stage: StageDraft,
		Plan: spec.Plan, Gates: spec.Gates, WatchWindow: spec.WatchWindow,
		CreatedBy: spec.CreatedBy, CreatedAt: now, UpdatedAt: now,
		OneStep: spec.OneStep, RequiresApproval: spec.RequiresApproval,
		History: []Transition{},
	}
	if f.CorrelationID == "" {
		f.CorrelationID = f.ID
	}
	f = f.Clone()
	for i := range f.Gates {
		f.Gates[i].Status = GateUnknown
		f.Gates[i].Current = 0
		f.Gates[i].LastSample = time.Time{}
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return f, nil
}

// NewUndo builds a new Draft flight whose plan is the inverse of a promoted
// flight, in reverse order. The original is never modified. It fails with
// ErrIrreversible, naming the steps, when any step has no safe inverse.
func NewUndo(orig *Flight, id, createdBy string, now time.Time) (*Flight, error) {
	if orig.Stage != StagePromoted {
		return nil, fmt.Errorf("%w: only a promoted flight can be undone (stage %s)", ErrWrongStage, orig.Stage)
	}
	var irreversible []string
	for _, s := range orig.Plan {
		if s.Irreversible {
			irreversible = append(irreversible, s.ID)
		}
	}
	if len(irreversible) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrIrreversible, strings.Join(irreversible, ", "))
	}
	plan := make([]Step, 0, len(orig.Plan))
	for _, s := range slices.Backward(orig.Plan) {
		plan = append(plan, Step{
			ID: s.ID + ".undo", Description: "Undo: " + s.Description, Target: s.Target,
			Operation: s.InverseOp, Params: cloneMap(s.InverseParams),
			InverseOp: s.Operation, InverseParams: cloneMap(s.Params),
			Canary: len(plan) == 0 && !orig.OneStep,
		})
	}
	spec := Spec{
		ID: id, Kind: orig.Kind, Title: "Undo: " + orig.Title,
		IntentID: orig.IntentID, IntentVersion: orig.IntentVersion,
		CorrelationID: orig.CorrelationID, Plan: plan,
		Gates: orig.Gates, WatchWindow: orig.WatchWindow, CreatedBy: createdBy,
		OneStep: orig.OneStep, RequiresApproval: true,
	}
	u, err := New(spec, now)
	if err != nil {
		return nil, err
	}
	u.UndoOf = orig.ID
	return u, nil
}
