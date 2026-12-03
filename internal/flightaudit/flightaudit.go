// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flightaudit

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"unicode"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
	"github.com/faithful-oversight/faithful-directory/internal/correlation"
	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

// Appender is what the sink writes to. It matches the shape of a ledger once
// adapted with FromLedger.
type Appender interface {
	Append(ctx context.Context, e audit.Event) error
}

// LedgerAppender is the method set of *audit.Ledger.
type LedgerAppender interface {
	Append(ctx context.Context, e audit.Event) (audit.Event, error)
}

type ledgerAdapter struct{ l LedgerAppender }

func (a ledgerAdapter) Append(ctx context.Context, e audit.Event) error {
	_, err := a.l.Append(ctx, e)
	return err
}

// FromLedger adapts *audit.Ledger (or anything with its Append) to Appender.
func FromLedger(l LedgerAppender) Appender { return ledgerAdapter{l} }

// ActorResolver supplies the audit actor, and where the request came from, for
// a flight actor ID. The integration layer installs one that knows the real
// authentication method and client address.
type ActorResolver func(actorID string) (audit.Actor, *audit.Endpoint)

// Config configures a Sink.
type Config struct {
	Appender Appender
	// Defaults carries the observer and shared settings (Observer is required).
	Defaults audit.Defaults
	// Clock stamps events that carry no time of their own; nil means the system clock.
	Clock audit.Clock
	// Actors resolves human actors. When nil, a human actor ID is recorded as a
	// service actor whose source is this node, which is accurate for actions
	// the flight engine took on a caller's behalf but carries no
	// authentication detail.
	Actors ActorResolver
}

// Sink implements flight.EventSink.
type Sink struct{ cfg Config }

var _ flight.EventSink = (*Sink)(nil)

// NewSink validates the configuration.
func NewSink(cfg Config) (*Sink, error) {
	if cfg.Appender == nil {
		return nil, errors.New("flightaudit: an appender is required")
	}
	if cfg.Defaults.Observer.NodeID == "" {
		return nil, errors.New("flightaudit: Defaults.Observer is required")
	}
	return &Sink{cfg: cfg}, nil
}

// Emit maps the event and appends it. Any failure is returned.
func (s *Sink) Emit(ctx context.Context, ev flight.Event) error {
	ae, err := s.Map(ev)
	if err != nil {
		return err
	}
	if err := s.cfg.Appender.Append(ctx, ae); err != nil {
		return fmt.Errorf("flightaudit: appending %s: %w", ev.Type, err)
	}
	return nil
}

type shape struct {
	action   audit.Action
	status   audit.Status
	severity int
	label    string // specific event, placed at the start of the message
}

// Mapping returns the audit action a flight event type maps to. Events that
// depend on the target stage (transitions) are resolved with the event's To
// field via MappingFor.
func Mapping(t flight.EventType) (audit.Action, bool) {
	sh, ok := shapeFor(flight.Event{Type: t, To: flight.StageCanary})
	return sh.action, ok
}

var shapes = map[flight.EventType]shape{
	flight.EventFlightCreated:      {audit.ActionFlightCreate, audit.StatusSuccess, 0, "flight created"},
	flight.EventFlightDenied:       {audit.ActionFlightDeny, audit.StatusDenied, 0, "flight.denied"},
	flight.EventFlightResumed:      {audit.ActionFlightResume, audit.StatusSuccess, 0, "flight.resumed"},
	flight.EventStepApplying:       {audit.ActionFlightStep, audit.StatusPending, 0, "flight.step.applying"},
	flight.EventStepApplied:        {audit.ActionFlightStep, audit.StatusSuccess, 0, "flight.step.applied"},
	flight.EventStepFailed:         {audit.ActionFlightStep, audit.StatusFailure, audit.SeverityMedium, "flight.step.failed"},
	flight.EventStepVerified:       {audit.ActionFlightStep, audit.StatusSuccess, 0, "flight.step.verified"},
	flight.EventStepRolledBack:     {audit.ActionFlightStep, audit.StatusSuccess, 0, "flight.step.rolled_back"},
	flight.EventStepIrreversible:   {audit.ActionFlightStep, audit.StatusSuccess, audit.SeverityMedium, "flight.step.irreversible (no inverse, not undone)"},
	flight.EventRollbackStarted:    {audit.ActionFlightRollbackStart, audit.StatusPending, 0, "flight.rollback.started"},
	flight.EventRollbackVerified:   {audit.ActionFlightRollbackCheck, audit.StatusSuccess, 0, "flight.rollback.verified"},
	flight.EventRollbackUnverified: {audit.ActionFlightRollbackCheck, audit.StatusFailure, audit.SeverityCritical, "flight.rollback.unverified"},
	flight.EventGatesEvaluated:     {audit.ActionFlightGate, audit.StatusSuccess, 0, "flight.gates.evaluated"},
	flight.EventMetricsFailed:      {audit.ActionFlightGate, audit.StatusFailure, audit.SeverityMedium, "flight.metrics.failed"},
}

// claiming maps the attempt, completion and abort event of every claiming
// record (flight.ClaimingEvents) to the record's kind.
var claiming = func() map[flight.EventType]string {
	out := map[flight.EventType]string{}
	for rec, evs := range flight.ClaimingEvents() {
		out[evs.Attempt], out[evs.Completed], out[evs.Aborted] = rec, rec, rec
	}
	return out
}()

// recordShape is the completed (Success) shape of a claiming record.
func recordShape(rec string, to flight.Stage) shape {
	switch rec {
	case flight.EventApprove:
		return shape{audit.ActionFlightApprove, audit.StatusSuccess, 0, "flight approved"}
	case flight.EventHold:
		return shape{audit.ActionFlightHold, audit.StatusSuccess, 0, "flight held"}
	case flight.EventRelease:
		return shape{audit.ActionFlightRelease, audit.StatusSuccess, 0, "flight released (hold lifted)"}
	default:
		return transitionShape(to)
	}
}

var recordNoun = map[string]string{
	flight.EventTransition: "flight transition", flight.EventApprove: "flight approval",
	flight.EventHold: "flight hold", flight.EventRelease: "flight release",
}

// shapeFor maps an event. The three events of a claiming record (a
// transition, an approval, a hold, a release) share the record's action and
// differ in status: the attempt, published before the write is committed, is
// Pending (it is not evidence that the write happened); the completion,
// published after the commit, is Success; the abort is Failure. All three
// carry the attempt ID, so a reader resolves each attempt.
func shapeFor(ev flight.Event) (shape, bool) {
	rec, ok := claiming[ev.Type]
	if !ok {
		sh, ok := shapes[ev.Type]
		return sh, ok
	}
	sh := recordShape(rec, ev.To)
	evs := flight.ClaimingEvents()[rec]
	switch ev.Type {
	case evs.Attempt:
		sh.status, sh.label = audit.StatusPending, recordNoun[rec]+" attempted (not committed yet)"
	case evs.Aborted:
		sh.status, sh.severity, sh.label = audit.StatusFailure, audit.SeverityMedium, recordNoun[rec]+" aborted (not committed)"
	default:
	}
	return sh, true
}

func isClaiming(t flight.EventType) bool { _, ok := claiming[t]; return ok }

func isTransition(t flight.EventType) bool { return claiming[t] == flight.EventTransition }

func transitionShape(to flight.Stage) shape {
	switch to {
	case flight.StagePromoted:
		return shape{audit.ActionFlightPromote, audit.StatusSuccess, 0, "flight promoted"}
	case flight.StageRolledBack:
		return shape{audit.ActionFlightRollback, audit.StatusSuccess, 0, "flight rolled back"}
	default:
		return shape{audit.ActionFlightStage, audit.StatusSuccess, 0, "flight stage changed"}
	}
}

const maxText = 300

// clean makes operator text safe for an audit field: printable characters
// only, one line, bounded length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || (unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r) && r != unicode.ReplacementChar) {
			return r
		}
		return ' '
	}, s)
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + "..."
	}
	return strings.TrimSpace(s)
}

// correlationID returns the event's correlation ID when it is a valid audit
// correlation ID; otherwise a stable one derived from the flight ID, so the
// same flight always shares one ID.
func correlationID(ev flight.Event) string {
	if correlation.ValidID(ev.CorrelationID) {
		return ev.CorrelationID
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(ev.FlightID))
	return fmt.Sprintf("%s%d", correlation.Prefix, h.Sum32())
}

func gateSummary(gates []flight.Gate) string {
	parts := make([]string, len(gates))
	for i, g := range gates {
		parts[i] = fmt.Sprintf("%s=%s", g.Name, g.Status)
	}
	return strings.Join(parts, ", ")
}

// actor maps a flight actor to an audit actor. System and human actors live
// in distinct UID namespaces: the runner is always flight.RunnerActor
// ("system:flight-runner"), and no human or resolver result may use the
// reserved "system:" prefix, so a human named "flight-runner" is a different
// principal in the log.
func (s *Sink) actor(id string) (audit.Actor, *audit.Endpoint, error) {
	if id == "" || strings.EqualFold(id, flight.RunnerActor) {
		return audit.Actor{Type: audit.ActorSystem, UID: flight.RunnerActor, Name: "flight runner"}, nil, nil
	}
	if flight.IsReservedActor(id) {
		return audit.Actor{}, nil, fmt.Errorf("flightaudit: reserved actor %q on a flight event", clean(id))
	}
	if s.cfg.Actors == nil {
		return audit.Actor{Type: audit.ActorService, UID: id, Name: id},
			&audit.Endpoint{Hostname: s.cfg.Defaults.Observer.NodeID}, nil
	}
	a, src := s.cfg.Actors(id)
	if a.Type == audit.ActorSystem || flight.IsReservedActor(a.UID) {
		return audit.Actor{}, nil, fmt.Errorf("flightaudit: resolver mapped human %q into the system namespace", clean(id))
	}
	return a, src, nil
}

func message(sh shape, ev flight.Event, note string) string {
	msg := fmt.Sprintf("%s: flight %s%s", sh.label, ev.FlightID, note)
	if ev.StepID != "" {
		msg += ", step " + ev.StepID
	}
	if ev.Reason != "" {
		msg += ": " + ev.Reason
	}
	if len(ev.Gates) > 0 {
		msg += " [" + gateSummary(ev.Gates) + "; decision " + string(ev.Decision) + "]"
	}
	if isTransition(ev.Type) {
		msg += fmt.Sprintf(" (%s to %s)", ev.From, ev.To)
	}
	if isClaiming(ev.Type) && ev.AttemptID != "" {
		msg += ", attempt " + ev.AttemptID
	}
	return clean(msg)
}

// outcome applies the status of the mapping to the builder.
func outcome(b *audit.Builder, sh shape, ev flight.Event, authz audit.Authorization) {
	switch sh.status {
	case audit.StatusDenied:
		why := clean(firstNonEmpty(ev.Err, "denied by policy"))
		authz.Decision, authz.Reasons = audit.DecisionDeny, []string{why}
		b.Authz(authz).Outcome(audit.StatusDenied, "denied", why)
	case audit.StatusFailure:
		b.Outcome(audit.StatusFailure, "flight_failure", clean(firstNonEmpty(ev.Err, string(ev.Type))))
	case audit.StatusPending:
		b.Outcome(audit.StatusPending, "", "")
	case audit.StatusSuccess:
		// Default status.
	}
}

// Map converts a flight event into a validated audit event.
func (s *Sink) Map(ev flight.Event) (audit.Event, error) {
	sh, ok := shapeFor(ev)
	if !ok {
		return audit.Event{}, fmt.Errorf("flightaudit: no mapping for flight event type %q", ev.Type)
	}
	stage := string(ev.To)
	if stage == "" {
		stage = string(ev.From)
	}
	actor, src, err := s.actor(ev.Actor)
	if err != nil {
		return audit.Event{}, err
	}
	authz := audit.Authorization{Decision: audit.DecisionAllow, Reasons: []string{"flight engine"}}
	note := ""
	switch {
	case ev.IntentID == "":
	case flight.ValidIntentID(ev.IntentID):
		authz.IntentID = ev.IntentID
		if ev.IntentVersion > 0 {
			authz.IntentVersion = strconv.Itoa(ev.IntentVersion)
		}
	default:
		// Never fail the event over a malformed ID; say so instead.
		note = " [intent reference omitted: malformed intent ID]"
	}
	b := audit.NewWith(s.cfg.Defaults, sh.action).
		Message(message(sh, ev, note)).
		Actor(actor).
		Target(audit.Target{Type: audit.TargetFlight, UID: ev.FlightID, Name: ev.FlightID, Directory: "internal"}).
		Authz(authz).
		Correlate(audit.Correlation{CorrelationUID: correlationID(ev), FlightID: ev.FlightID, FlightStage: stage, RequestID: attemptRef(ev)}).
		Severity(sh.severity)
	if src != nil {
		b.Source(*src)
	}
	if !ev.At.IsZero() {
		b.At(ev.At.UTC())
	}
	outcome(b, sh, ev, authz)
	out, err := b.Build(s.cfg.Clock)
	if err != nil {
		return audit.Event{}, fmt.Errorf("flightaudit: mapping %s: %w", ev.Type, err)
	}
	return out, nil
}

// attemptRef is the audit request ID of a claiming record's event: its
// attempt ID, which the attempt, its completion and any abort share. Other
// events, and an attempt ID that is not the 32 hex digits the flight package
// makes, carry none.
func attemptRef(ev flight.Event) string {
	if !isClaiming(ev.Type) || len(ev.AttemptID) != 32 || strings.Trim(ev.AttemptID, "0123456789abcdef") != "" {
		return ""
	}
	return ev.AttemptID
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
