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

const gateEntry = "flight.gate"

const stepEntry = "flight.step"

// Proposed lists the catalog entries that would give the events without an
// exact action their own identity. The key is the flight event type.
var Proposed = map[flight.EventType]string{
	flight.EventFlightApproved:     "flight.approve (API Activity, Update, severity low, request-level approval; target flight)",
	flight.EventFlightReleased:     "flight.release (API Activity, Update, severity low; pairs with flight.hold)",
	flight.EventFlightResumed:      "flight.resume (API Activity, Update, severity low)",
	flight.EventFlightDenied:       "flight.deny (API Activity, status denied, severity medium)",
	flight.EventStepApplying:       stepEntry + " (API Activity, Update, status pending or success or failure; target flight, step ID in message)",
	flight.EventStepApplied:        stepEntry,
	flight.EventStepFailed:         stepEntry,
	flight.EventStepVerified:       stepEntry,
	flight.EventStepRolledBack:     stepEntry,
	flight.EventStepIrreversible:   stepEntry,
	flight.EventRollbackStarted:    "flight.rollback.start (API Activity, status pending, severity high)",
	flight.EventRollbackVerified:   "flight.rollback.verify (API Activity, severity high)",
	flight.EventRollbackUnverified: "flight.rollback.verify (status failure, severity high)",
	flight.EventGatesEvaluated:     gateEntry + " (API Activity, Read, severity informational; high volume, consider a sampling retention class)",
	flight.EventMetricsFailed:      gateEntry + " (status failure)",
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
	flight.EventFlightDenied:       {audit.ActionFlightStage, audit.StatusDenied, 0, "flight.denied"},
	flight.EventFlightApproved:     {audit.ActionFlightStage, audit.StatusSuccess, 0, "flight.approved"},
	flight.EventFlightHeld:         {audit.ActionFlightHold, audit.StatusSuccess, 0, "flight held"},
	flight.EventFlightReleased:     {audit.ActionFlightHold, audit.StatusSuccess, 0, "flight.released (hold lifted)"},
	flight.EventFlightResumed:      {audit.ActionFlightStage, audit.StatusSuccess, 0, "flight.resumed"},
	flight.EventStepApplying:       {audit.ActionFlightStage, audit.StatusPending, 0, "flight.step.applying"},
	flight.EventStepApplied:        {audit.ActionFlightStage, audit.StatusSuccess, 0, "flight.step.applied"},
	flight.EventStepFailed:         {audit.ActionFlightStage, audit.StatusFailure, audit.SeverityMedium, "flight.step.failed"},
	flight.EventStepVerified:       {audit.ActionFlightStage, audit.StatusSuccess, 0, "flight.step.verified"},
	flight.EventStepRolledBack:     {audit.ActionFlightRollback, audit.StatusSuccess, 0, "flight.step.rolled_back"},
	flight.EventStepIrreversible:   {audit.ActionFlightRollback, audit.StatusSuccess, audit.SeverityMedium, "flight.step.irreversible (no inverse, not undone)"},
	flight.EventRollbackStarted:    {audit.ActionFlightRollback, audit.StatusPending, 0, "flight.rollback.started"},
	flight.EventRollbackVerified:   {audit.ActionFlightRollback, audit.StatusSuccess, 0, "flight.rollback.verified"},
	flight.EventRollbackUnverified: {audit.ActionFlightRollback, audit.StatusFailure, audit.SeverityCritical, "flight.rollback.unverified"},
	flight.EventGatesEvaluated:     {audit.ActionFlightStage, audit.StatusSuccess, 0, "flight.gates.evaluated"},
	flight.EventMetricsFailed:      {audit.ActionFlightStage, audit.StatusFailure, audit.SeverityMedium, "flight.metrics.failed"},
}

func shapeFor(ev flight.Event) (shape, bool) {
	if ev.Type == flight.EventFlightTransition {
		switch ev.To {
		case flight.StagePromoted:
			return shape{audit.ActionFlightPromote, audit.StatusSuccess, 0, "flight promoted"}, true
		case flight.StageRolledBack:
			return shape{audit.ActionFlightRollback, audit.StatusSuccess, 0, "flight rolled back"}, true
		default:
			return shape{audit.ActionFlightStage, audit.StatusSuccess, 0, "flight stage changed"}, true
		}
	}
	sh, ok := shapes[ev.Type]
	return sh, ok
}

const (
	maxText   = 300
	runnerUID = "flight-runner"
)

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

func (s *Sink) actor(id string) (audit.Actor, *audit.Endpoint) {
	if id == "" || strings.EqualFold(id, flight.RunnerActor) {
		return audit.Actor{Type: audit.ActorSystem, UID: runnerUID, Name: "flight runner"}, nil
	}
	if s.cfg.Actors != nil {
		return s.cfg.Actors(id)
	}
	return audit.Actor{Type: audit.ActorService, UID: id, Name: id},
		&audit.Endpoint{Hostname: s.cfg.Defaults.Observer.NodeID}
}

func message(sh shape, ev flight.Event) string {
	msg := fmt.Sprintf("%s: flight %s", sh.label, ev.FlightID)
	if ev.StepID != "" {
		msg += ", step " + ev.StepID
	}
	if ev.Reason != "" {
		msg += ": " + ev.Reason
	}
	if len(ev.Gates) > 0 {
		msg += " [" + gateSummary(ev.Gates) + "; decision " + string(ev.Decision) + "]"
	}
	if ev.Type == flight.EventFlightTransition {
		msg += fmt.Sprintf(" (%s to %s)", ev.From, ev.To)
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
	actor, src := s.actor(ev.Actor)
	authz := audit.Authorization{Decision: audit.DecisionAllow, IntentID: ev.IntentID, Reasons: []string{"flight engine"}}
	if ev.IntentID != "" && ev.IntentVersion > 0 {
		authz.IntentVersion = strconv.Itoa(ev.IntentVersion)
	}
	b := audit.NewWith(s.cfg.Defaults, sh.action).
		Message(message(sh, ev)).
		Actor(actor).
		Target(audit.Target{Type: audit.TargetFlight, UID: ev.FlightID, Name: ev.FlightID, Directory: "internal"}).
		Authz(authz).
		Correlate(audit.Correlation{CorrelationUID: correlationID(ev), FlightID: ev.FlightID, FlightStage: stage}).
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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
