// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"time"
)

// EventType names a domain event. The integration layer maps these onto audit
// events; the set is deliberately small and stable.
type EventType string

// Domain events emitted by the engine and the runner.
const (
	EventFlightCreated    EventType = "flight.created"
	EventFlightTransition EventType = "flight.transition"
	// EventFlightTransitionAborted retracts an EventFlightTransition that was
	// published and then not committed (the run lost its claim, a commit-time
	// precondition failed, or the save failed). From, To, Actor and Reason are
	// those of the retracted event; Err says why.
	EventFlightTransitionAborted EventType = "flight.transition.aborted"
	EventFlightDenied            EventType = "flight.denied"
	EventFlightApproved          EventType = "flight.approved"
	EventFlightHeld              EventType = "flight.held"
	EventFlightReleased          EventType = "flight.released"
	EventFlightResumed           EventType = "flight.resumed"
	EventStepApplying            EventType = "flight.step.applying"
	EventStepApplied             EventType = "flight.step.applied"
	EventStepFailed              EventType = "flight.step.failed"
	EventStepVerified            EventType = "flight.step.verified"
	EventStepRolledBack          EventType = "flight.step.rolled_back"
	EventStepIrreversible        EventType = "flight.step.irreversible"
	EventRollbackStarted         EventType = "flight.rollback.started"
	EventRollbackVerified        EventType = "flight.rollback.verified"
	EventRollbackUnverified      EventType = "flight.rollback.unverified"
	EventGatesEvaluated          EventType = "flight.gates.evaluated"
	EventMetricsFailed           EventType = "flight.metrics.failed"
)

// Event is one domain event. It never carries step parameters or other
// operator-supplied payloads, only identifiers, stages, actors and reasons.
type Event struct {
	Type          EventType
	At            time.Time
	FlightID      string
	CorrelationID string
	IntentID      string
	IntentVersion int
	Kind          Kind
	From          Stage
	To            Stage
	Actor         string
	Reason        string
	StepID        string
	Decision      Decision
	// Gates is a snapshot of gate states for EventGatesEvaluated.
	Gates []Gate
	// Err is the text of a failure, if the event records one.
	Err string
}

// EventSink receives every domain event. An error from Emit means the event
// was not recorded; see the package documentation for how failures are
// treated.
type EventSink interface {
	Emit(ctx context.Context, e Event) error
}

// NopSink discards events. It exists for tests and tools; production wiring
// must supply a real sink.
type NopSink struct{}

// Emit implements EventSink.
func (NopSink) Emit(context.Context, Event) error { return nil }

func eventFor(t EventType, f *Flight, at time.Time) Event {
	return Event{
		Type: t, At: at, FlightID: f.ID, CorrelationID: f.CorrelationID,
		IntentID: f.IntentID, IntentVersion: f.IntentVersion, Kind: f.Kind,
		From: f.Stage, To: f.Stage,
	}
}

// EventTypes lists every event type this package emits. Mappers (such as
// internal/flightaudit) iterate it so that a new type cannot be added without
// a mapping; a test here keeps the list in step with the constants.
func EventTypes() []EventType {
	return []EventType{
		EventFlightCreated, EventFlightTransition, EventFlightTransitionAborted, EventFlightDenied, EventFlightApproved,
		EventFlightHeld, EventFlightReleased, EventFlightResumed,
		EventStepApplying, EventStepApplied, EventStepFailed, EventStepVerified,
		EventStepRolledBack, EventStepIrreversible,
		EventRollbackStarted, EventRollbackVerified, EventRollbackUnverified,
		EventGatesEvaluated, EventMetricsFailed,
	}
}
