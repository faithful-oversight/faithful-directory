// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"maps"
	"time"
)

// EventType names a domain event. The integration layer maps these onto audit
// events; the set is deliberately small and stable.
type EventType string

// Domain events emitted by the engine and the runner.
const (
	EventFlightCreated EventType = "flight.created"
	// EventFlightTransition is the attempt of a stage transition, published
	// before the commit (a forward move is not committed unless it was
	// acknowledged). It is not evidence that the move happened: that is
	// EventFlightTransitionCompleted with the same AttemptID.
	EventFlightTransition EventType = "flight.transition"
	// EventFlightTransitionCompleted records that the transition with this
	// AttemptID was committed. It is published after the commit, from the
	// flight's persisted PendingEvents, so a delivery that fails is
	// repeated by a later run; duplicates carry the same AttemptID.
	EventFlightTransitionCompleted EventType = "flight.transition.completed"
	// EventFlightTransitionAborted retracts the attempt with this AttemptID:
	// this try was not committed (the run lost its claim, a commit-time
	// precondition failed, or the save failed). It is published whenever the
	// attempt may have been recorded, including when its delivery failed or
	// timed out. From, To, Actor and Reason are those of the attempt; Err
	// says why. A later try of the same move carries the same AttemptID, and
	// a completion with that ID supersedes any abort.
	EventFlightTransitionAborted EventType = "flight.transition.aborted"
	EventFlightDenied            EventType = "flight.denied"
	// EventFlightApproved, EventFlightHeld and EventFlightReleased are, like
	// EventFlightTransition, the attempt of a write, published before it is
	// committed. Each has a completion (published from the committed record)
	// and an abort (the write did not commit), with the same AttemptID.
	EventFlightApproved          EventType = "flight.approved"
	EventFlightApprovedCompleted EventType = "flight.approved.completed"
	EventFlightApprovedAborted   EventType = "flight.approved.aborted"
	EventFlightHeld              EventType = "flight.held"
	EventFlightHeldCompleted     EventType = "flight.held.completed"
	EventFlightHeldAborted       EventType = "flight.held.aborted"
	EventFlightReleased          EventType = "flight.released"
	EventFlightReleasedCompleted EventType = "flight.released.completed"
	EventFlightReleasedAborted   EventType = "flight.released.aborted"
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
	// AttemptID ties an attempt to its completion or abort (see AttemptID).
	// It is set on the attempt, completion and abort events of transitions,
	// approvals, holds and releases only.
	AttemptID string
	Decision  Decision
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

// RecordEvents names the three audit events of one kind of claiming record.
type RecordEvents struct{ Attempt, Completed, Aborted EventType }

// recordEvents maps each History record that is audited as an attempt to its
// events. Every other event is an observation or a post-commit record and
// claims no uncommitted write (see the package documentation).
var recordEvents = map[string]RecordEvents{
	EventTransition: {EventFlightTransition, EventFlightTransitionCompleted, EventFlightTransitionAborted},
	EventApprove:    {EventFlightApproved, EventFlightApprovedCompleted, EventFlightApprovedAborted},
	EventHold:       {EventFlightHeld, EventFlightHeldCompleted, EventFlightHeldAborted},
	EventRelease:    {EventFlightReleased, EventFlightReleasedCompleted, EventFlightReleasedAborted},
}

// ClaimingEvents returns the attempt, completion and abort events of every
// kind of record that is audited as an attempt, keyed by the History event
// name. Mappers and tests use it to keep the three in step.
func ClaimingEvents() map[string]RecordEvents { return maps.Clone(recordEvents) }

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
		EventFlightCreated, EventFlightTransition, EventFlightTransitionCompleted, EventFlightTransitionAborted,
		EventFlightDenied, EventFlightApproved, EventFlightApprovedCompleted, EventFlightApprovedAborted,
		EventFlightHeld, EventFlightHeldCompleted, EventFlightHeldAborted,
		EventFlightReleased, EventFlightReleasedCompleted, EventFlightReleasedAborted, EventFlightResumed,
		EventStepApplying, EventStepApplied, EventStepFailed, EventStepVerified,
		EventStepRolledBack, EventStepIrreversible,
		EventRollbackStarted, EventRollbackVerified, EventRollbackUnverified,
		EventGatesEvaluated, EventMetricsFailed,
	}
}
