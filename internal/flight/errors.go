// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"errors"
	"fmt"
)

// Sentinel errors callers branch on with errors.Is.
var (
	// ErrIllegalTransition means the stage graph has no such edge.
	ErrIllegalTransition = errors.New("flight: illegal transition")
	// ErrTerminal means the flight already ended.
	ErrTerminal = errors.New("flight: flight is in a terminal stage")
	// ErrHeld means the flight is held and forward movement is blocked.
	ErrHeld = errors.New("flight: flight is held")
	// ErrActorRequired means a transition had no actor.
	ErrActorRequired = errors.New("flight: actor is required")
	// ErrReasonRequired means a transition had no reason.
	ErrReasonRequired = errors.New("flight: reason is required")
	// ErrReservedActor means a caller tried to act as the runner itself.
	ErrReservedActor = errors.New("flight: actor name is reserved")
	// ErrNotAuthorized means the Policy refused the actor.
	ErrNotAuthorized = errors.New("flight: actor is not authorized")
	// ErrApprovalRequired means the flight needs an approval first.
	ErrApprovalRequired = errors.New("flight: approval required")
	// ErrSelfApproval means the approver is the flight's creator.
	ErrSelfApproval = errors.New("flight: creator cannot approve their own flight")
	// ErrOneStep means the one-step rules were violated.
	ErrOneStep = errors.New("flight: one-step rule violated")
	// ErrNotEligible means the watch window is open or a gate is not ok.
	ErrNotEligible = errors.New("flight: watch window incomplete or gates not ok")
	// ErrInvalid means the flight failed validation.
	ErrInvalid = errors.New("flight: invalid flight")
	// ErrIrreversible means an undo was requested for irreversible steps.
	ErrIrreversible = errors.New("flight: plan contains irreversible steps")
	// ErrNotFound means the store has no such flight.
	ErrNotFound = errors.New("flight: not found")
	// ErrConflict means the stored revision changed underneath the caller.
	ErrConflict = errors.New("flight: store revision conflict")
	// ErrExists means a flight with that ID is already stored.
	ErrExists = errors.New("flight: already exists")
	// ErrWrongStage means the operation does not apply in the current stage.
	ErrWrongStage = errors.New("flight: operation not valid in this stage")
	// ErrRollbackPending means a rollback began but has not completed.
	ErrRollbackPending = errors.New("flight: rollback pending")
	// ErrRollbackUnverified means the read-back after rollback failed.
	ErrRollbackUnverified = errors.New("flight: rollback could not be verified")
	// ErrVerifyFailed means a step's read-back did not match.
	ErrVerifyFailed = errors.New("flight: read-back did not match the intended state")
	// ErrRolledBack wraps the cause when the runner rolled a flight back by itself.
	ErrRolledBack = errors.New("flight: rolled back automatically")
	// ErrRollbackRequested means an operator's rollback request is recorded on
	// the flight (PreemptBy): no forward move is made until a run carries it
	// out, which the next run that holds the flight does.
	ErrRollbackRequested = errors.New("flight: a rollback was requested")
	// ErrLeased means another run currently drives the flight.
	ErrLeased = errors.New("flight: another run holds the flight's lease")
	// ErrLeaseLost means this run's lease expired or was taken over.
	ErrLeaseLost = errors.New("flight: lease lost")
	// ErrSink means the event sink failed to record an event.
	ErrSink = errors.New("flight: event sink failure")
)

// TransitionError is the typed error returned for every refused transition.
type TransitionError struct {
	From   Stage
	To     Stage
	Reason string
	Err    error
}

// Error implements error.
func (e *TransitionError) Error() string {
	return fmt.Sprintf("flight: cannot move %s to %s: %s: %v", e.From, e.To, e.Reason, e.Err)
}

// Unwrap exposes the sentinel.
func (e *TransitionError) Unwrap() error { return e.Err }

func refuse(f *Flight, to Stage, sentinel error, reason string) error {
	return &TransitionError{From: f.Stage, To: to, Reason: reason, Err: sentinel}
}
