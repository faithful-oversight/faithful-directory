// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"errors"
	"fmt"
)

// Sentinel errors callers branch on with errors.Is.
var (
	// ErrInvalid wraps every validation failure.
	ErrInvalid = errors.New("intent: invalid intent")
	// ErrTooLarge means the input exceeded MaxInputBytes.
	ErrTooLarge = errors.New("intent: input too large")
	// ErrSelfApproval means the author tried to approve their own version.
	ErrSelfApproval = errors.New("intent: author cannot approve their own version")
	// ErrNotDraft means an approval targeted a version that is not a draft.
	ErrNotDraft = errors.New("intent: version is not a draft")
	// ErrNoChange means a proposed version is identical to its predecessor.
	ErrNoChange = errors.New("intent: proposed version changes nothing")
	// ErrDraftPending means a draft already awaits review.
	ErrDraftPending = errors.New("intent: a draft version is already awaiting review")
	// ErrNotFound means the version does not exist.
	ErrNotFound = errors.New("intent: version not found")
	// ErrActorRequired means an author or approver was empty or malformed.
	ErrActorRequired = errors.New("intent: actor is required")
)

// ValidationError names the field that failed validation.
type ValidationError struct {
	Field string
	Msg   string
}

// Error implements error.
func (e *ValidationError) Error() string {
	return fmt.Sprintf("intent: invalid %s: %s", e.Field, e.Msg)
}

// Is makes errors.Is(err, ErrInvalid) true for every validation error.
func (e *ValidationError) Is(target error) bool { return target == ErrInvalid }

func invalid(field, format string, args ...any) error {
	return &ValidationError{Field: field, Msg: fmt.Sprintf(format, args...)}
}
