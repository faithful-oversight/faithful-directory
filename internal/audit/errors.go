// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"fmt"
)

// Sentinel errors. Callers branch on them with errors.Is.
var (
	// ErrInvalidEvent marks an event that violates the envelope or per-action rules.
	ErrInvalidEvent = errors.New("audit: invalid event")
	// ErrSecretDetected marks an event that appears to contain a secret.
	ErrSecretDetected = errors.New("audit: event contains a secret")
	// ErrUnknownAction marks an action that is not in the catalog.
	ErrUnknownAction = errors.New("audit: unknown action")
	// ErrCanonical marks input that cannot be put into canonical JSON form.
	ErrCanonical = errors.New("audit: cannot canonicalize")
	// ErrPseudonymKeyRequired means a keyed hash was needed but no key was supplied.
	ErrPseudonymKeyRequired = errors.New("audit: pseudonymization key required")
	// ErrAlreadySealed means an event handed to the ledger already carries integrity data.
	ErrAlreadySealed = errors.New("audit: event is already sealed")
	// ErrLedgerFailed means the ledger refuses further appends after a persistence failure.
	ErrLedgerFailed = errors.New("audit: ledger failed closed")
	// ErrPersist wraps a store failure during Append. The caller must abort the action.
	ErrPersist = errors.New("audit: cannot persist event")
	// ErrCheckpointOverdue means too many events are unanchored and the ledger refuses more.
	ErrCheckpointOverdue = errors.New("audit: checkpoint overdue")
	// ErrEmptyLedger means an operation needs at least one event.
	ErrEmptyLedger = errors.New("audit: ledger is empty")
	// ErrChainInvalid means a stored ledger does not verify and is refused.
	ErrChainInvalid = errors.New("audit: ledger chain does not verify")
	// ErrTruncated means a JSON Lines file ends in an incomplete record.
	ErrTruncated = errors.New("audit: truncated record")
	// ErrCorrupt means a stored record cannot be parsed.
	ErrCorrupt = errors.New("audit: corrupt record")
	// ErrLocked means another process holds the ledger files.
	ErrLocked = errors.New("audit: ledger files are locked by another process")
	// ErrTrustedHeadRequired means Config.RequireTrustedHead is set and no head was supplied.
	ErrTrustedHeadRequired = errors.New("audit: a trusted head is required")
	// ErrRecordTooLarge means a record would exceed the size limit for one JSON Lines record.
	ErrRecordTooLarge = errors.New("audit: record too large")
	// ErrClosed means the store or ledger has been closed.
	ErrClosed = errors.New("audit: closed")
)

// FieldError is one validation problem. Msg never contains event values, so a
// FieldError is safe to log even when the event held a secret.
type FieldError struct {
	// Path is the JSON path of the offending field, for example "targets[0].type".
	Path string
	// Msg describes the problem without quoting values.
	Msg string
	// Secret marks problems found by the secret scanner.
	Secret bool
}

// Error implements error.
func (e FieldError) Error() string { return fmt.Sprintf("%s: %s", e.Path, e.Msg) }

// Is lets errors.Is match ErrInvalidEvent, and ErrSecretDetected for secret findings.
func (e FieldError) Is(target error) bool {
	if target == ErrInvalidEvent {
		return true
	}
	return e.Secret && target == ErrSecretDetected
}

// Problems returns every FieldError inside err, which may come from errors.Join.
func Problems(err error) []FieldError {
	var out []FieldError
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		// The tree is walked by hand, so these are exact-type checks on purpose
		// (errors.As would stop at the first match).
		node := any(e)
		if fe, ok := node.(FieldError); ok {
			out = append(out, fe)
			return
		}
		switch u := node.(type) {
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	return out
}
