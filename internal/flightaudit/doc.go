// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package flightaudit maps flight domain events (internal/flight) onto audit
// events (internal/audit) and provides a flight.EventSink that appends them to
// a ledger.
//
// Every flight.EventType has exactly one mapping (Mapping), and a table test
// iterates flight.EventTypes so that adding an event type without a mapping
// fails the build. Events keep the identity the audit trail needs: the flight
// ID and stage, the intent ID and version, the correlation ID, the actor and
// the reason.
//
// # Catalog fit
//
// Each event type maps to one catalog action: transition attempts,
// completions and aborts to flight.stage, flight.promote or flight.rollback
// by target stage; create, resume and deny, and the attempts, completions and
// aborts of approvals, holds and releases, to their own actions; step events to flight.step;
// rollback start and verification to flight.rollback.start and
// flight.rollback.verify; gate evaluation and metrics failures to flight.gate.
// The status of each mapping is one the catalog accepts for that action.
//
// # Attempts
//
// Every record that claims a write (flight.ClaimingEvents: a transition, an
// approval, a hold, a release) has three events that share the record's
// action: the attempt, published before the write, maps to Pending; the
// completion (the .completed event), published after the commit, to Success;
// the abort (the .aborted event) to Failure. All three carry the record's
// attempt ID as correlation.request_id, and the message names it. A write was
// committed if and only if a Success with its request ID exists; an attempt
// is never a success, so a sealed attempt whose write did not happen cannot
// read as a completed change. No catalog change was needed: flight.stage,
// flight.promote, flight.rollback, flight.approve, flight.hold and
// flight.release accept every status. Events that claim no write keep their
// own status and carry no request ID (see the flight package documentation).
//
// # Failure semantics
//
// Sink.Emit returns an error when the event cannot be built or appended. The
// flight engine treats that as ErrSink: forward progress fails closed, while
// hold and rollback still commit and report the error. Text taken from
// operators (reasons, errors) is sanitized to printable characters and
// truncated before it reaches the audit event, but the audit package's own
// secret scanning still applies and may refuse an event; that also fails
// closed.
package flightaudit
