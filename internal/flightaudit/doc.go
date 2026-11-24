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
// The catalog has flight.create, flight.stage, flight.promote,
// flight.rollback and flight.hold. Transitions map exactly. Approval, hold
// release, resume, denial, step-level and gate events have no catalog action
// of their own, so they use the closest action and carry the specific event in
// the message (the "flight.approved:" style prefix) and in flight_stage. The
// catalog entries proposed for them are listed in the report that accompanied
// this package and in Proposed.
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
