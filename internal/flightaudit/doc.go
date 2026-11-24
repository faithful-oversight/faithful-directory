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
// Each event type maps to one catalog action: transitions to flight.stage,
// flight.promote or flight.rollback by target stage; create, hold, approve,
// release, resume and deny to their own actions; step events to flight.step;
// rollback start and verification to flight.rollback.start and
// flight.rollback.verify; gate evaluation and metrics failures to flight.gate.
// The status of each mapping is one the catalog accepts for that action.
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
