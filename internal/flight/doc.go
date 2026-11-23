// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package flight implements the staged execution of a change set (ADR 0014).
//
// A flight moves through Draft, Canary, Observe and Promoted, or ends as
// RolledBack (or Failed when it never reached the canary). The package has
// four parts:
//
//   - A pure state machine (CheckTransition, Engine) that allows only the
//     legal edges, requires an actor and a reason for every change, consults a
//     caller-supplied Policy, forbids self-approval, and lets a hold block
//     forward movement but never a rollback.
//   - Gate evaluation (Evaluate). A gate with no fresh, finite sample is
//     "unknown", and unknown is never a pass: it holds the flight. Any breach
//     requests rollback.
//   - A Runner that drives a flight through an Executor and a MetricsSource,
//     rolls back automatically (in reverse order, then reads back), and
//     persists every step to a Store so that a canceled or crashed run can be
//     resumed.
//   - An EventSink interface through which every transition, hold, step and
//     gate evaluation is reported. The integration layer maps these domain
//     events onto audit events; this package does not import internal/audit.
//
// # Invariants
//
//   - History is append-only. Undo never mutates a promoted flight; it builds
//     a new flight from the stored inverse steps (NewUndo).
//   - Terminal stages (Promoted, RolledBack, Failed) never change.
//   - Forward progress is audited before it is committed (fail closed);
//     safety actions (hold, rollback) are committed even if the sink fails and
//     the sink error is returned alongside.
//   - A flight reaches RolledBack only after every rollback step ran and its
//     read-back confirmed the change is gone; otherwise the rollback stays
//     pending and the flight stays resumable.
//   - Executor operations must be idempotent: a resumed run may repeat the
//     step that was in flight when the previous run stopped.
//   - Context cancellation never leaves a half-rolled-back flight: rollback
//     runs on a context detached from cancellation.
//
// # Actors and leases
//
// Actors are immutable internal IDs (ValidActor: ASCII, no whitespace), never
// display names. They are compared exactly for identity, but separation of
// duties and the reserved runner name compare case-insensitively, so "MChen"
// cannot approve what "mchen" created. Start, Promote, Resume, Watch and
// Rollback claim a lease through the Store's revision check before any side
// effect, so concurrent calls cannot apply a step twice (ErrLeased); every
// path that finishes a promotion asks the Policy about the acting human.
//
// # Threat-relevant behavior
//
// Titles, reasons and step parameters are untrusted text. They are length
// limited and checked for control characters in Validate. Nothing here logs;
// events carry no secrets, and step parameters are never copied into events.
package flight
