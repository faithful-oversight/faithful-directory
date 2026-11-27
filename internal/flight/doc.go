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
// The "system:" namespace is reserved (IsReservedActor): no creator, approver
// or other human may use it, and only the runner acts as RunnerActor.
//
// A hold pauses forward progress but never disarms automatic rollback: Watch
// keeps evaluating a held canary or observe flight each tick, and a breach
// still rolls it back. That continues past the watch window until the hold is
// released, the flight is rolled back, or the context ends. Resume of a held flight resumes watching. Each metrics
// read runs under RunnerConfig.MetricsTimeout (default half the interval), so
// a hung source is "unknown" for that tick, never a stall; an outstanding read
// is not repeated. An operator Rollback records a preempt request, the watcher
// yields the lease within one tick, and a request that times out is cleared.
//
// # Audit outages and stale data
//
// Forward execution (canary and promotion steps, the terminal transition) is
// fail-closed: if the event sink fails or times out, the step is not taken.
// Safety paths do not depend on the sink. A breach persists and performs the
// rollback, an unknown-data hold keeps monitoring, Resume finishes a pending
// rollback first, and a partially promoted flight whose resume cannot be
// audited still gets its safety evaluation (and a rollback on a breach) while
// forward steps stay denied. Every delivery is bounded by
// RunnerConfig.AuditTimeout (default Interval/2): a sink that blocks, or
// ignores its context, makes that delivery fail with ErrSink, so it cannot hold
// up a rollback decision, an undo or a read-back. A delivery slot is reserved
// before the sink is called and returned when the sink call exits, so at most
// 32 sink calls are ever in flight (a sink that ignores cancellation keeps its
// slots until it answers); beyond that deliveries fail at once. Audit failures
// are reported separately from rollback state: they are counted
// (Runner.AuditFailures) and joined into the returned error
// (errors.Is(err, ErrSink)), never mistaken for a failed rollback. Lease and
// fencing checks are unchanged.
//
// Waits fit inside the lease. Every wait on something other than the store (an
// audit delivery, a metrics read) is capped by the unspent part of the run's
// lease minus a margin of one Interval, and a run renews its lease before a
// wait it would not cover. A renewal counts only once it is saved. NewRunner
// therefore requires AuditTimeout + MetricsTimeout + Interval to be below
// LeaseTTL, so a safety state change or undo never loses its lease because of
// audit waits.
//
// The rollback set only grows. Flight.Applied lists every step that was
// attempted or may have taken effect, recorded before its Apply call, and
// nothing removes a step from it, not even one the runner then declined to
// apply because its samples had gone stale. Undo and read-back cover all of
// it. Executors must therefore tolerate a rollback of a step that never ran
// (a no-op, with Verify reporting false); see Executor.
//
// Caller guidance for the Outcome of Watch and Resume. The outcome comes from
// committed state, not from the attempt: OutcomeRolledBack means the flight
// is in RolledBack with RollbackVerified persisted, and any error alongside is
// an audit failure only. OutcomeRollbackPending means a rollback began but an
// undo, read-back or save failed; the error is real (it wraps
// ErrRollbackPending), the flight is not rolled back, and Resume or Rollback
// retries. ErrRolledBack is wrapped only when the rollback completed. Every
// Resume branch (a pending rollback, a watch, a canary, a started promotion)
// takes its outcome from committed state this way; an ordinary refusal that
// started no rollback keeps its error and has no outcome. If the stored flight
// cannot be read to confirm the state, the outcome is pending and the error
// says so.
//
// Stored gate results age. Before a promotion starts (after the caller's
// authority is checked, never before), before each remaining promotion step,
// and again in the same commit as the terminal transition, the runner re-reads
// the metrics and re-evaluates every gate with the runner's EvalOptions and
// each gate's MaxAge. The evaluation takes its time from the clock after the
// read returns, and the age is checked once more immediately before every
// Executor.Apply, so a slow read, audit or store call cannot carry a sample
// past its limit into a write. A fresh breach rolls the flight back; stale,
// missing, future-dated or warning data refuses forward progress with
// ErrNotEligible, leaving a started promotion resumable once fresh healthy
// samples return.
//
// Every claim increments Flight.LeaseEpoch, a per-flight monotonic fencing
// token (epochs of different flights are not comparable) that is passed to
// Executor Apply, Rollback and Verify through the context (read it with
// FencingToken). An executor should refuse a call whose token is lower
// than one it has already seen, so a stale run that lost its lease cannot act.
//
// # Threat-relevant behavior
//
// Titles, reasons and step parameters are untrusted text. They are length
// limited and checked for control characters in Validate. Nothing here logs;
// events carry no secrets, and step parameters are never copied into events.
package flight
