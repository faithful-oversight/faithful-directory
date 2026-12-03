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
//     the sink error is returned alongside. The event audited before a
//     transition is its attempt; only a completion event, published after
//     the commit, says the transition happened (see "Attempts, completions
//     and aborts"); approvals, holds and releases are audited the same way.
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
// is not repeated. An operator Rollback while another run holds the flight
// records a rollback request, which that run carries out within one tick or
// step, or, if that run has died, the requester carries out itself once the
// dead lease expires (see "Rollback requests").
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
// # Claims and fenced writes
//
// A run's claim on a flight is the pair (token, epoch). The token is unique
// across runners, processes and restarts: the owner name, readable, followed by
// 128 random bits (Runner owners need not differ). The epoch is the
// LeaseEpoch the claim wrote. Whatever a run does to a flight, other than
// claiming, goes through one path (mutateOwned), which on every revision retry
// loads the flight and requires both halves of the claim to be the stored ones
// and the lease unexpired; applies the change (which may wait on the audit
// sink); requires the claim again, with the clock read then; runs the
// commit-time guards; renews the lease in the same write; and saves, handing
// the claim and the guards' deadline to the Store as the write's Precondition.
// The release of a claim is fenced the same way. A run that lost its claim, by
// expiry or takeover, therefore writes nothing, however long the save itself
// took: its renewal fails with ErrLeaseLost, its release is a no-op that never
// clears a newer claim, and a rollback in progress keeps its marker for the
// new owner, who verifies and finishes it. An audit error and a successful
// save never accompany a lost claim. Operator actions that hold no lease
// (Approve, Hold, Release, a rollback request) are authorized by the Policy
// and checked only by the revision. Tests fail if runner code saves a flight
// any other way (TestRunnerWritesOnlyThroughFencedPaths) or saves under a
// claim without handing it to the store (TestEveryClaimedSaveCarriesItsClaim).
//
// Moves that depend on the time of the commit carry a guard: the terminal
// Promoted transition requires every gate sample to be fresh at the commit.
// The guard becomes a deadline (the moment the oldest sample goes stale),
// which the runner checks after the audit wait and the store checks again at
// its commit. If it has passed, nothing is committed, the flight stays in
// Observe with its promotion started, and a later Resume decides on fresh data
// (the error wraps ErrNotEligible).
//
// # The Store's commit point
//
// The runner's own checks come before Store.Save, and time passes inside Save
// (a wait for a lock, a round trip, a slow write) with no revision change, so
// the runner cannot be the last to judge. Save therefore takes a Precondition
// (the claim's token and epoch, and an optional deadline) and must evaluate
// it atomically with the revision compare-and-set, with the time read at that
// commit point, and write nothing if it fails: ErrLeaseLost for a claim that
// is not the stored one or has expired, ErrNotEligible for a deadline that has
// passed. MemoryStore does this under its write lock, reading the time from
// the precondition's clock (the runner's). A durable store must do it inside
// its transaction, as one conditional write evaluated against its own
// authoritative clock, never as a read in the application followed by a
// write; if that clock can differ from the runners' clocks it must evaluate
// with now advanced by its skew bound, so skew refuses early and never admits
// late (see Precondition). A refused save leaves the stored flight as it was,
// so a rollback marker or a started promotion stays for the next run.
//
// # Attempts, completions and aborts
//
// A write is audited before it is committed, and a delivery that failed or
// timed out may still have been recorded (a ledger can seal an event and then
// answer late), so an event published before a write cannot be evidence that
// the write happened. Every record that claims a write is therefore audited
// as an attempt with three events sharing one attempt ID (ClaimingEvents):
//
//   - transitions: EventFlightTransition, EventFlightTransitionCompleted and
//     EventFlightTransitionAborted; the ID is AttemptID (flight ID,
//     AuditNonce, the two stages), the same for every try of the move;
//   - approvals, holds (operator and automatic) and releases:
//     EventFlightApproved, EventFlightHeld and EventFlightReleased with their
//     .completed and .aborted events; the ID is the flight ID, AuditNonce, the
//     record's kind and stage, its position in History, its actor and its
//     reason, the same for every try of one request at one point.
//
// The attempt is published before the write. A forward record (a forward
// transition, an approval, a release) is committed only once its attempt was
// acknowledged (fail closed); a safety record (a hold, a rollback, a failure)
// is committed regardless. flightaudit maps the attempt to Pending.
//
// The completion is published after the commit, from the committed record:
// the commit itself lists it in PendingEvents, and the marker is cleared once
// it was delivered (through the fenced path by a run, through the
// revision-checked path by an operator call). If the delivery fails, the
// marker stays and a later operation on the flight delivers it: any leased
// operation (Start, Promote, Resume, Watch or Rollback, by any runner, also
// on a flight that has ended), and any operator call that writes a record.
// flightaudit maps the completion to Success.
//
// The replay of what the record owes is never on the safety path. A leased
// operation does its safety work first (Watch its first gate evaluation,
// Resume and Watch a pending rollback, any run a recorded rollback request,
// Rollback its undo) and replays afterwards: Watch after its first
// evaluation, every operation at its end, and a run right after a write that
// made a claiming record. All replays of one operation share one budget, one
// AuditTimeout of waiting on the sink in total however long the queue is
// (an operator call gets its own). Each delivery waits at most half an
// interval and no longer than the run's lease allows, renewing first if
// needed. Before each one the replay stops if the caller canceled or a
// rollback has been requested, so a holder notices a request within half an
// interval while replaying. What is not delivered stays pending: the queue
// drains across operations once the sink recovers.
//
// The abort is published whenever a try published, or tried to publish, an
// attempt and then did not commit it: the claim was lost, a guard or the
// store refused, the revision moved, the save failed, or the attempt's own
// delivery failed (it may have been recorded all the same: a duplicate abort
// is harmless, a missing one is not). flightaudit maps it to Failure. While
// the run's lease is live the abort's wait is capped by the lease budget. An
// abort that cannot be delivered is not lost: the write that failed cannot
// carry it, so the runner keeps it and writes it into PendingEvents with its
// next write of that flight, or, if no write follows, with a write of its own
// that adds only that audit record. That write is checked by the revision
// alone, because it may come from a run whose claim is gone, and it is safe
// without a claim: it changes no lease, stage, marker or other fenced state,
// and the revision orders it with every other write (a current owner's next
// save may have to retry once). An abort whose record has been committed
// since, by a later try of the same request, is dropped, since its completion
// speaks for it. Once written, the abort is delivered like a completion. If
// the store is down the abort waits in the runner's memory for its next
// successful write of the flight; a process that ends first loses it, and
// the attempt then stays unresolved in the trail (Pending, never Success).
//
// A reader resolves an attempt ID from the trail: any completion means the
// write was committed (a completion is published only from committed state,
// and supersedes the aborts of earlier tries); otherwise an abort means it
// was not; an attempt alone is unresolved, and the flight record decides: the
// record is in History, with its attempt ID, if and only if its write was
// committed, and PendingEvents lists what the trail is still owed. Events may
// be repeated; they are identified by the attempt ID. An event that cannot be
// delivered is counted as an audit failure and joined into the returned
// error.
//
// Events that claim no write are exempt, because nothing about them can
// later turn out not to have happened:
//
//   - post-commit records, published only after their write committed:
//     flight.created (after Store.Create), flight.step.applying (after the
//     step joined the rollback set; Pending, as it only announces the
//     Executor call), flight.step.verified, flight.rollback.started and
//     flight.gates.evaluated (each after its write);
//   - observations of a collaborator, true when published whatever is saved
//     next: flight.step.applied, flight.step.failed, flight.step.rolled_back,
//     flight.step.irreversible, flight.rollback.verified and
//     flight.rollback.unverified (Executor results; the RolledBack record
//     that follows has its own attempt) and flight.metrics.failed;
//   - decisions and requests that change nothing: flight.denied (the Policy
//     refused; nothing is written) and flight.resumed (an operation began).
//
// The rollback request (Runner.Rollback recording PreemptBy; see "Rollback
// requests") and lease claims
// and releases emit no event. A post-commit record whose delivery fails is a
// gap in the trail, counted and reported as an audit failure, never a false
// claim.
//
// Caller guidance. A committed write whose completion could not be delivered
// returns an error wrapping ErrSink alongside the committed state (an
// approval, hold, release or move that happened, which Load shows); the next
// operation on the flight delivers the completion. Integrations that read the
// audit trail must treat an attempt (Pending) as "not yet known", never as
// the write. Engine used on its own (without a Runner, as tests and tools do)
// records pending completions on the flight it changes but publishes none:
// only a Runner, which persists the flight, does.
//
// # Rollback requests
//
// An operator's Rollback on a flight that another run holds is recorded on
// the flight as a request (PreemptBy and PreemptReason, through a
// revision-checked write, after the Policy allowed the actor). The rule for
// its lifetime: a request is never cleared until it has been carried out.
// Error text names a lease's holder by its owner and epoch only; the random
// half of the token is never shown (FD-PR1-G3s-04).
//
//   - Every run that holds the flight carries a recorded request out itself,
//     in the requester's name: before anything else it does (Start, Promote,
//     Resume, Watch), at every watch tick, at every step boundary of a canary
//     or a promotion, and when its replay of audit events stops for it. It
//     begins the rollback (or finishes the one already under way, which
//     serves the request), or, on a draft that has changed nothing, stops
//     the flight as Failed.
//   - The request is cleared only by the write that carries it out (the
//     rollback marker, or the move to RolledBack or Failed), or replaced by a
//     newer request. A claim does not clear it, and neither does the end of
//     the requester's wait.
//   - The requester does not depend on the holder being alive. Rollback
//     waits for the lease, polling every tenth of an interval, for as long
//     as the request stands (following the holder's renewals) and at least
//     two intervals. A live holder carries the request out at its next check.
//     A holder that died stops renewing, so its lease ends at the
//     LeaseExpires it last stored; from then on claim succeeds, and Rollback
//     claims the flight and carries the request out itself. A holder that
//     began the rollback and then died is waited out the same way, and the
//     requester finishes the rollback; one that began it and has renewed
//     since is alive, and after two intervals Rollback leaves it to finish.
//   - While a request is recorded, no forward move is committed: like a
//     hold, it refuses every transition except a safety move
//     (ErrRollbackRequested), also for a run that checked just before the
//     request was written, because the request moves the revision.
//
// The bound. Let E be the LeaseExpires a dead holder last stored. E is at
// most LeaseTTL after the holder's last renewal, which came before the
// request was recorded at R, so E <= R + LeaseTTL. Rollback claims the flight
// at its first poll at or after E, no later than E + Interval/10 once the
// store answers (store errors are retried until E + Interval), and the
// rollback is the first work it does under that claim (the marker write, or
// the next undo of a rollback already begun), ahead of the audit replay. Thus,
// with no other caller, the rollback of a flight whose holder died begins
// within LeaseTTL + Interval of the request, and the flight is RolledBack as
// soon as the undo and its read-back succeed. NewRunner requires Interval <=
// LeaseTTL/3, so a dead holder's lease can outlive two intervals by most of a
// LeaseTTL: it is this wait, not a fixed one, that makes the bound hold. The
// bound assumes the runners sharing a store share LeaseTTL. The wait follows
// any one stored expiry for at most LeaseTTL + Interval from when it first
// saw it (its writer was alive when it wrote it, so a dead holder's expiry
// is always reached first); a renewal seen starts that limit again. A lease
// further out (forged, or from a runner with a longer lease) is therefore
// not waited out, and a live holder that keeps renewing without acting is
// followed only while it renews.
//
// What Rollback returns: nil once the request was carried out to RolledBack
// (also on a repeated call for a request already carried out);
// ErrRollbackPending if a live holder has begun the rollback and is still
// undoing when the wait ends, or if this call's own undo or read-back
// failed; and ErrLeased, with the request still recorded, only if the
// caller's context ended first (the error wraps the context's error too).
// Three other ends leave the request recorded as well: a store that keeps
// failing past E + Interval (its error is returned), a lease that outlasts
// the limit above (ErrLeased), and a test clock that never moves (the wait
// gives up after a fixed number of polls at one instant). A request left so is carried out by the next run that claims
// the flight, whoever calls it. Rollback never withdraws a request.
//
// The earlier rule cleared a request whose wait timed out, so that a stale
// request could not linger and stop a later watch. That dropped operators'
// requests (FD-PR1-G2-01). A request that outlives its caller is now carried
// out instead: rolling back is always safe, so a late or stale request can
// cost a promotion, never safety. The rule after that still left a request
// with no executor when the holder had died, since a dead holder's lease
// always outlived the requester's two-interval wait (FD-PR1-G3s-03); the
// requester now waits the lease out and carries the request out itself. A
// request with an unusable actor or reason is carried out under the runner's
// name or a generic reason rather than left to block the flight.
//
// # Threat-relevant behavior
//
// Titles, reasons and step parameters are untrusted text. They are length
// limited and checked for control characters in Validate. Nothing here logs;
// events carry no secrets, and step parameters are never copied into events.
package flight
