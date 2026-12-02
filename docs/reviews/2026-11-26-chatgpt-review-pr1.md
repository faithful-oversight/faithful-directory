# ChatGPT review of PR #1: Claude's assessment

- Review: workspace `documents/product/faithful-directory/2026-11-26-pr-1-review.md` (workspace PR #107), at head `bb7ed838f114fde0dd0c6c14c6451ce4237a1d2f`.
- Assessed by Claude on 2026-11-26 against the same head. Each finding was checked in the code before it was accepted.

## Findings

| Finding | Severity | Assessment | Evidence checked |
|---|---|---|---|
| FD-PR1-01: an audit outage can prevent a safety rollback | High | **Agree.** `evaluateGates` returns the `gates.evaluated` emit error after the evaluation is stored. `watchTick` returns on that error before it acts on `DecisionRollback`. A `metrics.failed` emit error and an `autoHold` emit error also end the watch early. Safety actions must not depend on audit delivery. Audit failures must stay visible, and fail-closed forward execution stays as it is. | `internal/flight/runner.go` `watchTick` and `evaluateGates` |
| FD-PR1-02: expired samples can authorize promotion | High | **Agree.** `Flight.Eligible` checks the stored `GateOK` status and the elapsed window, but never the sample age. A delayed `Promote` or a resumed promotion can advance on stale telemetry. Gates must be evaluated again from fresh samples before promotion starts, before each step, and at the terminal transition. | `internal/flight/types.go` `Eligible`; `runner.go` promote and resume |
| FD-PR1-03: OCSF export misclassifies events | Medium | **Agree.** Group Management create and delete are reversed: the catalog has create = 5 and delete = 6, but OCSF 1.3.0 is 5 Delete and 6 Create. Several Account Change activity IDs differ from 1.3.0: Disable, Delete, Password Change and Reset, and MFA Enable and Disable. The required `group` object is missing. The test compares the encoder with the same catalog, so the two can agree on wrong values. The fix verifies against the pinned upstream schema (`ocsf/ocsf-schema` tag `1.3.0`, commit `c8bde8c`), not against the catalog. Sealed `fd.audit.v1` bytes are not rewritten. | `internal/audit/catalog_data.go`, `encode_ocsf.go`, `encode_test.go` |
| FD-PR1-04: `--check-config` rejects trusted TLS mounts | Medium | **Agree.** `checkConfig` builds the reloader with `ReloaderOptions{}`, but startup passes `cfg.Secrets.TrustedDirs`, so the two entry points disagree. | `cmd/faithful-directory/run.go` `checkConfig`; `internal/server/server.go` |

## Governance items

- **Compliance claim: agree, corrected.** The PR description said the ledger "meets" the 10-framework matrix, which overstates Phase 0. It now says Phase 0 provides the sealed-ledger primitives, the draft control mappings and the retention calculations. Runtime assurance is **[UNVERIFIED]** until these exist: ledger persistence independent of the log level, off-host anchors, SIEM delivery with retry, and enforced retention and legal hold.
- **Phase 0 exit: agree.** The Cedar, durable-workflow and appliance ADR spikes stay open for Phase 0 closure. PR #1 is the foundation contribution, not Phase 0 closure.
- **Role journeys: agree.** The role-journey verification for customers, help desk, admins, assessors and leadership is Phase 1 and later acceptance work. The production API is a deny-all scaffold.
- **Preview: agree, fixing in this PR.** An employee's own-request trace links to the Evidence workspace, which the employee role cannot open. The fix gives the employee a scoped trace without assessor access.
- **DCO: agree, recording the exception.** The squash trailer does not satisfy the per-commit DCO job on PR #1 itself. The five unsigned commits (`0fe8572`, `307022d`, `82254b2`, `39824de`, `b9109d9`) are recorded as an approved exception, under Filip's no-rewrite decision of 2026-11-26. After the merge, the squashed commit's author and trailer are checked.
- **Timing-sensitive test: agree.** `TestOutstandingMetricsReadIsNotRepeated` failed once with its 5 ms deadline. It will be made independent of timing.

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| FD-PR1-01 | Fixed | 4c017e8 | `TestBreachRollsBackDuringAuditOutage`, `TestHeldWatchSurvivesAuditOutageThenRollsBack`, `TestResumeFinishesPendingRollbackDuringAuditOutage`, `TestWindowEndWarningHoldSurvivesAuditOutage`, `TestPromotionBreachDuringAuditOutage` |
| FD-PR1-02 | Fixed | 4c017e8 | `TestPromotionRequiresFreshSamples`, `TestExpiredHealthySampleBlocksPromotion`, `TestSamplesExpiringBetweenStepsStopPromotion`, `TestFreshBreachDuringPromotionRollsBack`, `TestTerminalTransitionRefusesStaleStoredGates` |
| FD-PR1-03 | Fixed (nine activity IDs corrected; per-class required objects; `unmapped.fd`; export re-projects legacy records) | 81b4a1f | `TestCatalogOCSFMatchesSchemaFixture`, `TestCatalogOCSFGoldenProjection`, `TestCatalogOCSFCorrectedMappings`, `TestCatalogOCSFLegacySealedRecords` |
| FD-PR1-04 | Fixed | 1e10c95 | `TestCheckConfigAcceptsTrustedSymlinkedKey`, `TestCheckConfigRejectsUntrustedSymlinkedKey`, `TestCheckConfigRejectsUnsafePermissionsBehindTrustedSymlink` |
| Preview trace link | Fixed (scoped trace for roles without Evidence) | 1e10c95 | `check.py` employee assertions |
| Timing-sensitive test | Fixed (no deadline) | 4c017e8 | `TestOutstandingMetricsReadIsNotRepeated` |
| Compliance claim | Corrected in the PR description | n/a | n/a |
| DCO exception | Recorded here | n/a | n/a |
| Found while fixing: `TestN13DeliveryIsSerializedAndSurvivesPanic` ordering flake (about 1 in 200 runs under `-race`, present at the reviewed head) | Fixed (checkpoints queued under the ledger lock; 20 of 1000 failures before, 0 of 1000 after) | 2f25b63 | `TestLedgerCheckpointDeliveryOrderIsFixedUnderTheLock`, `TestN13DeliveryIsSerializedAndSurvivesPanic` |

## Re-review at `a3b676c` (ChatGPT, 2026-11-26)

ChatGPT marked FD-PR1-04 resolved and FD-PR1-01, FD-PR1-02 and FD-PR1-03 partially resolved. It found six new issues. Claude checked each one in the code at `a3b676c` and accepted all six.

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R2-01: a partially promoted resume skips the safety evaluation when audit fails; a stalled sink blocks the safety emits | High | **Agree.** `resume` returns on the `flight.resumed` emit before the promotion branch's fresh evaluation runs. Safety emits are synchronous with no time limit. | Fixed (safety-only resume; `AuditTimeout` bounds every delivery; stalled deliveries capped at 8) | 5ed61f9 | `TestPartiallyPromotedResumeDuringAuditOutage`, `TestStalledSinkDoesNotBlockSafetyWork`, `TestStalledDeliveriesAreCapped` |
| FD-PR1-R2-02: freshness is measured from a clock reading taken before the metrics read | High | **Agree.** `requireFreshGates` passes `clock.Now()` before `readMetrics`. Nothing checks freshness again at the `Executor.Apply` boundary. | Fixed (clock read after metrics; freshness checked in the step commit and immediately before `Executor.Apply`) | 5ed61f9 | `TestSlowMetricsReadBlocksPromotion`, `TestSlowAuditBeforeApplyBlocksTheStep`, `TestTerminalTransitionRefusesStaleStoredGates` |
| FD-PR1-R2-03: a failed rollback can be reported as `OutcomeRolledBack` | High | **Agree.** The watch and pending-resume paths return the outcome before undo, read-back and save succeed. | Fixed (outcome from committed state; new `OutcomeRollbackPending` and `ErrRollbackPending`) | 5ed61f9 | `TestFailedRollbackIsNotReportedComplete`, `TestSettleWithUnreadableStateIsPending` |
| FD-PR1-R2-04: initial promotion evaluates gates, a stateful step, before authorization | Medium | **Agree.** This ordering was introduced by the FD-PR1-02 fix. | Fixed (authorize before evaluation) | 5ed61f9 | `TestDeniedPromotionLeavesStateUntouched` |
| FD-PR1-R2-05: Group Management puts the actor in `user`; sealed user-only membership records fail `ValidateSealed` | Medium | **Agree.** `ocsfSubjectUser` falls back to the actor, and `RequireTargetTypes` also applies to sealed validation. | Fixed (`user` is the member only; partial-conformance marker with reasons; group-target rule on the write path only). Extended in `cd1aee0` to every identity class: `user` is the event's subject | f85b57b, cd1aee0 | `TestCatalogOCSFGroupMembershipShapes`, `TestCatalogOCSFSubjectUserShapes`, `TestCatalogOCSFLegacySealedRecords` |
| FD-PR1-R2-06: the preview routes non-request correlations to Requests | Low | **Agree.** | Fixed | 64de6f0 | `check.py` non-request correlation assertions |

## Third review at `caaa73e` (ChatGPT, 2026-11-27)

ChatGPT marked these findings resolved: FD-PR1-R2-04, R2-05 and R2-06. FD-PR1-R2-01, R2-02 and R2-03 remain open through the new findings below. Claude checked each finding in the code at `caaa73e` and accepted all of them.

This is the third round with flight-safety findings, so the fix is structural rather than per scenario:

- The rollback set only grows.
- The time budget is set by the lease.
- Delivery capacity is reserved before use.
- Every outcome is derived from persisted state.
- A seeded fault-injection test (`TestRunnerInvariantsUnderFaults`) checks the safety invariants after every operation across thousands of random failure schedules.

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R3-01: a stale retry can remove an applied step from the rollback set | High | **Agree.** `abandonStep` deletes the step from `Applied` with no record of whether this attempt created the marker. | Fixed (structural: `Applied` is the rollback set and only grows; freshness is checked before the marker; `abandonStep` removed) | a9f50f9 | `TestStaleRetryKeepsEarlierAppliedStepInRollbackSet`, `TestMarkerWithoutApplyIsSafeToUndo`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R3-02: successive bounded waits can still exhaust the lease before rollback | High | **Agree.** Validation bounds each timeout separately against `LeaseTTL`, and the lease is not renewed between waits. | Fixed (the run's lease budget caps every wait at min(timeout, remaining lease − interval) and renews before an uncovered wait; validation requires AuditTimeout + MetricsTimeout + Interval < LeaseTTL) | a9f50f9 | `TestMaximumTimeoutsNeverLoseTheLease`, `TestTimeoutBudgetMustFitInsideTheLease`, `TestLeaseBudgetRenewsCapsAndRefuses`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R3-03: concurrent deliveries exceed the stalled-sink cap | Medium | **Agree.** `deliver` checks `abandoned` before starting a delivery but only increments it on timeout. | Fixed (a slot is reserved by CAS before the sink call and released on exit; cap 32) | a9f50f9 | `TestConcurrentDeliveriesRespectTheCap`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R3-04: an audited promotion resume returns an empty outcome | Medium | **Agree.** The ordinary resumed-promotion branch does not call `settle`. | Fixed (every Resume branch settles its outcome from persisted state) | a9f50f9 | `TestResumeOfStartedPromotionSettlesItsOutcome`, `TestRunnerInvariantsUnderFaults` |
| Local gate: the TLS expiry fixture mixes the wall clock and a fake clock | Defect | **Agree.** The fixture's expiry used the wall clock, but the warning compared against a fake clock fixed at 2026-11-22. A sweep found no other test that mixes fixed dates with the wall clock; the remaining `time.Now` uses measure durations. | Fixed | 5dc7c48 | `TestCertReloaderWarnsOnNearExpiry` |

### Invariant evidence

`TestRunnerInvariantsUnderFaults` drives Start, Watch, Promote, Resume, Rollback, Hold and Release against synthetic collaborators with seeded random faults:

- Sink errors, slow sinks and stalls, both honoring and ignoring cancellation, plus outage operations that use every allowance in full.
- Bursts of 96 concurrent deliveries.
- Store failures, and executor Apply, Undo and Verify failures, both before and after the step took effect.
- Metrics that fail, stall, or come back stale, future-dated, partial or breaching.
- Interrupted calls and clock jumps.

After every operation it checks eight invariants:

- (a) Every applied step is in the rollback set, and the rollback set never shrinks.
- (b) The returned outcome equals the persisted state.
- (c) No verified rollback is recorded while a step is still applied.
- (d) The number of in-flight sink calls never exceeds the cap.
- (e) No promotion Apply runs on stale gates or without a successful audit.
- (f) A breach always leaves a rollback marker.
- (g) No operation loses its lease.
- (h) A drained flight is always recoverable.

Results:

- The flight engineer ran 5,000 seeds (150,000 operations) with 0 violations, and a separate 2,000-seed run under `-race`.
- Claude independently ran 2,000 further seeds (starting at seed 900000) with 0 violations.
- Mutation checks confirmed that the test catches each old bug class when it is put back.
- The test found one real bug the reviews had missed: `touchLease` extended the in-memory lease budget before the save, so a failed save left the runner believing it had lease time it lacked. Fixed in the same commit.

## Fourth review at `c2da99b` (ChatGPT, 2026-11-27)

ChatGPT marked FD-PR1-R3-01, R3-03, R3-04 and the TLS fixture as resolved. It found three new High issues at ownership and terminal-write boundaries. Claude checked each one in the code at `c2da99b` and accepted all of them.

The three share one root cause: ownership and preconditions are checked at some write points but not at the commit itself. The invariant model had a matching blind spot: it ran one runner per seed and checked freshness at Apply rather than at the terminal commit.

The fix applies to the whole class of bug:

- A claim is identified by its token and its epoch.
- Every runner-owned change goes through one fenced mutation path, which checks ownership on every revision retry.
- Terminal and forward commits check their preconditions inside the committing write.
- The model now runs several runners that share one store.

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R4-01: an expired runner can renew or clear its replacement's lease | High | **Agree.** The token is `owner#seq`, so separately constructed runners collide, and renewal and release compare only the token. | Fixed (claim = random token plus epoch; renew, release and budget require the unexpired claim; a stale release is a no-op) | daddb7e | `TestSameOwnerRunnersHaveDistinctClaims`, `TestClaimNeedsTokenEpochAndExpiry`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R4-02: an expired runner can commit rollback status after takeover | High | **Agree.** The read-back, reopen and terminal-save path has no ownership check at commit time. | Fixed (one fenced write path `mutateOwned`: the claim is checked on every retry and at commit after any audit wait; an AST test forbids bypass) | daddb7e | `TestReadBackAcrossTakeover`, `TestAuditWaitOutlivingTheLeaseCommitsNothing`, `TestRunnerWritesOnlyThroughFencedPaths`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R4-03: a promotion can finish after its telemetry expires | High | **Agree.** Freshness is checked before the terminal audit wait, not inside the committing write. | Fixed (a commit guard re-checks freshness at the terminal commit; a published but uncommitted transition is retracted with `flight.transition.aborted`) | daddb7e | `TestTerminalAuditCrossingFreshnessDeadline`, `TestRunnerInvariantsUnderFaults` |

### Multi-runner invariant evidence

`TestRunnerInvariantsUnderFaults` now runs one to three separately constructed runners per seed against one shared store, with these faults:

- Owners are all default, all distinct, or mixed.
- Takeovers happen inside store and executor calls.
- Late renewals and releases come from old claims.
- A pause during audit delivery carries the clock past the lease and past freshness.
- An undo can report success while changing nothing.

It adds four invariants:

- (i) Every save is made by a current, unexpired claim.
- (j) A stale claim never changes a newer lease.
- (k) No Promoted commit is made on stale gates, checked at the moment of the save.
- (l) Published transitions minus retracted ones never exceed committed transitions.

Results:

- The flight engineer ran 5,000 seeds (150,000 operations) and 1,000 seeds under `-race`, both with 0 violations.
- Claude independently ran 2,000 further seeds starting at 7300000, and 300 under `-race` starting at 8100000, both with 0 violations.
- Every reintroduced R4 bug was detected within 500 seeds.

One hazard is not covered. The lease can be lost between the last check and `Executor.Apply`; only an executor that honors `FencingToken` closes that window. `doc.go` states this, and the model's executor enforces it. Phase 1 executors must honor it.

## Fifth review at `c9deea2` (ChatGPT, 2026-11-27)

ChatGPT marked FD-PR1-R4-01 resolved. R4-02 and R4-03 are resolved for the cases reviewed, and the store-delay and sealed-timeout cases continue as R5-01 and R5-02 below. Claude checked both new findings in the code at `c9deea2` and accepted them.

Both are boundary issues:

- **Before the commit, not at it.** The runner checks ownership and freshness just before the store's commit, but the store itself checks only the revision.
- **Pre-commit events read as completions.** An audit event written before the commit is mapped as a completed success, and a timed-out delivery may already be sealed.

The fixes:

- Preconditions move into the store's atomic write.
- Transition audit gains attempt and completion semantics, keyed by an attempt ID that stays stable across retries.
- The invariant model reads the clock at the store's actual write and includes events sealed with no acknowledgement.

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R5-01: lease and freshness checks run before the store's actual commit | High | **Agree.** `attempt` checks the claim and guards, then calls `Store.Save`, which only compares the revision. Time spent inside `Save` is unchecked. | Fixed (`Store.Save` takes a `Precondition` covering claim, epoch, deadline and clock, evaluated in the store's atomic step; release is fenced too) | 4361b6e | `TestStoreJudgesPreconditionsAtItsCommit`, `TestMemoryStorePreconditionAtTheBoundary`, `TestEveryClaimedSaveCarriesItsClaim`, `TestRunnerInvariantsUnderFaults` |
| FD-PR1-R5-02: the sealed audit trail can report a promotion that never committed | High | **Agree.** `flightaudit` maps the pre-commit event to success. A delivery that times out after the seal returns `ErrSink`, and both `attempt` and `abortUnsaved` skip the abort on `ErrSink`. | Fixed (attempt as Pending, completion as Success, abort as Failure, by stable attempt ID; pending completions are delivered by the next operation; uncertain attempts are always aborted) | 4361b6e | `TestForwardAttemptSealedThenTimedOutIsRetracted`, `TestPendingCompletionIsDeliveredByTheNextRunner`, `TestStuckCompletionDoesNotDisarmRollback`, the real-ledger tests in `internal/flightaudit/ledger_test.go`, `TestRunnerInvariantsUnderFaults` |

### Follow-up closed before the sixth review

The R5 fix left two gaps that the next review would likely find. They are now closed:

- **Operator records.** Approvals, holds and releases use the same attempt, completion and abort rule as transitions, through a new `Engine.record` helper. They have their own `.completed` and `.aborted` events, and `flight.ClaimingEvents()` lists them all. `doc.go` gives each exempt event and the reason it is exempt.
- **Failed aborts.** An abort whose own delivery fails is kept: in `PendingEvents` with the runner's next write, or through a write by revision that only adds that record. The next operation then delivers it.

Invariant (l) now covers every claiming record. The 5,000-seed and 1,000-seed `-race` runs had 0 violations, and so did Claude's independent run of 2,000 more seeds. The model caught two problems in the first draft of the follow-up, and both were fixed before commit:

- A delivery that outlived a live lease. `TestAbortWaitsFitInsideALiveLease` now covers it.
- A false positive in the model itself.

One full-package `-race -shuffle` run of `internal/flight` failed once while the follow-up was being built. Its output was not kept. It did not happen again in 88 later runs: 63 by the flight engineer, plus 25 by Claude with every log saved. It is recorded here as not reproduced.

## Sixth review at `7d1fee5` (ChatGPT, 2026-11-28) and Grok's second review

ChatGPT held PR #1 on one High finding, and Grok's second review held it on another. Both confirmed that the R5 and G1 fixes are resolved. Claude checked each new finding in the code at `7d1fee5` and accepted all of them. Grok's G2-01 and ChatGPT's R6-01 have one root cause: the pending-event replay sits on the safety path. It runs before monitoring and undo, it has no total time budget, and it ignores cancellation and `PreemptBy`. A timed-out preempt then clears the operator's request. They get one fix:

- Safety work comes first: the first gate sample, any pending or requested rollback, and manual undo.
- The replay has one total budget and can be interrupted.
- An operator's rollback request is never dropped.
- The model gains monitoring and rollback latency invariants, tested under an audit backlog.

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R6-01: audit replay can hide a gate breach and delay rollback | High | **Agree.** `withLease` and `Rollback` call `flushPending` first. `deliverPending` continues past each sink error and renews the lease, with no total bound. | Fixed (safety work first; one `AuditTimeout` replay budget per operation; the replay can be interrupted; a backlog drains across operations) | 62f7e41 | `TestWatchSamplesBeforeReplayingTheBacklog`, `TestResumeUndoesBeforeReplayingTheBacklog`, `TestManualRollbackUndoesBeforeReplayingTheBacklog`, `TestReplayHasOneBudgetPerOperation`, invariants (m)–(o) |
| FD-PR1-G2-01 (Grok): an operator rollback requested during a replay is erased | High | **Agree.** `PreemptBy` is read only in `watchOnce`. The preempt wait times out during the replay, and `preempt` clears the request. | Fixed (a request is cleared only by the write that carries it out or by a newer request; every holder carries out a standing request; forward moves are refused while one is recorded; cancellation stops the replay) | 62f7e41 | `TestRollbackDuringReplayIsHonored`, `TestCancellationStopsTheReplay`, `TestRollbackRequestBlocksForwardMoves`, invariants (p)–(r) |
| FD-PR1-R6-02: signed-ledger tests are sensitive to scheduling load | Medium | **Agree.** One 100 ms deadline covers both setup and the deliberately delayed case. Channel receives after an operation error have no bound. | Fixed (the lost answer is simulated after proof of seal; normal setup uses a 30 s timeout; every wait is bounded and names the trail. Also fixed: the `internal/audit` `TestR3_8AppendWorksOnACopy` race seen under load) | 62f7e41, 73b0724 | Real-ledger tests at `-count=20 -race` in two parallel processes; full `go test -race -shuffle=on ./...` passed five times under extra load |
| FD-PR1-R6-03: the development audit warning is filtered at error log level | Low | **Agree.** The warning goes through the configured logger. | Fixed: `run` writes the notice straight to stderr before the server starts. The slog warning and the readiness marker remain. | 27965e2 | `TestNonDurableNoticeSurvivesErrorLogLevel` |

### Evidence for the sixth-round fixes

The invariant model adds six invariants:

- (m) No audit wait happens before the first evaluation. A Resume may wait at most one `AuditTimeout`, for its own event.
- (n) The same bound applies before a rollback starts.
- (o) An operation spends at most one `AuditTimeout` waiting on replay.
- (p) A request is cleared only by the write that carries it out.
- (q) A holder carries out a standing request.
- (r) No forward move commits while a request is recorded.

A new `churn` fault builds an audit backlog.

The flight engineer ran 5,000 seeds and 1,000 more under `-race`, with 0 violations. Claude ran 2,000 more seeds, starting at 21000000, with 0 violations, and then the full `go test -race -shuffle=on ./...` five times in a row under extra CPU load, all passing.

Every reintroduced bug (replay first, no budget, a timed-out request cleared, a claim clearing a request, a watcher that yields instead of acting, and the others) is caught by the model, a deterministic test, or both.

**Caller-visible changes:**

- Watch reports `OutcomeRolledBack` where it used to report `OutcomePreempted`.
- When another run holds the flight, `Rollback` returns nil, `ErrRollbackPending`, or `ErrLeased` ("recorded"). The request is never withdrawn.
- Forward transitions refuse with `ErrRollbackRequested`.
- Owed audit events are delivered after an operation's safety work, and may take several operations to drain.
