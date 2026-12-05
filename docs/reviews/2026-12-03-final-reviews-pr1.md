# Final in-depth reviews of PR #1: Claude's assessment

Both reviews were of head `7311e20e4b3c99c47286bfc7776e8127c0e3ec1d`, assessed by Claude on 2026-12-03.

- **ChatGPT R7:** GitHub review 6168652528, plus the workspace record `documents/product/faithful-directory/2026-12-03-chatgpt-pr1-r7-review.md` (workspace PR #125).
- **Grok, four passes on the product PR:**
  - security and runtime: review 6163392358, plus its inline comments;
  - architecture and design;
  - docs and governance;
  - frontend and usability, `G-FE-42`–`49`.

  Workspace PR #124 records the four passes.

Three of the Grok passes reuse the IDs `FD-PR1-G3-01` and up for different findings. This record keeps Grok's IDs but adds the pass, so each finding has one name: **G3s** (security), **G3a** (architecture), **G3d** (docs).

Neither reviewer found a Critical or High. Claude checked each finding in the code and accepts all of them, apart from the two noted as needing Filip's decision. Most are fixed in this pull request. The rest are Phase 1 work and are recorded as Phase 1 gates in `CHECKPOINT.md` and `docs/limitations.md`.

## ChatGPT R7

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-R7-01: a manual deep run passes when its deep jobs are skipped | Medium | **Agree.** `check_needs.py` treats every `workflow_dispatch` as allowed to skip the deep jobs. | Fixed: a manual run with `deep` ticked requires the deep jobs; a lost input fails closed | `f3c2ca0` | `test_check_needs.py` deep matrix; `check_deep_wiring` |
| FD-PR1-R7-02: readiness checks can pile up goroutines | Medium | **Agree.** `runChecks` starts a goroutine for every check on every cache miss and abandons it on timeout. | Fixed: each check runs at most once at a time, eight together; a stuck check reports not ready without a new run | `07bce19` | `readiness_test.go` stuck check across 200 expiries |
| FD-PR1-R7-03: server audit calls have no deadline | Medium | **Agree.** Startup, stop and TLS reload call `Record` with no time limit. | Fixed: `audit.record_timeout` bounds every record; a sink that ignores cancellation is abandoned; start-up and stop fail closed within their budgets | `07bce19` | `audit_guard_test.go`; start-up and shutdown tests in `server_test.go` |
| FD-PR1-R7-04: ledger repair reads the whole file into memory | Medium | **Agree.** `RepairTruncatedTail` uses `io.ReadAll`. | Fixed: backward reads in 64 KiB blocks; a suffix longer than one record is refused | `54332fd` | `filestore_repair_test.go` (1 GiB sparse file, record-size boundary) |
| FD-PR1-R7-05: the pipeline activation runbook does not match `integration/v1` and does not use the fail-closed variable | Medium | **Agree.** | Fixed: runbook rewritten for both branches and `FD_CI_REQUIRED_CHECK`; nightly gated by `FD_CI_NIGHTLY_ENABLED`; settings applied by Filip on 2026-12-03 | `f3c2ca0` | `check_schedule_gate` in `test_workflow_policy.py` |

## Grok security and runtime pass (G3s)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3s-01 (`FD-PR1-G3-01`, `ledger.go:405`): checkpoint notes skip the `MaxUnanchored` limit | Low | **Agree.** | Fixed: notes count toward the limit and a note at the limit is refused (signing a checkpoint there recursed) | `54332fd` | `ledger_notes_limit_test.go` |
| G3s-02 (`ledger.go:146`): retired keys are valid at every sequence number | Low | **Agree.** | Fixed: `TrustedKeyBounds`; without bounds a retired key is valid only before the current key's first checkpoint | `54332fd` | `ledger_keywindow_test.go`, `cli/keybounds_test.go` |
| G3s-03 (`flight/doc.go:306`): a recorded rollback request has no guaranteed executor when the holder dies | Medium | **Agree.** A dead holder's lease always outlives the requester's wait. | Fixed: `Rollback` waits out a dead holder's lease and rolls back itself, within `LeaseTTL + Interval`; new model invariant (s) | `31336a1` | `g3s_test.go`; invariant (s), 0 violations in 6,000 seeds |
| G3s-04 (`runner.go:243`): the `ErrLeased` text shows the lease token | Info | **Agree.** | Fixed: owner and epoch only | `31336a1` | `TestLeaseErrorsDoNotShowTheToken` |
| G3s-05 (`filter.go:120`): empty LDAP assertion values are accepted | Low | **Agree.** | Fixed: built and parsed empty assertions refused | `07bce19` | `filter_test.go`, `FuzzEscapeValue` |
| G3s-06 (`ledger.go:57`): `RequireTrustedHead` is off by default and is not a Phase 1 gate | Info | **Agree.** | Recorded as a Phase 1 gate: the production entry point must require an off-host trusted head | | |
| G3s-07: `Claude-Session` trailers in branch commits | Info | **Partly agree.** The trailers are required attribution and are not credentials. Whether the squash commit and a public history should carry them is Filip's decision. | Decided (Filip, 2026-12-03): keep the trailers in branch and squash commits. They are attribution, not credentials, and history is not rewritten. No change. | | |

## Grok architecture pass (G3a)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3a-01: server audit actions are not tied to the audit catalog | Medium | **Agree.** | Fixed: a test parses the server's actions and checks each against the catalog | `07bce19` | `audit_catalog_test.go` |
| G3a-02: ledger sequence and tip live in memory, but the overview promises N stateless nodes | Medium | **Agree.** | Decision recorded: one ledger has a single writer. Multi-node is a Phase 1 design gate (single writer, per-node chains, or conditional append), to be settled before a PostgreSQL store. | | |
| G3a-03: exit codes differ from the portfolio contract | Medium | **Agree.** | Fixed: 0 ok, 1 findings, 2 usage, 3 input, 4 internal, in both binaries | `07bce19`, `54332fd` | `run_test.go`, `cmd/fdirctl/main_test.go`, `cli_test.go` |
| G3a-04: ADRs for implemented work are still marked proposed | Medium | **Agree.** | Fixed: Filip accepted ADRs 0002, 0009 and 0012 on 2026-12-03. The others stay proposed until their phase. | `6fc0d21` | — |
| G3a-05: `fdirctl` logic sits in `internal/audit/cli` | Low | **Agree.** | Phase 1, when `fdirctl` gains its other subcommands | | |
| G3a-06: `runner.go` is 82 KB | Low | **Agree.** | After merge: a mechanical split, guarded by the invariant model | | |
| G3a-07: no `docs/limitations.md` or `docs/releasing.md` | Low | **Agree.** | Fixed: both added, following the portfolio standard. | `fffc529` | — |
| G3a-08: Cedar output is checked only by golden files | Low | **Agree.** | The Phase 0 Cedar spike (open exit criterion) | | |

## Grok docs and governance pass (G3d)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3d-01: the 95% coverage gate omits flight, intent, flightaudit and config | Medium | **Agree.** | Fixed: 95% thresholds for config, flight, flightaudit and intent | `f3c2ca0` | `fdlint coverage` stage |
| G3d-02: the threat model predates the code | Medium | **Agree.** | Fixed: Phase 0 section with what the code mitigates, the residual risks, and the gate that closes each. | `fffc529` | — |
| G3d-03: the README says `make check`, which does not exist | Low | **Agree.** | Fixed: `make all` | `07bce19` | — |
| G3d-04: ADR 0012 is still proposed | Low | **Agree.** | Fixed with G3a-04. | `6fc0d21` | — |
| G3d-05: no limitations document | Low | **Agree.** | Fixed with G3a-07. | `fffc529` | — |

## Grok frontend and usability pass

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G-FE-42: preview contrast misses WCAG 2.2 AA | Medium | **Agree.** | Fixed: tokens raised; `contrast.py` checks 576 pairs, 0 below AA | `ad5d1c3` | `contrast.py`, `check.py` |
| G-FE-43: tabs, segmented controls and Settings labels are incomplete for assistive tech | Medium | **Agree.** | Fixed: APG tabs, labelled groups with `aria-pressed`, fieldsets in Settings | `ad5d1c3` | `check.py` tab and group assertions |
| G-FE-44: `/api/v1` timeouts omit `request_id` | Medium | **Agree.** | Fixed: timeout body is the standard error with `request_id` and `correlation_id` | `07bce19` | `middleware_test.go` |
| G-FE-45: the preview check never tests accessibility | Medium | **Agree.** | Fixed: `check.py` runs pinned axe-core 4.14.1 at 390 and 1366 px in both themes and fails on serious or critical violations | `ad5d1c3` | `check.py` |
| G-FE-46: small labels and 34 px icon buttons | Low | **Agree.** | Fixed: text at least 12 px, 44 px targets on phones | `ad5d1c3` | `check.py` size assertions |
| G-FE-47: card titles skip from `h1` to `h3` | Low | **Agree.** | Fixed: one `h1` per view, `h2` card titles | `ad5d1c3` | `check.py` heading assertion |
| G-FE-48: preview typography and accent differ from the live brand | Info | Brand decision. | Decided (Filip, 2026-12-03), done 2026-12-04 (`claude/preview-brand`): match the live website's fonts and accent in a follow-up pull request after PR #1 merges. | | |
| G-FE-49: no skip link | Low | **Agree.** | Fixed: skip link first, visible on focus, moves focus to `#view` | `ad5d1c3` | `check.py` skip-link assertion |

## Decisions recorded on 2026-12-03

Filip agreed with Claude's recommendations on the open items:

- G3s-07: keep the `Claude-Session` trailers; no history rewrite.
- G-FE-48: align the preview with the live brand in a follow-up pull request after the merge.
- Merge queue: turn it on for `main` and `integration/v1` when the repository becomes public. GitHub offers merge queues only on public organization repositories, or on private ones under Enterprise Cloud. Until then the strict up-to-date rule stays.
- `--check-config` exits 3 exactly when start-up would refuse the configuration, including a non-durable audit sink without the override.
- ADRs 0002, 0009 and 0012 are accepted.
- Turn on the full pipeline for this repository now, and make it public after the first merge.
