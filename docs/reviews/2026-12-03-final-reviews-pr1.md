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
| FD-PR1-R7-01: a manual deep run passes when its deep jobs are skipped | Medium | **Agree.** `check_needs.py` treats every `workflow_dispatch` as allowed to skip the deep jobs. | Fix in progress | | |
| FD-PR1-R7-02: readiness checks can pile up goroutines | Medium | **Agree.** `runChecks` starts a goroutine for every check on every cache miss and abandons it on timeout. | Fix in progress | | |
| FD-PR1-R7-03: server audit calls have no deadline | Medium | **Agree.** Startup, stop and TLS reload call `Record` with no time limit. | Fix in progress | | |
| FD-PR1-R7-04: ledger repair reads the whole file into memory | Medium | **Agree.** `RepairTruncatedTail` uses `io.ReadAll`. | Fix in progress | | |
| FD-PR1-R7-05: the pipeline activation runbook does not match `integration/v1` and does not use the fail-closed variable | Medium | **Agree.** | Fix in progress | | |

## Grok security and runtime pass (G3s)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3s-01 (`FD-PR1-G3-01`, `ledger.go:405`): checkpoint notes skip the `MaxUnanchored` limit | Low | **Agree.** | Fix in progress | | |
| G3s-02 (`ledger.go:146`): retired keys are valid at every sequence number | Low | **Agree.** | Fix in progress | | |
| G3s-03 (`flight/doc.go:306`): a recorded rollback request has no guaranteed executor when the holder dies | Medium | **Agree.** A dead holder's lease always outlives the requester's wait. | Fix in progress | | |
| G3s-04 (`runner.go:243`): the `ErrLeased` text shows the lease token | Info | **Agree.** | Fix in progress | | |
| G3s-05 (`filter.go:120`): empty LDAP assertion values are accepted | Low | **Agree.** | Fix in progress | | |
| G3s-06 (`ledger.go:57`): `RequireTrustedHead` is off by default and is not a Phase 1 gate | Info | **Agree.** | Recorded as a Phase 1 gate: the production entry point must require an off-host trusted head | | |
| G3s-07: `Claude-Session` trailers in branch commits | Info | **Partly agree.** The trailers are required attribution and are not credentials. Whether the squash commit and a public history should carry them is Filip's decision. | Decided (Filip, 2026-12-03): keep the trailers in branch and squash commits. They are attribution, not credentials, and history is not rewritten. No change. | | |

## Grok architecture pass (G3a)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3a-01: server audit actions are not tied to the audit catalog | Medium | **Agree.** | Fix in progress: a test checks that every `server.Action*` maps to a catalog action | | |
| G3a-02: ledger sequence and tip live in memory, but the overview promises N stateless nodes | Medium | **Agree.** | Decision recorded: one ledger has a single writer. Multi-node is a Phase 1 design gate (single writer, per-node chains, or conditional append), to be settled before a PostgreSQL store. | | |
| G3a-03: exit codes differ from the portfolio contract | Medium | **Agree.** | Fix in progress: align both binaries to the portfolio table | | |
| G3a-04: ADRs for implemented work are still marked proposed | Medium | **Agree.** | Fixed: Filip accepted ADRs 0002, 0009 and 0012 on 2026-12-03. The others stay proposed until their phase. | | |
| G3a-05: `fdirctl` logic sits in `internal/audit/cli` | Low | **Agree.** | Phase 1, when `fdirctl` gains its other subcommands | | |
| G3a-06: `runner.go` is 82 KB | Low | **Agree.** | After merge: a mechanical split, guarded by the invariant model | | |
| G3a-07: no `docs/limitations.md` or `docs/releasing.md` | Low | **Agree.** | Fixed: both added, following the portfolio standard. | | |
| G3a-08: Cedar output is checked only by golden files | Low | **Agree.** | The Phase 0 Cedar spike (open exit criterion) | | |

## Grok docs and governance pass (G3d)

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G3d-01: the 95% coverage gate omits flight, intent, flightaudit and config | Medium | **Agree.** | Fix in progress | | |
| G3d-02: the threat model predates the code | Medium | **Agree.** | Fixed: Phase 0 section with what the code mitigates, the residual risks, and the gate that closes each. | | |
| G3d-03: the README says `make check`, which does not exist | Low | **Agree.** | Fix in progress | | |
| G3d-04: ADR 0012 is still proposed | Low | **Agree.** | Fixed with G3a-04. | | |
| G3d-05: no limitations document | Low | **Agree.** | Fixed with G3a-07. | | |

## Grok frontend and usability pass

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| G-FE-42: preview contrast misses WCAG 2.2 AA | Medium | **Agree.** | Fix in progress | | |
| G-FE-43: tabs, segmented controls and Settings labels are incomplete for assistive tech | Medium | **Agree.** | Fix in progress | | |
| G-FE-44: `/api/v1` timeouts omit `request_id` | Medium | **Agree.** | Fix in progress | | |
| G-FE-45: the preview check never tests accessibility | Medium | **Agree.** | Fix in progress | | |
| G-FE-46: small labels and 34 px icon buttons | Low | **Agree.** | Fix in progress | | |
| G-FE-47: card titles skip from `h1` to `h3` | Low | **Agree.** | Fix in progress | | |
| G-FE-48: preview typography and accent differ from the live brand | Info | Brand decision. | Decided (Filip, 2026-12-03): match the live website's fonts and accent in a follow-up pull request after PR #1 merges. | | |
| G-FE-49: no skip link | Low | **Agree.** | Fix in progress | | |

## Decisions recorded on 2026-12-03

Filip agreed with Claude's recommendations on the open items:

- G3s-07: keep the `Claude-Session` trailers; no history rewrite.
- G-FE-48: align the preview with the live brand in a follow-up pull request after the merge.
- Merge queue: turn it on for `main` and `integration/v1` when the repository becomes public. GitHub offers merge queues only on public organization repositories, or on private ones under Enterprise Cloud. Until then the strict up-to-date rule stays.
- `--check-config` exits 3 exactly when start-up would refuse the configuration, including a non-durable audit sink without the override.
- ADRs 0002, 0009 and 0012 are accepted.
- Turn on the full pipeline for this repository now, and make it public after the first merge.
