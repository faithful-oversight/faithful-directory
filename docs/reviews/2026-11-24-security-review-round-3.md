# Independent security review, round 3 (2026-11-24)

- Reviewer: a fresh independent agent, highest-capability model, high effort.
- Scope: round-2 fixes, committed state at `3d2ffd6` on `claude/phase-0-foundation`.
- Disposition: **all findings accepted** (2026-11-24). Root cause of the content-related findings addressed by audit schema principle 7: never refuse an event for its content, only for its structure. See the dispositions table at the end.

- **Scope:** `claude/phase-0-foundation` at `3d2ffd6`, reviewed in a detached worktree at `/tmp/fd-review3`. That worktree has been removed, and the main tree was not touched.
- **Fixes reviewed:** the round-2 fix commits `e62381e..3d2ffd6`: `4442c31`, `d81e0b1`, `44a78e0`, `20b3ca8`, `12e19fc`, `b8d2d94`, `cf47f30`, `36178c9` and `3d2ffd6`.
- **Attack tests:** `/tmp/fd-review3-attack/`. Each file is named `<package path>__<file>.go`; drop it into its package to re-run it. The round-2 attacks in `/tmp/fd-review2-attack/` were run in a scratch copy of the tree. Only one helper rename was needed (`rewriteChain` became `rewriteWithoutKeys`).
- **Labels:** CONFIRMED means a test showed the problem. PLAUSIBLE means I found it by reading the code, or it depends on Active Directory or deployment behavior I could not test here.
- **Wiring caveat:** nothing in `cmd/` wires up `audit.Open`, `flightaudit`, `ldapx` strict checks or `RequireTrustedHead` yet. So the audit, flight, ldapx and flightaudit findings are confirmed at library level. Their end-to-end impact depends on how the integration uses those APIs.

## Baseline (worktree at `3d2ffd6`)

| Command | Result |
|---|---|
| `go build ./...` | OK |
| `GOOS=windows go vet ./...` | OK |
| `go test -race -shuffle=on ./...` | All 14 packages ok. `internal/audit` took 550 s, `audit/cli` 14 s, `flightaudit` 6 s. |
| `python3 -m unittest discover -s scripts/tests` | 169 tests OK |

---

## (a) Round-2 findings: verdicts

| # | Verdict | Evidence |
|---|---|---|
| N1 | VERIFIED-FIXED (library) | • The R2 attack (600 rewritten events, checkpoints deleted, defaults) now fails `Open` with `unanchored_tail` (`TestR2_F1_OpenAcceptsRewrittenLedgerWithoutCheckpoints`).<br>• A verified `ExpectHead` at the tip anchors the tail: case c gives `OK=true` with `AllowUnanchored=0`.<br>• `TestN1*` pass.<br>• **Residue:** `RequireTrustedHead` is not wired anywhere yet. `Close` does not sign events appended during its callback window (R3-9). |
| N2 | VERIFIED-FIXED | Executor calls are now `… apply:p2 apply:p2 verify:p2`, with **no** `rollback:p2`. The final state is `promoted, rollback=<nil>`. The stale run gets `lease lost`. |
| N3 | VERIFIED-FIXED, with a regression and a residue | • `TestR2_HeldWatchKeepsLease`: the watch stops at evaluation 3, and 0 of 0 Rollback attempts get `ErrLeased`.<br>• **Regression:** a hold now ends the watch, and the runner's own auto-hold on unknown gate data triggers one. That disables automatic rollback (R3-2).<br>• **Residue:** a watcher blocked *inside* `Metrics.Samples` still makes `Rollback` return `ErrLeased` after the 2-interval wait, until the lease TTL (5 min) expires (`TestR2_WatchBlocksEmergencyRollback`). A preempt that times out has side effects (R3-11). |
| N4 | VERIFIED-FIXED (for secrets) | • All R2 routine messages and full events pass unchanged.<br>• A hostile display name is redacted, not blocking, for disable, delete and reset.<br>• **Not covered by the redact-don't-block principle:** control, bidirectional and invisible characters still block (R3-3). Redaction can also swallow nearby evidence (R3-5) or push a value past a length limit (R3-7). |
| N5 | VERIFIED-FIXED | • Quoted, bracketed, base64 (`=`), parenthesized and `pwd =>` forms are redacted.<br>• `trustAuth*`, `initialAuth*`, `currentValue`/`priorValue`, `userPKCS12` and `temporaryAccessPass` are redacted.<br>• Heuristic misses remain (Info, R3-18). |
| N6 | VERIFIED-FIXED | All 6 variants are rejected: case, trailing space, GUID case, UPN case and SID case. |
| N7 | VERIFIED-FIXED | • Existing files with mode 0666, 0644, 0640, 0620 or 0604 are refused.<br>• Symlinked files and dangling symlinks are refused.<br>• Hard links and FIFOs are refused.<br>• A second store on the same checkpoints file gets `ErrLocked`.<br>• **Residue:** reads reopen the file by path (R3-19, Info). |
| N8 | VERIFIED-FIXED for the listed cases, but **REGRESSED** | • Every R2 case is redacted. The three remaining "LEAKED" lines in the R2 test are pattern-less strings that no redactor can catch.<br>• **The new percent-decoding pass leaks parts of secrets that were fully redacted before** (R3-1, High). |
| N9 | VERIFIED-FIXED | • `OU=Ｔｉｅｒ０` now gives `strict=true` and folds to `TIER0`.<br>• **Regression:** the strict functions now fail closed on very common names (R3-6).<br>• An escaped leading or trailing space and `OU=Tier0+OU=Tier0` still give `(false, nil)` (Info). |
| N10 | VERIFIED-FIXED | • `NewRunner` rejects `Interval > LeaseTTL/3`.<br>• The R2 test, which simulates a single tick longer than the TTL, still loses the lease. That is correct behavior. |
| N11 | VERIFIED-FIXED | A FIFO is refused at once, both in `ReadSecretFile` and in config `Load`. |
| N12 | VERIFIED-FIXED | • `TestDriftDefaultGovernsFromPermitRules` passes.<br>• Note: once an intent declares any `governs` entry, the defaults no longer apply (`effectiveGoverns`, `drift.go:119`). A narrow `governs` therefore silently loses coverage (Info). |
| N13 | VERIFIED-FIXED | Nesting depth 1. |
| N14 | VERIFIED-FIXED | Every one of the 18 `EventTypes()` maps to an event that validates. The new bridge has issues of its own (R3-12, R3-13). |
| N15 | VERIFIED-FIXED | • ZWSP, SHY, TAG, MVS, ISS, IAA, WJ, BOM and RLO are rejected.<br>• ZWJ is allowed and neutralized in CEF and LEEF.<br>• **Availability regression:** R3-3. |
| N16 | VERIFIED-FIXED | Case g: `key_id=attacker-key` in single-key mode → `event_unknown_key`. |
| N17 | VERIFIED-FIXED | • Release jobs use `go-cache: "false"`, run `go clean -cache -modcache` and assert empty caches.<br>• The tools directory is checked against the manifest before and after install, with a clean PATH.<br>• **Residue:** R3-14 and R3-21. |
| N18 | VERIFIED-FIXED | • `Validate` runs before `l.mu`.<br>• A Builder-legal 256 × 2 × 4 KB event takes 0.4–2.1 s to `Build`, outside the lock.<br>• **Residue:** a check-then-use race (R3-8). |
| Info: `OPTIONS *` | VERIFIED-FIXED | • The project's raw-socket test against the real server passes.<br>• The R2 harness still shows 200 only because it wraps the handler in a bare `httptest.Server` without `DisableGeneralOptionsHandler`. That is not product behavior. |
| Info: head as anchor | VERIFIED-FIXED | See N1, case c. |
| Info: hard link and world-writable parent | VERIFIED-FIXED | • A hard-linked secret is refused.<br>• A secret in a world-writable directory without the sticky bit is refused.<br>• A symlinked parent directory is still accepted (documented). |
| Info: `FD_CI_ENABLED` and fdlint | Not re-attacked | The script and fdlint tests pass. |
| Round-1 #3 residue | VERIFIED-FIXED | `nextPromotionStep` re-checks `Eligible` before every step, and `TestResumeRechecksPromotionEligibility` passes. |

---

## (b) New findings, most severe first

**There are two High findings: R3-1 and R3-2. There are no Critical findings.**

### R3-1. High (regression from the N8 fix): percent and `+` decoding in log redaction leaks most of a secret that was fully redacted before (CONFIRMED)

- **Where:** `internal/logging/redact.go:171-185` (`RedactString`'s decode loop) and `:251-256` (`lenientUnescape` turns `+` into a space).
- **Defect:**
  - `RedactString` first redacts the text as written (`out`).
  - It then decodes up to three layers. As soon as `redactPatterns` changes the *decoded* text, it returns that decoded redaction and throws away `out`.
  - Decoding can move a secret's delimiter:
    - `%40` becomes `@`, which ends the URL-credential match early.
    - `%20` and `+` become a space, which ends a bare `key=value` match early.
  - So the redaction covers only the first fragment, and the rest of the secret is logged in clear.
  - `+` is decoded everywhere, not just in query strings, so this hits any base64 secret that contains `+`. That is about half of 40-character base64 secrets.
- **Proof** (`TestR3d_PlusLeak` and `TestR3_PercentDecodePartialLeak`, through the production `logging.New` handler). Pattern-only redaction, the pre-fix behavior, removes the whole value in every row.

  | Input | Logged output |
  |---|---|
  | `client_secret=<secret containing + signs>` | `client_secret=[REDACTED]` followed by the rest of the secret in clear |
  | `password=Tr0ub4dor+3` | `password=[REDACTED] 3` |
  | `ldaps://svc-ldap:Winter%402026!xyz@dc01:636` | `ldaps://svc-ldap:[REDACTED]@2026!xyz@dc01:636` |
  | `postgres://app:p%40ssw0rd-Secret@db01/app` | `…:[REDACTED]@ssw0rd-Secret@db01/app` |
  | `pwd=Hunter2%20Secret%20Two` | `pwd=[REDACTED] Secret Two` |

  The decoded rewrite also changes ordinary log text: every `+` becomes a space and every `%XX` is decoded.
- **Fix:**
  - Never return the decoded text. Use the decoded form only to *detect*, then map each decoded match back to its byte span in the original, or redact the whole original token or field.
  - At minimum, when any decoded layer matches, return `out` with every token that overlaps a decoded match fully replaced.
  - Do not decode `+` outside `RedactQuery`.
  - Add regression tests for `%40`, `%20` and `+` inside secrets.

### R3-2. High (safety regression from the N3 fix): one failed metrics read turns off automatic rollback for the rest of the flight (CONFIRMED)

- **Where:**
  - `internal/flight/runner.go:737` (`watchOnce` ends with `OutcomeHeld` when `f.Held`).
  - `:745-750` (`DecisionHold` calls `autoHold`).
  - `:958ff` (`Resume` of a held Observe flight goes straight back to `OutcomeHeld`).
- **Defect:**
  - Unknown gate data, which includes any `Samples` error or stale metric, makes the runner auto-hold the flight.
  - Since the N3 fix, a held flight ends the watch at the next tick and nothing evaluates its gates again.
  - The canary change stays applied with no breach detection until a human releases the hold and starts a new watch.
  - The same applies to any operator Hold. A principal with only Hold permission can now switch off the automatic-rollback safety net. Before the fix, a held watch kept evaluating and rolled back on a breach.
- **Proof** (`TestR3_MetricsBlipDisablesAutoRollback`). Metrics fail once (HTTP 503) at call 2, then breach (`lockout=9.5`, limit 2.0) at every call after that.
  - Result: `watch out=held`, metrics calls=2, `stage=observe held=true heldBy=system:flight-runner`, `rollbacks=[]`.
  - `Resume` then returns `held` with **no further gate evaluation and no rollback**.
- **Fix:**
  - Separate "release the lease" from "stop evaluating". A held flight should keep being watched by a lease-free observer, or the watcher should keep running while held: still evaluating, still able to roll back on a breach, but releasing the lease between ticks so an operator `Rollback` can claim it.
  - Do not auto-hold on a single unknown reading. Hold after N consecutive unknowns, or keep watching while auto-held.
  - Emit an audit event and an alert when a watch ends with gates still active.

### R3-3. Medium (availability; can be triggered by a low-privilege user): audit `Build` still fails closed on invisible, bidirectional and control characters in identity fields, so admins cannot act on the object (CONFIRMED at audit layer)

- **Where:** `internal/audit/validate.go:613-633` (`validateGeneric`). N15 added `hasInvisibleRune`. `hasSpoofingRune` and `hasControlRune` are older. `Build` does not sanitize before `Validate` (`builder.go:264-270`).
- **Defect:** The round-2 principle "an audited action is never blocked by what its description contains" is applied to secrets only.

  | Character | `targets[0].name` | `targets[0].dn` | `actor.name` | `changes[0].before` |
  |---|---|---|---|---|
  | U+200B, U+00AD, U+FEFF (typical copy-paste from Word or the web) | BLOCKED | BLOCKED | BLOCKED | built |
  | U+200E LRM, U+200F RLM, U+061C ALM (routine in Hebrew and Arabic names and descriptions) | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
  | LF | BLOCKED | BLOCKED | BLOCKED | built |

  - **Who can trigger it:** any user who can name an object. Under AD's default `ms-DS-MachineAccountQuota` of 10, any domain user can create computer objects with a CN they choose, for example one containing U+200B. The platform then cannot delete or disable those objects, because their audit event cannot be built.
  - A user who can edit their own display name or description can do the same for user objects.
  - End-to-end mapping (object name → `Target.Name`/`DN`) is not built yet, so that part is PLAUSIBLE.
- **Fix:**
  - In `Build`, neutralize instead of rejecting: escape the character as `\u{200B}`, or replace it with U+FFFD, in every identity and free-text field and in change values. Record each change in `privacy.redactions` with a kind such as `unsafe-char`.
  - Keep the rejection in `Validate` for hand-built events.
  - Allow LRM and RLM in change values; the encoders already neutralize them.

### R3-4. Medium: the secret scanner's 64-match budget is spent on decoys, so a later secret is stored in clear and passes `Validate` (CONFIRMED)

- **Where:** `internal/audit/secretscan.go:75` (`maxMatches = 64`), `:190` (`assignmentSpans` iterates `kvKeyRe.FindAll…(s, 64)` and skips values that are already redacted or do not qualify, but they still use up the budget), `:291` (same for the phrase heuristic) and `:452` (the three-pass loop makes no progress once the first 64 keyword hits are used).
- **Defect:**
  - Only the first 64 *keyword* occurrences per string are examined. Values that do not qualify (`secret: no`) and values already replaced still count against the limit.
  - Redaction and `Validate`'s `ScanSecrets` share the limit. Both miss any secret after the 64th keyword, and the event is accepted.
- **Proof** (`TestR3c_KeywordBudgetLeak`): 64 × `"secret: no "` followed by `api_key=<live-style API key>`.
  - `RedactString` finds nothing. `ScanSecrets` returns `[]`. `Build` succeeds.
  - The stored change value keeps the key. The same happens when the text is the event `message`.
  - With `password=Hunter2xyz!` as the tail, a change value keeps it. In `message`, the phrase heuristic happens to catch it.
  - Related: a 2,040-byte string of 204 × `pw=abcdef` leaves 140 assignments unredacted, and `ScanSecrets` on the output returns `[]`.
  - Realistic trigger: configuration or script text in a change value, or a long justification, with many `password:` or `secret:` lines. The ledger is append-only and forwarded to the SIEM, so a leaked secret cannot be removed.
- **Fix:**
  - Count only *emitted* spans toward the limit, and scan past keyword hits that are rejected or already redacted (loop with an offset instead of `FindAll(…, 64)`).
  - If any limit is reached, fail safe: redact the whole string, kind `overflow`. Do not accept it silently.
  - Make `ScanSecrets` fail closed under the same condition.

### R3-5. Medium-Low: redaction lets attacker-chosen text erase legitimate audit content in the same string (CONFIRMED)

- **Where:** `secretscan.go:148-163` (`pemSpans` runs to the end of the string when there is no footer), `:211-243` (`valueSpan`: a quoted or bracketed value runs to the closing character up to 256 bytes away, and a bare value after `=` runs to the next space, so a DN's commas do not stop it), and `redact_event.go:95-97`, which applies these to DNs and names.
- **Defect:** An attacker who controls part of a string decides how much of the rest of that string disappears.

  | Input | Stored |
  |---|---|
  | target DN `CN=pwd=x,OU=Tier0,OU=Admins,DC=corp,DC=example` | `CN=pwd=[REDACTED:secret-assignment]` |
  | target DN `CN=Secret=ab,OU=Tier0,…` | same pattern |
  | target DN `CN=<PEM private-key header>,OU=Tier0,…` | `CN=[REDACTED:pem-private-key]` |
  | message `Disabled <PEM private-key header> in OU=Tier0 for ticket CHG-1234 by ada` | `Disabled [REDACTED:pem-private-key]` |
  | message `Disabled pwd="x for ticket CHG-1234 in OU=Tier0" by ada` | the whole quoted span is gone |
  | flight Reason `-----BEGIN PRIVATE KEY----- ok` (`flightaudit`) | the gate summary and the decision, which exist only in the message, are erased: `flight.gates.evaluated: flight FLT-1842, step c1: [REDACTED:pem-private-key]` |

  - A gate name chosen by the flight's creator has the same effect on every `gates.evaluated` record.
  - SIEM rules keyed on `OU=Tier0` in `targets[].dn` miss these events.
  - False positives on legitimate content: `Password max age changed to 42.00:00:00` and `Password expiry set to 2026-12-31T23:59:59Z` have the value redacted, and a group whose name is `ASIA` followed by 16 capitals and digits (the case in `review_round3_test.go`) is redacted as an AWS key ID.
- **Fix:**
  - In identity fields (DN, name, UPN, UID), apply only patterns whose matches are self-delimiting: JWT, AKIA-style IDs, GitHub and Slack tokens, PEM *with* a footer.
  - In DNs, end bare values at `,` `+` `;`, and in DN and name fields never let a match run past the RDN that contains it.
  - Bound PEM without a footer to the base64 run that follows the header.
  - Keep the original structured target in pseudonymized form, or record a fingerprint of the original value, so evidence is not lost.
  - Carry the gate decision in a structured field (for example `status_code` or `authorization.reasons`), not only in `message`.

### R3-6. Medium (latent availability): ldapx strict checks fail closed on very common names (CONFIRMED at library level; no production callers yet)

- **Where:** `internal/ldapx/dn.go:236-262` (`checkBoth`: "the whole DNs are checked, not only the compared suffix") and `canon.go:121-133` (`unsafeRanges` covers all of U+00A0–U+00BF, U+2000–U+20FF and U+3000–U+303F, plus every combining mark through `unicode.M`).
- **Defect:**
  - `IsDescendantOfStrict(child, OU=Tier0,…)` returns `ErrNonCanonical` ("treat as deny") when the child's **own CN**, which is never compared, contains:
    - `’` (O’Brien) or `–` (Sales – EMEA)
    - any Devanagari or Thai name (combining vowel signs)
    - an accented name in NFD form (common from macOS and some HR feeds)
    - `·` (Uyghur and Catalan names), `º`/`Nº`, or `ß` (Weiß, Straße)
  - Proof: `TestR3_StrictAvailability`. NFC Latin, Hangul and emoji pass.
  - A "never touch Tier0" deny check written as the docs prescribe would therefore deny every operation on these users.
  - Fold-loosening check: fullwidth `Ｈｅｌｐｄｅｓｋ` equals `Helpdesk` under strict, which matches AD's width-insensitive compare. Folding the Greek symbol variants (`ϑ` with `θ`) is a PLAUSIBLE mismatch with Windows NLS, but it needs a sibling object with a crafted name (Info).
- **Fix:**
  - For descendant checks, require canonical form only for the parent's RDNs and the child's suffix of the same length. The child's own leading RDNs do not take part in the comparison.
  - Narrow `unsafeRanges` to characters that have case, width or compatibility equivalents: drop typographic punctuation such as U+2010–U+2027.
  - Normalize NFD to NFC (a small table for Latin is enough), or treat combining marks as unsafe only in the compared suffix.

### R3-7. Low-Medium: redaction runs after truncation and lengthens values, so near-limit values fail `Build` (CONFIRMED)

- **Where:** `builder.go:357` (`Redactor.Apply` truncates change values) then `:264` (`redactEvent` replaces `pw=abc123` with `pw=[REDACTED:secret-assignment]`, which is 22 bytes longer). `Validate` then applies the 4 KiB change-value and 2 KiB string limits.
- **Proof** (`TestR3b_Survivors`):
  - A 4,091-byte `info` value with one `pwd=abc123` fails with "longer than 4 KiB and not truncated".
  - A 4,064-byte list of connection strings (`Server=db01;Uid=app;Pwd=abc123;`) fails the same way.
  - A 2,040-byte target name containing assignments fails with "string too long".
  - Plain values of the same size pass.
- **Fix:** Redact first, then truncate. Alternatively, let `redactEvent` re-truncate change values (setting `truncated` and the hash) and cap other strings, recording a `truncated` redaction.

### R3-8. Low: validation and sealing see different events, so a stored event may never have been validated (CONFIRMED)

- **Where:** `internal/audit/ledger.go:257` (`Validate(e)` without the lock) and `:321-323` (`sealRecord` marshals `e` later, under the lock). `Event` holds maps, slices and pointers that the caller still shares, such as `Changes[].After`.
- **Proof** (`TestR3_ValidateThenSealTOCTOU`):
  - A slow store holds the lock.
  - Event 2 passes `Validate`.
  - The caller then writes a PEM private key into its own `After` map.
  - Event 2 is stored with the key, and `Validate(stored)` fails.
- **Fix:** In `Append`, marshal and parse first (as `normalizeEvent` does), validate the *parsed copy*, and seal that copy.

### R3-9. Low: `Close` leaves events appended during its callback window unsigned, and `Checkpoint()` works after `Close` (CONFIRMED)

- **Where:** `ledger.go:513-532` (`Close` signs, unlocks to deliver callbacks, then sets `closed`) and `:454-462` (`checkpointUnderLock` never checks `closed`).
- **Proof** (`TestR3_CloseLeavesConcurrentAppendsUnsigned`):
  - Five Appends from another goroutine while `OnCheckpoint` runs all succeed.
  - After `Close`, the last checkpoint is at seq 3 and there are 8 events, so 5 are unsigned. Strict verification fails with `unanchored_tail`.
  - The documented OnCheckpoint pattern (an `audit.checkpoint` note) always leaves one unsigned note after `Close`.
  - `Checkpoint()` after `Close` returned nil and wrote a checkpoint.
- **Fix:**
  - Set a `closing` flag under the lock before the final checkpoint, so new Appends get `ErrClosed` except those made from the delivering goroutine.
  - After delivery, sign again if `seq > cpSeq`.
  - Check `closed` in `checkpointUnderLock`.

### R3-10. Low: the redaction-path validator rejects redactions that Build itself records, so the event fails closed (CONFIRMED)

- **Where:** `validate.go:518`, `:531-541`. `changeValuePathRe` allows only `changes[N]`, `.before` and `.after`. `redactionPathRe` allows no digits in field names, so it rejects `before_sha256` and `after_sha256`.
- **Defect:** A pattern hit in `changes[N].attribute` (or any other field under a change) produces a redaction at `changes[N].attribute`, and `Validate` refuses it.
- **Proof** (`TestR3_RedactionPathRejectedByOwnValidator`): attribute `x-secret=abcdefgh` → `privacy.redactions[0].path: must be a schema path`, and `Build` fails. The input is contrived; AD attribute names cannot hold it.
- **Fix:** Allow any schema path. Restrict only the paths *below* `before` and `after`.

### R3-11. Low: a preempt that times out leaves a request behind that stops the watch later, with no rollback and no event, and a new claim clears the request silently (CONFIRMED)

- **Where:** `runner.go:625-653`, `:734` and `:128` (`claim` clears `PreemptBy`).
- **Proof** (`TestR3_StalePreemptSilentlyStopsWatch`):
  - The operator's Rollback times out with `context deadline exceeded`.
  - The watcher then ends with `preempted`. The flight is in `observe`, `preemptBy="sam"`, `rollbacks=[]`, and the only event emitted is `flight.gates.evaluated`.
  - From then on nobody watches the flight.
  - Any later `claim`, such as a scheduler's `Resume`, clears the request without recording it.
- **Fix:**
  - Emit `flight.preempt.requested` and `flight.watch.stopped` events.
  - When the preempt wait fails, clear `PreemptBy` (only if it still holds this request).
  - Alternatively, have the lease holder perform the recorded rollback itself when it sees `PreemptBy`.

### R3-12. Low: reserved runner identity and actor misattribution in the audit bridge (CONFIRMED)

- **Where:** `flight/types.go:383` (`CreatedBy` is checked with `ValidActor` only, not against the reserved name) and `flightaudit.go:179-185`.
- **Proof** (`TestR3_CreatorMayBeRunnerActor` and `TestR3_FlightAudit`):
  - `Create` accepts `CreatedBy` values of `system:flight-runner` and `SYSTEM:Flight-Runner`, and `flightaudit` records the creation as actor `system/flight-runner`.
  - A human whose ID is `flight-runner` is recorded as `service/flight-runner`, the same UID the system runner uses.
- **Fix:**
  - Reject the reserved actor, in any case, for `CreatedBy`.
  - Give the system runner a UID a person cannot hold, for example `system:flight-runner`.
  - When `Actors` is nil, record humans with an explicit marker such as `unresolved:<id>`, not as `service`.

### R3-13. Low: an unvalidated flight IntentID makes every flight event fail to map, which blocks forward moves (CONFIRMED at the bridge)

- **Where:** `flight/types.go:389` (only `IntentVersion` is checked) and `flightaudit.go:233`. The value goes unfiltered into `authorization.intent_id`.
- **Proof:** `IntentID` containing U+200B, or 3,000 bytes long → `MAP ERROR` for every event type. `Create` stores the flight and then returns the sink error. Forward moves then fail closed.
- **Fix:** Validate `IntentID` with `idPattern` in `validateIdentity`.

### R3-14. Low: `check.sh` runs the tools-directory check after putting the tools directory first on PATH (CONFIRMED by simulation)

- **Where:** `scripts/check.sh:33-46`. PATH is exported at line 34, then `verify_tools_dir.sh` (`#!/usr/bin/env bash`, which calls `dirname`, `basename`, `readlink` and `find`) runs.
- **Proof:**
  - A planted `bin/bash` with `CI=true` printed `PLANTED bash RAN with args: scripts/verify_tools_dir.sh` and exited 0, so the check "passed". It then ran every stage.
  - Run with a clean PATH, the verifier reports both planted files.
  - Mitigated in CI by the clean-PATH check step in `action.yml`. This is defense in depth that defeats itself.
- **Fix:** Run the check before changing PATH, call it as `/bin/bash scripts/verify_tools_dir.sh`, and use absolute paths to coreutils inside it.

### R3-15. Low/Info: `privacy.redactions` entries are claims, not checked against the content (CONFIRMED)

- **Where:** `validate.go:531-546`, `redact_event.go:138` (`isRedactionMarker` checks only the prefix and suffix) and `secretscan.go:197`, `:83` (spans containing `REDACTED:` are skipped).
- **Proof** (`TestR3_ForgedRedactionClaims`):
  - A hand-built event claiming `targets[0].dn: jwt` and `actor.uid: pem-private-key` validates while both fields are intact.
  - A target named `[REDACTED:pem-private-key]` builds with no redaction entry.
  - `{"password":"[REDACTED:x] Winter2026!]"}` inside a change value is stored verbatim.
  - `password=REDACTED:x;Winter2026!Q` is stored verbatim.
  - Harm is limited to misleading SIEM analysts and to self-inflicted leaks.
- **Fix:**
  - In `Validate`, require each claim's path to contain `[REDACTED:<kind>]`, and require every marker to have a claim.
  - Escape literal `[REDACTED:` in input (for example `[REDACTED\:`).
  - Match markers exactly (`^\[REDACTED:[a-z-]+\]$`), not by prefix and suffix.

### R3-16. Info: an idle ledger never stops writing (CONFIRMED)

With the documented OnCheckpoint note pattern, each `Tick` signs the note left by the previous checkpoint, and the callback appends a new note. `TestR3_IdleLedgerNeverQuiesces`: after 2 idle hours there are 25 events and 24 checkpoints, about 288 pairs a day.

**Fix:** In `checkpointDue`, ignore a tail made only of checkpoint notes.

### R3-17. Info (pre-existing): AD CS template evidence is lost

- `credentialAttrRe` matches `key`, so changes to `pKIExtendedKeyUsage`, `pKIKeyUsage`, `msPKI-Private-Key-Flag` and `tokenGroups` are recorded with `redacted=true` and no values (`TestR3f_PKIChange`).
- EKU and private-key-flag edits are the main signals of ESC1, ESC2 and ESC4 template abuse.
- **Fix:** Add these attributes to `nonSecretCredentialAttrs`.

### R3-18. Info: gaps in the free-text heuristic

Each of these is kept verbatim (`TestR3d_N5Messages`):

- `password is: Winter2026!`
- `new pw for svc-x: Qz9!rT4#pL` (the logging package catches this form; audit does not)
- `secret Winter2026!`
- `the password, Winter2026!, was`
- non-English keywords (`Kennwort ist`, `Passwort:`, `mot de passe:`)
- `password is Winter 2026!` (a space inside the password)

### R3-19. Info (PLAUSIBLE): FileStore reads by path but writes through the locked handle

- `readLocked` reopens the path (`filestore.go:240`), while appends go to the handle opened at start.
- After a rename or rotation, `ReadEvents` and `lastCheckpoint` read a different file from the one being written.
- **Fix:** Read through the locked handle with `ReadAt`, or compare the device and inode with that handle.

### R3-20. Info (CONFIRMED, inherent): lease takeover has no fencing

- If runner B's clock is 6 minutes ahead, B took over while runner A's `Apply(c1)` was still running. `c1` was applied twice, and A then stopped with `lease lost` (`TestR3_SkewedClockTakeover`).
- An `Apply` that runs longer than the TTL does the same without any clock skew.
- **Fix:** Pass the lease token to the `Executor` as a fencing token, or bound `Apply` time below the TTL.

### R3-21. Info (found by reading): gaps in the tools-directory check

- In the bash `case`, `"$root"/venv-*/bin/*` matches `..` and `/`. A link to `$root/venv-lint/bin/../../../../tmp/x` therefore passes.
- The contents of the virtual environments are not checked.
- `bin/` names cannot shadow system tools, so the impact is limited to the integrity of the pinned tools.
- **Fix:** Resolve links with `realpath` and compare by prefix. Re-verify venv hashes on cache restore.

### R3-22. Info: logging redaction cost

- `RedactString` now runs the patterns up to 4 times and has no length cap.
- Measured cost: about 1–9 s/MB, depending on load and input. The existing `kvRe` pattern is the slow one.
- The access-log query is bounded by `max_header_bytes` (default 16 KB, a few ms). A configured maximum of 1 MB allows seconds of pre-auth CPU per request.
- **Fix:** Cap the input to `RedactString` (for example 64 KB, redacting the whole value beyond that).

---

## (c) Availability: routine operations that now fail closed

1. **Acting on a person or object whose name, CN or DN contains** U+00AD, U+200B, U+FEFF or U+2060 (copy-paste), LRM, RLM or ALM (RTL-language names), or a control character. `Build` fails, so disable, delete, reset and update fail for that object.
   - Example: `disable CN=דוד כהן‏,OU=Users,…` (the trailing RLM is typical) → `targets[0].dn: contains a bidirectional control …`.
   - **Who can trigger it:** any domain user, by creating a computer object with U+200B in its CN (R3-3).
2. **Updating an attribute whose current value contains LRM or RLM.** Example: a Hebrew or Arabic `description` copied from Outlook → `changes[0].before: contains a bidirectional control` (R3-3).
3. **Changing a long attribute value (about 4 KB, such as `info`, notes or a script) that contains a `pwd=`, `secret=` or `api_key=` token.** Redaction makes the value longer than 4 KiB and `Build` fails (R3-7).
4. **Recording a failed directory operation with raw AD error text** (PLAUSIBLE). AD diagnostic strings often end in `\n\x00`, so `status_detail` fails `hasControlRune`. `flightaudit` cleans its text; direct Builder callers do not. Example: `Outcome(StatusFailure, "ldap", err.Error())` → `status_detail: contains a control character`.
5. **Strict DN checks** on O’Brien, Weiß, Devanagari or Thai names, NFD accents, Uyghur `·`, or `Nº` → `ErrNonCanonical` → deny (R3-6, latent).
6. **A flight whose IntentID contains an invisible character or is longer than 2 KB.** Every audit mapping fails, so Approve, Start and Promote fail closed (R3-13).
7. **A single metrics scrape failure during a watch.** The flight is auto-held and the watch ends. An operator must release it and restart the watch, and meanwhile automatic rollback is off (R3-2).
8. **Ledger start in production.** With `RequireTrustedHead`, every start needs a current external head. A deployment that always passes `Seq 0` fails from the second start onward. This is by design, but integration must automate it. When signing fails (for example the HSM is down), `Append` fails closed after `CheckpointEvery` events (also by design).
9. **Secret files on Kubernetes** (PLAUSIBLE, inherited from round 1). Secret volumes are symlinks (`..data/…`) and are refused by `O_NOFOLLOW`. Check that the deployment documentation tells operators to copy secrets to regular files.

## (d) Checked and found sound

- **When redaction happens:** `redactEvent` runs only in `Build`, before `Validate`. `Ledger.Append` never rewrites an event, so the hash covers exactly what is stored. `privacy.redactions` is hashed: deleting it breaks verification with `FailHash`, which the project's test also shows. The CEF, LEEF and OCSF encoders only neutralize invisible characters for display and do not change the stored record.
- **What a redaction record can reveal:** kinds come from a fixed set. Paths are schema paths. Inside `before` and `after` a path stops at the value, so no member name is recorded. A secret used as a map key is replaced and deduplicated with `#n`.
- **Scanner and redaction agree:** both use the same `spans` and `gate` functions, so whatever redaction misses, `Validate` also misses (see R3-4). Every regex is RE2. `Build` cost on 2 KB hostile messages is 1–1.5 ms.
- **Leases:**
  - `beginRollback`, `undoStep` and `leaseCheckpoint` renew the lease and check for a terminal stage before every side effect (N2 attack).
  - `preempt` authorizes before writing `PreemptBy`; an unauthorized actor cannot stop a watch.
  - `claim` and `release` are compare-and-set operations guarded by the lease token.
  - A runner whose clock is behind cannot take a lease early.
- **Hold and Release** go through `Policy.Authorize`, which rejects the reserved runner actor for operators.
- **Approvals:** `CanonicalID` comparisons cover case, surrounding space, GUID braces and `urn:uuid:`. Its Unicode folding treats the Kelvin sign and long s as their ASCII letters, which errs toward rejecting self-approval.
- **ldapx folding:** folding happens after parsing, so a fullwidth `，`, `＝` or `＋` can never change the DN structure (`EscapeDNValue` escapes them in canonical form). Unknown or undecodable hex still fails strict checks.
- **`flightaudit` text:** `clean` removes every Cf, control, separator and private-use character and caps text at 300 runes. Reason, Err, gate names and title cannot make `Validate` fail. Only `IntentID` (R3-13) and the Actors resolver output, which integration supplies, are passed unfiltered.
- **Config:** `O_NONBLOCK` plus `Fstat` refuses FIFOs immediately. Hard links and world-writable parents without the sticky bit are refused. The owner check is done on the open handle.
- **FileStore:** opens with `O_NOFOLLOW|O_NONBLOCK`, checks mode, owner and link count on the handle, takes `flock` on both files, and refuses a file that does not end in a newline.
- **CI:** release jobs empty the Go caches and verify they are empty. The tools manifest is checked with a clean PATH before and after install.
- **Logging DoS:** no super-linear behavior was found in the new code. The extra cost is at most 4 times per call (R3-22).

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| R3-1 | Fixed | 82254b2 | `TestRound3PercentDecodingNeverWeakensRedaction`, `TestRound3DecodeDoesNotRewriteOrdinaryText`, `FuzzRedactionNeverLeaks` |
| R3-2 | Fixed | 307022d | `TestMetricsBlipThenBreachStillRollsBack`, `TestOperatorHoldThenBreachStillRollsBack`, `TestHeldWatchKeepsEvaluatingAndRollsBackOnBreach`, `TestHungMetricsSourceDoesNotBlockOperatorRollback` |
| R3-3 | Fixed | b9109d9 | `TestR3_3RawErrorTextBuilds`, `TestR3_3EscapesShape`, `TestR3_3JoinersStayLiteral`, `TestR3_3EscapedEventIsAppended` |
| R3-4 | Fixed | b9109d9, c44646f | `TestR3_4NoKeywordBudget`, `TestRedactStringLongRunsAndNestedMarkers` |
| R3-5 | Fixed (identity fields use only self-delimiting patterns) | b9109d9 | `TestR3_5RedactionStaysInsideTheSecret` |
| R3-6 | Fixed | 0fe8572 | `TestStrictChecksOnlyComparedComponents` |
| R3-7 | Fixed | b9109d9 | `TestR3_7TransformedValuesFit` |
| R3-8 | Fixed | b9109d9 | `TestR3_8AppendWorksOnACopy` |
| R3-9 | Fixed | b9109d9 | `TestR3_9CloseSignsEverything`, `TestR3_9CloseRacingAppenders` |
| R3-10 | Fixed | b9109d9 | `TestR3_10RedactionUnderAttributePath` |
| R3-11 | Fixed | 307022d | `TestTimedOutPreemptRequestIsCleared`, `TestNextClaimClearsStalePreemptRequest` |
| R3-12 | Fixed | 307022d | `TestReservedIdentityCannotCreateOrApprove`, `TestSystemAndHumanActorsNeverShareAUID` |
| R3-13 | Fixed | 307022d | `TestIntentIDValidation`, `TestMalformedIntentIDIsOmittedNotFatal`, `TestIntentIDRuleMatchesFlight` |
| R3-14 | Fixed | 39824de | `test_a_planted_bash_in_the_tools_directory_cannot_run_the_check` |
| R3-15 | Fixed | b9109d9 | `TestR3_15ClaimsAreChecked` |
| R3-16 | Fixed | b9109d9 | `TestR3_16IdleLedgerQuiesces` |
| R3-17 | Fixed | b9109d9 | `TestR3_17ADCSAttributes` |
| R3-18 | Deferred to Phase 1 (Info; heuristic free-text gaps) | — | — |
| R3-19 | Deferred to Phase 1 (Info) | — | — |
| R3-20 | Fixed (fencing token `Flight.LeaseEpoch`) | 307022d | `TestFencingTokenOfStaleRunIsLower` |
| R3-21 | Fixed (absolute targets, no `.`/`..`, resolved venv dir) | 39824de | `scripts/tests/test_check_sh.py` symlink cases |
| R3-22 | Fixed (64 KiB cap) | 82254b2 | `TestRound3RedactionCostIsBounded`, `TestRound3RedactionCostDoesNotGrowPastCap` |
