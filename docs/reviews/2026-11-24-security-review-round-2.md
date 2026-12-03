# Independent security review, round 2 (2026-11-24)

- Reviewer: a fresh independent agent, highest-capability model, high effort.
- Scope: fixes for round 1, committed state at `e62381e` on `claude/phase-0-foundation`.
- Disposition: **all findings accepted** (2026-11-24, main session). See the dispositions table at the end.

- **Scope:** `claude/phase-0-foundation` at `e62381e`, reviewed in a detached worktree at `/tmp/fd-review2`. That worktree has been removed. The main tree was not touched.
  - The branch moved to `4442c31` ("pairwise personal-data overlap check catches wildcard overlaps") while the review ran. That commit was **not** reviewed.
- **Fixes reviewed:** the commits `d132f0c..e62381e`.
- **Attack tests:** my round-2 tests are in `/tmp/fd-review2-attack/`. Each file is named `<package path>__<file>.go`. Drop a file into its package to re-run it. The round-1 tests were ported into a scratch copy, adapted, and re-run.
- **Labels:** CONFIRMED means a test demonstrated the problem. PLAUSIBLE means I found it by reading the code, or it depends on Active Directory behavior I could not test here.

## Baseline (worktree at `e62381e`)

| Command | Result |
|---|---|
| `go build ./...` | OK |
| `go vet ./...`, `GOOS=windows go vet ./...`, `GOOS=darwin go vet ./...` | OK |
| `go test -race -shuffle=on ./...` | All 13 packages ok. `internal/audit` took 326 s, `audit/cli` 21 s. |
| `python3 -m unittest discover -s scripts/tests` | 158 tests OK |

The race run used the clean tree. Copies of the round-1 attack tests sat in the tree for a few seconds at the start of that run.

- `internal/audit` passed, so its copies were not compiled in: three of them fail.
- In every other package the round-1 copies pass, so the result is the same either way.

---

## (a) Round-1 findings: verdicts

| # | Verdict | Evidence |
|---|---|---|
| 1 | **PARTIALLY-FIXED** | **`Verify` and the CLI are fixed.**<br>• Rewrite with checkpoints deleted, under strict options → `unanchored_tail`.<br>• `MinCheckpointSeq` boundary is right: with the newest checkpoint at 6, a minimum of 6 passes and 7 fails with `checkpoint_too_old`.<br>• `ExpectHead` mismatch → `trusted_head_mismatch`.<br>• Chain signed with an untrusted key → `event_unknown_key`, or `checkpoint_bad_signature` in single-key mode.<br>• The CLI refuses an input with no events and no checkpoints.<br>The round-1 attack test still "succeeds" only because the shared `verifyOpts` helper now sets `AllowUnanchored: 1<<20`.<br>**`Ledger.Open` is not fixed.** It accepts a fully rewritten ledger with its checkpoints deleted (new finding N1). |
| 2 | VERIFIED-FIXED | • The typed-nil and 18 MB `<` attacks: reopen succeeds.<br>• `sealRecord` marshals once, parses, hashes the parsed copy and checks the size.<br>• `FileStore` writes with `marshalRecord` and checks the size.<br>• `decodeStrict` compares canonical forms, so differences in HTML escaping (MemoryStore uses `json.Marshal`) are harmless.<br>• Every list has a count limit (`validateCounts`). |
| 3 | VERIFIED-FIXED (one gap) | • `Resume` by `mallory` → "only ops-lead may promote".<br>• `Resume` as `system:flight-runner` → reserved.<br>• `runPromotion` authorizes every time.<br>• **Gap:** `Eligible(now)` is still not re-checked when an interrupted promotion is resumed (round-1 suggestion), so promotion continues on gates nobody has evaluated since. Low. |
| 4 | **PARTIALLY-FIXED** | • All 10 round-1 attribute cases are redacted, and all 6 free-text cases are blocked.<br>• Leading-zero OIDs are treated as secret.<br>• Still stored in cleartext: `trustAuthIncoming`, `trustAuthOutgoing`, `initialAuthIncoming`/`Outgoing`, LSA secret `currentValue`/`priorValue`, `userPKCS12`, Entra `temporaryAccessPass`.<br>• Free text still passes when the password is quoted, bracketed or contains `=` (new finding N5). |
| 5 | **PARTIALLY-FIXED** | Exact `u-admin` is rejected. These all pass: `U-ADMIN`, `u-admin` (trailing space), GUID upper vs lower case, `Ada@Corp.Example` vs `ada@corp.example`, `s-1-5-…` vs `S-1-5-…` (`validate.go:395`). See N6. |
| 6 | **PARTIALLY-FIXED** | • The concurrent Promote/Resume/Start attacks apply each step once.<br>• Lease expiry and takeover work.<br>• But a stale runner that loses its lease can still run rollback side effects on a flight the new holder has already promoted (N2).<br>• A running Watch holds the lease through a Hold, which blocks an operator's emergency Rollback (N3).<br>• `Interval` ≥ `LeaseTTL` makes Watch always fail (N10). |
| 7 | VERIFIED-FIXED (one new defect) | • No deadlock: the callback runs after unlock.<br>• With `CheckpointEvery: 1`, the documented "emit `audit.checkpoint` from `OnCheckpoint`" pattern recurses without bound: 201 nested calls before my test's safety stop (N13). |
| 8 | **PARTIALLY-FIXED** | • The forbid rule now produces drift for the tier-0 helpdesk grant.<br>• The round-1 "Domain Users reset on OU=Admins" grant still yields **no drift** unless the intent opts in with `governs`, which is optional (`intent/validate.go:124`). The original test now reports 1 drift where 2 are expected (N12). |
| 9 | **PARTIALLY-FIXED** | All 17 round-1 cases are redacted. Still leaking (N8):<br>• Map **keys**: a JWT used as a key; a struct key rendered with `fmt.Sprint`, which bypasses the "structs are never logged" policy; a `fmt.Stringer` key.<br>• Keys `pw`, `creds`, `pin`, `auth`, top-level, nested and in groups.<br>• `password "X"`, `pw X`, `password for svc: X`, and a URL-encoded `password%3DX` in the message. |
| 10 | VERIFIED-FIXED for the cases tested (PLAUSIBLE gap) | • Handled correctly: `\30` and `\54` escapes, `#0c…` UTF8String (canonical), `2.5.4.11`, `organizationalUnitName`, multi-valued RDN order.<br>• Rejected by the parser (fail closed): `2.5.4.011`, `OID.2.5.4.11`, spaces around `,` and `=`, and `;` separators.<br>• `Strict` returns an error for OCTET STRING hex and odd BMP strings.<br>• **Gap:** fullwidth `OU=Ｔｉｅｒ０` returns `(false, nil)`, not an error. AD's default compare flags include NORM_IGNOREWIDTH (N9). |
| 11 | **PARTIALLY-FIXED** | • One shared `internal/correlation` validator is used by both the server and audit.<br>• Server actions were added to the catalog.<br>• Flight event names (`flight.created`, `flight.approved`, `flight.released`, `flight.resumed`, `flight.denied`, `flight.step.*`) still do not match the catalog, there is no adapter, and the catalog still has no approve, release, deny or resume action (N14). |
| 12 | VERIFIED-FIXED | 20,000 paths validated in 38 µs. The count is capped and there is no n² error list. |
| 13 | VERIFIED-FIXED | Object, port, `break_glass` and `targets` paths are rejected at build. The derived set now covers `actor.*`, `src_endpoint.*`, approvals, message, `status_detail` and justification. |
| 14 | VERIFIED-FIXED | • The case-variant duplicate is rejected.<br>• `min_verſion` (long s, which `encoding/json` folds to `s`) is rejected because keys must match their exact spelling. |
| 15 | **PARTIALLY-FIXED** | **Fixed:** config, secret and TLS key opens now use `O_NOFOLLOW` plus `Fstat` and check mode and owner. `/proc/self/fd/N` → refused as a symlink.<br>**Not fixed:**<br>• **Audit FileStore is unchanged** (`filestore.go:61-64`). It accepts an existing 0666 events file and a symlinked checkpoints file, and a second `FileStore` can open the same checkpoints file. All CONFIRMED (N7).<br>• Open of a FIFO blocks forever in `ReadSecretFile` and in config `Load` (N11).<br>• A symlinked parent directory and a world-writable parent directory are accepted. The owner check limits the impact (Info). |
| 16 | VERIFIED-FIXED | `check_ci_runs.py` looks only at the latest completed `ci.yml` run on main for the exact SHA, for push, schedule and dispatch events. It waits on newer in-progress runs, requires the aggregate job to have concluded `success` (so a skipped aggregate fails), and fails closed on more than 100 jobs or API errors. |
| 17 | **PARTIALLY-FIXED** | Only bidi controls, LRM/RLM/ALM and U+2028/2029 are rejected (`validate.go:607`). These are accepted and copied verbatim into CEF: U+200B, U+200D, U+2060, U+FEFF, U+00AD, U+180E, U+206A, U+FFF9 and tag characters U+E0041. The round-1 fix said to use the intent package's full Cf rule (N15). |
| 18 | PARTIALLY-FIXED (Low) | • Fixed with a key-list `--pubkey`.<br>• With a PEM `--pubkey`, which is the normal case, the CLI sets `SingleKey` (`cli/verify.go:78,171`), which trusts **every** `key_id`. An event with `key_id: "attacker-key"` verifies (N16). |
| 19 | VERIFIED-FIXED (heuristic residue) | **`/version`, Host allow-list, tool-cache re-verify, disabled-CI aggregate:** fixed. Raw-socket tests of the Host allow-list: absolute-form URI, two Host headers, IPv6 zone, `..`, upper case, CONNECT to a disallowed host and an HTTP/1.0 request without Host are all refused or handled correctly.<br>**fdlint misses:**<br>• `strings.NewReplacer`<br>• `text/template`<br>• `fmt.Sprintf(string([]byte("(&…%s)")))`<br>• a slice literal passed to `strings.Join`<br>• a generic `"(%s=%s)"` format<br>• `time.After`, `time.Tick`, `time.NewTimer`<br>These are heuristic limits, so Info.<br>**Cache residue:** see N17. |
| 20 | Not re-checked in depth | The retention-profile and minimal-profile tests exist and pass. |
| Actor case (flight) | VERIFIED-FIXED | `MChen` approving `mchen`'s flight → "creator cannot approve". |

---

## (b) New findings, most severe first

### N1. High: `Ledger.Open` accepts a rewritten ledger with its checkpoints deleted, then signs over the forgery (CONFIRMED)

- **Where:** `internal/audit/ledger.go:105` (`MaxUnanchored = 4 * CheckpointEvery`, which is 1024 by default) and `ledger.go:141` (`AllowUnanchored: cfg.MaxUnanchored`). `Close` (`:354`) never checkpoints.
- **Defect:** The round-1 attack still works on the service path. Anyone who can write the ledger files can:
  1. edit events;
  2. clear `checkpoint_id`, then recompute every hash, which needs no key;
  3. delete the checkpoints file.

  `Open` with defaults accepts this whenever the ledger holds at most 1024 events. The service then keeps appending, and its **own new checkpoints sign the forged chain**. That launders it for every later verifier.
- **Proof** (`TestR2_F1_OpenAcceptsRewrittenLedgerWithoutCheckpoints`):
  - A 600-event ledger with 2 genuine checkpoints was rewritten and its checkpoints deleted. `Open` returned `err=nil`.
  - 300 more appends produced 2 new signed checkpoints.
  - Offline `Verify` with `AllowUnanchored: 256` (less than one cadence of normal unsigned tail) printed `OK=true`.
- **Fix:**
  - Allow at most `CheckpointEvery` unanchored events at `Open`, not 4×.
  - Fail when there are zero checkpoints and `seq > CheckpointEvery`.
  - Persist a "checkpoint overdue" marker, so a legitimately long unsigned tail can be told apart from a forged one.
  - Checkpoint on `Close` and on a timer, so the unsigned window is not open-ended.
  - Require `TrustedHead` outside dev mode (for example from the SIEM's newest `audit.checkpoint`).
  - At minimum, emit an `audit.ledger.opened` event with the unanchored count before signing anything.

### N2. High: a runner that lost its lease still rolls back steps on a flight another run promoted (CONFIRMED)

- **Where:** `internal/flight/runner.go:353-358` (`failStep` → `beginRollback`), `:430` (`beginRollback`'s `mutate` does not call `touchLease`), and `:470` (`Executor.Rollback` runs before the first lease-checked `mutate`).
- **Defect:** Neither `beginRollback` nor `finishRollback` checks the lease before acting. Neither checks for a terminal stage before writing `f.Rollback`.
  - Sequence: Run A's `Apply(p2)` hangs past the lease TTL. Run B takes over with `Resume` and promotes the flight. A's `Apply` then fails.
  - A then writes `Rollback` onto the Promoted flight and calls `Executor.Rollback(p2)`, which reverts a production change.
  - Only after that does A's next `mutate` fail with `ErrLeaseLost`.
- **Proof** (`TestR2_StaleRunnerRollsBackPromotedFlight`):
  - Executor calls: `… apply:p2 apply:p2 verify:p2 rollback:p2`.
  - Final state: `stage=promoted`, with `rollback={Actor:system:flight-runner … Done:[]}`.
  - The record says Promoted while p2 is undone in the directory.
- **Fix:**
  - Call `touchLease` in `beginRollback`'s `mutate`, and refuse when `f.Stage.Terminal()`.
  - In `finishRollback`, renew the lease **before** each `Executor.Rollback`, not after.
  - Do the same before each `Executor.Apply` in `runStep`, which already renews before applying.
  - Treat `ErrLeaseLost` as "stop, no side effects".

### N3. High: a running Watch blocks an emergency rollback for the whole watch window, even after a Hold (CONFIRMED)

- **Where:** `runner.go:612-720`. `watchOnce` and `watchVerdict` look at `Held` only once the window is complete, and `evaluateGates` renews the lease on every tick. `Rollback` uses `withLease`.
- **Defect:**
  - Before leases, an operator could roll back at any time. Now, while `Watch` runs (for windows of hours or days), every operator `Rollback` returns `ErrLeased`.
  - The documented remedy ("place a Hold; the run stops at the next step boundary") does not stop `Watch`: it keeps evaluating, and holding the lease, until the window ends.
- **Proof** (`TestR2_HeldWatchKeepsLease`): Hold placed at gate evaluation 3. Watch kept evaluating until evaluation 91. **46 of 46** operator `Rollback` calls got `ErrLeased`.
- **Fix:**
  - Have `watchOnce` return `OutcomeHeld` as soon as `f.Held`.
  - Let an operator `Rollback` preempt: record `f.Rollback` through a revision-checked mutate without the lease, as `Hold` does. The lease holder sees `rollbackPending` on its next tick and finishes the rollback (it already routes there).

### N4. High: false positives in the free-text secret scanner fail closed on routine data, and a user can trigger them (CONFIRMED)

- **Where:** `internal/audit/secretscan.go:80` (`passwordWordR` includes `pass` and `pw`), `:119-160` (`hasPasswordPhrase`, `isPasswordCandidate`), and `validate.go:594`. The scan covers **every** string: DNs, target names, change values of ordinary attributes, policy IDs and messages.
- **Defect:** The word "password", "pass" or "pw", followed within 5 tokens by any token of 8 or more characters with 3 character classes and entropy of at least 2.8, is rejected. Ordinary host names, account names, group names and DN tails match.
- **Rejected by `Build` or `Validate`:**
  - **Messages:**
    - "Password reset for svc_backup01 completed"
    - "Password expired for j.smith2"
    - "LAPS password read for WS-0142-HR"
    - "LAPS password rotated on DC01-PROD"
    - "MFA check pass; device DEV-0042-LT compliant"
    - "All policy checks pass for Srv-App01"
    - "Password set to expire for Marcus.Lee2"
    - "Renewed AWS help desk cert thumbprint <40 hex>" (matches `aws-secret-access-key`, because `desk` contains `sk`)
  - **Targets:**
    - group `CN=Password-Reset-Operators,OU=Groups,…`
    - user `CN=Marcus Lee,OU=Password-Exempt,OU=Users,…` (every event on any object under that OU fails)
  - **Changes:**
    - `member` add of that group DN
    - a `description` of "Password reset kiosk for WS-0142-HR"
- **Not affected:** `keyUsage`, `pwdLastSet`, `lockoutTime`, `accountExpires`, `servicePrincipalName`, `msDS-KeyVersionNumber`, and "Help desk reset the password for Marcus Lee" pass.
- **Attacker-steerable:** a user who controls their own display name sets it to `pw: Tr0ub4dor&3 (ask me)`. Then `user.disable`, `user.delete` and `user.password.reset` events about them fail `Build`. Under fail-closed audit, admins **cannot disable that account through the platform** (`TestR2_UserControlledNameBlocksAdminAction`). The end-to-end mapping of display name to `Target.Name` is not built yet, so that part is PLAUSIBLE. The audit-layer rejection is CONFIRMED.
- **Fix:**
  - Apply `password-phrase` only to free-text fields (`message`, `status_detail`, `justification`, `user_agent`), never to DN, name, UID or policy-ID fields, or to change values of non-credential attributes.
  - Excuse host-like and account-like tokens: `^[A-Za-z0-9._-]+$` with no symbol other than `.`, `_` or `-`.
  - Require a link word ("is", "to", ":") before accepting a candidate.
  - Treat a scanner hit on a non-free-text field as **redact-and-flag**, not reject, so the action is never blocked by audit content.
  - Bound the `aws-secret-access-key` pattern with `\baws\b`.

### N5. Medium: the free-text scanner misses quoted, bracketed and `=`-containing passwords; credential attributes are missing from the secret set (CONFIRMED)

- **Where:** `secretscan.go:122` (the window is cut at `"` `{` `}` `[` `]` `|`), `:136` (a token containing `=` ends the window), and `catalog_data.go:494`.
- **Stored verbatim:**
  - `temporary password "Winter2026!" issued`
  - `temporary password [Winter2026!] issued`
  - `temp password: <base64 of a sample password>` (base64 padding contains `=`)
- **Attributes stored in cleartext** (not credential-like and not in the default set):
  - `trustAuthIncoming`, `trustAuthOutgoing`, `initialAuthIncoming`, `initialAuthOutgoing` (inter-forest trust passwords)
  - LSA secret objects' `currentValue` and `priorValue`
  - `userPKCS12` (private keys)
  - Entra `temporaryAccessPass`
- Also: `nonSecretCredentialAttrs` lists `msds-managedpasswordpreviousid`, which is also in the secret set. It is harmless because the secret set wins, but contradictory.
- **Fix:**
  - Add those attributes to `DefaultSecretAttributes`.
  - When the token after the keyword starts with a quote or bracket, take the quoted or bracketed content as the candidate.
  - Apply the `=` window-terminator rule only when the token matches `^\w+=`.

### N6. Medium: the self-approval check compares identifiers as exact strings (CONFIRMED)

- **Where:** `internal/audit/validate.go:395-397, 393, 412`.
- **Defect:** GUIDs, SIDs and UPNs are case-insensitive, and nothing normalizes them in audit.
  - These pass as "not self": `3f2504e0-…` vs `3F2504E0-…`, `S-1-5-21-…` vs `s-1-5-21-…`, `ada@corp.example` vs `Ada@Corp.Example`.
  - Whitespace variants also pass: `u-admin` vs `u-admin`.
  - The duplicate-approver check has the same flaw.
- **Fix:**
  - Validate UID syntax (no surrounding whitespace).
  - Compare with a canonical form: lower-case GUIDs, SIDs and UPNs, matching the flight package's `ValidActor`/ActorIDRules.
  - Apply the same comparison to data subjects and to the duplicate check.

### N7. Medium: audit FileStore hardening from round-1 finding 15 was not done (CONFIRMED)

- **Where:** `internal/audit/filestore.go:61-64` (`openAppend`), `:36-58`.
- **Proof** (`TestR2_F15_FileStore`):
  - A pre-existing 0666 events file is accepted and stays `-rw-rw-rw-`.
  - A checkpoints path that is a symlink to another file is followed.
  - A second `OpenFileStore` with a different events path and the **same** checkpoints file succeeds. Two ledgers then interleave checkpoints, so neither verifies.
- **Fix:** Apply `config.openChecked`-style handling:
  - `O_NOFOLLOW` plus `Fstat`;
  - refuse group or world write and a foreign owner on existing files;
  - take `flock` on the checkpoints file as well.

### N8. Medium-Low: logging redaction leaks through map keys and common short key names (CONFIRMED)

- **Where:** `internal/logging/redact.go:289` (`key := fmt.Sprint(it.Key().Interface())`, emitted unredacted), `:40` and `:62-77` (`IsSensitiveKey`).
- **Proof** (`TestR2_LoggingVariants`). Each of these printed the secret:
  - `slog.Any("m", map[string]time.Time{<JWT>: …})`
  - `map[cred]bool{{"svc","Hunter2…"}: true}`, which renders the struct `{svc Hunter2…}` as the key and defeats the "structs are never logged" policy
  - a `fmt.Stringer` key
  - `slog.String("pw", …)`, `"creds"`, `"pin"`, `"auth"`, including inside nested maps and `slog.Group`
  - messages `password "X"`, `pw X`, `password for svc-ldap: X`, `password%3DX`
- **Fix:**
  - Pass string map keys through `RedactString`.
  - Render non-string keys as `[unlogged key type]`; never `fmt.Sprint` a struct or call `Stringer` on it.
  - Add `pw`, `creds`, `pin` and `auth` as whole-key matches.
  - Extend `phraseRe` to quoted values and to `pw`.

### N9. Medium (PLAUSIBLE, AD side): `IsDescendantOfStrict` does not fail closed on fullwidth or compatibility characters

- **Where:** `internal/ldapx/dn.go:248` and `foldString` at `:272`.
- **Defect:**
  - Test result: `CN=x,OU=Ｔｉｅｒ０,DC=corp,DC=example` → `strict=false err=nil`, canonical `ou=ＴＩＥＲ０`.
  - AD compares DN strings with the DS default locale flags (NORM_IGNORECASE | NORM_IGNOREKANATYPE | NORM_IGNOREWIDTH). It would very likely resolve that DN to the `OU=Tier0` object, so a "never touch Tier0" deny check is bypassed with no error.
  - An escaped trailing space (`OU=Tier0\`) is a similar untested assumption.
- **Fix:**
  - In the strict functions, return `ErrNonCanonical` for any non-ASCII value, or apply NFKC plus width folding before the comparison.
  - Prefer resolving to objectGUID for deny decisions.

### N10. Medium-Low: a `RunnerConfig.Interval` at or above `LeaseTTL` makes every Watch fail (CONFIRMED)

- **Where:** `runner.go:161` (`NewRunner` does not cross-check the two values) and `touchLease`.
- **Proof** (`TestR2_IntervalLongerThanLease`): a 6-minute tick against the 5-minute default TTL → `Watch err=flight: lease lost` on the second evaluation. Every Watch and every Resume of that flight fails.
- **Fix:** Reject `Interval >= LeaseTTL/2` in `NewRunner`, or derive the TTL from the interval.

### N11. Low: secret, TLS key and config opens hang on a FIFO (CONFIRMED)

- **Where:** `internal/config/perms.go:39`.
- **Defect:** The open is `os.OpenFile(path, O_RDONLY|O_NOFOLLOW)`, and it blocks before the regular-file check. Both `ReadSecretFile` and `Load` blocked for more than 2 s in the test.
  - At startup, this means a hang.
  - In `CertReloader.load`, the impact depends on the locking (not traced).
  - It requires write access to the key or config directory.
- **Fix:** Open with `O_NONBLOCK`, check `IsRegular` on the handle, then clear `O_NONBLOCK` (or simply read; regular files ignore it).

### N12. Low-Medium: drift detection needs an opt-in `governs` to see out-of-intent principals (CONFIRMED)

- **Where:** `internal/intent/drift.go` (`governed`).
- **Defect:** The round-1 "Domain Users reset tier-0 Person" grant produces no drift for an intent that says "helpdesk may reset Person" but has no `governs` block, because `governs` is optional.
- **Fix:** Treat every action a permit rule names, on that rule's resource type, as implicitly governed. Alternatively, require `governs` at validation, or warn when it is absent.

### N13. Low: `OnCheckpoint` recursion when `CheckpointEvery` is 1 (CONFIRMED)

- **Where:** `ledger.go:209-217` (`deliver`).
- **Defect:** Each `audit.checkpoint` event that the callback appends triggers another checkpoint, so the callback runs again, nested on the same stack. It is unbounded and ends in a stack overflow or a runaway ledger. The test reached a nesting depth of 201 before its safety stop.
- **Fix:** Do not count `audit.checkpoint` events toward the cadence, or suppress re-entrant delivery with a per-goroutine flag.

### N14. Low: flight event names still have no audit mapping (round-1 finding 11 residue; CONFIRMED by reading)

- **Where:** `internal/flight/events.go:17-34` and `audit/catalog_data.go:51-55`.
- **Defect:** None of the 18 flight event types is a catalog action, and nothing maps them. When the integration lands, every flight event will either fail `Validate` (which blocks flights) or be dropped.
- **Fix:** Add the catalog actions (approve, release, deny, resume, step outcomes) or write an explicit adapter with tests.

### N15. Low: invisible format characters still pass audit validation and reach CEF and LEEF (CONFIRMED)

- **Where:** `validate.go:607`.
- **Defect:** U+200B, U+200D, U+2060, U+FEFF, U+00AD, U+180E, U+206A, U+FFF9 and U+E0041 are accepted in `actor.name` and `message`, and are emitted verbatim. That allows visually identical spoofing such as `ad​min` in a SIEM.
- **Fix:** Use the intent package's rule (`unicode.Is(unicode.Cf, r)` plus U+2028/2029), as round 1 recommended.

### N16. Low: single-key CLI mode makes the `key_id` checks meaningless (CONFIRMED)

- **Where:** `internal/audit/cli/verify.go:78,171` and `verify.go` `key()`.
- **Defect:** With a PEM `--pubkey`, any event or checkpoint `key_id` is accepted. `TestR2_F1_Variants` g: `key_id=attacker-key` → OK.
- **Fix:** In single-key mode, require all `key_id`s to be equal to one another, or require `--key-id`.

### N17. Low: CI caches feed the release build without integrity checks (PLAUSIBLE)

- **Where:** `.github/actions/setup/action.yml:36-58` and `release.yml:118`.
- **Defect:**
  - The release `build` job restores `GOCACHE`, which holds compiled stdlib and package objects that Go trusts. The restore uses a prefix `restore-keys` drawn from earlier main runs. "Build twice, compare" uses the same cache, so it cannot detect poisoning.
  - The tools cache restores the whole `~/.local/share/faithful-directory`, and `FD_TOOLS_BIN` is placed **first** on `PATH`. `fd_cached_ok` verifies only the named tool, so a stray `go`, `git`, `curl` or `sha256sum` file in the cached `bin/` would shadow system binaries in later steps.
  - Exploiting either needs earlier code execution in a main-branch run.
- **Fix:**
  - Use `cache: false` and no Go cache in `release.yml`.
  - On restore, delete any file in `FD_TOOLS_BIN` that is not a pinned tool.
  - Append `FD_TOOLS_BIN` to `PATH` instead of prepending it.

### N18. Low: the secret scanner's cost runs under the ledger mutex (CONFIRMED)

- **Where:** `ledger.go:261` (`Validate` runs inside `appendEvent` while `l.mu` is held) and `secretscan.go:119-127`.
- **Defect:** `strings.Fields` runs over the entire rest of the string for each of up to 64 keyword matches.
  - One raw 3 MB change value starting with 64 `pw`: `ScanSecrets` 6.8 s.
  - A Builder-legal event (256 changes × 2 × 4 KB): `Build` 2.1 s, plus 1.6 s of `Validate` under the lock. All audit appends, and therefore all audited actions, stall meanwhile.
  - The cost is linear, about 1 MB/s.
- **Fix:**
  - Cap `rest` to about 256 bytes before tokenizing.
  - Run `Validate` before taking `l.mu`; only sealing needs the lock.
  - Cap the total scanned bytes per event.

### Info

- **`OPTIONS *` bypasses the middleware chain.** It returns 200 from net/http's global handler, with no Host check, no access log, no security headers and no rate limit. Set `DisableGeneralOptionsHandler: true` (`server.go:254`).
- **`ExpectHead` does not count as an anchor.** A verified head at the tip still leaves a tail of `unanchored_tail` (`verify.go:422-428`). The failure message tells the operator to supply "an expected head", but that is not enough. Operators will therefore pass a large `--allow-unanchored` routinely. Set `base = max(base, ExpectHead.Seq)`.
- **`FD_CI_ENABLED` comparisons differ in case sensitivity.** GitHub expression `==` ignores case, but `check_needs.py` compares exactly. `FD_CI_ENABLED=TRUE` runs all jobs and then fails the aggregate with "CI disabled". This fails closed and is only confusing.
- **Remaining file checks:**
  - A hard link (nlink 2), a symlinked parent directory and a world-writable parent directory are all accepted for secret files. The owner check limits this to files owned by root or the service user.
  - On Windows no ownership or ACL check is done (documented).
  - On NetBSD, `O_NOFOLLOW` returns `EFTYPE`. That still fails closed, but with a generic message.
- **`check.sh` reports a partly skipped stage as SKIP.** That is conservative, and it is correct that CI mode turns every skip into a failure.

---

## (c) Checked and found sound

- **Verifier policy:**
  - Strict by default.
  - The `MinCheckpointSeq` comparison is inclusive.
  - `ExpectHead` missing or mismatched fails closed, including when it falls before the anchor.
  - An untrusted checkpoint key fails under both key modes.
  - The CLI refuses an input with no events and no checkpoints.
  - The record-size limit is consistent between `sealRecord`, `FileStore` and `scanJSONL` (newline included).
- **`sealRecord`:** marshals once, round-trips through `ParseEvent`, hashes the parsed copy and refuses token-shaped personal data. Typed nils nested inside maps round-trip.
- **Leases:**
  - The claim is a compare-and-set through the revision check.
  - Release is token-guarded.
  - Concurrent Start, Promote and Resume apply each step once (16 goroutines under `-race`).
  - A takeover after expiry works, and the stale run stops with `ErrLeaseLost` at its next checked mutate. N2 and N3 are the exceptions.
- **Promotion authorization:** `runPromotion` always calls `Engine.Authorize`, and `Resume` rejects the reserved actor.
- **Correlation:** a single validator. Non-00 traceparents are reduced to their 55-character canonical form and checked against version, all-zero IDs and visible ASCII.
- **Host allow-list** (raw-socket tests): absolute-form takes the URI host, which a DNS-rebinding page cannot set. Two Host headers → 400. IPv6 zone, `..` suffix, unknown CONNECT target and HTTP/1.0 without Host → 421. Upper case is normalized. Health probes are exempt by exact path only (`//healthz` is not exempt).
- **Config:** handle-based checks with no TOCTOU, `/proc/self/fd` refused, owner check, and exact-case keys (which also defeats the long-s and Kelvin-sign folding).
- **ldapx:** OID and long-name aliases, BER DirectoryString hex, escape forms and multi-valued RDN ordering are all canonical, and unknown OIDs and undecodable hex fail strict.
- **Logging DoS:** the embedded-JSON and Basic-auth paths are linear, about 1 s/MB at worst. The `json.Valid` and Unmarshal path respects depth 16 and 1000 items.
- **Scanner regexes:** all RE2, so there is no backtracking. The measured worst cases are linear, apart from the `Fields` amplification in N18.
- **Release preflight `check_ci_runs.py`:** a latest red re-run blocks, a newer in-progress run waits, PR and merge-queue runs are ignored, and a skipped aggregate fails.
- **Installer cache re-verify:** the kept asset's SHA-256 is checked against the pin, and the installed binary is compared byte for byte with the asset's content.

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| N1 | Accepted, fixed: at most one checkpoint interval of unsigned events at `Open`; `Close` and a timer sign the tail; `RequireTrustedHead` for production; a verified expected head counts as an anchor | `cf47f30` | `TestN1OpenAllowsOnlyOneCadenceUnsigned`, `TestN1CloseSignsTheTail`, `TestN1CheckpointTimer`, `TestN1RequireTrustedHead`, `TestN1VerifiedHeadAnchorsTheTail` |
| N2 | Accepted, fixed: lease and terminal-stage checks before every rollback step | `12e19fc` | `TestStaleRunnerCannotRollBackPromotedFlight`, `TestStaleRunnerStopsMidRollbackBeforeEachUndo` |
| N3 | Accepted, fixed: Hold stops a watch; an authorized rollback can preempt it | `12e19fc` | `TestHoldThenRollbackSucceedsWhileWatching`, `TestRollbackPreemptsWatchWithoutHold`, `TestPreemptRequiresAuthorizationAndBoundsTheWait` |
| N4 | Accepted, fixed by design change: secrets are redacted in place and recorded in `privacy.redactions`, never blocking; phrase heuristics only on free-text fields | `cf47f30` | `TestN4RoutineTextIsNeverBlockedOrChanged`, `TestN4UserControlledNameIsRedactedNotBlocking`, `FuzzRedactString` |
| N5 | Accepted, fixed | `cf47f30` | `TestN5MoreSecretAttributes` |
| N6 | Accepted, fixed: canonical IDs | `cf47f30` | `TestN6ApprovalsCompareCanonicalIDs` |
| N7 | Accepted, fixed for the ledger file store; the offline readers used by `fdirctl` still open operator-supplied export files by path, which is accepted because they only read exports and verification does not trust them | `cf47f30` | `TestN7FileStoreRefusesUnsafeFiles`, `TestN7OneStorePerFileSet` |
| N8 | Accepted, fixed | `20b3ca8` | `TestRound2RedactionN8`, `TestWholeWordKeysDoNotOverRedact` |
| N9 | Accepted, fixed: fullwidth forms folded; other compatibility characters make strict checks fail closed | `44a78e0` | `TestFullwidthAndCompatibilityForms`, `FuzzDNEquivalence` |
| N10 | Accepted, fixed | `12e19fc` | `TestIntervalMustFitInsideLease`, `TestEveryTickRenewsTheLease` |
| N11 | Accepted, fixed | `20b3ca8` | `TestRound2FIFONeverBlocks` |
| N12 | Accepted, fixed: intents govern their permit rules' scope by default | `12e19fc` | `TestDriftDefaultGovernsFromPermitRules` |
| N13 | Accepted, fixed | `cf47f30` | `TestN13OnCheckpointDoesNotRecurse`, `TestN13DeliveryIsSerializedAndSurvivesPanic` |
| N14 | Accepted, fixed: new `internal/flightaudit` and eight flight catalog actions | `cf47f30`, `36178c9` | `TestEveryFlightEventTypeMapsToAValidAuditEvent`, `TestFlightActionsInCatalog` |
| N15 | Accepted, fixed; zero-width joiners stay allowed in names (needed by several scripts) and are neutralized in SIEM output | `cf47f30`, `36178c9` | `TestN15InvisibleCharactersRejected`, `TestJoinersAllowedInTextButNeutralizedInSIEMOutput` |
| N16 | Accepted, fixed: `--key-id` and consistent key IDs | `cf47f30` | `TestN16SingleKeyNeedsConsistentKeyIDs`, `TestVerifyKeyID` |
| N17 | Accepted, fixed | `b8d2d94` | tools-manifest tests in `scripts/tests/` |
| N18 | Accepted, fixed: scanning happens before the ledger lock | `cf47f30` | `TestN18ScanCostIsOutsideTheLock` |
| Info items | Accepted, fixed (`OPTIONS *`, hard-linked secrets, single server clock, exact `FD_CI_ENABLED` message, fdlint additions, verified head as anchor) | `20b3ca8`, `b8d2d94`, `cf47f30` | `TestRound2OptionsStarGoesThroughMiddleware`, `TestRound2HardLinkedSecretRejected`, `bypass_test.go` |
| Round-1 #3 residual | Accepted, fixed | `12e19fc` | `TestResumeRechecksPromotionEligibility` |
