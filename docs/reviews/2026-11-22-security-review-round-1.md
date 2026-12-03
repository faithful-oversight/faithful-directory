# Independent security review, round 1 (2026-11-22)

- Reviewer: an independent agent that wrote none of the code, highest-capability model, high effort.
- Scope: committed state at `d132f0c` on `claude/phase-0-foundation`.
- Disposition: **all findings accepted** (2026-11-22, main session). Fixes and their proving tests are listed in the table at the end once complete.

- Branch `claude/phase-0-foundation`, committed HEAD `d132f0c`. I reviewed only committed code, in a detached worktree. The worktree has since been removed, and the main working tree and its uncommitted changes were not touched.
- Baseline: `go build ./...` OK, `go vet ./...` OK, `go test -race -shuffle=on ./...` all 12 packages pass (audit takes about 136 s).
- I wrote throwaway attack tests for each finding. Copies are in `/tmp/fd-attack/tests/` and can be dropped into the matching package to re-run them. **CONFIRMED** means I demonstrated the problem. **PLAUSIBLE** means I found it by reading the code and did not demonstrate it.

## Findings, most severe first

### 1. High: a ledger with every hash recomputed and every checkpoint deleted verifies OK (CONFIRMED)

- **Where:** `internal/audit/cli/verify.go:108,281`; `internal/audit/verify.go` (`Finish`); `internal/audit/ledger.go:87` (default `CheckpointEvery=0`, which means no checkpoints and no `MaxUnanchored` limit).
- **Defect:** The chain hash uses no key. An event that declares no personal data, or holds only token-shaped values, needs no key to hash. `fdirctl audit verify` and `Ledger.Open` accept zero checkpoints, and any number of unanchored events, as success. `--pubkey` is required but is never used when the checkpoints file is empty.
- **Proof:**
  - I edited event 5 (message and status), set `personal_data=[]` and `checkpoint_id=""`, recomputed all 10 hashes, and supplied an empty checkpoints file. `fdirctl` printed `OK: the ledger verified`, exit 0, with only a "note" about 10 unsigned events.
  - Truncation: I dropped seq 4 to 10 and the checkpoints after seq 3. Result `OK=true`.
- **Context:** `audit-ledger.md` section 9 lists tail rewrite and truncation as limits. It does not cover deleting every checkpoint, and the tool offers no way to use the external anchor that section 9 recommends.
- **Fix:**
  - Fail by default when there are zero checkpoints, or when `UnanchoredEvents` exceeds a threshold, unless the operator passes `--allow-unanchored`.
  - Add `--expect-head SEQ:HASH` and `--min-checkpoint-seq N` to the CLI, and a `TrustedHead` option to `Open`, so the SIEM's copy of the latest `audit.checkpoint` event can be checked against the ledger.
  - Make `CheckpointEvery` non-zero by default.

### 2. High: `Append` stores events that can never be read back, which permanently bricks the fail-closed ledger (CONFIRMED)

- **Where:** `ledger.go:182-193` hashes the in-memory `Event`, then `filestore.go:147` marshals it a second time. `jsonl.go:16` sets the 4 MiB read limit. `redact.go` `limit()` keeps typed nils.
- **(a) Typed nil:** `Change("description", OpReplace, (*string)(nil), "new")` is accepted. It is stored as `"before":null`, which parses back to `nil` and is then omitted. `decodeStrict`'s round-trip check rejects the record, so `Open` fails with `corrupt record: record is not in the form this package writes`. Any later restart refuses the ledger, and nothing short of hand-editing the file recovers it.
- **(b) Oversize record:** 255 targets with 2000-byte `"<"` strings pass validation, because `maxStringBytes` counts raw bytes. `json.Marshal` HTML-escapes `<` to six bytes, so the record became 18,380,916 bytes. Reopening failed with `line 1 is longer than 4194304 bytes`.
- **More oversize routes:** `actor.roles`, `reasons`, `policy_ids`, `approvals`, `classification`, `data_subjects`, `personal_data` and `compliance` have no count limit.
- **(c) Race (PLAUSIBLE):** a caller that mutates a shared map or slice in `Before`/`After` between `computeHash` and `AppendEvent` stores bytes that differ from what was hashed.
- **Fix:**
  - In `Append`, marshal once (with `SetEscapeHTML(false)`).
  - Reject anything over `maxRecordBytes`.
  - Run `ParseEvent(raw)`, compute the hash from the parsed event, and write exactly those bytes.
  - Normalize typed nils in the `Redactor`.
  - Put count limits on every slice.

### 3. High: `Runner.Resume` finishes a promotion without asking the Policy and accepts the reserved runner actor (CONFIRMED)

- **Where:** `internal/flight/runner.go:688` → `runPromotion` (`:616`) → `transitionPreauthorized` (`machine.go:262`, `allowRunner=true`).
- **Defect:** The doc comment says Resume authorizes the actor again. The Promoting branch never calls `Engine.Authorize`.
- **Proof:**
  - The Policy allows only `ops-lead` to promote. `ops-lead` starts a promotion, and it is interrupted after `Promoting=true` is saved.
  - `Resume(..., "mallory", ...)` applies the remaining steps and moves the flight to Promoted. History records `mallory` as the promoter.
  - `Resume(..., "system:flight-runner", ...)` also succeeds and records the reserved actor, which `ErrReservedActor` is meant to prevent.
- **Fix:** In the Promoting branch, call `checkActorReason(..., false)` and `Engine.Authorize(ctx, f, StagePromoted, actor, reason)` before `runPromotion`. Also require `Eligible(now)` again before each promote step.

### 4. High: secrets reach the serialized event and the CEF/OCSF output (CONFIRMED)

- **Where:** `catalog_data.go:462` (default secret set), `catalog.go:241` (exact lower-case match), `secretscan.go:208` (heuristic checks string values only).
- **Accepted and stored in cleartext:**
  - `password = "winter2026"` (only 2 character classes, so the heuristic passes it; the Okta and Entra attribute names are not in the secret set).
  - `credentials.password.value`.
  - `unicodePwd;binary` with an array value.
  - `1.2.840.113556.1.4.90` (the OID form of `unicodePwd`).
  - `msDS-ManagedPassword` (gMSA; `TargetGMSA` exists, yet this attribute is not secret).
  - `supplementalCredentials`.
  - An NTLM hash in `description`.
- **Free text:** a password in `message`, `status_detail`, `justification`, `user_agent` or `actor.name` passes, including `Basic <b64>`. The regexes need `=` or a JSON key. `message` and `reason` are copied into CEF.
- **Fix:**
  - Normalize attribute names: strip `;options`, map OIDs to names, trim spaces.
  - Add `msDS-ManagedPassword`, `msDS-ManagedPasswordId/Previous`, `supplementalCredentials`, `dBCSPwd`, `ntPwdHistory`, `lmPwdHistory`, `msLAPS-EncryptedPasswordHistory`, `msLAPS-EncryptedDSRMPassword*`, `msTPM-OwnerInformation`, `msFVE-KeyPackage`, `password`, `passwordProfile` and `credentials.*`.
  - Treat any `CredentialLikeAttribute` as secret (redact it) instead of applying the heuristic.
  - Apply the scanner to non-string values.
  - Add `Basic` auth, `pass:`/`password is`, and NTLM `LM:NT` patterns.

### 5. Medium: the audit record accepts self-approval with `self_approval=false` (CONFIRMED)

- **Where:** `validate.go:383-400`.
- **Defect:** It checks only approver ≠ data subject. An approval whose `actor_uid` equals `actor.uid` passes for an action with `ApprovalsOnAllow`. `self_approval` is caller-asserted, never derived. For SOX/SOC 2 separation-of-duties evidence this is the important check.
- **Fix:** Fail when `approval.actor_uid == actor.uid`, or `== actor.on_behalf_of.uid`, while the decision is allow. Derive `self_approval`.

### 6. Medium: two concurrent Promote (or Resume and Promote) calls apply the same step twice (CONFIRMED)

- **Where:** `runner.go:585-650`.
- **Defect:** The revision check protects the record, not the side effect. Both runners pass the `Promoting==false` check and both call `Executor.Apply("p1")`. The test recorded `[apply:p1 apply:p1]`.
- **Fix:** Take a lease or owner token in the store (compare-and-set `Promoting` from false to true, failing if it is already set; same for canary), or serialize per flight ID.

### 7. Medium: following the documented `OnCheckpoint` usage deadlocks the ledger (CONFIRMED)

- **Where:** `ledger.go:40,252`.
- **Defect:** The callback runs under `l.mu` and its doc says callers use it to emit an `audit.checkpoint` event. Calling `l.Append` from it hangs forever. My test timed out after 3 s.
- **Fix:** Call it after unlocking (queue it), or document and enforce async-only use.

### 8. Medium: intent drift detection misses forbidden and out-of-intent grants (CONFIRMED)

- **Where:** `internal/intent/drift.go:107`.
- **Defect:** Forbid rules are skipped entirely, and grants whose role or action is not named by a permit rule are never in scope.
- **Proof:** The intent says `permit helpdesk reset Person; forbid when resource.tier == 0`. A grant giving HD-Ops reset on a tier-0 DA produced 0 drifts. "Domain Users" with reset on OU=Admins also produced 0 drifts.
- **Fix:** Report a drift when any matching forbid rule could hold (unknown counts as holding). For actions the intent governs, treat grants from roles absent from the intent as drift.

### 9. Medium: logging redaction bypasses (CONFIRMED)

- **Where:** `internal/logging/redact.go:27,67`.
- **Leaked in my tests:**
  - JSON inside a string value: `{"password":"x"}`.
  - `Basic dXNlcjp...`.
  - `dbpassword=x` and `PGPASSWORD=x` (`\b` blocks the match).
  - `pass=x`.
  - Attribute keys `recovery_key`, `signing_key`, `tap`, `otp`, `session_id`.
  - Struct fields renamed by a JSON tag (`json:"p"`).
  - `[]byte` fields (emitted as base64).
  - Error strings and message text.
  - `slog.Group("db", slog.String("pass", ...))`.
  - A nested map key `Pass`.
- **Fix:** Add the tokens `pass`, `key` (suffix), `otp`, `tap`, `session`, `recovery`. Drop the `\b` requirement, match quoted JSON keys and `Basic`, and redact `[]byte` everywhere.

### 10. Medium: DN canonicalization disagrees with AD, so scope checks can be bypassed (ldapx side CONFIRMED, AD acceptance PLAUSIBLE)

- **Where:** `internal/ldapx/dn.go:59,190`.
- **Defect:** `IsDescendantOf(child, "OU=Tier0,DC=corp,DC=example")` is false for:
  - `CN=x,2.5.4.11=Tier0,...` (OID attribute type);
  - `CN=x,OU=#04055469657230,...` (BER hex value);
  - `...,0.9.2342.19200300.100.1.25=corp,...`.
  AD resolves these to the same object, so a deny-list check like "never touch objects under Tier0" built on these helpers can be evaded.
- **Fix:** Map known OIDs to their canonical short names, decode BER OCTET/UTF8 `#hex` values to strings for comparison (or reject `#hex` in caller-supplied DNs), and compare against the server-returned DN, ideally by objectGUID.

### 11. Medium: server and audit disagree on correlation and traceparent formats, so an attacker header can force audit rejection (PLAUSIBLE; integration still pending)

- **Where:** `server/middleware.go:68` accepts `FD-<1-12 digits>` (for example `FD-1`); `audit/validate.go:28` requires `FD-` plus at least 4 characters. `middleware.go:111` accepts traceparent versions other than 00 with arbitrary trailing data; `validate.go:29` accepts version 00 only.
- **Failure:** A client sends `X-Correlation-ID: FD-1`. The audit event fails `Validate`, and with fail-closed Append the action is refused (DoS) or the audit event is dropped. The server's own generator emits values with fewer than 4 digits about 1e-9 of the time.
- **Related drift:**
  - The server's actions (`server.config.load`, `server.start`, `server.stop`, `server.panic`, `server.tls.reload`, `request.rejected`; `server/audit.go:15`) are not in the 97-action catalog.
  - Flight event names (`flight.created`, `flight.approved`, `flight.released`, `flight.resumed`, `flight.step.*`; `flight/events.go:17`) do not match the catalog (`flight.create`, `flight.stage`, `flight.promote`, `flight.rollback`, `flight.hold`). The catalog has no action for approval, release or denial.
- **Fix:** Use one shared validator. Normalize or drop non-00 traceparents at the edge. Add the missing catalog actions.

### 12. Medium-Low: hostile `personal_data` arrays exhaust CPU and memory in `fdirctl`, `Open` and `Append` (CONFIRMED)

- **Where:** `pseudonym.go:73`.
- **Defect:** The pairwise overlap check is O(n²) and appends one error per pair. 4,000 identical `"message"` paths gave 7,998,000 errors in 2.8 s. A 4 MiB line holds about 400k paths (about 8e10 errors), so placing it as event seq 1 in an export makes the offline verifier run out of memory instead of reporting FAILED. 20,000 distinct paths take 1.5 s of CPU.
- **Fix:** Cap the number of paths (for example 64), stop at the first overlap, and sort-and-compare instead of the n² scan.

### 13. Medium-Low: valid `personal_data` paths can make pseudonymization impossible; derived paths miss common personal data (CONFIRMED)

- **Where:** `pseudonym.go:95` checks only the root.
- **Defect:** Paths to typed non-string fields (`src_endpoint.port`, `authorization.break_glass`) or whole objects are accepted at `Append`. `Pseudonymize` then fails (`cannot unmarshal string into ... int/bool`), which breaks pseudonymized exports and data-subject request handling for those events.
- **Coverage gap:** `builder.go:341` never derives `actor.uid/sid/domain`, `src_endpoint.hostname/user_agent/device_id`, `actor.on_behalf_of.*`, `authorization.approvals.*.name`, `justification` or `status_detail`.
- **Fix:** Accept only paths that resolve to string leaves of known string fields (or any value under `changes.*.before/after`), and extend the derived set.

### 14. Low: config keys differing only in case smuggle settings (CONFIRMED)

- **Where:** `config/scan.go:73`.
- **Defect:** The duplicate check is case-sensitive, but `encoding/json` matches field names case-insensitively, last one wins.
- **Proof:** `{"rate_limit":{"enabled":true,"ENABLED":false},"tls":{"min_version":"1.3","Min_Version":"1.2"}}` loaded with rate limiting off and TLS 1.2. A reviewer reading the file sees `enabled: true`.
- **Fix:** Use a case-folded duplicate set, or require exact-case keys by re-marshal comparison as audit does.

### 15. Low: file-permission check-then-open gaps and FileStore hardening (PLAUSIBLE)

- **Where:** `config/load.go:23`, `config/perms.go:20` (`CheckSecretFilePerms` and `ReadSecretFile`), `server/tls.go:111`, `audit/filestore.go:61`.
- **Defect:**
  - The config, secret and TLS key code calls `Stat` and then opens by path, follows symlinks, and does not check the parent directory or owner.
  - The FileStore does not check the mode of ledger files that already exist (a world-writable one is accepted), follows symlinks, and locks only the events file. A second ledger with a different events path can share and interleave the same checkpoints file.
- **Fix:** Open with `O_NOFOLLOW`, call `f.Stat()` on the opened descriptor, check owner and directory, and lock both files.

### 16. Low: release preflight accepts any successful "All checks passed" run on the commit (PLAUSIBLE)

- **Where:** `.github/workflows/release.yml:82`.
- **Defect:** `index("success")` passes if any matching check run succeeded, even when the latest push run failed (for example, a PR run and a push run on the same SHA).
- **Fix:** Select the run for `event=push` on main, or require that all matching runs succeeded.

### 17. Low: audit validation allows bidi and line-separator characters; CEF passes them through (CONFIRMED)

- **Where:** `audit/validate.go:571` (checks `unicode.IsControl`, which covers category Cc only); `encode_cef.go:37`.
- **Defect:** U+202E and U+2028 are accepted in `message` and similar fields and copied verbatim into CEF, which allows log spoofing in SIEM viewers. `internal/intent` already rejects category Cf, U+2028 and U+2029, so the audit package is inconsistent with it.
- **Fix:** Apply the intent package's `text()` rule.

### 18. Low/Info: the per-event `integrity.key_id` is never checked (CONFIRMED)

- **Where:** `audit/verify.go:267`.
- **Defect:** A forged chain with `key_id: "attacker-key"` verifies.
- **Fix:** Require that it names a key in `PublicKeys`, and that it equals the next checkpoint's `key_id`.

### 19. Info

- `/version` (`server/server.go:161`) is unauthenticated and returns the commit, build date and Go version.
- `fdlint` LDAP-filter rule (`tools/fdlint/rules.go:231`) is syntactic. A `const` format string, `strings.Builder`, `strings.Join` or `+=` bypasses it, and `time.Since` / `time.Until` bypass the clock rule.
- Restored tool caches skip checksum verification (`scripts/install_lib.sh:74`); the marker file alone counts as proof.
- A skipped aggregate counts as a passing required check. `pipeline.md` documents this.

### 20. Docs-vs-code drift (audit-events.md revision 2)

- **Matches:** all 97 catalog actions, including the gap additions, appear in both spec and code; required fields; the `privacy_request` object; `legal_hold` and `hold_id`.
- **Mismatches:**
  - Section 5: retention profiles (`max`, `pci`, `hipaa`, `nydfs`, `cjis`, `gdpr-minimal`), the 93-day online default, 13 months, 7 years and "24 months for privacy requests" are not implemented. Code only labels `retention_class` as `standard`, `privileged` or `privacy_request`.
  - Section 6: the encoders do not enforce the rule of a minimal profile with pseudonymization on. Minimal CEF/OCSF still emits `src_endpoint.ip` (`encode_ocsf.go:131`), which the builder itself classes as personal data.
  - Section 1, principle 2 ("never record secrets"): violated, see finding 4.
  - Section 3.4 (`self_approval` must be false): not derived, see finding 5.
  - Section 3.5: derived personal-data coverage is incomplete, see finding 13.

## Checked and found sound

- **Canonical JSON:**
  - UTF-16 key ordering, ES6 number formatting, rejection above 2^53 (integers judged by their digits), duplicate-key rejection, depth limit, trailing data.
  - `decodeStrict` re-marshal equality closes case-variant keys, omitted fields and redundant empty fields. Invalid UTF-8 and lone surrogates become U+FFFD, which only changes stored bytes, never meaning.
- **Verification:**
  - Field edits, deletion, reordering, duplicate sequence numbers, `prev_hash` breaks and replay are all detected when an anchor or checkpoint covers them.
  - Checkpoint forgery, substitution, reordering and deletion are detected. Key confusion fails because the signature covers `key_id` and the domain tag `fd.audit.checkpoint.v1\n`. Base64 is checked strictly.
  - Changing `privacy.personal_data` changes the hash. Forging a token or flipping `privacy.pseudonymized` is detected. A full-form event without the key fails closed (`pseudonym_key_required`). `Append` refuses token-shaped plaintext.
  - Domain separation between the fingerprint, pseudonym and checkpoint HMAC/signature inputs.
  - FileStore: single write plus `fsync`, directory `fsync` on create, mode 0600 on create, fail-closed `broken` state, refusal of a partial tail, `RepairTruncatedTail` only removes an unterminated tail.
- **ldapx:**
  - Value escaping (`* ( ) \ NUL`, controls, non-printables, invalid UTF-8), strict decoding of escapes, and agreement between parser and renderer.
  - Attribute and matching-rule validation, length and depth limits in both Build and Parse, `(&)`/`(|)` only through explicit constructors, `InChain` re-escaping the parsed DN.
  - GUID mixed-endian conversion, and SID binary and string forms, including authorities of 2^32 or more.
- **Server:**
  - TLS settings (ECDHE+AEAD for 1.2, X25519MLKEM768), HSTS on TLS only, CSP and other headers.
  - Request IDs are never taken from the client. Rejection audits are throttled.
  - Panics are not exposed to clients. `/readyz` hides details and is cached. Body and header limits.
  - The rate limiter has bounded memory with LRU and TTL, groups IPv6 by /64, and handles a backwards clock.
  - Dev mode requires a loopback address. Inline secrets are refused in config and environment variables.
- **Flight and intent:**
  - Approval is required before canary or one-step promote, and creator ≠ approver (exact string match: see the case note below). Held flights cannot move forward. Revision-checked saves.
  - Cedar compilation cannot be injected: `quote()` escapes everything, IDs and types are regex-checked, reserved words are blocked, attributes are restricted to `principal|resource|context.ident`, comments are sanitized.
  - Case note: actor IDs are compared as exact strings, so `MChen` can approve `mchen`'s flight (CONFIRMED). This matters only if actor IDs are not normalized immutable IDs.
- **Pipeline:**
  - Every job in all four workflows is gated by `FD_CI_ENABLED`, including the reusable CI called from release.
  - Every action is pinned to a 40-hex SHA. Workflow-level `permissions: {}`. `persist-credentials: false`.
  - No `${{ }}` inside `run:` scripts: the PR title is fetched by API and passed through a file and environment variables. No `pull_request_target`.
  - `check_needs.py` fails on a missing job or an unexpected skip.
  - The installer checksum logic needs both the pinned digest and the published digest to match; neither mismatch can pass.

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| 1 | Accepted, fixed (fail by default on unanchored tails; trusted head; default checkpoint cadence) | `17569cf` | `TestReview1RewrittenChainWithoutCheckpointsFails`, `TestReview1TruncationToCheckpoint`, `TestVerifyNoCheckpointsFails` |
| 2 | Accepted, fixed (hash exactly the written bytes; size and count limits) | `17569cf` | `TestReview2WrittenBytesAreHashedBytes`, `TestReview2OversizeRefusedBeforeWriting`, `TestReview2TypedNilDoesNotBrickLedger` |
| 4 | Accepted, fixed (normalized attribute names; credential-like values redacted; free-text scanning) | `17569cf` | `TestReview4SecretsAreNotRecorded` (34 cases) |
| 5 | Accepted, fixed | `17569cf` | `TestReview5SelfApproval` |
| 7 | Accepted, fixed | `17569cf` | `TestReview7OnCheckpointMayAppend` |
| 12 | Accepted, fixed | `17569cf` | `TestReview12PersonalPathsAreBounded`, `FuzzValidatePersonalPaths` |
| 13 | Accepted, fixed | `17569cf` | `TestReview13PseudonymizeEveryAction` |
| 17 | Accepted, fixed (also CEF and LEEF output) | `17569cf` | `TestReview17SpoofingCharactersRejected` |
| 18 | Accepted, fixed; an event's key need not equal the next checkpoint's key, so honest key rotation still verifies | `17569cf` | `TestReview18EventKeyIDIsChecked` |
| Docs drift: retention profiles, minimal profile | Accepted, fixed | `17569cf` | `TestRetentionProfiles`, `TestMinimalProfileDropsOrPseudonymizesPersonalData` |
| 3 | Accepted, fixed | `e42064c` | `TestResumeCannotFinishPromotionWithoutAuthorization`, `TestPromoteAndRollbackRejectReservedActor` |
| 6 | Accepted, fixed (leases) | `e42064c` | `TestConcurrentPromoteAppliesEachStepOnce`, `TestManyConcurrentPromotesRace`, `TestLeaseExpiryTakeoverAndLoss` |
| 8 | Accepted, fixed (forbid rules and governed scopes) | `e42064c` | `TestDriftForbidAndGoverned`, `TestDriftRuleSemantics` |
| Actor ID case (from "checked and found sound") | Accepted, fixed | `e42064c` | `TestActorIDRules` |
| 9 | Accepted, fixed | `a283db9` | `TestReviewRedactionBypasses` (40 cases), `FuzzRedactionNeverLeaks` |
| 10 | Accepted, fixed; OCTET STRING hex fails closed instead of being decoded | `4fa1baf` | `canon_test.go` regression cases, `FuzzDNEquivalence` |
| 11 | Accepted, fixed with the shared `internal/correlation` package | `dd73284`, `a283db9` | `TestTraceparentForwardedInCanonicalFormOnly`, `FuzzTraceparentHeader` |
| 14 | Accepted, fixed | `a283db9` | `TestReviewCaseSmuggling` |
| 15 | Accepted, fixed (`O_NOFOLLOW` plus `Fstat`; symlinked secrets refused) | `a283db9` | `TestReviewSymlinksAndOwnership`, `TestReviewOwnerCheck`, `TestReviewCertReloaderRefusesSymlinkedKey` |
| 16 | Accepted, fixed | `3bffe46` | `scripts/tests/test_release.py` class `CiRuns` |
| 19 (`/version`, Host allow-list) | Accepted, fixed | `a283db9` | `TestReviewVersionMinimalOutsideDevMode`, `TestReviewHostAllowList` |
| 19 (fdlint bypasses, tool cache, disabled-CI aggregate) | Accepted, fixed | `3bffe46` | `tools/fdlint/bypass_test.go`, `scripts/tests/test_install.py`, `test_check_needs.py`, `test_workflow_policy.py` |
