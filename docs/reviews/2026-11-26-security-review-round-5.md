# Independent security review, round 5 (2026-11-26)

- Reviewer: a fresh independent agent, highest-capability model.
- Branch `claude/phase-0-foundation` at HEAD `3be2e78`. Reviewed with `git diff ab6530d..HEAD`.
- **Scope:** under the convergence rule, only the three components that still had findings above Low in round 4. Flight converged in round 4 and is out of scope.
  - **audit:** `internal/audit`, `internal/audit/cli` and `cmd/fdirctl`. The round-4 fixes are in `3f7c996` and `3be2e78`. Checked R4-2, R4-3, R4-5, R4-7, R4-10 and the new rule that cuts over-limit free text. `internal/audit/cli` and `cmd/fdirctl` have not changed since round 4.
  - **logging and config:** `internal/logging` and `internal/config`. The round-4 fixes are in `fa82413`. Checked R4-4 (the fail-closed oversize marker), R4-6, R4-7 and R4-9.
  - **ldapx:** `internal/ldapx`. The round-4 fix is in `e470eac`. Checked R4-1 (`ErrAmbiguousComparison`).
- **Method:**
  - Every round-4 attack in `/tmp/fd-review4-attack/` was re-run.
  - New attacks were written and run in scratch copies: `/tmp/fd-r5run` for attacks and `/tmp/fd-r5clean` for the baseline.
  - The repository's source was not modified, and no git write command was used.
- **Attack tests:** `/tmp/fd-review5-attack/`. Each file is named `<package path>__<file>.go`; drop it into its package to re-run it. Each test asserts the outcome it reports.
- **Labels:** CONFIRMED means a test showed the problem. PLAUSIBLE means I found it by reading the code, or it depends on Active Directory behavior I could not test here.
- **Timing caveat:** a full `scripts/check.sh all` ran in the repository throughout this review, including its own fuzz stages, on a 2-CPU sandbox with a load average of about 2. Every timing below was measured under that load and is an upper bound.
- **Wiring caveat (unchanged):** nothing in `cmd/` uses `audit.Open` or the ldapx strict checks yet. Findings in those packages are confirmed at library level only.

## Summary

| Severity | Count | Findings |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 1 | R5-1 |
| Low | 5 | R5-2, R5-3, R5-4, R5-5, R5-6 |
| Info | 1 | R5-7 |

**No Critical or High remains in any component.** The round-4 High (R4-1) now fails closed. The one Medium is in audit: the new rule that cuts over-limit free text does not scan the cut text again. A pattern that needs the text to its right can match after the cut, so `Validate` refuses what `Build` produced, and `Build` refuses the event for its content (R5-1).

| Component | Highest finding | Converged? |
|---|---|---|
| audit (with `audit/cli`, `fdirctl`) | Medium (R5-1) | No. One more round, limited to the R5-1 fix |
| logging and config | Low (R5-5) | **Yes**: stop reviewing here |
| ldapx | Low, PLAUSIBLE (R5-6) | **Yes**: stop reviewing here |

## Baseline

| Command | Result |
|---|---|
| `go build ./...` (clean copy of `3be2e78`) | OK |
| `go test -race -count=1 ./internal/audit/... ./cmd/fdirctl/ ./internal/logging/ ./internal/config/ ./internal/ldapx/ ./internal/server/` | All ok (audit took 181 s under load) |
| Pinned golangci-lint 2.15.0 on `internal/audit/...`, `cmd/fdirctl/...`, `internal/logging/...`, `internal/config/...`, `internal/ldapx/...` | 0 issues |
| Round-4 attacks, re-run | All pass, except `TestR4_LiteralEscapeIsIndistinguishable`, which still reports R4-14 (accepted and documented) |
| `FuzzR4BuildNeverRefuses` (audit), 90 s | PASS |
| `FuzzRedactString` (audit), 60 s | PASS, 206,980 runs |
| New `FuzzR5BuildNeverRefusesAligned` (audit) | Fails on its first seed (R5-1). With only the change-value cases enabled, it passes for 60 s. |
| `FuzzRedactionNeverLeaks` (logging), 60 s, 1 worker | PASS. Two earlier runs with 2 workers stopped with "fuzzing process hung or terminated unexpectedly". Both saved inputs pass when replayed, so I put this down to the parallel `check.sh` load. Not verified further. |
| `FuzzDNEquivalence` (ldapx), 45 s | Fails because of a harness defect (R5-7). After a scratch-only patch to skip `ErrTooLong`, it passes for 45 s. |

---

## (a) Round-4 findings: verdicts

| # | Verdict | Evidence |
|---|---|---|
| R4-1 | VERIFIED-FIXED (fail closed) | • Every row of `TestR4_StrictMissesADEquivalentSpelling` now returns `ErrAmbiguousComparison`: `Tíer0`, `Tïer0`, `Tier0 Acceß`, `Ädmins` and `DC=cörp`.<br>• Identical non-ASCII components, and components that differ only in case, still compare cleanly.<br>• Leaf RDNs are never examined.<br>• Residue: the rule covers letters only (R5-6, Low, PLAUSIBLE).<br>• The domain-controller test that would settle R4-1 is still open for Phase 1. |
| R4-2 | VERIFIED-FIXED | • `TestR4_PlainLongChangeValueRefused` builds plain 4,097-byte and 6,000-byte strings and a 120-DN `member` list, all truncated.<br>• `TestR4_MapChangeValueGrowth` truncates plain 6 KB maps and lists.<br>• The aligned fuzz of structured change values passes for 60 s. |
| R4-3 | VERIFIED-FIXED | • `TestR4_EscapeCreatesSecretMatch` and `TestR4_ObjectNameInErrorText` pass: `pwd=` followed by NUL or U+0010, `password=` followed by LF, `secret=` followed by U+200B, and the `0000208D` error text all build.<br>• `Build` and `Validate` both read the same scan view. |
| R4-5 | VERIFIED-FIXED, with residue | • `pass` + U+00AD + `word=`, `password` + U+200B + `=`, and `Bearer` plus a space + U+200B are redacted.<br>• Residue: invisible characters that Build does not escape still hide a keyword (R5-2, Low). |
| R4-6 | VERIFIED-FIXED | • `RedactQuery` looks at only the first 4 KiB and drops the partial parameter at the cut. A 1 MB query now costs microseconds (`TestR4_QueryCost`).<br>• JSON is re-encoded without HTML escaping, and output over 64 KiB becomes the oversize marker.<br>• A 64 KiB plain value still costs up to 355 ms under load (the `pct-layers` shape). No pre-authentication field reaches that size: the path is cut at 2,048 bytes, the user agent at 256 and the query at 4 KiB. |
| R4-4 | VERIFIED-FIXED | • A value over 64 KiB is replaced whole by `[REDACTED:oversize <n> bytes sha256=<8 hex>]` without being scanned.<br>• `TestR4_LargeJSONLosesKeyRedaction` and `TestR4_TruncationSplitsQuotedSecret` pass.<br>• Residue: key rules still need the value to be exactly one valid JSON document (R5-5, Low, pre-existing). |
| R4-7 | VERIFIED-FIXED, with residue | • Logging and audit both redact `redis://:<SECRET>@cache01`, `rediss://` and `amqp://` URLs with an empty user name.<br>• Audit redacts a bare `token=`.<br>• Residue: compound names such as `session_token=` and `AWS_SESSION_TOKEN=` are not covered (R5-3, Low). |
| R4-9 | VERIFIED-FIXED | • `/`, `/.`, `//` and `/tmp/..` are refused (`TestR4_TrustedDirsRootAlias`).<br>• `/proc/self/root`, `/proc/self/root/.` and `/./proc/../` resolve to `/` and are refused, both in `Validate` and in `insideAny` (`TestR5_RootThroughProcLinks`).<br>• `insideAny` re-checks each entry, so the `FD_SECRETS_TRUSTED_DIRS` path used before validation is covered.<br>• The Windows volume-root cases are covered by the repository's tests and were not run here. |
| R4-10 | VERIFIED-FIXED | • `TestR4_MarkerSeedsNewAWSMatch`: the text after a redacted key, whether 40 letters, a `next=` assignment or a `=` separator line, is now kept.<br>• The R4-10 fuzz input builds (`TestR4_FuzzInputVariants`), and `FuzzRedactString` passes for 60 s.<br>• Markers are masked with same-length filler before the AWS pattern runs. |
| R4-14 | Accepted (unchanged) | A literal `\u{200B}` typed by a user is still stored like Build's own escape, as documented. |
| Free-text cut rule (`3be2e78`) | PARTIAL | • Over-limit `message`, `status_detail`, `authorization.justification` and display names are now cut and recorded as `truncated`, not refused.<br>• The cut never splits a marker or a `\u{XXXX}` escape.<br>• **But** the cut text is not scanned again (R5-1), and the full input is processed before the cut (R5-4). |

---

## (b) New findings, most severe first

### R5-1. Medium: a cut of free text or a display name can create a pattern match, so Build refuses the event (CONFIRMED)

- **Where:** `internal/audit/redact_event.go`, `sanitizer.text`. The order is `redactText`, then `escapeText`, then `cutText`, and nothing runs after the cut. `Validate` then scans the cut text.
- **Defect:**
  - Several high-confidence patterns depend on the text to the right of the match:
    - `aws-access-key-id` ends in `\b`;
    - `ntlm-hash-pair` requires a non-hex character or the end of the text;
    - `named-nt-hash` ends in `\b`;
    - `basic-auth` requires the whole token to decode;
    - the `secret-assignment` value rules exclude dates and times.
  - Text that does not match in full can therefore match once it is cut. `Build` redacted the full text, so the new match is never redacted, and `Validate` refuses it.
  - Change values do not have this problem, because `truncateChanges` scans the cut text again. Free text and names do not get that second pass.
  - Before `3be2e78`, the same path was reachable only when escaping made a field grow past its limit. Now any over-limit input reaches it.
- **Proof:** `internal_audit__r5_cut_test.go` and `internal_audit__r5_cutsweep_test.go`. Each case fails `Build` with "matches secret pattern ...". In every case the full text does not match and the cut text does.

  | Field | Tail of the text (the cut falls inside it) | Pattern reported |
  |---|---|---|
  | `message`, `status_detail`, `authorization.justification` | `ASIA` + 17 letters + a space and `rest` (cut after 16 letters) | `aws-access-key-id` |
  | `message` | 32 hex + `:` + 33 hex (cut to 32:32) | `ntlm-hash-pair` |
  | `message` | `nt hash` plus a space + 33 hex (cut after 32) | `named-nt-hash` |
  | `message` | `password: 2026-12-31T23:59:59Z` (cut after `T23:`) | `secret-assignment` |
  | `targets[].name` (identity class) | `Basic` plus a space + an unpadded base64 of `user:password` + `xyz` (cut before `xyz`) | `basic-auth` |

  `FuzzR5BuildNeverRefusesAligned` in `internal_audit__r5_fuzz_test.go` places a fuzzed tail at a fuzzed offset from the cut. It fails on its first seed.
- **Impact:**
  - Principle 7 is not met: `Build` refuses an event for its content. Under principle 6 the audited action then fails closed.
  - The cut position depends on the length of everything before the tail. A person who can choose the length of an object name that appears in directory error text can line the tail up with the cut, as in R4-3. Long directory error text, multi-line justifications and long timestamps after `password:` are realistic in `status_detail` and `justification`.
  - No secret leaks: the failure is closed. The end-to-end path from error text to `status_detail` is not built yet.
- **Fix:**
  - After `cutText` in `sanitizer.text`, run `redactText` on the cut text again with the field's class, as `truncateChanges` already does for change values.
  - If a new marker makes the text longer than the limit again, cut again. `cutText` never splits a marker, so this settles in one or two rounds; bound the loop, and at the bound drop the trailing token.
  - Add `FuzzR5BuildNeverRefusesAligned`, or an equivalent that aligns a fuzzed tail with the cut, to the package together with the five cases above.

### R5-2. Low (R4-5 residue): invisible characters outside Build's escape set hide a credential keyword (CONFIRMED)

- **Where:** `internal/audit/redact_event.go`, `escapeKindOf`, and through it `scanView` in `secretscan.go`. The scan view drops only the characters that `Build` escapes.
- **Defect:** some characters render as nothing or as blank space but are not control, bidirectional or format characters, so `escapeKindOf` returns "" for them:
  - the joiners U+200C and U+200D, which stay literal by design;
  - U+034F (combining grapheme joiner) and the variation selectors U+FE0F and U+180B;
  - the Hangul fillers U+3164 and U+FFA0, and U+2800 (braille blank).

  They stay in the scan view, so `pass<char>word=` is not seen as a keyword.
- **Proof** (`internal_audit__r5_invis_test.go`, `TestR5_InvisibleNotEscapedHidesKeyword`): for each of these 8 characters, `reset done; pass<char>word=<SECRET> for svc` builds and is stored with the secret readable and no `privacy.escapes` entry. The soft hyphen control case is redacted correctly.
- **Impact:**
  - Text copied from documents can carry a credential into the ledger. Joiners are the most likely of these characters to appear by accident.
  - The Hangul fillers and the braille blank also let a display name look blank or look like another name, and they are not escaped.
- **Fix:**
  - Have `scanView` also drop U+200C, U+200D, U+034F, the variation selectors (U+FE00 to U+FE0F, U+E0100 to U+E01EF, U+180B to U+180F), U+115F, U+1160, U+3164, U+FFA0 and U+2800. They should be removed for detection only; the stored text keeps the joiners.
  - Consider escaping the Hangul fillers and U+2800 as `invisible`.

### R5-3. Low (R4-7 residue): compound token names are not credential keywords in audit text (CONFIRMED)

- **Where:** `internal/audit/secretscan.go`, `kvKeyRe`. The new alternative `\btoken` needs a word boundary before `token`, and `_` is a word character.
- **Proof** (`TestR5_CompoundTokenNames`): audit `RedactString` keeps the value of each of these:
  - `AWS_SESSION_TOKEN=<SECRET>`
  - `VAULT_TOKEN=<SECRET>`
  - `session_token=<SECRET>`
  - `csrf_token: <SECRET>`
  - `NPM_TOKEN=<SECRET>`
  - `apitoken=<SECRET>`

  `x-token=` is redacted.
- **Impact:** environment dumps and script output that hold `AWS_SESSION_TOKEN` or `VAULT_TOKEN` are common in error text and change values. The logging package already catches these names, because its key rule allows any word characters around `token`.
- **Fix:** allow word characters before `token`, as logging does. For example, use `[a-z0-9]*[_-]?token` in place of `\btoken`, and add a test for each name above.

### R5-4. Low: Build processes the whole of an over-limit free-text field before cutting it, without an input bound (CONFIRMED)

- **Where:** `Builder.Build` and `sanitizeEvent`. There is no size check before `sanitizer.text`. The event-size check (`maxEventBytes`) is in `Validate`, which runs after sanitizing.
- **Proof** (`internal_audit__r5_cost_test.go`, measured under the parallel check load). Each message is about 1 MiB, and each stored message is 1,024 bytes.

  | Input shape | Build time |
  |---|---|
  | `pwd=a` plus a space repeated | 662 ms |
  | `the password is x` plus a space repeated | 170 ms |
  | 1 MiB of `a` | 119 ms |
  | U+200B repeated | 60 ms |

  The cost grows linearly with the input, so a 100 MiB message would take about a minute.
- **Impact:**
  - CPU cost per event grows with the size of a field whose stored size is fixed. Only callers of `Build` can supply such input; today that means internal code, and later API fields such as a justification.
  - `audit-ledger.md` says "an event over the size limit is refused before it is scanned". That holds for `Validate`, not for `Build`.
  - Before `3be2e78` the same work was done and the event was then refused, so the cost is not new. What changed is that the work now produces an event.
- **Fix:**
  - Before redacting, cut each free-text field to a bounded prefix, for example its limit plus 4 KiB. The final cut at the limit then still comes last, and with the R5-1 re-scan the region near the cut is scanned correctly.
  - Correct the sentence in `audit-ledger.md`.

### R5-5. Low (pre-existing, same root as R4-4): logging applies key rules only to a value that is exactly one valid JSON document (CONFIRMED)

- **Where:** `internal/logging/redact.go`, `RedactString`. A value goes through key-based redaction only when `json.Valid` accepts the whole trimmed value. Anything else gets the value patterns only.
- **Proof** (`internal_logging__r5_test.go`, `TestR5_KeyRedactionNeedsExactlyOneJSONDocument`):
  - A single document `{"masterkey":"<SECRET>","pin":"<PIN>","creds":"<SECRET>","otp_code":"<OTP>"}` is fully redacted.
  - The same members are logged in clear in each of these forms:
    - two documents separated by a newline (NDJSON);
    - the document after a text prefix (`upstream response: {...}`);
    - the document with a trailing comma;
    - the document with its last byte cut off by the caller.
- **Impact:**
  - R4-4 fixed the case where the logger's own cap broke the JSON. Any other way a value fails to be exactly one document still loses key rules. That includes a caller that shortens a response body before logging it, a streaming API that returns NDJSON, and an error that wraps a body (`fmt.Errorf("upstream: %s", body)`).
  - The value patterns do not cover `masterkey`, `pin`, `creds` or `otp_code`.
- **Fix:**
  - When a value is not one valid document but contains `{"` or `"<key>":`, run a JSON-member rule that applies `IsSensitiveKey` to every quoted member name followed by `:`, and redact the value after it (quoted string, number or bare word).
  - Or scan for embedded documents with `json.Decoder` and redact each one by key.
  - Add the four variants above as tests.

### R5-6. Low, latent (R4-1 residue): the ambiguity rule covers letters only, so non-ASCII digits and punctuation give a definite "not under" (PLAUSIBLE)

- **Where:** `internal/ldapx/dn.go`, `checkAmbiguity` and `hasNonASCIILetter`. A differing pair is ambiguous only when a side holds a non-ASCII **letter** (`unicode.IsLetter`).
- **Proof** (`internal_ldapx__r5_attack_test.go`, `TestR5_NonLetterNonASCIIDefiniteNo`). Each child below returns `(false, nil)` from `IsDescendantOfStrict` against the protected parent shown:

  | Child component | Protected parent |
  |---|---|
  | `OU=Tier` + U+0660 (Arabic-Indic zero) | `OU=Tier0` |
  | `OU=Tier` + U+06F0 (extended Arabic-Indic zero) | `OU=Tier0` |
  | `OU=Tier` + U+0966 (Devanagari zero) | `OU=Tier0` |
  | `OU=Tier0` + U+2010 or U+2011 or U+2013 + `Admins` | `OU=Tier0-Admins` |
  | `OU=Tier0` + U+00B7 + `Admins` | `OU=Tier0Admins` |
  | `OU=O` + U+2019 + `Brien` | `OU=O'Brien` |

  The mathematical digit U+1D7CE and NBSP still give `ErrNonCanonical`.
- **Impact:**
  - If Active Directory's name comparison treats a native digit as its ASCII digit, or a Unicode dash as `-`, a deny rule on `OU=Tier0` can be bypassed in the same way as R4-1.
  - Unlike R4-1, I found no Microsoft documentation of such an equivalence. Windows sort weights are not reproduced here, so this is PLAUSIBLE.
  - There are no production callers.
  - If a domain-controller test shows the equivalence, this rises to High.
- **Fix:**
  - Treat a differing pair as ambiguous when either side holds **any** non-ASCII rune, not only a letter. This costs availability only on pairs that already differ, and only when non-ASCII is involved.
  - Update the punctuation assertion in `TestAmbiguousNonASCIIComparison` to match.
  - Add the native-digit and dash cases to the Phase 1 domain-controller test planned for R4-1.

### R5-7. Info: `FuzzDNEquivalence` fails on long control-character values because of a harness defect

The harness calls `ParseDN` on `"OU=" + EscapeDNValue(v)` and fails on any error. A value of about 5,500 bytes of control characters escapes to `\XX` form, three bytes for each character, so the DN goes past the 16 KiB input limit. `ParseDN` then correctly returns `ErrTooLong`. The fuzzer found such an input within 20 s; it is saved as `/tmp/fd-review5-attack/fuzzcorpus/FuzzDNEquivalence/6ca320e5420cfbee`. This is not a product defect, but the nightly fuzz run will report it. **Fix:** skip `ErrTooLong` in the harness. With that change the target passed for 45 s.

---

## (c) Checked and found sound

- **Audit scan view:**
  - `Build` redacts raw text and `Validate` scans the escaped text. Both read the same view, so a control, bidirectional or invisible character, raw or written as `\u{XXXX}`, cannot make them disagree.
  - Spans found in the view map back to cover the unsafe characters inside them.
- **Audit change values:**
  - Plain and structured values over 4 KiB are cut.
  - Cut JSON text is scanned again.
  - Claims are derived from the final text.
  - `FuzzR5BuildNeverRefusesAligned` with structured map and list values passed for 60 s.
- **Audit cut:** `cutText` never ends inside a marker or a `\u{XXXX}` escape.
- **R4-10 masking:** markers are replaced by filler of the same length, so `\baws` cannot start inside one.
- **Logging:**
  - The oversize marker carries only a 4-byte digest.
  - The 4 KiB pre-cut in `RedactQuery` drops the partial parameter.
  - JSON output over 64 KiB after re-encoding fails closed.
- **Config:** `isRootPath` is applied to both the cleaned and the resolved path, in `Validate` and again in `insideAny` at use.
- **ldapx:**
  - The ambiguity check runs on the compared components only.
  - It agrees with `Equal`: both compare the same `canon()` strings.
  - Multi-valued RDNs are sorted before the comparison, so `CN=a+OU=Tíer0` is still ambiguous against `OU=Tier0+CN=a`.

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| R5-1 | Fixed | 5e64f78 | `TestR5_1CutTextIsScannedAgain`; reviewer's `r5_cut` and `r5_cutsweep` attacks no longer refuse |
| R5-2 | Fixed | 5e64f78 | `TestR5_2InvisibleCharactersDoNotHideKeywords`; reviewer's `r5_invis` attack finds no leak |
| R5-3 | Fixed | 5e64f78 | `TestR5_3CompoundTokenNames` |
| R5-4 | Fixed | 5e64f78 | `TestR5_4FreeTextInputIsBounded`; reviewer's cost test about 20 ms per MiB |
| R5-5 | Fixed | 75cdf69 | `TestRound5MembersRedactedWithoutValidJSON`, `TestRound5MembersScanIsLinear`, `FuzzRedactionNeverLeaks` |
| R5-6 | Fixed (any non-ASCII difference is ambiguous) | d5ff8bc | `TestAmbiguousNonASCIIComparison` |
| R5-7 | Fixed | d5ff8bc | `FuzzDNEquivalence` |
