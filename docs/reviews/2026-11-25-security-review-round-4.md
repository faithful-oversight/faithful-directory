# Independent security review, round 4 (2026-11-25)

- Reviewer: a fresh independent agent, highest-capability model, high effort.
- Scope: the round-3 fixes in four components on `claude/phase-0-foundation`. The round-3 fix commits are `0fe8572` (ldapx), `307022d` (flight and flightaudit), `82254b2` (logging and config), `39824de` (CI, out of scope) and `b9109d9` (audit). Reviewed with `git diff c2b7f4e..HEAD`.
- Commits reviewed: audit at HEAD `2ef46f0`, including the `FuzzRedactString` fix `c44646f`. The other components were reviewed at `3e12570`. The only code change between `3e12570` and `2ef46f0` is `internal/audit/secretscan.go` (`c44646f`), and every audit attack below was re-run at `2ef46f0`.
  - **audit:** `internal/audit`, `internal/audit/cli`, `cmd/fdirctl`, audit schema principle 7 and `privacy.escapes`, and `docs/architecture/audit-ledger.md`. Findings R3-3, R3-4, R3-5, R3-7, R3-8, R3-9, R3-10, R3-15, R3-16 and R3-17.
  - **flight:** `internal/flight` and `internal/flightaudit`. Findings R3-2, R3-11, R3-12 and R3-13, plus the fencing token (R3-20).
  - **logging and config:** `internal/logging`, `internal/config` and the `internal/server` wiring. Finding R3-1, the redaction cost cap (R3-22) and `secrets.trusted_dirs`.
  - **ldapx:** `internal/ldapx`. Finding R3-6.
- **Out of scope:** CI and scripts (R3-14, R3-21) and the deferred Info items R3-18 and R3-19. The nested-marker bug fixed in `c44646f` is not reported. A different input of the same family still fails the property that `c44646f` was meant to restore (R4-10).
- **Method:** each round-3 attack in `/tmp/fd-review3-attack/` was re-run. New attacks were written and run in scratch copies made with `git archive` (`/tmp/fd-r4run` at `3e12570` and `/tmp/fd-r4run2` at `2ef46f0`). The repository's source was not modified, and no git write command was used.
- **Attack tests:** `/tmp/fd-review4-attack/`. Each file is named `<package path>__<file>.go`; drop it into its package to re-run it.
- **Labels:** CONFIRMED means a test showed the problem. PLAUSIBLE means I found it by reading the code, or it depends on Active Directory behavior I could not test here.
- **Wiring caveat (unchanged from round 3):** nothing in `cmd/` uses `audit.Open`, `flightaudit` or the ldapx strict checks yet. Findings in those packages are confirmed at library level only.

## Summary

| Severity | Count | Findings |
|---|---|---|
| Critical | 0 | |
| High | 1 | R4-1 (PLAUSIBLE, latent: no production callers yet) |
| Medium | 3 | R4-2, R4-3, R4-4 |
| Low | 6 | R4-5, R4-6, R4-7, R4-8, R4-9, R4-10 |
| Info | 4 | R4-11, R4-12, R4-13, R4-14 |

**One High remains, and it is PLAUSIBLE.** The ldapx strict checks treat accented spellings and `ß` as definitely different names. Microsoft documents that Active Directory treats them as the same name. If Active Directory also resolves such a DN to the real object, a deny rule such as "never touch OU=Tier0" can be bypassed. This needs a test against a real domain controller. If the test shows that Active Directory does not resolve the variant spelling, R4-1 drops to Info.

Two of the Medium findings are regressions from round-3 fixes:

- R4-2: Build now refuses every plain change value over 4 KiB.
- R4-4: the 64 KiB logging cap cuts values before they are redacted.

| Component | Highest finding | Converged? |
|---|---|---|
| audit (with `audit/cli`, `fdirctl`) | Medium (R4-2, R4-3) | No |
| flight and flightaudit | Low (R4-8) | **Yes**: stop reviewing here |
| logging and config | Medium (R4-4) | No |
| ldapx | High, PLAUSIBLE (R4-1) | No |

## Baseline (scratch copies of `3e12570`, and of `2ef46f0` for audit)

| Command | Result |
|---|---|
| `go build ./...` | OK |
| `go test -race -count=3 -shuffle=on ./internal/flight/ ./internal/flightaudit/ ./internal/ldapx/` | ok |
| `go test -race ./internal/logging/ ./internal/config/ ./internal/server/` | ok |
| `go test ./internal/audit/... ./cmd/fdirctl/` (at both commits) | ok. `cmd/faithful-directory` fails `TestExampleConfigsValidate` only because the archive extraction gave the example configs mode 0664. That is an artifact of the scratch copy, not a finding. |
| `go test -race -count=3 -run 'TestR3_\|Ledger\|Close\|Append\|Checkpoint' ./internal/audit/ ./internal/audit/cli/` | ok |
| Fuzz `FuzzRedactionNeverLeaks` (logging), 45 s | PASS, 167,541 runs |
| Fuzz `FuzzValidate` (audit) 30 s, `FuzzParseKeyList` (cli) 20 s | PASS |
| New fuzz `FuzzR4BuildNeverRefuses` (audit) | Fails within seconds (R4-2, R4-3) |
| `FuzzRedactString` at `2ef46f0`, 60 s | **FAIL**: one new input (R4-10) |
| Pinned golangci-lint 2.15.0 on all scoped packages | Clean, apart from a gofmt note on a scratch attack file that has since been removed |

---

## (a) Round-3 findings: verdicts

| # | Verdict | Evidence |
|---|---|---|
| R3-1 | VERIFIED-FIXED | • The round-3 attacks `TestR3_PercentDecodePartialLeak` and `TestR3d_PlusLeak` now redact every value whole, and ordinary `+` and `%XX` text is returned unchanged.<br>• The decoded form is used only to detect: if it reveals a secret, the whole value becomes `[REDACTED]`.<br>• `FuzzRedactionNeverLeaks`, extended with split tails, passed 45 s.<br>• A pre-existing gap with empty-username URLs is R4-7. |
| R3-2 | VERIFIED-FIXED | • The round-3 attack `TestR3_MetricsBlipDisablesAutoRollback` (one 503, then a breach) now ends `rolled_back` after 3 metrics calls, with `rollbacks=[c2 c1]`.<br>• A held flight is evaluated on every tick within the watch window.<br>• `readMetrics` bounds each read with `MetricsTimeout`.<br>• Residue: R4-12 and R4-13 (Info). |
| R3-3 | PARTIAL | • Every character class in the round-3 table now builds in name, DN, actor name and change values (`TestR3_InvisibleCharsInNamesBlockAction`: all "built").<br>• **But** redaction runs before escaping and `Validate` scans the escaped text. An unsafe character right after a credential keyword therefore turns into a "secret" that `Validate` refuses, and `Build` fails (R4-3). A domain user can still trigger this through an object name that appears in error text. |
| R3-4 | VERIFIED-FIXED | `TestR3c_KeywordBudgetLeak`: secrets after 64, 300 and 5,000 decoys are redacted, both as a change value and as the message. This holds at `2ef46f0` too. |
| R3-5 | VERIFIED-FIXED | • `TestR3_RedactionSwallowsLegitContent`: every DN, name and message in the round-3 table is now stored intact.<br>• Identity fields take only self-delimiting patterns.<br>• AWS-key-like group names and the date, time and duration forms are kept. |
| R3-6 | VERIFIED-FIXED (availability) | • Only the compared suffix is checked, and the narrowed `unsafeRanges` accept O’Brien, Weiß and Thai names.<br>• `;` is still refused as an unescaped special character, and a leaf containing `\,` or `+` parses as one RDN, so trimming the check to the suffix exposes no structural trick.<br>• **However,** removing `ß`, `İ` and `ı` from the unsafe list widens a pre-existing correctness gap that now has security weight (R4-1). |
| R3-7 | REGRESSED | • Values that grow through redaction or escaping now fit (`TestR3b_Survivors`).<br>• **But** a change value over 4 KiB that needs no other transformation is no longer truncated, so `Build` refuses it (R4-2). Round 3's base truncated and built the same value. |
| R3-8 | VERIFIED-FIXED | `TestR3_ValidateThenSealTOCTOU`: a private key written into the caller's map after `Validate` is not stored, because `Append` works on a parsed copy. Passes under `-race`. |
| R3-9 | VERIFIED-FIXED | • `TestR3_CloseLeavesConcurrentAppendsUnsigned`: 0 appends accepted during `Close`, 0 events unsigned after it, and strict verification gives `OK=true`.<br>• `Checkpoint()` after `Close` returns `audit: closed`. |
| R3-10 | VERIFIED-FIXED | `x-secret=abcdefgh` as an attribute name builds, with a redaction at `changes[0].attribute`. |
| R3-11 | VERIFIED-FIXED | `TestR3_StalePreemptSilentlyStopsWatch`: after the operator's Rollback times out, `PreemptBy` is cleared and the later watch runs to `eligible`. |
| R3-12 | VERIFIED-FIXED | • `Create` refuses `CreatedBy` values `system:flight-runner` and `SYSTEM:Flight-Runner`.<br>• The runner is `system/system:flight-runner`; a human named `flight-runner` is `service/flight-runner`, a different UID.<br>• A resolver that maps a human into the system namespace is refused. |
| R3-13 | VERIFIED-FIXED | • `Create` refuses an `IntentID` that is not `INT-nnn`.<br>• The bridge omits a malformed ID from the event and notes the omission in the message, instead of failing (`TestR3_FlightAudit`: ZWSP and 3,000-byte IDs map). |
| R3-15 | VERIFIED-FIXED | • Forged claims on intact fields are refused.<br>• A literal marker is stored as `[REDACTED\:…]`.<br>• Unclaimed exact markers are refused.<br>• A literal `\u{XXXX}` typed by a user cannot be told from one `Build` wrote; this is documented and accepted (R4-14). |
| R3-16 | VERIFIED-FIXED | `TestR3_IdleLedgerNeverQuiesces`: after 2 idle hours there are 2 events and 1 checkpoint. |
| R3-17 | VERIFIED-FIXED | `pKIExtendedKeyUsage`, `pKIKeyUsage`, `msPKI-Private-Key-Flag`, `msPKI-Certificate-Name-Flag` and `tokenGroups` keep their values. `msDS-KeyCredentialLink` is still treated as a credential, but the change itself is recorded. |
| R3-20 (fencing) | VERIFIED-FIXED | `LeaseEpoch` increases on every claim and reaches the executor through `FencingToken`. The stale run's token is lower than the takeover's. Residue: R4-8 and R4-11. |
| R3-22 (cost cap) | PARTIAL | The 64 KiB cap bounds one plain string, but:<br>• it cuts before redaction and leaks (R4-4);<br>• it does not bound a query string, which is processed one parameter at a time;<br>• JSON re-encoding expands a capped value up to 6 times (R4-6). |
| `secrets.trusted_dirs` | VERIFIED-FIXED, with residue | • Untrusted links, prefix siblings, `..` escapes, dangling links, FIFOs behind links, hard links and world-writable target directories are refused.<br>• `os.Stat` follows the link, so certificate reload notices a rotated `..data`.<br>• Residue: the root-directory check can be bypassed (R4-9, Low). |

---

## (b) New findings, most severe first

### R4-1. High (latent): ldapx strict checks report "not under the protected OU" for spellings that Active Directory treats as the same name (PLAUSIBLE)

- **Where:** `internal/ldapx/canon.go` (`unsafeRanges`, `foldValue`) and `dn.go` (`strictBelow`, `EqualStrict`).
- **Defect:**
  - The strict functions fold case and width only. Every other precomposed letter is "safe" and compared exactly.
  - Microsoft documents that Active Directory treats German umlauts as their base letters in object names, and that `ß` equals `ss`. The examples are "Muller cannot be created if Müller already exists" and "Meissner … if Meißner already exists", and the behavior is called "by design" ([KB 938447](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/cannot-add-user-object-differ-by-diacritic-mark-character)). A Samba developer observed the same `ss`/`ß` conflict in Active Directory ([cifs-protocol, 2011](https://lists.samba.org/archive/cifs-protocol/2011-August/002029.html)).
  - The strict checks are documented for decisions such as "never touch objects under this OU". For an accented variant of the protected OU they return a definite `(false, nil)`, not `ErrNonCanonical`.
  - Round-3 base already treated precomposed accents this way. The R3-6 fix also removed `ß`, `İ` and `ı` from the unsafe list, so `OU=Tier0 Acceß` changed from an error ("deny") to a definite "not under".
- **Proof** (`internal_ldapx__r4_attack_test.go`, `TestR4_StrictMissesADEquivalentSpelling`). Every row returns `under=false err=<nil>` from `IsDescendantOfStrict`, and `EqualStrict` on the parent gives `false <nil>`.

  | Protected parent | Requested child |
  |---|---|
  | `OU=Tier0,DC=corp,DC=example` | `CN=Domain Admins,OU=Tíer0,DC=corp,DC=example` |
  | `OU=Tier0,DC=corp,DC=example` | `CN=Domain Admins,OU=Tïer0,DC=corp,DC=example` |
  | `OU=Tier0 Access,DC=corp,DC=example` | `CN=x,OU=Tier0 Acceß,DC=corp,DC=example` (an error at round-3 base, now `false, nil`) |
  | `OU=Admins,DC=corp,DC=example` | `CN=x,OU=Ädmins,DC=corp,DC=example` |
  | `OU=Tier0,DC=corp,DC=example` | `CN=x,OU=Tier0,DC=cörp,DC=example` |

- **Impact:**
  - Suppose a caller checks a requested DN against a protected OU and then sends that DN string to Active Directory. If Active Directory resolves `OU=Tíer0` to the real `OU=Tier0`, the deny rule is bypassed and the operation lands on a Tier 0 object.
  - **Not verified:**
    - that DN resolution (not only name-conflict detection) uses the same accent-insensitive comparison;
    - which accents it covers on current Windows Server versions;
    - whether a forest setting changes it.
  - There are no production callers yet.
- **Fix:**
  - Use the loosest plausible equivalence when a check guards a deny. In the strict functions, also compare the compared components under an "AD-loose" fold:
    - strip diacritics from precomposed Latin letters (a small table for Latin-1 Supplement and Latin Extended-A is enough);
    - map `ß` to `ss`;
    - fold dotted and dotless `i`.
  - Return `ErrNonCanonical` when the exact comparison says "different" but the loose one says "same". This keeps R3-6's availability for unrelated names and errors only on look-alikes of the protected path.
  - Long term, as the package doc already recommends, resolve the object and compare `objectGUID`, or compare against the DN the server returns.
  - Add a domain-controller test to the Phase 1 integration suite: a base search on `OU=Tíer0,…` when only `OU=Tier0` exists.

### R4-2. Medium (regression from the R3-7 fix): Build refuses every plain change value over 4 KiB (CONFIRMED)

- **Where:** `internal/audit/redact_event.go`, in `sanitizeEvent`: the early `return e, nil` when `len(reds) == 0 && len(escs) == 0 && !s.changed`. Also `builder.go:360`, where `redactChanges` now calls `red.apply(…, false)`, so nothing truncates earlier.
- **Defect:**
  - `truncateChanges` cuts long change values in the generic tree `root`.
  - A plain cut records no redaction or escape, and `sanitizer.changed` only tracks text rewrites.
  - When nothing else in the event changed, `sanitizeEvent` returns the **original** event, and the truncation is thrown away. `Validate` then refuses the value as "longer than 4 KiB and not truncated".
- **Proof** (`internal_audit__r4b_attack_test.go`, `TestR4_PlainLongChangeValueRefused`). Each case fails `Build` with `changes[1].after: longer than 4 KiB and not truncated`:
  - a 4,097-byte plain string;
  - a 6,000-byte plain string;
  - a `member` list of 120 synthetic DNs.

  The same test passes on round-3 base `c2b7f4e`. `TestR4_MapChangeValueGrowth` shows a 6 KB plain map or list also refused, while values that also needed escaping are truncated correctly.
- **Impact:**
  - Any audited directory change whose before or after value is over 4 KiB fails closed, so the action cannot be performed through the product. Examples are a large group's `member` list, a long `info` or notes attribute, and a script or configuration blob.
  - This contradicts principle 7 and the ledger doc ("A change value over 4 KiB is cut").
  - Not triggerable by a low-privilege user in default AD, but routine.
- **Fix:**
  - Mark the sanitizer as changed when `truncateChanges` cuts anything, or have `truncateChanges` report it and skip the early return.
  - Add a regression test with a plain over-limit string and a plain over-limit list.

### R4-3. Medium (availability; principle 7 not fully met): an unsafe character after a credential keyword makes Build fail (CONFIRMED at audit layer)

- **Where:** `redact_event.go`, `sanitizer.text`: `redactText` runs, then `escapeText`. `Validate` runs `ScanSecrets` on the escaped text.
- **Defect:**
  - Redaction sees `password=` followed by a control or invisible character and finds no value to replace.
  - Escaping then writes `\u{XXXX}`, which the assignment rule accepts as a value.
  - `Validate` reports `secret-assignment`, and `Build` fails.
- **Proof** (`internal_audit__r4d_attack_test.go`, `internal_audit__r4e_attack_test.go`). `Build` fails with "matches secret pattern secret-assignment" for:
  - `pwd=` followed by U+0010 or NUL, in message, status_detail and change values;
  - `password=` followed by LF, and `ldap error 49: pwd=` followed by CR LF, in message and status_detail;
  - `bind failed: password=` followed by NUL and LF, in all three;
  - `secret=` followed by U+200B, in all three;
  - status_detail holding raw AD error text that names `CN=secret:<U+200B>x,OU=Staff,…` (`0000208D: NameErr … best match of: '…'`).
- **Impact:**
  - Raw directory error text and multi-line justifications that contain an empty `password=` field followed by a line break are realistic.
  - A domain user who creates a computer object whose CN holds `secret:` plus an invisible character can make any failure record that echoes the name impossible to build. This is the R3-3 attack through a different field. The end-to-end path (error text → `status_detail`) is not built yet, so that part is PLAUSIBLE.
- **Fix:**
  - Run `redactText` again after `escapeText`; the escapes are ASCII and are not escaped twice.
  - Alternatively, make `valueSpan` never start a value at `\u{`, and scan on the text before escaping with spans mapped forward.
  - Add `FuzzR4BuildNeverRefuses` (in the attack directory) to the package. It asserts that `Build` succeeds and `Validate` accepts for any valid-UTF-8 string within the field's limit.

### R4-4. Medium (regression from the R3-22 fix): the 64 KiB logging cap runs before redaction, so large values leak secrets (CONFIRMED)

- **Where:** `internal/logging/redact.go`, `RedactString`: `truncateForRedaction` runs before the JSON-by-key pass and before the pattern pass.
- **Defect:**
  - Truncation makes a JSON document over 64 KiB invalid, so key-based redaction (`IsSensitiveKey`) no longer runs and only the value patterns apply. The patterns cover fewer names than the key rules.
  - A cut inside a quoted value or a URL credential also removes the closing quote or `@` that the patterns need. That happens when no whitespace lies in the last 256 bytes, which is typical of minified JSON.
- **Proof** (`internal_logging__r4_attack_test.go`, through the production `logging.New` handler):
  - `TestR4_LargeJSONLosesKeyRedaction`: a JSON document under the keys `masterkey`, `otp_code`, `dbKey`, `pin`, `auth`, `creds`, `session`, `bearer` and `recovery` is redacted at 1 KB. At 70 KB, 9 of the 10 keys tested log the value in clear.
  - `TestR4_TruncationSplitsQuotedSecret`: in minified text, the `"password":"<SECRET>` prefix before the cut is logged in clear, and so is an `ldaps://svc-ldap:<SECRET>` whose `@` falls after the cut.
- **Impact:** any log attribute over 64 KiB, such as a logged directory or HTTP response or a configuration dump, can leak credential fields that the same value under 64 KiB would have redacted. Before the cap, these were redacted.
- **Fix:**
  - Detect and parse JSON on the full input, up to a larger bound such as 1 MiB, and redact by key before cutting.
  - Above the cap, either omit the value (`[OMITTED n bytes]`), or cut and then drop the trailing incomplete token: back up to the last `,` `;` `&` space `"` `'` `}` `]`, and redact any keyword-and-separator left at the end.
  - Add regression tests for the two cases above.

### R4-5. Low: an invisible character inside a credential keyword hides the secret from both redaction and Validate (CONFIRMED)

- **Where:** as R4-3. Keyword matching runs on text that still holds the character.
- **Proof** (`internal_audit__r4f_attack_test.go`). Each of these builds and is stored with the secret readable (as `pass\u{00AD}word=<SECRET>` and so on):
  - `pass` + U+00AD + `word=<SECRET>`;
  - `password` + U+200B + `=<SECRET>`;
  - `Bearer` + space + U+200B + `<TOKEN>`.

  A character between `=` and the value fails closed instead (R4-3).
- **Impact:** text copied from documents or web pages, where soft hyphens and zero-width spaces are common, can carry a credential into the append-only ledger and the SIEM.
- **Fix:** detect on `dropUnsafe(text)` (it already exists for `CanonicalID`) and map each span back to the original, or let keyword regexes skip escapes.

### R4-6. Low (R3-22 residue): the redaction cost cap does not bound a query string, and JSON re-encoding expands a capped value (CONFIRMED)

- **Where:** `RedactQuery`, which calls `redactEscaped`, and through it `RedactString` plus up to 3 decode layers, for each parameter. Also the JSON branch of `RedactString`, where `json.Marshal` escapes `<`, `>` and `&` as 6-byte `<` sequences before the patterns run.
- **Proof** (`internal_logging__r4_bench_test.go`, `-benchtime 3x`, on this sandbox):

  | Input | Time per call |
  |---|---|
  | 15 KB query that fits the default `max_header_bytes` | 57–78 ms |
  | 1 MB query, which `max_header_bytes` up to 1,048,576 allows, split into 17 parameters of 60 KB | 2.27 s |
  | 64 KiB JSON string of `<` (output grows to 393 KB) | 0.33 s |

  The access log runs on every request, before authentication.
- **Impact:** pre-authentication CPU amplification when an operator raises `max_header_bytes`. Default settings cost tens of milliseconds per request.
- **Fix:**
  - Cut the raw query to a fixed budget (for example 4 KiB) before splitting it, and replace the rest with a marker.
  - Marshal JSON with `SetEscapeHTML(false)`, or apply the cap to the re-encoded output.

### R4-7. Low (pre-existing pattern gaps): URL credentials with an empty user name, and bare `token=` in audit text, are not redacted (CONFIRMED)

- **Where:**
  - `internal/logging/redact.go`: `userRe` requires one or more user-name characters (`[^/\s:@]+:`).
  - The audit `url-credentials` pattern has the same gap.
  - The audit `kvKeyRe` lists `access_token` and `auth_token` but not `token`.
- **Proof:**
  - `internal_logging__r4c_test.go`: `redis://:<SECRET>@cache01:6379/0`, `rediss://:<SECRET>@cache01` and `amqp://:<SECRET>@mq01/` are logged verbatim.
  - The round-3 attack also shows `redis://:…%40…@cache01` verbatim.
  - `internal_audit__r4g_test.go`: audit `RedactString` keeps `redis://:<SECRET>@…` and `token=<SECRET>`. The same happens through the flight bridge's `Reason`.
- **Impact:** an empty user name is the normal form of a Redis connection URL. `token=` is common in error text and scripts.
- **Fix:** allow an empty user (`[^/\s:@]*:`) in both packages, and add `token` (as a whole word, plus `refresh_token` and `id_token`) to the audit assignment keywords.

### R4-8. Low: flight `Create` accepts preset lease fields, so a caller can overflow the fencing token or lock a flight for good (CONFIRMED)

- **Where:** `internal/flight/runner.go`, `Create`: it checks `Stage` and `History` only. `claim` then runs `f.LeaseEpoch++` without an overflow guard.
- **Proof** (`internal_flight__r4_attack_test.go`, `TestR4_CreateAcceptsPresetLease`):
  - A draft created with `LeaseEpoch = MaxInt64` hands the executor the fencing token `-9223372036854775808` on `Start`.
  - A draft created with `LeaseToken = "ghost#1"` and an expiry 100 years out makes every runner call, Rollback included, fail with `ErrLeased … until 2126-10-29`.
- **Impact:** only a caller that builds a `Flight` itself, for example an API that decodes client JSON into `Flight` rather than `Spec`, can do this. `New(spec)` returns zeroed fields.
- **Fix:**
  - `Create` should require zero values for `LeaseToken`, `LeaseExpires`, `LeaseEpoch`, `PreemptBy`, `PreemptReason`, `Held`, `HeldBy` and the rollback fields.
  - `claim` should refuse to increment past `MaxInt64`.

### R4-9. Low: the trusted-directory check refuses `/` but accepts other spellings of the root (CONFIRMED)

- **Where:** `internal/config/validate.go`: `filepath.Dir(d) == d` is tested on the raw string. `insideAny` then resolves each entry with `EvalSymlinks`.
- **Proof** (`internal_config__r4_attack_test.go`): `trusted_dirs` values of `"/."`, `"//"` and `"/tmp/.."` pass `Validate`. They resolve to `/`, so a symlinked secret pointing anywhere is accepted.
  - `FD_SECRETS_TRUSTED_DIRS` is also used to open the configuration file before any validation. It is validated afterwards through `applyEnv`, so `/` is caught, but the other spellings are not.
- **Impact:** an operator mistake silently disables the symlink restriction. The configuration file and the environment are trusted inputs, so this is not an attack by itself.
- **Fix:** check `filepath.Clean(d)` and the resolved `EvalSymlinks(d)` against the root, and validate the environment list with the same rule before `openChecked` uses it.

### R4-10. Low (residue of `c44646f`): a redacted AWS secret key's marker can begin a new match, so redaction is not stable and Build can refuse the value (CONFIRMED)

- **Where:** `internal/audit/secretscan.go`, the `aws-secret-access-key` pattern (`\baws(?:_|\b).{0,30}?(?:secret|…sk…).{0,30}?[A-Za-z0-9/+=]{40,}`) together with `dropMarkerOverlaps`.
- **Defect:**
  - The marker text `[REDACTED:aws-secret-access-key]` contains both `aws` and `secret`, so a marker can serve as the prefix of a new match on whatever run of 40 or more base64 characters follows it.
  - `dropMarkerOverlaps` cuts the marker out of that span but keeps the rest. Two things follow:
    - Text after a redacted key can be erased. `aws sk <KEY> <40 ordinary letters>` loses both runs, and a long `====` separator line after a key is removed entirely.
    - For some inputs, redaction stops while a match still remains, and `ScanSecrets` on the output still reports `aws-secret-access-key`.
- **Proof:**
  - `FuzzRedactString` at `2ef46f0` found the failing input in under 45 seconds. It is saved as `/tmp/fd-review4-attack/fuzzcorpus/FuzzRedactString/3d30f1e91f98eb28`, and the property "nothing a high-confidence pattern finds survives" fails on it.
  - `internal_audit__r4i_fuzzresidue_test.go` makes the input valid UTF-8 and replaces its control characters with spaces. The result is all ASCII apart from one U+FFFD: `aws sk` plus a space and a 42-character key-like run, then a long `=` run broken by runs of spaces. `Build` refuses that change value with `changes[1].after: matches secret pattern aws-secret-access-key`.
  - The simpler shapes in `internal_audit__r4j_test.go` build, but show the erased trailing text.
- **Impact:**
  - Only crafted or unusual input triggers it, so this is Low.
  - It is a principle 7 failure: a content-only refusal.
  - The package fuzz target fails, so the nightly fuzz run will report it.
- **Fix:**
  - A redaction marker must never be the start of a new match. Run the AWS secret pattern with the marker text masked out (replace each marker with a neutral placeholder of the same length before matching), instead of cutting markers out of spans afterwards.
  - Alternatively, use a marker kind without `aws` and `secret` in it.
  - Add the corpus file to `testdata`.

### R4-11. Info: the fencing-token doc says "per target", but epochs are per flight

`FencingToken`'s comment tells executors to remember "the highest epoch it has accepted per target". Every flight's epoch starts at 1, so an executor that keys by target object would reject a later flight that touches an object an earlier flight touched. **Fix:** document keying by (flight ID, target), or derive a token that is monotonic across flights.

### R4-12. Info: a hold keeps rollback armed only until the watch window ends

`watchVerdict` ends the watch with `OutcomeHeld` once `WatchComplete` is true. After that, a held canary is not evaluated again until it is released and promoted or rolled back. This matches the behavior for an eligible flight, so it is not a regression. The doc sentence "A hold … never disarms automatic rollback" should say "during the watch window".

### R4-13. Info: a cancelled watch leaves behind the read of a metrics source that ignores its context

When the caller's context ends, `readMetrics` returns without recording the outstanding read. A source that ignores cancellation leaks one goroutine for each `Watch` call made against it. The channel is buffered, so the goroutine ends if the source ever returns.

### R4-14. Info (documented, accepted): a literal `\u{XXXX}` cannot be told from Build's escape

`TestR4_LiteralEscapeIsIndistinguishable`: a name typed as the ASCII text `admin\u{200B}` and a name holding a real U+200B are stored identically, with the same `privacy.escapes` claim. `audit-ledger.md` states this. `CanonicalID` drops both forms, so the approval rules are not affected. A future fix could escape a literal `\u{` as `\\u{`, as is already done for `[REDACTED:`.

---

## (c) Checked and found sound

- **Logging decode:** the decoded text is never returned, `+` is literal outside queries, and three layers of `%25` nesting are caught.
- **Config trusted directories:** the target is opened with `O_NOFOLLOW` after resolving. Mode, owner, link count and parent directory are checked on the target. A trusted directory reached through a link still matches.
- **Flight:**
  - A held flight is evaluated every tick within the window.
  - A metrics read that times out counts as unknown for that tick, and the next tick reads afresh.
  - A preempt request that times out is cleared only if it is still the same actor's.
  - The reserved `system:` namespace applies to creators, approvers and operators.
  - The bridge refuses a resolver that maps a human into the system namespace.
- **flightaudit truncation:** `clean` cuts at 300 runes before `Build` redacts. Tested with `password=`, `api_key=` and `client_secret:` at every cut position from 4 to 16 characters into the value; the stored prefix was redacted every time.
- **Audit ledger:**
  - `Append` works on a parsed copy.
  - `Close` signs in two rounds and refuses everything except checkpoint notes from the start.
  - `Checkpoint` and `Tick` respect `closing`.
  - An idle ledger quiesces.
  - All pass under `-race`, 3 runs.
- **Audit claims:** markers are matched exactly, and a literal `[REDACTED:` is escaped. Claims are checked in both directions. Round-3 forged claims are refused.
- **ldapx structure:** an unescaped `;` is refused. `\,` and `+` in a leaf cannot change the number of compared RDNs.

## Dispositions

| Finding | Disposition | Fix commit | Proving test |
|---|---|---|---|
| R4-1 | Fixed (fail closed: ErrAmbiguousComparison) | e470eac | `TestAmbiguousNonASCIIComparison` |
| R4-2 | Fixed | 3f7c996 | `TestR4_2PlainLongChangeValueIsTruncated`, `FuzzR4BuildNeverRefuses` |
| R4-3 | Fixed | 3f7c996 | `TestR4_3And5UnsafeCharactersDoNotHideOrBlock`, `FuzzR4BuildNeverRefuses` |
| R4-4 | Fixed (fail closed: oversize marker) | fa82413 | `TestRound4OversizeFailsClosed`, `FuzzRedactionNeverLeaks` |
| R4-5 | Fixed | 3f7c996 | `TestR4_3And5UnsafeCharactersDoNotHideOrBlock` |
| R4-6 | Fixed | fa82413 | `TestRound4QueryBounded`, `TestRound4JSONReencodingBounded` |
| R4-7 | Fixed | fa82413, 3f7c996 | `TestRound4EmptyUserURLCredential`, `TestR4_7EmptyUserURLAndBareToken` |
| R4-8 | Fixed | 6596b97 | `TestCreateRejectsPresetRuntimeFields`, `TestLeaseEpochOverflowIsRefused` |
| R4-9 | Fixed | fa82413 | `TestRound4TrustedDirsRootSpellings`, `TestRound4IsRootPath`, `TestRound4WindowsVolumeRoots` |
| R4-10 | Fixed | 3f7c996 | `TestR4_10MarkerNeverStartsAMatch` |
| R4-11 | Fixed (docs) | 6596b97 | — |
| R4-12 | Fixed (held flights evaluated until resolved) | 6596b97 | `TestReleaseDuringHeldWatchEndsIt`, `TestHeldWatchKeepsEvaluatingAndRollsBackOnBreach` |
| R4-13 | Fixed | 6596b97 | `TestCanceledWatchesLeakAtMostOneReadPerFlight` |
| R4-14 | Accepted (documented in audit-ledger.md) | 3f7c996 | — |
