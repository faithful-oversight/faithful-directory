# Audit ledger: hashing, signing and verification

- Status: **[DRAFTED]** 2026-11-22. Describes the behavior of `internal/audit` as implemented. [Audit events](audit-events.md) defines the event envelope; this page defines how events are chained, signed and verified. Code: `internal/audit`, `cmd/fdirctl`.
- Audience: reviewers, auditors, and anyone writing an independent verifier. Section 11 lists a worked example you can check an implementation against.

Faithful Directory supports tamper evidence. It does not make an organization compliant. Control references appear by identifier only, and the identifiers in the catalog are marked pending verification.

## 1. What the ledger guarantees

Given a ledger export (events plus checkpoints) and the public checkpoint keys, a verifier that does not trust the writer can prove or refute these statements:

1. The events are contiguous: sequence numbers run 1, 2, 3 ... with no gap, repeat or reorder.
2. Each event commits to the one before it (`prev_hash`), so changing or removing an event changes every later hash.
3. Signed checkpoints commit to the hash at a given sequence number, so a rewrite of anchored history is detected without trusting the ledger writer.
4. Checkpoints form their own chain, so a deleted checkpoint is noticed.
5. Both the full form and the pseudonymized form of an event verify against the same chain (section 4).

It cannot prove that the events are complete (an event the application never logged is invisible), and it has the limits in section 9.

## 2. Files and records

The default store is two append-only JSON Lines files: `events.jsonl` and `checkpoints.jsonl`. One record per line, UTF-8, terminated by a line feed. The same format is the export format for audit.

- A record is a JSON object exactly as `internal/audit` writes it. The parser requires the record to equal its own re-serialization: unknown fields, duplicate keys, a key spelled in another case, a missing field and a redundant empty field are all errors. Whitespace and key order do not matter. This means what is stored, what is parsed and what is hashed are the same content.
- A line longer than 4 MiB, a blank line, and a final line without a terminator are errors (`ErrCorrupt`, `ErrTruncated`).
- `Append` serializes an event exactly once, with no HTML escaping (`<` costs one byte). It parses that text back with the strict reader, hashes what it parsed, and the store writes the serialization of that parsed event. An event that does not survive the round trip, or whose record would exceed 4 MiB, is refused before anything is written (`ErrInvalidEvent`, `ErrRecordTooLarge`); the ledger stays usable. `Build` returns an independent copy, so a caller that keeps and changes a map or slice cannot change the event afterwards. Typed nils in change values become absent values.
- Every list in an event is bounded (64 roles, reasons, policy IDs and data subjects; 32 approvals; 16 classifications and AMR values; 128 compliance IDs; 64 personal-data paths), each string is at most 2,048 bytes, and the canonical event is at most about 4 MiB.
- Files are created with mode 0600. On Unix the file store opens an existing file only if it is a regular file with no group or world permission bits, owned by the service user (or root), with a single hard link; it opens without following symlinks and makes these checks on the opened handle, so a swapped file is caught. It takes an exclusive advisory lock on both files, so one store owns a file set: a second store over either file fails with `ErrLocked`. A FIFO or directory is refused without blocking. On other platforms the store takes no lock, does not sync the directory, and refuses only a file that is not a regular file; the permission, ownership, symlink and hard-link checks do not apply, so the operator must ensure a single writer and protect the files.

Events carry an `integrity` object:

| Field | Meaning |
|-------|---------|
| `seq` | Position in the chain, starting at 1. |
| `prev_hash` | `hash` of the previous event; 64 zeros for the first. |
| `hash` | Hash of this event (section 4), 64 lower-case hex digits. |
| `checkpoint_id` | The newest checkpoint that existed when this event was written (the one with the highest `seq` below this event's `seq`), or empty if none. |
| `key_id` | The signing key in use. The verifier requires it to name a trusted key. |

## 3. Canonical JSON

Every hash and signature is computed over canonical JSON, produced by `audit.Canonicalize`. It follows RFC 8785 (JCS):

- No insignificant whitespace.
- Object members sorted by their names as sequences of UTF-16 code units (not UTF-8 bytes; the two orders differ for characters above U+FFFF).
- Numbers in ECMAScript `Number.prototype.toString` form (shortest round-trip, exponent rules as in the ECMAScript specification).
- Strings with minimal escaping: `"` and `\` escaped, control characters below U+0020 as `\b \t \n \f \r` or `\u00xx` in lower case, everything else literal UTF-8. Invalid UTF-8 is replaced with U+FFFD before output.

It is deliberately stricter than RFC 8785 in four ways, so that two readers cannot see different events behind one hash:

1. A duplicate object member name is an error.
2. Nesting deeper than 64 levels is an error.
3. A number whose magnitude exceeds 2^53 is an error, integer or not. Larger integers would be silently rounded and could make two identifiers hash alike. Carry such values as strings.
4. Trailing data after the value is an error.

`internal/audit/canonical_test.go` holds the vectors, including the RFC 8785 examples.

## 4. The event hash: the verification form

### 4.1 Rule

```text
hash = lower-case hex ( SHA-256 ( canonical JSON of the verification form ) )
```

The verification form is the event object with exactly three changes:

1. `integrity.hash` is set to the empty string `""`.
2. The value at every path listed in `privacy.personal_data` is replaced by its pseudonym token (section 4.2). A value that already is a token is left alone.
3. `privacy.pseudonymized` is set to `false`.

Nothing else is added or removed. Fields with empty values that the schema always writes (for example `"targets": null`) stay in the form, because the stored record is already exactly the written form (section 2).

### 4.2 Pseudonym token

```text
token = "fdpseud1:" + key_id + ":" + lower-case hex ( HMAC-SHA256 ( key, "fd.audit.pseudonym.v1" || 0x00 || canonical JSON of the value ) )
```

- `key_id` matches `[A-Za-z0-9._-]{1,64}`. The key is at least 32 bytes.
- The input is the canonical JSON of the value, so the string `"5"` and the number `5` give different tokens, and structured values (an IP endpoint object, say) are supported.
- The domain string keeps tokens separate from change-value fingerprints (`fd.audit.fingerprint.v1`) even if an operator reuses a key.
- Tokens are deterministic for a given key, so the same person gives the same token across events. This lets analysts correlate; it also means the key must be protected like a signing key.

### 4.3 Paths

`privacy.personal_data` is a list of dotted paths into the event. A segment is a field name, a canonical array index (`0`, not `00` or `+0`), or `*` for every element of an array. Paths must be rooted at one of: `actor`, `src_endpoint`, `dst_endpoint`, `targets`, `changes`, `authorization`, `message`, `status_detail`, `privacy.data_subjects`. No path may contain or equal another (wildcards count as matching any index). A path that points at nothing is skipped. Identifying and chaining fields (`schema`, ids, times, `action`, `status`, `integrity`, `compliance`, the rest of `privacy`) can never be declared personal.

### 4.4 Why this design

A plain hash of the stored bytes cannot survive pseudonymization, which changes the bytes. The spec requires that archived or exported events can have personal data replaced while the chain stays verifiable. Hashing the verification form makes the full event and any pseudonymized copy of it hash identically. The consequences, each covered by tests:

| Property | How it holds |
|----------|--------------|
| Both forms verify against one chain. | Both reduce to the same verification form. |
| A pseudonymized copy verifies with public keys only. | Its personal values are already tokens; no secret is needed. |
| A full-form event needs the pseudonymization key to verify. | The tokens must be recomputed. Without a key the verifier reports `pseudonym_key_required`. It never passes silently. |
| Changing a personal value changes the hash. | The token of the new value differs. In a pseudonymized copy, a forged token or plaintext also differs. |
| `privacy.pseudonymized` cannot lie. | It is excluded from the hash, so the verifier derives what it must be: true if and only if the event declares personal data, at least one path resolved, and every resolved value is a token. A mismatch is `pseudonymization_inconsistent`. |
| A caller cannot smuggle in an unverifiable value. | `Append` refuses an event in which any personal-data field already looks like a token. |

Cost: pseudonymization is irreversible without the original, and the privacy guarantee depends on the secrecy of the key (an attacker with the key can confirm guesses). Because tokens link equal values, pseudonymized data is still personal data under most privacy regimes; the point is minimization, not anonymization.

## 5. Checkpoints

A checkpoint is a signed statement that the ledger's hash at sequence `seq` was `hash`.

```json
{"schema":"fd.audit.checkpoint.v1","checkpoint_id":"<UUIDv7>","prev_checkpoint_id":"<UUIDv7, omitted on the first>","seq":2,"hash":"<event hash at seq>","time":"2026-11-22T12:00:02Z","key_id":"k1","alg":"Ed25519","signature":"<base64url, no padding>"}
```

### 5.1 Signed bytes

```text
signed bytes = "fd.audit.checkpoint.v1" || 0x0A || canonical JSON of the checkpoint without "signature"
```

`prev_checkpoint_id` is part of the signed object when present and absent when empty. The signature is Ed25519 over those bytes (Ed25519 is deterministic, so a vector is exact), written as base64url without padding. The verifier requires canonical encoding: a signature with padding or stray characters is rejected. The domain tag stops a signature made for a checkpoint from being valid for anything else the key signs.

### 5.2 Rules

- `checkpoint_id` is a UUIDv7, unique within the ledger. `seq` strictly increases. `time` never goes backwards (it may repeat; the writer clamps it after a clock step).
- `prev_checkpoint_id` names the preceding checkpoint. The first checkpoint has none (unless verification starts at an anchor, section 6.3).
- `time` is UTC.
- Events written after a checkpoint carry its `checkpoint_id`, so each event pins the checkpoint history that existed at that moment.
- A checkpoint is written every `CheckpointEvery` events (default 256), when events have waited `CheckpointInterval` (default 5 minutes, on the injected `Clock`; `Tick` and `Run` check it for a quiet ledger), on `Close`, and on demand. An `audit.checkpoint` event (the record an `OnCheckpoint` callback writes about a checkpoint) does not itself cause a checkpoint, and a tail made only of such notes is not worth one: an idle ledger writes nothing once its last real event is signed (a live verifier should allow one unanchored note, `--allow-unanchored 1`). If the signer is unavailable, events are still written and chained; the writer retries on the next append. Past `MaxUnanchored` events without a checkpoint (default `CheckpointEvery`) the writer fails closed (section 8). The limit counts every event after the newest checkpoint, notes included, because `Open` counts them all: an ordinary event that finds the tail at the limit signs a checkpoint first, while an `audit.checkpoint` note that would take the tail past the limit is refused with `ErrCheckpointOverdue` (it does not sign a checkpoint, so callbacks that write notes cannot feed each other). The next ordinary event signs the checkpoint that clears the tail. A run of notes followed by a crash therefore never leaves a ledger that `Open` refuses.
- `OnCheckpoint` runs after the ledger lock is released, once per checkpoint, strictly in checkpoint sequence order. A checkpoint is queued for delivery while the ledger lock is still held, so the queue order is the checkpoint order whichever goroutine delivers; a goroutine that stored nothing itself still drains what is queued, so work left by a panicking callback is delivered by the next call. `Append` never waits on the callback of another goroutine's checkpoint beyond the goroutine already delivering, which is unchanged. Calls never nest: a checkpoint stored while a callback runs is delivered after that callback returns, by the goroutine already delivering.
- `Close` works in two rounds. From its first moment `Append` refuses everything except `audit.checkpoint` notes, and `Checkpoint` and `Tick` return `ErrClosed` or do nothing. It signs the tail, delivers the callbacks (which may append their notes), then signs those notes and delivers again with all appends refused. Every stored event is therefore signed; the callback for the very last checkpoint cannot record a note about it.
- `Append` copies the caller's event first (marshal and strict parse) and validates, hashes and stores only that copy, so a caller that keeps changing its maps and slices cannot alter what was validated.

### 5.3 Keys

The writer talks to a `Signer` interface (`KeyID`, `PublicKey`, `Sign`), so the private key can live in an HSM, a cloud KMS or a separate key service, apart from the process that writes events. The in-memory `NewEd25519Signer` is for tests and small deployments. Rotation is a new `key_id`: old checkpoints stay verifiable with the old public key (`Config.TrustedKeys` for the writer, a key list for `fdirctl`), and a rotation is logged as `audit.key.rotate`.

**Retired keys have a validity window.** A key that has been replaced must not be able to sign checkpoints for the rest of the ledger's life, or whoever later steals it could extend a rotated ledger with checkpoints that verify. The verifier therefore takes a bound for each retired key (`KeyBound`):

| Field | Meaning |
|-------|---------|
| `LastSeq` | The highest checkpoint `seq` the key may sign. Set it to the `seq` of the last checkpoint the key signed. This is the robust limit: a checkpoint chooses its own `time`, so a thief of the key can pick any time that does not precede the previous checkpoint, but cannot sign a sequence number the ledger had not reached at the rotation. |
| `NotAfter` | The latest checkpoint `time` the key may sign, inclusive. Set it to the time of the rotation. It adds a second limit; it does not replace `LastSeq`. |

A checkpoint with a valid signature from a bounded key beyond either limit fails with `checkpoint_key_retired` (the failure names the field, `key_id` for `LastSeq` and `time` for `NotAfter`, and never quotes a key). A bad signature is still reported as `checkpoint_bad_signature`, and a bound is checked only after the signature verifies. Bounds go in `Config.TrustedKeyBounds` for `Open`, in `VerifyOptions.KeyBounds` for `Verify` and `Verifier`, and as `last-seq=N` and `not-after=TIME` on a key-list line for `fdirctl` (section 10).

**Migration and compatibility.** A config with `Config.TrustedKeys` and no bounds keeps working with no change, and is no longer unbounded: `Open` sets `VerifyOptions.CurrentKeyID` to its signer's key ID, and a retired key with no explicit bound may not sign a checkpoint that follows the first one the current key signed. Rotation is one way, so an honest ledger never breaks that rule, including a chain of several rotations. The implicit rule is weaker than a bound: until the current key has signed its first checkpoint, a retired key is still accepted at any sequence number, and afterwards a retired key is refused only where it follows that first checkpoint. Set `LastSeq` for each retired key once its last checkpoint is known. An explicit bound replaces the implicit rule for that key, which is how an operator accepts a history that really went back to an older key (a rotation that was rolled back). `Open` refuses a bound on an unknown key (a typo would leave the key unbounded), on the signing key, or one that sets neither limit. A stand-alone verifier, `fdirctl` included, has no notion of the current key, so it applies only the bounds it is given: **a key-list line with no bound trusts that key at every sequence number**, and a single PEM key cannot be retired at all (it stands for the one key that signs everything).

## 6. Verification algorithm

`audit.Verify` (in memory) and `audit.Verifier` (streaming, used by `fdirctl`) implement it. Input: events in stored order, checkpoints in stored order, public keys by `key_id`, an optional pseudonymization key, an optional anchor.

### 6.1 Static checks on checkpoints

For each checkpoint, in order:

1. `schema` is `fd.audit.checkpoint.v1`; `checkpoint_id` is a UUIDv7 not seen before; `seq` is at least 1; `hash` is 64 lower-case hex digits; `time` is present and UTC.
2. A public key exists for `key_id` (or one bare key was supplied for every ID), and the Ed25519 signature over the signed bytes verifies.
3. If the key has a bound (section 5.3), `seq` is not above `LastSeq` and `time` is not after `NotAfter`. With a current key set (`Open` does), a retired key that has no bound must not follow the current key's first checkpoint.
4. If there is a previous checkpoint: `seq` is greater, `time` is not earlier, and `prev_checkpoint_id` names it. If there is none: `prev_checkpoint_id` is empty (unless an anchor is given).

### 6.2 Events

For each event, with `expected` starting at 1 and `prev` at 64 zeros:

1. Shape: `schema` is `fd.audit.v1`; `seq` at least 1; `prev_hash` and `hash` are 64 lower-case hex.
2. `seq == expected`. Otherwise: equal to the previous `seq` is `seq_duplicate`; lower is `seq_order` (replayed or reordered); higher is `seq_gap` (events missing).
3. `prev_hash == prev`.
4. `integrity.key_id` names a trusted key (it is not required to equal the next checkpoint's key, because a key may rotate between an event and the next checkpoint). Recompute the hash from the verification form. If personal data must be tokenized and no key was given, fail `pseudonym_key_required`. If the result differs from `hash`, fail `hash_mismatch`.
5. `privacy.pseudonymized` equals the derived value (section 4.4).
6. `checkpoint_id` equals the ID of the newest checkpoint whose `seq` is lower than this event's `seq` (or empty if none).
7. Set `expected = seq + 1`, `prev = hash`.

### 6.3 After the last event

For each checkpoint: `seq` must not exceed the last event's `seq` (otherwise events were removed from the end: `checkpoint_beyond_end`), and `hash` must equal the verified hash of the event at that `seq` (`checkpoint_hash_mismatch`).

With an anchor `(seq, hash)` verification starts mid-chain: the first event must have `seq` one greater and `prev_hash` equal to the anchor hash. Use it for archives split into parts; the anchor must come from a trusted source such as an earlier checkpoint.

### 6.3a Anchoring policy

Verification is strict about the tail by default. After the cryptographic checks pass:

1. If a trusted head (`SEQ:HASH`) was given, the ledger must hold exactly that event (`trusted_head_missing`, `trusted_head_mismatch`).
2. If a minimum checkpoint sequence was given, the newest checkpoint must cover at least that (`checkpoint_too_old`).
3. The number of events beyond the newest checkpoint (or the anchor) must not exceed the allowed tail, which is **zero** unless the operator says otherwise (`unanchored_tail`). A ledger with no checkpoints at all is a tail of every event, so it fails. A trusted head that the ledger holds anchors the chain up to it, as a signature would, so a head at the tip needs no allowance.

`audit.VerifyOptions` carries `ExpectHead`, `MinCheckpointSeq` and `AllowUnanchored`; `fdirctl` exposes them as `--expect-head SEQ:HASH`, `--min-checkpoint-seq N` and `--allow-unanchored N`. `Ledger.Open` applies the same rules with `Config.TrustedHead` and `Config.MaxUnanchored` as the allowance, which defaults to one checkpoint interval (`CheckpointEvery`): the service never starts from more unsigned events than it would itself leave behind, so it does not sign over a ledger that was rewritten together with its checkpoints unless that ledger is tiny. A ledger longer than the allowance with no checkpoints is refused (`seq` greater than `CheckpointEvery` and no checkpoint).

`Config.RequireTrustedHead` is for production: `Open` fails with `ErrTrustedHeadRequired` unless `Config.TrustedHead` is set. The head comes from a copy held off the ledger host, for example the newest `audit.checkpoint` event in the SIEM. A head with `Seq` 0 says "this ledger is new"; the store must then be empty. Without a head, whoever can write the ledger files can replace the ledger and its checkpoints within the allowance, and the service then signs over the replacement. `Close` signs a checkpoint over any unsigned events, so a clean shutdown leaves no tail.

**Single bare key.** A PEM `--pubkey` stands for exactly one key ID: `--key-id`, or the key ID of the first checkpoint (the first event if there are no checkpoints). Every checkpoint and event must carry that ID, so an event naming some other key fails (`event_unknown_key`) even though a bare key cannot tell IDs apart by itself.

### 6.4 Result

The verifier reports the first failure only, with its kind, the zero-based position of the event or checkpoint, the sequence number, the event ID, the JSON path of the field, and a short detail that never quotes personal or secret values. Event failures are reported before checkpoint failures, so the lowest-position problem in the event chain wins. On success it reports counts, the first and last sequence, the head hash, the newest checkpointed sequence and the number of events after it.

| Kind | Meaning |
|------|---------|
| `bad_structure` | Event shape is wrong, or it cannot be canonicalized. |
| `seq_gap`, `seq_duplicate`, `seq_order` | Events missing, repeated, or out of order. |
| `prev_hash_mismatch` | The link to the previous event is broken. |
| `hash_mismatch` | The event content differs from what was hashed. |
| `pseudonym_key_required` | A full-form event needs the pseudonymization key. |
| `pseudonymization_inconsistent` | `privacy.pseudonymized` disagrees with the tokens. |
| `checkpoint_reference` | An event names the wrong checkpoint: one was removed, added or altered. |
| `checkpoint_bad_structure` | A checkpoint is malformed or repeats an ID. |
| `checkpoint_unknown_key` | No public key for the checkpoint's `key_id`. |
| `checkpoint_bad_signature` | The signature does not verify. |
| `checkpoint_key_retired` | A retired key signed a checkpoint beyond its bound (`LastSeq` or `NotAfter`), or, under `Open`, after the current key's first checkpoint. |
| `checkpoint_order` | Checkpoint `seq` or `time` goes backwards. |
| `checkpoint_chain` | `prev_checkpoint_id` does not name the preceding checkpoint. |
| `checkpoint_beyond_end` | A checkpoint covers an event that is not in the ledger. |
| `checkpoint_hash_mismatch` | A checkpoint's hash differs from the event hash at its `seq`. |
| `checkpoint_unknown_event` | A checkpoint covers an event outside the verified range (anchor mode). |
| `event_unknown_key` | An event's `integrity.key_id` is not a trusted key. |
| `unanchored_tail` | More events lie beyond the newest checkpoint than the allowed tail (default 0), including a ledger with no checkpoints. |
| `checkpoint_too_old` | The newest checkpoint covers less than `--min-checkpoint-seq`. |
| `trusted_head_missing`, `trusted_head_mismatch` | The ledger lacks, or holds a different event at, the trusted head. |

## 7. Pseudonymized exports

`audit.Pseudonymize(event, pseudonymizer)` returns a copy with the declared personal values replaced by tokens and `privacy.pseudonymized` true; integrity fields are untouched. Applying it again changes nothing. An event with no declared personal data comes back unchanged. A pseudonymized copy verifies with public keys only (`fdirctl audit verify` without `--pseudonym-key`); the report says how many events were verified in pseudonymized form.

### Personal data, secrets and the minimal profile

`privacy.personal_data` paths must point at string fields (or at any value under a change's `before` or `after`): replacing a port, a flag or a whole object by a token would change its type. The builder derives paths for the identifiers and names of people (actor `uid`, `sid`, `name`, `upn`, `domain`; `on_behalf_of` and `delegated_by`; approvers; user targets; data subjects), the source `ip`, `hostname`, `user_agent` and `device_id`, and the free-text fields `message`, `status_detail` and `authorization.justification`, which are pseudonymized as whole fields. System and service actor IDs and the reserved anonymous actor are not personal data. A list is limited to 64 paths and checked for overlap in O(n log n) with one reported error.

The `minimal` destination profile never emits personal plaintext: every value at a declared personal-data path is dropped unless it is already a pseudonym token. For a third-party analytics destination, pass `Pseudonymize(e)` to the encoder to keep linkable tokens; passing the full event drops those fields.

Secrets are redacted, never recorded, and never block the action. A change to an attribute is redacted outright (values dropped, name and operation kept) when its normalized name (trimmed, lower-cased, `;options` and `oid.` removed, known OIDs such as `1.2.840.113556.1.4.90` mapped to names) is in the secret set or looks like a credential (it contains `passw`, `pwd`, `secret`, `credential`, `recovery`, `token`, `key`, `otp`, `trustauth`, `initialauth`, `pkcs12` and similar, with a short list of known metadata attributes excepted); an OID this package cannot name is treated as secret. The secret set includes `trustAuthIncoming`/`Outgoing`, `initialAuthIncoming`/`Outgoing`, the LSA secret values `currentValue` and `priorValue`, `userPKCS12` and `temporaryAccessPass`.

For text, `Build` transforms and records; it does not reject. The rule is: never refuse an event for its content, refuse only for its structure. Every string (and every member name inside a change value) goes through these steps, in this order:

1. A literal `[REDACTED:` is written `[REDACTED\:`, so only `Build`'s own markers look like markers (recorded as escape kind `marker`).
2. **Secrets are replaced** by `[REDACTED:<kind>]`, by the rules of the field's class (below). Detection reads a view of the text without control, bidirectional and invisible characters (including the joiners U+200C and U+200D and the variation selectors, which stay in the stored text, and the combining grapheme joiner, Mongolian variation selectors, Hangul fillers and braille blank, which are escaped) (raw, or already written as escapes; line breaks become one space), so `pass<soft hyphen>word=` is the keyword it looks like and `password=` followed by a line break or NUL hides nothing. A span found in the view is mapped back and replaces everything it covers in the original, unsafe characters inside it included. `Validate` reads the same view, so Build and Validate agree. A redaction marker is never the start of a match (the AWS key pattern masks markers before it runs), and markers do not nest. Only the matched span changes; text outside it is never touched. Scanning is one pass over the string with constant work per keyword, so there is no budget of matches that decoys can use up.
3. **Unsafe characters are escaped** as visible `\u{XXXX}` (upper-case hex, at least four digits): control characters (C0, C1, DEL), bidirectional controls (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C), the line and paragraph separators U+2028 and U+2029, and invisible format characters (`U+200B` to `U+200F`, `U+2060` to `U+2064`, `U+FEFF`, `U+00AD`, other category Cf, tag characters). The zero-width non-joiner and joiner (U+200C, U+200D) stay literal because names in several scripts need them; CEF and LEEF still write a space for them. Change values keep tab, line feed and carriage return (configuration text); everything else is one line.
4. **Truncation comes last.** A change value over 4 KiB is cut (never inside a marker, and a cut that is structured text is scanned again) and `Build` always keeps that cut, even when nothing else in the event changed with the SHA-256 of the full transformed value, so what is hashed is what would have been stored and a secret cannot straddle the cut. Prose and display names (`message`, `status_detail`, `authorization.justification` and every `name` under `actor`, `targets` and approvals) are cut to their limit the same way, whatever their length on input, and recorded as escape kind `truncated`; the cut never falls inside a marker or an escape, and the cut text is scanned again until it is stable, because a cut can create a match the whole text did not have (a key ID or hash that needs a boundary after it, a date cut short). A field cut before it was read is recorded as `truncated` only when the stored text still reaches its limit. Identifiers, distinguished names and enumerations are structure: one that is too long is refused.

Field classes decide which patterns apply:

- **Identity fields** (everything under `targets[]` and `actor`: names, distinguished names, UIDs, UPNs) take only patterns that delimit themselves: JWT, PEM header, GitHub and Slack tokens, `Bearer` and `Basic` credentials. `CN=pwd=x,OU=Tier0` is a name, not an assignment, and an AWS key ID pattern does not apply (a group whose name is `ASIA` followed by 16 capitals and digits is still a group; the case is in `review_round3_test.go`). A secret in a name that no pattern delimits is therefore kept; that is the cost of not letting a name rewrite itself.
- **Value fields** (change values, attribute names, everything else) take all high-confidence patterns: PEM private keys, JWTs, AWS keys, NTLM and LM hashes, `Basic` and `Bearer`, URL passwords (an empty user name, as in `redis://:secret@host`, included), and `key=value` or `key: value` with a credential word as the key (any name that ends in `token` counts: `AWS_SESSION_TOKEN`, `csrf_token`; `tokens=` does not). A bare value ends at a space, a quote or the start of the next DN component (`,CN=`). A quoted value with spaces is replaced whole up to 32 bytes; a longer one loses only its first word. A PEM key is replaced from its header through its footer; with no footer, only the header and the legacy `Proc-Type`/`DEK-Info` lines and base64 lines that follow it. Dates, times and durations (`2026-12-31T23:59:59Z`, `42.00:00:00`, `P90D`) are never taken for passwords.
- **Free text** (`message`, `status_detail`, `authorization.justification`) takes everything above plus the low-confidence password-phrase heuristic (temporary password X issued, the password is X), which skips words inside identifiers and anything shaped like an address, URL, GUID, hash, SID or DN.
- **Defense in depth:** `Validate` applies the same class rules to a hand-built event and rejects what a pattern still finds (`ErrSecretDetected`, a path and a pattern name, never the value), and rejects control, bidirectional and invisible characters that were not escaped.

Each change is recorded in `privacy.redactions` (secrets) or `privacy.escapes` (everything else), arrays omitted when empty and with one shape:

```json
"privacy": {
  "redactions": [ { "path": "message", "kind": "password-phrase" }, { "path": "changes[2].after", "kind": "jwt" } ],
  "escapes": [ { "path": "targets[0].name", "kind": "invisible" }, { "path": "message", "kind": "control" } ]
}
```

`path` is schema fields joined by dots and list positions in brackets (`message`, `targets[0].name`, `changes[0].attribute`, `changes[2].after`); inside a change's `before` or `after` it stops at that value, so no member name or content reaches a list, and any path below a value is refused by `Validate`. Redaction `kind` is one of `jwt`, `pem-private-key`, `aws-access-key-id`, `aws-secret-access-key`, `bearer-token`, `github-token`, `slack-token`, `url-credentials`, `secret-json-member`, `secret-assignment`, `ntlm-hash-pair`, `empty-lm-hash`, `named-nt-hash`, `basic-auth`, `password-phrase`, `secret-member-name` or `overflow`. Escape `kind` is one of `control`, `bidi`, `invisible`, `line-separator`, `marker`, `truncated` or `overflow`. Entries are unique, sorted by path then kind, and at most 1,024 per list; past that a list ends with `{"path":"$","kind":"overflow"}`. A region matched by several patterns is recorded once, under the widest. Both lists are part of the hashed event.

The lists are derived from the final text, and `Validate` checks them against it: every entry must name a path that shows a marker (or escape) of that kind, and every exact marker must have an entry. Markers are recognized exactly (`[REDACTED:` and lower-case letters and dashes and `]`); anything that only resembles one is ordinary text and is scanned. A `truncated` entry can only be checked for plausibility (the string is close to its limit). An escape that a person typed literally (`\u{200B}`) is indistinguishable from one `Build` wrote, and is listed as if it were; a later version could write a literal `\u{` as `\\u{`, as `[REDACTED:` already is. `CanonicalID` drops both forms, so approval rules are not affected.

The scanners are heuristics and a safety net, not a license to put secrets in messages.

Approval rules compare identifiers in canonical form (`audit.CanonicalID`: trimmed, GUID braces and `urn:uuid:` removed, letters case-folded, and with invisible, control and bidirectional characters and their `\\u{XXXX}` escapes removed), so `U-ADMIN`, `u-admin` with a trailing space and an upper-case GUID are the same person as the actor, the person acted for (including `delegated_by`), a data subject or another approver.

The secret scan runs in `Build` and in `Validate`, and `Append` runs `Validate` before it takes the ledger lock; the lock covers sequencing, hashing and writing only. Scan cost is linear in event size (about 1 MB per second on a hostile event). `Validate` refuses an event over the size limit before it scans it. `Build` reads at most four times the limit of each prose field or display name, cutting the input to that bound before it redacts or escapes, so its cost does not grow with an over-limit field and delays only the caller that sent the event.

### Retention profiles

`audit.LookupRetention` and `RetentionSchedule.Resolve` implement the profiles of [audit events](audit-events.md) section 5 as data (`internal/audit/retention.go`): `max` (default; 93 days online, 13 months online or nearline, 7 years archive, pseudonymize after 13 months), `pci` (12 months), `hipaa` (6 years), `nydfs` (5 years), `cjis` (1 year) and `gdpr-minimal` (12 months, pseudonymize after 93 days). A privacy request event is kept at least 24 months under every profile, and an event under legal hold has no purge date and is never purged. The periods are working defaults pending confirmation by the customer's compliance owner. The code resolves dates; it does not purge anything.

### SIEM encodings

`EncodeOCSF`, `EncodeCEF` and `EncodeLEEF` render an event for a destination, each in the `full` or `minimal` profile. All three derive from the same event and never add a field that the event does not hold. `minimal` drops free text (message, status detail), names, host names and user agents; identifiers, outcomes, controls and the ledger hash stay.

CEF escapes header fields (`\\`, `\|`) and extension values (`\\`, `\=`, line breaks as `\n` and `\r`), so delimiters and line breaks survive a round trip. LEEF 2.0 has no value escaping, so `EncodeLEEF` sanitizes instead: it declares the tab delimiter in the header (`x09`), and any delimiter, control character or Unicode line separator inside a value becomes a space. That is lossy by design; a consumer that needs exact text should read the OCSF form. LEEF header fields use the same `\\` and `\|` convention as CEF, which LEEF 2.0 does not define but common parsers apply.

## 8. Failure behavior

The ledger fails closed for forward work: if it cannot record an event, the caller must not perform the action that event describes. A safety action that undoes or contains a change already made, such as a rollback or a hold, is the exception. It still proceeds when the ledger cannot record its event, and the caller returns the ledger's error alongside the safety action's result. Refusing a rollback because the audit sink is down would leave the unaudited change in place, which is worse than an audit gap that is reported. The flight runner implements this rule and its invariant test checks it. See `internal/flight/doc.go` and the attempt, completion and abort rules in [audit events, section 4.1](audit-events.md#41-flight-attempts-completions-and-aborts).

| Situation | Behavior |
|-----------|----------|
| Event invalid, sealed, pseudonymized, or secret-bearing | `Append` returns `ErrInvalidEvent` (or `ErrAlreadySealed`); nothing is written. Errors name field paths, never values. |
| Store write fails (disk full, I/O error, short write) | `Append` returns `ErrPersist`; the head does not move. The ledger refuses all later appends (`ErrLedgerFailed`), because the file may now end in a partial line. Recovery is to reopen the ledger, which re-verifies everything. |
| `Close` | Refuses new appends (except checkpoint notes) at once, signs a checkpoint over any unsigned events and over the notes the callbacks wrote, closes the store; later appends and `Checkpoint` return `ErrClosed`. |
| Checkpoint signing fails | The event is already stored and chained. `CheckpointErr` exposes the error; the next append retries. After `MaxUnanchored` events without a checkpoint (checkpoint notes included), `Append` returns `ErrCheckpointOverdue` and writes nothing. An ordinary event first tries to sign a checkpoint; a checkpoint note is refused without trying. |
| Checkpoint write fails | As a store write failure: the ledger fails closed. |
| Process crashes mid-write | The file may end in a partial last line. `Open` refuses it (`ErrTruncated`) and refuses any store whose chain does not verify (`ErrChainInvalid`), including bad signatures and unknown checkpoint keys. |
| Operator recovery | `RepairTruncatedTail` removes only an unterminated final line, which was never acknowledged to a caller, and reports the bytes removed. It is an explicit step, to be run while nothing has the store open (it takes the file lock). Complete records are never touched, and the reopened ledger re-verifies. It reads the file backward in 64 KiB blocks (int64 offsets) to find the last newline, so its memory use is one block however large the file is, then truncates after that newline and syncs. |
| Second writer | The file store holds an exclusive advisory lock on Unix and returns `ErrLocked` to a second opener. On other platforms the operator must ensure one writer. |
| Clock steps back | Checkpoint times are clamped to the previous one; event times are whatever the caller set (the envelope carries `time_sync`). |

Each record is written with a single write call followed by `fsync`, and the file's directory entry is synced when the file is created. The store never rewrites, truncates or reorders a file it has open.

## 9. Threat model and limits

**Detected** (given trusted public keys): editing an event; deleting, inserting, duplicating or reordering events; replaying an old event; truncating the ledger below a checkpoint; editing, deleting, reordering or forging checkpoints; swapping the checkpoint key for another; recomputing every hash after an edit in anchored history (the signed checkpoint no longer matches); tampering with a pseudonymized copy; falsely marking a full event as pseudonymized or the reverse.

**Not detected, by design or by the limits of the technique:**

1. **Rewriting after the last anchor by someone who can write the files.** Events after the newest checkpoint are chained but not signed. An attacker with write access can replace or drop them, and recompute the hashes (the hash has no secret). Because that tail proves nothing, verification **fails by default** when any event lies beyond the newest signed checkpoint, and when there are no checkpoints at all (which is what a forger who deletes every checkpoint and recomputes the chain produces). An operator accepts a known short tail explicitly (`--allow-unanchored N`); `Ledger.Open` accepts up to `MaxUnanchored` (one checkpoint interval by default, 256 events), and checkpoints on `Close` and on a timer keep the real tail short. Mitigation for the accepted tail: frequent checkpoints, and shipping checkpoints out of reach of the writer.
2. **Deleting the tail up to a checkpoint, or rewriting the ledger together with its checkpoints within the allowed tail.** If an attacker removes the newest events and keeps every remaining checkpoint covering a retained event, the shorter ledger verifies on its own, as does a forged ledger that fits the allowance. Only a record held off the ledger host closes this: ship each `audit.checkpoint` event (its `seq` and `hash`) to the SIEM, a write-once archive or an external anchor, and verify with `--expect-head SEQ:HASH` (or `Config.TrustedHead`), and with `--min-checkpoint-seq` when you only know how far the ledger had got. Without such a record these two attacks are undetectable by any offline check of the files alone; the `fdirctl` report prints a warning when no expected head was given.
3. **An attacker who holds the signing key** can rewrite history and re-sign. A retired key is bounded (section 5.3), so an attacker who holds only a retired key cannot sign checkpoints past its bound; with no bound configured they are limited to the window before the current key's first checkpoint. This is the stated limit in the threat model (T2). The key is kept apart from the writer (HSM, KMS or key service) so that compromising the application host does not yield it.
4. **An attacker who holds the pseudonymization key** can confirm guesses of personal values and, on full-form events, forge personal fields consistently. They cannot change anything the verification form covers without the signing key once a checkpoint covers it.
5. **Omission.** Nothing detects an action that was never logged. Fail-closed writes make a skipped log a skipped action, but only for code paths that call `Append`.
6. **Metadata.** Event sizes, counts and timing are visible. Event `time` is as honest as the host clock; checkpoint times are signed by the writer's clock, not a trusted time source.
7. **Denial of service.** Anyone who can fill the disk or lock the files stops the ledger. It fails closed for forward work, so this stops new audited actions rather than hiding them. Safety actions such as a rollback or a hold still proceed, and the ledger error is reported with them (section 8).

The ledger does not hide the existence of personal data in the full form; protect the files and exports with the controls in [audit events](audit-events.md) section 5.

## 10. Operating notes

```text
fdirctl audit verify --events events.jsonl --checkpoints checkpoints.jsonl --pubkey keys.txt \
    [--pseudonym-key key.hex --pseudonym-key-id pk1] [--anchor-seq N --anchor-hash HEX] \
    [--expect-head SEQ:HASH] [--min-checkpoint-seq N] [--allow-unanchored N] [--key-id ID]
```

- `--pubkey` takes a PEM Ed25519 public key (trusted for one key ID: `--key-id`, or the first checkpoint's; every record must carry it) or a text file of lines `<key_id> <32-byte key as hex or base64> [last-seq=N] [not-after=RFC3339]`; `#` starts a comment. Use the list form when you have rotated keys, and bound every retired key: `last-seq=N` is the last checkpoint `seq` it signed, `not-after` the time it was retired. Each option may appear once. A line with no bound trusts the key at every sequence number. `--key-id` applies only to a PEM key, which is one key with no bound, so it takes no bound option.
- `--expect-head` is the newest `seq` and `hash` that a copy held off the ledger host recorded; `--min-checkpoint-seq` requires a checkpoint at least that far; `--allow-unanchored` (default 0) is how many newest events may lie beyond the last checkpoint. See section 6.3a.
- `--pseudonym-key` is the key as hex or base64 text. It is only needed for full-form events that declare personal data.
- Exit codes (the portfolio table, shared with `faithful-directory`): 0 verified; 1 verification failed (the report names the first problem); 2 usage error; 3 an input could not be read or parsed, or the run was interrupted; 4 internal error. Any nonzero code means the ledger was not verified; a truncated or corrupt file exits 3.
- An export with no events and no checkpoints is an input error, not a pass.
- The verifier streams the events file, so memory does not grow with ledger size. It never writes.

## 11. Test vectors

`internal/audit/testdata/golden` holds a small deterministic ledger: `events.jsonl` (3 events), `checkpoints.jsonl` (1 checkpoint, at `seq` 2), and `public-key.txt`. Fixed clock, entropy and keys. `TestGoldenLedger` fails if the code stops producing these files byte for byte, and checks that they verify in both forms. The pseudonymization key is not stored; it is the 32 bytes 100, 101, ... 131 with key ID `pk1` (`python3 -c 'print(bytes(range(100,132)).hex())'` writes it as hex).

```text
fdirctl audit verify --events internal/audit/testdata/golden/events.jsonl \
    --checkpoints internal/audit/testdata/golden/checkpoints.jsonl \
    --pubkey internal/audit/testdata/golden/public-key.txt \
    --pseudonym-key key.hex --pseudonym-key-id pk1 --allow-unanchored 1
```

Expected: `OK`, 3 events, 1 checkpoint covering `seq` 2, head hash `84f2167e529428c3ad5563fb26e6e73a1a24b0c31ad3bb7bb81428fe114a06f2`, one event after the newest checkpoint (accepted only because of `--allow-unanchored 1`; without the flag the command fails with `unanchored_tail`).

Selected values:

| Item | Value |
|------|-------|
| Event 1 `hash` | `5b71aaa073a448271e287eef808f5938aaaa35725485a37c3cf6bcc33fa623e4` |
| Event 2 `hash` | `ad9191fa5975ac167110cdf58c02676ba698b40d66f0d3597afd2e4907a95ace` (also the checkpoint's `hash`) |
| Token of the string `"Ada Admin"`, key ID `pk1` | `fdpseud1:pk1:3d974a717af16471738683b0fba19c17e9aee6e39af5862285278ec08588cdab` |
| Checkpoint public key `k1` (hex) | `00d05a1d1ea251396d557afbd4588b3c6d99dbeb972fed10a32562ea26dcdcfa` |

The signed bytes of the checkpoint (a line feed follows the tag):

```text
fd.audit.checkpoint.v1
{"alg":"Ed25519","checkpoint_id":"01a20320-a9d0-7676-ade3-9c5f16ca833d","hash":"ad9191fa5975ac167110cdf58c02676ba698b40d66f0d3597afd2e4907a95ace","key_id":"k1","schema":"fd.audit.checkpoint.v1","seq":2,"time":"2026-11-22T12:00:02Z"}
```

The signature in `checkpoints.jsonl` is `Qz8KgKGQyEgHw5mzcBPF-fBnK5K1a2_Oe1OJWAtdJmCAXvH40sSY83EgkxQC9cIQGyOmqwkrk0uVQn5v-0AdDw`.

The verification form of event 1 (3,079 bytes of canonical JSON; its SHA-256 is event 1's `hash`). The twelve tokens replace the values at `actor.name`, `actor.uid`, `actor.upn`, `message`, `privacy.data_subjects.*` (one value), `src_endpoint.device_id`, `.hostname`, `.ip` and `.user_agent`, `targets.0.dn`, `.name` and `.uid`; `integrity.hash` is empty and `privacy.pseudonymized` is false:

```json
{"action":"user.create","activity_id":1,"activity_name":"Create","actor":{"auth":{"amr":["pwd","otp"],"assurance":"aal2","method":"password+totp","mfa":true},"name":"fdpseud1:pk1:3d974a717af16471738683b0fba19c17e9aee6e39af5862285278ec08588cdab","session_uid":"sess-1","tier":"0","type":"user","uid":"fdpseud1:pk1:3d3b0a8e66a1a3234f6d0ed803b014ea46b32b9fb49ee1ca34855bc9e60316de","upn":"fdpseud1:pk1:651f6ce7c67f4cc6b3bad25ccf72388e194dff8c9e84dae1b626454a803e4f32"},"authorization":{"break_glass":false,"decision":"allow","policy_ids":["pol-1"],"reasons":["policy permits"],"self_approval":false,"sod_checked":true},"changes":[{"after":"New Name","attribute":"displayName","before":"Old Name","operation":"replace"}],"class_name":"Account Change","class_uid":3001,"compliance":["CJIS-6.1:AU-3","CJIS-6.1:AU-3(1)","HIPAA-SR:164.312(b)","ISO-27001-2022:A.8.15","NIST-800-171r3:03.03.02","NIST-800-53r5:AU-2","NIST-800-53r5:AU-3","NIST-800-53r5:AU-3(1)","NYDFS-500-2023:500.6(a)","PCI-DSS-4.0.1:10.2.1.2","PCI-DSS-4.0.1:10.2.1.5","PCI-DSS-4.0.1:10.2.2","SOC2-TSC-2017r2022:CC6.1","SOC2-TSC-2017r2022:CC6.2","SOC2-TSC-2017r2022:CC7.2","SOX-PCAOB-AS2201:B28"],"correlation":{"correlation_uid":"FD-224666731786"},"dst_endpoint":{"hostname":"dc1.corp.example","ip":"192.0.2.53","service":"ldaps","tenant":"corp"},"duration_ms":42,"event_id":"01a20320-a5e8-7d73-aae6-9f5d10cc813f","integrity":{"hash":"","key_id":"k1","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","seq":1},"message":"fdpseud1:pk1:a2961ed379f26df8987c665f264ee47b4195cd2c8117cb09af873eb10c3ee5fb","observed_time":"2026-11-22T12:00:01Z","observer":{"deployment_id":"dep-1","location":"site-a","node_id":"node-1","product":"Faithful Directory","version":"0.0.0-test"},"privacy":{"data_subjects":["fdpseud1:pk1:afd20af94ab5814b5575037142b4a7d7a52ed0ad45ef8af179c867f4bea61e65"],"legal_hold":false,"personal_data":["actor.name","actor.uid","actor.upn","message","privacy.data_subjects.*","src_endpoint.device_id","src_endpoint.hostname","src_endpoint.ip","src_endpoint.user_agent","targets.0.dn","targets.0.name","targets.0.uid"],"pseudonymized":false,"purpose":"access_management","retention_class":"standard"},"schema":"fd.audit.v1","severity":"Low","severity_id":2,"src_endpoint":{"device_compliant":true,"device_id":"fdpseud1:pk1:dd43908e1ad5caef579173a13c5fe3c4a2abca8f2a6430598bb518df174d5006","hostname":"fdpseud1:pk1:dd8d7143ecff6a3dbf130a733fff5b89096ec95eb73f6e130f31f1f1f21fa012","ip":"fdpseud1:pk1:9cc9cead3b232ab641292faa0849b0817a9a9299956c9ac617bd3da694326c21","port":44321,"user_agent":"fdpseud1:pk1:b7c103fdb78d57eae297414481fa4ddd91473b7242e8ec321992335c7c56b40c"},"status":"success","targets":[{"directory":"ad","dn":"fdpseud1:pk1:56615301e37a775301bd7f29e03cdee1ad37604a80b8b2dcf65f69f72c508dfc","name":"fdpseud1:pk1:708b0d76137040b2f01725cc0ffd2a9bce7204445e7067929af1f0e078561e7a","type":"user","uid":"fdpseud1:pk1:afd20af94ab5814b5575037142b4a7d7a52ed0ad45ef8af179c867f4bea61e65"}],"time":"2026-11-22T12:00:01Z","time_sync":{"offset_ms":2,"source":"ntp","synced":true}}
```

## 12. Decisions for review

1. **Hash of the verification form, not of stored bytes** (section 4). It is what lets pseudonymized copies verify. The alternative, storing a second "pseudonymized hash" per event, doubles the chain and still needs the key.
2. **The pseudonymized flag is outside the hash but derived.** A flag that is hashed would differ between forms; a flag that is not checked could lie. Deriving it from the tokens is the middle path.
3. **No secret in the hash.** The chain is unkeyed so that anyone can verify the non-personal content. The price is limit 1 in section 9; signed checkpoints, not the chain, defend anchored history.
4. **Strict records** (section 2). Rejecting any record that is not exactly what the writer produces removes ambiguity at the cost of tolerance for hand-edited or third-party files, which are not a supported input.
5. **Numbers above 2^53 are rejected** (section 3), which departs from RFC 8785. Identifiers and byte counts above that must be strings.
6. **Checkpoint cadence and `MaxUnanchored`** trade write availability against the size of the unsigned window. The defaults are a starting point for the operations owner.
7. **Server actions** (`server.config.load`, `server.start`, `server.stop`, `server.panic`, `server.tls.reload`, `request.rejected`) are in spec section 4 (revision 3) and in the catalog; `TestCatalogMatchesSpecDocument` keeps the two equal, and its `extraActionsPendingSpec` allowlist is empty.
8. **Fail by default on an unsigned tail** (section 6.3a). This changes the meaning of "verified": a ledger is verified only when a signature or an off-host head covers its newest events, unless the operator explicitly accepts a tail.
9. **Event key IDs are checked for membership, not equality with the next checkpoint's key**, so key rotation between an event and its checkpoint does not fail honest ledgers.
10. **Anonymous callers.** `auth.failure` and `request.rejected` may carry a user actor without an auth block (`Rules.Unauthenticated`). `audit.AnonymousActor()` is the reserved actor (`uid` `fd:anonymous`) for requests that presented no credentials.
11. **Fail-open versus fail-closed text.** Round 2 moved the secret scanner from rejecting to redacting (section 7): an audited action is never blocked by what its description contains. The cost is that a description loses its credential-shaped part; `privacy.redactions` says where.
12. **Single-key mode** requires one consistent key ID (`--key-id` or the first checkpoint's) instead of deriving an ID from the key, because key IDs are operator labels, not fingerprints.
13. **Flight actions.** `flight.approve`, `flight.release`, `flight.resume`, `flight.deny`, `flight.step`, `flight.rollback.start`, `flight.rollback.verify` and `flight.gate` are in the catalog (policy and change, change-management controls). They are listed in `extraActionsPendingSpec` until spec section 4 names them.
14. **Pending verification.** The compliance control identifiers on each action are from the requirements matrix and are marked pending verification against the framework texts in `internal/audit/compliance_controls.go`.
15. **Transform, never reject, for content (round 3).** Control, bidirectional and invisible characters are escaped by `Build` (`privacy.escapes`) instead of rejected, in every text field, because any user who can name an object could otherwise make its audit event impossible to build and so protect it from administration. Escaping happens after redaction and before truncation so transformed values always fit. Identity fields take only self-delimiting secret patterns (no assignments, no AWS key IDs) so a name cannot erase the rest of itself. Change values keep tab, line feed and carriage return. Approval comparison drops these characters so an approver cannot differ from the actor by decoration alone.
16. **AD CS template attributes keep their values** (`pKIExtendedKeyUsage`, `pKIKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`, `msPKI-Private-Key-Flag` and similar policy metadata, `tokenGroups`): template abuse shows in these changes. The attributes that hold key material (`msPKI-DPAPIMasterKeys`, `msPKI-CredentialRoamingTokens`, `msPKI-AccountCredentials`) stay secret.
17. **Checkpoint notes count toward `MaxUnanchored`, and a note at the limit is refused** (section 5.2). The alternative, letting only the `OnCheckpoint` delivery path append `audit.checkpoint`, cannot be enforced: `Append` is public and delivery has no goroutine identity to check. The other alternative, signing a checkpoint when a note reaches the limit, makes a note cause a checkpoint, whose callback writes another note: with `MaxUnanchored` of 1 the callbacks then call each other without end (`TestN13OnCheckpointDoesNotRecurse` found this). Refusing is the safer failure: the note is informational (the checkpoint itself is already stored and delivered), the caller gets an error, the ledger is not failed, and the next ordinary event signs the checkpoint that clears the tail.
18. **Retired keys are bounded by sequence number first** (section 5.3). `LastSeq` is checked against a field the key holder cannot choose freely; `NotAfter` is checked against a time the key holder writes. Existing `TrustedKeys` configs are bounded implicitly by the current key's first checkpoint, so no config has to change to close the gap, and an explicit bound is the override. The stand-alone verifier applies only the bounds it is given.
19. **`RepairTruncatedTail` refuses an unterminated suffix longer than one record** (final review of PR #1, 2026-12-03). A crash in the middle of an append leaves less than one record (4 MiB), so a longer suffix without a newline is more likely the wrong file or damage. Repair then returns `ErrCorrupt`, removes nothing, and leaves the decision to the operator. It also stops reading backward once the suffix passes that size.
