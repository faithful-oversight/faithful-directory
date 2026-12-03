// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package audit implements the Faithful Directory audit trail: the fd.audit.v1
// event envelope, the action catalog, validation, redaction, a tamper-evident
// hash-chain ledger with signed checkpoints, verification, and the OCSF, CEF
// and LEEF encodings. It uses only the Go standard library.
//
// The specification is docs/architecture/audit-events.md (events) and
// docs/architecture/audit-ledger.md (hashing, canonical form, checkpoints and
// verification). This comment records what the code guarantees and the
// decisions a reviewer should check.
//
// # Overview
//
// An event is built with the Builder, which takes its identity from the
// catalog, so a call site names only the action and what is specific to this
// occurrence:
//
//	ev, err := audit.New(audit.ActionUserDisable).
//		Actor(actor).Target(target).Message("...").Build(clock)
//
// Build fills the catalog fields (OCSF class and activity, default severity,
// purpose, retention, compliance control IDs), redacts change values, derives
// the personal-data paths, assigns a UUIDv7 and validates the result.
// Validate can also be called on an event from any other source. The Ledger
// then seals the event (Append assigns integrity.seq, prev_hash and hash) and
// persists it before the caller may proceed with the action it describes.
// Verify, or the fdirctl command, checks a stored ledger without trusting the
// process that wrote it.
//
// # Catalog as data
//
// What an action means is data, not code: the OCSF mapping, severity,
// required-field rules and compliance control IDs live in catalog_data.go and
// compliance_controls.go, and every control ID is marked as pending
// verification against the framework text. Catalog.Set and
// Catalog.AddCompliance extend a clone of the default catalog at run time, so
// new requirements arrive as table entries.
//
// # Invariants
//
//   - Secrets are never written. Secret attributes and secret actions are
//     redacted at Build; Validate refuses any event whose strings match a
//     secret pattern, and its errors never quote values. Fingerprints are
//     keyed and domain-separated from pseudonyms.
//   - Fail closed for forward work. If Append returns an error the event was
//     not recorded and the caller must not perform the action. A safety action
//     that undoes or contains a change already made (a rollback or a hold)
//     still proceeds, and the caller returns the error beside its result; see
//     docs/architecture/audit-ledger.md section 8. After a store write fails the ledger
//     refuses all further appends until it is reopened (and so re-verified).
//     Too many events without a checkpoint also stops appends
//     (Config.MaxUnanchored). audit.checkpoint notes count toward it, as they
//     do when Open verifies the store: a note that would pass the limit is
//     refused (ErrCheckpointOverdue) rather than signing a checkpoint.
//   - Append only. Stores never rewrite or truncate. Open refuses a store
//     whose chain does not verify, including a store with a truncated last
//     line; recovery is the explicit RepairTruncatedTail operator step.
//   - Deterministic. The clock, entropy and signer are injected, so tests and
//     the verification vectors are reproducible.
//
// # Verification form
//
// This is the main design decision. The spec requires that an event can be
// delivered pseudonymized (personal values replaced by keyed hashes) and still
// verify against the same chain. A plain hash of the stored bytes cannot do
// that: pseudonymizing changes the bytes. So the hash covers a verification
// form of the event, not its stored form:
//
//  1. integrity.hash is blanked (it cannot contain itself).
//  2. The value at every privacy.personal_data path is replaced by its
//     pseudonym token, "fdpseud1:<key id>:<hex HMAC-SHA256>". Values that are
//     already tokens stay as they are.
//  3. privacy.pseudonymized is set to false.
//
// The hash is the SHA-256 of the canonical JSON (RFC 8785 style, see
// Canonicalize) of that form. Consequences, all enforced by tests:
//
//   - A full event and its pseudonymized copy have the same verification
//     form and the same hash, so both verify against one chain, and a
//     pseudonymized copy verifies with public keys alone.
//   - Verifying a full-form event needs the pseudonymization key, because
//     the tokens must be recomputed. Without it Verify reports
//     pseudonym_key_required rather than passing.
//   - Changing a personal value in either form changes the hash (the token of
//     the new value differs), so personal data is tamper-evident for anyone
//     holding the key and, in pseudonymized copies, for everyone.
//   - privacy.pseudonymized is excluded from the hash but is not free to
//     lie: Verify derives what it must be (declared personal data resolved,
//     and every such value is a token) and fails with
//     pseudonymization_inconsistent on a mismatch.
//   - Append refuses an event in which any personal-data field already looks
//     like a token, so a caller cannot smuggle in a value the key holder
//     could not check.
//   - Tokens are deterministic for one key, so equal values are linkable
//     across events. That is intended (analysts can correlate), and it is the
//     reason the key must be protected and rotated by key id.
//
// # Canonical JSON
//
// Canonicalize follows RFC 8785 (JCS): keys sorted by UTF-16 code units,
// ECMAScript number formatting, minimal string escaping. It is stricter in
// documented ways: duplicate keys, nesting beyond 64 levels, and numbers
// beyond 2^53 are rejected, so two readers can never see different events
// behind one hash.
//
// # Limits
//
// Events after the newest checkpoint are chained but not signed, so whoever
// can write the files can replace them and recompute every hash. Verify
// therefore fails by default when any event lies beyond the newest signed
// checkpoint (VerifyOptions.AllowUnanchored is 0), and Ledger.Open accepts at
// most MaxUnanchored of them. Truncation to a checkpoint, and a rewrite that
// fits the allowance, are exposed only by a head recorded off the host:
// VerifyOptions.ExpectHead and Config.TrustedHead. See the threat model in
// docs/architecture/audit-ledger.md.
//
// A retired checkpoint key is bounded: Config.TrustedKeyBounds and
// VerifyOptions.KeyBounds give each one a last sequence number and, or, a last
// time, and Open also refuses a retired key that signs after the current key's
// first checkpoint. A key with no bound given to a stand-alone verifier is
// trusted at every sequence number.
package audit
