// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package intent implements intents: numbered, versioned, plain-English policy
// statements with the structured rules they compile to (ADR 0014, ADR 0005).
//
// The sentence is human text for approvers, auditors and leadership. The
// Rules are the structured truth: Compile turns them into Cedar policy text
// and CheckDrift compares them with the observed directory.
//
// # Invariants
//
//   - Compile is pure and deterministic: the same intent yields byte-identical
//     output. It generates text only (no Cedar library) and escapes every
//     string literal and sanitizes every comment, so untrusted text cannot
//     break out of its context or inject policy.
//   - Parse treats its input as untrusted: size limited, unknown fields
//     rejected, trailing data rejected, control and invisible characters
//     rejected, every collection bounded. Lifecycle fields (status, author,
//     approval) cannot be set from JSON.
//   - Version history is immutable. NewVersion and History.Propose create a
//     Draft that only someone other than its author can approve; approving
//     activates it and marks its predecessor superseded. Nothing rewrites the
//     content of an existing version.
//   - An intent may declare Governs scopes (actions on resource classes it
//     claims exclusive control of); drift also covers forbid rules and
//     grants held by principals the intent never names.
//   - Drift treats unknown as drift: a grant whose objects cannot be matched
//     to a rule is reported rather than assumed fine.
//
// # Context contract with the integration layer
//
// Compiled policies read these request context attributes: context.verified,
// context.stepUp, context.ticket (empty string when absent), context.approvals
// (the number of approvals from the listed approver roles),
// context.approverRoles (the set of roles represented among approvers) and
// context.duration (a Cedar duration).
package intent
