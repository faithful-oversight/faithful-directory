// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package ldapx makes LDAP injection impossible by construction.
//
// Nothing in Faithful Directory may build an LDAP filter or a distinguished
// name by string concatenation or fmt.Sprintf. All filters are built from the
// immutable Filter AST (And, Or, Not, Eq, Present, Substring, GE, LE, Approx,
// ExtensibleMatch and the Active Directory helpers) and all DNs are built from
// or parsed into DN values. Every attribute description is validated, every
// assertion value is escaped on output, and every parser is strict and bounded.
//
// # Invariants
//
//   - A Filter renders either to a syntactically valid RFC 4515 string or to
//     an error; it never renders attacker-controlled bytes unescaped. In a
//     rendered filter the bytes * ( ) \ and NUL appear in values only as \XX.
//   - Constructors never panic and never return errors directly; the first
//     error in a tree is reported by Build. String returns "" for an invalid
//     filter, which is not a valid LDAP filter, so a caller that ignores the
//     error fails closed. Production code should call Build.
//   - An empty And or Or is rejected. The RFC 4526 absolute true "(&)" and
//     absolute false "(|)" exist only as AllTrue and AllFalse.
//   - Filters are limited to MaxFilterLength bytes and MaxFilterDepth levels
//     for both Parse and Build, so Parse(f.String()) always succeeds for a
//     valid f and shared sub-trees cannot cause exponential rendering.
//   - A DN renders with RFC 4514 escaping and parses strictly (no optional
//     spaces, no RFC 2253 semicolon separators, no "OID." prefixes).
//
// # Active Directory assumptions
//
// DN equality is case-insensitive using Unicode simple case folding on string
// values, ignores attribute type case, and treats multi-valued RDNs as sets.
// No Unicode normalization or insignificant-space folding is applied. Values
// written as #hexstring are compared byte for byte. GUIDs use AD's
// mixed-endian layout; see FormatObjectGUID. These choices are documented on
// the relevant functions and should be verified against a real domain.
package ldapx
