// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import "errors"

// Sentinel errors. Returned errors wrap one of these so callers can branch
// with errors.Is.
var (
	// ErrInvalidFilter reports a malformed or unrepresentable filter.
	ErrInvalidFilter = errors.New("ldapx: invalid filter")
	// ErrNilFilter reports a zero-value Filter used as a child or rendered.
	ErrNilFilter = errors.New("ldapx: nil filter")
	// ErrEmptyComposite reports an And or Or with no operands.
	ErrEmptyComposite = errors.New("ldapx: empty and/or filter")
	// ErrInvalidAttribute reports an invalid attribute description.
	ErrInvalidAttribute = errors.New("ldapx: invalid attribute description")
	// ErrInvalidMatchingRule reports an invalid matching rule identifier.
	ErrInvalidMatchingRule = errors.New("ldapx: invalid matching rule")
	// ErrInvalidValue reports an invalid escaped assertion value.
	ErrInvalidValue = errors.New("ldapx: invalid assertion value")
	// ErrTooLong reports input or output longer than the package limits.
	ErrTooLong = errors.New("ldapx: input too long")
	// ErrTooDeep reports a filter nested deeper than MaxFilterDepth.
	ErrTooDeep = errors.New("ldapx: filter nested too deeply")
	// ErrInvalidDN reports a malformed distinguished name.
	ErrInvalidDN = errors.New("ldapx: invalid distinguished name")
	// ErrNonCanonical reports a DN component that cannot be canonicalized, so
	// a security comparison cannot be trusted. Callers must deny.
	ErrNonCanonical = errors.New("ldapx: DN component cannot be canonicalized")
	// ErrAmbiguousComparison reports compared DN components that differ
	// canonically while any non-ASCII character is involved, so AD might consider
	// them equal. Callers must deny and compare by objectGUID or server DN.
	ErrAmbiguousComparison = errors.New("ldapx: DN comparison is ambiguous for non-ASCII names")
	// ErrInvalidGUID reports a malformed GUID.
	ErrInvalidGUID = errors.New("ldapx: invalid GUID")
	// ErrInvalidSID reports a malformed security identifier.
	ErrInvalidSID = errors.New("ldapx: invalid SID")
)

// clip shortens untrusted text before it is placed in an error message.
func clip(s string) string {
	const limit = 64
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}
