// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"fmt"
	"strconv"
	"strings"
)

// MaxAttributeLength bounds the length of an attribute description.
const MaxAttributeLength = 256

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isKeyChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || c == '-'
}

// isDescr reports whether s matches RFC 4512 descr (keystring).
func isDescr(s string) bool {
	if s == "" || !isAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isKeyChar(s[i]) {
			return false
		}
	}
	return true
}

// isNumericOID reports whether s matches RFC 4512 numericoid.
func isNumericOID(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if !isDigit(p[i]) {
				return false
			}
		}
	}
	return true
}

func isDescrOrOID(s string) bool { return isDescr(s) || isNumericOID(s) }

// splitOptions separates "name;opt1;opt2" into the name and the options.
func splitOptions(s string) (string, []string) {
	name, rest, found := strings.Cut(s, ";")
	if !found {
		return name, nil
	}
	return name, strings.Split(rest, ";")
}

func validateAttr(s string, allowRange bool) error {
	bad := fmt.Errorf("%w: %q", ErrInvalidAttribute, clip(s))
	if len(s) > MaxAttributeLength {
		return bad
	}
	if allowRange && (s == "*" || s == "+") {
		return nil
	}
	name, opts := splitOptions(s)
	if !isDescrOrOID(name) {
		return bad
	}
	for _, o := range opts {
		if allowRange && strings.HasPrefix(o, "range=") {
			if !validRange(o[len("range="):]) {
				return bad
			}
			continue
		}
		if o == "" {
			return bad
		}
		for i := 0; i < len(o); i++ {
			if !isKeyChar(o[i]) {
				return bad
			}
		}
	}
	return nil
}

// validRange validates the "low-high" or "low-*" part of an AD range option.
func validRange(r string) bool {
	lo, hi, ok := strings.Cut(r, "-")
	if !ok {
		return false
	}
	l, err := strconv.ParseUint(lo, 10, 32)
	if err != nil || lo != strconv.FormatUint(l, 10) {
		return false
	}
	if hi == "*" {
		return true
	}
	h, err := strconv.ParseUint(hi, 10, 32)
	return err == nil && hi == strconv.FormatUint(h, 10) && h >= l
}

// ValidateAttribute checks an attribute description used inside a filter:
// an RFC 4512 descr or numeric OID followed by optional ";option" parts such
// as ";binary". Range options are meaningless in a filter and are rejected.
func ValidateAttribute(s string) error { return validateAttr(s, false) }

// ValidateRequestedAttribute checks an attribute description used in a search
// request's attribute list. It additionally accepts "*", "+" and the Active
// Directory range option, for example "member;range=0-1499" or
// "member;range=1500-*".
func ValidateRequestedAttribute(s string) error { return validateAttr(s, true) }

// validateRule checks a matching rule identifier (descr or numeric OID).
// The word "dn" is refused because it is ambiguous with the :dn flag.
func validateRule(s string) error {
	if len(s) > MaxAttributeLength || !isDescrOrOID(s) || strings.EqualFold(s, "dn") {
		return fmt.Errorf("%w: %q", ErrInvalidMatchingRule, clip(s))
	}
	return nil
}

// validateDNType checks an attribute type in a DN: descr or numeric OID with
// no options.
func validateDNType(s string) error {
	if len(s) > MaxAttributeLength || !isDescrOrOID(s) {
		return fmt.Errorf("%w: attribute type %q", ErrInvalidDN, clip(s))
	}
	return nil
}
