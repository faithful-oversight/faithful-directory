// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package correlation

// Prefix starts every correlation ID.
const Prefix = "FD-"

// MaxDigits is the largest number of digits after Prefix.
const MaxDigits = 12

// traceparentLen is the length of a version-00 traceparent.
const traceparentLen = 55

// ValidID reports whether s is a well-formed correlation ID.
func ValidID(s string) bool {
	if len(s) < len(Prefix)+1 || len(s) > len(Prefix)+MaxDigits || s[:len(Prefix)] != Prefix {
		return false
	}
	for i := len(Prefix); i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ValidTraceparent reports whether s is an acceptable W3C traceparent.
func ValidTraceparent(s string) bool {
	if len(s) < traceparentLen || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return false
	}
	version, traceID, parentID, flags := s[0:2], s[3:35], s[36:52], s[53:55]
	if !isLowerHex(version) || version == "ff" || !isLowerHex(traceID) || !isLowerHex(parentID) || !isLowerHex(flags) {
		return false
	}
	if allZero(traceID) || allZero(parentID) {
		return false
	}
	if version == "00" {
		return len(s) == traceparentLen
	}
	return len(s) == traceparentLen || (s[traceparentLen] == '-' && isVisibleASCII(s[traceparentLen:]))
}

// Canonical returns the 55-character prefix of a valid traceparent, which is
// the only part that is stored or forwarded, and false for an invalid value.
func Canonical(s string) (string, bool) {
	if !ValidTraceparent(s) {
		return "", false
	}
	return s[:traceparentLen], true
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func allZero(s string) bool {
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func isVisibleASCII(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
