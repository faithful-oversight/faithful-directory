// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const hexLower = "0123456789abcdef"

func writeHex(b *strings.Builder, c byte) {
	b.WriteByte('\\')
	b.WriteByte(hexLower[c>>4])
	b.WriteByte(hexLower[c&0x0f])
}

// EscapeValue escapes s as an RFC 4515 assertion value. The bytes * ( ) \ and
// NUL, all control characters, non-printable runes and every byte that is not
// part of a valid UTF-8 sequence are written as \XX (lower-case hex). Output
// is always valid UTF-8 and never contains a raw * ( ) \ or NUL, other than
// the backslash that introduces an escape.
func EscapeValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			writeHex(&b, s[i])
		case r < utf8.RuneSelf:
			if r < 0x20 || r == 0x7f || r == '*' || r == '(' || r == ')' || r == '\\' {
				writeHex(&b, s[i])
			} else {
				b.WriteByte(s[i])
			}
		case !unicode.IsPrint(r):
			for j := 0; j < size; j++ {
				writeHex(&b, s[i+j])
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// EscapeBytes escapes arbitrary binary data (objectGUID, objectSid) by
// writing every byte as \XX.
func EscapeBytes(data []byte) string {
	var b strings.Builder
	b.Grow(len(data) * 3)
	for _, c := range data {
		writeHex(&b, c)
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// UnescapeValue reverses EscapeValue. It is strict: a backslash must be
// followed by exactly two hex digits, and raw * ( ) NUL and control
// characters are rejected.
func UnescapeValue(s string) (string, error) {
	v, _, err := unescapeValue(s)
	return v, err
}

// unescapeValue also reports whether the value was non-empty and consisted
// solely of \XX escapes.
func unescapeValue(s string) (string, bool, error) {
	var b strings.Builder
	b.Grow(len(s))
	allHex := s != ""
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			if i+2 >= len(s) {
				return "", false, fmt.Errorf("%w: truncated escape", ErrInvalidValue)
			}
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				return "", false, fmt.Errorf("%w: bad escape", ErrInvalidValue)
			}
			b.WriteByte(hi<<4 | lo)
			i += 2
		case c == '*' || c == '(' || c == ')' || c < 0x20 || c == 0x7f:
			return "", false, fmt.Errorf("%w: unescaped special byte 0x%02x", ErrInvalidValue, c)
		default:
			allHex = false
			b.WriteByte(c)
		}
	}
	return b.String(), allHex, nil
}
