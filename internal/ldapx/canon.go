// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// typeNames maps well-known attribute type OIDs and long names (lower case)
// to the short name used in canonical DNs.
var typeNames = map[string]string{
	"2.5.4.3":                    "cn",
	"2.5.4.11":                   "ou",
	"2.5.4.10":                   "o",
	"0.9.2342.19200300.100.1.25": "dc",
	"2.5.4.7":                    "l",
	"2.5.4.8":                    "st",
	"2.5.4.6":                    "c",
	"2.5.4.9":                    "street",
	"0.9.2342.19200300.100.1.1":  "uid",

	"commonname":             "cn",
	"organizationalunitname": "ou",
	"organizationname":       "o",
	"domaincomponent":        "dc",
	"localityname":           "l",
	"stateorprovincename":    "st",
	"countryname":            "c",
	"streetaddress":          "street",
	"userid":                 "uid",
}

// canonType lower-cases typ and maps known aliases to the short name. The
// boolean is false for a numeric OID that is not in the table, because it may
// be an alias of a name we cannot see.
func canonType(typ string) (string, bool) {
	t := strings.ToLower(typ)
	if n, ok := typeNames[t]; ok {
		return n, true
	}
	return t, !isNumericOID(t)
}

// decodeDirectoryString decodes a complete BER/DER element holding a
// DirectoryString. Only definite lengths and single-byte tags are accepted.
// The boolean is false for any other tag or malformed content, so callers
// fall back to treating the value as opaque.
func decodeDirectoryString(raw []byte) (string, bool) {
	if len(raw) < 2 {
		return "", false
	}
	tag, l, i := raw[0], int(raw[1]), 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || len(raw) < 2+n {
			return "", false
		}
		l = 0
		for _, c := range raw[2 : 2+n] {
			l = l<<8 | int(c)
		}
		i = 2 + n
	}
	if l != len(raw)-i {
		return "", false
	}
	body := raw[i:]
	return decodeBody(tag, body)
}

func decodeBody(tag byte, body []byte) (string, bool) {
	switch tag {
	case 0x0c: // UTF8String
		return string(body), utf8.Valid(body)
	case 0x13: // PrintableString
		return string(body), allBytes(body, isPrintableStringChar)
	case 0x16, 0x14: // IA5String; TeletexString only when plain ASCII (safe subset)
		return string(body), allBytes(body, func(c byte) bool { return c < utf8.RuneSelf })
	case 0x1e: // BMPString, UTF-16BE without surrogates
		return decodeBMP(body)
	}
	return "", false
}

func allBytes(b []byte, ok func(byte) bool) bool {
	for _, c := range b {
		if !ok(c) {
			return false
		}
	}
	return true
}

func isPrintableStringChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || strings.IndexByte(" '()+,-./:=?", c) >= 0
}

func decodeBMP(body []byte) (string, bool) {
	if len(body)%2 != 0 {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(body); i += 2 {
		u := rune(body[i])<<8 | rune(body[i+1])
		if u >= 0xd800 && u <= 0xdfff {
			return "", false
		}
		b.WriteRune(u)
	}
	return b.String(), true
}

// unsafeRanges lists characters that AD might compare as equal to a different
// spelling (compatibility mappings: ligatures, super/subscripts, enclosed and
// math forms, Hangul compatibility jamo, halfwidth forms) and that this
// package cannot fold, because the standard library has no Unicode
// normalization tables. Strict comparisons of compared components fail closed
// when a value contains any of them.
//
// Deliberately NOT listed, because they are ordinary in real names and the
// residual risk (an NFKC-only equivalence that AD may not apply) is accepted:
// letters of any script including ß, İ and ı, the apostrophe U+2019, the middle
// dot U+00B7, the ordinal indicators U+00AA and U+00BA, and Thai/Lao SARA AM.
var unsafeRanges = [][2]rune{
	{0x00a8, 0x00a8}, {0x00af, 0x00af}, {0x00b2, 0x00b5}, {0x00b8, 0x00b9}, {0x00bc, 0x00be},
	{0x0132, 0x0133}, {0x013f, 0x0140}, {0x0149, 0x0149}, {0x017f, 0x017f}, {0x01c4, 0x01cc},
	{0x01f1, 0x01f3}, {0x02b0, 0x02b8}, {0x02d8, 0x02dd}, {0x02e0, 0x02e4},
	{0x0edc, 0x0edd}, {0x0f0c, 0x0f0c}, {0x1d2c, 0x1dbf}, {0x1e9a, 0x1e9b}, {0x1fbd, 0x1fc1},
	{0x2024, 0x2026}, {0x2033, 0x2034}, {0x2036, 0x2037}, {0x203c, 0x203c}, {0x203e, 0x203e},
	{0x2047, 0x2049}, {0x2057, 0x2057}, {0x2070, 0x209f}, {0x20a8, 0x20a8}, {0x2100, 0x218f},
	{0x2460, 0x24ff}, {0x2a0c, 0x2a0c}, {0x2a74, 0x2a76}, {0x2c7c, 0x2c7d}, {0x2d6f, 0x2d6f},
	{0x2e80, 0x2fdf}, {0x3036, 0x3036}, {0x3038, 0x303a}, {0x3131, 0x318e}, {0x3192, 0x319f},
	{0x3200, 0x33ff}, {0xa69c, 0xa69d}, {0xa770, 0xa770}, {0xa7f8, 0xa7f9}, {0xab5c, 0xab5f},
	{0xf900, 0xfaff}, {0xfb00, 0xfdff}, {0xfe10, 0xfe6f}, {0xfe70, 0xfeff}, {0xff00, 0xffff},
	{0x1d400, 0x1d7ff}, {0x1ee00, 0x1eeff}, {0x1f100, 0x1f2ff}, {0x2f800, 0x2fa1f},
}

// unsafeRune reports whether r (after width mapping) has comparison behavior
// in AD that this package cannot reproduce. ASCII is always safe. Beyond
// ASCII a rune must be printable (this rejects controls, invisible format
// characters, non-ASCII spaces including NBSP U+00A0, private-use and
// unassigned code points), must not be a combining mark (decomposed accents
// would differ under NFC and we cannot normalize), and must not be in
// unsafeRanges. Ordinary letters of every script are safe.
func unsafeRune(r rune) bool {
	if r < utf8.RuneSelf {
		return false
	}
	if !unicode.IsPrint(r) || unicode.Is(unicode.M, r) {
		return true
	}
	for _, rg := range unsafeRanges {
		if r >= rg[0] && r <= rg[1] {
			return true
		}
	}
	return false
}

// widthMap maps fullwidth ASCII variants (U+FF01-U+FF5E) to ASCII and the
// ideographic space U+3000 to a space, as AD's width-insensitive comparison
// does. Other width forms are left alone and reported by unsafeRune.
func widthMap(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	}
	return r
}

// foldValue normalizes a DN string value for comparison: width mapping, then
// simple case folding. The boolean is false if the value contains a character
// for which comparison behavior in AD cannot be reproduced; strict
// comparisons then fail closed.
func foldValue(s string) (string, bool) {
	ok := true
	mapped := strings.Map(func(r rune) rune {
		r = widthMap(r)
		if unsafeRune(r) {
			ok = false
		}
		return r
	}, s)
	return foldString(mapped), ok
}
