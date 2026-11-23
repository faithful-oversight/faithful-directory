// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"strings"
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
