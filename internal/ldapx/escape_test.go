// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestEscapeValue(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"", ""},
		{"plain text", "plain text"},
		{"*", `\2a`},
		{"(a)", `\28a\29`},
		{`a\b`, `a\5cb`},
		{"a\x00b", `a\00b`},
		{"\n\t\x1f\x7f", `\0a\09\1f\7f`},
		{"caf\u00e9", "caf\u00e9"},
		{"\U0001F600", "\U0001F600"},
		{"\xff", `\ff`},
		{"a\xc3", `a\c3`},
		{"\xed\xa0\x80", `\ed\a0\80`},
		{"\u0085", `\c2\85`},
		{"\u00a0", `\c2\a0`},
		{"\u2028", `\e2\80\a8`},
		{"*)(objectClass=*", `\2a\29\28objectClass=\2a`},
	}
	for _, tc := range tests {
		got := EscapeValue(tc.in)
		if got != tc.want {
			t.Errorf("EscapeValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
		back, err := UnescapeValue(got)
		if err != nil || back != tc.in {
			t.Errorf("UnescapeValue(%q) = %q, %v", got, back, err)
		}
		if !utf8.ValidString(got) {
			t.Errorf("escaped output not UTF-8: %q", got)
		}
	}
}

func TestEscapeBytes(t *testing.T) {
	t.Parallel()
	if got := EscapeBytes([]byte{0, 'a', 0xff}); got != `\00\61\ff` {
		t.Fatal(got)
	}
	if EscapeBytes(nil) != "" {
		t.Fatal("nil")
	}
}

func TestUnescapeValueErrors(t *testing.T) {
	t.Parallel()
	for _, in := range []string{`\`, `\4`, `\zz`, `\4z`, `a\`, "*", "(", ")", "\x00", "\n", "\x7f", `a\`} {
		if _, err := UnescapeValue(in); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("UnescapeValue(%q) err = %v", in, err)
		}
	}
	if v, err := UnescapeValue(`\41\4A\4a`); err != nil || v != "AJJ" {
		t.Fatalf("mixed case hex: %q %v", v, err)
	}
}

func TestUnhex(t *testing.T) {
	t.Parallel()
	for c := 0; c < 256; c++ {
		v, ok := unhex(byte(c))
		want := strings.IndexByte("0123456789abcdefABCDEF", byte(c)) >= 0
		if ok != want {
			t.Fatalf("unhex(%q) ok=%v", c, ok)
		}
		if ok && int(v) > 15 {
			t.Fatal("range")
		}
	}
}

func TestValidateAttribute(t *testing.T) {
	t.Parallel()
	good := []string{"cn", "objectClass", "msDS-Foo", "a", "a1-b", "2.5.4.3", "1.2.840.113556.1.4.1941", "0.9", "userCertificate;binary", "cn;lang-en;x1", "1.1"}
	for _, a := range good {
		if err := ValidateAttribute(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	bad := []string{"", "1a", "-a", "a_b", "a b", "a=b", "a)", "a:", "a;", ";binary", "a;;b", "a;b c", "2", "2..3", "2.05.1", "2.", ".2", "a;range=0-5", "*", "+", "é", strings.Repeat("a", MaxAttributeLength+1), "1.a", "cn\x00"}
	for _, a := range bad {
		if err := ValidateAttribute(a); !errors.Is(err, ErrInvalidAttribute) {
			t.Errorf("%q: expected rejection, got %v", a, err)
		}
	}
}

func TestValidateRequestedAttribute(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"cn", "*", "+", "1.1", "member;range=0-1499", "member;range=1500-*", "member;range=5-5", "member;binary;range=0-1"} {
		if err := ValidateRequestedAttribute(a); err != nil {
			t.Errorf("%q: %v", a, err)
		}
	}
	for _, a := range []string{"member;range=", "member;range=5", "member;range=a-b", "member;range=5-3", "member;range=05-9", "member;range=0-09", "member;range=0-*x", "member;range=-1-5", "member;range=0-99999999999", "member;range=99999999999-*", "member;rangex=0-5", "**", "member;"} {
		if err := ValidateRequestedAttribute(a); !errors.Is(err, ErrInvalidAttribute) {
			t.Errorf("%q: expected rejection, got %v", a, err)
		}
	}
}
