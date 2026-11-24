// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

func mustDN(tb testing.TB, s string) DN {
	tb.Helper()
	d, err := ParseDN(s)
	if err != nil {
		tb.Fatalf("ParseDN(%q): %v", s, err)
	}
	return d
}

// berLen encodes a DER length.
func berLen(n int) []byte {
	switch {
	case n < 128:
		return []byte{byte(n & 0xff)}
	case n < 256:
		return []byte{0x81, byte(n & 0xff)}
	default:
		return []byte{0x82, byte(n >> 8 & 0xff), byte(n & 0xff)}
	}
}

func tlv(tag byte, body []byte) string {
	out := append([]byte{tag}, berLen(len(body))...)
	return "#" + hex.EncodeToString(append(out, body...))
}

func bmp(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, 0, 2*len(units))
	for _, u := range units {
		b = append(b, byte(u>>8&0xff), byte(u&0xff))
	}
	return b
}

// TestTierBypassForms covers each form from review finding 10.
func TestTierBypassForms(t *testing.T) {
	t.Parallel()
	parent := mustDN(t, "OU=Tier0,DC=corp,DC=example")
	equivalent := []string{
		"CN=x,2.5.4.11=Tier0,DC=corp,DC=example",
		"CN=x,2.5.4.11=tier0,0.9.2342.19200300.100.1.25=CORP,DC=example",
		"CN=x,organizationalUnitName=TIER0,domainComponent=corp,DC=example",
		"CN=x,OU=" + tlv(0x0c, []byte("Tier0")) + ",DC=corp,DC=example",
		"CN=x,OU=" + tlv(0x13, []byte("Tier0")) + ",DC=corp,DC=example",
		"CN=x,OU=" + tlv(0x16, []byte("Tier0")) + ",DC=corp,DC=example",
		"CN=x,OU=" + tlv(0x14, []byte("Tier0")) + ",DC=corp,DC=example",
		"CN=x,OU=" + tlv(0x1e, bmp("Tier0")) + ",DC=corp,DC=example",
		"CN=x,2.5.4.11=" + tlv(0x0c, []byte("TIER0")) + ",0.9.2342.19200300.100.1.25=" + tlv(0x0c, []byte("corp")) + ",dc=example",
		"CN=x,OU=Tier0,DC=corp,0.9.2342.19200300.100.1.25=example",
		"CN=x,OU=Tier0,DC=corp,DC=example",
	}
	for _, s := range equivalent {
		child := mustDN(t, s)
		ok, err := IsDescendantOfStrict(child, parent)
		if err != nil || !ok {
			t.Errorf("%q: IsDescendantOfStrict = %v, %v; want true", s, ok, err)
		}
		if !IsDescendantOf(child, parent) {
			t.Errorf("%q: IsDescendantOf false", s)
		}
		if ok, err := IsSelfOrDescendantOfStrict(child, parent); err != nil || !ok {
			t.Errorf("%q: self-or-descendant %v %v", s, ok, err)
		}
	}
	// The reviewer's literal OCTET STRING form cannot be decoded safely: strict fails closed.
	octet := mustDN(t, "CN=x,OU=#04055469657230,DC=corp,DC=example")
	if ok, err := IsDescendantOfStrict(octet, parent); ok || !errors.Is(err, ErrNonCanonical) {
		t.Fatalf("octet form: %v %v", ok, err)
	}
}

func TestStrictFailsClosed(t *testing.T) {
	t.Parallel()
	parent := mustDN(t, "OU=Tier0,DC=corp")
	bad := []string{
		"CN=x,2.5.4.99=Tier0,DC=corp",       // unknown OID type
		"CN=x,OU=#04055469657230,DC=corp",   // OCTET STRING
		"CN=x,OU=#0c0554,DC=corp",           // length mismatch
		"CN=x,OU=#0c02ffff,DC=corp",         // invalid UTF-8 body
		"CN=x,OU=#1301ff,DC=corp",           // bad PrintableString
		"CN=x,OU=#1601ff,DC=corp",           // non-ASCII IA5String
		"CN=x,OU=#1401e9,DC=corp",           // non-ASCII Teletex
		"CN=x,OU=#1e03005400,DC=corp",       // odd BMP length
		"CN=x,OU=#1e02d800,DC=corp",         // surrogate in BMP
		"CN=x,OU=#0c8005,DC=corp",           // indefinite/zero length bytes
		"CN=x,OU=#0c85000000000100,DC=corp", // too many length bytes
		"CN=x,OU=#0c82ff,DC=corp",           // truncated length
		"CN=x,OU=#0c,DC=corp",               // too short
		"CN=x,OU=#00,DC=corp",
	}
	for _, s := range bad {
		child := mustDN(t, s)
		if ok, err := IsDescendantOfStrict(child, parent); ok || !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%q: got %v, %v", s, ok, err)
		}
		if ok, err := IsSelfOrDescendantOfStrict(parent, child); ok || !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%q (as parent): got %v, %v", s, ok, err)
		}
		if ok, err := EqualStrict(child, child); ok || !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%q: EqualStrict %v, %v", s, ok, err)
		}
		if err := child.CheckCanonical(); !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%q: CheckCanonical %v", s, err)
		}
	}
	// Non-bypass cases still work and are not flagged.
	if ok, err := IsDescendantOfStrict(mustDN(t, "CN=x,OU=Other,DC=corp"), parent); ok || err != nil {
		t.Fatalf("unrelated: %v %v", ok, err)
	}
	if ok, err := EqualStrict(mustDN(t, "ou=TIER0,dc=corp"), parent); !ok || err != nil {
		t.Fatalf("EqualStrict: %v %v", ok, err)
	}
	if ok, err := IsDescendantOfStrict(mustDN(t, "CN=x,2.5.4.3=y,DC=corp"), DN{}); !ok || err != nil {
		t.Fatalf("root parent: %v %v", ok, err)
	}
}

func TestCanonicalMapping(t *testing.T) {
	t.Parallel()
	oids := map[string]string{
		"2.5.4.3": "cn", "2.5.4.11": "ou", "2.5.4.10": "o", "0.9.2342.19200300.100.1.25": "dc",
		"2.5.4.7": "l", "2.5.4.8": "st", "2.5.4.6": "c", "2.5.4.9": "street", "0.9.2342.19200300.100.1.1": "uid",
		"commonName": "cn", "STREETADDRESS": "street", "userid": "uid", "countryName": "c", "stateOrProvinceName": "st",
		"localityName": "l", "organizationName": "o", "unknownAttr": "unknownattr",
	}
	for in, want := range oids {
		if got := mustDN(t, in+"=v").Canonical(); got != want+"=V" {
			t.Errorf("%s: %q want %q", in, got, want+"=V")
		}
	}
	// Opaque hex stays distinguishable from a string value.
	if mustDN(t, "CN=#0a00").Canonical() == mustDN(t, `CN=\#0a00`).Canonical() {
		t.Fatal("opaque hex collided with string")
	}
	// Decoded value that starts with '#' or contains specials is re-escaped.
	if got := mustDN(t, "CN="+tlv(0x0c, []byte("#a,b"))).Canonical(); got != `cn=\#A\,B` {
		t.Fatal(got)
	}
	// Long-form length (> 127 bytes).
	long := strings.Repeat("a", 200)
	if !mustDN(t, "CN="+tlv(0x0c, []byte(long))).Equal(mustDN(t, "CN="+long)) {
		t.Fatal("long-form length")
	}
	if !mustDN(t, "CN="+tlv(0x0c, nil)).Equal(mustDN(t, "CN=")) {
		t.Fatal("empty value")
	}
}

func TestFullwidthAndCompatibilityForms(t *testing.T) {
	t.Parallel()
	parent := mustDN(t, "OU=Tier0,DC=corp,DC=example")
	same := []string{
		"CN=x,OU=\uff34\uff49\uff45\uff52\uff10,DC=corp,DC=example",
		"CN=x,OU=Ｔｉｅｒ０,DC=ｃｏｒｐ,DC=example",
		"CN=x,OU=ｔｉｅｒ０,DC=ＣＯＲＰ,DC=ｅｘａｍｐｌｅ",
		"CN=x,2.5.4.11=" + tlv(0x1e, bmp("Ｔｉｅｒ０")) + ",DC=corp,DC=example",
		"CN=x,OU=Ｔｉｅｒ０,DC=corp,DC=example",
	}
	for _, s := range same {
		ok, err := IsDescendantOfStrict(mustDN(t, s), parent)
		if err != nil || !ok {
			t.Errorf("%q: %v %v", s, ok, err)
		}
	}
	if !mustDN(t, "CN=a\u3000b").Equal(mustDN(t, `CN=a\ b`)) {
		t.Fatal("ideographic space")
	}
	if mustDN(t, "CN=\uff21").Canonical() != "cn=A" {
		t.Fatal(mustDN(t, "CN=\uff21").Canonical())
	}
	unsafe := []string{
		"ｱ",          // halfwidth katakana U+FF71
		"￠",          // fullwidth cent sign U+FFE0
		"￭",          // halfwidth form U+FFED
		"e\u0301",    // combining acute (NFC/NFD difference)
		"\u00b2",     // superscript two
		"\u2460",     // circled digit
		"\ufb01",     // fi ligature
		"\u212b",     // angstrom sign
		"\u00a0",     // no-break space
		"\u200b",     // zero width space
		"\ue000",     // private use
		"\U0001d400", // math bold A
		"\ufe0f",     // variation selector
		"\u0378",     // unassigned
	}
	for _, v := range unsafe {
		for _, s := range []string{"CN=x,OU=Tier0" + v + ",DC=corp", "CN=x,OU=" + tlv(0x0c, []byte("Tier0"+v)) + ",DC=corp"} {
			child := mustDN(t, s)
			p := mustDN(t, "OU=Tier0,DC=corp")
			if ok, err := IsDescendantOfStrict(child, p); ok || !errors.Is(err, ErrNonCanonical) {
				t.Errorf("%q: %v %v", s, ok, err)
			}
		}
	}
	// Ordinary non-ASCII letters remain comparable.
	if ok, err := EqualStrict(mustDN(t, "CN=Lu\u010di\u0107"), mustDN(t, "CN=LU\u010cI\u0106")); !ok || err != nil {
		t.Fatalf("plain letters: %v %v", ok, err)
	}
}

// TestStrictChecksOnlyComparedComponents covers review finding R3-6.
func TestStrictChecksOnlyComparedComponents(t *testing.T) {
	t.Parallel()
	parent := mustDN(t, "OU=Tier0,DC=corp,DC=example")
	leaves := []string{
		"CN=O\u2019Brien", "CN=Wei\u00df", "CN=N\u00ba5", "CN=a\u00b7b", "CN=\u0906\u0936\u093e", "CN=\u0e2a\u0e33\u0e40\u0e23\u0e47\u0e08",
		"CN=e\u0301x", "CN=\uff71", "CN=\u00a0", "2.5.4.99=x", "CN=" + tlv(0x04, []byte("x")), "CN=\u0130lker",
	}
	for _, l := range leaves {
		child := mustDN(t, l+",OU=Tier0,DC=corp,DC=example")
		ok, err := IsDescendantOfStrict(child, parent)
		if err != nil || !ok {
			t.Errorf("%q: %v %v", l, ok, err)
		}
		if ok, err := IsSelfOrDescendantOfStrict(child, parent); err != nil || !ok {
			t.Errorf("%q self: %v %v", l, ok, err)
		}
	}
	// Ordinary names are comparable inside the compared suffix as well.
	for _, v := range []string{"O\u2019Brien", "Wei\u00df", "N\u00ba5", "a\u00b7b", "\u0130lker \u0131\u015f\u0131k", "\u0e2a\u0e33", "\u0645\u062d\u0645\u062f", "\u4e2d\u6587"} {
		if ok, err := EqualStrict(mustDN(t, "CN="+v), mustDN(t, "CN="+v)); !ok || err != nil {
			t.Errorf("%q: %v %v", v, ok, err)
		}
		c := mustDN(t, "CN=x,OU="+v+",DC=corp")
		if ok, err := IsDescendantOfStrict(c, mustDN(t, "OU="+v+",DC=corp")); !ok || err != nil {
			t.Errorf("%q suffix: %v %v", v, ok, err)
		}
	}
	// Unsafe characters in the compared suffix still fail closed (combining marks).
	for _, v := range []string{"e\u0301", "\u0906\u093e", "x\u00b2"} {
		c := mustDN(t, "CN=x,OU="+v+",DC=corp")
		if ok, err := IsDescendantOfStrict(c, mustDN(t, "OU=a,DC=corp")); ok || !errors.Is(err, ErrNonCanonical) {
			t.Errorf("%q: %v %v", v, ok, err)
		}
	}
	// Different lengths are unequal without examining components.
	if ok, err := EqualStrict(mustDN(t, "CN=e\u0301,DC=a"), mustDN(t, "DC=a")); ok || err != nil {
		t.Fatalf("length mismatch: %v %v", ok, err)
	}
	// Child shorter than parent: false, but a bad parent still errors.
	if ok, err := IsDescendantOfStrict(mustDN(t, "DC=a"), mustDN(t, "CN=x,DC=a")); ok || err != nil {
		t.Fatalf("short child: %v %v", ok, err)
	}
	if _, err := IsDescendantOfStrict(mustDN(t, "DC=a"), mustDN(t, "CN=e\u0301,DC=a")); !errors.Is(err, ErrNonCanonical) {
		t.Fatal("bad parent")
	}
	if _, err := EqualStrict(mustDN(t, "CN=x,DC=a"), mustDN(t, "CN=e\u0301,DC=a")); !errors.Is(err, ErrNonCanonical) {
		t.Fatal("bad b")
	}
}
