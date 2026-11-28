// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestRFC4514Examples(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{`UID=jsmith,DC=example,DC=net`, `UID=jsmith,DC=example,DC=net`},
		{`OU=Sales+CN=J.  Smith,DC=example,DC=net`, `OU=Sales+CN=J.  Smith,DC=example,DC=net`},
		{`CN=James \"Jim\" Smith\, III,DC=example,DC=net`, `CN=James \"Jim\" Smith\, III,DC=example,DC=net`},
		{`CN=Before\0dAfter,DC=example,DC=net`, `CN=Before\0dAfter,DC=example,DC=net`},
		{`1.3.6.1.4.1.1466.0=#04024869`, `1.3.6.1.4.1.1466.0=#04024869`},
		{`CN=Lu\C4\8Di\C4\87`, "CN=Lučić"},
		{``, ``},
		{`CN=`, `CN=`},
		{`CN=a\+b\;c\<d\>e\=f\\g\#h`, `CN=a\+b\;c\<d\>e\=f\\g#h`},
		{`CN=\ lead and trail\ `, `CN=\ lead and trail\ `},
		{`CN=\#hash`, `CN=\#hash`},
		{`CN=\ `, `CN=\ `},
		{`CN=a=b`, `CN=a\=b`},
		{`CN=x\00y`, `CN=x\00y`},
		{`cn=#0A0b`, `cn=#0a0b`},
		{`CN=a#b`, `CN=a#b`},
		{`CN=Smith\2C John,OU=Users`, `CN=Smith\, John,OU=Users`},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			dn, err := ParseDN(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := dn.String(); got != tc.want {
				t.Fatalf("String = %q, want %q", got, tc.want)
			}
			dn2, err := ParseDN(dn.String())
			if err != nil || !reflect.DeepEqual(dn, dn2) {
				t.Fatalf("round trip: %v", err)
			}
		})
	}
}

func TestParseDNStructure(t *testing.T) {
	t.Parallel()
	dn, err := ParseDN(`OU=Sales+CN=J.  Smith,DC=example,DC=net`)
	if err != nil {
		t.Fatal(err)
	}
	if dn.Len() != 3 || dn.IsRoot() {
		t.Fatal("Len/IsRoot")
	}
	r := dn.RDNs()
	avas := r[0].AVAs()
	if len(avas) != 2 || avas[0].Type() != "OU" || avas[0].Value() != "Sales" || avas[1].Value() != "J.  Smith" || avas[0].IsHex() {
		t.Fatalf("avas: %+v", avas)
	}
	// Returned slices are copies.
	r[0] = RDN{}
	avas[0] = AVA{}
	if dn.String() != `OU=Sales+CN=J.  Smith,DC=example,DC=net` {
		t.Fatal("mutation leaked")
	}
	h, err := ParseDN(`1.2.3=#0102`)
	if err != nil {
		t.Fatal(err)
	}
	a := h.RDNs()[0].AVAs()[0]
	if !a.IsHex() || a.Value() != "\x01\x02" || a.String() != "1.2.3=#0102" {
		t.Fatalf("hex ava: %+v", a)
	}
	// Value containing hostile characters stays one value.
	d, err := ParseDN(`CN=a\,DC=evil`)
	if err != nil || d.Len() != 1 {
		t.Fatalf("escaped comma split the DN: %v", err)
	}
}

func TestParseDNRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in string
	}{
		{"no equals", "CN"},
		{"trailing comma", "CN=a,"},
		{"leading comma", ",CN=a"},
		{"double comma", "CN=a,,OU=b"},
		{"trailing plus", "CN=a+"},
		{"space after comma", "CN=a, OU=b"},
		{"space before equals", "CN =a"},
		{"space after equals", "CN= a"},
		{"trailing space", "CN=a "},
		{"semicolon", "CN=a;OU=b"},
		{"quote", `CN="a"`},
		{"lt", "CN=a<b"},
		{"gt", "CN=a>b"},
		{"raw nul", "CN=a\x00b"},
		{"oid prefix", "OID.1.2.3=a"},
		{"bad type digit", "1x=a"},
		{"empty type", "=a"},
		{"bad type char", "C_N=a"},
		{"type options", "cn;x=a"},
		{"bad escape", `CN=a\q`},
		{"bad hex escape", `CN=a\4z`},
		{"truncated escape", `CN=a\`},
		{"truncated hex escape", `CN=a\4`},
		{"invalid utf8 raw", "CN=a\xffb"},
		{"invalid utf8 escaped", `CN=\ff`},
		{"overlong escaped", `CN=\c0\af`},
		{"empty hex", "CN=#"},
		{"odd hex", "CN=#123"},
		{"bad hex", "CN=#zz"},
		{"hex then junk", "CN=#00ab\"c"},
		{"multi no second ava", "CN=a+,OU=b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseDN(tc.in); !errors.Is(err, ErrInvalidDN) {
				t.Fatalf("ParseDN(%q) err = %v", tc.in, err)
			}
		})
	}
	if _, err := ParseDN("CN=" + strings.Repeat("a", MaxDNLength)); !errors.Is(err, ErrTooLong) {
		t.Fatal("length limit")
	}
	if _, err := ParseDN("CN=" + strings.Repeat("a", MaxDNLength-3)); err != nil {
		t.Fatalf("exact limit: %v", err)
	}
}

func TestEscapeDNValue(t *testing.T) {
	t.Parallel()
	tests := []struct{ in, want string }{
		{"", ""},
		{"plain", "plain"},
		{" a", `\ a`},
		{"a ", `a\ `},
		{" ", `\ `},
		{"#a", `\#a`},
		{"a#", "a#"},
		{`",+;<>\=`, `\"\,\+\;\<\>\\\=`},
		{"a\x00b\n\x7f", `a\00b\0a\7f`},
		{"\xff", `\ff`},
		{"\u0085", `\c2\85`},
		{"č", "č"},
		{"a b", "a b"},
	}
	for _, tc := range tests {
		if got := EscapeDNValue(tc.in); got != tc.want {
			t.Errorf("EscapeDNValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// Hostile value never changes the structure of a built DN.
	ava, err := NewAVA("CN", "x,DC=evil+OU=y\\")
	if err != nil {
		t.Fatal(err)
	}
	rdn, _ := NewRDN(ava)
	dn, _ := NewDN(rdn)
	p, err := ParseDN(dn.String())
	if err != nil || p.Len() != 1 || p.RDNs()[0].AVAs()[0].Value() != "x,DC=evil+OU=y\\" {
		t.Fatalf("hostile value: %v %q", err, dn.String())
	}
}

func TestEqualAndCanonical(t *testing.T) {
	t.Parallel()
	mk := func(s string) DN {
		d, err := ParseDN(s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	eq := [][2]string{
		{"CN=Jane,DC=Example,DC=NET", "cn=jane,dc=example,dc=net"},
		{"OU=Sales+CN=Jo,DC=x", "cn=JO+ou=sales,dc=x"},
		{`CN=Lu\C4\8Di`, "CN=LUČI"},
		{"2.5.4.3=a", "2.5.4.3=A"},
		{"", ""},
		{"CN=K", "CN=k"}, // Kelvin sign folds to k
		{"CN=#0aFF", "CN=#0AFf"},
	}
	for _, p := range eq {
		a, b := mk(p[0]), mk(p[1])
		if !a.EqualLoose(b) || a.CanonicalLoose() != b.CanonicalLoose() {
			t.Errorf("%q should equal %q", p[0], p[1])
		}
	}
	ne := [][2]string{
		{"CN=a,DC=x", "CN=a,DC=y"},
		{"CN=a,DC=x", "DC=x"},
		{"CN=a", "OU=a"},
		{"CN=a+OU=b", "CN=a"},
		{"CN=a+OU=b", "CN=a+OU=c"},
		{"CN=a,DC=x", "DC=x,CN=a"},
		{`CN=\#41`, "CN=#41"},
		{"CN=a b", "CN=a  b"},
		{"CN=#00", "CN=#01"},
	}
	for _, p := range ne {
		if mk(p[0]).EqualLoose(mk(p[1])) {
			t.Errorf("%q should not equal %q", p[0], p[1])
		}
	}
	// Canonical form is itself a valid DN that is equal to the original.
	c := mk(`CN=Smith\, John+UID=J,DC=EXAMPLE`)
	if !mk(c.CanonicalLoose()).EqualLoose(c) {
		t.Fatalf("canonical not stable: %q", c.CanonicalLoose())
	}
}

func TestDescendants(t *testing.T) {
	t.Parallel()
	mk := func(s string) DN {
		d, err := ParseDN(s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	base := mk("DC=example,DC=net")
	user := mk("CN=Jane,OU=Staff,DC=Example,DC=net")
	tests := []struct {
		child, parent DN
		strict, self  bool
	}{
		{user, base, true, true},
		{base, base, false, true},
		{base, user, false, false},
		{user, mk("OU=staff,dc=example,dc=net"), true, true},
		{user, mk("OU=Other,DC=example,DC=net"), false, false},
		{user, mk("DC=net"), true, true},
		{user, DN{}, true, true},
		{DN{}, DN{}, false, true},
		{DN{}, base, false, false},
		{mk("CN=a,DC=examplex,DC=net"), base, false, false},
	}
	for i, tc := range tests {
		if got := IsDescendantOfLoose(tc.child, tc.parent); got != tc.strict {
			t.Errorf("%d IsDescendantOfLoose = %v", i, got)
		}
		if got := IsSelfOrDescendantOfLoose(tc.child, tc.parent); got != tc.self {
			t.Errorf("%d IsSelfOrDescendantOfLoose = %v", i, got)
		}
	}
}

func TestBuildDN(t *testing.T) {
	t.Parallel()
	base, _ := ParseDN("OU=Staff,DC=example,DC=net")
	ava, err := NewAVA("CN", "Smith, John")
	if err != nil {
		t.Fatal(err)
	}
	rdn, err := NewRDN(ava)
	if err != nil {
		t.Fatal(err)
	}
	dn, err := base.Child(rdn)
	if err != nil || dn.String() != `CN=Smith\, John,OU=Staff,DC=example,DC=net` {
		t.Fatalf("Child: %v %q", err, dn.String())
	}
	if !dn.Parent().EqualLoose(base) || !base.Parent().Parent().Parent().IsRoot() || !(DN{}).Parent().IsRoot() {
		t.Fatal("Parent")
	}
	if !IsDescendantOfLoose(dn, base) {
		t.Fatal("descendant")
	}
	multi, err := NewRDN(ava, ava)
	if err != nil || multi.String() != `CN=Smith\, John+CN=Smith\, John` {
		t.Fatalf("multi: %v", err)
	}
	for _, bad := range []struct{ typ, val string }{{"", "x"}, {"1x", "x"}, {"cn;x", "x"}, {"cn", "\xff"}} {
		if _, err := NewAVA(bad.typ, bad.val); !errors.Is(err, ErrInvalidDN) {
			t.Errorf("NewAVA(%q,%q): %v", bad.typ, bad.val, err)
		}
	}
	if _, err := NewRDN(); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("empty RDN")
	}
	if _, err := NewRDN(AVA{}); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("zero AVA")
	}
	if _, err := NewDN(RDN{}); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("zero RDN in NewDN")
	}
	if _, err := base.Child(RDN{}); !errors.Is(err, ErrInvalidDN) {
		t.Fatal("zero RDN in Child")
	}
	if (RDN{}).String() != "" || (DN{}).String() != "" {
		t.Fatal("zero strings")
	}
}

func TestFoldString(t *testing.T) {
	t.Parallel()
	for _, p := range [][2]string{{"ABC", "abc"}, {"K", "k"}, {"ſ", "s"}, {"σςΣ", "ΣΣΣ"}} {
		a, b := foldString(p[0]), foldString(p[1])
		if (a == b) != strings.EqualFold(p[0], p[1]) {
			t.Errorf("fold inconsistent with EqualFold for %q %q", p[0], p[1])
		}
	}
}
