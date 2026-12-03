// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"errors"
	"strings"
	"testing"
)

func TestRFC4515Examples(t *testing.T) {
	t.Parallel()
	// input is the RFC text; want is this package's canonical rendering.
	tests := []struct{ in, want string }{
		{`(cn=Babs Jensen)`, `(cn=Babs Jensen)`},
		{`(!(cn=Tim Howes))`, `(!(cn=Tim Howes))`},
		{`(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))`, `(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))`},
		{`(o=univ*of*mich*)`, `(o=univ*of*mich*)`},
		{`(cn:caseExactMatch:=Fred Flintstone)`, `(cn:caseExactMatch:=Fred Flintstone)`},
		{`(cn:=Betty Rubble)`, `(cn:=Betty Rubble)`},
		{`(sn:dn:2.4.6.8.10:=Barney Rubble)`, `(sn:dn:2.4.6.8.10:=Barney Rubble)`},
		{`(o:dn:=Ace Industry)`, `(o:dn:=Ace Industry)`},
		{`(:1.2.3:=Wilma Flintstone)`, `(:1.2.3:=Wilma Flintstone)`},
		{`(:DN:2.4.6.8.10:=Dino)`, `(:dn:2.4.6.8.10:=Dino)`},
		{`(o=Parens R Us \28for all your parenthetical needs\29)`, `(o=Parens R Us \28for all your parenthetical needs\29)`},
		{`(cn=*\2A*)`, `(cn=*\2a*)`},
		{`(filename=C:\5cMyFile)`, `(filename=C:\5cMyFile)`},
		{`(bin=\00\00\00\04)`, `(bin=\00\00\00\04)`},
		{`(sn=Lu\c4\8di\c4\87)`, "(sn=Lu\u010di\u0107)"},
		{`(1.3.6.1.4.1.1466.0=\04\02\48\69)`, `(1.3.6.1.4.1.1466.0=\04\02\48\69)`},
		{`(&)`, `(&)`},
		{`(|)`, `(|)`},
		{`(cn>=a)`, `(cn>=a)`},
		{`(cn<=a)`, `(cn<=a)`},
		{`(cn~=a)`, `(cn~=a)`},
		{`(cn=*)`, `(cn=*)`},
		{`(cn=*a)`, `(cn=*a)`},
		{`(cn=a*b)`, `(cn=a*b)`},
		{`(userCertificate;binary=*)`, `(userCertificate;binary=*)`},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			f, err := Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			got, err := f.Build()
			if err != nil || got != tc.want {
				t.Fatalf("Build = %q, %v; want %q", got, err, tc.want)
			}
			g, err := Parse(got)
			if err != nil || !Equal(f, g) || g.String() != got {
				t.Fatalf("round trip failed: %v", err)
			}
		})
	}
}

func TestBuilders(t *testing.T) {
	t.Parallel()
	guid := [16]byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	sid, err := ParseSID("S-1-5-32-544")
	if err != nil {
		t.Fatal(err)
	}
	dn, err := ParseDN("CN=Admins,DC=example,DC=net")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		f    Filter
		want string
	}{
		{"and", And(Eq("a", "1"), Present("b")), "(&(a=1)(b=*))"},
		{"or", Or(Eq("a", "1")), "(|(a=1))"},
		{"not", Not(Eq("a", "1")), "(!(a=1))"},
		{"true", AllTrue(), "(&)"},
		{"false", AllFalse(), "(|)"},
		{"ge", GE("a", "1"), "(a>=1)"},
		{"le", LE("a", "1"), "(a<=1)"},
		{"approx", Approx("a", "1"), "(a~=1)"},
		{"substr", Substring("cn", "a", []string{"b", "c"}, "d"), "(cn=a*b*c*d)"},
		{"substr final", Substring("cn", "", nil, "d"), "(cn=*d)"},
		{"ext", ExtensibleMatch("", "1.2.3", "x", true), "(:dn:1.2.3:=x)"},
		{"ext attr only", ExtensibleMatch("cn", "", "x", false), "(cn:=x)"},
		{"memberOf", MemberOfChain("CN=Admins,DC=example,DC=net"), `(memberOf:1.2.840.113556.1.4.1941:=CN=Admins,DC=example,DC=net)`},
		{"bitand", BitAnd("userAccountControl", 2), "(userAccountControl:1.2.840.113556.1.4.803:=2)"},
		{"bitor", BitOr("userAccountControl", 4294967295), "(userAccountControl:1.2.840.113556.1.4.804:=4294967295)"},
		{"eqdn", EqDN("manager", dn), "(manager=CN=Admins,DC=example,DC=net)"},
		{"guid", ObjectGUIDEq(guid), `(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff)`},
		{"sid", ObjectSIDEq(sid), `(objectSid=\01\02\00\00\00\00\00\05\20\00\00\00\20\02\00\00)`},
		{"eqbytes", EqBytes("x", []byte("ab")), `(x=\61\62)`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.f.Build()
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
			if tc.f.String() != got {
				t.Fatal("String differs from Build")
			}
			p, err := Parse(got)
			if err != nil || !tc.f.Equal(p) {
				t.Fatalf("round trip: %v", err)
			}
		})
	}
}

func TestBuilderErrors(t *testing.T) {
	t.Parallel()
	deep := Eq("a", "b")
	for range MaxFilterDepth {
		deep = Not(deep)
	}
	huge := Eq("a", strings.Repeat("x", MaxFilterLength))
	share := Eq("a", strings.Repeat("x", 1000))
	for range 25 {
		share = And(share, share) // exponential if not bounded
	}
	tests := []struct {
		name string
		f    Filter
		want error
	}{
		{"zero", Filter{}, ErrNilFilter},
		{"empty and", And(), ErrEmptyComposite},
		{"empty or", Or(), ErrEmptyComposite},
		{"nil child and", And(Filter{}), ErrNilFilter},
		{"nil child or", Or(Eq("a", "b"), Filter{}), ErrNilFilter},
		{"nil child not", Not(Filter{}), ErrNilFilter},
		{"bad attr eq", Eq("a)(b", "x"), ErrInvalidAttribute},
		{"bad attr present", Present(""), ErrInvalidAttribute},
		{"bad attr substring", Substring("1a", "x", nil, ""), ErrInvalidAttribute},
		{"bad attr nested", And(Eq("ok", "1"), Not(Eq("bad attr", "1"))), ErrInvalidAttribute},
		{"substring empty", Substring("cn", "", nil, ""), ErrInvalidFilter},
		{"substring empty any", Substring("cn", "a", []string{""}, ""), ErrInvalidFilter},
		{"ext empty", ExtensibleMatch("", "", "x", false), ErrInvalidFilter},
		{"ext bad attr", ExtensibleMatch("a b", "", "x", false), ErrInvalidAttribute},
		{"ext bad rule", ExtensibleMatch("cn", "1..2", "x", false), ErrInvalidMatchingRule},
		{"ext rule dn", ExtensibleMatch("cn", "DN", "x", false), ErrInvalidMatchingRule},
		{"memberOf bad dn", MemberOfChain("not a dn"), ErrInvalidDN},
		{"memberOf root", MemberOfChain(""), ErrInvalidFilter},
		{"too deep", Not(deep), ErrTooDeep},
		{"too long", huge, ErrTooLong},
		{"shared blowup", share, ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, err := tc.f.Build()
			if !errors.Is(err, tc.want) || s != "" {
				t.Fatalf("Build = %q, %v; want %v", s, err, tc.want)
			}
			if tc.f.String() != "" {
				t.Fatal("String must fail closed")
			}
		})
	}
	if !Equal(deep, deep) || Equal(deep, Filter{}) || !Equal(Filter{}, Filter{}) {
		t.Fatal("Equal on trees/nil")
	}
	if !Equal(Eq("a", "b"), EqBytes("a", []byte("b"))) {
		t.Fatal("raw flag must not matter to Equal")
	}
	if !Equal(And(), And()) || Equal(And(), Not(Filter{})) {
		t.Fatal("Equal on error nodes")
	}
}

func TestEqualDifferences(t *testing.T) {
	t.Parallel()
	a := Substring("cn", "a", []string{"b"}, "c")
	for _, b := range []Filter{
		Substring("cn", "a", []string{"x"}, "c"),
		Substring("cn", "a", []string{"b", "d"}, "c"),
		Substring("cn", "a", []string{"b"}, "z"),
		Eq("cn", "a"),
		And(Eq("cn", "a")),
		And(Eq("cn", "a"), Eq("cn", "b")),
		ExtensibleMatch("cn", "", "a", true),
	} {
		if Equal(a, b) || Equal(b, a) {
			t.Fatalf("unexpectedly equal: %v", b)
		}
	}
	if Equal(And(Eq("a", "1"), Eq("b", "2")), And(Eq("a", "1"), Eq("b", "3"))) {
		t.Fatal("kids differ")
	}
	if Equal(ExtensibleMatch("cn", "1.2", "a", false), ExtensibleMatch("cn", "1.3", "a", false)) {
		t.Fatal("rule differs")
	}
}

func TestImmutability(t *testing.T) {
	t.Parallel()
	parts := []string{"b"}
	f := Substring("cn", "a", parts, "c")
	parts[0] = "evil)(x=*"
	if got := f.String(); got != "(cn=a*b*c)" {
		t.Fatalf("caller mutation leaked: %q", got)
	}
	kids := []Filter{Eq("a", "1")}
	g := And(kids...)
	kids[0] = Eq("a", "2")
	if g.String() != "(&(a=1))" {
		t.Fatal("kids mutated")
	}
}

func TestInjectionAttempts(t *testing.T) {
	t.Parallel()
	values := []string{
		"*)(objectClass=*", "admin)(|(uid=*", "*", "\x00", "a\x00b", "\\", "\\29", "(", ")",
		"\xff\xfe", "\xc0\xaf", "\xed\xa0\x80", "caf\u00e9", "\u2028", "\u200b", "\U0001F600", "a\nb", "\x7f",
	}
	for _, v := range values {
		for _, f := range []Filter{Eq("cn", v), GE("cn", v), LE("cn", v), Approx("cn", v),
			Substring("cn", v+"x", []string{v + "y"}, v+"z"), ExtensibleMatch("cn", "", v, false), EqBytes("cn", []byte(v))} {
			s, err := f.Build()
			if err != nil {
				t.Fatalf("%q: %v", v, err)
			}
			p, err := Parse(s)
			if err != nil || !Equal(f, p) {
				t.Fatalf("%q: %q did not round trip: %v", v, s, err)
			}
			if p.n.kind == kAnd || p.n.kind == kOr {
				t.Fatalf("%q: injected structure", v)
			}
			if strings.Count(s, "(") != 1 || strings.Count(s, ")") != 1 {
				t.Fatalf("%q: parentheses leaked in %q", v, s)
			}
		}
	}
	// A hostile attribute is an error, never interpolated.
	for _, a := range []string{"cn=*)(objectClass", "cn)", "(cn", "cn\x00", "cn ", "cn:dn", "*", "member;range=0-5", ""} {
		if _, err := Eq(a, "x").Build(); !errors.Is(err, ErrInvalidAttribute) {
			t.Fatalf("attr %q: %v", a, err)
		}
	}
	// An injected DN into MemberOfChain is a parse error or stays one value.
	f := MemberOfChain(`CN=x,DC=a)(objectClass=*`)
	if s := f.String(); strings.Count(s, "(") != 1 {
		t.Fatalf("DN injection: %q", s)
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("(!", MaxFilterDepth) + "(a=b)" + strings.Repeat(")", MaxFilterDepth)
	tests := []struct {
		name, in string
		want     error
	}{
		{"empty", "", ErrInvalidFilter},
		{"no parens", "cn=a", ErrInvalidFilter},
		{"lone open", "(", ErrInvalidFilter},
		{"open and", "(&", ErrInvalidFilter},
		{"unterminated", "(cn=a", ErrInvalidFilter},
		{"trailing", "(cn=a)x", ErrInvalidFilter},
		{"trailing filter", "(cn=a)(cn=b)", ErrInvalidFilter},
		{"space", " (cn=a)", ErrInvalidFilter},
		{"inner space attr", "(c n=a)", ErrInvalidFilter},
		{"missing op", "(cn)", ErrInvalidFilter},
		{"bad op", "(cn!a)", ErrInvalidFilter},
		{"empty attr", "(=a)", ErrInvalidAttribute},
		{"bad attr", "(1x=a)", ErrInvalidAttribute},
		{"star ge", "(cn>=a*)", ErrInvalidValue},
		{"star ext", "(cn:=a*)", ErrInvalidFilter},
		{"star approx", "(cn~=*)", ErrInvalidValue},
		{"raw paren", "(cn=a(b)", ErrInvalidFilter},
		{"bad escape", `(cn=\zz)`, ErrInvalidValue},
		{"short escape", `(cn=\4)`, ErrInvalidValue},
		{"trailing backslash", `(cn=a\)`, ErrInvalidValue},
		{"raw nul", "(cn=a\x00b)", ErrInvalidValue},
		{"raw control", "(cn=a\nb)", ErrInvalidValue},
		{"raw del", "(cn=a\x7fb)", ErrInvalidValue},
		{"bad utf8", "(cn=a\xffb)", ErrInvalidFilter},
		{"double star", "(cn=a**b)", ErrInvalidFilter},
		{"bad sub escape", `(cn=a*\q)`, ErrInvalidValue},
		{"not no operand", "(!)", ErrInvalidFilter},
		{"not two", "(!(a=b)(c=d))", ErrInvalidFilter},
		{"and junk", "(&x)", ErrInvalidFilter},
		{"and child error", "(&(a=b)(1=c))", ErrInvalidAttribute},
		{"not child error", "(!(1=c))", ErrInvalidAttribute},
		{"ext no colon eq", "(cn:dn)", ErrInvalidFilter},
		{"ext nothing", "(:=a)", ErrInvalidFilter},
		{"ext only dn", "(:dn:=a)", ErrInvalidFilter},
		{"ext empty rule", "(cn::=a)", ErrInvalidFilter},
		{"ext empty rule dn", "(cn:dn::=a)", ErrInvalidFilter},
		{"ext too many", "(cn:dn:1.2:3.4:=a)", ErrInvalidFilter},
		{"ext bad attr", "(1x:=a)", ErrInvalidAttribute},
		{"ext bad rule", "(cn:1..2:=a)", ErrInvalidMatchingRule},
		{"ext bad value", `(cn:=\zz)`, ErrInvalidValue},
		{"too deep", deep, ErrTooDeep},
		{"too long", "(cn=" + strings.Repeat("a", MaxFilterLength) + ")", ErrTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse(tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("Parse(%q) err = %v; want %v", tc.in, err, tc.want)
			}
		})
	}
}

func TestParseLimitsBoundary(t *testing.T) {
	t.Parallel()
	ok := strings.Repeat("(!", MaxFilterDepth-1) + "(a=b)" + strings.Repeat(")", MaxFilterDepth-1)
	f, err := Parse(ok)
	if err != nil {
		t.Fatalf("depth %d should parse: %v", MaxFilterDepth, err)
	}
	if got, err := f.Build(); err != nil || got != ok {
		t.Fatalf("depth boundary build: %v", err)
	}
	pad := MaxFilterLength - len("(cn=)")
	exact := "(cn=" + strings.Repeat("a", pad) + ")"
	if _, err := Parse(exact); err != nil {
		t.Fatalf("exact max length: %v", err)
	}
	if _, err := Eq("cn", strings.Repeat("a", pad)).Build(); err != nil {
		t.Fatalf("exact max length build: %v", err)
	}
	if _, err := Eq("cn", strings.Repeat("a", pad+1)).Build(); !errors.Is(err, ErrTooLong) {
		t.Fatalf("over max length build: %v", err)
	}
}

func TestParseWideFilter(t *testing.T) {
	t.Parallel()
	var sb strings.Builder
	sb.WriteString("(|")
	for range 500 {
		sb.WriteString("(cn=a)")
	}
	sb.WriteString(")")
	f, err := Parse(sb.String())
	if err != nil || f.String() != sb.String() {
		t.Fatalf("wide filter: %v", err)
	}
}

func TestEmptyAssertionValuesRefused(t *testing.T) {
	t.Parallel()
	empties := map[string]Filter{
		"Eq": Eq("member", ""), "GE": GE("member", ""), "LE": LE("member", ""), "Approx": Approx("member", ""),
		"EqBytes": EqBytes("member", nil), "EqBytes empty": EqBytes("member", []byte{}),
		"EqDN root": EqDN("member", DN{}),
		"nested":    And(Eq("objectClass", "user"), Not(Eq("member", ""))),
	}
	for name, f := range empties {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := f.Build()
			if !errors.Is(err, ErrInvalidFilter) || s != "" || !strings.Contains(err.Error(), "Present") {
				t.Fatalf("Build = %q, %v; want ErrInvalidFilter", s, err)
			}
			if f.String() != "" {
				t.Fatalf("String = %q, want empty for an invalid filter", f.String())
			}
		})
	}
	// Parse refuses the same forms, so parsed text cannot bypass the rule.
	for _, in := range []string{"(member=)", "(member>=)", "(member<=)", "(member~=)", "(&(a=b)(!(member=)))"} {
		if _, err := Parse(in); !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("Parse(%q) = %v, want ErrInvalidFilter", in, err)
		}
	}
	// Non-empty values and Present are unaffected.
	for _, f := range []Filter{Eq("member", "x"), Present("member"), Eq("member", " "), Eq("member", "\x00")} {
		if _, err := f.Build(); err != nil {
			t.Errorf("%v: %v", f, err)
		}
	}
}
