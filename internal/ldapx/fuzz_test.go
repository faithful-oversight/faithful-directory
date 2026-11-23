// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzEscapeValue(f *testing.F) {
	for _, s := range []string{"", "*)(objectClass=*", "admin)(|(uid=*", "\x00", "\xff\xfe", "café", `\2a`, "a\nb", " "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out := EscapeValue(in)
		if !utf8.ValidString(out) || strings.ContainsAny(out, "*()\x00") {
			t.Fatalf("unsafe output %q for %q", out, in)
		}
		for i := 0; i < len(out); i++ {
			if out[i] == '\\' {
				if i+2 >= len(out) {
					t.Fatalf("dangling backslash in %q", out)
				}
				if _, ok := unhex(out[i+1]); !ok {
					t.Fatalf("bad escape in %q", out)
				}
				if _, ok := unhex(out[i+2]); !ok {
					t.Fatalf("bad escape in %q", out)
				}
				i += 2
			}
		}
		back, err := UnescapeValue(out)
		if err != nil || back != in {
			t.Fatalf("unescape(%q) = %q, %v; want %q", out, back, err, in)
		}
		// Whatever the value, it must stay a single leaf when embedded.
		fl, err := Eq("cn", in).Build()
		if err != nil {
			if len(in) > MaxFilterLength/3 {
				return
			}
			t.Fatal(err)
		}
		p, err := Parse(fl)
		if err != nil || !Equal(p, Eq("cn", in)) {
			t.Fatalf("embedded round trip %q: %v", fl, err)
		}
	})
}

func FuzzParseFilter(f *testing.F) {
	seeds := []string{
		`(cn=Babs Jensen)`, `(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))`, `(o=univ*of*mich*)`, `(:dn:2.4.6.8.10:=Dino)`,
		`(bin=\00\00\00\04)`, `(&)`, `(|)`, `(!(a=b))`, `(cn:=x)`, `(a>=1)`, `(a~=\2a)`, `(cn=*)`, `((`, `)`, `(a=\`,
		`(memberOf:1.2.840.113556.1.4.1941:=CN=a,DC=b)`, "(a=\xff)",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		fl, err := Parse(in)
		if err != nil {
			return
		}
		s, err := fl.Build()
		if err != nil {
			t.Fatalf("parsed filter does not build: %v (%q)", err, in)
		}
		g, err := Parse(s)
		if err != nil {
			t.Fatalf("re-parse of %q failed: %v", s, err)
		}
		if !Equal(fl, g) || g.String() != s {
			t.Fatalf("round trip mismatch for %q -> %q", in, s)
		}
	})
}

func FuzzParseDN(f *testing.F) {
	for _, s := range []string{
		`UID=jsmith,DC=example,DC=net`, `OU=Sales+CN=J.  Smith,DC=example,DC=net`, `CN=James \"Jim\" Smith\, III,DC=example,DC=net`,
		`CN=Before\0dAfter`, `1.3.6.1.4.1.1466.0=#04024869`, `CN=Lu\C4\8Di\C4\87`, ``, `CN=\ `, `CN=\#`, `CN=a\`, `=`, `CN=#`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		dn, err := ParseDN(in)
		if err != nil {
			return
		}
		s := dn.String()
		dn2, err := ParseDN(s)
		if err != nil {
			t.Fatalf("re-parse of %q (from %q) failed: %v", s, in, err)
		}
		if !reflect.DeepEqual(dn, dn2) || dn2.String() != s {
			t.Fatalf("unstable round trip %q -> %q", in, s)
		}
		if !dn.Equal(dn2) || dn.Canonical() != dn2.Canonical() {
			t.Fatalf("canonical mismatch for %q", in)
		}
		c, err := ParseDN(dn.Canonical())
		if err != nil || !c.Equal(dn) {
			t.Fatalf("canonical %q not stable: %v", dn.Canonical(), err)
		}
	})
}

func FuzzSID(f *testing.F) {
	for _, s := range []string{"S-1-5-32-544", "S-1-0x010000000000-1", "S-1-", ""} {
		f.Add(s, []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0})
	}
	f.Fuzz(func(t *testing.T, s string, b []byte) {
		if sid, err := ParseSID(s); err == nil {
			if sid.String() != s {
				t.Fatalf("non-canonical accepted: %q -> %q", s, sid.String())
			}
			back, err := ParseSIDBytes(sid.Bytes())
			if err != nil || back.String() != s {
				t.Fatal("binary round trip")
			}
		}
		if sid, err := ParseSIDBytes(b); err == nil {
			if !reflect.DeepEqual(sid.Bytes(), b) {
				t.Fatalf("bytes round trip %x", b)
			}
			if p, err := ParseSID(sid.String()); err != nil || p.String() != sid.String() {
				t.Fatal("string round trip")
			}
		}
	})
}

func FuzzGUID(f *testing.F) {
	f.Add("00112233-4455-6677-8899-aabbccddeeff")
	f.Fuzz(func(t *testing.T, s string) {
		g, err := ParseObjectGUID(s)
		if err != nil {
			return
		}
		out := FormatObjectGUID(g)
		g2, err := ParseObjectGUID(out)
		if err != nil || g2 != g || !strings.EqualFold(strings.Trim(s, "{}"), out) {
			t.Fatalf("guid round trip %q %q", s, out)
		}
	})
}
