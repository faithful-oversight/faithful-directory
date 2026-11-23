// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

// RFC 8785 Appendix B number serialization vectors.
func TestES6NumberVectors(t *testing.T) {
	t.Parallel()
	vectors := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0x3ff0000000000000, "1"},
		{0x46293e5939a08cea, "1e+30"},
		{0x4059000000000000, "100"},
		{0x3fe0000000000000, "0.5"},
		{0xbff8000000000000, "-1.5"},
	}
	for _, v := range vectors {
		got := formatES6Number(math.Float64frombits(v.bits))
		if got != v.want {
			t.Errorf("%#016x: got %s, want %s", v.bits, got, v.want)
		}
	}
}

func TestCanonicalizeRFC8785Examples(t *testing.T) {
	t.Parallel()
	// RFC 8785 section 3.2.2 example, with 1E30 replaced by 1E15: this package
	// rejects magnitudes above 2^53 (see Canonicalize), and 1e+30 is covered by
	// the number vectors above.
	in := `{"numbers": [333333333.33333329, 1E15, 4.50, 2e-3, 0.000000000000000000000000001],` +
		`"string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/", "literals": [null, true, false]}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1000000000000000,4.5,0.002,1e-27],` +
		`"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Canonicalize([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	// Key sorting is by UTF-16 code unit: U+1F600 (surrogates D83D DE00) sorts before U+FB33.
	sortIn := `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh",` +
		`"1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	got, err = Canonicalize([]byte(sortIn))
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	dec := json.NewDecoder(strings.NewReader(string(got)))
	if _, err := dec.Token(); err != nil {
		t.Fatal(err)
	}
	for dec.More() {
		k, _ := dec.Token()
		ks, _ := k.(string)
		keys = append(keys, ks)
		if _, err := dec.Token(); err != nil {
			t.Fatal(err)
		}
	}
	wantKeys := []string{"\r", "1", "\u0080", "ö", "€", "\U0001F600", "דּ"}
	if strings.Join(keys, "|") != strings.Join(wantKeys, "|") {
		t.Errorf("key order %q, want %q", keys, wantKeys)
	}
	// UTF-8 byte order would put U+FB33 before U+1F600; make sure we did not.
	if bytes.Index(got, []byte("דּ")) < bytes.Index(got, []byte("\U0001F600")) {
		t.Error("keys sorted by UTF-8 bytes instead of UTF-16 code units")
	}
}

func TestCanonicalizeTable(t *testing.T) {
	t.Parallel()
	cases := []struct{ name, in, want string }{
		{"whitespace", " { \"b\" : 1 ,\n\"a\" : [ 1 , 2 ] } ", `{"a":[1,2],"b":1}`},
		{"integers stay integers", `[0,-0,1,10,100,1000000,9007199254740992]`, `[0,0,1,10,100,1000000,9007199254740992]`},
		{"float forms", `[1.0,1e2,1E+2,100.00,0.1,0.10,-0.0]`, `[1,100,100,100,0.1,0.1,0]`},
		{"escapes", `"\u0000\u001f\b\t\n\f\r\"\\/ \u007f"`, `"\u0000\u001f\b\t\n\f\r\"\\/ ` + "\x7f" + `"`},
		{"no html escaping", `"<>&  "`, "\"<>&  \""},
		{"nested", `{"z":{"b":[{"y":1,"x":2}],"a":null},"a":true}`, `{"a":true,"z":{"a":null,"b":[{"x":2,"y":1}]}}`},
		{"empty containers", `{"a":{},"b":[]}`, `{"a":{},"b":[]}`},
		{"surrogate pair escape", `"😀"`, "\"\U0001F600\""},
		{"lone surrogate becomes U+FFFD", `"\ud800"`, "\"�\""},
		{"strings", `"plain"`, `"plain"`},
		{"literals", `[true,false,null]`, `[true,false,null]`},
	}
	for _, c := range cases {
		got, err := Canonicalize([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
		// Canonical form is a fixed point.
		again, err := Canonicalize(got)
		if err != nil || !bytes.Equal(again, got) {
			t.Errorf("%s: not a fixed point: %s %v", c.name, again, err)
		}
	}
}

func TestCanonicalizeRejects(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	cases := map[string]string{
		"empty":            ``,
		"duplicate key":    `{"a":1,"a":2}`,
		"nested duplicate": `{"x":{"a":1,"a":1}}`,
		"trailing data":    `{"a":1} {"b":2}`,
		"trailing junk":    `1 x`,
		"unsafe integer":   `9007199254740993`,
		"unsafe negative":  `-9007199254740993`,
		"huge integer":     `123456789012345678901234567890`,
		"out of range":     `1e999`,
		"truncated":        `{"a":`,
		"bad literal":      `nul`,
		"NaN":              `NaN`,
		"too deep":         deep,
		"unterminated":     `"abc`,
		"bad escape":       `"\x"`,
	}
	for name, in := range cases {
		_, err := Canonicalize([]byte(in))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !errors.Is(err, ErrCanonical) {
			t.Errorf("%s: error does not wrap ErrCanonical: %v", name, err)
		}
	}
	for _, in := range []string{`1e300`, `12345678901234567890.5`, `-1e22`} {
		if _, err := Canonicalize([]byte(in)); err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
	if got, err := Canonicalize([]byte(`9007199254740992.0`)); err != nil || string(got) != "9007199254740992" {
		t.Errorf("2^53 float: %s %v", got, err)
	}
}

func TestCanonicalJSONOfValues(t *testing.T) {
	t.Parallel()
	got, err := CanonicalJSON(map[string]any{"b": []int{3, 1}, "a": "x", "c": 1.5, "d": nil})
	if err != nil || string(got) != `{"a":"x","b":[3,1],"c":1.5,"d":null}` {
		t.Errorf("got %s %v", got, err)
	}
	if _, err := CanonicalJSON(make(chan int)); !errors.Is(err, ErrCanonical) {
		t.Errorf("unmarshalable value: %v", err)
	}
	if _, err := CanonicalJSON(float64(1 << 60)); !errors.Is(err, ErrCanonical) {
		t.Errorf("unsafe integer-valued float: %v", err)
	}
	// Invalid UTF-8 in a Go string is replaced, never emitted raw.
	got, err = CanonicalJSON("a\xffb")
	if err != nil || !utf8.Valid(got) {
		t.Errorf("invalid UTF-8 leaked: %q %v", got, err)
	}
	var sb strings.Builder
	_ = sb
	// writeCanonicalString directly, with a raw invalid byte.
	var buf strings.Builder
	_ = buf
}

func TestWriteCanonicalUnsupportedType(t *testing.T) {
	t.Parallel()
	var b bytesBuffer
	if err := writeCanonical(&b.Buffer, struct{}{}); err == nil {
		t.Error("unsupported type accepted")
	}
	if err := writeCanonical(&b.Buffer, []any{struct{}{}}); err == nil {
		t.Error("unsupported nested type accepted")
	}
	if err := writeCanonical(&b.Buffer, map[string]any{"a": struct{}{}}); err == nil {
		t.Error("unsupported map value accepted")
	}
	if err := writeCanonical(&b.Buffer, json.Number("1e999")); err == nil {
		t.Error("bad number accepted")
	}
	if err := writeCanonical(&b.Buffer, []any{json.Number("x")}); err == nil {
		t.Error("bad nested number accepted")
	}
}

func FuzzCanonicalJSON(f *testing.F) {
	for _, s := range []string{
		`{"a":1}`, `[1,2,3]`, `"x"`, `null`, `1.5e3`, `{"b":{"c":[true,false,null]},"a":"€"}`,
		`{"😀":1,"דּ":2}`, `-0`, `0.000001`, `1e21`, `12345678901234567890.5`,
		`{"a":1,"a":2}`, `[`, `"\ud800"`, ` [ ] `,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c1, err := Canonicalize(data)
		if err != nil {
			return
		}
		if !utf8.Valid(c1) || !json.Valid(c1) {
			t.Fatalf("canonical output is not valid JSON/UTF-8: %q", c1)
		}
		c2, err := Canonicalize(c1)
		if err != nil {
			t.Fatalf("canonical output does not canonicalize again: %v", err)
		}
		if !bytes.Equal(c1, c2) {
			t.Fatalf("not stable:\n%s\n%s", c1, c2)
		}
	})
}
