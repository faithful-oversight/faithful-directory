// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestGUIDVectors(t *testing.T) {
	t.Parallel()
	// Derived by hand: Data1, Data2, Data3 are little-endian in AD's octet
	// string, so the first 4, next 2 and next 2 bytes are reversed in text.
	tests := []struct {
		raw  [16]byte
		text string
	}{
		{[16]byte{0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, "00112233-4455-6677-8899-aabbccddeeff"},
		// User-Change-Password control access right, rightsGuid published by Microsoft.
		{[16]byte{0x53, 0x1a, 0x72, 0xab, 0x2f, 0x1e, 0xd0, 0x11, 0x98, 0x19, 0x00, 0xaa, 0x00, 0x40, 0x52, 0x9b}, "ab721a53-1e2f-11d0-9819-00aa0040529b"},
		{[16]byte{}, "00000000-0000-0000-0000-000000000000"},
	}
	for _, tc := range tests {
		if got := FormatObjectGUID(tc.raw); got != tc.text {
			t.Errorf("Format = %q, want %q", got, tc.text)
		}
		for _, in := range []string{tc.text, "{" + tc.text + "}", strings.ToUpper(tc.text)} {
			g, err := ParseObjectGUID(in)
			if err != nil || g != tc.raw {
				t.Errorf("Parse(%q) = %x, %v", in, g, err)
			}
		}
	}
	g := tests[0].raw
	if got := GUIDDN(g); got != "<GUID=33221100554477668899aabbccddeeff>" {
		t.Fatal(got)
	}
}

func TestGUIDErrors(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"", "00112233445566778899aabbccddeeff", "00112233-4455-6677-8899-aabbccddeef", "0011223g-4455-6677-8899-aabbccddeeff",
		"00112233_4455-6677-8899-aabbccddeeff", "{00112233-4455-6677-8899-aabbccddeeff", "00112233-4455-6677-8899-aabbccddeeff}", "00112233-4455-6677-8899-aabbccddeeff00", "0011223-34455-6677-8899-aabbccddeeff"} {
		if _, err := ParseObjectGUID(in); !errors.Is(err, ErrInvalidGUID) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := ObjectGUIDFromBytes(make([]byte, 15)); !errors.Is(err, ErrInvalidGUID) {
		t.Fatal("short")
	}
	if g, err := ObjectGUIDFromBytes(bytes.Repeat([]byte{7}, 16)); err != nil || g[15] != 7 {
		t.Fatal("ok")
	}
}

func TestSIDVectors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		text string
		raw  []byte
	}{
		{"S-1-5-32-544", []byte{1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0}},
		{"S-1-1-0", []byte{1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0}},
		{"S-1-5-18", []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}},
		{"S-1-5-21-1004336348-1177238915-682003330-512", []byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xdc, 0xf4, 0xdc, 0x3b, 0x83, 0x3d, 0x2b, 0x46, 0x82, 0x8b, 0xa6, 0x28, 0x00, 0x02, 0, 0}},
		{"S-1-0", []byte{1, 0, 0, 0, 0, 0, 0, 0}},
		{"S-1-0x010000000000-1", []byte{1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0}},
		{"S-1-4294967295-4294967295", []byte{1, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range tests {
		sid, err := ParseSID(tc.text)
		if err != nil {
			t.Errorf("%s: %v", tc.text, err)
			continue
		}
		if sid.String() != tc.text || !bytes.Equal(sid.Bytes(), tc.raw) {
			t.Errorf("%s: String %q Bytes %x", tc.text, sid.String(), sid.Bytes())
		}
		b, err := ParseSIDBytes(tc.raw)
		if err != nil || b.String() != tc.text {
			t.Errorf("%s: ParseSIDBytes %v %v", tc.text, b, err)
		}
		if s, err := FormatSID(tc.raw); err != nil || s != tc.text {
			t.Errorf("FormatSID %q %v", s, err)
		}
	}
	sid, _ := ParseSID("S-1-5-21-1-2-3-512")
	if rid, ok := sid.RID(); !ok || rid != 512 || sid.Authority() != 5 || len(sid.SubAuthorities()) != 5 {
		t.Fatal("accessors")
	}
	sid.SubAuthorities()[0] = 99
	if sid.String() != "S-1-5-21-1-2-3-512" {
		t.Fatal("copy")
	}
	if _, ok := (SID{}).RID(); ok {
		t.Fatal("rid on empty")
	}
	if SIDDN(sid) != "<SID=S-1-5-21-1-2-3-512>" {
		t.Fatal("SIDDN")
	}
}

func TestSIDErrors(t *testing.T) {
	t.Parallel()
	s16 := "S-1-5" + strings.Repeat("-1", 16)
	for _, in := range []string{"", "S", "S-1", "s-1-5-1", "S-2-5-1", "S-1-", "S-1-5-", "S-1-05-1", "S-1-5-01", "S-1-+5-1", "S-1--5", "S-1-5-4294967296",
		"S-1-4294967296-1", "S-1-0x000000000005-1", "S-1-0x0100000000-1", "S-1-0x01000000000g-1", "S-1-0X010000000000-1", "S-1-0xFFFFFFFFFFFF-1", "S-1-5-1a", "S-1-5- 1", s16, strings.Repeat("S", 300)} {
		if _, err := ParseSID(in); !errors.Is(err, ErrInvalidSID) {
			t.Errorf("%q: %v", in, err)
		}
	}
	bins := [][]byte{nil, {1}, {1, 0, 0, 0, 0, 0, 0}, {2, 0, 0, 0, 0, 0, 0, 5}, {1, 1, 0, 0, 0, 0, 0, 5}, {1, 0, 0, 0, 0, 0, 0, 5, 0}, {1, 16, 0, 0, 0, 0, 0, 5}, append([]byte{1, 1, 0, 0, 0, 0, 0, 5}, make([]byte, 8)...)}
	for _, b := range bins {
		if _, err := ParseSIDBytes(b); !errors.Is(err, ErrInvalidSID) {
			t.Errorf("%x: %v", b, err)
		}
	}
	if _, err := FormatSID([]byte{1}); !errors.Is(err, ErrInvalidSID) {
		t.Fatal("FormatSID")
	}
	if _, err := NewSID(1 << 48); !errors.Is(err, ErrInvalidSID) {
		t.Fatal("authority range")
	}
	if _, err := NewSID(5, make([]uint32, 16)...); !errors.Is(err, ErrInvalidSID) {
		t.Fatal("subs range")
	}
	if s, err := NewSID(5, 32, 544); err != nil || s.String() != "S-1-5-32-544" {
		t.Fatal("NewSID")
	}
}

func TestClip(t *testing.T) {
	t.Parallel()
	if clip("abc") != "abc" || len(clip(strings.Repeat("x", 100))) != 67 {
		t.Fatal("clip")
	}
}
