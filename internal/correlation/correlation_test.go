// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package correlation

import (
	"strings"
	"testing"
)

const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestValidID(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		"FD-1": true, "FD-24117": true, "FD-123456789012": true,
		"FD-": false, "FD-1234567890123": false, "fd-1": false, "FD-1a": false,
		"FD-1\r\nX: y": false, " FD-1": false, "FD-1 ": false, "": false, "FD-１": false,
	}
	for in, want := range cases {
		if got := ValidID(in); got != want {
			t.Errorf("ValidID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestValidTraceparent(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		tp:                      true,
		"01" + tp[2:]:           true,
		"01" + tp[2:] + "-abc":  true,
		"01" + tp[2:] + "- x":   false,
		"01" + tp[2:] + "-\r\n": false,
		"01" + tp[2:] + "x":     false,
		"00" + tp[2:] + "-abc":  false,
		"ff" + tp[2:]:           false,
		strings.ToUpper(tp):     false,
		tp[:54]:                 false,
		"00-" + strings.Repeat("0", 32) + tp[35:]:   false,
		tp[:36] + strings.Repeat("0", 16) + tp[52:]: false,
		strings.ReplaceAll(tp, "-", "_"):            false,
		"0g" + tp[2:]:                               false,
		tp[:53] + "zz":                              false,
	}
	for in, want := range cases {
		if got := ValidTraceparent(in); got != want {
			t.Errorf("ValidTraceparent(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestCanonical(t *testing.T) {
	t.Parallel()
	got, ok := Canonical("01" + tp[2:] + "-tail")
	if !ok || got != "01"+tp[2:] {
		t.Fatalf("Canonical = %q, %v", got, ok)
	}
	if _, ok := Canonical("nope"); ok {
		t.Fatal("Canonical accepted an invalid value")
	}
}

func FuzzValid(f *testing.F) {
	for _, s := range []string{tp, "FD-1", "01" + tp[2:] + "-x", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidID(s) && strings.ContainsAny(s, "\r\n \t") {
			t.Fatalf("ValidID accepted whitespace: %q", s)
		}
		if ValidTraceparent(s) {
			c, ok := Canonical(s)
			if !ok || len(c) != traceparentLen || !ValidTraceparent(c) {
				t.Fatalf("canonical form invalid for %q", s)
			}
			for i := range len(s) {
				if s[i] <= ' ' || s[i] >= 0x7f {
					t.Fatalf("accepted control or space byte in %q", s)
				}
			}
		}
	})
}
