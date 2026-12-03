// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ed25519"
	"testing"
)

func FuzzParseKeyList(f *testing.F) {
	for _, s := range []string{
		"", "# c\n", "k1 " + "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"k1 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "k1\nk2 zz", "a b c", "k1 x\nk1 y",
		"k1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff last-seq=5 not-after=2026-12-01T00:00:00Z",
		"k1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff last-seq=0",
		"k1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff last-seq=1 last-seq=2",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		keys, bounds, err := parseKeyList(s)
		if err != nil {
			if keys != nil || bounds != nil {
				t.Fatal("keys returned with an error")
			}
			return
		}
		for id, b := range bounds {
			if _, ok := keys[id]; !ok || b.IsZero() {
				t.Fatalf("bound for %q is for an unknown key or limits nothing: %+v", id, b)
			}
		}
		if len(keys) == 0 {
			t.Fatal("an empty list must be an error")
		}
		for id, k := range keys {
			if id == "" || len(k) != ed25519.PublicKeySize {
				t.Fatalf("bad entry %q: %d bytes", id, len(k))
			}
		}
	})
}

func TestDecodeKeyBytes(t *testing.T) {
	t.Parallel()
	for in, ok := range map[string]bool{
		"00ff": true, "AAEC": true, "AAEC/w==": true, "AAEC_w": true, "AAEC-w==": true, "!!": false, "": true,
	} {
		_, err := decodeKeyBytes(in)
		if (err == nil) != ok {
			t.Errorf("%q: err=%v, want ok=%v", in, err, ok)
		}
	}
}
