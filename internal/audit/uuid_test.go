// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func TestUUIDv7Format(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 11, 22, 12, 34, 56, 789_000_000, time.UTC)
	id, err := NewUUIDv7(ts, &seqReader{})
	if err != nil {
		t.Fatal(err)
	}
	if !ValidUUIDv7(id) {
		t.Fatalf("not a UUIDv7: %s", id)
	}
	if id[14] != '7' {
		t.Errorf("version nibble is %c", id[14])
	}
	if !strings.ContainsRune("89ab", rune(id[19])) {
		t.Errorf("variant nibble is %c", id[19])
	}
	back, err := UUIDv7Time(id)
	if err != nil || !back.Equal(ts) {
		t.Errorf("timestamp round trip: %v %v", back, err)
	}
	// RFC 9562 layout: the first 48 bits are the Unix milliseconds in hex.
	if got, want := strings.ReplaceAll(id[:13], "-", ""), "019"+strings.TrimLeft(hex12(ts.UnixMilli()), "0")[0:0]; got == "" || want == "" {
		t.Error("unexpected empty prefix")
	}
	if got := strings.ReplaceAll(id[:13], "-", ""); got != hex12(ts.UnixMilli()) {
		t.Errorf("timestamp prefix %s, want %s", got, hex12(ts.UnixMilli()))
	}
}

func hex12(ms int64) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 12)
	for i := 11; i >= 0; i-- {
		out[i] = digits[ms&0xf]
		ms >>= 4
	}
	return string(out)
}

func TestUUIDv7KnownVector(t *testing.T) {
	t.Parallel()
	// 2022-02-22T19:22:22Z is 1645557742000 ms = 0x017F22E279B0, the RFC 9562 appendix example time.
	ts := time.UnixMilli(1645557742000).UTC()
	zero := zeroReader{}
	id, err := NewUUIDv7(ts, zero)
	if err != nil {
		t.Fatal(err)
	}
	if want := "017f22e2-79b0-7000-8000-000000000000"; id != want {
		t.Errorf("got %s, want %s", id, want)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestUUIDv7GeneratorMonotonic(t *testing.T) {
	t.Parallel()
	g := NewUUIDv7Generator(&seqReader{})
	ts := testEpoch
	ids := make([]string, 0, 6000)
	// More than 4096 in one millisecond forces the counter to overflow into the next ms.
	for range 6000 {
		id, err := g.Next(ts)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatal("identifiers within one millisecond are not strictly increasing")
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			t.Fatalf("duplicate at %d", i)
		}
		if !ValidUUIDv7(ids[i]) {
			t.Fatalf("invalid UUIDv7 %s", ids[i])
		}
	}
	// Time moving forward gives larger identifiers; moving backward never regresses.
	later, _ := g.Next(ts.Add(time.Hour))
	if later <= ids[len(ids)-1] {
		t.Error("later time did not sort later")
	}
	back, _ := g.Next(ts.Add(-time.Hour))
	if back <= later {
		t.Error("clock rollback regressed the identifier order")
	}
}

func TestUUIDv7Errors(t *testing.T) {
	t.Parallel()
	if _, err := NewUUIDv7(time.UnixMilli(-1), nil); err == nil {
		t.Error("pre-epoch time accepted")
	}
	if _, err := NewUUIDv7(time.UnixMilli(maxUUIDv7Millis+1), nil); err == nil {
		t.Error("time beyond 48 bits accepted")
	}
	if _, err := NewUUIDv7(testEpoch, errReader{}); err == nil {
		t.Error("entropy failure ignored")
	}
	g := NewUUIDv7Generator(errReader{})
	if _, err := g.Next(testEpoch); err == nil {
		t.Error("generator ignored entropy failure")
	}
	if _, err := NewUUIDv7Generator(nil).Next(time.UnixMilli(-5)); err == nil {
		t.Error("generator accepted pre-epoch time")
	}
	if _, err := UUIDv7Time("nope"); err == nil {
		t.Error("UUIDv7Time accepted garbage")
	}
	// The default (crypto/rand) paths work.
	id, err := NewUUIDv7(testEpoch, nil)
	if err != nil || !ValidUUIDv7(id) {
		t.Errorf("default entropy: %s %v", id, err)
	}
	for _, bad := range []string{
		"", "019a0000-0000-0000-8000-000000000000", // version 0
		"019a0000-0000-7000-c000-000000000000", // wrong variant
		"019A0000-0000-7000-8000-000000000000", // upper case
		"019a0000-0000-7000-8000-00000000000",  // short
	} {
		if ValidUUIDv7(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestUUIDv7CounterExhausted(t *testing.T) {
	t.Parallel()
	g := NewUUIDv7Generator(&seqReader{})
	g.lastMS = maxUUIDv7Millis
	g.counter = 0x0fff
	if _, err := g.Next(time.UnixMilli(maxUUIDv7Millis)); err == nil {
		t.Error("exhausted counter at the maximum time did not fail")
	}
}
