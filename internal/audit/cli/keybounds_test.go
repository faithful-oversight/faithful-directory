// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A key list may bound a retired key; a checkpoint signed past the bound fails
// with a clear kind, and one within it verifies. The fixture's two checkpoints
// (seq 3 and 6) are both signed by k1.
func TestVerifyKeyBounds(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cp0, cp1 := f.rawCPs[0], f.rawCPs[1]
	listWith := func(t *testing.T, suffix string) []string {
		t.Helper()
		path := filepath.Join(f.dir, strings.ReplaceAll(t.Name(), "/", "_")+".txt")
		writeFile(t, path, "k1 "+hex.EncodeToString(f.pub)+suffix+"\n")
		args := f.args()
		args[7] = path
		return args
	}
	rfc := func(tm time.Time) string { return tm.UTC().Format(time.RFC3339Nano) }

	for _, tc := range []struct {
		name, suffix string
		wantOK       bool
		wantField    string
	}{
		{"no bound", "", true, ""},
		{"last-seq at the newest checkpoint", " last-seq=" + itoa(cp1.Seq), true, ""},
		{"last-seq above the newest checkpoint", " last-seq=" + itoa(cp1.Seq+10), true, ""},
		{"last-seq between the checkpoints", " last-seq=" + itoa(cp0.Seq), false, "key_id"},
		{"not-after at the newest checkpoint", " not-after=" + rfc(cp1.Time), true, ""},
		{"not-after after the newest checkpoint", " not-after=" + rfc(cp1.Time.Add(time.Hour)), true, ""},
		{"not-after between the checkpoints", " not-after=" + rfc(cp0.Time), false, "time"},
		{"both bounds met", " last-seq=" + itoa(cp1.Seq) + " not-after=" + rfc(cp1.Time), true, ""},
		{"options in the other order", " not-after=" + rfc(cp1.Time) + " last-seq=" + itoa(cp1.Seq), true, ""},
		{"seq met, time not", " last-seq=" + itoa(cp1.Seq) + " not-after=" + rfc(cp0.Time), false, "time"},
		{"time met, seq not", " last-seq=" + itoa(cp0.Seq) + " not-after=" + rfc(cp1.Time), false, "key_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, errs := run(t, listWith(t, tc.suffix)...)
			if tc.wantOK {
				if code != ExitOK {
					t.Fatalf("exit %d\n%s%s", code, out, errs)
				}
				return
			}
			if code != ExitVerifyFailed {
				t.Fatalf("exit %d, want %d\n%s%s", code, ExitVerifyFailed, out, errs)
			}
			for _, want := range []string{"checkpoint_key_retired", "checkpoint #1", "field " + tc.wantField, "retired", "hint:"} {
				if !strings.Contains(out, want) {
					t.Errorf("report lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestKeyListBoundSyntax(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key := "k1 " + hex.EncodeToString(f.pub)
	for name, suffix := range map[string]string{
		"last-seq zero":       " last-seq=0",
		"last-seq negative":   " last-seq=-1",
		"last-seq not a num":  " last-seq=soon",
		"last-seq empty":      " last-seq=",
		"not-after bad time":  " not-after=yesterday",
		"not-after zero time": " not-after=0001-01-01T00:00:00Z",
		"repeated option":     " last-seq=1 last-seq=2",
		"unknown option":      " expires=2027-01-01T00:00:00Z",
		"bare word":           " retired",
		"too many fields":     " last-seq=1 not-after=2027-01-01T00:00:00Z extra",
	} {
		path := filepath.Join(f.dir, strings.ReplaceAll(name, " ", "_"))
		writeFile(t, path, key+suffix+"\n")
		args := f.args()
		args[7] = path
		code, out, errs := run(t, args...)
		if code != ExitInput || !strings.Contains(errs, "public key file") || !strings.Contains(errs, "line 1") {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}
}

// A PEM key is one key for the whole ledger: --key-id names it and it has no
// bound, so a bound cannot be given there.
func TestVerifyKeyIDHasNoBound(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	a := f.args("--key-id", "k1")
	a[7] = f.pubPEM
	if code, out, errs := run(t, a...); code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	if code, _, errs := run(t, f.args("--key-last-seq", "3")...); code != ExitUsage || !strings.Contains(errs, "key-last-seq") {
		t.Errorf("a bound flag exists for a PEM key: exit %d %s", code, errs)
	}
}

func itoa(n uint64) string { return strconv.FormatUint(n, 10) }
