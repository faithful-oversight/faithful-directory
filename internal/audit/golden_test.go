// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The golden ledger under testdata/golden is a small, fully deterministic
// ledger (fixed clock, entropy and keys). It pins the on-disk format and the
// hashing: any change to canonicalization, the verification form or the
// checkpoint signing bytes changes these files and fails this test. It is also
// a worked example for implementers of an independent verifier; see
// docs/architecture/audit-ledger.md. The pseudonymization key is not stored:
// it is the 32 bytes 100, 101, ... 131 (testKeyBytes(100)), key id "pk1".
// Regenerate deliberately with
//
//	go test ./internal/audit -run TestGoldenLedger -update-golden
var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden")

const goldenDir = "testdata/golden"

type goldenFiles struct {
	events, checkpoints, publicKey []byte
}

func buildGolden(t *testing.T) goldenFiles {
	t.Helper()
	store := NewMemoryStore()
	clock := NewManualClock(time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC))
	l, err := Open(t.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 2, Entropy: &seqReader{n: 1 << 40},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := testDefaults()
	for _, a := range []Action{ActionUserCreate, ActionGroupMemberAdd, ActionAuthLogin} {
		clock.Advance(time.Second)
		if _, err := l.Append(t.Context(), buildSample(t, d, clock, a)); err != nil {
			t.Fatal(err)
		}
	}
	var g goldenFiles
	var buf bytes.Buffer
	for _, e := range mustEvents(t, store) {
		raw, _ := json.Marshal(e)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	g.events = append([]byte(nil), buf.Bytes()...)
	buf.Reset()
	for _, c := range mustCheckpoints(t, store) {
		raw, _ := json.Marshal(c)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	g.checkpoints = append([]byte(nil), buf.Bytes()...)
	g.publicKey = []byte("k1 " + hex.EncodeToString(testSigner(t, "k1").PublicKey()) + "\n")
	return g
}

func TestGoldenLedger(t *testing.T) {
	// Not parallel: it may rewrite shared files.
	want := buildGolden(t)
	files := map[string][]byte{
		"events.jsonl": want.events, "checkpoints.jsonl": want.checkpoints,
		"public-key.txt": want.publicKey,
	}
	if *updateGolden {
		if err := os.MkdirAll(goldenDir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, b := range files {
			if err := os.WriteFile(filepath.Join(goldenDir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, b := range files {
		got, err := os.ReadFile(filepath.Join(goldenDir, name))
		if err != nil {
			t.Fatalf("%v (run with -update-golden to create it)", err)
		}
		if !bytes.Equal(got, b) {
			t.Errorf("%s differs from what the code now produces; if the change is intended, regenerate with -update-golden and update docs/architecture/audit-ledger.md", name)
		}
	}

	// The committed files verify, in full and in pseudonymized form.
	events, err := ReadEventsJSONL(bytes.NewReader(want.events))
	if err != nil {
		t.Fatal(err)
	}
	cps, err := ReadCheckpointsJSONL(bytes.NewReader(want.checkpoints))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(t.Context(), events, cps, verifyOpts(t))
	if err != nil || !res.OK || res.Events != 3 || res.Checkpoints != 1 || res.UnanchoredEvents != 1 {
		t.Fatalf("%v %+v %v", err, res, res.Failure)
	}
	p := testPseudonymizer(t)
	for i, e := range events {
		c, err := Pseudonymize(e, p)
		if err != nil {
			t.Fatal(err)
		}
		events[i] = c
	}
	res, _ = Verify(t.Context(), events, cps, VerifyOptions{PublicKeys: verifyOpts(t).PublicKeys, AllowUnanchored: 1 << 20})
	if !res.OK {
		t.Fatalf("pseudonymized golden ledger: %v", res.Failure)
	}
}
