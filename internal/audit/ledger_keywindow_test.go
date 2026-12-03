// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"
)

// rotationFixture builds ledgers whose checkpoints are signed by different
// keys over one store, the way a key rotation does.
type rotationFixture struct {
	t     *testing.T
	store *MemoryStore
	clock *ManualClock
	phase uint64
}

func newRotationFixture(t *testing.T) *rotationFixture {
	t.Helper()
	return &rotationFixture{t: t, store: NewMemoryStore(), clock: NewManualClock(testEpoch)}
}

func rotationSigner(tb testing.TB, id string, seed byte) Signer {
	tb.Helper()
	s, err := NewEd25519Signer(id, ed25519.NewKeyFromSeed(testKeyBytes(seed)))
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// keys of the fixture: k1, k2 and k3 are three generations.
var rotationSeeds = map[string]byte{"k1": 11, "k2": 22, "k3": 33}

func (f *rotationFixture) pub(id string) ed25519.PublicKey {
	return rotationSigner(f.t, id, rotationSeeds[id]).PublicKey()
}

// open opens a ledger over the shared store signed by signer, trusting the
// other keys named in trusted, with the given bounds.
func (f *rotationFixture) open(signer string, trusted []string, bounds map[string]KeyBound) (*Ledger, error) {
	f.t.Helper()
	f.phase++
	keys := map[string]ed25519.PublicKey{}
	for _, id := range trusted {
		keys[id] = f.pub(id)
	}
	return Open(f.t.Context(), Config{
		Store: f.store, Clock: f.clock, Signer: rotationSigner(f.t, signer, rotationSeeds[signer]),
		Pseudonymizer: testPseudonymizer(f.t), CheckpointEvery: 2, CheckpointInterval: -1,
		TrustedKeys: keys, TrustedKeyBounds: bounds, Entropy: &seqReader{n: 1<<40 + f.phase<<24},
	})
}

// write appends n events (an even number, so no tail is left unsigned) under
// signer, which may need bounds on older keys to open a history it did not write.
func (f *rotationFixture) write(signer string, trusted []string, n int, bounds ...map[string]KeyBound) {
	f.t.Helper()
	var b map[string]KeyBound
	if len(bounds) > 0 {
		b = bounds[0]
	}
	l, err := f.open(signer, trusted, b)
	if err != nil {
		f.t.Fatalf("opening as %s: %v", signer, err)
	}
	fillLedger(f.t, l, f.clock, n)
}

func (f *rotationFixture) verifyOptions(bounds map[string]KeyBound) VerifyOptions {
	return VerifyOptions{
		PublicKeys: map[string]ed25519.PublicKey{"k1": f.pub("k1"), "k2": f.pub("k2"), "k3": f.pub("k3")},
		KeyBounds:  bounds, Pseudonymizer: testPseudonymizer(f.t), AllowUnanchored: 0,
	}
}

func TestKeyBoundIsZero(t *testing.T) {
	t.Parallel()
	if !(KeyBound{}).IsZero() || (KeyBound{LastSeq: 1}).IsZero() || (KeyBound{NotAfter: testEpoch}).IsZero() {
		t.Error("IsZero is wrong")
	}
}

// G3s-02: a retired key's checkpoints verify up to its bound and no further.
func TestRetiredKeyBoundInVerify(t *testing.T) {
	t.Parallel()
	f := newRotationFixture(t)
	f.write("k1", nil, 4)            // k1: checkpoints at 2 and 4
	f.write("k2", []string{"k1"}, 4) // k2: checkpoints at 6 and 8 (Close signs any tail)
	evs, cps := mustEvents(t, f.store), mustCheckpoints(t, f.store)
	if got := len(cps); got < 4 || cps[0].KeyID != "k1" || cps[1].KeyID != "k1" || cps[2].KeyID != "k2" {
		t.Fatalf("fixture: %d checkpoints, keys %v", got, cpKeys(cps))
	}
	k1Last := cps[1]

	for _, tc := range []struct {
		name   string
		bounds map[string]KeyBound
		wantCP int // index of the refused checkpoint, or -1 if the ledger verifies
		field  string
	}{
		{"no bounds (legacy config)", nil, -1, ""},
		{"last-seq is its last checkpoint", map[string]KeyBound{"k1": {LastSeq: k1Last.Seq}}, -1, ""},
		{"last-seq well beyond", map[string]KeyBound{"k1": {LastSeq: 1000}}, -1, ""},
		{"last-seq one short", map[string]KeyBound{"k1": {LastSeq: k1Last.Seq - 1}}, 1, "key_id"},
		{"not-after is its last checkpoint's time", map[string]KeyBound{"k1": {NotAfter: k1Last.Time}}, -1, ""},
		{"not-after one nanosecond short", map[string]KeyBound{"k1": {NotAfter: k1Last.Time.Add(-time.Nanosecond)}}, 1, "time"},
		{"both met", map[string]KeyBound{"k1": {LastSeq: k1Last.Seq, NotAfter: k1Last.Time}}, -1, ""},
		{"time met, seq not", map[string]KeyBound{"k1": {LastSeq: 1, NotAfter: k1Last.Time}}, 0, "key_id"},
		{"seq met, time not", map[string]KeyBound{"k1": {LastSeq: k1Last.Seq, NotAfter: cps[0].Time}}, 1, "time"},
		{"bound on another key leaves k1 alone", map[string]KeyBound{"k3": {LastSeq: 1}}, -1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := mustVerify(t, evs, cps, f.verifyOptions(tc.bounds))
			if tc.wantCP < 0 {
				if !res.OK {
					t.Fatalf("a checkpoint within its key's bound was refused: %s", res.Failure)
				}
				return
			}
			wantFailure(t, res, FailCheckpointKeyRetired, -1, tc.wantCP)
			if res.Failure.Field != tc.field {
				t.Errorf("field %q, want %q", res.Failure.Field, tc.field)
			}
			for _, want := range []string{"retired", "checkpoint #"} {
				if !strings.Contains(res.Failure.String(), want) {
					t.Errorf("failure %q does not say %q", res.Failure, want)
				}
			}
		})
	}

	// A forged signature is still reported as such, not as a retired key.
	bad := append([]Checkpoint(nil), cps...)
	bad[0].Signature = strings.Repeat("A", 86)
	wantFailure(t, mustVerify(t, evs, bad, f.verifyOptions(map[string]KeyBound{"k1": {LastSeq: 1}})), FailCheckpointSignature, -1, 0)
}

func cpKeys(cps []Checkpoint) []string {
	out := make([]string, len(cps))
	for i, c := range cps {
		out[i] = c.KeyID
	}
	return out
}

// G3s-02: Open applies Config.TrustedKeyBounds.
func TestRetiredKeyBoundAtOpen(t *testing.T) {
	t.Parallel()
	f := newRotationFixture(t)
	f.write("k1", nil, 4)
	f.write("k2", []string{"k1"}, 2)
	k1Last := mustCheckpoints(t, f.store)[1]

	if _, err := f.open("k2", []string{"k1"}, map[string]KeyBound{"k1": {LastSeq: k1Last.Seq}}); err != nil {
		t.Fatalf("checkpoints within the bound refused: %v", err)
	}
	if _, err := f.open("k2", []string{"k1"}, map[string]KeyBound{"k1": {NotAfter: k1Last.Time}}); err != nil {
		t.Fatalf("checkpoints within the time bound refused: %v", err)
	}
	for name, b := range map[string]KeyBound{
		"seq":  {LastSeq: k1Last.Seq - 1},
		"time": {NotAfter: k1Last.Time.Add(-time.Second)},
	} {
		_, err := f.open("k2", []string{"k1"}, map[string]KeyBound{"k1": b})
		if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailCheckpointKeyRetired)) {
			t.Errorf("%s bound: want ErrChainInvalid naming %s, got %v", name, FailCheckpointKeyRetired, err)
		}
	}
}

// G3s-02: a config with no bounds is not left open. A retired key that signs a
// checkpoint after the current key's first one is refused, so a stolen old key
// cannot extend a rotated ledger; an explicit bound is the way to accept a
// history that really did go back to an older key.
func TestRetiredKeyImplicitBound(t *testing.T) {
	t.Parallel()
	f := newRotationFixture(t)
	f.write("k1", nil, 4)            // k1: 2, 4
	f.write("k2", []string{"k1"}, 2) // k2: 6
	// k1 signs again: 8 (a rollback, or a stolen key). Writing it needs an
	// explicit bound on k2, because k1 is then the current key and k2 is not.
	f.write("k1", []string{"k2"}, 2, map[string]KeyBound{"k2": {LastSeq: 6}})

	cps := mustCheckpoints(t, f.store)
	if got := cpKeys(cps); len(got) != 4 || got[2] != "k2" || got[3] != "k1" {
		t.Fatalf("fixture: checkpoint keys %v", got)
	}
	// k2 is current again after the rotation: k1 signing after k2's first
	// checkpoint is refused, with no configuration.
	_, err := f.open("k2", []string{"k1"}, nil)
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailCheckpointKeyRetired)) {
		t.Fatalf("a retired key signed after the current key: %v", err)
	}
	// An operator who knows the history gives k1 an explicit bound that covers it.
	if _, err := f.open("k2", []string{"k1"}, map[string]KeyBound{"k1": {LastSeq: cps[3].Seq}}); err != nil {
		t.Fatalf("explicit bound covering the history refused: %v", err)
	}
	// ...and a tighter bound still refuses it.
	if _, err := f.open("k2", []string{"k1"}, map[string]KeyBound{"k1": {LastSeq: cps[2].Seq}}); !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("a bound short of k1's last checkpoint accepted: %v", err)
	}
	// The same history under k1 as the current key: k2 (retired) signed after
	// k1's first checkpoint, so k2 is the key refused.
	if _, err := f.open("k1", []string{"k2"}, nil); !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("k2 signed after current key k1: %v", err)
	}
	// Verify without a current key (the stand-alone verifier) has no such rule.
	if res := mustVerify(t, mustEvents(t, f.store), cps, f.verifyOptions(nil)); !res.OK {
		t.Fatalf("a verifier with no notion of the current key refused the ledger: %s", res.Failure)
	}
}

// An honest rotation chain needs no configuration beyond TrustedKeys.
func TestRetiredKeysHonestRotationNeedsNoBounds(t *testing.T) {
	t.Parallel()
	f := newRotationFixture(t)
	f.write("k1", nil, 4)
	f.write("k2", []string{"k1"}, 4)
	f.write("k3", []string{"k1", "k2"}, 4)
	if _, err := f.open("k3", []string{"k1", "k2"}, nil); err != nil {
		t.Fatalf("honest two-step rotation refused: %v", err)
	}
	cps := mustCheckpoints(t, f.store)
	b := map[string]KeyBound{"k1": {LastSeq: cps[1].Seq}, "k2": {LastSeq: cps[3].Seq}}
	if _, err := f.open("k3", []string{"k1", "k2"}, b); err != nil {
		t.Fatalf("honest rotation with bounds refused: %v", err)
	}
}

func TestTrustedKeyBoundsConfigErrors(t *testing.T) {
	t.Parallel()
	f := newRotationFixture(t)
	f.write("k1", nil, 2)
	for name, tc := range map[string]struct {
		trusted []string
		bounds  map[string]KeyBound
		want    string
	}{
		"key not trusted":      {[]string{"k1"}, map[string]KeyBound{"k9": {LastSeq: 5}}, "not in Config.TrustedKeys"},
		"the signing key":      {[]string{"k1"}, map[string]KeyBound{"k2": {LastSeq: 5}}, "signing key"},
		"a bound that is zero": {[]string{"k1"}, map[string]KeyBound{"k1": {}}, "neither LastSeq nor NotAfter"},
	} {
		_, err := f.open("k2", tc.trusted, tc.bounds)
		if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, ErrChainInvalid) {
			t.Errorf("%s: want a configuration error containing %q, got %v", name, tc.want, err)
		}
	}
}
