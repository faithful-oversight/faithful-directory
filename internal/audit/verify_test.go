// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// chainFixture holds a verified 10-event chain with checkpoints at 4 and 8.
type chainFixture struct {
	events []Event
	cps    []Checkpoint
}

func newChain(tb testing.TB) chainFixture {
	tb.Helper()
	l, store, clock := newTestLedger(tb, 4)
	fillLedger(tb, l, clock, 10)
	f := chainFixture{events: mustEvents(tb, store), cps: mustCheckpoints(tb, store)}
	if len(f.cps) != 2 || f.cps[0].Seq != 4 || f.cps[1].Seq != 8 {
		tb.Fatalf("fixture checkpoints at %v", sortedSeqs(f.cps))
	}
	return f
}

// clone returns a deep copy so tests can mutate freely.
func (f chainFixture) clone(tb testing.TB) chainFixture {
	tb.Helper()
	out := chainFixture{}
	for _, e := range f.events {
		raw, err := json.Marshal(e)
		if err != nil {
			tb.Fatal(err)
		}
		c, err := ParseEvent(raw)
		if err != nil {
			tb.Fatal(err)
		}
		out.events = append(out.events, c)
	}
	out.cps = append(out.cps, f.cps...)
	return out
}

func (f chainFixture) verify(tb testing.TB) VerifyResult {
	tb.Helper()
	return f.verifyWith(tb, verifyOpts(tb))
}

func (f chainFixture) verifyWith(tb testing.TB, o VerifyOptions) VerifyResult {
	tb.Helper()
	res, err := Verify(tb.Context(), f.events, f.cps, o)
	if err != nil {
		tb.Fatal(err)
	}
	return res
}

func wantFailure(t *testing.T, res VerifyResult, kind FailureKind, eventIdx, cpIdx int) {
	t.Helper()
	if res.OK || res.Failure == nil {
		t.Fatalf("verification passed, want %s", kind)
	}
	f := res.Failure
	if f.Kind != kind {
		t.Fatalf("kind %s (%s), want %s", f.Kind, f, kind)
	}
	if f.EventIndex != eventIdx || f.CheckpointIndex != cpIdx {
		t.Fatalf("%s: event index %d checkpoint index %d, want %d and %d", kind, f.EventIndex, f.CheckpointIndex, eventIdx, cpIdx)
	}
}

// resign re-signs a checkpoint after the test altered it, as an attacker who
// held the signing key could.
func resign(tb testing.TB, c Checkpoint) Checkpoint {
	tb.Helper()
	signed, err := c.signed(tb.Context(), testSigner(tb, "k1"))
	if err != nil {
		tb.Fatal(err)
	}
	return signed
}

// rehash recomputes the chain from index i on, as an attacker who knows the
// (unkeyed) hash construction can for non-personal content.
func rehash(tb testing.TB, events []Event, from int) {
	tb.Helper()
	p := testPseudonymizer(tb)
	for i := from; i < len(events); i++ {
		if i > 0 {
			events[i].Integrity.PrevHash = events[i-1].Integrity.Hash
		}
		h, err := ComputeHash(events[i], p)
		if err != nil {
			tb.Fatal(err)
		}
		events[i].Integrity.Hash = h
	}
}

func TestVerifyHappyPath(t *testing.T) {
	t.Parallel()
	f := newChain(t)
	res := f.verify(t)
	if !res.OK || res.Failure != nil {
		t.Fatalf("%+v", res.Failure)
	}
	if res.Events != 10 || res.Checkpoints != 2 || res.FirstSeq != 1 || res.LastSeq != 10 || res.LastCheckpointSeq != 8 || res.UnanchoredEvents != 2 {
		t.Errorf("%+v", res)
	}
	if res.LastHash != f.events[9].Integrity.Hash {
		t.Error("last hash")
	}
	// Empty input is trivially fine; checkpoints with no events are not.
	res, _ = Verify(t.Context(), nil, nil, verifyOpts(t))
	if !res.OK || res.Events != 0 || res.LastHash != "" {
		t.Errorf("empty: %+v", res)
	}
	res, _ = Verify(t.Context(), nil, f.cps, verifyOpts(t))
	wantFailure(t, res, FailCheckpointBeyondEnd, -1, 0)
}

func TestVerifyDetectsTampering(t *testing.T) {
	t.Parallel()
	base := newChain(t)
	type tc struct {
		name   string
		mutate func(f *chainFixture)
		kind   FailureKind
		event  int
		cp     int
		field  string
	}
	cases := []tc{
		{"modify message", func(f *chainFixture) { f.events[3].Message = "edited after the fact" }, FailHash, 3, -1, "integrity.hash"},
		{"modify status", func(f *chainFixture) { f.events[6].Status = StatusFailure }, FailHash, 6, -1, "integrity.hash"},
		{"modify actor name", func(f *chainFixture) { f.events[0].Actor.Name = "Mallory" }, FailHash, 0, -1, "integrity.hash"},
		{"modify event id", func(f *chainFixture) { f.events[2].EventID = f.events[1].EventID }, FailHash, 2, -1, "integrity.hash"},
		{"modify time", func(f *chainFixture) { f.events[5].Time = f.events[5].Time.Add(time.Hour) }, FailHash, 5, -1, "integrity.hash"},
		{"modify seq", func(f *chainFixture) { f.events[4].Integrity.Seq = 99 }, FailSeqGap, 4, -1, "integrity.seq"},
		{"modify prev_hash", func(f *chainFixture) { f.events[4].Integrity.PrevHash = strings.Repeat("a", 64) }, FailPrevHash, 4, -1, "integrity.prev_hash"},
		{"modify recorded hash", func(f *chainFixture) { f.events[4].Integrity.Hash = strings.Repeat("a", 64) }, FailHash, 4, -1, "integrity.hash"},
		{"modify key id", func(f *chainFixture) { f.events[4].Integrity.KeyID = "k2" }, FailUnknownEventKey, 4, -1, "integrity.key_id"},
		{"modify personal list", func(f *chainFixture) { f.events[0].Privacy.PersonalData = f.events[0].Privacy.PersonalData[:1] }, FailHash, 0, -1, "integrity.hash"},
		{"delete first", func(f *chainFixture) { f.events = f.events[1:] }, FailSeqGap, 0, -1, "integrity.seq"},
		{"delete middle", func(f *chainFixture) { f.events = append(f.events[:4:4], f.events[5:]...) }, FailSeqGap, 4, -1, "integrity.seq"},
		{"delete checkpointed event", func(f *chainFixture) { f.events = append(f.events[:3:3], f.events[4:]...) }, FailSeqGap, 3, -1, "integrity.seq"},
		{"reorder adjacent", func(f *chainFixture) { f.events[2], f.events[3] = f.events[3], f.events[2] }, FailSeqGap, 2, -1, "integrity.seq"},
		{"reorder far", func(f *chainFixture) { f.events[1], f.events[7] = f.events[7], f.events[1] }, FailSeqGap, 1, -1, "integrity.seq"},
		{"duplicate event", func(f *chainFixture) {
			f.events = append(f.events[:4:4], append([]Event{f.events[3]}, f.events[4:]...)...)
		}, FailSeqDuplicate, 4, -1, "integrity.seq"},
		{"replay older event", func(f *chainFixture) { f.events = append(f.events, f.events[1]) }, FailSeqOrder, 10, -1, "integrity.seq"},
		{"insert forged event", func(f *chainFixture) {
			forged := f.events[3]
			forged.Message = "forged"
			f.events = append(f.events[:4:4], append([]Event{forged}, f.events[4:]...)...)
		}, FailSeqDuplicate, 4, -1, "integrity.seq"},
		{"remove all checkpoints", func(f *chainFixture) { f.cps = nil }, FailCheckpointRef, 4, -1, "integrity.checkpoint_id"},
		{"remove first checkpoint", func(f *chainFixture) { f.cps = f.cps[1:] }, FailCheckpointChain, -1, 0, "prev_checkpoint_id"},
		{"remove last checkpoint", func(f *chainFixture) { f.cps = f.cps[:1] }, FailCheckpointRef, 8, -1, "integrity.checkpoint_id"},
		{"event names wrong checkpoint", func(f *chainFixture) { f.events[8].Integrity.CheckpointID = f.cps[0].CheckpointID }, FailHash, 8, -1, "integrity.hash"},
		{"truncate below last checkpoint", func(f *chainFixture) { f.events = f.events[:6] }, FailCheckpointBeyondEnd, -1, 1, "seq"},
		{"truncate below first checkpoint", func(f *chainFixture) { f.events = f.events[:2] }, FailCheckpointBeyondEnd, -1, 0, "seq"},
		{"alter checkpoint hash", func(f *chainFixture) { f.cps[0].Hash = strings.Repeat("b", 64) }, FailCheckpointSignature, -1, 0, "signature"},
		{"alter checkpoint seq", func(f *chainFixture) { f.cps[1].Seq = 9 }, FailCheckpointSignature, -1, 1, "signature"},
		{"alter checkpoint time", func(f *chainFixture) { f.cps[1].Time = f.cps[1].Time.Add(time.Second) }, FailCheckpointSignature, -1, 1, "signature"},
		{"checkpoint signed over wrong hash", func(f *chainFixture) { c := f.cps[0]; c.Hash = strings.Repeat("c", 64); f.cps[0] = c }, FailCheckpointSignature, -1, 0, "signature"},
		{"forged signature", func(f *chainFixture) { f.cps[1].Signature = strings.Repeat("A", 86) }, FailCheckpointSignature, -1, 1, "signature"},
		{"empty signature", func(f *chainFixture) { f.cps[0].Signature = "" }, FailCheckpointSignature, -1, 0, "signature"},
		{"padded signature", func(f *chainFixture) { f.cps[0].Signature += "==" }, FailCheckpointSignature, -1, 0, "signature"},
		{"wrong algorithm", func(f *chainFixture) { f.cps[0].Alg = "none" }, FailCheckpointSignature, -1, 0, "signature"},
		{"unknown checkpoint key", func(f *chainFixture) { f.cps[0].KeyID = "k9" }, FailCheckpointUnknownKey, -1, 0, "key_id"},
		{"checkpoints reordered", func(f *chainFixture) { f.cps[0], f.cps[1] = f.cps[1], f.cps[0] }, FailCheckpointChain, -1, 0, "prev_checkpoint_id"},
		{"duplicate checkpoint", func(f *chainFixture) { f.cps = append(f.cps, f.cps[1]) }, FailCheckpointStructure, -1, 2, "checkpoint_id"},
		{"checkpoint resigned with wrong hash", func(f *chainFixture) { c := f.cps[0]; c.Hash = strings.Repeat("d", 64); f.cps[0] = resign(t, c) }, FailCheckpointHash, -1, 0, "hash"},
		{"checkpoint resigned with other seq", func(f *chainFixture) { c := f.cps[0]; c.Seq = 5; f.cps[0] = resign(t, c) }, FailCheckpointRef, 4, -1, "integrity.checkpoint_id"},
		{"checkpoint chain broken", func(f *chainFixture) { c := f.cps[1]; c.PrevCheckpointID = ""; f.cps[1] = resign(t, c) }, FailCheckpointChain, -1, 1, "prev_checkpoint_id"},
		{"first checkpoint names predecessor", func(f *chainFixture) {
			c := f.cps[0]
			c.PrevCheckpointID = f.cps[1].CheckpointID
			f.cps[0] = resign(t, c)
		}, FailCheckpointChain, -1, 0, "prev_checkpoint_id"},
		{"checkpoint time backwards", func(f *chainFixture) {
			c := f.cps[1]
			c.Time = f.cps[0].Time.Add(-time.Second)
			f.cps[1] = resign(t, c)
		}, FailCheckpointOrder, -1, 1, "time"},
		{"checkpoint seq not increasing", func(f *chainFixture) { c := f.cps[1]; c.Seq = f.cps[0].Seq; f.cps[1] = resign(t, c) }, FailCheckpointOrder, -1, 1, "seq"},
		{"checkpoint bad schema", func(f *chainFixture) { c := f.cps[0]; c.Schema = "fd.checkpoint.v0"; f.cps[0] = resign(t, c) }, FailCheckpointStructure, -1, 0, "schema"},
		{"checkpoint bad id", func(f *chainFixture) { c := f.cps[0]; c.CheckpointID = "not-a-uuid"; f.cps[0] = resign(t, c) }, FailCheckpointStructure, -1, 0, "checkpoint_id"},
		{"checkpoint zero seq", func(f *chainFixture) { c := f.cps[0]; c.Seq = 0; f.cps[0] = resign(t, c) }, FailCheckpointStructure, -1, 0, "seq"},
		{"checkpoint bad hash", func(f *chainFixture) { c := f.cps[0]; c.Hash = "xyz"; f.cps[0] = resign(t, c) }, FailCheckpointStructure, -1, 0, "hash"},
		{"checkpoint zero time", func(f *chainFixture) { c := f.cps[0]; c.Time = time.Time{}; f.cps[0] = resign(t, c) }, FailCheckpointStructure, -1, 0, "time"},
		{"checkpoint non-UTC time", func(f *chainFixture) {
			c := f.cps[0]
			c.Time = c.Time.In(time.FixedZone("x", 3600))
			f.cps[0] = resign(t, c)
		}, FailCheckpointStructure, -1, 0, "time"},
		{"bad event schema", func(f *chainFixture) { f.events[2].Schema = "fd.audit.v0" }, FailBadStructure, 2, -1, "schema"},
		{"zero seq", func(f *chainFixture) { f.events[0].Integrity.Seq = 0 }, FailBadStructure, 0, -1, "integrity.seq"},
		{"upper-case hash", func(f *chainFixture) { f.events[3].Integrity.Hash = strings.ToUpper(f.events[3].Integrity.Hash) }, FailBadStructure, 3, -1, "integrity.hash"},
		{"short prev hash", func(f *chainFixture) { f.events[3].Integrity.PrevHash = "abc" }, FailBadStructure, 3, -1, "integrity.prev_hash"},
		{"flag flipped on full event", func(f *chainFixture) { f.events[0].Privacy.Pseudonymized = true }, FailPseudonymization, 0, -1, "privacy.pseudonymized"},
		{"first prev hash not genesis", func(f *chainFixture) { f.events[0].Integrity.PrevHash = strings.Repeat("1", 64) }, FailPrevHash, 0, -1, "integrity.prev_hash"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := base.clone(t)
			c.mutate(&f)
			res := f.verify(t)
			wantFailure(t, res, c.kind, c.event, c.cp)
			if res.Failure.Field != c.field {
				t.Errorf("field %q, want %q", res.Failure.Field, c.field)
			}
			if res.Failure.String() == "" {
				t.Error("empty error text")
			}
		})
	}
}

// TestVerifyRewriteBeforeCheckpointIsDetected is the attacker who edits an
// anchored event and recomputes every later hash: the signed checkpoints
// still disagree.
func TestVerifyRewriteBeforeCheckpointIsDetected(t *testing.T) {
	t.Parallel()
	for _, at := range []int{0, 2, 3, 4, 6, 7} {
		f := newChain(t).clone(t)
		f.events[at].Message = "rewritten"
		rehash(t, f.events, at)
		res := f.verify(t)
		if res.OK {
			t.Fatalf("rewrite at %d verified", at)
		}
		if res.Failure.Kind != FailCheckpointHash {
			t.Errorf("rewrite at %d: %s", at, res.Failure)
		}
	}
}

// TestVerifyUnanchoredTailLimit pins down the documented limit: events after
// the newest checkpoint are chained but not signed, so someone who can write
// the files can replace or drop them. Verify reports how many there are.
func TestVerifyUnanchoredTailLimit(t *testing.T) {
	t.Parallel()
	f := newChain(t).clone(t)
	f.events[9].Message = "rewritten tail"
	rehash(t, f.events, 9)
	res := f.verify(t)
	if !res.OK || res.UnanchoredEvents != 2 {
		t.Fatalf("expected the unanchored tail rewrite to verify when allowed, and be flagged: %+v", res)
	}
	// By default the same chain FAILS: an unsigned tail proves nothing.
	strict := verifyOpts(t)
	strict.AllowUnanchored = 0
	wantFailure(t, f.verifyWith(t, strict), FailUnanchored, -1, -1)
	strict.AllowUnanchored = 1
	wantFailure(t, f.verifyWith(t, strict), FailUnanchored, -1, -1)
	strict.AllowUnanchored = 2
	if res := f.verifyWith(t, strict); !res.OK {
		t.Fatalf("a tail of exactly the allowed size must pass: %s", res.Failure)
	}
	f = newChain(t).clone(t)
	f.events = f.events[:8]
	res = f.verify(t)
	if !res.OK || res.UnanchoredEvents != 0 || res.LastSeq != 8 {
		t.Fatalf("dropping the unanchored tail: %+v", res)
	}
}

func TestVerifySwappedCheckpointKey(t *testing.T) {
	t.Parallel()
	f := newChain(t)
	_, other, _ := ed25519.GenerateKey(bytes.NewReader(testKeyBytes(77)))
	pub, ok := other.Public().(ed25519.PublicKey)
	if !ok {
		t.Fatal("not an Ed25519 key")
	}
	res := f.verifyWith(t, VerifyOptions{PublicKeys: map[string]ed25519.PublicKey{"k1": pub}, Pseudonymizer: testPseudonymizer(t)})
	wantFailure(t, res, FailCheckpointSignature, -1, 0)
	// An attacker re-signing every checkpoint under the same key id with their own key is
	// caught because the verifier holds the genuine public key.
	g := f.clone(t)
	attacker, _ := NewEd25519Signer("k1", other)
	for i := range g.cps {
		var err error
		if g.cps[i], err = g.cps[i].signed(t.Context(), attacker); err != nil {
			t.Fatal(err)
		}
	}
	wantFailure(t, g.verify(t), FailCheckpointSignature, -1, 0)
	// Missing, wrong-length and nil key sets.
	res = f.verifyWith(t, VerifyOptions{Pseudonymizer: testPseudonymizer(t)})
	wantFailure(t, res, FailUnknownEventKey, 0, -1)
	res = f.verifyWith(t, VerifyOptions{PublicKeys: map[string]ed25519.PublicKey{"k1": []byte("short")}, Pseudonymizer: testPseudonymizer(t)})
	wantFailure(t, res, FailCheckpointSignature, -1, 0)
}

func TestVerifyPseudonymization(t *testing.T) {
	t.Parallel()
	f := newChain(t)
	p := testPseudonymizer(t)
	pub := VerifyOptions{PublicKeys: verifyOpts(t).PublicKeys, AllowUnanchored: 1 << 20}

	g := f.clone(t)
	for i := range g.events {
		c, err := Pseudonymize(g.events[i], p)
		if err != nil {
			t.Fatal(err)
		}
		g.events[i] = c
	}
	if res := g.verifyWith(t, pub); !res.OK {
		t.Fatalf("pseudonymized chain: %s", res.Failure)
	}
	// Mixed: some events full, some pseudonymized.
	m := f.clone(t)
	for i := 0; i < len(m.events); i += 2 {
		m.events[i], _ = Pseudonymize(m.events[i], p)
	}
	if res := m.verifyWith(t, verifyOpts(t)); !res.OK {
		t.Fatalf("mixed chain: %s", res.Failure)
	}
	// Dropping the flag on a pseudonymized copy is caught.
	h := g.clone(t)
	h.events[3].Privacy.Pseudonymized = false
	wantFailure(t, h.verifyWith(t, pub), FailPseudonymization, 3, -1)
	// Tampering with a token is caught.
	h = g.clone(t)
	h.events[3].Actor.Name = h.events[2].Actor.Name[:len(h.events[2].Actor.Name)-1] + "0"
	wantFailure(t, h.verifyWith(t, pub), FailHash, 3, -1)
	// Putting plaintext into a pseudonymized copy is caught.
	h = g.clone(t)
	h.events[3].Actor.Name = "Mallory"
	res := h.verifyWith(t, verifyOpts(t))
	wantFailure(t, res, FailHash, 3, -1)
	// Tokens made with the wrong key are not accepted as the originals.
	wrong, _ := NewPseudonymizer("pk1", testKeyBytes(222))
	h = f.clone(t)
	h.events[3], _ = Pseudonymize(h.events[3], wrong)
	wantFailure(t, h.verifyWith(t, verifyOpts(t)), FailHash, 3, -1)
	// A wrong key for a full event is a hash failure, not a pass.
	res = f.verifyWith(t, VerifyOptions{PublicKeys: verifyOpts(t).PublicKeys, Pseudonymizer: wrong})
	wantFailure(t, res, FailHash, 0, -1)
}

func TestVerifyAnchor(t *testing.T) {
	t.Parallel()
	f := newChain(t)
	o := verifyOpts(t)
	o.Anchor = &Anchor{Seq: 4, Hash: f.events[3].Integrity.Hash}
	tail := chainFixture{events: f.events[4:], cps: f.cps[1:]}
	res := tail.verifyWith(t, o)
	if !res.OK || res.FirstSeq != 5 || res.LastSeq != 10 || res.UnanchoredEvents != 2 {
		t.Fatalf("%+v %v", res, res.Failure)
	}
	// Wrong anchor hash.
	bad := *o.Anchor
	bad.Hash = strings.Repeat("e", 64)
	o2 := o
	o2.Anchor = &bad
	wantFailure(t, tail.verifyWith(t, o2), FailPrevHash, 0, -1)
	// Wrong anchor seq.
	o3 := o
	o3.Anchor = &Anchor{Seq: 5, Hash: o.Anchor.Hash}
	wantFailure(t, tail.verifyWith(t, o3), FailSeqOrder, 0, -1)
	// A checkpoint outside the verified range cannot be checked.
	both := chainFixture{events: f.events[4:], cps: f.cps}
	wantFailure(t, both.verifyWith(t, o), FailCheckpointUnknownEvent, -1, 0)
	// Without an anchor a partial range is refused.
	wantFailure(t, tail.verify(t), FailSeqGap, 0, -1)
	// No events after the anchor.
	empty := chainFixture{}
	res = empty.verifyWith(t, o)
	if !res.OK || res.LastHash != o.Anchor.Hash || res.Events != 0 {
		t.Errorf("anchor only: %+v", res)
	}
	// With an anchor the unanchored count starts at the anchor.
	o4 := o
	o4.Anchor = &Anchor{Seq: 10, Hash: f.events[9].Integrity.Hash}
	res = chainFixture{}.verifyWith(t, o4)
	if !res.OK || res.UnanchoredEvents != 0 {
		t.Errorf("%+v", res)
	}
}

func TestVerifierIncremental(t *testing.T) {
	t.Parallel()
	f := newChain(t).clone(t)
	f.events[5].Message = "tampered"
	v := NewVerifier(verifyOpts(t), f.cps)
	var first *VerifyFailure
	for i, e := range f.events {
		got := v.Event(e)
		if i < 5 && got != nil {
			t.Fatalf("event %d: unexpected %s", i, got)
		}
		if i == 5 {
			first = got
		}
		if i >= 5 && (got == nil || got != first) {
			t.Fatalf("event %d: failure must be sticky", i)
		}
	}
	res := v.Finish()
	if res.OK || res.Failure != first || res.Events != 6 {
		t.Errorf("%+v", res)
	}
}

func TestVerifyContext(t *testing.T) {
	t.Parallel()
	f := newChain(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Verify(ctx, f.events, f.cps, verifyOpts(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestVerifyFailureError(t *testing.T) {
	t.Parallel()
	f := &VerifyFailure{Kind: FailHash, EventIndex: 3, CheckpointIndex: 1, Seq: 4, EventID: "id", Field: "integrity.hash", Detail: "boom"}
	for _, want := range []string{"hash_mismatch", "event #3", "checkpoint #1", "seq 4", "event_id id", "field integrity.hash", "boom"} {
		if !strings.Contains(f.String(), want) {
			t.Errorf("%q missing from %q", want, f.String())
		}
	}
	g := &VerifyFailure{Kind: FailSeqGap, EventIndex: -1, CheckpointIndex: -1, Detail: "x"}
	if strings.Contains(g.String(), "#") {
		t.Errorf("unexpected location in %q", g.String())
	}
}

func TestComputeHashCannotCanonicalizeHugeNumbers(t *testing.T) {
	t.Parallel()
	e := personalEvent(t)
	e.Changes = []Change{{Attribute: "n", Operation: OpAdd, After: json.Number("1e400")}}
	if _, err := ComputeHash(e, testPseudonymizer(t)); err == nil {
		t.Error("out-of-range number hashed")
	}
	f := newChain(t).clone(t)
	f.events[2].Changes = []Change{{Attribute: "n", Operation: OpAdd, After: json.Number("1e400")}}
	wantFailure(t, f.verify(t), FailBadStructure, 2, -1)
}

func FuzzVerify(f *testing.F) {
	// A small chain keeps inputs small, which keeps the fuzzer's minimizer fast.
	l, store, clock := newTestLedger(f, 2)
	fillLedger(f, l, clock, 5)
	chain := chainFixture{events: mustEvents(f, store), cps: mustCheckpoints(f, store)}
	want, err := Verify(context.Background(), chain.events, chain.cps, verifyOpts(f))
	if err != nil || !want.OK || want.UnanchoredEvents != 1 {
		f.Fatalf("fixture does not verify: %v %+v", err, want)
	}
	p := testPseudonymizer(f)
	var evFull, evPseud, cpRaw bytes.Buffer
	for _, e := range chain.events {
		raw, err := json.Marshal(e)
		if err != nil {
			f.Fatal(err)
		}
		evFull.Write(raw)
		evFull.WriteByte('\n')
		ps, err := Pseudonymize(e, p)
		if err != nil {
			f.Fatal(err)
		}
		raw, _ = json.Marshal(ps)
		evPseud.Write(raw)
		evPseud.WriteByte('\n')
	}
	for _, c := range chain.cps {
		raw, _ := json.Marshal(c)
		cpRaw.Write(raw)
		cpRaw.WriteByte('\n')
	}
	f.Add(evFull.Bytes(), cpRaw.Bytes())
	f.Add(evPseud.Bytes(), cpRaw.Bytes())
	f.Add(evFull.Bytes(), []byte{})
	f.Add([]byte{}, cpRaw.Bytes())

	opts := verifyOpts(f)
	canon := func(v any) string {
		b, err := CanonicalJSON(v)
		if err != nil {
			return "ERR:" + err.Error()
		}
		return string(b)
	}
	f.Fuzz(func(t *testing.T, evBytes, cpBytes []byte) {
		events, err := ReadEventsJSONL(bytes.NewReader(evBytes))
		if err != nil {
			return
		}
		cps, err := ReadCheckpointsJSONL(bytes.NewReader(cpBytes))
		if err != nil {
			return
		}
		res, err := Verify(t.Context(), events, cps, opts)
		if err != nil {
			t.Fatal(err)
		}
		if res.OK != (res.Failure == nil) {
			t.Fatalf("OK=%v with failure %v", res.OK, res.Failure)
		}
		if !res.OK {
			return
		}
		// Verification succeeded: what was verified must be a prefix of the
		// original chain, event for event and checkpoint for checkpoint, up to
		// pseudonymization (the full and pseudonymized forms are both genuine).
		// A prefix is allowed because dropping events after the newest
		// checkpoint is the documented, reported limit (UnanchoredEvents).
		if len(events) > len(chain.events) || len(cps) > len(chain.cps) {
			t.Fatalf("verified a chain longer than the original: %d events %d checkpoints", len(events), len(cps))
		}
		for i, e := range events {
			o := chain.events[i]
			if e.Integrity != o.Integrity {
				t.Fatalf("event %d: integrity block differs but verified", i)
			}
			pe, err1 := Pseudonymize(e, p)
			po, err2 := Pseudonymize(o, p)
			if err1 != nil || err2 != nil {
				t.Fatalf("event %d: %v %v", i, err1, err2)
			}
			if canon(pe) != canon(po) {
				t.Fatalf("event %d differs from the original but verified:\n got %s\nwant %s", i, canon(pe), canon(po))
			}
		}
		for i, c := range cps {
			if canon(c) != canon(chain.cps[i]) {
				t.Fatalf("checkpoint %d differs from the original but verified", i)
			}
		}
		if len(events) == len(chain.events) && len(cps) == len(chain.cps) && res.UnanchoredEvents != want.UnanchoredEvents {
			t.Fatalf("unanchored count %d, want %d", res.UnanchoredEvents, want.UnanchoredEvents)
		}
	})
}
