// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestLedgerAppendHappyPath(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	events := fillLedger(t, l, clock, 8)
	if len(events) != 8 {
		t.Fatal("append count")
	}
	for i, e := range events {
		if e.Integrity.Seq != uint64(i)+1 { //nolint:gosec // G115: i is a small slice index
			t.Errorf("event %d has seq %d", i, e.Integrity.Seq)
		}
		wantPrev := GenesisPrevHash
		if i > 0 {
			wantPrev = events[i-1].Integrity.Hash
		}
		if e.Integrity.PrevHash != wantPrev {
			t.Errorf("event %d: prev_hash chain broken", i)
		}
		if e.Integrity.KeyID != "k1" || !hex64Re.MatchString(e.Integrity.Hash) {
			t.Errorf("event %d: integrity %+v", i, e.Integrity)
		}
		if err := ValidateSealed(e); err != nil {
			t.Errorf("event %d: %v", i, err)
		}
	}
	// Events after a checkpoint reference it; earlier ones do not.
	cps := mustCheckpoints(t, store)
	if len(cps) != 2 || cps[0].Seq != 3 || cps[1].Seq != 6 {
		t.Fatalf("checkpoints at %v", sortedSeqs(cps))
	}
	for i, e := range events {
		want := ""
		switch {
		case i >= 6:
			want = cps[1].CheckpointID
		case i >= 3:
			want = cps[0].CheckpointID
		}
		if e.Integrity.CheckpointID != want {
			t.Errorf("event %d references checkpoint %q, want %q", i+1, e.Integrity.CheckpointID, want)
		}
	}
	res, err := Verify(t.Context(), mustEvents(t, store), cps, verifyOpts(t))
	if err != nil || !res.OK {
		t.Fatalf("verify: %v %+v", err, res.Failure)
	}
	if res.Events != 8 || res.Checkpoints != 2 || res.LastSeq != 8 || res.LastCheckpointSeq != 6 || res.UnanchoredEvents != 2 || res.FirstSeq != 1 {
		t.Errorf("result summary: %+v", res)
	}
	h := l.Head()
	if h.Seq != 8 || h.Hash != events[7].Integrity.Hash || h.CheckpointSeq != 6 {
		t.Errorf("head: %+v", h)
	}
	if res.LastHash != h.Hash {
		t.Error("verify and head disagree")
	}
}

func sortedSeqs(cps []Checkpoint) []uint64 {
	out := make([]uint64, len(cps))
	for i, c := range cps {
		out[i] = c.Seq
	}
	return out
}

func TestLedgerAppendRejects(t *testing.T) {
	t.Parallel()
	l, _, _ := newTestLedger(t, 0)
	ctx := t.Context()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)

	sealed := e
	sealed.Integrity.Seq = 4
	if _, err := l.Append(ctx, sealed); !errors.Is(err, ErrAlreadySealed) {
		t.Errorf("sealed event: %v", err)
	}
	ps := e
	ps.Privacy.Pseudonymized = true
	if _, err := l.Append(ctx, ps); !errors.Is(err, ErrInvalidEvent) {
		t.Errorf("pseudonymized event: %v", err)
	}
	invalid := e
	invalid.Message = ""
	if _, err := l.Append(ctx, invalid); !errors.Is(err, ErrInvalidEvent) {
		t.Errorf("invalid event: %v", err)
	}
	// A caller smuggling in tokens as personal data is refused.
	p := testPseudonymizer(t)
	tok, _ := p.Token("x")
	smuggled := e
	smuggled.Actor.Name = tok
	smuggled.Message = "Message is " + "ok"
	smuggled.Privacy.PersonalData = []string{"actor.name"}
	if _, err := l.Append(ctx, smuggled); !errors.Is(err, ErrInvalidEvent) {
		t.Errorf("token-shaped personal data: %v", err)
	}
	// One token among plaintext fields is refused as well.
	partial := e
	partial.Actor.Name = tok
	partial.Privacy.PersonalData = []string{"actor.name", "message"}
	if _, err := l.Append(ctx, partial); !errors.Is(err, ErrInvalidEvent) {
		t.Errorf("token mixed with plaintext personal data: %v", err)
	}
	// Nothing was written by any rejection.
	if l.Head().Seq != 0 {
		t.Error("a rejected event advanced the ledger")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Append(cctx, e); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context: %v", err)
	}
	// Events with personal data need a pseudonymizer on the ledger.
	noPseud, err := Open(ctx, Config{Store: NewMemoryStore(), Signer: testSigner(t, "k1")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noPseud.Append(ctx, e); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("ledger without pseudonymizer: %v", err)
	}
}

func TestLedgerManualCheckpoint(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	l, store, clock := newTestLedger(t, 0)
	if _, err := l.Checkpoint(ctx); !errors.Is(err, ErrEmptyLedger) {
		t.Errorf("empty ledger: %v", err)
	}
	var got []Checkpoint
	l.cfg.OnCheckpoint = func(c Checkpoint) { got = append(got, c) }
	fillLedger(t, l, clock, 3)
	c1, err := l.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c1b, err := l.Checkpoint(ctx) // nothing new: same checkpoint, not a new one
	if err != nil || c1b.CheckpointID != c1.CheckpointID {
		t.Errorf("repeat checkpoint: %+v %v", c1b, err)
	}
	if len(mustCheckpoints(t, store)) != 1 || len(got) != 1 {
		t.Error("repeat created a second checkpoint")
	}
	fillLedger(t, l, clock, 2)
	c2, _ := l.Checkpoint(ctx)
	if c2.PrevCheckpointID != c1.CheckpointID || c2.Seq != 5 {
		t.Errorf("second checkpoint: %+v", c2)
	}
	if err := c2.VerifySignature(testSigner(t, "k1").PublicKey()); err != nil {
		t.Error(err)
	}
	res, _ := Verify(ctx, mustEvents(t, store), mustCheckpoints(t, store), verifyOpts(t))
	if !res.OK || res.UnanchoredEvents != 0 {
		t.Errorf("%+v", res)
	}
}

func TestLedgerReopenContinuesChain(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	l, store, clock := newTestLedger(t, 2)
	fillLedger(t, l, clock, 5)
	head := l.Head()
	l2, err := Open(ctx, Config{Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 2, Entropy: &seqReader{n: 1 << 41}})
	if err != nil {
		t.Fatal(err)
	}
	if l2.Head() != head {
		t.Fatalf("reopened head %+v, want %+v", l2.Head(), head)
	}
	fillLedger(t, l2, clock, 3)
	res, err := Verify(ctx, mustEvents(t, store), mustCheckpoints(t, store), verifyOpts(t))
	if err != nil || !res.OK || res.LastSeq != 8 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestLedgerOpenRefusesBrokenStores(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	build := func() (*MemoryStore, *ManualClock) {
		l, store, clock := newTestLedger(t, 2)
		fillLedger(t, l, clock, 5)
		return store, clock
	}
	cfg := func(s Store) Config {
		return Config{Store: s, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t)}
	}
	// Tamper with one stored event.
	store, _ := build()
	events := mustEvents(t, store)
	events[2].Message = "tampered"
	if _, err := Open(ctx, cfg(replaceEvents(t, store, events))); !errors.Is(err, ErrChainInvalid) {
		t.Errorf("tampered event: %v", err)
	}
	// Delete one.
	store, _ = build()
	events = mustEvents(t, store)
	events = append(events[:1:1], events[2:]...)
	if _, err := Open(ctx, cfg(replaceEvents(t, store, events))); !errors.Is(err, ErrChainInvalid) {
		t.Errorf("deleted event: %v", err)
	}
	// Unknown checkpoint key.
	store, _ = build()
	other := ed25519.NewKeyFromSeed(testKeyBytes(50))
	sg, _ := NewEd25519Signer("other", other)
	c := Config{Store: store, Signer: sg, Pseudonymizer: testPseudonymizer(t)}
	if _, err := Open(ctx, c); !errors.Is(err, ErrChainInvalid) {
		t.Errorf("checkpoint key unknown to the ledger: %v", err)
	}
	// ...but a rotated ledger opens when the retired key is trusted.
	c.TrustedKeys = map[string]ed25519.PublicKey{"k1": testSigner(t, "k1").PublicKey()}
	if _, err := Open(ctx, c); err != nil {
		t.Errorf("retired key trusted but rejected: %v", err)
	}
	// Store read failures are reported, not mistaken for an empty ledger.
	if _, err := Open(ctx, cfg(&failingStore{Store: NewMemoryStore(), readErr: errors.New("disk gone")})); err == nil {
		t.Error("read failure ignored")
	}
	if _, err := Open(ctx, cfg(&failingStore{Store: NewMemoryStore(), readCPErr: errors.New("disk gone")})); err == nil {
		t.Error("checkpoint read failure ignored")
	}
	if _, err := Open(ctx, Config{Signer: testSigner(t, "k1")}); err == nil {
		t.Error("missing store accepted")
	}
	if _, err := Open(ctx, Config{Store: NewMemoryStore()}); err == nil {
		t.Error("missing signer accepted")
	}
}

// replaceEvents builds a fresh store holding events (verbatim, even if invalid)
// and the original checkpoints.
func replaceEvents(tb testing.TB, orig *MemoryStore, events []Event) *MemoryStore {
	tb.Helper()
	s := NewMemoryStore()
	for _, e := range events {
		if err := s.AppendEvent(tb.Context(), e); err != nil {
			tb.Fatal(err)
		}
	}
	for _, c := range mustCheckpoints(tb, orig) {
		if err := s.AppendCheckpoint(tb.Context(), c); err != nil {
			tb.Fatal(err)
		}
	}
	return s
}

type failingStore struct {
	Store
	mu          sync.Mutex
	appendErr   error
	cpErr       error
	readErr     error
	readCPErr   error
	failEventAt int // 1-based append number to fail at; 0 means use appendErr always
	appends     int
}

func (f *failingStore) AppendEvent(ctx context.Context, e Event) error {
	f.mu.Lock()
	f.appends++
	n := f.appends
	f.mu.Unlock()
	if f.appendErr != nil && (f.failEventAt == 0 || n == f.failEventAt) {
		return f.appendErr
	}
	return f.Store.AppendEvent(ctx, e)
}

func (f *failingStore) AppendCheckpoint(ctx context.Context, c Checkpoint) error {
	if f.cpErr != nil {
		return f.cpErr
	}
	return f.Store.AppendCheckpoint(ctx, c)
}

func (f *failingStore) ReadEvents(ctx context.Context, fn func(Event) error) error {
	if f.readErr != nil {
		return f.readErr
	}
	return f.Store.ReadEvents(ctx, fn)
}

func (f *failingStore) ReadCheckpoints(ctx context.Context, fn func(Checkpoint) error) error {
	if f.readCPErr != nil {
		return f.readCPErr
	}
	return f.Store.ReadCheckpoints(ctx, fn)
}

func TestLedgerFailsClosedOnPersistFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fs := &failingStore{Store: NewMemoryStore(), appendErr: errors.New("disk full"), failEventAt: 3}
	l, err := Open(ctx, Config{Store: fs, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), Clock: NewManualClock(testEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	for i := range 2 {
		if _, err := l.Append(ctx, e); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	_, err = l.Append(ctx, e)
	if !errors.Is(err, ErrPersist) {
		t.Fatalf("persist failure not reported: %v", err)
	}
	if l.Head().Seq != 2 {
		t.Errorf("failed append advanced the head to %d", l.Head().Seq)
	}
	// Once failed, even a store that recovers is not trusted: it may hold a partial record.
	if _, err := l.Append(ctx, e); !errors.Is(err, ErrLedgerFailed) {
		t.Fatalf("expected the ledger to stay failed: %v", err)
	}
	if _, err := l.Checkpoint(ctx); !errors.Is(err, ErrLedgerFailed) {
		t.Fatalf("checkpoint on a failed ledger: %v", err)
	}
	// A reopened ledger sees the two good events and continues from seq 3.
	l2, err := Open(ctx, Config{Store: fs.Store, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), Clock: NewManualClock(testEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := l2.Append(ctx, e)
	if err != nil || sealed.Integrity.Seq != 3 {
		t.Errorf("recovery: %+v %v", sealed.Integrity, err)
	}
}

type badSigner struct {
	Signer
	err   error
	short bool
}

func (b badSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	if b.err != nil {
		return nil, b.err
	}
	if b.short {
		return []byte("short"), nil
	}
	return b.Signer.Sign(ctx, msg)
}

func TestLedgerCheckpointFailureModes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	good := testSigner(t, "k1")

	// A signer outage does not lose events: they are stored, the error is
	// exposed, and the ledger fails closed only past MaxUnanchored.
	bs := &toggleSigner{Signer: good, fail: true}
	l, err := Open(ctx, Config{Store: NewMemoryStore(), Signer: bs, Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 2, MaxUnanchored: 4, Clock: NewManualClock(testEpoch)})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		if _, err := l.Append(ctx, e); err != nil {
			t.Fatalf("append %d during signer outage: %v", i, err)
		}
	}
	if l.CheckpointErr() == nil {
		t.Error("checkpoint error not exposed")
	}
	if _, err := l.Append(ctx, e); !errors.Is(err, ErrCheckpointOverdue) {
		t.Fatalf("expected fail-closed when unanchored limit reached: %v", err)
	}
	if l.Head().Seq != 4 {
		t.Errorf("overdue append advanced the head: %d", l.Head().Seq)
	}
	// The signer recovers: appends resume and the backlog is anchored.
	bs.setFail(false)
	if _, err := l.Append(ctx, e); err != nil {
		t.Fatalf("append after recovery: %v", err)
	}
	if l.CheckpointErr() != nil {
		t.Errorf("checkpoint error not cleared: %v", l.CheckpointErr())
	}
	if l.Head().CheckpointSeq == 0 {
		t.Error("no checkpoint after recovery")
	}

	// A signer returning a malformed signature is rejected.
	l, _ = Open(ctx, Config{Store: NewMemoryStore(), Signer: badSigner{Signer: good, short: true}, Pseudonymizer: testPseudonymizer(t), Clock: NewManualClock(testEpoch)})
	_, _ = l.Append(ctx, e)
	if _, err := l.Checkpoint(ctx); err == nil {
		t.Error("short signature accepted")
	}

	// A store failure while writing a checkpoint fails the ledger closed.
	fs := &failingStore{Store: NewMemoryStore(), cpErr: errors.New("disk full")}
	l, _ = Open(ctx, Config{Store: fs, Signer: good, Pseudonymizer: testPseudonymizer(t), Clock: NewManualClock(testEpoch)})
	_, _ = l.Append(ctx, e)
	if _, err := l.Checkpoint(ctx); !errors.Is(err, ErrPersist) {
		t.Errorf("checkpoint persist failure: %v", err)
	}
	if _, err := l.Append(ctx, e); !errors.Is(err, ErrLedgerFailed) {
		t.Errorf("ledger should be failed: %v", err)
	}
}

type toggleSigner struct {
	Signer
	mu   sync.Mutex
	fail bool
}

func (s *toggleSigner) setFail(v bool) { s.mu.Lock(); s.fail = v; s.mu.Unlock() }

func (s *toggleSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	s.mu.Lock()
	f := s.fail
	s.mu.Unlock()
	if f {
		return nil, errors.New("HSM unavailable")
	}
	return s.Signer.Sign(ctx, msg)
}

func TestLedgerCheckpointTimesNeverGoBackwards(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	l, store, clock := newTestLedger(t, 1)
	fillLedger(t, l, clock, 2)
	clock.Set(testEpoch.Add(-24 * time.Hour)) // operator or NTP steps the clock back a day
	e := buildSample(t, testDefaults(), clock, ActionUserCreate)
	for range 2 {
		if _, err := l.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	cps := mustCheckpoints(t, store)
	for i := 1; i < len(cps); i++ {
		if cps[i].Time.Before(cps[i-1].Time) {
			t.Errorf("checkpoint %d goes back in time", i)
		}
		if cps[i].CheckpointID <= cps[i-1].CheckpointID {
			t.Errorf("checkpoint ids not increasing")
		}
	}
	res, _ := Verify(ctx, mustEvents(t, store), cps, verifyOpts(t))
	if !res.OK {
		t.Fatalf("chain after clock step: %+v", res.Failure)
	}
}

func TestLedgerConcurrentAppends(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	l, store, _ := newTestLedger(t, 7)
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	const workers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*each)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				if _, err := l.Append(ctx, e); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	res, err := Verify(ctx, mustEvents(t, store), mustCheckpoints(t, store), verifyOpts(t))
	if err != nil || !res.OK || res.Events != workers*each {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestMemoryStore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := NewMemoryStore()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	if err := s.AppendEvent(ctx, e); err != nil {
		t.Fatal(err)
	}
	// Later mutation of the caller's event cannot alter the stored copy.
	e.Message = "mutated"
	got := mustEvents(t, s)
	if got[0].Message == "mutated" {
		t.Error("store aliases the caller's event")
	}
	bad := e
	bad.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: make(chan int)}}
	if err := s.AppendEvent(ctx, bad); err == nil {
		t.Error("unserializable event stored")
	}
	if err := s.AppendCheckpoint(ctx, Checkpoint{Time: time.Time{}}); err != nil {
		t.Error(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.AppendEvent(cctx, e); err == nil {
		t.Error("canceled append accepted")
	}
	if err := s.AppendCheckpoint(cctx, Checkpoint{}); err == nil {
		t.Error("canceled checkpoint append accepted")
	}
	if err := s.ReadEvents(cctx, func(Event) error { return nil }); err == nil {
		t.Error("canceled read accepted")
	}
	if err := s.ReadCheckpoints(cctx, func(Checkpoint) error { return nil }); err == nil {
		t.Error("canceled checkpoint read accepted")
	}
	boom := errors.New("stop")
	if err := s.ReadEvents(ctx, func(Event) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("callback error: %v", err)
	}
	if err := s.ReadCheckpoints(ctx, func(Checkpoint) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("callback error: %v", err)
	}
	_ = s.Close()
	for name, err := range map[string]error{
		"append":     s.AppendEvent(ctx, e),
		"checkpoint": s.AppendCheckpoint(ctx, Checkpoint{}),
		"read":       s.ReadEvents(ctx, func(Event) error { return nil }),
		"readcp":     s.ReadCheckpoints(ctx, func(Checkpoint) error { return nil }),
	} {
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s after close: %v", name, err)
		}
	}
	// A corrupt record in a store is an error, not skipped.
	s2 := NewMemoryStore()
	s2.events = append(s2.events, []byte(`{"not":"an event"}`))
	if err := s2.ReadEvents(ctx, func(Event) error { return nil }); !errors.Is(err, ErrCorrupt) {
		t.Errorf("corrupt event record: %v", err)
	}
	s2.cps = append(s2.cps, []byte(`{"bogus":1}`))
	if err := s2.ReadCheckpoints(ctx, func(Checkpoint) error { return nil }); !errors.Is(err, ErrCorrupt) {
		t.Errorf("corrupt checkpoint record: %v", err)
	}
}

func TestLedgerClose(t *testing.T) {
	t.Parallel()
	l, _, clock := newTestLedger(t, 0)
	fillLedger(t, l, clock, 1)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	e := buildSample(t, testDefaults(), clock, ActionUserCreate)
	if _, err := l.Append(t.Context(), e); err == nil {
		t.Error("append after close accepted")
	}
}

func TestEd25519SignerValidation(t *testing.T) {
	t.Parallel()
	if _, err := NewEd25519Signer("bad id", ed25519.NewKeyFromSeed(testKeyBytes(1))); err == nil {
		t.Error("bad key id accepted")
	}
	if _, err := NewEd25519Signer("ok", []byte("short")); err == nil {
		t.Error("short key accepted")
	}
	s := testSigner(t, "k1")
	pub := s.PublicKey()
	pub[0] ^= 0xff // mutating the returned key must not affect the signer
	if s.PublicKey()[0] == pub[0] {
		t.Error("PublicKey returns the internal slice")
	}
	cctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Sign(cctx, []byte("x")); err == nil {
		t.Error("canceled sign accepted")
	}
	_ = fmt.Sprint(s)
}
