// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression tests for the independent security review, round 2. Test names
// carry the finding number (N1, N4, ...) of the review.

func copyToStore(t *testing.T, evs []Event, cps []Checkpoint) *MemoryStore {
	t.Helper()
	m := NewMemoryStore()
	for _, e := range evs {
		if err := m.AppendEvent(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cps {
		if err := m.AppendCheckpoint(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

// keepOpenStore lets a test read the store after the ledger closed it.
type keepOpenStore struct{ *MemoryStore }

func (keepOpenStore) Close() error { return nil }

func openWith(t *testing.T, cfg Config) (*Ledger, error) {
	t.Helper()
	cfg.Clock, cfg.Signer, cfg.Pseudonymizer = NewManualClock(testEpoch), testSigner(t, "k1"), testPseudonymizer(t)
	if cfg.Entropy == nil {
		cfg.Entropy = &seqReader{n: 1 << 41}
	}
	return Open(t.Context(), cfg)
}

// N1: with default settings, Open accepts at most one cadence of unsigned
// events, so a rewritten ledger with its checkpoints deleted is refused
// unless it is tiny, and the service never signs over it.
func TestN1OpenAllowsOnlyOneCadenceUnsigned(t *testing.T) {
	t.Parallel()
	// A ledger longer than the default cadence, rewritten with no checkpoints.
	l, store, clock := newTestLedger(t, 1<<20)
	fillLedger(t, l, clock, DefaultCheckpointEvery+1)
	forged := rewriteWithoutKeys(t, mustEvents(t, store))
	_, err := openWith(t, Config{Store: copyToStore(t, forged, nil)})
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailUnanchored)) {
		t.Fatalf("a %d-event ledger with no checkpoints opened with defaults: %v", len(forged), err)
	}
	// The same events are fine when a checkpoint covers all but a cadence of them.
	l2, store2, clock2 := newTestLedger(t, 4)
	fillLedger(t, l2, clock2, 11)
	if _, err := openWith(t, Config{Store: copyToStore(t, mustEvents(t, store2), mustCheckpoints(t, store2)), CheckpointEvery: 4}); err != nil {
		t.Fatalf("honest ledger refused: %v", err)
	}
	// One event past the cadence is refused: the allowance is CheckpointEvery, not four times it.
	forged = rewriteWithoutKeys(t, mustEvents(t, store2))
	if _, err := openWith(t, Config{Store: copyToStore(t, forged[:4], nil), CheckpointEvery: 4}); err != nil {
		t.Fatalf("4 unsigned events (one cadence): %v", err)
	}
	if _, err := openWith(t, Config{Store: copyToStore(t, forged[:5], nil), CheckpointEvery: 4}); !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("5 unsigned events opened with cadence 4: %v", err)
	}
}

func TestN1CloseSignsTheTail(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var got []Checkpoint
	l, err := Open(t.Context(), Config{
		Store: keepOpenStore{store}, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 100, Entropy: &seqReader{n: 1 << 40}, OnCheckpoint: func(c Checkpoint) { got = append(got, c) },
	})
	if err != nil {
		t.Fatal(err)
	}
	fillLedger(t, l, clock, 3)
	if n := len(mustCheckpoints(t, store)); n != 0 {
		t.Fatalf("%d checkpoints before Close", n)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	cps := mustCheckpoints(t, store)
	if len(cps) != 1 || cps[0].Seq != 3 || len(got) != 1 {
		t.Fatalf("Close should sign seq 3 and call OnCheckpoint: %+v, %d callbacks", cps, len(got))
	}
	// The closed ledger verifies strictly, with no allowance.
	res := mustVerify(t, mustEvents(t, store), cps, strictOpts(t))
	if !res.OK {
		t.Fatalf("after Close: %s", res.Failure)
	}
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); !errors.Is(err, ErrClosed) {
		t.Fatalf("append after Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestN1CheckpointTimer(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 1000, CheckpointInterval: time.Minute, Entropy: &seqReader{n: 1 << 40},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := testDefaults()
	add := func() {
		t.Helper()
		if _, err := l.Append(t.Context(), buildSample(t, d, clock, ActionUserCreate)); err != nil {
			t.Fatal(err)
		}
	}
	add()
	clock.Advance(59 * time.Second)
	if err := l.Tick(t.Context()); err != nil || len(mustCheckpoints(t, store)) != 0 {
		t.Fatalf("a checkpoint was signed before the interval: %v", err)
	}
	clock.Advance(2 * time.Second)
	if err := l.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cps := mustCheckpoints(t, store); len(cps) != 1 || cps[0].Seq != 1 {
		t.Fatalf("Tick after the interval: %+v", cps)
	}
	// Nothing waiting: Tick does nothing, however much time passes.
	clock.Advance(time.Hour)
	if err := l.Tick(t.Context()); err != nil || len(mustCheckpoints(t, store)) != 1 {
		t.Fatalf("Tick with nothing to sign: %v", err)
	}
	// An Append notices the interval too: the event that is already old is signed with the new one.
	add()
	clock.Advance(2 * time.Minute)
	add()
	if cps := mustCheckpoints(t, store); len(cps) != 2 || cps[1].Seq != 3 {
		t.Fatalf("Append after the interval: %+v", cps)
	}
	// A quiet ledger is signed by Run, on the injected clock's ticker.
	add()
	ctx, cancel := context.WithCancel(t.Context())
	runDone := make(chan error, 1)
	go func() { runDone <- l.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for l.Head().CheckpointSeq != l.Head().Seq && time.Now().Before(deadline) {
		clock.Advance(time.Minute) // each advance past a half interval ticks Run
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	if err := <-runDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
	if h := l.Head(); h.CheckpointSeq != h.Seq {
		t.Fatalf("Run did not sign the quiet tail: %+v", h)
	}
	// With the timer off Run just waits for the context.
	l.cfg.CheckpointInterval = -1
	ctx2, cancel2 := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel2()
	if err := l.Run(ctx2); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Run with the timer off: %v", err)
	}
}

func TestN1RequireTrustedHead(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 7)
	evs, cps := mustEvents(t, store), mustCheckpoints(t, store)
	head := evs[len(evs)-1].Integrity
	th := &TrustedHead{Seq: head.Seq, Hash: head.Hash}

	if _, err := openWith(t, Config{Store: copyToStore(t, evs, cps), CheckpointEvery: 3, RequireTrustedHead: true}); !errors.Is(err, ErrTrustedHeadRequired) {
		t.Fatalf("no head supplied: %v", err)
	}
	if _, err := openWith(t, Config{Store: copyToStore(t, evs, cps), CheckpointEvery: 3, RequireTrustedHead: true, TrustedHead: th}); err != nil {
		t.Fatalf("with the head: %v", err)
	}
	// A new deployment says so explicitly with a Seq 0 head.
	if _, err := openWith(t, Config{Store: NewMemoryStore(), RequireTrustedHead: true, TrustedHead: &TrustedHead{}}); err != nil {
		t.Fatalf("new ledger: %v", err)
	}
	// ... which an existing ledger contradicts.
	_, err := openWith(t, Config{Store: copyToStore(t, evs, cps), CheckpointEvery: 3, RequireTrustedHead: true, TrustedHead: &TrustedHead{}})
	if !errors.Is(err, ErrChainInvalid) {
		t.Fatalf("a ledger that is not new opened as new: %v", err)
	}
	// A rewritten ledger inside the unsigned allowance is exposed by the head.
	forged := rewriteWithoutKeys(t, evs[:3])
	_, err = openWith(t, Config{Store: copyToStore(t, forged, nil), CheckpointEvery: 3, RequireTrustedHead: true, TrustedHead: &TrustedHead{Seq: 3, Hash: evs[2].Integrity.Hash}})
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailHeadMismatch)) {
		t.Fatalf("rewrite not exposed: %v", err)
	}
}

// Info item: a verified head is an anchor, as a signature is.
func TestN1VerifiedHeadAnchorsTheTail(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 1<<20)
	fillLedger(t, l, clock, 10)
	evs := mustEvents(t, store)
	o := strictOpts(t)
	wantFailure(t, mustVerify(t, evs, nil, o), FailUnanchored, -1, -1)
	o.ExpectHead = &TrustedHead{Seq: 10, Hash: evs[9].Integrity.Hash}
	if res := mustVerify(t, evs, nil, o); !res.OK || res.UnanchoredEvents != 0 {
		t.Fatalf("a verified head at the tip should anchor the chain: %+v", res.Failure)
	}
	o.ExpectHead = &TrustedHead{Seq: 6, Hash: evs[5].Integrity.Hash}
	res := mustVerify(t, evs, nil, o)
	wantFailure(t, res, FailUnanchored, -1, -1)
	if res.UnanchoredEvents != 4 {
		t.Fatalf("events beyond the head: %d", res.UnanchoredEvents)
	}
	o.AllowUnanchored = 4
	if res := mustVerify(t, evs, nil, o); !res.OK {
		t.Fatalf("a tail of 4 beyond the head: %s", res.Failure)
	}
	o.ExpectHead = &TrustedHead{Seq: 6, Hash: strings.Repeat("a", 64)}
	wantFailure(t, mustVerify(t, evs, nil, o), FailHeadMismatch, -1, -1)
}

// N13: a callback that appends audit.checkpoint events cannot recurse, even
// with a checkpoint after every event.
func TestN13OnCheckpointDoesNotRecurse(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var l *Ledger
	var depth, maxDepth, calls atomic.Int32
	cfg := Config{
		Store: keepOpenStore{store}, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 1,
		Entropy: &seqReader{n: 1 << 40},
		OnCheckpoint: func(Checkpoint) {
			if d := depth.Add(1); d > maxDepth.Load() {
				maxDepth.Store(d)
			}
			defer depth.Add(-1)
			if calls.Add(1) > 500 {
				return // safety stop; the test fails below
			}
			_, _ = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionAuditCheckpoint))
		},
	}
	var err error
	if l, err = Open(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		clock.Advance(time.Second)
		if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
			t.Fatal(err)
		}
	}
	if maxDepth.Load() != 1 {
		t.Errorf("callbacks nested to depth %d", maxDepth.Load())
	}
	if calls.Load() > 20 {
		t.Errorf("a runaway: %d callbacks for 5 events", calls.Load())
	}
	// Every checkpoint was delivered once, in order.
	cps := mustCheckpoints(t, store)
	if int(calls.Load()) != len(cps) {
		t.Errorf("%d callbacks for %d checkpoints", calls.Load(), len(cps))
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	evs, cps := mustEvents(t, store), mustCheckpoints(t, store)
	if res := mustVerify(t, evs, cps, func() VerifyOptions { o := strictOpts(t); o.AllowUnanchored = 1; return o }()); !res.OK {
		t.Fatalf("the ledger written by the callbacks does not verify: %s", res.Failure)
	}
}

// Callbacks from concurrent appenders are delivered once each, in order, and
// a panicking callback does not leave delivery stuck.
func TestN13DeliveryIsSerializedAndSurvivesPanic(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var mu sync.Mutex
	var seen []uint64
	var boom atomic.Bool
	boom.Store(true)
	l, err := Open(t.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 1,
		Entropy: &seqReader{n: 1 << 40},
		OnCheckpoint: func(c Checkpoint) {
			mu.Lock()
			seen = append(seen, c.Seq)
			mu.Unlock()
			if boom.CompareAndSwap(true, false) {
				panic("callback failed")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic should reach the caller")
			}
		}()
		_, _ = l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate))
	}()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e := buildSample(t, testDefaults(), clock, ActionUserCreate)
			if _, err := l.Append(t.Context(), e); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	// The goroutine that was delivering has returned; whatever is queued is drained by the next call.
	if _, err := l.Checkpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for i := 1; i < len(seen); i++ {
		if seen[i] <= seen[i-1] {
			t.Fatalf("callbacks out of order: %v", seen)
		}
	}
	if len(seen) != len(mustCheckpoints(t, store)) {
		t.Fatalf("%d callbacks for %d checkpoints: %v", len(seen), len(mustCheckpoints(t, store)), seen)
	}
}

// N18: validation, including the secret scan, runs before the ledger lock is
// taken, so a costly event delays only its own caller.
func TestN18ScanCostIsOutsideTheLock(t *testing.T) {
	t.Parallel()
	l, _, clock := newTestLedger(t, 1<<20)
	// A Builder-legal event whose strings pass most pattern gates: the worst case for the scanner.
	chunk := strings.Repeat(`eyJ ://:"=@_xox -----BEGIN aws sk bearer Basic pw `, 80)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	for i := range 24 {
		b.Change(fmt.Sprintf("attr%d", i), OpReplace, chunk[:3900], chunk[:3900])
	}
	e, err := b.Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := Validate(e); err != nil {
		t.Fatal(err)
	}
	scan := time.Since(start)
	if scan < 5*time.Millisecond {
		t.Skipf("the event is too cheap to measure (%s)", scan)
	}
	done := make(chan error, 1)
	go func() {
		_, err := l.Append(t.Context(), e)
		done <- err
	}()
	var worst time.Duration
	probes := 0
loop:
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			break loop
		default:
			t0 := time.Now()
			_ = l.Head() // needs the ledger lock
			worst = max(worst, time.Since(t0))
			probes++
			time.Sleep(200 * time.Microsecond)
		}
	}
	// The lock is free while the scan runs: a probe never waits for a scan's worth of time.
	if worst > scan/2 {
		t.Errorf("the ledger lock was held for %s while a scan takes %s (%d probes)", worst, scan, probes)
	}
}

// N6: self-approval and duplicate approvers are decided on canonical IDs.
func TestN6ApprovalsCompareCanonicalIDs(t *testing.T) {
	t.Parallel()
	var spec ActionSpec
	for _, a := range DefaultCatalog().Actions() {
		if s := mustSpec(t, a); s.Rules.ApprovalsOnAllow {
			spec = s
			break
		}
	}
	clock := NewManualClock(testEpoch)
	guid := "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
	sid := "S-1-5-21-1004336348-1177238915-682003330-512"
	build := func(actorUID string, onBehalf *Principal, approver ...string) error {
		b := sampleBuilder(testDefaults(), spec)
		a := Actor{Type: ActorUser, UID: actorUID, Name: "Ada", Auth: &ActorAuth{Method: "pw"}, OnBehalfOf: onBehalf}
		b.Actor(a)
		aps := make([]Approval, 0, len(approver))
		for _, id := range approver {
			aps = append(aps, Approval{ActorUID: id, At: testEpoch, Decision: ApprovalApprove})
		}
		b.Authz(Authorization{Decision: DecisionAllow, Reasons: []string{"x"}, SoDChecked: true, Approvals: aps})
		_, err := b.Build(clock)
		return err
	}
	for _, c := range []struct{ name, actor, approver string }{
		{"upper-case guid", guid, strings.ToUpper(guid)},
		{"braced guid", guid, "{" + guid + "}"},
		{"urn guid", guid, "urn:uuid:" + guid},
		{"sid case", sid, strings.ToLower(sid)},
		{"upn case", "ada@corp.example", "Ada@Corp.Example"},
		{"upper-case id", "u-admin", "U-ADMIN"},
		{"trailing space", "u-admin", "u-admin "},
		{"leading tab", "u-admin", "\tu-admin"},
		{"long s", "u-admins", "u-admin" + string(rune(0x17f))},
	} {
		if err := build(c.actor, nil, "u-approver", c.approver); err == nil || !strings.Contains(err.Error(), "self-approval") {
			t.Errorf("%s: a self-approval was accepted: %v", c.name, err)
		}
	}
	if err := build("u-admin", &Principal{UID: "U-OWNER"}, "u-owner"); err == nil || !strings.Contains(err.Error(), "self-approval") {
		t.Errorf("approver is the person acted for: %v", err)
	}
	if err := build("u-admin", nil, "u-approver", "U-Approver"); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate approver in another case: %v", err)
	}
	if err := build("u-admin", nil, "u-approver"); err != nil {
		t.Errorf("a distinct approver: %v", err)
	}
	// Data subjects too.
	b := sampleBuilder(testDefaults(), spec)
	b.DataSubject("U-SUBJECT").Authz(Authorization{Decision: DecisionAllow, Reasons: []string{"x"}, SoDChecked: true,
		Approvals: []Approval{{ActorUID: "u-subject", At: testEpoch, Decision: ApprovalApprove}}})
	if _, err := b.Build(clock); err == nil || !strings.Contains(err.Error(), "self-approval") {
		t.Errorf("approver is the data subject: %v", err)
	}
	if CanonicalID(" {ABC-1} ") != CanonicalID("abc-1") {
		t.Error("CanonicalID does not trim braces and case")
	}
}

// N15 and R3-3: invisible format characters are written as visible escapes by
// Build, refused by Validate when raw, and neutralized by the encoders in
// hand-built events.
func TestN15InvisibleCharactersEscaped(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	var chars []rune
	for r := rune(0x200b); r <= 0x200f; r++ {
		if r == 0x200c || r == 0x200d {
			continue // joiners are allowed; see TestJoinersAllowedInTextButNeutralizedInSIEMOutput
		}
		chars = append(chars, r)
	}
	for r := rune(0x2060); r <= 0x2064; r++ {
		chars = append(chars, r)
	}
	chars = append(chars, 0xfeff, 0x00ad, 0x180e, 0x206a, 0x206f, 0xfff9, 0xfffb, 0xe0000, 0xe0001, 0xe0041, 0xe007f)
	for _, r := range chars {
		name := fmt.Sprintf("U+%04X", r)
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message("ad" + string(r) + "min").Build(clock)
		if err != nil {
			t.Errorf("%s: message refused: %v", name, err)
		} else if strings.ContainsRune(e.Message, r) || !strings.Contains(e.Message, escapeFor(r)) || !hasEscape(e, "message", escapeKindOf(r)) {
			t.Errorf("%s: message %q not escaped (%v)", name, e.Message, e.Privacy.Escapes)
		}
		b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
		b.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: "ad" + string(r) + "min", Auth: &ActorAuth{Method: "pw"}})
		got, err := b.Build(clock)
		if err != nil {
			t.Errorf("%s: actor.name refused: %v", name, err)
		} else if strings.ContainsRune(got.Actor.Name, r) || !hasEscape(got, "actor.name", escapeKindOf(r)) {
			t.Errorf("%s: actor.name %q not escaped", name, got.Actor.Name)
		}
		raw := buildSample(t, testDefaults(), clock, ActionUserUpdate)
		raw.Message = "ad" + string(r) + "min"
		if Validate(raw) == nil {
			t.Errorf("%s accepted raw in a hand-built message", name)
		}
	}
	for _, ok := range []string{"Jörg Müller", "日本語のユーザー", "Zoë 🙂", "naïve café", "Ada Lovelace", "Mehr" + string(rune(0x200c)) + "dad", "👩" + string(rune(0x200d)) + "💻"} {
		if _, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message(ok + " was added.").Build(clock); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	e := buildSample(t, testDefaults(), clock, ActionUserUpdate)
	e.Message = "ad" + string(rune(0x200b)) + "m" + string(rune(0x00ad)) + "i" + string(rune(0xfeff)) + "n" + string(rune(0xe0041)) + string(rune(0x202e))
	cef, err := EncodeCEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	leef, err := EncodeLEEF(e, ProfileFull)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{cef, leef} {
		for _, r := range []rune{0x200b, 0x00ad, 0xfeff, 0xe0041, 0x202e} {
			if strings.ContainsRune(out, r) {
				t.Errorf("an encoder passed U+%04X: %q", r, out)
			}
		}
		if !strings.Contains(out, "ad m i n") {
			t.Errorf("the neutralized text should show the gaps: %q", out)
		}
	}
}

// N16: a bare key stands for exactly one key ID.
func TestN16SingleKeyNeedsConsistentKeyIDs(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 6)
	evs, cps := mustEvents(t, store), mustCheckpoints(t, store)
	pub := testSigner(t, "k1").PublicKey()
	o := VerifyOptions{SingleKey: pub, Pseudonymizer: testPseudonymizer(t), AllowUnanchored: 0}
	if res := mustVerify(t, evs, cps, o); !res.OK {
		t.Fatalf("honest ledger with a bare key: %s", res.Failure)
	}
	o.SingleKeyID = "k1"
	if res := mustVerify(t, evs, cps, o); !res.OK {
		t.Fatalf("with the key id named: %s", res.Failure)
	}
	o.SingleKeyID = "other"
	wantFailure(t, mustVerify(t, evs, cps, o), FailUnknownEventKey, 0, -1)
	// Events that name another key, re-hashed so only the key id gives them away.
	o.SingleKeyID = ""
	other := append([]Event{}, evs...)
	for i := range other {
		other[i].Integrity.KeyID = "attacker-key"
	}
	forged := rewriteWithoutKeys(t, other)
	wantFailure(t, mustVerify(t, forged, cps, o), FailUnknownEventKey, 0, -1)
	// A chain whose events and checkpoints agree on a different id verifies only when that id is named.
	o.SingleKeyID = "attacker-key"
	wantFailure(t, mustVerify(t, forged, cps, o), FailCheckpointUnknownKey, -1, 0)
	// Without checkpoints the first event decides, and a change of key id mid-chain is refused.
	mixed := append([]Event{}, evs...)
	mixed[3].Integrity.KeyID = "k2"
	mixed = rewriteWithoutKeys(t, mixed)
	o = VerifyOptions{SingleKey: pub, AllowUnanchored: 100}
	wantFailure(t, mustVerify(t, mixed, nil, o), FailUnknownEventKey, 3, -1)
}

// N4 (design change): the scanner never blocks routine operations. Routine
// text that merely mentions passwords is stored unchanged.
func TestN4RoutineTextIsNeverBlockedOrChanged(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	thumb := strings.Repeat("ab12", 10)
	messages := []string{
		"LAPS password read for WS-0142-HR",
		"LAPS password rotated on DC01-PROD",
		"Password expired for j.smith2",
		"Password reset for svc_backup01 completed",
		"Password set to expire for Marcus.Lee2",
		"MFA check pass; device DEV-0042-LT compliant",
		"All policy checks pass for Srv-App01",
		"Renewed AWS help desk cert thumbprint " + thumb,
		"Help desk reset the password for Marcus Lee",
		"Added Marcus Lee to CN=Password-Reset-Operators,OU=Groups,DC=corp,DC=example",
		"Moved the account into OU=Password-Exempt,OU=Users,DC=corp,DC=example",
	}
	for _, msg := range messages {
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message(msg).Build(clock)
		if err != nil {
			t.Errorf("%q was refused: %v", msg, err)
			continue
		}
		if e.Message != msg || len(e.Privacy.Redactions) != 0 {
			t.Errorf("%q was changed to %q (%+v)", msg, e.Message, e.Privacy.Redactions)
		}
	}
	// Identity-shaped fields: distinguished names, group names, host and account names.
	groupDN := "CN=Password-Reset-Operators,OU=Groups,DC=corp,DC=example"
	userDN := "CN=Marcus Lee,OU=Password-Exempt,OU=Users,DC=corp,DC=example"
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	b.Target(Target{Type: TargetUser, UID: "t2", Name: "Password-Reset-Operators", DN: groupDN})
	b.Target(Target{Type: TargetUser, UID: "t3", Name: "Marcus Lee", DN: userDN})
	b.Change("member", OpAdd, nil, groupDN)
	b.Change("description", OpReplace, "x", "Password reset kiosk for WS-0142-HR")
	b.Change("displayName", OpReplace, "x", "Password-Exempt Service")
	e, err := b.Build(clock)
	if err != nil {
		t.Fatalf("identity-shaped values refused: %v", err)
	}
	if len(e.Privacy.Redactions) != 0 {
		t.Errorf("identity-shaped values were rewritten: %+v", e.Privacy.Redactions)
	}
	if e.Changes[len(e.Changes)-3].After != groupDN {
		t.Errorf("group DN changed: %v", e.Changes[len(e.Changes)-3].After)
	}
	// Rule (c): the phrase heuristic does not apply to identity fields at all.
	b = sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	b.Target(Target{Type: TargetUser, UID: "t3", Name: "password is Winter2026x1 here"})
	if e, err = b.Build(clock); err != nil || len(e.Privacy.Redactions) != 0 {
		t.Errorf("a phrase in a name field must not be rewritten: %v %+v", err, e.Privacy.Redactions)
	}
}

// N4 and R3-5: a display name chosen by a user must not block admin actions on
// that user. A self-delimiting secret in it (a token) is replaced in place; a
// credential-looking phrase or assignment is a name, and is kept as it is, so
// that nobody can use a name to rewrite the rest of the field.
func TestN4UserControlledNameIsRedactedNotBlocking(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	const phrase = "pw: Tr0ub4dor&3 (ask me)"
	token := fakeGitHubToken()
	for _, act := range []Action{ActionUserUpdate, ActionUserDelete, ActionUserDisable} {
		spec, ok := DefaultCatalog().Lookup(act)
		if !ok {
			continue
		}
		b := sampleBuilder(testDefaults(), spec)
		b.targets = []Target{{Type: TargetUser, UID: "t1", Name: "Ada " + token + " (ask me)", DN: "CN=x,DC=corp,DC=example"}}
		e, err := b.Build(clock)
		if err != nil {
			t.Fatalf("%s: a hostile display name blocked the action: %v", act, err)
		}
		if got, want := e.Targets[0].Name, "Ada [REDACTED:github-token] (ask me)"; got != want {
			t.Errorf("%s: name = %q, want %q", act, got, want)
		}
		if want := []Redaction{{Path: "targets[0].name", Kind: "github-token"}}; !equalRedactions(e.Privacy.Redactions, want) {
			t.Errorf("%s: redactions = %+v", act, e.Privacy.Redactions)
		}
		for i, out := range outputsOf(t, e) {
			if strings.Contains(out, token) {
				t.Errorf("%s: output %d keeps the token", act, i)
			}
		}
		b = sampleBuilder(testDefaults(), spec)
		b.targets = []Target{{Type: TargetUser, UID: "t1", Name: phrase, DN: "CN=x,DC=corp,DC=example"}}
		e, err = b.Build(clock)
		if err != nil || e.Targets[0].Name != phrase || len(e.Privacy.Redactions) != 0 {
			t.Errorf("%s: a phrase in a name is a name: %v %q %v", act, err, e.Targets[0].Name, e.Privacy.Redactions)
		}
	}
	// The same through the actor's own name.
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	b.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: "Ada " + token, Auth: &ActorAuth{Method: "pw"}})
	e, err := b.Build(clock)
	if err != nil || e.Actor.Name != "Ada [REDACTED:github-token]" {
		t.Fatalf("actor name: %v %q", err, e.Actor.Name)
	}
}

func equalRedactions(a, b []Redaction) bool { return slices.Equal(a, b) }

// N4 and N5: high-confidence secrets are replaced in place wherever they are,
// and low-confidence phrases are replaced in free text.
func TestN4SecretsAreRedactedInPlace(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	free := []struct {
		name, in, want, kind string
	}{
		{"quoted password", `temporary password "Winter2026!" issued`, `temporary password "[REDACTED:password-phrase]" issued`, "password-phrase"},
		{"bracketed password", `temporary password [Winter2026!] issued`, `temporary password [[REDACTED:password-phrase]] issued`, "password-phrase"},
		{"base64 with equals", "temp password: " + fakeBasicPassword(), `temp password: [REDACTED:secret-assignment]`, "secret-assignment"},
		{"is", `the password is Winter2026!`, `the password is [REDACTED:password-phrase]`, "password-phrase"},
		{"next word", `bind failed for svc with password Winter2026!`, `bind failed for svc with password [REDACTED:password-phrase]`, "password-phrase"},
		{"colon pw", `pw: Tr0ub4dor&3 for the kiosk`, `pw: [REDACTED:secret-assignment] for the kiosk`, "secret-assignment"},
		{"equals", `login with password=Spring2027Rain ok`, `login with password=[REDACTED:secret-assignment] ok`, "secret-assignment"},
		{"quoted equals", `secret = "Spring 2027"`, `secret = "[REDACTED:secret-assignment]"`, "secret-assignment"},
		{"bracketed equals", `api_key=[abc123def456]`, `api_key=[[REDACTED:secret-assignment]]`, "secret-assignment"},
		{"password with equals", `pwd=ab=cd=ef12`, `pwd=[REDACTED:secret-assignment]`, "secret-assignment"},
		{"jwt", `token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef ok`, `token [REDACTED:jwt] ok`, "jwt"},
		{"ntlm pair", `dump aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c done`, `dump [REDACTED:ntlm-hash-pair] done`, "ntlm-hash-pair"},
		{"bearer", `sent Bearer abcdefghijklmnop1234567890 upstream`, `sent Bearer [REDACTED:bearer-token] upstream`, "bearer-token"},
		{"basic", `Authorization: Basic dXNlcjpXaW50ZXIyMDI2IQ==`, `Authorization: Basic [REDACTED:basic-auth]`, "basic-auth"},
		{"url", `fetched ldap://svc:Hunter2Hunter2@dc01.corp.example/dc=x`, `fetched ldap://svc:[REDACTED:url-credentials]@dc01.corp.example/dc=x`, "url-credentials"},
		{"aws", `key AKIAIOSFODNN7EXAMPLE rotated`, `key [REDACTED:aws-access-key-id] rotated`, "aws-access-key-id"},
		{"pem", "key " + fakePEM() + " done", `key [REDACTED:pem-private-key] done`, "pem-private-key"},
	}
	for _, c := range free {
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message(c.in).Build(clock)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if e.Message != c.want {
			t.Errorf("%s: message = %q, want %q", c.name, e.Message, c.want)
		}
		if want := []Redaction{{Path: "message", Kind: c.kind}}; !equalRedactions(e.Privacy.Redactions, want) {
			t.Errorf("%s: redactions = %+v", c.name, e.Privacy.Redactions)
		}
		if err := Validate(e); err != nil {
			t.Errorf("%s: the redacted event does not validate: %v", c.name, err)
		}
		again, kinds := RedactString(e.Message, true)
		if again != e.Message || len(kinds) != 0 {
			t.Errorf("%s: redaction is not idempotent: %q %v", c.name, again, kinds)
		}
	}
	// A PEM inside a change value (line breaks are allowed there): the whole key goes.
	pem := fakePEM()
	e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("notes", OpReplace, "x", "key "+pem+" end").Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.Changes[len(e.Changes)-1].After; got != "key [REDACTED:pem-private-key] end" {
		t.Errorf("pem change value = %q", got)
	}
	// The phrase heuristic is for free text only: in a change value only high-confidence patterns apply.
	e, err = sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("description", OpReplace, "x", "password is Winter2026!").Build(clock)
	if err != nil || len(e.Privacy.Redactions) != 0 {
		t.Errorf("phrase in a change value: %v %+v", err, e.Privacy.Redactions)
	}
	// Every field: strong secrets are replaced wherever they sit, and their paths are recorded.
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	jwt := fakeJWT()
	b.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: "n " + jwt, Auth: &ActorAuth{Method: "pw"}})
	b.Source(Endpoint{IP: "192.0.2.1", UserAgent: "ua " + jwt})
	b.Outcome(StatusFailure, "E1", "failed "+jwt)
	b.Change("blob", OpAdd, nil, map[string]any{"password": "hunter2hunter2", "inner": []any{"x", jwt}, jwt: "v"})
	e, err = b.Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(e.Privacy.Redactions))
	for _, r := range e.Privacy.Redactions {
		paths = append(paths, r.Path+"="+r.Kind)
		if strings.Contains(r.Path, "password") || strings.Contains(r.Path, "eyJ") {
			t.Errorf("a redaction path carries content: %q", r.Path)
		}
	}
	want := "actor.name=jwt,changes[1].after=jwt,changes[1].after=secret-member-name,src_endpoint.user_agent=jwt,status_detail=jwt"
	if got := strings.Join(paths, ","); got != want {
		t.Errorf("redaction paths\n got %s\nwant %s", got, want)
	}
	for i, out := range outputsOf(t, e) {
		if strings.Contains(out, "eyJ") || strings.Contains(out, "hunter2") {
			t.Errorf("output %d keeps a secret", i)
		}
	}
}

// N5: attributes that hold secrets although their names do not say so.
func TestN5MoreSecretAttributes(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	for _, attr := range []string{
		"trustAuthIncoming", "trustAuthOutgoing", "initialAuthIncoming", "initialAuthOutgoing",
		"currentValue", "priorValue", "userPKCS12", "temporaryAccessPass", "TRUSTAUTHINCOMING;binary",
	} {
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change(attr, OpReplace, "old-value-1", "new-value-2").Build(clock)
		if err != nil {
			t.Fatalf("%s: %v", attr, err)
		}
		c := e.Changes[len(e.Changes)-1]
		if !c.Redacted || c.Before != nil || c.After != nil {
			t.Errorf("%s is stored in the clear: %+v", attr, c)
		}
		if !CredentialLikeAttribute(attr) {
			t.Errorf("%s is not credential-like", attr)
		}
	}
	if CredentialLikeAttribute("msDS-ManagedPasswordInterval") {
		t.Error("the managed password interval is metadata")
	}
	if !CredentialLikeAttribute("msDS-ManagedPasswordPreviousId") {
		t.Error("the previous managed password id is secret")
	}
}

// N4: Validate is the defense behind Build: hand-built events that still
// hold a secret are rejected, and so are bad redaction records.
func TestN4ValidateChecksRedactions(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	good := buildSample(t, testDefaults(), clock, ActionUserUpdate)
	good.Message = "token [REDACTED:jwt] and [REDACTED:password-phrase]"
	good.Privacy.Redactions = []Redaction{{Path: "message", Kind: "jwt"}, {Path: "message", Kind: "password-phrase"}}
	if err := Validate(good); err != nil {
		t.Fatalf("a well-formed record: %v", err)
	}
	for _, bad := range []Redaction{
		{Path: "message", Kind: "unknown"}, {Path: "", Kind: "jwt"}, {Path: "Message", Kind: "jwt"},
		{Path: "changes[0].after.password", Kind: "jwt"}, {Path: strings.Repeat("a", 200), Kind: "jwt"}, {Path: "a b", Kind: "jwt"},
	} {
		e := good
		e.Privacy.Redactions = []Redaction{bad}
		if err := Validate(e); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	e := good
	e.Privacy.Redactions = make([]Redaction, maxRedactions+1)
	for i := range e.Privacy.Redactions {
		e.Privacy.Redactions[i] = Redaction{Path: "message", Kind: "jwt"}
	}
	if err := Validate(e); err == nil {
		t.Error("too many redactions accepted")
	}
	// The built event round-trips through a ledger: the redactions are hashed with the event.
	l, store, lclock := newTestLedger(t, 2)
	e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message("pw: Tr0ub4dor&3").Build(lclock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	fillLedger(t, l, lclock, 1)
	stored := mustEvents(t, store)
	if len(stored[0].Privacy.Redactions) != 1 {
		t.Fatalf("stored redactions: %+v", stored[0].Privacy.Redactions)
	}
	if res := mustVerify(t, stored, mustCheckpoints(t, store), strictOpts(t)); !res.OK {
		t.Fatalf("verify: %s", res.Failure)
	}
	stored[0].Privacy.Redactions = nil
	wantFailure(t, mustVerify(t, stored, mustCheckpoints(t, store), verifyOpts(t)), FailHash, 0, -1)
}

// Overflow: more redactions than the bound end in one overflow entry.
func TestN4RedactionListIsBounded(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	jwt := fakeJWT()
	for i := range 1100 {
		b.Change(fmt.Sprintf("a%d", i), OpAdd, nil, jwt)
	}
	// 1100 changes are over the count limit; the redaction list must still not be the reason.
	_, err := b.Build(clock)
	if err == nil {
		t.Skip("the change count limit no longer applies")
	}
	if strings.Contains(err.Error(), "redactions") {
		t.Fatalf("redactions made the event fail: %v", err)
	}
	// Past the bound the lists end with one overflow entry, and Validate accepts it.
	e := buildSample(t, testDefaults(), clock, ActionUserUpdate)
	e.Targets = nil
	for i := range maxTargets {
		e.Targets = append(e.Targets, Target{Type: TargetUser, Name: jwt, DN: jwt, UID: jwt + itoa(i)})
	}
	for i := range 200 {
		e.Changes = append(e.Changes, Change{Attribute: "a" + itoa(i), Operation: OpAdd, Before: jwt, After: jwt})
	}
	got, err := sanitizeEvent(e, DefaultRedactor())
	if err != nil {
		t.Fatal(err)
	}
	l := got.Privacy.Redactions
	if len(l) != maxRedactions || l[len(l)-1].Kind != kindOverflow || l[len(l)-1].Path != "$" {
		t.Fatalf("redactions: %d entries, last %+v", len(l), l[len(l)-1])
	}
	var p problems
	validateRedactions(&p, "privacy.redactions", l, redactionKinds)
	if len(p.list) != 0 {
		t.Fatalf("shape: %v", p.list)
	}
}

func TestManualClockTickers(t *testing.T) {
	t.Parallel()
	c := NewManualClock(testEpoch)
	ticks, stop := c.NewTicker(10 * time.Second)
	select {
	case <-ticks:
		t.Fatal("ticked before time moved")
	default:
	}
	c.Advance(9 * time.Second)
	select {
	case <-ticks:
		t.Fatal("ticked early")
	default:
	}
	c.Advance(2 * time.Second)
	select {
	case <-ticks:
	default:
		t.Fatal("no tick")
	}
	c.Set(testEpoch.Add(time.Hour)) // many periods at once: one tick, none missed forever
	select {
	case <-ticks:
	default:
		t.Fatal("no tick after Set")
	}
	stop()
	c.Advance(time.Hour)
	select {
	case <-ticks:
		t.Fatal("a stopped ticker ticked")
	default:
	}
	if _, stop := c.NewTicker(0); stop == nil {
		t.Fatal("no stop function")
	}
	// A clock without tickers gets a wall-clock one.
	f := ClockFunc(func() time.Time { return testEpoch })
	wall, stopWall := newTicker(f, time.Millisecond)
	defer stopWall()
	select {
	case <-wall:
	case <-time.After(5 * time.Second):
		t.Fatal("wall ticker did not tick")
	}
}

// The flight actions the flight audit adapter maps to: each is built and
// accepted with the statuses it is meant for, and refused with others.
func TestFlightActionsInCatalog(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	want := map[Action]struct {
		sev      int
		ok, deny []Status
	}{
		ActionFlightApprove:       {SeverityLow, []Status{StatusSuccess, StatusFailure}, nil},
		ActionFlightRelease:       {SeverityLow, []Status{StatusSuccess}, nil},
		ActionFlightResume:        {SeverityLow, []Status{StatusSuccess}, nil},
		ActionFlightDeny:          {SeverityMedium, []Status{StatusDenied}, []Status{StatusSuccess, StatusPending}},
		ActionFlightStep:          {SeverityLow, []Status{StatusPending, StatusSuccess, StatusFailure}, []Status{StatusDenied}},
		ActionFlightRollbackStart: {SeverityHigh, []Status{StatusPending}, []Status{StatusSuccess, StatusFailure}},
		ActionFlightRollbackCheck: {SeverityHigh, []Status{StatusSuccess, StatusFailure}, []Status{StatusPending}},
		ActionFlightGate:          {SeverityInformational, []Status{StatusSuccess, StatusFailure}, []Status{StatusPending}},
	}
	for a, w := range want {
		spec := mustSpec(t, a)
		if spec.Severity != w.sev || spec.ClassName != "API Activity" || len(spec.Compliance) == 0 {
			t.Errorf("%s: %+v", a, spec)
		}
		build := func(s Status) error {
			b := sampleBuilder(testDefaults(), spec)
			if s == StatusFailure || s == StatusDenied {
				b.Outcome(s, "E_FLIGHT", "the flight engine reported a problem")
			} else {
				b.Outcome(s, "", "")
			}
			if s == StatusDenied {
				b.Authz(Authorization{Decision: DecisionDeny, Reasons: []string{"policy"}, SoDChecked: true})
			}
			_, err := b.Build(clock)
			return err
		}
		for _, s := range w.ok {
			if err := build(s); err != nil {
				t.Errorf("%s with status %s: %v", a, s, err)
			}
		}
		for _, s := range w.deny {
			if err := build(s); err == nil {
				t.Errorf("%s accepted status %s", a, s)
			}
		}
	}
}

// Names in some scripts need the zero-width non-joiner and joiner, so
// validation accepts them; the SIEM encoders still neutralize them.
func TestJoinersAllowedInTextButNeutralizedInSIEMOutput(t *testing.T) {
	t.Parallel()
	zwnj := string(rune(0x200c))
	if hasInvisibleRune("Mehr" + zwnj + "dad") {
		t.Fatal("ZWNJ must be allowed in event text")
	}
	if !hasInvisibleRune("a" + string(rune(0x200b)) + "b") {
		t.Fatal("zero-width space must still be rejected")
	}
	if !isInvisibleRune(0x200c) || !isInvisibleRune(0x200d) {
		t.Fatal("the SIEM encoders must still treat joiners as invisible")
	}
}
