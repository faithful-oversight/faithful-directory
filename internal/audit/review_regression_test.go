// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
)

// Regression tests for the independent security review, round 1. Each test
// names the finding it closes. They are ports of the reviewer's attack tests:
// the attack is kept, and the assertion is that it now fails.

// rewriteWithoutKeys is the forger of finding 1: it needs no key because it
// declares no personal data and references no checkpoint, and it recomputes
// every hash.
func rewriteWithoutKeys(t *testing.T, evs []Event) []Event {
	t.Helper()
	prev := GenesisPrevHash
	out := make([]Event, len(evs))
	for i, e := range evs {
		e.Privacy.PersonalData, e.Privacy.Pseudonymized = []string{}, false
		e.Integrity.PrevHash, e.Integrity.CheckpointID, e.Integrity.Hash = prev, "", ""
		h, err := ComputeHash(e, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.Integrity.Hash, prev = h, h
		out[i] = e
	}
	return out
}

func strictOpts(tb testing.TB) VerifyOptions {
	tb.Helper()
	o := verifyOpts(tb)
	o.AllowUnanchored = 0
	return o
}

// Finding 1: a rewritten ledger with every checkpoint removed must not verify.
func TestReview1RewrittenChainWithoutCheckpointsFails(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 10)
	evs := mustEvents(t, store)
	evs[4].Message = "FORGED: nothing happened here."
	evs[4].Status = StatusFailure
	forged := rewriteWithoutKeys(t, evs)
	res, err := Verify(t.Context(), forged, nil, strictOpts(t))
	if err != nil {
		t.Fatal(err)
	}
	wantFailure(t, res, FailUnanchored, -1, -1)
	if !strings.Contains(res.Failure.Detail, "10 events") {
		t.Errorf("message should say how many events are unanchored: %s", res.Failure)
	}
	// With the tail allowed the forgery verifies: the outside anchor is the defense.
	allowed := strictOpts(t)
	allowed.AllowUnanchored = 10
	if res, _ = Verify(t.Context(), forged, nil, allowed); !res.OK {
		t.Fatalf("explicitly allowed tail should verify: %s", res.Failure)
	}
	// The head recorded off the host exposes the rewrite.
	last := evs[len(evs)-1]
	allowed.ExpectHead = &TrustedHead{Seq: last.Integrity.Seq, Hash: last.Integrity.Hash}
	res, _ = Verify(t.Context(), forged, nil, allowed)
	wantFailure(t, res, FailHeadMismatch, -1, -1)
}

// Finding 1: truncation to an earlier checkpoint.
func TestReview1TruncationToCheckpoint(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 10)
	evs := mustEvents(t, store)
	cps := mustCheckpoints(t, store)
	cut := cps[0].Seq
	truncated := evs[:cut]
	opts := strictOpts(t)
	if res, _ := Verify(t.Context(), truncated, cps[:1], opts); !res.OK {
		t.Fatalf("a truncated ledger ending at a checkpoint is self-consistent: %s", res.Failure)
	}
	head := evs[len(evs)-1]
	opts.ExpectHead = &TrustedHead{Seq: head.Integrity.Seq, Hash: head.Integrity.Hash}
	wantFailure(t, mustVerify(t, truncated, cps[:1], opts), FailHeadMissing, -1, -1)
	opts.ExpectHead = nil
	opts.MinCheckpointSeq = cps[len(cps)-1].Seq
	wantFailure(t, mustVerify(t, truncated, cps[:1], opts), FailCheckpointTooOld, -1, -1)
	opts.MinCheckpointSeq = cps[0].Seq
	if res := mustVerify(t, truncated, cps[:1], opts); !res.OK {
		t.Fatalf("min checkpoint satisfied: %s", res.Failure)
	}
	// An expected head from inside the verified range matches.
	mid := evs[cut-1]
	opts.ExpectHead = &TrustedHead{Seq: mid.Integrity.Seq, Hash: mid.Integrity.Hash}
	if res := mustVerify(t, truncated, cps[:1], opts); !res.OK {
		t.Fatalf("matching head: %s", res.Failure)
	}
}

func mustVerify(tb testing.TB, evs []Event, cps []Checkpoint, o VerifyOptions) VerifyResult {
	tb.Helper()
	res, err := Verify(tb.Context(), evs, cps, o)
	if err != nil {
		tb.Fatal(err)
	}
	return res
}

// Finding 1: Open applies the same rules, and the cadence is on by default.
func TestReview1OpenIsStrict(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 10)
	evs := mustEvents(t, store)
	cps := mustCheckpoints(t, store)
	open := func(cfg Config) error {
		cfg.Clock, cfg.Signer, cfg.Pseudonymizer = NewManualClock(testEpoch), testSigner(t, "k1"), testPseudonymizer(t)
		_, err := Open(t.Context(), cfg)
		return err
	}
	copyStore := func(evs []Event, cps []Checkpoint) *MemoryStore {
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
	if err := open(Config{Store: copyStore(evs, cps), CheckpointEvery: 3}); err != nil {
		t.Fatalf("honest ledger: %v", err)
	}
	// The rewritten, checkpoint-free ledger of finding 1 does not open: its tail is longer than allowed.
	forged := rewriteWithoutKeys(t, evs)
	err := open(Config{Store: copyStore(forged, nil), CheckpointEvery: 3, MaxUnanchored: 5})
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailUnanchored)) {
		t.Fatalf("rewritten ledger without checkpoints opened: %v", err)
	}
	// A shorter forged ledger fits the allowance; only the trusted head catches it.
	head := evs[len(evs)-1]
	err = open(Config{Store: copyStore(forged, nil), CheckpointEvery: 100, TrustedHead: &TrustedHead{Seq: head.Integrity.Seq, Hash: head.Integrity.Hash}})
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailHeadMismatch)) {
		t.Fatalf("trusted head did not expose the rewrite: %v", err)
	}
	// And the honest ledger opens with its own head.
	if err := open(Config{Store: copyStore(evs, cps), CheckpointEvery: 3, TrustedHead: &TrustedHead{Seq: head.Integrity.Seq, Hash: head.Integrity.Hash}}); err != nil {
		t.Fatalf("honest ledger with trusted head: %v", err)
	}
	// Truncation, with checkpoints kept to the cut, is exposed by the head.
	err = open(Config{Store: copyStore(evs[:cps[0].Seq], cps[:1]), CheckpointEvery: 3, TrustedHead: &TrustedHead{Seq: head.Integrity.Seq, Hash: head.Integrity.Hash}})
	if !errors.Is(err, ErrChainInvalid) || !strings.Contains(err.Error(), string(FailHeadMissing)) {
		t.Fatalf("truncated ledger opened: %v", err)
	}
}

func TestReview1DefaultCheckpointCadence(t *testing.T) {
	t.Parallel()
	if DefaultCheckpointEvery == 0 {
		t.Fatal("the default cadence must be non-zero")
	}
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), Config{Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), Entropy: &seqReader{n: 1 << 40}})
	if err != nil {
		t.Fatal(err)
	}
	fillLedger(t, l, clock, DefaultCheckpointEvery+1)
	cps := mustCheckpoints(t, store)
	if len(cps) != 1 || cps[0].Seq != DefaultCheckpointEvery {
		t.Fatalf("expected a checkpoint at seq %d by default, got %+v", DefaultCheckpointEvery, cps)
	}
}

// Finding 2a: a typed nil in a change value bricked the ledger.
func TestReview2TypedNilDoesNotBrickLedger(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ep, cp := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "c.jsonl")
	fs, err := OpenFileStore(ep, cp)
	if err != nil {
		t.Fatal(err)
	}
	clock := NewManualClock(testEpoch)
	cfg := Config{Store: fs, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t)}
	l, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var old *string
	var m map[string]any
	var sl []string
	for _, nilValue := range []any{old, m, sl, (*int)(nil), any(nil)} {
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("description", OpReplace, nilValue, "new").Build(clock)
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		if e.Changes[len(e.Changes)-1].Before != nil {
			t.Errorf("typed nil %T not normalized: %#v", nilValue, e.Changes[len(e.Changes)-1].Before)
		}
		if _, err := l.Append(t.Context(), e); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	fs2, err := OpenFileStore(ep, cp)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = fs2
	l2, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("the ledger must reopen: %v", err)
	}
	_ = l2.Close()
}

// Finding 2b: what is hashed is what is written, HTML characters cost one byte,
// and an over-large record is refused before anything is written.
func TestReview2WrittenBytesAreHashedBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ep, cp := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "c.jsonl")
	fs, err := OpenFileStore(ep, cp)
	if err != nil {
		t.Fatal(err)
	}
	clock := NewManualClock(testEpoch)
	cfg := Config{Store: fs, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t)}
	l, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// The reviewer's attack: 255 targets of 2000 "<" in six fields. Escaped to
	// six bytes each that was 18 MB; written as one byte it is about 3 MB.
	// Sixty targets show the same thing (no HTML escaping, hash of the written
	// bytes) at a quarter of the cost under -race.
	long := strings.Repeat("<", 2000)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionGroupMemberAdd)).NoAutoPersonalData().Message("a < b & c > d")
	for range 60 {
		b.Target(Target{Type: TargetUser, UID: long, SID: long, DN: long, Name: long, Domain: long, Tier: long})
	}
	e, err := b.Build(clock)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	sealed, err := l.Append(t.Context(), e)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	raw, err := os.ReadFile(ep)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= maxRecordBytes || bytes.Contains(raw, []byte("\\"+"u003c")) {
		t.Fatalf("record is %d bytes and contains an HTML escape: %v", len(raw), bytes.Contains(raw, []byte("\\"+"u003c")))
	}
	parsed, err := ParseEvent(bytes.TrimSuffix(raw, []byte("\n")))
	if err != nil {
		t.Fatalf("the written line must parse: %v", err)
	}
	if h, err := ComputeHash(parsed, testPseudonymizer(t)); err != nil || h != parsed.Integrity.Hash || h != sealed.Integrity.Hash {
		t.Fatalf("hash of the written bytes %s, recorded %s, returned %s, %v", h, parsed.Integrity.Hash, sealed.Integrity.Hash, err)
	}
	_ = l.Close()
	fs2, err := OpenFileStore(ep, cp)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = fs2
	l2, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = l2.Close()
}

func TestReview2OversizeRefusedBeforeWriting(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ep, cp := filepath.Join(dir, "e.jsonl"), filepath.Join(dir, "c.jsonl")
	fs, err := OpenFileStore(ep, cp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fs.Close() }()
	clock := NewManualClock(testEpoch)
	l, err := Open(t.Context(), Config{Store: fs, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t)})
	if err != nil {
		t.Fatal(err)
	}
	// Too large for the event limit: Validate refuses it.
	big := strings.Repeat("x", maxStringBytes)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionGroupMemberAdd)).NoAutoPersonalData()
	for range 256 {
		b.Target(Target{Type: TargetUser, UID: big, SID: big, DN: big, Name: big, Domain: big, Tier: big})
	}
	for i := range 200 {
		b.Change("attr"+itoa(i), OpAdd, nil, strings.Repeat("v", DefaultMaxValueBytes))
	}
	if _, err := b.Build(clock); err == nil {
		t.Fatal("an oversize event was accepted")
	}
	// An event that passes Validate but would still exceed the record limit
	// when written is refused by Append, and the ledger stays usable. Built
	// directly: Build already refuses it.
	ok := buildSample(t, testDefaults(), clock, ActionUserCreate)
	ok.Message = strings.Repeat("m", maxRecordBytes)
	if _, err := l.Append(t.Context(), ok); err == nil {
		t.Fatal("append accepted a message larger than the record limit")
	}
	if st, err := os.Stat(ep); err != nil || st.Size() != 0 {
		t.Fatalf("nothing may be written for a refused event: %v %v", st, err)
	}
	// The store itself refuses an oversize record without breaking.
	huge := buildSample(t, testDefaults(), clock, ActionUserCreate)
	huge.Message = strings.Repeat("m", maxRecordBytes)
	if err := fs.AppendEvent(t.Context(), huge); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("store accepted an oversize record: %v", err)
	}
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
		t.Fatalf("the ledger must keep working after a refusal: %v", err)
	}
}

// Finding 2: every list is bounded.
func TestReview2ListsAreBounded(t *testing.T) {
	t.Parallel()
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "v" + itoa(i)
		}
		return out
	}
	for name, mutate := range map[string]func(*Event){
		"roles":          func(e *Event) { e.Actor.Roles = many(maxListItems + 1) },
		"reasons":        func(e *Event) { e.Authorization.Reasons = many(maxListItems + 1) },
		"policy ids":     func(e *Event) { e.Authorization.PolicyIDs = many(maxListItems + 1) },
		"data subjects":  func(e *Event) { e.Privacy.DataSubjects = many(maxListItems + 1) },
		"personal data":  func(e *Event) { e.Privacy.PersonalData = many(maxPersonalPaths + 1) },
		"compliance":     func(e *Event) { e.Compliance = append(e.Compliance, many(maxComplianceIDs)...) },
		"approvals":      func(e *Event) { e.Authorization.Approvals = make([]Approval, maxApprovals+1) },
		"classification": func(e *Event) { e.Targets[0].Classification = make([]Classification, maxClassifyItems+1) },
		"amr": func(e *Event) {
			e.Actor.Auth = &ActorAuth{Method: "pw", AMR: many(maxClassifyItems + 1)}
		},
	} {
		e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionGroupMemberAdd)
		mutate(&e)
		if err := Validate(e); err == nil {
			t.Errorf("%s: an unbounded list was accepted", name)
		}
	}
}

// Finding 2c: values the caller keeps cannot change the event after Build.
func TestReview2BuildCopiesCallerValues(t *testing.T) {
	t.Parallel()
	shared := map[string]any{"k": "ORIGINAL-1"}
	list := []any{"a", "b"}
	roles := []string{"r1", "r2"}
	classes := []Classification{ClassPersonalData}
	clock := NewManualClock(testEpoch)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("description", OpReplace, shared, list)
	actor := Actor{Type: ActorUser, UID: "u-admin", Name: "Ada", Roles: roles, Auth: &ActorAuth{Method: "pw"}}
	b.Actor(actor).Target(Target{Type: TargetUser, UID: "t1", Classification: classes})
	e, err := b.Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ := json.Marshal(e)
	shared["k"], list[0], roles[0], classes[0] = "MUTATED-1", "MUTATED-2", "MUTATED-3", ClassSecret
	actor.Auth.Method = "none"
	again, _ := json.Marshal(e)
	if !bytes.Equal(snapshot, again) {
		t.Fatal("mutating the caller's values changed the built event")
	}
	if bytes.Contains(again, []byte("MUTATED")) || !bytes.Contains(again, []byte("ORIGINAL-1")) {
		t.Fatal("caller mutation leaked into the event")
	}
}

// Finding 4: secrets in change values, attribute-name variants and free text.
func TestReview4SecretsAreNotRecorded(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	secretTexts := []string{"Winter2026", "winter2026", "dXNlcjpX", "8846f7ea", "AQAAACQ", "AAAAAGIA", "B:828", "SuperSecret"}
	cases := []struct {
		name string
		mod  func(b *Builder)
	}{
		{"password weak value", func(b *Builder) { b.Change("password", OpReplace, nil, "winter2026") }},
		{"password strong value", func(b *Builder) { b.Change("password", OpReplace, nil, "Winter2026!") }},
		{"unicodePwd;binary array", func(b *Builder) { b.Change("unicodePwd;binary", OpReplace, nil, []any{"Winter2026!"}) }},
		{"unicodePwd OID", func(b *Builder) { b.Change("1.2.840.113556.1.4.90", OpReplace, nil, "Winter2026!") }},
		{"unicodePwd OID with option", func(b *Builder) { b.Change("1.2.840.113556.1.4.90;binary", OpReplace, nil, "Winter2026!") }},
		{"unknown OID", func(b *Builder) { b.Change("1.2.3.4.5.6", OpReplace, nil, "Winter2026!") }},
		{"unicodePwd padded", func(b *Builder) { b.Change(" UnicodePwd ", OpReplace, nil, "Winter2026!") }},
		{"dBCSPwd", func(b *Builder) { b.Change("dBCSPwd", OpReplace, nil, "Winter2026!") }},
		{"ntPwdHistory", func(b *Builder) { b.Change("ntPwdHistory", OpReplace, nil, "Winter2026!") }},
		{"msDS-ManagedPassword", func(b *Builder) { b.Change("msDS-ManagedPassword", OpReplace, nil, "AQAAACQCAAAQABIAFAIcAg") }},
		{"msDS-ManagedPasswordId", func(b *Builder) { b.Change("msDS-ManagedPasswordId", OpReplace, nil, "AQAAACQCAAAQABIAFAIcAg") }},
		{"supplementalCredentials", func(b *Builder) { b.Change("supplementalCredentials", OpReplace, nil, "AAAAAGIAAAAAAAAAAAAA") }},
		{"msDS-KeyCredentialLink", func(b *Builder) { b.Change("msDS-KeyCredentialLink", OpAdd, nil, "B:828:0002000020000108...:CN=x") }},
		{"msFVE-KeyPackage", func(b *Builder) { b.Change("msFVE-KeyPackage", OpAdd, nil, "Winter2026!") }},
		{"msLAPS wildcard", func(b *Builder) { b.Change("msLAPS-EncryptedDSRMPasswordHistory", OpAdd, nil, "Winter2026!") }},
		{"Okta credentials.password.value", func(b *Builder) { b.Change("credentials.password.value", OpReplace, nil, "winter2026") }},
		{"Entra passwordProfile object", func(b *Builder) {
			b.Change("passwordProfile", OpReplace, nil, map[string]any{"forceChangePasswordNextSignIn": true, "pwd": "Winter2026!"})
		}},
		{"recovery attribute", func(b *Builder) { b.Change("recovery_code", OpReplace, nil, "Winter2026!") }},
		{"nested object member", func(b *Builder) {
			b.Change("settings", OpReplace, nil, map[string]any{"db": map[string]any{"password": "winter2026"}})
		}},
		{"array of credentials", func(b *Builder) { b.Change("settings", OpReplace, nil, []any{map[string]any{"secret": "winter2026"}}) }},
		{"password in free text value", func(b *Builder) { b.Change("notes", OpReplace, nil, "password=winter2026") }},
		{"message", func(b *Builder) { b.Message("Reset password for jdoe to Winter2026! per ticket.") }},
		{"message weak", func(b *Builder) { b.Message("Reset password for jdoe to winter2026 per ticket.") }},
		{"status detail", func(b *Builder) { b.Outcome(StatusFailure, "E1", "bind failed for svc with password Winter2026!") }},
		{"justification", func(b *Builder) {
			b.Authz(Authorization{Decision: DecisionAllow, Reasons: []string{"x"}, Justification: "temp pw is Winter2026!", SoDChecked: true})
		}},
		{"user agent basic", func(b *Builder) {
			b.Source(Endpoint{IP: "192.0.2.1", UserAgent: "curl/8 Authorization: Basic dXNlcjpXaW50ZXIyMDI2IQ=="})
		}},
		{"actor name basic", func(b *Builder) {
			b.Actor(Actor{Type: ActorUser, UID: "u", Name: "Basic dXNlcjpXaW50ZXIyMDI2IQ==", Auth: &ActorAuth{Method: "pw"}})
		}},
		{"target name token", func(b *Builder) {
			b.Target(Target{Type: TargetUser, UID: "t9", Name: "svc " + fakeGitHubToken()})
		}},
		{"ntlm pair", func(b *Builder) {
			b.Change("description", OpReplace, nil, "aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c")
		}},
		{"ntlm pair in message", func(b *Builder) { b.Message("dump: aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c") }},
		{"named nt hash", func(b *Builder) { b.Message("NTLM hash 8846f7eaee8fb117ad06bdd830b7586c recovered") }},
		{"bearer in detail", func(b *Builder) { b.Outcome(StatusFailure, "E2", "sent Bearer abcdefghijklmnop1234567890") }},
		{"json password in message", func(b *Builder) { b.Message(`payload {"password":"Winter2026!"}`) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
			c.mod(b)
			e, err := b.Build(clock)
			if err != nil {
				for _, s := range secretTexts {
					if strings.Contains(err.Error(), s) {
						t.Fatalf("the error echoes a secret: %v", err)
					}
				}
				return // refused: fail closed
			}
			// Accepted only if the secret is not in any output.
			outs := outputsOf(t, e)
			for i, out := range outs {
				for _, s := range secretTexts {
					if strings.Contains(out, s) {
						t.Errorf("output %d contains %q", i, s)
					}
				}
			}
			if _, ok := redactedChangeFor(e); !ok && strings.Contains(c.name, "attr") {
				t.Error("expected a redacted change")
			}
		})
	}
}

func redactedChangeFor(e Event) (Change, bool) {
	for _, c := range e.Changes {
		if c.Redacted {
			return c, true
		}
	}
	return Change{}, false
}

// Finding 4: ordinary text and attributes are not blocked.
func TestReview4BenignTextIsAccepted(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	for _, msg := range []string{
		"Password reset for Ada Admin.", "Basic authentication failed for the API client.", "Password policy updated.",
		"Changed password for user ada.", "Reset password to default policy.", "The password was changed yesterday by the user.",
		"Token lifetime changed from 30 to 60 minutes.", "Added group Server-01_Prod to Tier 1 admins.",
	} {
		if _, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message(msg).Build(clock); err != nil {
			t.Errorf("%q was refused: %v", msg, err)
		}
	}
	for _, attr := range []string{"displayName", "pwdLastSet", "badPwdCount", "msDS-KeyVersionNumber", "department", "memberOf"} {
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change(attr, OpReplace, "old value", "new value").Build(clock)
		if err != nil {
			t.Errorf("attribute %s: %v", attr, err)
			continue
		}
		c := e.Changes[len(e.Changes)-1]
		if c.Redacted || c.After != "new value" {
			t.Errorf("attribute %s should keep its values: %+v", attr, c)
		}
	}
}

func TestNormalizeAttribute(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{
		{"unicodePwd", "unicodepwd"}, {"  unicodePwd;binary ", "unicodepwd"}, {"1.2.840.113556.1.4.90", "unicodepwd"},
		{"OID.2.5.4.35", "userpassword"}, {"member;range=0-1499", "member"}, {"", ""},
	} {
		in, want := c[0], c[1]
		if got := NormalizeAttribute(in); got != want {
			t.Errorf("NormalizeAttribute(%q) = %q, want %q", in, got, want)
		}
	}
	for _, name := range []string{"unicodePwd;binary", "1.2.840.113556.1.4.90", "9.9.9", "msDS-ManagedPassword", "apiKey", "recoveryCode", "sessionToken", "OTP", "userPIN"} {
		if !CredentialLikeAttribute(name) {
			t.Errorf("%q should be credential-like", name)
		}
	}
	for _, name := range []string{"displayName", "mail", "pwdLastSet", "sshPublicKey", "msDS-KeyVersionNumber", "keywords"} {
		if CredentialLikeAttribute(name) {
			t.Errorf("%q should not be credential-like", name)
		}
	}
}

// Finding 5: an approval by the actor is self-approval, whatever the flag says.
func TestReview5SelfApproval(t *testing.T) {
	t.Parallel()
	var spec ActionSpec
	for _, a := range DefaultCatalog().Actions() {
		if s := mustSpec(t, a); s.Rules.ApprovalsOnAllow {
			spec = s
			break
		}
	}
	if spec.Action == "" {
		t.Fatal("no action requires approvals")
	}
	clock := NewManualClock(testEpoch)
	build := func(approvals ...Approval) error {
		b := sampleBuilder(testDefaults(), spec)
		b.Authz(Authorization{Decision: DecisionAllow, Reasons: []string{"x"}, SoDChecked: true, SelfApproval: false, Approvals: approvals})
		_, err := b.Build(clock)
		return err
	}
	ok := Approval{ActorUID: "u-approver", At: testEpoch, Decision: ApprovalApprove}
	if err := build(ok); err != nil {
		t.Fatalf("a distinct approver must be accepted: %v", err)
	}
	self := Approval{ActorUID: "u-admin", At: testEpoch, Decision: ApprovalApprove}
	if err := build(self); err == nil || !strings.Contains(err.Error(), "self-approval") {
		t.Fatalf("approver equal to actor.uid accepted: %v", err)
	}
	if err := build(ok, self); err == nil {
		t.Fatal("a self-approval beside a real approval was accepted")
	}
	if err := build(ok, ok); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("duplicate approver accepted: %v", err)
	}
	// self_approval=true on an allowed decision stays invalid.
	bb := sampleBuilder(testDefaults(), spec)
	bb.Authz(Authorization{Decision: DecisionAllow, Reasons: []string{"x"}, SoDChecked: true, SelfApproval: true, Approvals: []Approval{ok}})
	if _, err := bb.Build(clock); err == nil {
		t.Fatal("self_approval=true accepted on an allowed decision")
	}
}

// Finding 7: OnCheckpoint runs after the lock is released.
func TestReview7OnCheckpointMayAppend(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	var l *Ledger
	var calls atomic.Int32
	var inner error
	cfg := Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t), CheckpointEvery: 2,
		Entropy: &seqReader{n: 1 << 40},
		OnCheckpoint: func(c Checkpoint) {
			if calls.Add(1) > 1 {
				return // the nested append may itself trigger a checkpoint
			}
			e := buildSample(t, testDefaults(), clock, ActionAuditCheckpoint)
			_, inner = l.Append(context.Background(), e)
			_ = c
		},
	}
	var err error
	if l, err = Open(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var err error
		for range 2 {
			clock.Advance(time.Second)
			_, err = l.Append(context.Background(), buildSample(t, testDefaults(), clock, ActionUserCreate))
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OnCheckpoint calling Append deadlocked the ledger")
	}
	if calls.Load() == 0 || inner != nil {
		t.Fatalf("callback ran %d times; nested append error: %v", calls.Load(), inner)
	}
	if h := l.Head(); h.Seq != 3 {
		t.Errorf("the checkpoint event must be in the ledger: head seq %d", h.Seq)
	}
	// The checkpoint callback also runs for an explicit Checkpoint call, outside the lock.
	calls.Store(1)
	var order []string
	l.cfg.OnCheckpoint = func(Checkpoint) {
		_ = l.Head() // would deadlock if the lock were held
		order = append(order, "called")
	}
	clock.Advance(time.Second)
	if _, err := l.Append(t.Context(), buildSample(t, testDefaults(), clock, ActionUserCreate)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 {
		t.Errorf("explicit Checkpoint delivered %d callbacks", len(order))
	}
}

// Finding 12: a hostile personal_data list costs bounded time and error size.
func TestReview12PersonalPathsAreBounded(t *testing.T) {
	t.Parallel()
	start := time.Now()
	many := make([]string, 20000)
	for i := range many {
		many[i] = "changes." + itoa(i) + ".after"
	}
	if err := ValidatePersonalPaths(many); err == nil {
		t.Fatal("20000 paths accepted")
	}
	same := make([]string, 4000)
	for i := range same {
		same[i] = "message"
	}
	err := ValidatePersonalPaths(same)
	if err == nil {
		t.Fatal("4000 identical paths accepted")
	}
	if n := countErrors(err); n > 1 {
		t.Errorf("%d errors for one problem", n)
	}
	// At the limit, one overlap is reported once.
	atLimit := make([]string, maxPersonalPaths)
	for i := range atLimit {
		atLimit[i] = "changes." + itoa(i) + ".after"
	}
	if err := ValidatePersonalPaths(atLimit); err != nil {
		t.Fatalf("a full list of distinct paths: %v", err)
	}
	atLimit[maxPersonalPaths-1] = "changes.0.after.x"
	if err := ValidatePersonalPaths(atLimit); err == nil || countErrors(err) != 1 {
		t.Fatalf("one overlap should give one error: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
}

func countErrors(err error) int {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return len(j.Unwrap())
	}
	return 1
}

func TestPersonalPathOverlap(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		paths   []string
		overlap bool
	}{
		{[]string{"actor.name", "actor.upn"}, false},
		{[]string{"targets.0.name", "targets.1.name"}, false},
		{[]string{"targets.*.name", "targets.1.name"}, true},
		{[]string{"targets.1.name", "targets.*.name"}, true},
		{[]string{"changes.0.after", "changes.0.after.x"}, true},
		{[]string{"changes.0.after.x", "changes.0.after"}, true},
		{[]string{"changes.0.after.x", "changes.1.after"}, false},
		{[]string{"changes.0.after", "changes.0.before", "changes.1.after", "changes.1.after.y", "actor.name"}, true},
		{[]string{"actor.name", "actor.name"}, true},
		{[]string{"actor.roles.*", "actor.roles.0"}, true},
		{[]string{"actor.roles.0", "actor.roles.1", "actor.roles.2"}, false},
	} {
		err := ValidatePersonalPaths(c.paths)
		if (err != nil) != c.overlap {
			t.Errorf("%v: overlap=%v, error %v", c.paths, c.overlap, err)
		}
	}
}

// Finding 13: personal data paths must point at strings, and the derived set
// covers identifiers and free text.
func TestReview13PersonalPathsPointAtStrings(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"actor", "src_endpoint", "src_endpoint.port", "authorization.break_glass", "targets", "targets.0", "authorization.approvals.0.at", "integrity.seq", "time", "changes", "changes.0"} {
		if err := ValidatePersonalPaths([]string{path}); err == nil {
			t.Errorf("%s: accepted, but it is not a string field", path)
		}
	}
	for _, path := range []string{"actor.uid", "src_endpoint.hostname", "targets.*.name", "changes.0.before", "changes.2.after.nested.deep", "status_detail", "authorization.justification", "privacy.data_subjects.*"} {
		if err := ValidatePersonalPaths([]string{path}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	clock := NewManualClock(testEpoch)
	e := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	e.Outcome(StatusFailure, "E_X", "directory refused the change")
	e.Authz(Authorization{Decision: DecisionDeny, Reasons: []string{"x"}, Justification: "Because of ticket 4711."})
	built, err := e.Actor(Actor{Type: ActorUser, UID: "u-admin", Name: "Ada", SID: "S-1-5-21-1-2-3-500", Domain: "CORP",
		OnBehalfOf: &Principal{UID: "u-caller", Name: "Cal"}, Auth: &ActorAuth{Method: "pw"}}).Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, p := range built.Privacy.PersonalData {
		have[p] = true
	}
	for _, want := range []string{
		"actor.uid", "actor.sid", "actor.name", "actor.domain", "actor.on_behalf_of.uid", "actor.on_behalf_of.name",
		"src_endpoint.ip", "src_endpoint.hostname", "src_endpoint.user_agent", "src_endpoint.device_id",
		"message", "status_detail", "authorization.justification",
	} {
		if !have[want] {
			t.Errorf("derived personal data lacks %s: %v", want, built.Privacy.PersonalData)
		}
	}
	// A system actor's identifier is not personal data.
	sys, err := sampleBuilder(testDefaults(), mustSpec(t, ActionServerStart)).Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range sys.Privacy.PersonalData {
		if p == "actor.uid" {
			t.Error("a system actor uid was declared personal")
		}
	}
}

// Finding 13: every action's derived paths pseudonymize and still verify.
func TestReview13PseudonymizeEveryAction(t *testing.T) {
	t.Parallel()
	p := testPseudonymizer(t)
	for _, a := range DefaultCatalog().Actions() {
		e := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
		ps, err := Pseudonymize(e, p)
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		full, err := ComputeHash(e, p)
		if err != nil {
			t.Fatalf("%s: %v", a, err)
		}
		pseudo, err := ComputeHash(ps, nil)
		if err != nil || pseudo != full {
			t.Fatalf("%s: pseudonymized copy hashes to %s, full to %s (%v)", a, pseudo, full, err)
		}
	}
}

// Finding 17: bidirectional controls, line separators and C1 controls are
// written as visible escapes by Build (round 3, R3-3) and refused by Validate
// when they reach it raw.
func TestReview17SpoofingCharactersEscaped(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	for _, r := range []rune{0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x2028, 0x2029, 0x200e, 0x200f, 0x061c, 0x0085, 0x0080, 0x009f} {
		msg := "User " + string(r) + "nimda added CEF:0|forged"
		e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message(msg).Build(clock)
		if err != nil {
			t.Errorf("U+%04X: Build refused the message: %v", r, err)
			continue
		}
		if strings.ContainsRune(e.Message, r) || !strings.Contains(e.Message, escapeFor(r)) {
			t.Errorf("U+%04X: message %q is not escaped", r, e.Message)
		}
		if !hasEscape(e, "message", escapeKindOf(r)) {
			t.Errorf("U+%04X: no privacy.escapes entry: %v", r, e.Privacy.Escapes)
		}
		raw := e
		raw.Message = msg
		raw.Privacy.Escapes = nil
		if Validate(raw) == nil {
			t.Errorf("U+%04X accepted raw in a hand-built message", r)
		}
		c, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("description", OpReplace, "a", "x"+string(r)).Build(clock)
		if err != nil {
			t.Errorf("U+%04X: Build refused a change value: %v", r, err)
			continue
		}
		if strings.ContainsRune(fmt.Sprint(c.Changes[0].After), r) {
			t.Errorf("U+%04X is still raw in a change value", r)
		}
	}
	// Ordinary non-ASCII text is fine.
	if _, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Message("Benutzer Jörg Müller 日本語 émoji 🙂 wurde angelegt").Build(clock); err != nil {
		t.Errorf("legitimate Unicode refused: %v", err)
	}
	// An event that bypassed validation is still neutralized by the encoders.
	e := buildSample(t, testDefaults(), clock, ActionUserUpdate)
	e.Message = "a" + string(rune(0x85)) + "b" + string(rune(0x2028)) + "c" + string(rune(0x2029)) + "d" + string(rune(0x202e)) + "e"
	cef, _ := EncodeCEF(e, ProfileFull)
	leef, _ := EncodeLEEF(e, ProfileFull)
	for _, out := range []string{cef, leef} {
		if strings.ContainsAny(out, "\u0085  ") {
			t.Errorf("encoder passed a line separator: %q", out)
		}
	}
}

// Finding 18: integrity.key_id must name a trusted key.
func TestReview18EventKeyIDIsChecked(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 3)
	fillLedger(t, l, clock, 6)
	evs := mustEvents(t, store)
	cps := mustCheckpoints(t, store)
	for i := range evs {
		evs[i].Integrity.KeyID = "attacker-key"
	}
	forged := rewriteWithoutKeys(t, evs)
	o := verifyOpts(t)
	wantFailure(t, mustVerify(t, forged, nil, o), FailUnknownEventKey, 0, -1)
	// Re-hashed events under a real checkpoint's chain are caught too.
	wantFailure(t, mustVerify(t, forged, cps, o), FailUnknownEventKey, 0, -1)
	// SingleKey (a bare PEM key) trusts any key id.
	o.SingleKey = o.PublicKeys["k1"]
	o.PublicKeys = nil
	if res := mustVerify(t, mustEvents(t, store), cps, o); !res.OK {
		t.Fatalf("single key: %s", res.Failure)
	}
}

// Correlation and traceparent follow internal/correlation.
func TestCorrelationSharedRules(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	for _, id := range []string{"FD-1", "FD-123456789012"} {
		if _, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Correlate(Correlation{CorrelationUID: id}).Build(clock); err != nil {
			t.Errorf("%s refused: %v", id, err)
		}
	}
	for _, id := range []string{"FD-", "FD-1234567890123", "FD-abcd", "fd-1", "FD-12 3", "X-1"} {
		if _, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Correlate(Correlation{CorrelationUID: id}).Build(clock); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
	long := "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-extra-data"
	e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Correlate(Correlation{CorrelationUID: "FD-77", Traceparent: long}).Build(clock)
	if err != nil {
		t.Fatalf("a future-version traceparent: %v", err)
	}
	want, ok := correlation.Canonical(long)
	if !ok || e.Correlation.Traceparent != want || len(want) != 55 {
		t.Errorf("stored %q, want the 55-character canonical form %q", e.Correlation.Traceparent, want)
	}
	// An event that carries the long form is refused by Validate (it was not normalized).
	e.Correlation.Traceparent = long
	if err := Validate(e); err == nil {
		t.Error("Validate accepted a non-canonical traceparent")
	}
	// Generated correlation ids are valid.
	g := buildSample(t, testDefaults(), clock, ActionUserCreate)
	if !correlation.ValidID(g.Correlation.CorrelationUID) {
		t.Errorf("generated id %q", g.Correlation.CorrelationUID)
	}
}

// Retention profiles (spec section 5).
func TestRetentionProfiles(t *testing.T) {
	t.Parallel()
	names := RetentionProfiles()
	if len(names) != 6 || names[0] != RetentionMax {
		t.Fatalf("profiles %v", names)
	}
	at := time.Date(2026, time.January, 31, 12, 0, 0, 0, time.UTC)
	e := buildSample(t, testDefaults(), NewManualClock(at), ActionUserCreate)
	for _, n := range names {
		s, err := LookupRetention(n)
		if err != nil || s.Profile != n || !n.Valid() {
			t.Fatalf("%s: %v", n, err)
		}
		if s.Online.Until(at).After(s.Nearline.Until(at)) || s.Nearline.Until(at).After(s.Archive.Until(at)) {
			t.Errorf("%s: tiers must not shrink: %+v", n, s)
		}
		d := s.Resolve(e)
		if d.Held || d.PrivacyRequest || !d.CanPurge(d.PurgeAfter) || d.CanPurge(d.PurgeAfter.Add(-time.Second)) {
			t.Errorf("%s: %+v", n, d)
		}
	}
	maxP, _ := LookupRetention("")
	if maxP.Profile != RetentionMax || maxP.Online != (Period{Days: 93}) || maxP.Nearline != (Period{Months: 13}) || maxP.Archive != (Period{Years: 7}) {
		t.Fatalf("the default is not the spec's max profile: %+v", maxP)
	}
	d := maxP.Resolve(e)
	if !d.OnlineUntil.Equal(at.AddDate(0, 0, 93)) || !d.NearlineUntil.Equal(at.AddDate(0, 13, 0)) || !d.PurgeAfter.Equal(at.AddDate(7, 0, 0)) {
		t.Errorf("max profile dates: %+v", d)
	}
	if _, err := LookupRetention("forever"); err == nil {
		t.Error("unknown profile accepted")
	}
	if _, err := ResolveRetention("forever", e); err == nil {
		t.Error("unknown profile resolved")
	}
	if RetentionProfile("x").Valid() {
		t.Error("Valid")
	}
	// Shorter profiles are shorter.
	pci, _ := LookupRetention(RetentionPCI)
	if !pci.Archive.Less(maxP.Archive, at) || maxP.Archive.Less(pci.Archive, at) || (Period{}).IsZero() != true {
		t.Error("Period ordering")
	}
	if g, _ := LookupRetention(RetentionGDPRMinimal); g.PseudonymizeAfter.IsZero() {
		t.Error("gdpr-minimal pseudonymizes early")
	}
}

func TestRetentionPrivacyRequestFloorAndHold(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)
	clock := NewManualClock(at)
	// Under every profile a privacy request event is kept at least 24 months.
	req := buildSample(t, testDefaults(), clock, ActionPrivacyRequestAccess)
	for _, n := range RetentionProfiles() {
		d, err := ResolveRetention(n, req)
		if err != nil {
			t.Fatal(err)
		}
		if !d.PrivacyRequest || d.PurgeAfter.Before(at.AddDate(0, 24, 0)) {
			t.Errorf("%s: purge after %v is under 24 months", n, d.PurgeAfter)
		}
		if d.CanPurge(at.AddDate(0, 23, 0)) {
			t.Errorf("%s: purgeable at 23 months", n)
		}
	}
	// A profile longer than 24 months keeps its own period.
	if d, _ := ResolveRetention(RetentionMax, req); !d.PurgeAfter.Equal(at.AddDate(7, 0, 0)) {
		t.Errorf("max profile shortened by the floor: %v", d.PurgeAfter)
	}
	// An ordinary event on a short profile is purgeable at 12 months.
	std := buildSample(t, testDefaults(), clock, ActionUserCreate)
	if d, _ := ResolveRetention(RetentionPCI, std); d.PrivacyRequest || !d.CanPurge(at.AddDate(1, 0, 1)) {
		t.Errorf("pci: %+v", d)
	}
	// Legal hold: never purged, under any profile, at any age.
	held := buildSample(t, testDefaults(), clock, ActionUserCreate)
	held.Privacy.LegalHold, held.Privacy.HoldID = true, "HOLD-1"
	for _, n := range RetentionProfiles() {
		d, _ := ResolveRetention(n, held)
		if !d.Held || !d.PurgeAfter.IsZero() || d.CanPurge(at.AddDate(100, 0, 0)) {
			t.Errorf("%s: a held event is purgeable: %+v", n, d)
		}
	}
	var zero RetentionDecision
	if zero.CanPurge(at) {
		t.Error("the zero decision must not allow a purge")
	}
}

// The minimal profile never emits personal plaintext (spec section 6).
func TestMinimalProfileDropsOrPseudonymizesPersonalData(t *testing.T) {
	t.Parallel()
	e := hostileEvent(t)
	e.SrcEndpoint.IP = "192.0.2.77"
	ps, err := Pseudonymize(e, testPseudonymizer(t))
	if err != nil {
		t.Fatal(err)
	}
	personal := []string{"192.0.2.77", "u-admin", "Ada Admin", "ada@corp.example"}
	enc := func(ev Event) []string {
		o, err := EncodeOCSF(ev, ProfileMinimal)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := EncodeCEF(ev, ProfileMinimal)
		l, _ := EncodeLEEF(ev, ProfileMinimal)
		return []string{string(o), c, l}
	}
	// The full event: personal fields are dropped.
	for i, out := range enc(e) {
		for _, p := range personal {
			if strings.Contains(out, p) {
				t.Errorf("output %d of the full event contains %q", i, p)
			}
		}
	}
	// The pseudonymized copy: tokens stay, so analysts can correlate.
	for i, out := range enc(ps) {
		for _, p := range personal {
			if strings.Contains(out, p) {
				t.Errorf("output %d of the pseudonymized copy contains %q", i, p)
			}
		}
		if !strings.Contains(out, "fdpseud1:") {
			t.Errorf("output %d lost the tokens: %s", i, out)
		}
	}
	// The full profile is unchanged by any of this.
	if o, _ := EncodeCEF(e, ProfileFull); !strings.Contains(o, "192.0.2.77") {
		t.Error("full profile must keep the address")
	}
	// An event with no declared personal data passes through.
	sys := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionServerStart)
	if out, _ := EncodeCEF(sys, ProfileMinimal); !strings.Contains(out, "suid=") {
		t.Errorf("a system actor uid is not personal: %s", out)
	}
}
