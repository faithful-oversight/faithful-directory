// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestPseudonymTokens(t *testing.T) {
	t.Parallel()
	p := testPseudonymizer(t)
	a, err := p.Token("Priya Shah")
	if err != nil {
		t.Fatal(err)
	}
	if !IsPseudonymToken(a) || !strings.HasPrefix(a, "fdpseud1:pk1:") {
		t.Fatalf("token shape: %s", a)
	}
	if strings.Contains(a, "Priya") {
		t.Error("token leaks the value")
	}
	b, _ := p.Token("Priya Shah")
	if a != b {
		t.Error("tokens must be deterministic")
	}
	c, _ := p.Token("priya shah")
	if a == c {
		t.Error("different values collided")
	}
	n, _ := p.Token(5)
	s, _ := p.Token("5")
	if n == s {
		t.Error("number and string collided")
	}
	other, _ := NewPseudonymizer("pk1", testKeyBytes(101))
	if o, _ := other.Token("Priya Shah"); o == a {
		t.Error("a different key gave the same token")
	}
	if _, err := p.Token(make(chan int)); err == nil {
		t.Error("unserializable value accepted")
	}
	if p.KeyID() != "pk1" {
		t.Error("KeyID")
	}
	for _, bad := range []string{"", "fdpseud1:pk1:abc", "fdpseud1::" + strings.Repeat("a", 64), "x:pk1:" + strings.Repeat("a", 64), "fdpseud1:pk1:" + strings.Repeat("A", 64)} {
		if IsPseudonymToken(bad) {
			t.Errorf("%q accepted as a token", bad)
		}
	}
}

func TestNewPseudonymizerErrors(t *testing.T) {
	t.Parallel()
	if _, err := NewPseudonymizer("bad id", testKeyBytes(1)); err == nil {
		t.Error("bad key id accepted")
	}
	if _, err := NewPseudonymizer("ok", []byte("short")); err == nil {
		t.Error("short key accepted")
	}
}

func TestValidatePersonalPaths(t *testing.T) {
	t.Parallel()
	good := [][]string{
		nil, {}, {"actor.name"}, {"targets.0.name", "targets.1.name"}, {"targets.*.name", "actor.upn"},
		{"message", "status_detail", "privacy.data_subjects.*", "src_endpoint.ip", "dst_endpoint.hostname", "changes.0.after", "authorization.justification"},
	}
	for _, g := range good {
		if err := ValidatePersonalPaths(g); err != nil {
			t.Errorf("%v rejected: %v", g, err)
		}
	}
	bad := [][]string{
		{""}, {"actor..name"}, {".actor"}, {"integrity.hash"}, {"schema"}, {"event_id"}, {"privacy.pseudonymized"},
		{"privacy"}, {"time"}, {"compliance.0"}, {"actor", "actor.name"}, {"actor.name", "actor.name"},
		{"targets.*.name", "targets.0.name"}, {"unknown.field"},
	}
	for _, b := range bad {
		if err := ValidatePersonalPaths(b); err == nil {
			t.Errorf("%v accepted", b)
		}
	}
}

func personalEvent(tb testing.TB) Event {
	tb.Helper()
	b := sampleBuilder(testDefaults(), mustSpec(tb, ActionGroupMemberAdd)).
		Target(Target{Type: TargetUser, UID: "u-77", Name: "Priya Shah", DN: "CN=Priya Shah,OU=Finance,DC=corp,DC=example"}).
		Message("Ada Admin added Priya Shah to Finance Budget.")
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		tb.Fatal(err)
	}
	return e
}

func TestPseudonymizeReplacesPersonalData(t *testing.T) {
	t.Parallel()
	e := personalEvent(t)
	p := testPseudonymizer(t)
	before, _ := json.Marshal(e)
	ps, err := Pseudonymize(e, p)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(e)
	if !bytes.Equal(before, after) {
		t.Fatal("Pseudonymize modified its input")
	}
	if !ps.Privacy.Pseudonymized {
		t.Error("pseudonymized flag not set")
	}
	raw, _ := json.Marshal(ps)
	for _, leak := range []string{"Ada Admin", "ada@corp.example", "Priya Shah", "192.0.2.10", "CN=Priya"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("pseudonymized copy still contains %q", leak)
		}
	}
	if !IsPseudonymToken(ps.Actor.Name) || !IsPseudonymToken(ps.Message) || !IsPseudonymToken(ps.SrcEndpoint.IP) {
		t.Errorf("fields not tokenized: %q %q %q", ps.Actor.Name, ps.Message, ps.SrcEndpoint.IP)
	}
	// Non-personal fields survive untouched.
	if ps.Action != e.Action || ps.EventID != e.EventID || ps.Actor.Type != e.Actor.Type || ps.Targets[0].Type != e.Targets[0].Type {
		t.Error("non-personal fields changed")
	}
	if !IsPseudonymToken(ps.Actor.UID) {
		t.Error("the actor uid is personal data and must be tokenized")
	}
	if !reflect.DeepEqual(ps.Privacy.PersonalData, e.Privacy.PersonalData) {
		t.Error("personal_data list must be preserved")
	}
	// Equal values give equal tokens across fields, so analysts can correlate.
	if ps.Actor.Name == ps.Targets[1].Name {
		t.Error("different people share a token")
	}
	// Idempotent.
	again, err := Pseudonymize(ps, p)
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := json.Marshal(ps)
	a2, _ := json.Marshal(again)
	if !bytes.Equal(a1, a2) {
		t.Error("Pseudonymize is not idempotent")
	}
	if _, err := Pseudonymize(e, nil); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("nil pseudonymizer: %v", err)
	}
	bad := e
	bad.Privacy.PersonalData = []string{"integrity.hash"}
	if _, err := Pseudonymize(bad, p); err == nil {
		t.Error("illegal path accepted")
	}
	bad.Privacy.PersonalData = []string{"changes.0.after"}
	bad.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: make(chan int)}}
	if _, err := Pseudonymize(bad, p); err == nil {
		t.Error("unserializable event accepted")
	}
}

func TestPseudonymizeWildcardPaths(t *testing.T) {
	t.Parallel()
	e := personalEvent(t)
	e.Privacy.PersonalData = []string{"targets.*.name"}
	p := testPseudonymizer(t)
	ps, err := Pseudonymize(e, p)
	if err != nil {
		t.Fatal(err)
	}
	for i, tg := range ps.Targets {
		if !IsPseudonymToken(tg.Name) {
			t.Errorf("target %d name not tokenized", i)
		}
		if tg.DN != e.Targets[i].DN {
			t.Errorf("target %d dn changed", i)
		}
	}
}

func TestReplaceAtEdgeCases(t *testing.T) {
	t.Parallel()
	p := testPseudonymizer(t)
	mk := func() any {
		return map[string]any{"a": []any{map[string]any{"n": "x"}, map[string]any{"n": "y"}}, "s": "str", "m": map[string]any{}}
	}
	cases := []struct {
		path     string
		resolved int
	}{
		{"a.0.n", 1}, {"a.1.n", 1}, {"a.*.n", 2}, {"a.7.n", 0}, {"a.01.n", 0}, {"a.-1.n", 0}, {"a.x.n", 0},
		{"missing.n", 0}, {"s.deeper", 0}, {"m.none", 0}, {"a.0.zzz", 0},
	}
	for _, c := range cases {
		var st pathStats
		root := mk()
		if _, err := replaceAt(root, strings.Split(c.path, "."), p, &st); err != nil {
			t.Errorf("%s: %v", c.path, err)
			continue
		}
		if st.resolved != c.resolved {
			t.Errorf("%s: resolved %d, want %d", c.path, st.resolved, c.resolved)
		}
	}
	var st pathStats
	if _, err := replaceAt(mk(), []string{"s"}, nil, &st); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("nil pseudonymizer on a map value: %v", err)
	}
	if _, err := replaceAt(mk(), []string{"a", "0", "n"}, nil, &st); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("nil pseudonymizer on an index: %v", err)
	}
	if _, err := replaceAt(mk(), []string{"a", "*", "n"}, nil, &st); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("nil pseudonymizer on a wildcard: %v", err)
	}
}

func TestPseudonymizeNoPersonalData(t *testing.T) {
	t.Parallel()
	e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserCreate)).NoAutoPersonalData().Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := Pseudonymize(e, testPseudonymizer(t))
	if err != nil {
		t.Fatal(err)
	}
	if ps.Privacy.Pseudonymized {
		t.Error("an event without personal data must not claim to be pseudonymized")
	}
	// Declared but absent paths resolve to nothing.
	e.Privacy.PersonalData = []string{"actor.domain"}
	ps, _ = Pseudonymize(e, testPseudonymizer(t))
	if ps.Privacy.Pseudonymized {
		t.Error("unresolved path set the flag")
	}
}

// TestPseudonymizedCopyVerifies is the central design property: the full
// event and its pseudonymized copy hash identically, so both verify.
func TestPseudonymizedCopyVerifies(t *testing.T) {
	t.Parallel()
	l, store, clock := newTestLedger(t, 4)
	fillLedger(t, l, clock, 9)
	events := mustEvents(t, store)
	cps := mustCheckpoints(t, store)
	p := testPseudonymizer(t)

	full, err := Verify(t.Context(), events, cps, verifyOpts(t))
	if err != nil || !full.OK {
		t.Fatalf("full form: %v %+v", err, full.Failure)
	}
	copies := make([]Event, len(events))
	for i, e := range events {
		c, err := Pseudonymize(e, p)
		if err != nil {
			t.Fatal(err)
		}
		if !c.Privacy.Pseudonymized {
			t.Fatalf("event %d: sample events carry personal data", i)
		}
		copies[i] = c
		h1, err := ComputeHash(e, p)
		if err != nil {
			t.Fatal(err)
		}
		h2, err := ComputeHash(c, nil) // no key needed for a pseudonymized copy
		if err != nil {
			t.Fatal(err)
		}
		if h1 != h2 || h1 != e.Integrity.Hash {
			t.Fatalf("event %d: hashes differ: full=%s copy=%s recorded=%s", i, h1, h2, e.Integrity.Hash)
		}
	}
	// The whole pseudonymized chain verifies with public keys only.
	noKey := VerifyOptions{PublicKeys: verifyOpts(t).PublicKeys, AllowUnanchored: 1 << 20}
	res, err := Verify(t.Context(), copies, cps, noKey)
	if err != nil || !res.OK {
		t.Fatalf("pseudonymized chain: %v %+v", err, res.Failure)
	}
	// A full-form event needs the key.
	res, _ = Verify(t.Context(), events, cps, noKey)
	if res.OK || res.Failure.Kind != FailPseudonymKeyRequired {
		t.Fatalf("full form without key: %+v", res.Failure)
	}
}

func TestHashDetectsPersonalDataTampering(t *testing.T) {
	t.Parallel()
	e := personalEvent(t)
	p := testPseudonymizer(t)
	h1, err := ComputeHash(e, p)
	if err != nil {
		t.Fatal(err)
	}
	e2 := e
	e2.Actor.Name = "Mallory"
	h2, _ := ComputeHash(e2, p)
	if h1 == h2 {
		t.Fatal("changing a personal field did not change the hash")
	}
	// Changing a non-personal field also changes it.
	e3 := e
	e3.Status = StatusPending
	if h3, _ := ComputeHash(e3, p); h3 == h1 {
		t.Fatal("changing status did not change the hash")
	}
	// The hash excludes integrity.hash only.
	e4 := e
	e4.Integrity.Hash = strings.Repeat("a", 64)
	if h4, _ := ComputeHash(e4, p); h4 != h1 {
		t.Fatal("integrity.hash must not influence the hash")
	}
	e5 := e
	e5.Integrity.Seq = 9
	if h5, _ := ComputeHash(e5, p); h5 == h1 {
		t.Fatal("integrity.seq must influence the hash")
	}
	// A full event cannot be hashed without a key.
	if _, err := ComputeHash(e, nil); !errors.Is(err, ErrPseudonymKeyRequired) {
		t.Errorf("got %v", err)
	}
	// An unserializable event cannot be hashed.
	e6 := e
	e6.Changes = []Change{{Attribute: "a", Operation: OpAdd, After: make(chan int)}}
	if _, err := ComputeHash(e6, p); err == nil {
		t.Error("unserializable event hashed")
	}
	// Illegal personal-data paths cannot be hashed.
	e7 := e
	e7.Privacy.PersonalData = []string{"integrity.seq"}
	if _, err := ComputeHash(e7, p); err == nil {
		t.Error("illegal path hashed")
	}
}

// FuzzValidatePersonalPaths checks the sorted overlap scan against a plain
// pairwise comparison, and that arbitrary input stays bounded and panic free.
func FuzzValidatePersonalPaths(f *testing.F) {
	f.Add("actor.name\nactor.upn")
	f.Add("targets.*.name\ntargets.1.name")
	f.Add("changes.0.after\nchanges.0.after.x\nmessage")
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		paths := strings.Split(in, "\n")
		err := ValidatePersonalPaths(paths)
		if len(paths) > maxPersonalPaths || err == nil && len(paths) == 0 {
			return
		}
		valid := true
		split := make([][]string, len(paths))
		for i, p := range paths {
			split[i] = strings.Split(p, ".")
			valid = valid && personalPathProblem(split[i]) == ""
		}
		if !valid {
			if err == nil {
				t.Fatalf("invalid paths accepted: %q", paths)
			}
			return
		}
		brute := false
		for i := range split {
			for j := i + 1; j < len(split); j++ {
				brute = brute || pathsOverlap(split[i], split[j])
			}
		}
		if brute != (err != nil) {
			t.Fatalf("pairwise says overlap=%v, scan error=%v for %q", brute, err, paths)
		}
	})
}
