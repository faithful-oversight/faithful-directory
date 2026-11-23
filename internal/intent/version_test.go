// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

var now = time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)

func newDraft(t *testing.T) *Intent {
	t.Helper()
	in, err := NewIntent(*load(t, "INT-014"), "sam", now)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestNewIntent(t *testing.T) {
	t.Parallel()
	in := newDraft(t)
	if in.Version != 1 || in.Status != StatusDraft || in.Author != "sam" || !in.CreatedAt.Equal(now) || in.ApprovedBy != "" {
		t.Fatalf("%+v", in)
	}
	src := *load(t, "INT-014")
	src.Status, src.ApprovedBy = StatusActive, "mallory"
	got, err := NewIntent(src, "sam", now)
	if err != nil || got.Status != StatusDraft || got.ApprovedBy != "" {
		t.Fatalf("lifecycle must be reset: %+v %v", got, err)
	}
	if _, err := NewIntent(src, "", now); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
	if _, err := NewIntent(src, "a\nb", now); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
	src.ID = "nope"
	if _, err := NewIntent(src, "sam", now); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestNewVersion(t *testing.T) {
	t.Parallel()
	prev := load(t, "INT-014")
	prev.Status = StatusActive
	snapshot, _ := prev.Marshal()
	s := "Help desk may unlock and reset anyone who is not privileged, with caller verification."
	next, err := NewVersion(prev, Changes{Sentence: &s}, "ravi", now)
	if err != nil {
		t.Fatal(err)
	}
	if next.Version != 13 || next.Status != StatusDraft || next.Author != "ravi" || next.Sentence != s || !next.CreatedAt.Equal(now) {
		t.Fatalf("%+v", next)
	}
	if next.Owner != prev.Owner || len(next.Rules) != len(prev.Rules) {
		t.Fatal("unchanged fields not carried over")
	}
	if after, _ := prev.Marshal(); !bytes.Equal(after, snapshot) || prev.Status != StatusActive || prev.Version != 12 {
		t.Fatal("NewVersion modified its input")
	}
	// Mutating the new version must not touch the old one.
	next.Rules[0].Actions[0] = "changed"
	next.Effects[0] = "changed"
	if prev.Rules[0].Actions[0] == "changed" || prev.Effects[0] == "changed" {
		t.Fatal("versions share memory")
	}

	owner, effects := "Mara Chen", []string{"One effect."}
	rules := []Rule{{PrincipalRole: "helpdesk", Actions: []string{"unlock"}, ResourceType: "Person"}}
	full, err := NewVersion(prev, Changes{Owner: &owner, Effects: &effects, Rules: &rules}, "ravi", now)
	if err != nil || full.Owner != owner || len(full.Effects) != 1 || len(full.Rules) != 1 {
		t.Fatalf("%+v %v", full, err)
	}
	rules[0].Actions[0] = "mutated"
	if full.Rules[0].Actions[0] == "mutated" {
		t.Fatal("changes alias the caller's slices")
	}

	if _, err := NewVersion(prev, Changes{}, "ravi", now); !errors.Is(err, ErrNoChange) {
		t.Fatalf("empty changes: %v", err)
	}
	same := prev.Sentence
	if _, err := NewVersion(prev, Changes{Sentence: &same}, "ravi", now); !errors.Is(err, ErrNoChange) {
		t.Fatalf("identical content: %v", err)
	}
	if _, err := NewVersion(prev, Changes{Sentence: &s}, "", now); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
	bad := ""
	if _, err := NewVersion(prev, Changes{Sentence: &bad}, "ravi", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid change: %v", err)
	}
	none := []Rule{}
	if _, err := NewVersion(prev, Changes{Rules: &none}, "ravi", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no rules: %v", err)
	}
	// An explicit "permit" and the default are the same content.
	one := load(t, "INT-021")
	r := append([]Rule(nil), one.Rules...)
	r[0].Effect = EffectPermit
	if _, err := NewVersion(one, Changes{Rules: &r}, "ravi", now); !errors.Is(err, ErrNoChange) {
		t.Fatalf("explicit default: %v", err)
	}
	var nilEffects []string
	prev.Effects = nil
	if _, err := NewVersion(prev, Changes{Effects: &nilEffects}, "ravi", now); !errors.Is(err, ErrNoChange) {
		t.Fatalf("nil vs empty effects: %v", err)
	}
}

func TestApprove(t *testing.T) {
	t.Parallel()
	in := newDraft(t)
	if err := in.Approve("sam", now); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("author approved their own version: %v", err)
	}
	if in.Status != StatusDraft {
		t.Fatal("status changed on refusal")
	}
	for _, who := range []string{"", "a\nb"} {
		if err := in.Approve(who, now); !errors.Is(err, ErrActorRequired) {
			t.Fatal(err)
		}
	}
	later := now.Add(time.Hour)
	if err := in.Approve("mara", later); err != nil {
		t.Fatal(err)
	}
	if in.Status != StatusActive || in.ApprovedBy != "mara" || !in.ApprovedAt.Equal(later) {
		t.Fatalf("%+v", in)
	}
	if err := in.Approve("ravi", later); !errors.Is(err, ErrNotDraft) {
		t.Fatalf("double approval: %v", err)
	}
}

func TestHistoryLifecycle(t *testing.T) {
	t.Parallel()
	if _, err := NewHistory(nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	active := load(t, "INT-014")
	if _, err := NewHistory(active); !errors.Is(err, ErrInvalid) { // version 12, no author
		t.Fatal(err)
	}
	broken := newDraft(t)
	broken.Sentence = ""
	if _, err := NewHistory(broken); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}

	h, err := NewHistory(newDraft(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Active(); ok {
		t.Fatal("a draft is not active")
	}
	if _, err := h.Propose(Changes{}, "ravi", now); !errors.Is(err, ErrDraftPending) {
		t.Fatalf("propose over a pending draft: %v", err)
	}
	if _, err := h.Approve(0, "mara", now); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := h.Approve(2, "mara", now); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := h.Approve(1, "sam", now); !errors.Is(err, ErrSelfApproval) {
		t.Fatal(err)
	}
	v1, err := h.Approve(1, "mara", now)
	if err != nil || v1.Status != StatusActive {
		t.Fatalf("%+v %v", v1, err)
	}

	s := "Help desk may unlock anyone who is not privileged."
	v2, err := h.Propose(Changes{Sentence: &s}, "sam", now.Add(time.Hour))
	if err != nil || v2.Version != 2 {
		t.Fatalf("%+v %v", v2, err)
	}
	if cur, _ := h.Active(); cur.Version != 1 {
		t.Fatal("a draft must not replace the active version before approval")
	}
	if _, err := h.Approve(2, "sam", now); !errors.Is(err, ErrSelfApproval) {
		t.Fatal("author approved own draft")
	}
	if _, err := h.Approve(2, "ravi", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if cur, ok := h.Active(); !ok || cur.Version != 2 || cur.ApprovedBy != "ravi" {
		t.Fatalf("%+v", cur)
	}
	vs := h.Versions()
	if len(vs) != 2 || vs[0].Status != StatusSuperseded || vs[1].Status != StatusActive {
		t.Fatalf("statuses: %v %v", vs[0].Status, vs[1].Status)
	}
	if vs[0].Sentence == s || vs[1].Sentence != s {
		t.Fatal("version content changed")
	}
	if _, err := h.Approve(1, "ravi", now); !errors.Is(err, ErrNotDraft) {
		t.Fatalf("re-approving a superseded version: %v", err)
	}
	// Copies out: tampering with the returned values changes nothing inside.
	vs[0].Sentence, vs[1].Rules[0].Actions[0] = "tampered", "tampered"
	again := h.Versions()
	if again[0].Sentence == "tampered" || again[1].Rules[0].Actions[0] == "tampered" {
		t.Fatal("history returned shared memory")
	}
	if a, _ := h.Active(); a.Rules[0].Actions[0] == "tampered" {
		t.Fatal("Active returned shared memory")
	}
	// Failed proposals leave the history untouched.
	if _, err := h.Propose(Changes{}, "sam", now); !errors.Is(err, ErrNoChange) {
		t.Fatal(err)
	}
	eq := len(h.Versions())
	if eq != 2 {
		t.Fatalf("history grew on a failed proposal: %d", eq)
	}
}
