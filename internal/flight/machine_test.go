// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var allStages = []Stage{StageDraft, StageCanary, StageObserve, StagePromoted, StageRolledBack, StageFailed}

// readyFlight returns a flight in the given stage with every prerequisite for
// leaving it satisfied, so only the graph and flag rules decide.
func readyFlight(t *testing.T, stage Stage, oneStep bool) *Flight {
	t.Helper()
	spec := testSpec()
	if oneStep {
		spec.Plan, spec.Gates, spec.WatchWindow, spec.OneStep = spec.Plan[:1], nil, 0, true
	}
	f, err := New(spec, t0)
	if err != nil {
		t.Fatal(err)
	}
	f.ApprovedBy = "sam"
	f.Stage = stage
	switch stage {
	case StageCanary:
		f.Applied, f.Verified = []string{"c1", "c2"}, []string{"c1", "c2"}
	case StageObserve:
		f.Applied, f.Verified = []string{"c1", "c2", "p1", "p2"}, []string{"c1", "c2", "p1", "p2"}
		f.WatchStart = t0.Add(-time.Hour)
		for i := range f.Gates {
			f.Gates[i].Status = GateOK
		}
	case StageDraft, StagePromoted, StageRolledBack, StageFailed:
		// No execution progress to preset.
	}
	if oneStep {
		f.Applied, f.Verified, f.ReadBackOK = []string{"c1"}, []string{"c1"}, true
	}
	return f
}

func TestCheckTransitionEveryPair(t *testing.T) {
	t.Parallel()
	type key struct{ from, to Stage }
	staged := map[key]error{
		{StageDraft, StageCanary}:       nil,
		{StageDraft, StagePromoted}:     ErrOneStep,
		{StageDraft, StageFailed}:       nil,
		{StageDraft, StageRolledBack}:   ErrIllegalTransition,
		{StageCanary, StageObserve}:     nil,
		{StageCanary, StageRolledBack}:  nil,
		{StageObserve, StagePromoted}:   nil,
		{StageObserve, StageRolledBack}: nil,
	}
	oneStep := map[key]error{
		{StageDraft, StageCanary}:     ErrOneStep,
		{StageDraft, StagePromoted}:   nil,
		{StageDraft, StageFailed}:     ErrIllegalTransition, // a step was applied: roll back instead
		{StageDraft, StageRolledBack}: ErrRollbackPending,   // applied but not yet rolled back
	}
	for _, tc := range []struct {
		name string
		one  bool
		want map[key]error
	}{{"staged", false, staged}, {"one-step", true, oneStep}} {
		for _, from := range allStages {
			for _, to := range allStages {
				if tc.one && from != StageDraft {
					continue // a one-step flight only exists as a draft
				}
				name := tc.name + "/" + string(from) + "->" + string(to)
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					f := readyFlight(t, from, tc.one)
					if to == StageRolledBack && !tc.one {
						// Rollback needs every applied step undone first.
						f.Rollback = &RollbackState{Done: append([]string(nil), f.Applied...)}
					}
					err := CheckTransition(f, to, t0)
					want, legal := tc.want[key{from, to}]
					switch {
					case from.Terminal():
						if !errors.Is(err, ErrTerminal) {
							t.Fatalf("terminal %s->%s: got %v", from, to, err)
						}
					case !legal:
						if !errors.Is(err, ErrIllegalTransition) {
							t.Fatalf("expected illegal, got %v", err)
						}
					case want == nil && err != nil:
						t.Fatalf("expected legal, got %v", err)
					case want != nil && !errors.Is(err, want):
						t.Fatalf("got %v, want %v", err, want)
					}
					if err != nil {
						var te *TransitionError
						if !errors.As(err, &te) || te.From != from || te.To != to {
							t.Fatalf("not a typed TransitionError for the pair: %v", err)
						}
						if !strings.Contains(te.Error(), string(from)) {
							t.Fatal("error text lacks the stage")
						}
					}
				})
			}
		}
	}
}

func TestCanTransitionGraph(t *testing.T) {
	t.Parallel()
	n := 0
	for _, a := range allStages {
		for _, b := range allStages {
			if CanTransition(a, b) {
				n++
			}
		}
	}
	if n != 8 { // draft:4 canary:2 observe:2
		t.Fatalf("edge count %d", n)
	}
	if CanTransition(StagePromoted, StageDraft) || CanTransition(StageRolledBack, StageCanary) || CanTransition("bogus", StageDraft) {
		t.Fatal("graph allows an illegal edge")
	}
}

func TestPrerequisites(t *testing.T) {
	t.Parallel()
	mod := func(stage Stage, fn func(*Flight)) *Flight {
		f := readyFlight(t, stage, false)
		fn(f)
		return f
	}
	cases := []struct {
		name string
		f    *Flight
		to   Stage
		want error
	}{
		{"held blocks forward", mod(StageDraft, func(f *Flight) { f.Held, f.HeldBy = true, "x" }), StageCanary, ErrHeld},
		{"held blocks observe", mod(StageCanary, func(f *Flight) { f.Held = true }), StageObserve, ErrHeld},
		{"held blocks promote", mod(StageObserve, func(f *Flight) { f.Held = true }), StagePromoted, ErrHeld},
		{"held does not block rollback", mod(StageObserve, func(f *Flight) { f.Held = true; f.Rollback = &RollbackState{Done: []string{"p2", "p1", "c2", "c1"}} }), StageRolledBack, nil},
		{"held does not block failed", mod(StageDraft, func(f *Flight) { f.Held = true }), StageFailed, nil},
		{"approval missing", mod(StageDraft, func(f *Flight) { f.ApprovedBy = "" }), StageCanary, ErrApprovalRequired},
		{"self approval", mod(StageDraft, func(f *Flight) { f.ApprovedBy = f.CreatedBy }), StageCanary, ErrSelfApproval},
		{"no approval needed", mod(StageDraft, func(f *Flight) { f.RequiresApproval, f.ApprovedBy = false, "" }), StageCanary, nil},
		{"canary unverified", mod(StageCanary, func(f *Flight) { f.Verified = []string{"c1"} }), StageObserve, ErrIllegalTransition},
		{"window open", mod(StageObserve, func(f *Flight) { f.WatchStart = t0 }), StagePromoted, ErrNotEligible},
		{"gate warn", mod(StageObserve, func(f *Flight) { f.Gates[0].Status = GateWarn }), StagePromoted, ErrNotEligible},
		{"gate unknown", mod(StageObserve, func(f *Flight) { f.Gates[1].Status = GateUnknown }), StagePromoted, ErrNotEligible},
		{"promotion steps unverified", mod(StageObserve, func(f *Flight) { f.Verified = []string{"c1", "c2"} }), StagePromoted, ErrIllegalTransition},
		{"rollback pending blocks forward", mod(StageCanary, func(f *Flight) { f.Rollback = &RollbackState{} }), StageObserve, ErrRollbackPending},
		{"rollback needs all steps undone", mod(StageCanary, func(f *Flight) { f.Rollback = &RollbackState{Done: []string{"c2"}} }), StageRolledBack, ErrRollbackPending},
		{"rollback without rollback state", mod(StageCanary, func(*Flight) {}), StageRolledBack, ErrRollbackPending},
		{"rollback with nothing applied", mod(StageCanary, func(f *Flight) { f.Applied = nil }), StageRolledBack, nil},
		{"failed after apply", mod(StageDraft, func(f *Flight) { f.Applied = []string{"c1"} }), StageFailed, ErrIllegalTransition},
		{"invalid target", mod(StageDraft, func(*Flight) {}), Stage("bogus"), ErrIllegalTransition},
		{"one-step without readback", func() *Flight {
			f := readyFlight(t, StageDraft, true)
			f.ReadBackOK = false
			return f
		}(), StagePromoted, ErrOneStep},
		{"one-step unverified", func() *Flight {
			f := readyFlight(t, StageDraft, true)
			f.Verified = nil
			return f
		}(), StagePromoted, ErrOneStep},
		{"one-step rolled back", func() *Flight {
			f := readyFlight(t, StageDraft, true)
			f.Rollback = &RollbackState{Done: []string{"c1"}}
			return f
		}(), StageRolledBack, nil},
		{"one-step self approval", func() *Flight {
			f := readyFlight(t, StageDraft, true)
			f.RequiresApproval, f.ApprovedBy = true, f.CreatedBy
			return f
		}(), StagePromoted, ErrSelfApproval},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckTransition(tc.f, tc.to, t0)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func newEngine(t *testing.T, pol Policy, sink EventSink) (*Engine, *fakeClock) {
	t.Helper()
	clk := newClock()
	e, err := NewEngine(pol, clk, sink)
	if err != nil {
		t.Fatal(err)
	}
	return e, clk
}

func TestNewEngineRequiresCollaborators(t *testing.T) {
	t.Parallel()
	if _, err := NewEngine(nil, newClock(), NopSink{}); err == nil {
		t.Fatal("nil policy accepted")
	}
	if _, err := NewEngine(allowAll, nil, NopSink{}); err == nil {
		t.Fatal("nil clock accepted")
	}
	if _, err := NewEngine(allowAll, newClock(), nil); err == nil {
		t.Fatal("nil sink accepted")
	}
}

func TestEngineTransitionRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sink := &recSink{}
	e, clk := newEngine(t, allowAll, sink)
	if e.Clock() != Clock(clk) {
		t.Fatal("Clock accessor")
	}
	cases := []struct {
		name          string
		actor, reason string
		want          error
	}{
		{"no actor", "", "why", ErrActorRequired},
		{"no reason", "sam", "", ErrReasonRequired},
		{"reserved actor", RunnerActor, "why", ErrReservedActor},
		{"control char actor", "sam\n", "why", ErrActorRequired},
		{"control char reason", "sam", "why\x00", ErrReasonRequired},
		{"ok", "sam", "approved by CAB", nil},
	}
	for _, tc := range cases {
		f := readyFlight(t, StageDraft, false)
		before := f.Clone()
		err := e.Transition(ctx, f, StageCanary, tc.actor, tc.reason)
		if tc.want == nil {
			if err != nil || f.Stage != StageCanary || len(f.History) != 1 {
				t.Fatalf("%s: %v %v", tc.name, err, f.Stage)
			}
			h := f.History[0]
			if h.Actor != "sam" || h.Reason != tc.reason || h.From != StageDraft || h.To != StageCanary || !h.At.Equal(clk.Now()) {
				t.Fatalf("history %+v", h)
			}
			continue
		}
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: got %v", tc.name, err)
		}
		eq(t, f.Stage, before.Stage)
		eq(t, len(f.History), 0)
	}
	eq(t, sink.count(EventFlightTransition), 1)
}

func TestEnginePolicyDenial(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sink := &recSink{}
	deny := policyFunc(func(r AuthzRequest) error {
		if r.Actor == "mallory" {
			return errors.New("not in change-approvers")
		}
		return nil
	})
	e, _ := newEngine(t, deny, sink)
	f := readyFlight(t, StageDraft, false)
	err := e.Transition(ctx, f, StageCanary, "mallory", "let me")
	if !errors.Is(err, ErrNotAuthorized) || f.Stage != StageDraft {
		t.Fatalf("got %v", err)
	}
	if sink.count(EventFlightDenied) != 1 {
		t.Fatal("denial not reported")
	}
	if err := e.Authorize(ctx, f, StageCanary, "mallory", "x"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatal(err)
	}
	if err := e.Authorize(ctx, f, StageCanary, "", "x"); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
	if err := e.Hold(ctx, f, "mallory", "stop"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatal(err)
	}
	fresh, _ := New(testSpec(), t0)
	if err := e.Approve(ctx, fresh, "mallory", "ok"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatal(err)
	}
	// A sink failure while reporting a denial is returned alongside it.
	sink.fail = func(Event) error { return errors.New("down") }
	err = e.Transition(ctx, f, StageCanary, "mallory", "again")
	if !errors.Is(err, ErrNotAuthorized) || !errors.Is(err, ErrSink) {
		t.Fatalf("got %v", err)
	}
}

func TestApproveRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e, _ := newEngine(t, allowAll, &recSink{})
	f, err := New(testSpec(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Approve(ctx, f, "mchen", "my own work"); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval allowed: %v", err)
	}
	if err := e.Transition(ctx, f, StageCanary, "mchen", "go"); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("start without approval: %v", err)
	}
	if err := e.Approve(ctx, f, "sam", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if f.ApprovedBy != "sam" || f.History[0].Event != EventApprove {
		t.Fatalf("approval not recorded: %+v", f.History)
	}
	if err := e.Approve(ctx, f, "ravi", "again"); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("double approval: %v", err)
	}
	g, _ := New(func() Spec { s := testSpec(); s.RequiresApproval = false; return s }(), t0)
	if err := e.Approve(ctx, g, "sam", "x"); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("approval on a flight that needs none: %v", err)
	}
	if err := e.Transition(ctx, f, StageCanary, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := e.Approve(ctx, f, "ravi", "late"); !errors.Is(err, ErrWrongStage) {
		t.Fatalf("approval outside draft: %v", err)
	}
	if err := e.Approve(ctx, g, "", "x"); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
}

func TestHoldAndRelease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	sink := &recSink{}
	e, _ := newEngine(t, allowAll, sink)
	f := readyFlight(t, StageCanary, false)
	if err := e.Release(ctx, f, "sam", "x"); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("release of unheld: %v", err)
	}
	if err := e.Hold(ctx, f, "sam", "replication looks odd"); err != nil || !f.Held || f.HeldBy != "sam" {
		t.Fatalf("hold: %v %+v", err, f)
	}
	if err := e.Hold(ctx, f, "sam", "again"); !errors.Is(err, ErrHeld) {
		t.Fatalf("double hold: %v", err)
	}
	if err := e.Transition(ctx, f, StageObserve, "sam", "go"); !errors.Is(err, ErrHeld) {
		t.Fatalf("forward while held: %v", err)
	}
	if err := e.Release(ctx, f, "sam", "all clear"); err != nil || f.Held || f.HeldBy != "" {
		t.Fatalf("release: %v", err)
	}
	if err := e.Transition(ctx, f, StageObserve, "sam", "go"); err != nil {
		t.Fatal(err)
	}
	if f.WatchStart.IsZero() {
		t.Fatal("watch start not set on entering observe")
	}
	// Hold commits even when the sink is down (safety action); forward fails closed.
	sink.fail = func(Event) error { return errors.New("down") }
	if err := e.Hold(ctx, f, "sam", "stop"); !errors.Is(err, ErrSink) || !f.Held {
		t.Fatalf("hold with failed sink: %v held=%v", err, f.Held)
	}
	g := readyFlight(t, StageCanary, false)
	if err := e.Transition(ctx, g, StageObserve, "sam", "go"); !errors.Is(err, ErrSink) || g.Stage != StageCanary {
		t.Fatalf("forward move must fail closed: %v %s", err, g.Stage)
	}
	// Rolling back commits despite the sink failure.
	g.Rollback = &RollbackState{Done: []string{"c1", "c2"}}
	if err := e.transitionPreauthorized(ctx, g, StageRolledBack, "sam", "undo"); !errors.Is(err, ErrSink) || g.Stage != StageRolledBack {
		t.Fatalf("rollback must commit: %v %s", err, g.Stage)
	}
	if err := e.Hold(ctx, g, "sam", "x"); !errors.Is(err, ErrTerminal) {
		t.Fatalf("hold on terminal: %v", err)
	}
	if err := e.Hold(ctx, f, "", "x"); !errors.Is(err, ErrActorRequired) {
		t.Fatal(err)
	}
}

func TestPromotedNeverMutatedAndUndoIsNewFlight(t *testing.T) {
	t.Parallel()
	f := readyFlight(t, StagePromoted, false)
	f.History = []Transition{{Event: EventTransition, From: StageObserve, To: StagePromoted, At: t0, Actor: "sam", Reason: "ok"}}
	snapshot := f.Clone()
	u, err := NewUndo(f, "FLT-1843", "sam", t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, f.Stage, snapshot.Stage)
	eq(t, len(f.History), 1)
	eq(t, u.UndoOf, "FLT-1842")
	eq(t, u.Stage, StageDraft)
	eq(t, u.CorrelationID, "FD-24088")
	eq(t, u.IntentID, "INT-014")
	if !u.RequiresApproval {
		t.Fatal("an undo must be approved like any change")
	}
	ids := make([]string, 0, len(u.Plan))
	for _, s := range u.Plan {
		ids = append(ids, s.ID)
	}
	eq(t, strings.Join(ids, ","), "p2.undo,p1.undo,c2.undo,c1.undo")
	if u.Plan[0].Operation != "unexpire" || u.Plan[0].InverseOp != "expire" || u.Plan[0].Params["days"] != "0" {
		t.Fatalf("inverse not swapped: %+v", u.Plan[0])
	}
	if !u.Plan[0].Canary || u.Plan[1].Canary {
		t.Fatal("first inverse step should be the canary")
	}
	u.Plan[0].Params["days"] = "mutated"
	if f.Plan[3].InverseParams["days"] != "0" {
		t.Fatal("undo shares memory with the original")
	}
	for _, st := range []Stage{StageDraft, StageCanary, StageObserve, StageRolledBack, StageFailed} {
		g := readyFlight(t, st, false)
		if _, err := NewUndo(g, "FLT-9", "sam", t0); !errors.Is(err, ErrWrongStage) {
			t.Fatalf("undo of %s: %v", st, err)
		}
	}
	f.Plan[1].Irreversible, f.Plan[1].InverseOp = true, ""
	if _, err := NewUndo(f, "FLT-9", "sam", t0); !errors.Is(err, ErrIrreversible) || !strings.Contains(err.Error(), "c2") {
		t.Fatalf("irreversible: %v", err)
	}
	// One-step undo stays one-step; a bad id fails validation.
	g := readyFlight(t, StageDraft, true)
	g.Stage = StagePromoted
	v, err := NewUndo(g, "FLT-10", "sam", t0)
	if err != nil || !v.OneStep || v.Plan[0].Canary {
		t.Fatalf("one-step undo: %v", err)
	}
	if _, err := NewUndo(g, "bad id!", "sam", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 2000)
	warnNaN := nan()
	mut := func(fn func(*Spec)) Spec { s := testSpec(); fn(&s); return s }
	cases := []struct {
		name string
		spec Spec
	}{
		{"bad id", mut(func(s *Spec) { s.ID = "has space" })},
		{"empty id", mut(func(s *Spec) { s.ID = "" })},
		{"bad kind", mut(func(s *Spec) { s.Kind = "bogus" })},
		{"empty title", mut(func(s *Spec) { s.Title = "  " })},
		{"long title", mut(func(s *Spec) { s.Title = long })},
		{"bad utf8 title", mut(func(s *Spec) { s.Title = "\xff" })},
		{"control title", mut(func(s *Spec) { s.Title = "a\nb" })},
		{"no creator", mut(func(s *Spec) { s.CreatedBy = "" })},
		{"bad correlation", mut(func(s *Spec) { s.CorrelationID = "a b" })},
		{"version without intent", mut(func(s *Spec) { s.IntentID, s.IntentVersion = "", 3 })},
		{"negative version", mut(func(s *Spec) { s.IntentVersion = -1 })},
		{"no plan", mut(func(s *Spec) { s.Plan = nil })},
		{"duplicate step", mut(func(s *Spec) { s.Plan = append(s.Plan, s.Plan[0]) })},
		{"bad step id", mut(func(s *Spec) { s.Plan = append([]Step(nil), s.Plan...); s.Plan[0].ID = "!" })},
		{"step no target", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].Target = "" })},
		{"step no operation", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].Operation = "" })},
		{"step long description", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].Description = long })},
		{"step no inverse", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].InverseOp = "" })},
		{"step bad inverse op", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].InverseOp = "a\nb" })},
		{"step param name", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].Params = map[string]string{"": "v"} })},
		{"step param value", mut(func(s *Spec) { s.Plan = clonePlan(s.Plan); s.Plan[0].Params = map[string]string{"k": "a\x01"} })},
		{"step too many params", mut(func(s *Spec) {
			s.Plan = clonePlan(s.Plan)
			m := map[string]string{}
			for i := range 65 {
				m[strings.Repeat("k", i+1)] = "v"
			}
			s.Plan[0].InverseParams = m
		})},
		{"no gates", mut(func(s *Spec) { s.Gates = nil })},
		{"no window", mut(func(s *Spec) { s.WatchWindow = 0 })},
		{"no canary step", mut(func(s *Spec) {
			s.Plan = clonePlan(s.Plan)
			for i := range s.Plan {
				s.Plan[i].Canary = false
			}
		})},
		{"gate no name", mut(func(s *Spec) { s.Gates = []Gate{{Metric: "m", Comparator: LE}} })},
		{"gate no metric", mut(func(s *Spec) { s.Gates = []Gate{{Name: "n", Comparator: LE}} })},
		{"gate bad comparator", mut(func(s *Spec) { s.Gates = []Gate{{Name: "n", Metric: "m", Comparator: "~"}} })},
		{"gate nan limit", mut(func(s *Spec) { s.Gates = []Gate{{Name: "n", Metric: "m", Comparator: LE, Limit: nan()}} })},
		{"gate nan warn", mut(func(s *Spec) { s.Gates = []Gate{{Name: "n", Metric: "m", Comparator: LE, WarnLimit: &warnNaN}} })},
		{"gate negative age", mut(func(s *Spec) { s.Gates = []Gate{{Name: "n", Metric: "m", Comparator: LE, MaxAge: -1}} })},
		{"too many gates", mut(func(s *Spec) {
			s.Gates = nil
			for range 65 {
				s.Gates = append(s.Gates, Gate{Name: "n", Metric: "m", Comparator: LE})
			}
		})},
		{"too many steps", mut(func(s *Spec) {
			s.Plan = nil
			for i := range 1001 {
				st := testPlan()[0]
				st.ID = "s" + strings.Repeat("a", i%30) + string(rune('0'+i%10)) + strings.Repeat("b", i/30%20)
				s.Plan = append(s.Plan, st)
			}
		})},
		{"one-step with two steps", mut(func(s *Spec) { s.OneStep = true })},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(tc.spec, t0); err == nil {
				t.Fatal("accepted")
			} else if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrOneStep) {
				t.Fatalf("untyped error: %v", err)
			}
		})
	}
	good := testSpec()
	f, err := New(good, t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range f.Gates {
		if g.Status != GateUnknown {
			t.Fatal("new gates must start unknown")
		}
	}
	good.CorrelationID = ""
	f, _ = New(good, t0)
	eq(t, f.CorrelationID, f.ID)
	// New must not alias the caller's slices.
	good.Plan[0].Params["days"] = "99"
	if f.Plan[0].Params["days"] == "99" {
		t.Fatal("New shares plan memory")
	}
}

func clonePlan(p []Step) []Step {
	f := &Flight{Plan: p}
	return f.Clone().Plan
}

func nan() float64 { var z float64; return z / z }

func TestCloneIsDeep(t *testing.T) {
	t.Parallel()
	f := readyFlight(t, StageObserve, false)
	w := 1.0
	f.Gates[0].WarnLimit = &w
	f.Rollback = &RollbackState{Done: []string{"a"}}
	f.History = []Transition{{}}
	c := f.Clone()
	*c.Gates[0].WarnLimit = 9
	c.Rollback.Done[0] = "z"
	c.History[0].Actor = "z"
	c.Applied[0] = "z"
	c.Verified[0] = "z"
	c.Plan[0].Params["days"] = "z"
	if w != 1.0 || f.Rollback.Done[0] != "a" || f.History[0].Actor != "" || f.Applied[0] == "z" || f.Verified[0] == "z" || f.Plan[0].Params["days"] == "z" {
		t.Fatal("clone shares memory")
	}
}

func TestEligibleAndWindow(t *testing.T) {
	t.Parallel()
	f := readyFlight(t, StageObserve, false)
	f.WatchStart = t0
	f.WatchWindow = 15 * time.Minute
	if f.WatchComplete(t0.Add(15*time.Minute - time.Nanosecond)) {
		t.Fatal("window complete too early")
	}
	if !f.WatchComplete(t0.Add(15 * time.Minute)) {
		t.Fatal("window should complete exactly at its end")
	}
	if !f.Eligible(t0.Add(time.Hour)) {
		t.Fatal("should be eligible")
	}
	f.Gates = nil
	if f.AllGatesOK() || f.Eligible(t0.Add(time.Hour)) {
		t.Fatal("no gates is never a pass")
	}
	var z Flight
	if z.WatchComplete(t0) {
		t.Fatal("unstarted window")
	}
}

func TestKindStageValid(t *testing.T) {
	t.Parallel()
	for _, k := range []Kind{KindDirectory, KindPosture, KindCertificate, KindRelease} {
		if !k.Valid() {
			t.Fatal(k)
		}
	}
	if Kind("x").Valid() || Stage("x").Valid() || Comparator("x").Valid() || Comparator("x").holds(1, 1) {
		t.Fatal("bogus value accepted")
	}
	for _, s := range allStages {
		if !s.Valid() {
			t.Fatal(s)
		}
	}
}
