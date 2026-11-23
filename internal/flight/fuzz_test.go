// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"context"
	"errors"
	"testing"
	"time"
)

// FuzzTransitions drives a flight with arbitrary operation sequences and
// checks that no sequence reaches an illegal state.
func FuzzTransitions(f *testing.F) {
	f.Add([]byte{0, 1, 0, 4, 0, 6, 0, 0})
	f.Add([]byte{1, 2, 0, 4, 0, 3, 0, 5, 6, 0})
	f.Add([]byte{2, 8, 0, 7, 0})
	f.Add([]byte{3, 1, 1, 0, 4, 2, 0, 7, 0, 0})
	f.Add([]byte{0, 9, 9, 9, 0, 0, 0})
	actors := []string{"alice", "bob", "carol", "", RunnerActor}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || len(data) > 200 {
			return
		}
		ctx := context.Background()
		clk := newClock()
		e, _ := NewEngine(allowAll, clk, NopSink{})
		spec := testSpec() // created by "mchen"
		spec.CreatedBy = "alice"
		spec.RequiresApproval = data[0]&1 == 1
		if data[0]&2 != 0 {
			spec.Plan, spec.Gates, spec.WatchWindow, spec.OneStep = clonePlan(spec.Plan)[:1], nil, 0, true
			spec.Plan[0].Canary = false
		}
		fl, err := New(spec, clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		data = data[1:]
		for len(data) >= 2 {
			op, arg := data[0]%10, int(data[1])
			data = data[2:]
			before := fl.Clone()
			actor, reason := actors[arg%len(actors)], "because"
			if arg%7 == 0 {
				reason = ""
			}
			var err error
			to := allStages[arg%len(allStages)]
			switch op {
			case 0, 9:
				err = e.Transition(ctx, fl, to, actor, reason)
			case 1:
				err = e.Approve(ctx, fl, actor, reason)
			case 2:
				err = e.Hold(ctx, fl, actor, reason)
			case 3:
				err = e.Release(ctx, fl, actor, reason)
			case 4:
				for _, s := range fl.CanaryPlan() {
					fl.Applied, fl.Verified = addOnce(fl.Applied, s.ID), addOnce(fl.Verified, s.ID)
				}
			case 5:
				for _, s := range fl.PromotePlan() {
					fl.Applied, fl.Verified = addOnce(fl.Applied, s.ID), addOnce(fl.Verified, s.ID)
				}
			case 6:
				for i := range fl.Gates {
					fl.Gates[i].Status = GateOK
				}
				clk.Advance(time.Hour)
			case 7:
				fl.Rollback = &RollbackState{Done: append([]string(nil), fl.Applied...)}
			case 8:
				fl.ReadBackOK = true
				for _, s := range fl.Plan {
					fl.Applied, fl.Verified = addOnce(fl.Applied, s.ID), addOnce(fl.Verified, s.ID)
				}
			}
			checkInvariants(t, before, fl, op, to, err)
		}
	})
}

func addOnce(list []string, id string) []string {
	if contains(list, id) {
		return list
	}
	return append(list, id)
}

func checkInvariants(t *testing.T, before, after *Flight, op byte, to Stage, err error) {
	t.Helper()
	if !after.Stage.Valid() {
		t.Fatalf("invalid stage %q", after.Stage)
	}
	if after.ApprovedBy != "" && after.ApprovedBy == after.CreatedBy {
		t.Fatal("self approval recorded")
	}
	if len(after.History) > len(before.History)+1 {
		t.Fatal("one operation wrote several history entries")
	}
	if before.Stage.Terminal() && after.Stage != before.Stage {
		t.Fatalf("terminal %s changed to %s", before.Stage, after.Stage)
	}
	if after.Stage != before.Stage {
		if op != 0 && op != 9 {
			t.Fatalf("op %d changed the stage", op)
		}
		if err != nil {
			t.Fatalf("stage changed despite error %v", err)
		}
		if !CanTransition(before.Stage, after.Stage) || after.Stage != to {
			t.Fatalf("illegal edge %s -> %s", before.Stage, after.Stage)
		}
		last := after.History[len(after.History)-1]
		if last.Actor == "" || last.Reason == "" || last.Actor == RunnerActor || last.From != before.Stage || last.To != after.Stage {
			t.Fatalf("bad history entry %+v", last)
		}
		if before.Held && after.Stage != StageRolledBack && after.Stage != StageFailed {
			t.Fatal("held flight moved forward")
		}
		switch after.Stage {
		case StagePromoted:
			okStaged := before.Stage == StageObserve && !before.OneStep
			okOne := before.Stage == StageDraft && before.OneStep && before.ReadBackOK
			if !okStaged && !okOne {
				t.Fatal("promoted without the required path")
			}
		case StageCanary, StageObserve:
			if before.OneStep {
				t.Fatal("one-step flight entered a staged stage")
			}
		case StageDraft, StageRolledBack, StageFailed:
			// Covered by the held-flight and approval checks around this switch.
		}
		if before.Stage == StageDraft && before.RequiresApproval && after.Stage != StageFailed && after.Stage != StageRolledBack {
			if before.ApprovedBy == "" || before.ApprovedBy == before.CreatedBy {
				t.Fatal("left draft without a valid approval")
			}
		}
	} else if (op == 0 || op == 9) && err == nil {
		t.Fatal("transition reported success without a stage change")
	}
	if err != nil && (op == 0 || op == 9) {
		var te *TransitionError
		if !errors.As(err, &te) {
			t.Fatalf("untyped transition error: %v", err)
		}
	}
	if err != nil && op <= 3 && len(after.History) != len(before.History) {
		t.Fatal("failed operation changed history")
	}
}

// FuzzEvaluate checks that gate evaluation never reports ok without a fresh,
// finite sample that meets the limit, and that breach outranks hold.
func FuzzEvaluate(f *testing.F) {
	f.Add(0.4, int64(-1), 2.0, uint8(1))
	f.Add(2.0, int64(0), 2.0, uint8(2))
	f.Add(1e308, int64(3600), -1e308, uint8(3))
	f.Fuzz(func(t *testing.T, value float64, ageSeconds int64, limit float64, cmp uint8) {
		comps := []Comparator{LT, LE, GT, GE, EQ, NE}
		c := comps[int(cmp)%len(comps)]
		now := t0
		at := now.Add(-time.Duration(ageSeconds%100000) * time.Second)
		g := Gate{Name: "g", Metric: "m", Comparator: c, Limit: limit}
		ev := Evaluate([]Gate{g}, []Sample{{Metric: "m", Value: value, At: at}}, now, EvalOptions{})
		st := ev.Gates[0].Status
		fresh := !at.After(now.Add(DefaultFutureTolerance)) && now.Sub(at) <= DefaultMaxSampleAge
		finite := value == value && value-value == 0
		switch st {
		case GateOK:
			if !fresh || !finite || !c.holds(value, limit) {
				t.Fatalf("ok without a fresh, finite, healthy sample: %v %v %v", value, ageSeconds, limit)
			}
			if ev.Decision != DecisionContinue {
				t.Fatal("ok gate did not continue")
			}
		case GateUnknown:
			if fresh && finite {
				t.Fatal("fresh finite sample treated as unknown")
			}
			if ev.Decision != DecisionHold {
				t.Fatal("unknown must hold")
			}
		case GateBreach:
			if c.holds(value, limit) || ev.Decision != DecisionRollback {
				t.Fatal("bad breach")
			}
		default:
			t.Fatalf("status %s", st)
		}
	})
}
