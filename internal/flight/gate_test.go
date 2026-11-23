// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	t.Parallel()
	now := t0.Add(time.Hour)
	warn := 1.5
	le := Gate{Name: "Lockout", Metric: "m", Comparator: LE, Limit: 2, WarnLimit: &warn}
	lt := Gate{Name: "Lag", Metric: "m", Comparator: LT, Limit: 60}
	ge := Gate{Name: "Probes", Metric: "m", Comparator: GE, Limit: 1}
	gt := Gate{Name: "Gt", Metric: "m", Comparator: GT, Limit: 1}
	eqg := Gate{Name: "Eq", Metric: "m", Comparator: EQ, Limit: 1}
	neg := Gate{Name: "Ne", Metric: "m", Comparator: NE, Limit: 1}
	fresh := func(v float64) []Sample { return []Sample{{Metric: "m", Value: v, At: now.Add(-time.Second)}} }
	cases := []struct {
		name    string
		gate    Gate
		samples []Sample
		status  GateStatus
		dec     Decision
	}{
		{"ok", le, fresh(0.4), GateOK, DecisionContinue},
		{"LE exactly at limit is ok", le, fresh(2), GateWarn, DecisionContinue}, // 2 fails the 1.5 warn threshold
		{"LE just over limit breaches", le, fresh(2.0001), GateBreach, DecisionRollback},
		{"LE at warn threshold is ok", le, fresh(1.5), GateOK, DecisionContinue},
		{"LE past warn threshold warns", le, fresh(1.6), GateWarn, DecisionContinue},
		{"LT exactly at limit breaches", lt, fresh(60), GateBreach, DecisionRollback},
		{"LT below limit ok", lt, fresh(59.9), GateOK, DecisionContinue},
		{"GE exactly at limit ok", ge, fresh(1), GateOK, DecisionContinue},
		{"GE below limit breaches", ge, fresh(0.99), GateBreach, DecisionRollback},
		{"GT exactly at limit breaches", gt, fresh(1), GateBreach, DecisionRollback},
		{"GT above ok", gt, fresh(1.1), GateOK, DecisionContinue},
		{"EQ match", eqg, fresh(1), GateOK, DecisionContinue},
		{"EQ mismatch breaches", eqg, fresh(2), GateBreach, DecisionRollback},
		{"NE differs ok", neg, fresh(2), GateOK, DecisionContinue},
		{"NE equal breaches", neg, fresh(1), GateBreach, DecisionRollback},
		{"no sample is unknown", le, nil, GateUnknown, DecisionHold},
		{"other metric only is unknown", le, []Sample{{Metric: "x", Value: 0, At: now}}, GateUnknown, DecisionHold},
		{"stale sample is unknown", le, []Sample{{Metric: "m", Value: 0.1, At: now.Add(-DefaultMaxSampleAge - time.Nanosecond)}}, GateUnknown, DecisionHold},
		{"sample exactly at max age is fresh", le, []Sample{{Metric: "m", Value: 0.1, At: now.Add(-DefaultMaxSampleAge)}}, GateOK, DecisionContinue},
		{"stale breach value is still unknown, not breach", le, []Sample{{Metric: "m", Value: 99, At: now.Add(-time.Hour)}}, GateUnknown, DecisionHold},
		{"future sample is untrusted", le, []Sample{{Metric: "m", Value: 0.1, At: now.Add(time.Hour)}}, GateUnknown, DecisionHold},
		{"small future skew tolerated", le, []Sample{{Metric: "m", Value: 0.1, At: now.Add(DefaultFutureTolerance)}}, GateOK, DecisionContinue},
		{"NaN is unknown", le, fresh(math.NaN()), GateUnknown, DecisionHold},
		{"Inf is unknown", le, fresh(math.Inf(1)), GateUnknown, DecisionHold},
		{"zero time is stale", le, []Sample{{Metric: "m", Value: 0.1}}, GateUnknown, DecisionHold},
		{"newest sample wins", le, []Sample{
			{Metric: "m", Value: 99, At: now.Add(-30 * time.Second)},
			{Metric: "m", Value: 0.1, At: now.Add(-time.Second)},
			{Metric: "m", Value: 50, At: now.Add(-20 * time.Second)},
		}, GateOK, DecisionContinue},
		{"later of equal timestamps wins", le, []Sample{
			{Metric: "m", Value: 99, At: now}, {Metric: "m", Value: 0.1, At: now},
		}, GateOK, DecisionContinue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ev := Evaluate([]Gate{tc.gate}, tc.samples, now, EvalOptions{})
			if ev.Gates[0].Status != tc.status || ev.Decision != tc.dec {
				t.Fatalf("status %s decision %s, want %s %s", ev.Gates[0].Status, ev.Decision, tc.status, tc.dec)
			}
			if tc.status != GateOK && len(ev.Reasons) != 1 {
				t.Fatalf("reasons %v", ev.Reasons)
			}
		})
	}
}

func TestEvaluateCombinations(t *testing.T) {
	t.Parallel()
	now := t0
	gates := testGates()
	ok := Sample{Metric: "lockout", Value: 0.4, At: now}
	lag := Sample{Metric: "repl_lag", Value: 11, At: now}
	cases := []struct {
		name    string
		gates   []Gate
		samples []Sample
		want    Decision
	}{
		{"all ok", gates, []Sample{ok, lag}, DecisionContinue},
		{"breach outranks unknown", gates, []Sample{{Metric: "lockout", Value: 5, At: now}}, DecisionRollback},
		{"unknown holds", gates, []Sample{ok}, DecisionHold},
		{"no gates holds", nil, []Sample{ok}, DecisionHold},
		{"warn continues", gates, []Sample{{Metric: "lockout", Value: 1.8, At: now}, lag}, DecisionContinue},
	}
	for _, tc := range cases {
		ev := Evaluate(tc.gates, tc.samples, now, EvalOptions{})
		if ev.Decision != tc.want {
			t.Fatalf("%s: got %s want %s", tc.name, ev.Decision, tc.want)
		}
	}
	// Input gates are not modified; per-gate and option staleness limits apply.
	if gates[0].Status != "" {
		t.Fatal("Evaluate mutated its input")
	}
	g := []Gate{{Name: "a", Metric: "m", Comparator: LE, Limit: 1, MaxAge: time.Second}}
	old := []Sample{{Metric: "m", Value: 0, At: now.Add(-2 * time.Second)}}
	if Evaluate(g, old, now, EvalOptions{MaxSampleAge: time.Hour}).Decision != DecisionHold {
		t.Fatal("per-gate MaxAge ignored")
	}
	g[0].MaxAge = 0
	if Evaluate(g, old, now, EvalOptions{MaxSampleAge: time.Hour}).Decision != DecisionContinue {
		t.Fatal("option MaxSampleAge ignored")
	}
	if Evaluate(g, old, now, EvalOptions{MaxSampleAge: time.Second}).Decision != DecisionHold {
		t.Fatal("tight MaxSampleAge ignored")
	}
	// An unknown gate keeps its last known reading for display.
	g[0].Current, g[0].LastSample = 0.7, now.Add(-time.Hour)
	ev := Evaluate(g, nil, now, EvalOptions{})
	if ev.Gates[0].Current != 0.7 || ev.Gates[0].Status != GateUnknown || !strings.Contains(ev.Reasons[0], "no fresh sample") {
		t.Fatalf("%+v", ev)
	}
}
