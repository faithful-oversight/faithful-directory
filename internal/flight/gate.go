// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flight

import (
	"fmt"
	"math"
	"time"
)

// Decision is the overall result of evaluating a flight's gates.
type Decision string

// Decisions.
const (
	// DecisionContinue means no gate breached and none is unknown.
	DecisionContinue Decision = "continue"
	// DecisionHold means at least one gate is unknown (stale or missing
	// data) and none breached. Unknown is never a pass.
	DecisionHold Decision = "hold"
	// DecisionRollback means at least one gate breached.
	DecisionRollback Decision = "rollback"
)

// Sample is one metric reading.
type Sample struct {
	Metric string
	Value  float64
	At     time.Time
}

// Default evaluation limits.
const (
	DefaultMaxSampleAge    = 2 * time.Minute
	DefaultFutureTolerance = 5 * time.Second
)

// EvalOptions tunes Evaluate. Zero values select the defaults.
type EvalOptions struct {
	// MaxSampleAge is how old a sample may be and still count as fresh. A
	// sample exactly MaxSampleAge old is fresh; older is stale.
	MaxSampleAge time.Duration
	// FutureTolerance is how far ahead of now a sample timestamp may be
	// (clock skew). A sample further in the future is not trusted.
	FutureTolerance time.Duration
}

func (o EvalOptions) withDefaults() EvalOptions {
	if o.MaxSampleAge <= 0 {
		o.MaxSampleAge = DefaultMaxSampleAge
	}
	if o.FutureTolerance <= 0 {
		o.FutureTolerance = DefaultFutureTolerance
	}
	return o
}

// Evaluation is the result of Evaluate.
type Evaluation struct {
	// Gates is a copy of the input gates with Current, LastSample and Status
	// updated.
	Gates    []Gate
	Decision Decision
	// Reasons names each gate that is not ok, for events and the UI.
	Reasons []string
}

// Evaluate computes every gate's status from the samples at now.
//
// Semantics, in order for each gate:
//   - The newest sample for the gate's metric that is finite and not from the
//     future (beyond FutureTolerance) is used; if none exists, or the newest
//     is older than the staleness limit, the gate is "unknown". Unknown keeps
//     the last known Current and LastSample for display but is never ok.
//   - A value meeting "value <comparator> limit" is healthy. The limit is
//     inclusive for LE, GE and EQ and exclusive for LT and GT: a value exactly
//     at the limit of an LE gate is ok, and of an LT gate is a breach.
//   - A healthy value that fails the optional WarnLimit (same comparator) is
//     "warn".
//
// The decision is Rollback if any gate breached (breach outranks unknown),
// otherwise Hold if any gate is unknown, otherwise Continue. A flight with no
// gates yields Hold: with nothing to observe, nothing is proven.
func Evaluate(gates []Gate, samples []Sample, now time.Time, opts EvalOptions) Evaluation {
	opts = opts.withDefaults()
	ev := Evaluation{Gates: append([]Gate(nil), gates...), Decision: DecisionContinue}
	breach, unknown := false, len(gates) == 0
	for i := range ev.Gates {
		g := &ev.Gates[i]
		maxAge := opts.MaxSampleAge
		if g.MaxAge > 0 {
			maxAge = g.MaxAge
		}
		s, ok := latest(samples, g.Metric, now, opts.FutureTolerance)
		if ok {
			g.Current, g.LastSample = s.Value, s.At
		}
		switch {
		case !ok || now.Sub(s.At) > maxAge:
			g.Status = GateUnknown
			unknown = true
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("%s: no fresh sample", g.Name))
		case !g.Comparator.holds(s.Value, g.Limit):
			g.Status = GateBreach
			breach = true
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("%s: %g breaches limit %s %g", g.Name, s.Value, g.Comparator, g.Limit))
		case g.WarnLimit != nil && !g.Comparator.holds(s.Value, *g.WarnLimit):
			g.Status = GateWarn
			ev.Reasons = append(ev.Reasons, fmt.Sprintf("%s: %g is past the warning threshold %g", g.Name, s.Value, *g.WarnLimit))
		default:
			g.Status = GateOK
		}
	}
	switch {
	case breach:
		ev.Decision = DecisionRollback
	case unknown:
		ev.Decision = DecisionHold
	}
	return ev
}

func latest(samples []Sample, metric string, now time.Time, tol time.Duration) (Sample, bool) {
	var best Sample
	found := false
	for _, s := range samples {
		if s.Metric != metric || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		if s.At.After(now.Add(tol)) {
			continue
		}
		if !found || !s.At.Before(best.At) {
			best, found = s, true
		}
	}
	return best, found
}
