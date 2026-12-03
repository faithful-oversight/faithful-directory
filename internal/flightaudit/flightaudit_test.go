// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package flightaudit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/audit"
	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

var at = time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)

type memAppender struct {
	events []audit.Event
	err    error
}

func (m *memAppender) Append(_ context.Context, e audit.Event) error {
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, e)
	return nil
}

func newSink(t *testing.T, mod func(*Config)) (*Sink, *memAppender) {
	t.Helper()
	app := &memAppender{}
	cfg := Config{
		Appender: app,
		Defaults: audit.Defaults{
			Observer: audit.Observer{Product: audit.ProductName, Version: "0.0.0-test", NodeID: "node-1", DeploymentID: "dep-1", Location: "site-a"},
			TimeSync: func() audit.TimeSync { return audit.TimeSync{Source: "ntp", Synced: true} },
		},
		Clock: audit.ClockFunc(func() time.Time { return at }),
	}
	if mod != nil {
		mod(&cfg)
	}
	s, err := NewSink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s, app
}

func sample(t flight.EventType) flight.Event {
	return flight.Event{
		Type: t, At: at, FlightID: "FLT-1842", CorrelationID: "FD-24088", IntentID: "INT-014", IntentVersion: 12,
		Kind: flight.KindDirectory, From: flight.StageObserve, To: flight.StageObserve, Actor: "mchen", Reason: "approved by CAB",
		StepID: "c1", Decision: flight.DecisionHold, Err: "ldap busy",
		Gates: []flight.Gate{{Name: "Lockout rate", Status: flight.GateOK}, {Name: "Replication lag", Status: flight.GateUnknown}},
	}
}

// Every flight event type must map to an event the audit package accepts. The
// list comes from flight.EventTypes, so a new type without a mapping fails here.
func TestEveryFlightEventTypeMapsToAValidAuditEvent(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	types := flight.EventTypes()
	if len(types) < 18 {
		t.Fatalf("only %d event types", len(types))
	}
	for _, typ := range types {
		t.Run(string(typ), func(t *testing.T) {
			t.Parallel()
			if _, ok := Mapping(typ); !ok {
				t.Fatalf("flight event type %q has no audit mapping", typ)
			}
			for _, variant := range []func(*flight.Event){
				func(*flight.Event) {},
				func(e *flight.Event) { e.Actor = "" },
				func(e *flight.Event) { e.Actor = flight.RunnerActor },
				func(e *flight.Event) { e.IntentID, e.IntentVersion = "", 0 },
				func(e *flight.Event) { e.CorrelationID = "FLT-1842" }, // not an audit correlation ID
				func(e *flight.Event) { e.Gates, e.StepID, e.Reason, e.Err = nil, "", "", "" },
				func(e *flight.Event) { e.At = time.Time{} },
				func(e *flight.Event) { e.Reason = "line one\nline two \u202e " + strings.Repeat("x", 1000) },
			} {
				ev := sample(typ)
				variant(&ev)
				ae, err := s.Map(ev)
				if err != nil {
					t.Fatalf("%+v: %v", ev, err)
				}
				if err := audit.Validate(ae); err != nil {
					t.Fatalf("invalid audit event: %v", err)
				}
				if ae.Correlation.FlightID != "FLT-1842" || ae.Correlation.FlightStage == "" {
					t.Fatalf("flight identity lost: %+v", ae.Correlation)
				}
				if ev.IntentID != "" && ae.Authorization.IntentID != "INT-014" {
					t.Fatal("intent lost")
				}
			}
		})
	}
}

func TestTransitionsMapToTheExactCatalogActions(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	for to, want := range map[flight.Stage]audit.Action{
		flight.StageCanary: audit.ActionFlightStage, flight.StageObserve: audit.ActionFlightStage, flight.StageFailed: audit.ActionFlightStage,
		flight.StagePromoted: audit.ActionFlightPromote, flight.StageRolledBack: audit.ActionFlightRollback,
	} {
		ev := sample(flight.EventFlightTransition)
		ev.From, ev.To = flight.StageDraft, to
		ae, err := s.Map(ev)
		if err != nil || ae.Action != want || ae.Correlation.FlightStage != string(to) {
			t.Fatalf("%s: %v %v %+v", to, err, ae.Action, ae.Correlation)
		}
	}
	for typ, want := range map[flight.EventType]audit.Action{
		flight.EventFlightCreated: audit.ActionFlightCreate, flight.EventFlightHeld: audit.ActionFlightHold,
		flight.EventFlightReleased: audit.ActionFlightRelease, flight.EventFlightApproved: audit.ActionFlightApprove,
		flight.EventFlightResumed: audit.ActionFlightResume, flight.EventFlightDenied: audit.ActionFlightDeny,
		flight.EventStepApplying: audit.ActionFlightStep, flight.EventStepApplied: audit.ActionFlightStep,
		flight.EventStepFailed: audit.ActionFlightStep, flight.EventStepVerified: audit.ActionFlightStep,
		flight.EventStepRolledBack: audit.ActionFlightStep, flight.EventStepIrreversible: audit.ActionFlightStep,
		flight.EventRollbackStarted: audit.ActionFlightRollbackStart, flight.EventRollbackVerified: audit.ActionFlightRollbackCheck,
		flight.EventRollbackUnverified: audit.ActionFlightRollbackCheck,
		flight.EventGatesEvaluated:     audit.ActionFlightGate, flight.EventMetricsFailed: audit.ActionFlightGate,
	} {
		if got, ok := Mapping(typ); !ok || got != want {
			t.Fatalf("%s -> %s", typ, got)
		}
	}
}

func TestDeniedStatusFailureAndSeverity(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	d, err := s.Map(sample(flight.EventFlightDenied))
	if err != nil || d.Status != audit.StatusDenied || d.Authorization.Decision != audit.DecisionDeny {
		t.Fatalf("%v %+v", err, d)
	}
	f, err := s.Map(sample(flight.EventRollbackUnverified))
	if err != nil || f.Status != audit.StatusFailure || f.SeverityID < audit.SeverityHigh {
		t.Fatalf("%v %+v", err, f)
	}
	p, err := s.Map(sample(flight.EventStepApplying))
	if err != nil || p.Status != audit.StatusPending {
		t.Fatalf("%v %+v", err, p)
	}
	for typ, want := range map[flight.EventType]audit.Status{
		flight.EventStepApplying: audit.StatusPending, flight.EventStepApplied: audit.StatusSuccess, flight.EventStepFailed: audit.StatusFailure,
		flight.EventStepVerified: audit.StatusSuccess, flight.EventStepRolledBack: audit.StatusSuccess, flight.EventStepIrreversible: audit.StatusSuccess,
		flight.EventRollbackStarted: audit.StatusPending, flight.EventRollbackVerified: audit.StatusSuccess,
		flight.EventRollbackUnverified: audit.StatusFailure, flight.EventGatesEvaluated: audit.StatusSuccess,
		flight.EventMetricsFailed: audit.StatusFailure, flight.EventFlightDenied: audit.StatusDenied,
	} {
		ae, err := s.Map(sample(typ))
		if err != nil || ae.Status != want {
			t.Fatalf("%s: %v %v", typ, err, ae.Status)
		}
	}
	// Denied with no error text still carries a reason.
	ev := sample(flight.EventFlightDenied)
	ev.Err = ""
	if d, err := s.Map(ev); err != nil || len(d.Authorization.Reasons) == 0 {
		t.Fatalf("%v", err)
	}
}

func TestActorsAndCorrelation(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	ae, _ := s.Map(sample(flight.EventFlightApproved))
	if ae.Actor.Type != audit.ActorService || ae.Actor.UID != "mchen" || ae.SrcEndpoint == nil {
		t.Fatalf("%+v", ae.Actor)
	}
	rn := sample(flight.EventGatesEvaluated)
	rn.Actor = "System:Flight-Runner"
	ae, _ = s.Map(rn)
	if ae.Actor.Type != audit.ActorSystem {
		t.Fatalf("%+v", ae.Actor)
	}
	// A resolver supplies real authentication detail.
	s2, _ := newSink(t, func(c *Config) {
		c.Actors = func(id string) (audit.Actor, *audit.Endpoint) {
			return audit.Actor{Type: audit.ActorUser, UID: id, Name: id, Auth: &audit.ActorAuth{Method: "oidc"}}, &audit.Endpoint{IP: "192.0.2.10"}
		}
	})
	if ae, err := s2.Map(sample(flight.EventFlightApproved)); err != nil || ae.Actor.Auth == nil || ae.SrcEndpoint.IP != "192.0.2.10" {
		t.Fatalf("%v %+v", err, ae)
	}
	// Derived correlation IDs are stable per flight and valid.
	ev := sample(flight.EventFlightHeld)
	ev.CorrelationID = "FLT-1842"
	a, _ := s.Map(ev)
	b, _ := s.Map(ev)
	if a.Correlation.CorrelationUID != b.Correlation.CorrelationUID || !strings.HasPrefix(a.Correlation.CorrelationUID, "FD-") {
		t.Fatalf("%s %s", a.Correlation.CorrelationUID, b.Correlation.CorrelationUID)
	}
	ev.FlightID = "FLT-9"
	c, _ := s.Map(ev)
	if c.Correlation.CorrelationUID == a.Correlation.CorrelationUID {
		t.Fatal("different flights share a derived correlation ID")
	}
}

func TestMessageIsSanitized(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	ev := sample(flight.EventFlightHeld)
	ev.Reason = "bad\x00 \u202e text\r\n" + strings.Repeat("y", 500)
	ae, err := s.Map(ev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(ae.Message, "\x00\r\n\u202e") || len(ae.Message) > 600 {
		t.Fatalf("message not sanitized: %q", ae.Message)
	}
	if clean("a�b") != "a b" {
		t.Fatal("replacement character kept")
	}
}

func TestSinkEmitFailsClosed(t *testing.T) {
	t.Parallel()
	s, app := newSink(t, nil)
	if err := s.Emit(context.Background(), sample(flight.EventFlightCreated)); err != nil || len(app.events) != 1 {
		t.Fatalf("%v", err)
	}
	app.err = errors.New("ledger unavailable")
	if err := s.Emit(context.Background(), sample(flight.EventFlightCreated)); err == nil || !errors.Is(err, app.err) {
		t.Fatalf("append failure must be returned: %v", err)
	}
	// An event that cannot be mapped is never appended.
	app.err = nil
	n := len(app.events)
	if err := s.Emit(context.Background(), flight.Event{Type: "flight.unknown", FlightID: "FLT-1"}); err == nil {
		t.Fatal("unknown event type accepted")
	}
	bad := sample(flight.EventFlightCreated)
	bad.FlightID = ""
	if err := s.Emit(context.Background(), bad); err == nil {
		t.Fatal("invalid audit event accepted")
	}
	if len(app.events) != n {
		t.Fatal("a failed mapping was appended")
	}
	if _, err := s.Map(flight.Event{Type: "flight.unknown"}); err == nil {
		t.Fatal("unknown type mapped")
	}
}

type fakeLedger struct{ got []audit.Event }

func (f *fakeLedger) Append(_ context.Context, e audit.Event) (audit.Event, error) {
	f.got = append(f.got, e)
	return e, nil
}

func TestFromLedger(t *testing.T) {
	t.Parallel()
	l := &fakeLedger{}
	s, _ := newSink(t, func(c *Config) { c.Appender = FromLedger(l) })
	if err := s.Emit(context.Background(), sample(flight.EventFlightHeld)); err != nil || len(l.got) != 1 {
		t.Fatalf("%v", err)
	}
}

func TestNewSinkValidation(t *testing.T) {
	t.Parallel()
	if _, err := NewSink(Config{}); err == nil {
		t.Fatal("no appender")
	}
	if _, err := NewSink(Config{Appender: &memAppender{}}); err == nil {
		t.Fatal("no observer")
	}
}

// The engine and the sink together: a real flight's events all land as valid
// audit events.
func TestEngineEventsEndToEnd(t *testing.T) {
	t.Parallel()
	s, app := newSink(t, nil)
	clk := fixedClock{at}
	eng, err := flight.NewEngine(allow{}, clk, s)
	if err != nil {
		t.Fatal(err)
	}
	f, err := flight.New(flight.Spec{
		ID: "FLT-77", Kind: flight.KindDirectory, Title: "t", IntentID: "INT-014", IntentVersion: 12, CorrelationID: "FD-77",
		Plan:        []flight.Step{{ID: "s1", Target: "CN=x", Operation: "op", InverseOp: "inv", Canary: true}},
		Gates:       []flight.Gate{{Name: "g", Metric: "m", Comparator: flight.LE, Limit: 1}},
		WatchWindow: time.Minute, CreatedBy: "mchen", RequiresApproval: true}, at)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := eng.Approve(ctx, f, "sam", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if err := eng.Transition(ctx, f, flight.StageCanary, "mchen", "go"); err != nil {
		t.Fatal(err)
	}
	if err := eng.Hold(ctx, f, "sam", "look"); err != nil {
		t.Fatal(err)
	}
	if len(app.events) != 3 || app.events[2].Action != audit.ActionFlightHold || app.events[1].Correlation.FlightStage != "canary" {
		t.Fatalf("%d events", len(app.events))
	}
	// A failing ledger blocks forward progress through the sink.
	app.err = errors.New("down")
	if err := eng.Release(ctx, f, "sam", "ok"); !errors.Is(err, flight.ErrSink) || !f.Held {
		t.Fatalf("a failed ledger must fail the release closed and leave the hold: %v held=%v", err, f.Held)
	}
	// Holding is a safety move: it commits even when the ledger is down.
	g := f.Clone()
	g.Held = false
	if err := eng.Hold(ctx, g, "sam", "again"); !errors.Is(err, flight.ErrSink) || !g.Held {
		t.Fatalf("hold must commit: %v", err)
	}
}

type allow struct{}

func (allow) Authorize(context.Context, flight.AuthzRequest) error { return nil }

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time                        { return c.t }
func (c fixedClock) NewTicker(time.Duration) flight.Ticker { return nil }

// R3-12: system and human actors have distinct UID namespaces.
func TestSystemAndHumanActorsNeverShareAUID(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	rn := sample(flight.EventGatesEvaluated)
	rn.Actor = flight.RunnerActor
	sys, err := s.Map(rn)
	if err != nil || sys.Actor.Type != audit.ActorSystem || sys.Actor.UID != "system:flight-runner" {
		t.Fatalf("%v %+v", err, sys.Actor)
	}
	rn.Actor = ""
	if e, err := s.Map(rn); err != nil || e.Actor.UID != sys.Actor.UID {
		t.Fatalf("%v %+v", err, e.Actor)
	}
	hu := sample(flight.EventFlightApproved)
	hu.Actor = "flight-runner"
	human, err := s.Map(hu)
	if err != nil {
		t.Fatal(err)
	}
	if human.Actor.UID == sys.Actor.UID || human.Actor.Type == audit.ActorSystem || human.Actor.UID != "flight-runner" {
		t.Fatalf("human %+v collides with system %+v", human.Actor, sys.Actor)
	}
	// Other reserved names are not mapped at all.
	hu.Actor = "system:other"
	if _, err := s.Map(hu); err == nil {
		t.Fatal("reserved non-runner actor mapped")
	}
	// A resolver cannot smuggle a human into the system namespace.
	for _, bad := range []audit.Actor{
		{Type: audit.ActorUser, UID: "system:flight-runner", Name: "x"},
		{Type: audit.ActorSystem, UID: "flight-runner", Name: "x"},
	} {
		s2, _ := newSink(t, func(c *Config) {
			c.Actors = func(string) (audit.Actor, *audit.Endpoint) { return bad, nil }
		})
		hu.Actor = "mchen"
		if _, err := s2.Map(hu); err == nil {
			t.Fatalf("resolver result %+v accepted", bad)
		}
	}
}

// R3-13: a malformed intent ID is omitted and noted, never fatal.
func TestMalformedIntentIDIsOmittedNotFatal(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	for _, id := range []string{"bogus", "INT-1", "INT-014\nforged", "INT-0000000"} {
		ev := sample(flight.EventFlightApproved)
		ev.IntentID = id
		ae, err := s.Map(ev)
		if err != nil {
			t.Fatalf("%q: %v", id, err)
		}
		if ae.Authorization.IntentID != "" || ae.Authorization.IntentVersion != "" {
			t.Fatalf("%q: intent fields kept: %+v", id, ae.Authorization)
		}
		if !strings.Contains(ae.Message, "malformed intent ID") || strings.Contains(ae.Message, "forged") {
			t.Fatalf("%q: message %q", id, ae.Message)
		}
	}
	ev := sample(flight.EventFlightApproved)
	ev.IntentID = ""
	if ae, err := s.Map(ev); err != nil || strings.Contains(ae.Message, "malformed") || ae.Authorization.IntentID != "" {
		t.Fatalf("%v %q", err, ae.Message)
	}
	ae, _ := s.Map(sample(flight.EventFlightApproved))
	if ae.Authorization.IntentID != "INT-014" || ae.Authorization.IntentVersion != "12" {
		t.Fatalf("%+v", ae.Authorization)
	}
}

// The three transition events of one attempt share the action and target
// stage of the move and its attempt ID (as the audit request ID), and differ
// in status: the attempt, published before the commit, is Pending and never
// reads as a success; the completion, published after the commit, is
// Success; the abort is Failure. (FD-PR1-R5-02)
func TestTransitionAttemptCompletionAndAbort(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	const id = "0123456789abcdef0123456789abcdef"
	for to, want := range map[flight.Stage]audit.Action{
		flight.StagePromoted:   audit.ActionFlightPromote,
		flight.StageRolledBack: audit.ActionFlightRollback,
		flight.StageObserve:    audit.ActionFlightStage,
	} {
		ev := sample(flight.EventFlightTransition)
		ev.From, ev.To, ev.AttemptID, ev.Err = flight.StageObserve, to, id, ""
		statuses := map[flight.EventType]audit.Status{
			flight.EventFlightTransition:          audit.StatusPending,
			flight.EventFlightTransitionCompleted: audit.StatusSuccess,
			flight.EventFlightTransitionAborted:   audit.StatusFailure,
		}
		for typ, status := range statuses {
			e := ev
			e.Type = typ
			if typ == flight.EventFlightTransitionAborted {
				e.Err = "not committed: lease lost"
			}
			ae, err := s.Map(e)
			if err != nil {
				t.Fatalf("%s %s: %v", to, typ, err)
			}
			if err := audit.Validate(ae); err != nil {
				t.Fatalf("%s %s: %v", to, typ, err)
			}
			if ae.Action != want || ae.Status != status || ae.Correlation.RequestID != id || ae.Correlation.FlightStage != string(to) ||
				!strings.Contains(ae.Message, "attempt "+id) || !strings.Contains(ae.Message, "(observe to "+string(to)+")") {
				t.Fatalf("%s %s: %+v", to, typ, ae)
			}
		}
		e := ev
		e.Type = flight.EventFlightTransitionAborted
		e.Err = "not committed: lease lost"
		a, _ := s.Map(e)
		if !strings.Contains(a.Message, "aborted") || !strings.Contains(a.StatusDetail, "not committed") {
			t.Fatalf("%s: abort %+v", to, a)
		}
		p, _ := s.Map(ev)
		if !strings.Contains(p.Message, "not committed yet") {
			t.Fatalf("%s: attempt message %q", to, p.Message)
		}
	}
	// Only a well-formed attempt ID on a transition event becomes the request ID.
	for _, bad := range []string{"", "short", "0123456789ABCDEF0123456789ABCDEF", "0123456789abcdef0123456789abcdeg"} {
		ev := sample(flight.EventFlightTransitionCompleted)
		ev.AttemptID = bad
		if ae, err := s.Map(ev); err != nil || ae.Correlation.RequestID != "" {
			t.Fatalf("%q: %v %q", bad, err, ae.Correlation.RequestID)
		}
	}
	for _, typ := range []flight.EventType{flight.EventGatesEvaluated, flight.EventFlightResumed, flight.EventFlightDenied, flight.EventStepApplying} {
		ev := sample(typ)
		ev.AttemptID = id
		if ae, err := s.Map(ev); err != nil || ae.Correlation.RequestID != "" || strings.Contains(ae.Message, "attempt") {
			t.Fatalf("%s, which claims no write, took an attempt ID: %v %+v", typ, err, ae.Correlation)
		}
	}
}

// Approvals, holds and releases follow the same rule as transitions: the
// event published before the write is a Pending attempt of the record's own
// action, the completion is Success and the abort Failure, all with the
// attempt ID. ClaimingEvents is the list, so a new kind of record cannot be
// added without a mapping here.
func TestEveryClaimingRecordHasAttemptCompletionAndAbort(t *testing.T) {
	t.Parallel()
	s, _ := newSink(t, nil)
	const id = "fedcba9876543210fedcba9876543210"
	want := map[string]audit.Action{
		flight.EventTransition: audit.ActionFlightPromote, // with To promoted, below
		flight.EventApprove:    audit.ActionFlightApprove,
		flight.EventHold:       audit.ActionFlightHold,
		flight.EventRelease:    audit.ActionFlightRelease,
	}
	kinds := flight.ClaimingEvents()
	if len(kinds) != len(want) {
		t.Fatalf("claiming records %v, mapped %v", kinds, want)
	}
	for rec, evs := range kinds {
		for typ, status := range map[flight.EventType]audit.Status{
			evs.Attempt: audit.StatusPending, evs.Completed: audit.StatusSuccess, evs.Aborted: audit.StatusFailure,
		} {
			ev := sample(typ)
			ev.AttemptID, ev.Err = id, ""
			if rec == flight.EventTransition {
				ev.To = flight.StagePromoted
			}
			if typ == evs.Aborted {
				ev.Err = "not committed: disk full"
			}
			ae, err := s.Map(ev)
			if err != nil {
				t.Fatalf("%s: %v", typ, err)
			}
			if err := audit.Validate(ae); err != nil {
				t.Fatalf("%s: %v", typ, err)
			}
			if ae.Action != want[rec] || ae.Status != status || ae.Correlation.RequestID != id || !strings.Contains(ae.Message, "attempt "+id) {
				t.Fatalf("%s: action %s status %s request %q message %q", typ, ae.Action, ae.Status, ae.Correlation.RequestID, ae.Message)
			}
		}
	}
}
