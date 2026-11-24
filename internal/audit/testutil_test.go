// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"testing"
	"time"
)

var testEpoch = time.Date(2026, 11, 22, 12, 0, 0, 123456789, time.UTC)

// seqReader is a deterministic entropy source: a counter expanded with a
// simple mixing function. It is not random; it only makes IDs reproducible.
type seqReader struct{ n uint64 }

func (r *seqReader) Read(p []byte) (int, error) {
	for i := range p {
		r.n++
		x := r.n * 0x9E3779B97F4A7C15
		x ^= x >> 29
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], x)
		p[i] = b[3]
	}
	return len(p), nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func testObserver() Observer {
	return Observer{Product: ProductName, Version: "0.0.0-test", NodeID: "node-1", DeploymentID: "dep-1", Location: "site-a"}
}

func testDefaults() Defaults {
	return Defaults{
		Observer: testObserver(),
		TimeSync: func() TimeSync { return TimeSync{Source: "ntp", Synced: true, OffsetMS: 2} },
		Entropy:  &seqReader{},
	}
}

func testKeyBytes(b byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

func testSigner(tb testing.TB, id string) Signer {
	tb.Helper()
	seed := testKeyBytes(7)
	s, err := NewEd25519Signer(id, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

func testPseudonymizer(tb testing.TB) *Pseudonymizer {
	tb.Helper()
	p, err := NewPseudonymizer("pk1", testKeyBytes(100))
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

// sampleBuilder returns a builder that satisfies the rules for spec.
func sampleBuilder(d Defaults, spec ActionSpec) *Builder {
	b := NewWith(d, spec.Action).Message("Sample event for " + string(spec.Action) + ".")
	r := spec.Rules
	actorType := ActorUser
	if len(r.ActorTypes) > 0 {
		actorType = r.ActorTypes[0]
	}
	actor := Actor{Type: actorType, UID: "u-admin", Name: "Ada Admin", UPN: "ada@corp.example", Tier: "0"}
	switch actorType {
	case ActorUser:
		actor.Auth = &ActorAuth{Method: "password+totp", AMR: []string{"pwd", "otp"}, Assurance: "aal2", MFA: true}
		actor.SessionUID = "sess-1"
	case ActorWorkflow:
		actor.WorkflowUID, actor.WorkflowVersion = "wf-1", "3"
	case ActorService, ActorSystem:
	}
	if r.HelpDeskVerification {
		actor.OnBehalfOf = &Principal{UID: "u-caller", Name: "Cal Caller"}
	}
	b.Actor(actor)
	if (actorType == ActorUser || actorType == ActorService) && !r.SrcOptional {
		ok := true
		b.Source(Endpoint{IP: "192.0.2.10", Port: 44321, Hostname: "ws1.corp.example", UserAgent: "test/1.0", DeviceID: "dev-1", DeviceCompliant: &ok})
	}
	tt := TargetUser
	if len(r.TargetTypes) > 0 {
		tt = r.TargetTypes[0]
	}
	if r.Targets == TargetsRequired {
		t := Target{Type: tt, UID: "t-1", Name: "Target One", DN: "CN=Target One,OU=Staff,DC=corp,DC=example", Directory: "ad"}
		if r.SecretAction || tt == TargetSecret {
			t.Classification = []Classification{ClassSecret}
		}
		if r.SelfService {
			t.UID = actor.UID
		}
		if len(r.ClassifiedAny) > 0 {
			t.Classification = []Classification{r.ClassifiedAny[0]}
		}
		b.Target(t)
	}
	if r.Changes == ChangesRequired {
		if r.SecretAction {
			b.ChangeSecret("msLAPS-Password", OpReplace, nil, "SuperSecret-Value-123!")
		} else {
			b.Change("displayName", OpReplace, "Old Name", "New Name")
		}
	}
	authz := Authorization{Decision: DecisionAllow, Reasons: []string{"policy permits"}, PolicyIDs: []string{"pol-1"}, SoDChecked: true}
	if r.ApprovalsOnAllow {
		authz.Approvals = []Approval{{ActorUID: "u-approver", Name: "Pat Approver", At: testEpoch, Decision: ApprovalApprove}}
	}
	if r.HelpDeskVerification {
		authz.Verification = &Verification{Method: "knowledge", Result: VerificationPass, At: testEpoch}
	}
	if r.BreakGlass {
		authz.BreakGlass = true
	}
	if r.JustificationRequired {
		authz.Justification = "Payroll outage; need access to restore service."
	}
	corr := Correlation{}
	if r.FlightRequired {
		corr.FlightID = "flight-1"
		if r.FlightStageRequired {
			corr.FlightStage = "canary"
		}
	}
	if r.IncidentRequired {
		corr.IncidentID = "INC-1234"
	}
	b.Correlate(corr)
	if r.DstRequired {
		b.Remote(RemoteEndpoint{Hostname: "dc1.corp.example", IP: "192.0.2.53", Service: "ldaps", Tenant: "corp"})
	}
	if r.DurationRequired {
		b.Duration(42 * time.Millisecond)
	}
	if r.BytesOutRequired {
		b.BytesOut(2048)
	}
	if r.FailureRequired {
		f := FailureInfo{StartedAt: testEpoch.Add(-time.Minute), Cause: "disk full"}
		if r.RestoredRequired {
			rt := testEpoch
			f.RestoredAt = &rt
		}
		b.Failure(f)
	}
	if r.HoldRequired {
		b.LegalHold("HOLD-7", true)
	}
	if r.PrivacyRequest != "" {
		pr := PrivacyRequest{Type: r.PrivacyRequest, ReceivedAt: testEpoch.Add(-48 * time.Hour), Channel: "web form"}
		if pr.Type == "any" {
			pr.Type = PrivacyAccess
		}
		if spec.Action == ActionPrivacyRequestResult {
			ra := testEpoch
			pr.RespondedAt, pr.ResponseType = &ra, ResponseComplied
		}
		b.PrivacyRequest(pr)
	}
	b.Authz(authz)
	if len(r.Statuses) > 0 && r.Statuses[0] != StatusSuccess {
		b.Outcome(r.Statuses[0], "E_SAMPLE", "sample failure")
		authz.Decision = DecisionDeny
		authz.Approvals = nil
		b.Authz(authz)
	}
	return b
}

func buildSample(tb testing.TB, d Defaults, clock Clock, a Action) Event {
	tb.Helper()
	spec, ok := DefaultCatalog().Lookup(a)
	if !ok {
		tb.Fatalf("no spec for %s", a)
	}
	e, err := sampleBuilder(d, spec).Build(clock)
	if err != nil {
		tb.Fatalf("building sample for %s: %v", a, err)
	}
	return e
}

// newTestLedger opens a ledger over a memory store with a manual clock.
func newTestLedger(tb testing.TB, every uint64) (*Ledger, *MemoryStore, *ManualClock) {
	tb.Helper()
	store := NewMemoryStore()
	clock := NewManualClock(testEpoch)
	l, err := Open(tb.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(tb, "k1"), Pseudonymizer: testPseudonymizer(tb),
		CheckpointEvery: every, Entropy: &seqReader{n: 1 << 40},
	})
	if err != nil {
		tb.Fatal(err)
	}
	return l, store, clock
}

// fillLedger appends n sample events cycling through a few actions.
func fillLedger(tb testing.TB, l *Ledger, clock *ManualClock, n int) []Event {
	tb.Helper()
	actions := []Action{ActionUserCreate, ActionGroupMemberAdd, ActionAuthLogin, ActionSecretLAPSRead, ActionAccessDecision}
	d := testDefaults()
	out := make([]Event, 0, n)
	for i := range n {
		clock.Advance(time.Second)
		e := buildSample(tb, d, clock, actions[i%len(actions)])
		sealed, err := l.Append(tb.Context(), e)
		if err != nil {
			tb.Fatalf("append %d: %v", i, err)
		}
		out = append(out, sealed)
	}
	return out
}

func mustEvents(tb testing.TB, s Store) []Event {
	tb.Helper()
	var out []Event
	if err := s.ReadEvents(tb.Context(), func(e Event) error { out = append(out, e); return nil }); err != nil {
		tb.Fatal(err)
	}
	return out
}

func mustCheckpoints(tb testing.TB, s Store) []Checkpoint {
	tb.Helper()
	var out []Checkpoint
	if err := s.ReadCheckpoints(tb.Context(), func(c Checkpoint) error { out = append(out, c); return nil }); err != nil {
		tb.Fatal(err)
	}
	return out
}

func verifyOpts(tb testing.TB) VerifyOptions {
	tb.Helper()
	s := testSigner(tb, "k1")
	// Most tests build chains with an unsigned tail on purpose; the strict
	// default has its own tests.
	return VerifyOptions{PublicKeys: map[string]ed25519.PublicKey{"k1": s.PublicKey()}, Pseudonymizer: testPseudonymizer(tb), AllowUnanchored: 1 << 20}
}
