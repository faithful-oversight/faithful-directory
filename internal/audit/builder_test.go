// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
)

func TestBuilderFillsCatalogFields(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch.Add(time.Hour))
	for _, a := range DefaultCatalog().Actions() {
		spec := mustSpec(t, a)
		e := buildSample(t, testDefaults(), clock, a)
		if e.Schema != SchemaV1 || !ValidUUIDv7(e.EventID) {
			t.Fatalf("%s: envelope basics wrong", a)
		}
		if e.ClassUID != spec.ClassUID || e.ActivityID != spec.ActivityID || e.ClassName != spec.ClassName || e.ActivityName != spec.ActivityName {
			t.Errorf("%s: OCSF fields not copied from the catalog", a)
		}
		if e.SeverityID < spec.Severity || e.Severity != SeverityName(e.SeverityID) {
			t.Errorf("%s: severity %d/%s", a, e.SeverityID, e.Severity)
		}
		if e.Privacy.Purpose != spec.Purpose || e.Privacy.RetentionClass != spec.RetentionClass {
			t.Errorf("%s: privacy defaults not applied", a)
		}
		if !e.Time.Equal(clock.Now()) || !e.ObservedTime.Equal(clock.Now()) || e.Time.Location() != time.UTC {
			t.Errorf("%s: time not stamped from the clock in UTC", a)
		}
		if !correlation.ValidID(e.Correlation.CorrelationUID) {
			t.Errorf("%s: correlation uid %q", a, e.Correlation.CorrelationUID)
		}
		if len(e.Compliance) == 0 || e.Integrity != (Integrity{}) {
			t.Errorf("%s: compliance or integrity wrong", a)
		}
	}
}

func TestBuilderDeterministicWithEntropy(t *testing.T) {
	t.Parallel()
	mk := func() Event {
		d := testDefaults()
		d.Entropy = &seqReader{}
		return buildSample(t, d, NewManualClock(testEpoch), ActionUserCreate)
	}
	a, b := mk(), mk()
	if a.EventID != b.EventID || a.Correlation.CorrelationUID != b.Correlation.CorrelationUID {
		t.Error("same entropy and clock must give the same identifiers")
	}
	ja, _ := CanonicalJSON(a)
	jb, _ := CanonicalJSON(b)
	if !bytes.Equal(ja, jb) {
		t.Error("events differ")
	}
}

func TestBuilderDefaultEntropyIsMonotonic(t *testing.T) {
	t.Parallel()
	d := testDefaults()
	d.Entropy = nil
	clock := NewManualClock(testEpoch)
	spec := mustSpec(t, ActionUserCreate)
	prev := ""
	for range 200 {
		e, err := sampleBuilder(d, spec).Build(clock)
		if err != nil {
			t.Fatal(err)
		}
		if e.EventID <= prev {
			t.Fatalf("identifier %s did not increase after %s", e.EventID, prev)
		}
		prev = e.EventID
	}
}

func TestBuilderSeverityRules(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	spec := mustSpec(t, ActionAccessRequest) // default informational
	sev := func(mut func(*Builder)) int {
		b := sampleBuilder(testDefaults(), spec)
		mut(b)
		e, err := b.Build(clock)
		if err != nil {
			t.Fatal(err)
		}
		return e.SeverityID
	}
	if got := sev(func(*Builder) {}); got != SeverityInformational {
		t.Errorf("default: %d", got)
	}
	if got := sev(func(b *Builder) {
		b.Outcome(StatusFailure, "E", "x")
		a := b.authz
		a.Decision = DecisionDeny
		b.Authz(a)
	}); got != SeverityMedium {
		t.Errorf("failure should be raised to medium, got %d", got)
	}
	if got := sev(func(b *Builder) { b.Severity(SeverityHigh) }); got != SeverityHigh {
		t.Errorf("explicit raise: %d", got)
	}
	if got := sev(func(b *Builder) { b.Severity(0) }); got != SeverityInformational {
		t.Errorf("lowering must be ignored: %d", got)
	}
	if got := sev(func(b *Builder) {
		a := b.authz
		a.BreakGlass = true
		b.Authz(a)
	}); got != SeverityHigh {
		t.Errorf("break-glass should be at least high: %d", got)
	}
}

func TestBuilderErrors(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	if _, err := New("no.such.action").Build(clock); !errors.Is(err, ErrUnknownAction) {
		t.Errorf("unknown action: %v", err)
	}
	// Missing everything: one error listing many paths.
	_, err := NewWith(testDefaults(), ActionUserCreate).Build(clock)
	if err == nil || !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("got %v", err)
	}
	if len(Problems(err)) < 5 {
		t.Errorf("expected many problems, got %d", len(Problems(err)))
	}
	// Entropy failures surface instead of panicking.
	d := testDefaults()
	d.Entropy = errReader{}
	if _, err := sampleBuilder(d, mustSpec(t, ActionUserCreate)).Build(clock); err == nil {
		t.Error("entropy failure ignored for event id")
	}
	// Correlation uid generation fails after the id succeeded.
	d.Entropy = &failAfter{n: 10}
	if _, err := sampleBuilder(d, mustSpec(t, ActionUserCreate)).Build(clock); err == nil {
		t.Error("entropy failure ignored for correlation uid")
	}
	// The system clock is the default.
	e, err := sampleBuilder(testDefaults(), mustSpec(t, ActionUserCreate)).Build(nil)
	if err != nil || time.Since(e.Time) > time.Minute {
		t.Errorf("system clock default: %v %v", e.Time, err)
	}
	// An unserializable change value is reported by Build.
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate)).Change("x", OpAdd, nil, make(chan int))
	if _, err := b.Build(clock); err == nil {
		t.Error("unserializable change value accepted")
	}
	// A custom redactor error path with a secret-set attribute.
	r := mustRedactor(t, RedactorOptions{FingerprintKey: testKeyBytes(3), FingerprintKeyID: "fp"})
	d2 := testDefaults()
	d2.Redactor = r
	b = sampleBuilder(d2, mustSpec(t, ActionUserUpdate)).Change("unicodePwd", OpReplace, nil, make(chan int))
	if _, err := b.Build(clock); err == nil {
		t.Error("unfingerprintable secret accepted")
	}
}

type failAfter struct {
	n    int
	read int
}

func (f *failAfter) Read(p []byte) (int, error) {
	if f.read >= f.n {
		return 0, errors.New("entropy exhausted")
	}
	f.read += len(p)
	for i := range p {
		p[i] = byte((f.read + i) & 0xff)
	}
	return len(p), nil
}

func TestBuilderRedactsAutomatically(t *testing.T) {
	t.Parallel()
	d := testDefaults()
	r := mustRedactor(t, RedactorOptions{FingerprintKey: testKeyBytes(9), FingerprintKeyID: "fp"})
	d.Redactor = r
	b := sampleBuilder(d, mustSpec(t, ActionUserPasswordReset))
	b.changes = nil
	pw := fakePassword()
	b.Change("unicodePwd", OpReplace, nil, pw).Change("displayName", OpReplace, "A", "B").ChangeSecret("customSecret", OpAdd, nil, "s3cret-value")
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if !e.Changes[0].Redacted || e.Changes[0].Fingerprint == "" || e.Changes[0].After != nil {
		t.Errorf("unicodePwd: %+v", e.Changes[0])
	}
	if e.Changes[1].Redacted || e.Changes[1].After != "B" {
		t.Errorf("displayName: %+v", e.Changes[1])
	}
	if !e.Changes[2].Redacted {
		t.Errorf("ChangeSecret: %+v", e.Changes[2])
	}
	raw, _ := CanonicalJSON(e)
	if strings.Contains(string(raw), pw) || strings.Contains(string(raw), "s3cret-value") {
		t.Error("secret value present in the built event")
	}
}

func TestBuilderRedactsSecretInOrdinaryField(t *testing.T) {
	t.Parallel()
	jwt := fakeJWT()
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionUserUpdate))
	b.changes = nil
	b.Change("description", OpReplace, "old", "see "+jwt)
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatalf("a secret in a description must not block the action: %v", err)
	}
	if got := e.Changes[0].After; got != "see [REDACTED:jwt]" {
		t.Errorf("after = %v", got)
	}
	if want := []Redaction{{Path: "changes[0].after", Kind: "jwt"}}; !reflect.DeepEqual(e.Privacy.Redactions, want) {
		t.Errorf("redactions = %+v", e.Privacy.Redactions)
	}
	raw, _ := CanonicalJSON(e)
	if strings.Contains(string(raw), jwt) || strings.Contains(string(raw), "eyJ") {
		t.Error("the secret is still in the event")
	}
}

func TestBuilderOptions(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	spec := mustSpec(t, ActionUserCreate)
	at := testEpoch.Add(-time.Hour).In(time.FixedZone("x", 7200))
	b := sampleBuilder(testDefaults(), spec).
		At(at).
		Compliance("FOO-1:9", "FOO-1:9").
		Purpose(PurposeSecurity).
		RetentionClass("custom").
		PersonalData("actor.domain").
		DataSubject("extra-subject").
		TimeSync(TimeSync{Source: "ptp", Synced: true, OffsetMS: -3}).
		Observer(Observer{Product: "p", Version: "v", NodeID: "n", DeploymentID: "d", Location: "l"}).
		BytesIn(5).
		Remote(RemoteEndpoint{IP: "192.0.2.9", Service: "graph"}).
		Duration(1500 * time.Microsecond)
	e, err := b.Build(clock)
	if err != nil {
		t.Fatal(err)
	}
	if !e.Time.Equal(at) || e.Time.Location() != time.UTC || !e.ObservedTime.Equal(testEpoch) {
		t.Errorf("At override: time=%v observed=%v", e.Time, e.ObservedTime)
	}
	if got := countOf(e.Compliance, "FOO-1:9"); got != 1 {
		t.Errorf("extra control appears %d times", got)
	}
	if e.Privacy.Purpose != PurposeSecurity || e.Privacy.RetentionClass != "custom" {
		t.Errorf("privacy overrides: %+v", e.Privacy)
	}
	if countOf(e.Privacy.PersonalData, "actor.domain") != 1 || countOf(e.Privacy.DataSubjects, "extra-subject") != 1 {
		t.Errorf("personal data extras: %+v", e.Privacy)
	}
	if e.TimeSync != (TimeSync{Source: "ptp", Synced: true, OffsetMS: -3}) || e.Observer.Location != "l" {
		t.Errorf("time sync or observer override: %+v %+v", e.TimeSync, e.Observer)
	}
	if e.BytesIn == nil || *e.BytesIn != 5 || *e.DurationMS != 1 || e.DstEndpoint.Service != "graph" {
		t.Errorf("remote fields: %+v", e)
	}
}

func countOf(s []string, v string) int {
	n := 0
	for _, x := range s {
		if x == v {
			n++
		}
	}
	return n
}

func TestBuilderDefaultTimeSyncIsUnsynced(t *testing.T) {
	t.Parallel()
	d := testDefaults()
	d.TimeSync = nil
	e := buildSample(t, d, NewManualClock(testEpoch), ActionUserCreate)
	if e.TimeSync.Synced || e.TimeSync.Source != "host" {
		t.Errorf("an unknown clock must be recorded as unsynced: %+v", e.TimeSync)
	}
}

func TestBuilderPersonalDataDerivation(t *testing.T) {
	t.Parallel()
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionGroupMemberAdd)).
		Target(Target{Type: TargetUser, UID: "u-9", Name: "Nine", DN: "CN=Nine,DC=corp,DC=example"}).
		Target(Target{Type: TargetComputer, UID: "c-1", Name: "ws1"}).
		Target(Target{Type: TargetGroup, UID: "g-2", Name: "x", Classification: []Classification{ClassPersonalData}})
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	pd := strings.Join(e.Privacy.PersonalData, ",")
	for _, want := range []string{"actor.name", "actor.upn", "src_endpoint.ip", "message", "targets.1.name", "targets.1.dn", "targets.3.name"} {
		if !strings.Contains(pd, want) {
			t.Errorf("missing %s in %s", want, pd)
		}
	}
	if strings.Contains(pd, "targets.2") {
		t.Errorf("computer target should not be personal data: %s", pd)
	}
	if countOf(e.Privacy.DataSubjects, "u-9") != 1 {
		t.Errorf("data subjects: %v", e.Privacy.DataSubjects)
	}
	// Turning auto-detection off leaves only explicit paths.
	e, err = sampleBuilder(testDefaults(), mustSpec(t, ActionUserCreate)).NoAutoPersonalData().PersonalData("message").Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Privacy.PersonalData) != 1 || len(e.Privacy.DataSubjects) != 0 {
		t.Errorf("got %+v", e.Privacy)
	}
}

func TestBuilderCustomCatalog(t *testing.T) {
	t.Parallel()
	c := DefaultCatalog().Clone()
	spec, _ := c.Lookup(ActionUserCreate)
	spec.Action = "custom.thing"
	if err := c.Set(spec); err != nil {
		t.Fatal(err)
	}
	d := testDefaults()
	d.Catalog = c
	s := spec
	e, err := sampleBuilder(d, s).Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if e.Action != "custom.thing" {
		t.Error("custom action not used")
	}
	// The default catalog does not know it.
	if err := Validate(e); err == nil {
		t.Error("default catalog accepted a custom action")
	}
	if err := c.Validate(e); err != nil {
		t.Errorf("custom catalog rejected its own action: %v", err)
	}
}

func TestBuilderNonUTCTimesNormalized(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("x", -5*3600)
	started := testEpoch.In(zone)
	restored := testEpoch.Add(time.Minute).In(zone)
	b := sampleBuilder(testDefaults(), mustSpec(t, ActionTimeSyncRestored)).
		Failure(FailureInfo{StartedAt: started.Add(-time.Hour), RestoredAt: &restored, Cause: "ntp unreachable"})
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if e.Failure.StartedAt.Location() != time.UTC || e.Failure.RestoredAt.Location() != time.UTC {
		t.Error("failure times not normalized to UTC")
	}
	rt := testEpoch.In(zone)
	pb := sampleBuilder(testDefaults(), mustSpec(t, ActionPrivacyRequestResult)).
		PrivacyRequest(PrivacyRequest{Type: PrivacyAccess, ReceivedAt: testEpoch.Add(-time.Hour).In(zone), Channel: "web", RespondedAt: &rt, ResponseType: ResponseComplied})
	e, err = pb.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	if e.PrivacyRequest.ReceivedAt.Location() != time.UTC || e.PrivacyRequest.RespondedAt.Location() != time.UTC {
		t.Error("privacy request times not normalized to UTC")
	}
}
