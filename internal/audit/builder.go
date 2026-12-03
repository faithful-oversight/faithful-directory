// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
)

// Defaults carries the per-process values every event shares, so call sites
// only state what is specific to the action.
type Defaults struct {
	// Observer identifies this node. Required for Build to succeed unless the
	// builder sets its own.
	Observer Observer
	// TimeSync reports clock health at the moment of the call. When nil, the
	// builder records source "host", unsynced, so an unknown clock is never
	// presented as synchronized.
	TimeSync func() TimeSync
	// Redactor applies secret and size rules to changes. Nil means DefaultRedactor.
	Redactor *Redactor
	// Catalog supplies action specs. Nil means DefaultCatalog.
	Catalog *Catalog
	// Entropy supplies randomness for identifiers. Nil means crypto/rand with a
	// monotonic UUIDv7 generator. Set it only in tests.
	Entropy io.Reader
}

// Builder assembles one event. Methods record input and never fail; Build
// reports every problem at once. A Builder is single-use and not safe for
// concurrent use.
type Builder struct {
	action   Action
	d        Defaults
	message  string
	actor    Actor
	actorSet bool
	src      *Endpoint
	dst      *RemoteEndpoint
	duration *int64
	bytesIn  *int64
	bytesOut *int64
	failure  *FailureInfo
	privReq  *PrivacyRequest
	hold     string
	holdOn   bool
	targets  []Target
	changes  []pendingChange
	authz    Authorization
	authzSet bool
	corr     Correlation
	status   Status
	code     string
	detail   string
	at       *time.Time
	severity int
	extraIDs []string
	purpose  string
	retain   string
	extraPD  []string
	subjects []string
	noAutoPD bool
}

type pendingChange struct {
	attr          string
	op            Operation
	before, after any
	secret        bool
}

// New starts an event for action with default settings.
func New(action Action) *Builder { return NewWith(Defaults{}, action) }

// NewWith starts an event for action using shared defaults.
func NewWith(d Defaults, action Action) *Builder {
	return &Builder{action: action, d: d, status: StatusSuccess}
}

// Message sets the one-sentence human description. Required.
func (b *Builder) Message(s string) *Builder { b.message = s; return b }

// Actor sets who acted.
func (b *Builder) Actor(a Actor) *Builder { b.actor, b.actorSet = a, true; return b }

// Source sets where the request came from.
func (b *Builder) Source(e Endpoint) *Builder { b.src = &e; return b }

// Remote sets the remote system the action reached (dst_endpoint).
func (b *Builder) Remote(r RemoteEndpoint) *Builder { b.dst = &r; return b }

// Duration records the wall time of the operation, in whole milliseconds.
func (b *Builder) Duration(d time.Duration) *Builder {
	ms := d.Milliseconds()
	b.duration = &ms
	return b
}

// BytesIn records the volume received, for bulk reads.
func (b *Builder) BytesIn(n int64) *Builder { b.bytesIn = &n; return b }

// BytesOut records the volume sent, for bulk reads and exports.
func (b *Builder) BytesOut(n int64) *Builder { b.bytesOut = &n; return b }

// Failure records a logging or connector failure window and its cause.
func (b *Builder) Failure(f FailureInfo) *Builder { b.failure = &f; return b }

// PrivacyRequest sets the consumer-request record for privacy.request.* events.
func (b *Builder) PrivacyRequest(r PrivacyRequest) *Builder { b.privReq = &r; return b }

// LegalHold marks the event as held (active) under holdID. A hold ID with
// active false records a reference without placing the event under hold.
func (b *Builder) LegalHold(holdID string, active bool) *Builder {
	b.hold, b.holdOn = holdID, active
	return b
}

// Target adds an object the action touched.
func (b *Builder) Target(t Target) *Builder { b.targets = append(b.targets, t); return b }

// Change records one attribute change. Attributes in the secret set are
// redacted automatically.
func (b *Builder) Change(attribute string, op Operation, before, after any) *Builder {
	b.changes = append(b.changes, pendingChange{attr: attribute, op: op, before: before, after: after})
	return b
}

// ChangeSecret records a change to an attribute that is secret in this
// context although it is not in the default set. Values are dropped.
func (b *Builder) ChangeSecret(attribute string, op Operation, before, after any) *Builder {
	b.changes = append(b.changes, pendingChange{attr: attribute, op: op, before: before, after: after, secret: true})
	return b
}

// Authz sets the authorization record.
func (b *Builder) Authz(a Authorization) *Builder { b.authz, b.authzSet = a, true; return b }

// Correlate sets correlation data. An empty CorrelationUID is generated.
func (b *Builder) Correlate(c Correlation) *Builder { b.corr = c; return b }

// Outcome sets status, and the code and detail required on failure or denial.
// The detail must never contain secrets.
func (b *Builder) Outcome(s Status, code, detail string) *Builder {
	b.status, b.code, b.detail = s, code, detail
	return b
}

// At overrides the event time. The default is the clock passed to Build.
func (b *Builder) At(t time.Time) *Builder { b.at = &t; return b }

// Severity raises the severity above the catalog default. Lower values are ignored.
func (b *Builder) Severity(id int) *Builder { b.severity = id; return b }

// Compliance adds control IDs beyond the catalog mapping.
func (b *Builder) Compliance(ids ...string) *Builder {
	b.extraIDs = append(b.extraIDs, ids...)
	return b
}

// Purpose overrides the catalog's processing purpose.
func (b *Builder) Purpose(p string) *Builder { b.purpose = p; return b }

// RetentionClass overrides the catalog's retention class.
func (b *Builder) RetentionClass(c string) *Builder { b.retain = c; return b }

// PersonalData declares extra dotted paths that hold personal data.
func (b *Builder) PersonalData(paths ...string) *Builder {
	b.extraPD = append(b.extraPD, paths...)
	return b
}

// DataSubject adds a person UID to privacy.data_subjects.
func (b *Builder) DataSubject(uid string) *Builder { b.subjects = append(b.subjects, uid); return b }

// NoAutoPersonalData turns off the default personal-data path detection.
func (b *Builder) NoAutoPersonalData() *Builder { b.noAutoPD = true; return b }

// Observer overrides the observer from Defaults.
func (b *Builder) Observer(o Observer) *Builder { b.d.Observer = o; return b }

// TimeSync sets clock health for this event, overriding Defaults.
func (b *Builder) TimeSync(ts TimeSync) *Builder {
	b.d.TimeSync = func() TimeSync { return ts }
	return b
}

// Build produces a validated event. It stamps time from clock (the system
// clock when nil), generates identifiers, fills catalog fields and redacts
// changes. The returned error joins every problem found; errors never contain
// secret values.
func (b *Builder) Build(clock Clock) (Event, error) {
	if clock == nil {
		clock = SystemClock()
	}
	cat := b.d.Catalog
	if cat == nil {
		cat = DefaultCatalog()
	}
	spec, ok := cat.Lookup(b.action)
	if !ok {
		return Event{}, fmt.Errorf("%w: %q", ErrUnknownAction, string(b.action))
	}
	red := b.d.Redactor
	if red == nil {
		red = DefaultRedactor()
	}

	now := utc(clock.Now())
	t := now
	if b.at != nil {
		t = utc(*b.at)
	}

	id, err := b.newID(now)
	if err != nil {
		return Event{}, err
	}
	corr := b.corr
	if tp, ok := correlation.Canonical(corr.Traceparent); ok {
		corr.Traceparent = tp // only the 55-character prefix is kept
	}
	if corr.CorrelationUID == "" {
		if corr.CorrelationUID, err = b.newCorrelationUID(); err != nil {
			return Event{}, err
		}
	}
	changes, err := b.redactChanges(red, spec)
	if err != nil {
		return Event{}, err
	}
	ts := TimeSync{Source: "host"}
	if b.d.TimeSync != nil {
		ts = b.d.TimeSync()
	}
	sev := b.severityFor(spec)
	targets := append([]Target{}, b.targets...)

	e := Event{
		Schema: SchemaV1, EventID: id, Time: t, ObservedTime: now, TimeSync: ts,
		ClassUID: spec.ClassUID, ClassName: spec.ClassName,
		ActivityID: spec.ActivityID, ActivityName: spec.ActivityName,
		Action: b.action, SeverityID: sev, Severity: SeverityName(sev),
		Status: b.status, StatusCode: b.code, StatusDetail: b.detail,
		Message: b.message, Actor: b.actor, SrcEndpoint: b.src,
		DstEndpoint: b.dst, DurationMS: b.duration, BytesIn: b.bytesIn, BytesOut: b.bytesOut,
		Failure: utcFailure(b.failure), PrivacyRequest: utcPrivacyRequest(b.privReq),
		Targets: targets, Changes: changes,
		Authorization: b.authz, Correlation: corr, Observer: b.d.Observer,
		Privacy:    b.privacyFor(spec, targets),
		Compliance: dedupSorted(append(append([]string{}, spec.Compliance...), b.extraIDs...)),
	}
	// Unsafe content is transformed, not refused: an audited action is never
	// blocked by what its description happens to contain. Secrets are replaced
	// by markers, control, bidirectional and invisible characters by visible
	// escapes, and what is then too long is cut, in that order; every change
	// is recorded in privacy.redactions or privacy.escapes. Validate then
	// rejects whatever is still unsafe (defense in depth).
	e, err = sanitizeEvent(e, red)
	if err != nil {
		return Event{}, err
	}
	if err := cat.Validate(e); err != nil {
		return Event{}, err
	}
	return normalizeEvent(e)
}

// normalizeEvent returns an independent copy of e that went through its own
// serialization and the strict reader. The copy shares no slices, maps or
// pointers with the caller's values (so later mutation of those cannot change
// the event), and typed nils and empty values take the form a stored event has.
func normalizeEvent(e Event) (Event, error) {
	raw, err := marshalRecord(e)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	n, err := ParseEvent(raw)
	if err != nil {
		return Event{}, fmt.Errorf("%w: the event does not survive a write and read: %w", ErrInvalidEvent, err)
	}
	return n, nil
}

// severityFor starts from the catalog default, raises it for failures and
// break-glass use, and never lowers a severity the caller asked for.
func (b *Builder) severityFor(spec ActionSpec) int {
	sev := spec.Severity
	if (b.status == StatusFailure || b.status == StatusDenied) && sev < SeverityMedium {
		sev = SeverityMedium
	}
	sev = max(sev, b.severity)
	if b.authz.BreakGlass && sev < SeverityHigh {
		sev = SeverityHigh
	}
	return sev
}

// privacyFor builds the privacy block: catalog purpose and retention (unless
// overridden), the caller's personal data paths plus the derived ones.
func (b *Builder) privacyFor(spec ActionSpec, targets []Target) Privacy {
	purpose, retain := spec.Purpose, spec.RetentionClass
	if b.purpose != "" {
		purpose = b.purpose
	}
	if b.retain != "" {
		retain = b.retain
	}
	subjects := append([]string{}, b.subjects...)
	pd := append([]string{}, b.extraPD...)
	if !b.noAutoPD {
		auto, autoSubjects := derivePersonalData(b, targets)
		pd = append(pd, auto...)
		subjects = append(subjects, autoSubjects...)
		if len(subjects) > 0 {
			pd = append(pd, "privacy.data_subjects.*")
		}
	}
	return Privacy{
		PersonalData: dedupSorted(pd), DataSubjects: dedupSorted(subjects),
		Purpose: purpose, RetentionClass: retain, LegalHold: b.holdOn, HoldID: b.hold,
	}
}

func (b *Builder) newID(now time.Time) (string, error) {
	if b.d.Entropy != nil {
		return NewUUIDv7(now, b.d.Entropy)
	}
	return defaultUUIDGen.Next(now)
}

func (b *Builder) newCorrelationUID() (string, error) {
	r := b.d.Entropy
	if r == nil {
		r = rand.Reader
	}
	var raw [8]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return "", fmt.Errorf("audit: reading entropy: %w", err)
	}
	// FD- and up to 12 digits: the shape internal/correlation accepts.
	return correlation.Prefix + strconv.FormatUint(binary.BigEndian.Uint64(raw[:])%1_000_000_000_000, 10), nil
}

func (b *Builder) redactChanges(red *Redactor, spec ActionSpec) ([]Change, error) {
	if len(b.changes) == 0 {
		return nil, nil
	}
	out := make([]Change, 0, len(b.changes))
	var errs []error
	for _, pc := range b.changes {
		ch, err := red.apply(Change{Attribute: pc.attr, Operation: pc.op, Before: pc.before, After: pc.after}, pc.secret || spec.Rules.SecretAction, false)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, ch)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}

// derivePersonalData lists the paths that hold personal data by default: the
// identifiers and names of people (the actor, the people the actor acts for,
// approvers, user targets, data subjects), the source address, host name,
// user agent and device, and the free-text fields (message, status detail,
// justification), which name people often enough that whole fields are
// pseudonymized. It also returns the UIDs of person targets as data subjects.
func derivePersonalData(b *Builder, targets []Target) (paths, subjects []string) {
	add := func(ok bool, path string) {
		if ok {
			paths = append(paths, path)
		}
	}
	a := b.actor
	person := a.Type == ActorUser && a.UID != AnonymousActorUID
	add(person && a.UID != "", "actor.uid")
	add(person && a.SID != "", "actor.sid")
	add(a.Name != "", "actor.name")
	add(a.UPN != "", "actor.upn")
	add(person && a.Domain != "", "actor.domain")
	for _, pr := range []struct {
		name string
		p    *Principal
	}{{"on_behalf_of", a.OnBehalfOf}, {"delegated_by", a.DelegatedBy}} {
		if pr.p != nil {
			base := "actor." + pr.name + "."
			add(pr.p.UID != "", base+"uid")
			add(pr.p.Name != "", base+"name")
			add(pr.p.UPN != "", base+"upn")
		}
	}
	if s := b.src; s != nil {
		add(s.IP != "", "src_endpoint.ip")
		add(s.Hostname != "", "src_endpoint.hostname")
		add(s.UserAgent != "", "src_endpoint.user_agent")
		add(s.DeviceID != "", "src_endpoint.device_id")
	}
	add(b.message != "", "message")
	add(b.detail != "", "status_detail")
	add(b.authz.Justification != "", "authorization.justification")
	for i, ap := range b.authz.Approvals {
		add(ap.ActorUID != "", "authorization.approvals."+itoa(i)+".actor_uid")
		add(ap.Name != "", "authorization.approvals."+itoa(i)+".name")
	}
	for i, t := range targets {
		if t.Type != TargetUser && !t.HasClassification(ClassPersonalData) {
			continue
		}
		base := "targets." + itoa(i) + "."
		add(t.Name != "", base+"name")
		add(t.DN != "", base+"dn")
		if t.Type == TargetUser {
			add(t.UID != "", base+"uid")
			add(t.SID != "", base+"sid")
			if t.UID != "" {
				subjects = append(subjects, t.UID)
			}
		}
	}
	return paths, subjects
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := utc(*t)
	return &u
}

func utcFailure(f *FailureInfo) *FailureInfo {
	if f == nil {
		return nil
	}
	c := *f
	c.StartedAt, c.RestoredAt = utc(c.StartedAt), utcPtr(c.RestoredAt)
	return &c
}

func utcPrivacyRequest(r *PrivacyRequest) *PrivacyRequest {
	if r == nil {
		return nil
	}
	c := *r
	c.ReceivedAt, c.RespondedAt = utc(c.ReceivedAt), utcPtr(c.RespondedAt)
	return &c
}

func dedupSorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return uniqueStrings(out)
}
