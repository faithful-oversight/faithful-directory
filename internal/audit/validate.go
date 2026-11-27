// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/faithful-oversight/faithful-directory/internal/correlation"
)

// Limits that keep one event bounded. Hostile or buggy callers cannot make an
// event unbounded, and the ledger cannot be flooded through a single append.
const (
	maxTargets      = 256
	maxChanges      = 256
	maxStringBytes  = 2048
	maxMessageBytes = 1024
	maxJustifyBytes = 1024

	// Count limits for every list in the event. Together with the string
	// limit and the record size check they bound what one Append can cost.
	maxListItems     = 64
	maxApprovals     = 32
	maxClassifyItems = 16
	maxComplianceIDs = 128
	// maxEventBytes leaves room under maxRecordBytes for the integrity block
	// and the pseudonym tokens that replace personal values.
	maxEventBytes = maxRecordBytes - 64*1024
)

var (
	hex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	fingerprintRe = regexp.MustCompile(`^hmac-sha256:[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}$`)
	retentionRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

// Validate checks e against the envelope rules and the per-action rules of
// the default catalog. It reports every problem it finds, joined with
// errors.Join; use Problems to list them. Errors never contain event values.
// An event with no integrity data is valid (it has not been chained yet).
func Validate(e Event) error { return DefaultCatalog().Validate(e) }

// ValidateSealed is Validate plus a demand that the integrity block is complete.
func ValidateSealed(e Event) error { return DefaultCatalog().ValidateSealed(e) }

// Validate checks e against c.
func (c *Catalog) Validate(e Event) error { return c.validate(e, false) }

// ValidateSealed checks e against c and requires complete integrity data.
func (c *Catalog) ValidateSealed(e Event) error { return c.validate(e, true) }

type problems struct{ list []error }

func (p *problems) add(path, msg string) { p.list = append(p.list, FieldError{Path: path, Msg: msg}) }

func (p *problems) addf(path string, ok bool, msg string) {
	if !ok {
		p.add(path, msg)
	}
}

func isUTC(t time.Time) bool {
	_, off := t.Zone()
	return off == 0 && t.Year() >= 1970 && t.Year() <= 9999
}

func containsActorType(list []ActorType, t ActorType) bool { return slices.Contains(list, t) }

func (c *Catalog) validate(e Event, sealed bool) error {
	var p problems
	p.addf("schema", e.Schema == SchemaV1, "must be "+SchemaV1)
	p.addf("event_id", ValidUUIDv7(e.EventID), "must be a lower-case UUIDv7")
	p.addf("time", !e.Time.IsZero() && isUTC(e.Time), "required, UTC")
	p.addf("observed_time", !e.ObservedTime.IsZero() && isUTC(e.ObservedTime), "required, UTC")
	switch e.TimeSync.Source {
	case "ntp", "ptp", "host":
	default:
		p.add("time_sync.source", "must be ntp, ptp or host")
	}

	spec, known := c.specs[e.Action]
	if !known {
		p.add("action", "not in the action catalog")
		c.validateGeneric(&p, e)
		return errors.Join(p.list...)
	}

	p.addf("class_uid", e.ClassUID == spec.ClassUID, "does not match the catalog for this action")
	p.addf("class_name", e.ClassName == spec.ClassName, "does not match the catalog for this action")
	// A sealed record keeps the activity number that was in force when it was
	// written, so a record sealed under a superseded mapping stays valid. New
	// events must carry the current mapping (see legacy_ocsf.go).
	p.addf("activity_id", e.ActivityID == spec.ActivityID || (sealed && legacyActivityID(e.Action, e.ActivityID)), "does not match the catalog for this action")
	p.addf("activity_name", e.ActivityName == spec.ActivityName, "does not match the catalog for this action")
	p.addf("severity_id", SeverityName(e.SeverityID) != "", "must be 1 (informational) to 5 (critical)")
	p.addf("severity", e.Severity == SeverityName(e.SeverityID), "does not match severity_id")

	c.validateStatus(&p, e, spec)
	p.addf("message", strings.TrimSpace(e.Message) != "", "required")
	p.addf("message", len(e.Message) <= maxMessageBytes, "too long")
	c.validateActor(&p, e, spec)
	c.validateSrc(&p, e, spec)
	c.validateRemote(&p, e, spec)
	c.validateTargets(&p, e, spec, sealed)
	c.validateChanges(&p, e, spec)
	c.validateAuthz(&p, e, spec)
	c.validateCorrelation(&p, e, spec)
	p.addf("observer.product", e.Observer.Product != "", "required")
	p.addf("observer.version", e.Observer.Version != "", "required")
	p.addf("observer.node_id", e.Observer.NodeID != "", "required")
	p.addf("observer.deployment_id", e.Observer.DeploymentID != "", "required")
	p.addf("observer.location", e.Observer.Location != "", "required (site or region label)")
	validateIntegrity(&p, e, sealed)
	c.validatePrivacy(&p, e, spec)
	validatePrivacyRequest(&p, e, spec)
	validateCompliance(&p, e, spec)
	c.validateGeneric(&p, e)
	return errors.Join(p.list...)
}

func (c *Catalog) validateStatus(p *problems, e Event, spec ActionSpec) {
	if !e.Status.Valid() {
		p.add("status", "must be success, failure, denied or pending")
		return
	}
	if len(spec.Rules.Statuses) > 0 {
		ok := false
		for _, s := range spec.Rules.Statuses {
			ok = ok || s == e.Status
		}
		p.addf("status", ok, "not permitted for this action")
	}
	if e.Status == StatusFailure || e.Status == StatusDenied {
		p.addf("status_code", e.StatusCode != "", "required on failure or denial")
		p.addf("status_detail", e.StatusDetail != "", "required on failure or denial")
	}
	if e.SeverityID < spec.Severity {
		// The catalog severity is a floor: callers may raise it, never lower it.
		p.add("severity_id", "below the catalog default for this action")
	}
}

func (c *Catalog) validateActor(p *problems, e Event, spec ActionSpec) {
	a := e.Actor
	if !a.Type.Valid() {
		p.add("actor.type", "must be user, service, workflow or system")
		return
	}
	if len(spec.Rules.ActorTypes) > 0 {
		p.addf("actor.type", containsActorType(spec.Rules.ActorTypes, a.Type), "not permitted for this action")
	}
	p.addf("actor.uid", a.UID != "" || a.Name != "", "actor needs a uid or a name")
	if a.Type == ActorWorkflow {
		p.addf("actor.workflow_uid", a.WorkflowUID != "", "required for workflow actors")
	}
	if a.Type == ActorUser && !spec.Rules.Unauthenticated {
		if a.Auth == nil || a.Auth.Method == "" {
			p.add("actor.auth.method", "required for user actors")
		}
	}
	if a.Auth != nil && a.Auth.Assurance != "" {
		switch a.Auth.Assurance {
		case "aal1", "aal2", "aal3":
		default:
			p.add("actor.auth.assurance", "must be aal1, aal2 or aal3")
		}
	}
	for path, pr := range map[string]*Principal{"actor.on_behalf_of": a.OnBehalfOf, "actor.delegated_by": a.DelegatedBy} {
		if pr != nil {
			p.addf(path, pr.UID != "" || pr.Name != "", "needs a uid or a name")
		}
	}
}

func (c *Catalog) validateSrc(p *problems, e Event, spec ActionSpec) {
	human := e.Actor.Type == ActorUser || e.Actor.Type == ActorService
	s := e.SrcEndpoint
	if s == nil {
		if human && !spec.Rules.SrcOptional {
			p.add("src_endpoint", "required for human or API actors")
		}
		return
	}
	p.addf("src_endpoint", s.IP != "" || s.Hostname != "", "needs an ip or a hostname")
	if s.IP != "" {
		if _, err := netip.ParseAddr(s.IP); err != nil {
			p.add("src_endpoint.ip", "not a valid IP address")
		}
	}
	p.addf("src_endpoint.port", s.Port >= 0 && s.Port <= 65535, "must be 0 to 65535")
}

func (c *Catalog) validateRemote(p *problems, e Event, spec ActionSpec) {
	r := spec.Rules
	reached := e.Status == StatusSuccess || e.Status == StatusFailure
	if d := e.DstEndpoint; d == nil {
		p.addf("dst_endpoint", !r.DstRequired || !reached, "required when the action reaches a remote system")
	} else {
		validateRemoteEndpoint(p, d)
	}
	if e.DurationMS == nil {
		p.addf("duration_ms", !r.DurationRequired || !reached, "required when the action calls a directory or connector")
	} else {
		p.addf("duration_ms", *e.DurationMS >= 0, "must not be negative")
	}
	if e.BytesIn != nil {
		p.addf("bytes_in", *e.BytesIn >= 0, "must not be negative")
	}
	if e.BytesOut == nil {
		p.addf("bytes_out", !r.BytesOutRequired || e.Status != StatusSuccess, "required for bulk reads and exports")
	} else {
		p.addf("bytes_out", *e.BytesOut >= 0, "must not be negative")
	}
	validateFailureInfo(p, e.Failure, r)
}

func validateRemoteEndpoint(p *problems, d *RemoteEndpoint) {
	p.addf("dst_endpoint", d.Hostname != "" || d.IP != "", "needs a hostname or an ip")
	p.addf("dst_endpoint.service", d.Service != "", "required")
	if d.IP != "" {
		if _, err := netip.ParseAddr(d.IP); err != nil {
			p.add("dst_endpoint.ip", "not a valid IP address")
		}
	}
}

func validateFailureInfo(p *problems, f *FailureInfo, r Rules) {
	if f == nil {
		p.addf("failure", !r.FailureRequired, "required for logging and connector failures")
		return
	}
	p.addf("failure.started_at", !f.StartedAt.IsZero() && isUTC(f.StartedAt), "required, UTC")
	p.addf("failure.cause", strings.TrimSpace(f.Cause) != "", "required")
	if f.RestoredAt != nil {
		p.addf("failure.restored_at", isUTC(*f.RestoredAt) && !f.RestoredAt.Before(f.StartedAt), "must be UTC and not before started_at")
	} else {
		p.addf("failure.restored_at", !r.RestoredRequired, "required for a restoration event")
	}
}

func (c *Catalog) validateTargets(p *problems, e Event, spec ActionSpec, sealed bool) {
	if spec.Rules.Targets == TargetsRequired {
		p.addf("targets", len(e.Targets) > 0, "at least one target is required")
	}
	p.addf("targets", len(e.Targets) <= maxTargets, "too many targets")
	// RequireTargetTypes is a write-path rule. A record sealed before the rule
	// existed (a user-only membership event, say) stays valid, and its OCSF
	// export is marked partial instead.
	for _, need := range spec.Rules.RequireTargetTypes {
		if sealed {
			break
		}
		has := slices.ContainsFunc(e.Targets, func(t Target) bool { return t.Type == need })
		p.addf("targets", has, "a target of type "+string(need)+" is required")
	}
	for i, t := range e.Targets {
		validateTarget(p, "targets["+itoa(i)+"]", t, e, spec)
	}
}

func validateTarget(p *problems, base string, t Target, e Event, spec ActionSpec) {
	rules := spec.Rules
	switch {
	case !t.Type.Valid():
		p.add(base+".type", "not a defined target type")
	case len(rules.TargetTypes) > 0:
		p.addf(base+".type", slices.Contains(rules.TargetTypes, t.Type), "not permitted for this action")
	}
	p.addf(base, t.UID != "" || t.SID != "" || t.DN != "" || t.Name != "", "needs an identifier (uid, sid, dn or name)")
	switch t.Directory {
	case "", "ad", "okta", "entra", "internal":
	default:
		p.add(base+".directory", "must be ad, okta, entra or internal")
	}
	for j, cl := range t.Classification {
		p.addf(base+".classification["+itoa(j)+"]", cl.Valid(), "not a defined classification")
	}
	if (rules.SecretAction || t.Type == TargetSecret) && !t.HasClassification(ClassSecret) {
		p.add(base+".classification", "secret targets must be classified secret")
	}
	if rules.SelfService {
		p.addf(base+".uid", t.UID != "" && t.UID == e.Actor.UID, "a self-service action must target the actor")
	}
	if len(rules.ClassifiedAny) > 0 {
		ok := slices.ContainsFunc(rules.ClassifiedAny, t.HasClassification)
		p.addf(base+".classification", ok, "this action applies only to privileged or regulated objects")
	}
}

func (c *Catalog) validateChanges(p *problems, e Event, spec ActionSpec) {
	switch spec.Rules.Changes {
	case ChangesForbidden:
		p.addf("changes", len(e.Changes) == 0, "this action does not modify anything")
	case ChangesRequired:
		p.addf("changes", e.Status != StatusSuccess || len(e.Changes) > 0, "required for a successful modification")
	case ChangesOptional:
	}
	p.addf("changes", len(e.Changes) <= maxChanges, "too many changes")
	for i, ch := range e.Changes {
		base := "changes[" + itoa(i) + "]"
		p.addf(base+".attribute", ch.Attribute != "", "required")
		p.addf(base+".operation", ch.Operation.Valid(), "must be add, remove or replace")
		secret := spec.Rules.SecretAction || c.IsSecretAttribute(ch.Attribute)
		if secret && !ch.Redacted {
			p.add(base, "secret attribute must be redacted")
		}
		if ch.Redacted {
			p.addf(base, ch.Before == nil && ch.After == nil, "redacted change must not carry values")
			p.addf(base+".truncated", !ch.Truncated && ch.BeforeSHA256 == "" && ch.AfterSHA256 == "", "redacted change cannot be truncated")
		} else {
			p.addf(base, ch.Before != nil || ch.After != nil, "change carries no values")
			p.addf(base+".fingerprint", ch.Fingerprint == "", "only redacted changes carry a fingerprint")
		}
		p.addf(base+".fingerprint", ch.Fingerprint == "" || fingerprintRe.MatchString(ch.Fingerprint), "malformed fingerprint")
		validateTruncation(p, base, ch)
	}
}

func validateTruncation(p *problems, base string, ch Change) {
	for _, s := range []struct{ name, sum string }{{"before_sha256", ch.BeforeSHA256}, {"after_sha256", ch.AfterSHA256}} {
		p.addf(base+"."+s.name, s.sum == "" || hex64Re.MatchString(s.sum), "must be 64 lower-case hex digits")
	}
	if ch.Truncated {
		p.addf(base+".truncated", ch.BeforeSHA256 != "" || ch.AfterSHA256 != "", "truncated values need the SHA-256 of the full value")
	} else {
		p.addf(base+".truncated", ch.BeforeSHA256 == "" && ch.AfterSHA256 == "", "SHA-256 of a full value without truncated=true")
	}
	if !ch.Truncated && !ch.Redacted {
		for _, side := range []struct {
			name string
			v    any
		}{{sideBefore, ch.Before}, {sideAfter, ch.After}} {
			if side.v == nil {
				continue
			}
			canon, err := CanonicalJSON(side.v)
			if err != nil {
				p.add(base+"."+side.name, "value cannot be canonicalized")
				continue
			}
			p.addf(base+"."+side.name, len(canon) <= DefaultMaxValueBytes+2, "longer than 4 KiB and not truncated")
		}
	}
}

func (c *Catalog) validateAuthz(p *problems, e Event, spec ActionSpec) {
	a := e.Authorization
	validateDecision(p, e, a)
	p.addf("authorization.intent_version", a.IntentVersion == "" || a.IntentID != "", "needs intent_id")
	p.addf("authorization.justification", len(a.Justification) <= maxJustifyBytes, "too long")
	if spec.Rules.JustificationRequired {
		p.addf("authorization.justification", strings.TrimSpace(a.Justification) != "", "required for this action")
	}
	approved := validateApprovals(p, e, a)
	if a.Decision == DecisionAllow {
		p.addf("authorization.self_approval", !a.SelfApproval, "must be false when the action is allowed")
	}
	if spec.Rules.ApprovalsOnAllow && a.Decision == DecisionAllow {
		p.addf("authorization.approvals", approved > 0, "an allowed decision needs at least one approval")
		p.addf("authorization.sod_checked", a.SoDChecked, "separation of duties must have been checked")
	}
	if spec.Rules.HelpDeskVerification && isDelegated(e.Actor) {
		validateVerification(p, e, a.Verification)
	}
	if spec.Rules.BreakGlass {
		p.addf("authorization.break_glass", a.BreakGlass, "must be true for this action")
	}
	if a.BreakGlass {
		p.addf("severity_id", e.SeverityID >= SeverityHigh, "break-glass events must be high or critical")
	}
}

// validateDecision checks the allow or deny decision against its reasons and
// the event status.
func validateDecision(p *problems, e Event, a Authorization) {
	switch a.Decision {
	case DecisionAllow, DecisionDeny:
		p.addf("authorization.reasons", len(a.Reasons) > 0 || len(a.PolicyIDs) > 0 || a.IntentID != "", "an allow or deny needs reasons, policy_ids or an intent_id")
	default:
		p.add("authorization.decision", "must be allow or deny")
	}
	if e.Status == StatusDenied {
		p.addf("authorization.decision", a.Decision == DecisionDeny, "a denied action must record decision deny")
	}
	if a.Decision == DecisionDeny {
		p.addf("status", e.Status != StatusSuccess, "a deny decision cannot end in success")
	}
}

// validateApprovals checks each approval and returns how many approve.
func validateApprovals(p *problems, e Event, a Authorization) int {
	approved := 0
	seen := map[string]bool{}
	for i, ap := range a.Approvals {
		base := "authorization.approvals[" + itoa(i) + "]"
		p.addf(base+".actor_uid", ap.ActorUID != "", "required")
		if ap.ActorUID != "" {
			// Identifiers are compared in canonical form: GUIDs, SIDs and user
			// principal names do not distinguish case, and a stray space or a
			// GUID's braces must not make two spellings of one person differ.
			id := CanonicalID(ap.ActorUID)
			p.addf(base+".actor_uid", !seen[id], "the same approver is listed twice")
			seen[id] = true
			p.addf(base+".actor_uid", id != CanonicalID(e.Actor.UID), "the actor cannot approve their own action (self-approval)")
			for _, pr := range []*Principal{e.Actor.OnBehalfOf, e.Actor.DelegatedBy} {
				if pr != nil {
					p.addf(base+".actor_uid", id != CanonicalID(pr.UID), "the person the actor acts for cannot approve (self-approval)")
				}
			}
		}
		p.addf(base+".at", !ap.At.IsZero() && isUTC(ap.At), "required, UTC")
		if ap.Decision != ApprovalApprove && ap.Decision != ApprovalReject {
			p.add(base+".decision", "must be approve or reject")
		}
		if ap.Decision != ApprovalApprove {
			continue
		}
		approved++
		if a.Decision != DecisionAllow {
			continue
		}
		for _, ds := range e.Privacy.DataSubjects {
			p.addf(base+".actor_uid", CanonicalID(ap.ActorUID) != CanonicalID(ds), "approver is the data subject (self-approval)")
		}
	}
	return approved
}

// validateVerification checks the caller verification a help desk action needs.
func validateVerification(p *problems, e Event, v *Verification) {
	if v == nil {
		p.add("authorization.verification", "required when a help desk agent acts for a caller")
		return
	}
	p.addf("authorization.verification.method", v.Method != "", "required")
	p.addf("authorization.verification.at", !v.At.IsZero() && isUTC(v.At), "required, UTC")
	if v.Result != VerificationPass && v.Result != VerificationFail {
		p.add("authorization.verification.result", "must be pass or fail")
	}
	if e.Status == StatusSuccess {
		p.addf("authorization.verification.result", v.Result == VerificationPass, "a successful action needs a passing verification")
	}
}

// isDelegated reports whether the actor acts for someone else, which is how
// help desk resets are recognized.
func isDelegated(a Actor) bool {
	if a.OnBehalfOf != nil {
		return true
	}
	for _, r := range a.Roles {
		if r == "help_desk" || r == "helpdesk" {
			return true
		}
	}
	return false
}

func (c *Catalog) validateCorrelation(p *problems, e Event, spec ActionSpec) {
	cr := e.Correlation
	p.addf("correlation.correlation_uid", correlation.ValidID(cr.CorrelationUID), "must be FD- followed by 1 to 12 digits")
	if cr.Traceparent != "" {
		canon, ok := correlation.Canonical(cr.Traceparent)
		p.addf("correlation.traceparent", ok && canon == cr.Traceparent, "must be a W3C traceparent of exactly 55 characters (trailing data is dropped before it is stored)")
	}
	if cr.ParentEventID != "" {
		p.addf("correlation.parent_event_id", ValidUUIDv7(cr.ParentEventID) && cr.ParentEventID != e.EventID, "must be the UUIDv7 of another event")
	}
	if spec.Rules.FlightRequired {
		p.addf("correlation.flight_id", cr.FlightID != "", "required for flight actions")
	}
	if spec.Rules.FlightStageRequired {
		p.addf("correlation.flight_stage", cr.FlightStage != "", "required for this flight action")
	}
	p.addf("correlation.flight_stage", cr.FlightStage == "" || cr.FlightID != "", "needs flight_id")
	if spec.Rules.IncidentRequired {
		p.addf("correlation.incident_id", cr.IncidentID != "", "required to link an incident")
	}
}

func validateIntegrity(p *problems, e Event, sealed bool) {
	i := e.Integrity
	present := i != Integrity{}
	if !present {
		p.addf("integrity", !sealed, "not sealed by the ledger")
		return
	}
	p.addf("integrity.seq", i.Seq > 0, "must be at least 1")
	p.addf("integrity.prev_hash", hex64Re.MatchString(i.PrevHash), "must be 64 lower-case hex digits")
	p.addf("integrity.hash", hex64Re.MatchString(i.Hash), "must be 64 lower-case hex digits")
	p.addf("integrity.key_id", keyIDRe.MatchString(i.KeyID), "required")
	p.addf("integrity.checkpoint_id", i.CheckpointID == "" || ValidUUIDv7(i.CheckpointID), "must be a UUIDv7")
}

func (c *Catalog) validatePrivacy(p *problems, e Event, spec ActionSpec) {
	pr := e.Privacy
	switch pr.Purpose {
	case PurposeSecurity, PurposeAccessManagement, PurposeLegalObligation:
	default:
		p.add("privacy.purpose", "must be security, access_management or legal_obligation")
	}
	p.addf("privacy.retention_class", retentionRe.MatchString(pr.RetentionClass), "required, lower-case letters, digits and underscores")
	if err := ValidatePersonalPaths(pr.PersonalData); err != nil {
		p.list = append(p.list, err)
	}
	for i, ds := range pr.DataSubjects {
		p.addf("privacy.data_subjects["+itoa(i)+"]", ds != "", "must not be empty")
	}
	if spec.Rules.DataSubjectsRequired {
		p.addf("privacy.data_subjects", len(pr.DataSubjects) > 0, "required for privacy requests")
	}
	validateRedactions(p, "privacy.redactions", pr.Redactions, redactionKinds)
	validateRedactions(p, "privacy.escapes", pr.Escapes, escapeKinds)
	p.addf("privacy.hold_id", !pr.LegalHold || pr.HoldID != "", "a legal hold needs a hold_id")
	if spec.Rules.HoldRequired {
		p.addf("privacy.hold_id", pr.HoldID != "", "required for legal hold actions")
	}
	if spec.Rules.RetentionLocked {
		p.addf("privacy.retention_class", pr.RetentionClass == spec.RetentionClass, "fixed by the catalog for this action (legal minimum retention)")
	}
}

var (
	// belowValueRe matches a path below a change's before or after value:
	// member names there are free text, and never recorded.
	belowValueRe    = regexp.MustCompile(`^changes\[\d{1,6}\]\.(?:before|after)[.\[]`)
	redactionPathRe = regexp.MustCompile(`^(?:\$|[a-z_0-9]+(?:\[\d{1,6}\]|\.[a-z_0-9]+)*)$`)
	redactionKinds  = kindSet(RedactionKinds())
	escapeKinds     = kindSet(EscapeKinds())
)

func kindSet(kinds []string) map[string]struct{} {
	m := make(map[string]struct{}, len(kinds))
	for _, k := range kinds {
		m[k] = struct{}{}
	}
	return m
}

// validateRedactions checks the shape of privacy.redactions and
// privacy.escapes: a bounded list of known kinds at schema-shaped paths, so
// the lists themselves cannot carry text. (That the entries agree with the
// text is checked by validateTransforms.)
func validateRedactions(p *problems, name string, list []Redaction, kinds map[string]struct{}) {
	p.addf(name, len(list) <= maxRedactions, "too many entries")
	for i, r := range list {
		if i > maxRedactions {
			break
		}
		base := name + "[" + itoa(i) + "]"
		ok := len(r.Path) <= 128 && redactionPathRe.MatchString(r.Path) && !belowValueRe.MatchString(r.Path)
		p.addf(base+".path", ok, "must be a schema path such as message or changes[0].after")
		_, known := kinds[r.Kind]
		p.addf(base+".kind", known, "unknown kind")
	}
}

func validatePrivacyRequest(p *problems, e Event, spec ActionSpec) {
	want := spec.Rules.PrivacyRequest
	r := e.PrivacyRequest
	if want == "" {
		p.addf("privacy_request", r == nil, "only privacy.request.* events carry this")
		return
	}
	if r == nil {
		p.add("privacy_request", "required for privacy requests")
		return
	}
	switch r.Type {
	case PrivacyAccess, PrivacyDelete, PrivacyCorrect, PrivacyOptOut, PrivacyLimit:
		p.addf("privacy_request.type", want == "any" || r.Type == want, "does not match the action")
	default:
		p.add("privacy_request.type", "must be access, delete, correct, opt_out or limit")
	}
	p.addf("privacy_request.received_at", !r.ReceivedAt.IsZero() && isUTC(r.ReceivedAt), "required, UTC")
	p.addf("privacy_request.channel", r.Channel != "", "required")
	if e.Action == ActionPrivacyRequestResult {
		p.addf("privacy_request.responded_at", r.RespondedAt != nil && isUTC(*r.RespondedAt), "required, UTC, on a result")
	}
	if r.RespondedAt != nil && !r.ReceivedAt.IsZero() {
		p.addf("privacy_request.responded_at", !r.RespondedAt.Before(r.ReceivedAt), "must not precede received_at")
	}
	switch r.ResponseType {
	case "":
		p.addf("privacy_request.response_type", e.Action != ActionPrivacyRequestResult, "required on a result")
	case ResponseComplied:
	case ResponsePartially, ResponseDenied:
		p.addf("privacy_request.denial_basis", r.DenialBasis != "", "required when a request is denied in whole or in part")
	default:
		p.add("privacy_request.response_type", "must be complied, partially or denied")
	}
}

func validateCompliance(p *problems, e Event, spec ActionSpec) {
	if len(e.Compliance) == 0 {
		p.add("compliance", "required")
		return
	}
	have := map[string]bool{}
	for i, id := range e.Compliance {
		p.addf("compliance["+itoa(i)+"]", ValidControlID(id), "malformed control id")
		p.addf("compliance["+itoa(i)+"]", !have[id], "duplicate control id")
		have[id] = true
	}
	for _, id := range spec.Compliance {
		p.addf("compliance", have[id], "missing a control id from the catalog mapping for this action")
	}
}

// validateGeneric runs checks that need no catalog entry: canonicalization,
// string hygiene and the secret scanner.
func (c *Catalog) validateGeneric(p *problems, e Event) {
	g, err := toGeneric(e)
	if err != nil {
		p.add("$", "event cannot be serialized")
		return
	}
	var canon bytes.Buffer
	if err := writeCanonical(&canon, g); err != nil {
		p.add("$", "event cannot be canonicalized (numbers beyond 2^53 must be strings)")
	}
	if canon.Len() > maxEventBytes {
		p.add("$", "event is too large")
		return // no point scanning megabytes that will be refused anyway
	}
	validateCounts(p, e)
	walkStrings(g, "", func(path, s string) {
		// Change values may hold tab and line breaks (configuration text) and
		// are length-limited by truncation; every other string is one line.
		// Neither holds a character that reorders, splits or hides text:
		// Build writes those as visible escapes.
		change := strings.HasPrefix(path, "changes[") && (strings.Contains(path, ".before") || strings.Contains(path, ".after"))
		if !change && len(s) > maxStringBytes {
			p.add(path, "string too long")
		}
		switch firstUnsafe(s, change) {
		case escapeControl:
			p.add(path, "contains a control character (Build writes it as a \\u{XXXX} escape)")
		case escapeBidi, escapeLineSeparator:
			p.add(path, "contains a bidirectional control or line separator character (Build writes it as an escape)")
		case escapeInvisible:
			p.add(path, "contains an invisible format character (zero-width, soft hyphen, tag; Build writes it as an escape)")
		}
	})
	if root, ok := g.(map[string]any); ok {
		validateTransforms(p, root, e)
	}
	for _, f := range scanGeneric(g, ScanOptions{}) {
		p.list = append(p.list, FieldError{Path: f.Path, Msg: "matches secret pattern " + f.Pattern, Secret: true})
	}
}

// isSpoofingRune reports characters that can reorder or visually split
// logged text: the bidirectional embeddings, overrides, isolates and marks,
// and the Unicode line and paragraph separators.
func isSpoofingRune(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return r == 0x2028 || r == 0x2029 || r == 0x200e || r == 0x200f || r == 0x061c
}

// hasInvisibleRune reports format characters that print as nothing: zero
// width spaces, joiners and the word joiner (U+200B to U+200F, U+2060 to
// U+2064), the byte order mark (U+FEFF), the soft hyphen (U+00AD), the other
// Unicode format characters (category Cf, which includes the Mongolian vowel
// separator and the interlinear annotation marks) and the tag characters
// (U+E0000 to U+E007F). They let two different strings look identical in a
// log viewer or a SIEM.
//
// The zero-width non-joiner and joiner (U+200C, U+200D) are allowed in event
// text because names in Persian, Arabic, Indic scripts and emoji sequences
// need them; rejecting them would block routine actions for those people.
// The CEF and LEEF encoders still replace them with a space (isInvisibleRune),
// so they cannot hide text in a SIEM.
func hasInvisibleRune(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r != 0x200c && r != 0x200d && isInvisibleRune(r) })
}

func isInvisibleRune(r rune) bool {
	switch {
	case r >= 0x200b && r <= 0x200f, r >= 0x2060 && r <= 0x2064, r == 0xfeff, r == 0x00ad, r >= 0xe0000 && r <= 0xe007f:
		return true
	case r == 0x034f, r >= 0x180b && r <= 0x180f, r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0, r == 0x2800:
		// The combining grapheme joiner, the Mongolian variation selectors,
		// the Hangul fillers and the braille blank print as nothing or as space.
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// validateCounts bounds the length of every list in the event.
func validateCounts(p *problems, e Event) {
	limit := func(path string, n, bound int) { p.addf(path, n <= bound, "too many entries") }
	limit("actor.roles", len(e.Actor.Roles), maxListItems)
	if e.Actor.Auth != nil {
		limit("actor.auth.amr", len(e.Actor.Auth.AMR), maxClassifyItems)
	}
	for i, t := range e.Targets {
		limit("targets["+itoa(i)+"].classification", len(t.Classification), maxClassifyItems)
	}
	a := e.Authorization
	limit("authorization.reasons", len(a.Reasons), maxListItems)
	limit("authorization.policy_ids", len(a.PolicyIDs), maxListItems)
	limit("authorization.approvals", len(a.Approvals), maxApprovals)
	limit("privacy.data_subjects", len(e.Privacy.DataSubjects), maxListItems)
	limit("privacy.personal_data", len(e.Privacy.PersonalData), maxPersonalPaths)
	limit("compliance", len(e.Compliance), maxComplianceIDs)
}
