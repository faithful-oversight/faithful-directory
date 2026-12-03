// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Profile selects the field set of a destination encoding (spec section 6).
type Profile string

// Profiles.
const (
	// ProfileFull carries every field, losslessly.
	ProfileFull Profile = "full"
	// ProfileMinimal carries identifiers and outcomes but no names, messages,
	// reasons or change data, for third-party analytics destinations.
	ProfileMinimal Profile = "minimal"
)

// Valid reports whether p is a defined profile.
func (p Profile) Valid() bool { return p == ProfileFull || p == ProfileMinimal }

// OCSFVersion is the one place that pins the OCSF schema version. Every class
// number, activity number and required attribute in the catalog and in this
// encoder is checked against exactly this release of github.com/ocsf/ocsf-schema
// (git tag "v" + OCSFVersion) by TestCatalogOCSFMatchesSchemaFixture, using the
// values committed under testdata/ocsf-<version>/. Changing it is a release-note
// item and needs a new fixture directory (ADR 0009).
const OCSFVersion = "1.3.0"

// ocsfWithheld stands in for an identifier that the minimal profile removed,
// where the pinned schema still requires some identifier to be present (for
// example a user object needs one of uid, name or account). It is a marker, not
// data.
const ocsfWithheld = "[REDACTED:minimal-profile]"

// ProductVendor and ProductName identify this product in encoded output.
const (
	ProductVendor = "Faithful Oversight"
	ProductName   = "Faithful Directory"
)

func ocsfCategory(classUID int) (int, string) {
	switch classUID / 1000 {
	case 3:
		return 3, "Identity & Access Management"
	case 6:
		return 6, "Application Activity"
	}
	return 0, "Uncategorized"
}

func ocsfStatus(s Status) (int, string) {
	switch s {
	case StatusSuccess:
		return 1, "Success"
	case StatusFailure, StatusDenied:
		return 2, "Failure"
	case StatusPending:
		return 99, "Other"
	}
	return 99, "Other"
}

func putIf(m map[string]any, key string, v any) {
	switch t := v.(type) {
	case string:
		if t == "" {
			return
		}
	case int:
		if t == 0 {
			return
		}
	case nil:
		return
	}
	m[key] = v
}

// EncodeOCSF renders e as one OCSF JSON object using the default catalog. See
// Catalog.EncodeOCSF.
func EncodeOCSF(e Event, profile Profile) ([]byte, error) {
	return DefaultCatalog().EncodeOCSF(e, profile)
}

// ocsfProjection is the OCSF classification of one event.
type ocsfProjection struct {
	classUID     int
	className    string
	activityID   int
	activityName string
}

// typeName is the OCSF type_name: the class caption, then the activity caption.
// Activity 99 has the schema caption "Other"; the free-text name stays in
// activity_name.
func (p ocsfProjection) typeName() string {
	if p.activityID == 99 {
		return p.className + ": Other"
	}
	return p.className + ": " + p.activityName
}

// project decides the OCSF class and activity of e. The catalog entry for the
// action decides, not the numbers stored in the event: a record sealed under an
// older mapping is therefore exported with the current, schema-correct numbers,
// while the sealed bytes stay untouched (they remain visible under
// unmapped.fd in the full profile). An action the catalog does not know falls
// back to the stored numbers, because nothing better is available.
func (c *Catalog) project(e Event) ocsfProjection {
	if spec, ok := c.specs[e.Action]; ok {
		return ocsfProjection{spec.ClassUID, spec.ClassName, spec.ActivityID, spec.ActivityName}
	}
	return ocsfProjection{e.ClassUID, e.ClassName, e.ActivityID, e.ActivityName}
}

// EncodeOCSF renders e as one OCSF JSON object. Standard OCSF attributes are
// mapped at the top level, so OCSF consumers work without changes, and only
// attributes the pinned schema defines for the event's class appear there.
// Everything Faithful Directory-specific goes under "unmapped.fd"; in the full
// profile that is the complete fd.audit.v1 envelope, so nothing is lost. Class,
// activity and type come from the catalog entry for the action (see project).
// Output is deterministic: object keys are sorted.
func (c *Catalog) EncodeOCSF(e Event, profile Profile) ([]byte, error) {
	if !profile.Valid() {
		return nil, fmt.Errorf("audit: unknown profile %q", string(profile))
	}
	proj := c.project(e)
	catUID, catName := ocsfCategory(proj.classUID)
	statusID, statusName := ocsfStatus(e.Status)
	minimal := profile == ProfileMinimal
	if minimal {
		var err error
		if e, err = minimalView(e); err != nil {
			return nil, err
		}
	}

	meta := map[string]any{
		"version": OCSFVersion,
		"product": map[string]any{"name": ProductName, "vendor_name": ProductVendor, "version": e.Observer.Version},
		"uid":     e.EventID,
	}
	putIf(meta, "correlation_uid", e.Correlation.CorrelationUID)
	putIf(meta, "logged_time", e.ObservedTime.UnixMilli())

	out := map[string]any{
		"metadata":      meta,
		"category_uid":  catUID,
		"category_name": catName,
		"class_uid":     proj.classUID,
		"class_name":    proj.className,
		"activity_id":   proj.activityID,
		"activity_name": proj.activityName,
		"type_uid":      proj.classUID*100 + proj.activityID,
		"type_name":     proj.typeName(),
		"time":          e.Time.UnixMilli(),
		"severity_id":   e.SeverityID,
		"severity":      e.Severity,
		"status_id":     statusID,
		"status":        statusName,
	}
	putIf(out, "status_code", e.StatusCode)
	if e.DurationMS != nil {
		out["duration"] = *e.DurationMS
	}
	reasons := ocsfClassObjects(out, proj.classUID, c.rulesFor(e.Action), e, minimal)

	var ext any
	if minimal {
		ext = ocsfMinimalExtension(e, !ocsfClassHasActor(proj.classUID))
	} else {
		out["message"] = e.Message
		putIf(out, "status_detail", e.StatusDetail)
		full, err := toGeneric(e)
		if err != nil {
			return nil, err
		}
		ext = full
	}
	unmapped := map[string]any{"fd": ext}
	if len(reasons) > 0 {
		rs := make([]any, len(reasons))
		for i, r := range reasons {
			rs[i] = r
		}
		// The event cannot be a conformant instance of its class. Say so, in
		// a key next to fd so that fd stays exactly the envelope.
		unmapped["fd_projection"] = map[string]any{"ocsf_conformance": "partial", "reasons": rs}
	}
	out["unmapped"] = unmapped
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("audit: encoding OCSF: %w", err)
	}
	return raw, nil
}

// ocsfClassHasActor reports whether the pinned schema gives the class a top-level
// actor attribute. For the classes without one, the minimal extension carries a
// profile-safe actor under unmapped.fd instead.
func ocsfClassHasActor(classUID int) bool {
	switch classUID {
	case 3003, 3005, 3006, 6002:
		return false
	}
	return true
}

// Reasons an export can fail to be a conformant instance of its class (the
// values of unmapped.fd_projection.reasons).
const (
	// ocsfNoGroupTarget: Group Management requires a group, and the event has no group target.
	ocsfNoGroupTarget = "no_group_target"
	// ocsfMemberNotUser: the member added or removed is not a user (a computer,
	// a group, a gMSA). OCSF 1.3.0 has no attribute for such a member: user is a
	// user, and resource is what privileges give access to.
	ocsfMemberNotUser = "member_not_a_user"
	// ocsfNoUserMember: the event names no member (create, delete, update, or a
	// membership event with the member missing). The class needs user or privileges.
	ocsfNoUserMember = "no_user_member"
)

// ocsfClassObjects adds the objects and endpoints the pinned schema defines for
// the class. An attribute the class does not define is never emitted at the top
// level; its content is still in unmapped.fd. It returns the reasons the result
// is not conformant to the class, if any; it never invents an object to hide one.
func ocsfClassObjects(out map[string]any, classUID int, spec Rules, e Event, minimal bool) []string {
	switch classUID {
	case 3001: // Account Change: user is required.
		out["actor"] = ocsfActor(e, minimal)
		ocsfSrcIfPresent(out, e, minimal)
		return ocsfSetSubject(out, e, minimal, spec.ActorIsSubject)
	case 3002: // Authentication: user is required; service or dst_endpoint is required.
		out["actor"] = ocsfActor(e, minimal)
		out["service"] = map[string]any{"name": ProductName}
		ocsfSrcIfPresent(out, e, minimal)
		ocsfDst(out, e, minimal)
		return ocsfSetSubject(out, e, minimal, spec.ActorIsSubject)
	case 3003: // Authorize Session: user is required; exactly one of privileges and group.
		reasons := ocsfSetPrivileges(out, e, minimal)
		ocsfSrcIfPresent(out, e, minimal)
		ocsfDst(out, e, minimal)
		return append(ocsfSetSubject(out, e, minimal, spec.ActorIsSubject), reasons...)
	case 3005: // User Access Management: user and privileges are required.
		reasons := ocsfSetPrivileges(out, e, minimal)
		ocsfSrcIfPresent(out, e, minimal)
		return append(ocsfSetSubject(out, e, minimal, spec.ActorIsSubject), reasons...)
	case 3006: // Group Management: group is required; one of privileges and user is required.
		return ocsfGroupManagement(out, e, minimal)
	case 6002: // Application Lifecycle: app is required.
		out["app"] = map[string]any{"name": ProductName, "vendor_name": ProductVendor, "version": e.Observer.Version}
	case 6003: // API Activity: actor, api and src_endpoint are required.
		out["actor"] = ocsfActor(e, minimal)
		out["api"] = map[string]any{"operation": string(e.Action), "service": map[string]any{"name": ProductName}}
		out["src_endpoint"] = ocsfSrc(e, minimal)
		ocsfDst(out, e, minimal)
		resources := make([]any, 0, len(e.Targets))
		for _, t := range e.Targets {
			r := map[string]any{"type": string(t.Type)}
			putIf(r, "uid", t.UID)
			if !minimal {
				putIf(r, "name", t.Name)
			}
			if _, ok := r["uid"]; !ok && r["name"] == nil { // the schema needs a name or a uid
				id := targetID(t, minimal)
				if id == "" {
					id = ocsfWithheld
				}
				r["uid"] = id
			}
			resources = append(resources, r)
		}
		out["resources"] = resources
	default:
		// A class this build does not know: the common attributes only.
	}
	return nil
}

// ocsfGroupManagement fills Group Management. group is the first group target.
// user is the member that was added or removed, and only that: the first user
// target. The actor is never put in user (this class has no actor attribute;
// the actor is preserved under unmapped.fd). A missing or non-user member leaves
// user out and the export is marked partial.
func ocsfGroupManagement(out map[string]any, e Event, minimal bool) []string {
	var reasons []string
	gi := slices.IndexFunc(e.Targets, func(t Target) bool { return t.Type == TargetGroup })
	if gi >= 0 {
		out["group"] = ocsfGroup(e.Targets[gi], minimal)
	} else {
		reasons = append(reasons, ocsfNoGroupTarget)
	}
	if t, ok := firstTarget(e.Targets, TargetUser); ok {
		out["user"] = ocsfTargetUser(t, minimal)
	} else if slices.ContainsFunc(e.Targets, func(t Target) bool { return t.Type != TargetGroup }) ||
		len(e.Targets) > 1 {
		reasons = append(reasons, ocsfMemberNotUser)
	} else {
		reasons = append(reasons, ocsfNoUserMember)
	}
	ocsfSrcIfPresent(out, e, minimal)
	return reasons
}

func firstTarget(ts []Target, typ TargetType) (Target, bool) {
	for _, t := range ts {
		if t.Type == typ {
			return t, true
		}
	}
	return Target{}, false
}

// targetID is the identifier a target contributes to an OCSF object. The
// minimal profile uses only the uid, which is either not personal or already a
// pseudonym token; the full profile falls back to sid, dn and name.
func targetID(t Target, minimal bool) string {
	if t.UID != "" || minimal {
		return t.UID
	}
	for _, v := range []string{t.SID, t.DN, t.Name} {
		if v != "" {
			return v
		}
	}
	return ""
}

// rulesFor returns the rules of the action, or zero rules for an action the
// catalog does not know.
func (c *Catalog) rulesFor(a Action) Rules {
	if spec, ok := c.specs[a]; ok {
		return spec.Rules
	}
	return Rules{}
}

// Reasons for classes whose OCSF user is the subject of the event.
const (
	// ocsfNoSubjectUser: the event names no user it is about, and the actor is
	// not that user (or is anonymous).
	ocsfNoSubjectUser = "no_subject_user"
	// ocsfNoPrivileges: the event has no target, so there is nothing to list as
	// the privileges that Authorize Session and User Access Management need.
	ocsfNoPrivileges = "no_privileges"
	// ocsfSubjectNotUser: the event is about a target that is not a user (a
	// group, computer or other object), and the actor is not the subject.
	ocsfSubjectNotUser = "subject_not_a_user"
)

// ocsfSetSubject sets user, the subject of the event, for Account Change,
// Authentication, Authorize Session and User Access Management. OCSF describes
// it as the account to authenticate, the account whose password or factor
// changed, or the account that was given privileges; it is never "whoever
// acted". The rule:
//
//  1. The first user target, when there is one.
//  2. Otherwise, for actions flagged ActorIsSubject (the actor signs in, steps
//     up, invokes break-glass or requests access for itself): the person the
//     actor acts on behalf of, or the actor itself unless it is the anonymous
//     caller.
//  3. Otherwise no user, and the returned reason marks the export partial.
func ocsfSetSubject(out map[string]any, e Event, minimal, actorIsSubject bool) []string {
	if t, ok := firstTarget(e.Targets, TargetUser); ok {
		out["user"] = ocsfTargetUser(t, minimal)
		return nil
	}
	if actorIsSubject {
		switch p := e.Actor.OnBehalfOf; {
		case p != nil:
			u := map[string]any{}
			putIf(u, "uid", p.UID)
			if !minimal {
				putIf(u, "name", p.Name)
			}
			out["user"] = ocsfIdentified(u)
			return nil
		case e.Actor.UID != AnonymousActorUID:
			out["user"] = ocsfActorUser(e.Actor, minimal)
			return nil
		}
	}
	if len(e.Targets) > 0 {
		return []string{ocsfSubjectNotUser}
	}
	return []string{ocsfNoSubjectUser}
}

// ocsfTargetUser is the OCSF user object for a user target.
func ocsfTargetUser(t Target, minimal bool) map[string]any {
	u := map[string]any{}
	putIf(u, "uid", targetID(t, minimal))
	if !minimal {
		putIf(u, "name", t.Name)
		putIf(u, "domain", t.Domain)
	}
	return ocsfIdentified(u)
}

// ocsfIdentified makes sure a user object carries one of uid, name or account,
// which the pinned schema requires.
func ocsfIdentified(u map[string]any) map[string]any {
	for _, k := range []string{"uid", "name", "account"} {
		if _, ok := u[k]; ok {
			return u
		}
	}
	u["uid"] = ocsfWithheld
	return u
}

func ocsfGroup(t Target, minimal bool) map[string]any {
	g := map[string]any{}
	id := targetID(t, minimal)
	if id == "" {
		id = ocsfWithheld
	}
	g["uid"] = id
	if !minimal {
		putIf(g, "name", t.Name)
		putIf(g, "domain", t.Domain)
	}
	return g
}

// ocsfSetPrivileges sets privileges for the classes that need it. An event with
// no target has nothing to list, and the export is then marked partial.
func ocsfSetPrivileges(out map[string]any, e Event, minimal bool) []string {
	p := ocsfPrivileges(e, minimal)
	if len(p) == 0 {
		return []string{ocsfNoPrivileges}
	}
	out["privileges"] = p
	return nil
}

// ocsfPrivileges lists what an access event applies to: one "type:id" entry per
// target. Faithful Directory has no separate privilege vocabulary, so the
// target is the entitlement.
func ocsfPrivileges(e Event, minimal bool) []any {
	out := make([]any, 0, len(e.Targets))
	for _, t := range e.Targets {
		id := targetID(t, minimal)
		if id == "" {
			id = ocsfWithheld
		}
		out = append(out, string(t.Type)+":"+id)
	}
	return out
}

func ocsfActorUser(a Actor, minimal bool) map[string]any {
	user := map[string]any{"type": string(a.Type)}
	putIf(user, "uid", a.UID)
	if !minimal {
		putIf(user, "name", a.Name)
		putIf(user, "domain", a.Domain)
	}
	return ocsfIdentified(user)
}

func ocsfActor(e Event, minimal bool) map[string]any {
	actor := map[string]any{"user": ocsfActorUser(e.Actor, minimal)}
	if !minimal && e.Actor.SessionUID != "" {
		actor["session"] = map[string]any{"uid": e.Actor.SessionUID}
	}
	return actor
}

// ocsfSrcIfPresent adds src_endpoint to classes where it is only recommended,
// and only when the event has one.
func ocsfSrcIfPresent(out map[string]any, e Event, minimal bool) {
	if e.SrcEndpoint != nil {
		out["src_endpoint"] = ocsfSrc(e, minimal)
	}
}

// ocsfSrc builds src_endpoint. The pinned schema requires at least one of ip,
// uid, name, hostname and svc_name, so when none is left (the minimal profile
// removed them, or the event has no source) it names the origin: this node for
// system and workflow actors, a withheld marker when the minimal profile
// removed the address, and "unknown" otherwise.
func ocsfSrc(e Event, minimal bool) map[string]any {
	src := map[string]any{}
	if s := e.SrcEndpoint; s != nil {
		putIf(src, "ip", s.IP)
		putIf(src, "port", s.Port)
		if !minimal {
			putIf(src, "hostname", s.Hostname)
			putIf(src, "uid", s.DeviceID)
		}
	}
	for _, k := range []string{"ip", "uid", "name", "hostname", "svc_name"} {
		if _, ok := src[k]; ok {
			return src
		}
	}
	switch {
	case e.SrcEndpoint != nil:
		src["name"] = ocsfWithheld
	case e.Actor.Type == ActorSystem || e.Actor.Type == ActorWorkflow:
		src["name"] = e.Observer.NodeID
		src["svc_name"] = ProductName
	default:
		src["name"] = "unknown"
	}
	return src
}

func ocsfDst(out map[string]any, e Event, minimal bool) {
	if d := e.DstEndpoint; d != nil {
		dst := map[string]any{}
		putIf(dst, "ip", d.IP)
		putIf(dst, "svc_name", d.Service)
		if !minimal {
			putIf(dst, "hostname", d.Hostname)
		}
		if len(dst) == 0 {
			dst["svc_name"] = ocsfWithheld
		}
		out["dst_endpoint"] = dst
	}
}

func ocsfMinimalExtension(e Event, withActor bool) map[string]any {
	targets := make([]any, 0, len(e.Targets))
	for _, t := range e.Targets {
		m := map[string]any{"type": string(t.Type)}
		putIf(m, "uid", t.UID)
		if len(t.Classification) > 0 {
			cl := make([]any, len(t.Classification))
			for i, c := range t.Classification {
				cl[i] = string(c)
			}
			m["classification"] = cl
		}
		targets = append(targets, m)
	}
	ids := make([]any, len(e.Compliance))
	for i, c := range e.Compliance {
		ids[i] = c
	}
	fd := map[string]any{
		"schema":        e.Schema,
		"event_id":      e.EventID,
		"action":        string(e.Action),
		"decision":      string(e.Authorization.Decision),
		fieldTargets:    targets,
		"compliance":    ids,
		"integrity":     map[string]any{"seq": e.Integrity.Seq, "hash": e.Integrity.Hash},
		"pseudonymized": e.Privacy.Pseudonymized,
	}
	putIf(fd, "tier", e.Actor.Tier)
	if withActor {
		// For classes with no OCSF actor attribute. After minimalView, uid is
		// present only when it is already a pseudonym token.
		actor := map[string]any{"type": string(e.Actor.Type)}
		putIf(actor, "uid", e.Actor.UID)
		fd["actor"] = actor
	}
	return fd
}
