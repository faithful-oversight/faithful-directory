// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Action is a Faithful Directory verb, dotted, for example "group.member.add".
type Action string

// Severity levels (OCSF severity_id).
const (
	SeverityInformational = 1
	SeverityLow           = 2
	SeverityMedium        = 3
	SeverityHigh          = 4
	SeverityCritical      = 5
)

var severityNames = map[int]string{
	SeverityInformational: "Informational",
	SeverityLow:           "Low",
	SeverityMedium:        "Medium",
	SeverityHigh:          "High",
	SeverityCritical:      "Critical",
}

// SeverityName returns the OCSF caption for a severity id, or "" if unknown.
func SeverityName(id int) string { return severityNames[id] }

// TargetsRule says whether an action must name targets.
type TargetsRule int

// Targets rules.
const (
	// TargetsRequired means at least one target is needed.
	TargetsRequired TargetsRule = iota
	// TargetsOptional is for system events that may touch no object.
	TargetsOptional
)

// ChangesRule says whether an action carries attribute changes.
type ChangesRule int

// Changes rules.
const (
	// ChangesOptional allows changes but does not demand them.
	ChangesOptional ChangesRule = iota
	// ChangesRequired demands at least one change when status is success.
	ChangesRequired
	// ChangesForbidden is for actions that modify nothing, such as reads.
	ChangesForbidden
)

// Rules are the per-action required-field rules enforced by Validate. They are
// data: extend them by cloning the catalog and replacing a spec.
type Rules struct {
	// ActorTypes lists permitted actor types; empty means any.
	ActorTypes []ActorType
	// Statuses lists permitted statuses; empty means any.
	Statuses []Status
	// Targets says whether targets are required.
	Targets TargetsRule
	// TargetTypes lists permitted target types; empty means any.
	TargetTypes []TargetType
	// RequireTargetTypes lists target types that must each appear at least
	// once. The OCSF projection needs them: Group Management requires a group
	// object, so a new group.member.* event without a group target is refused.
	// The rule applies to Validate only, never to ValidateSealed.
	RequireTargetTypes []TargetType
	// Changes says whether changes are required or forbidden.
	Changes ChangesRule
	// ActorIsSubject says the actor is the account the OCSF user attribute
	// describes when the event names no user target: the account that signs in
	// or out, steps up, invokes break-glass or requests access for itself. Every
	// other action never reports the actor as the user (see audit-events 6.1).
	ActorIsSubject bool
	// Unauthenticated lets a user actor carry no auth block, for events that
	// happen before authentication succeeds: a failed sign-in, or a request
	// rejected before it was authenticated. See AnonymousActor.
	Unauthenticated bool
	// SrcOptional waives src_endpoint for human or API actors, for events
	// whose origin is genuinely unknown, such as external directory changes.
	SrcOptional bool
	// SecretAction marks actions on secrets: every target must be classified
	// secret and no change may carry before or after values.
	SecretAction bool
	// HelpDeskVerification requires authorization.verification when the actor
	// acts on behalf of someone or holds the help desk role, and requires a
	// passing result when the action succeeds.
	HelpDeskVerification bool
	// ApprovalsOnAllow requires approvals when authorization.decision is allow.
	ApprovalsOnAllow bool
	// BreakGlass requires authorization.break_glass to be true.
	BreakGlass bool
	// FlightRequired requires correlation.flight_id.
	FlightRequired bool
	// FlightStageRequired requires correlation.flight_stage as well.
	FlightStageRequired bool
	// DataSubjectsRequired requires privacy.data_subjects.
	DataSubjectsRequired bool
	// DstRequired requires dst_endpoint when the action reached a remote
	// system, that is when status is success or failure. A request denied
	// before it left Faithful Directory has no remote system.
	DstRequired bool
	// DurationRequired requires duration_ms under the same condition.
	DurationRequired bool
	// BytesOutRequired requires bytes_out on success (bulk reads, exports).
	BytesOutRequired bool
	// FailureRequired requires the failure object (logging and connector failures).
	FailureRequired bool
	// RestoredRequired additionally requires failure.restored_at.
	RestoredRequired bool
	// SelfService requires every target to be the actor.
	SelfService bool
	// ClassifiedAny requires every target to carry at least one of these classifications.
	ClassifiedAny []Classification
	// HoldRequired requires privacy.hold_id.
	HoldRequired bool
	// IncidentRequired requires correlation.incident_id.
	IncidentRequired bool
	// JustificationRequired requires authorization.justification.
	JustificationRequired bool
	// PrivacyRequest requires the privacy_request object: "access" or
	// "delete" fix its type to that value, "any" accepts every type.
	PrivacyRequest string
	// RetentionLocked requires privacy.retention_class to equal the catalog
	// value, for records with a legal minimum such as privacy requests.
	RetentionLocked bool
}

// ActionSpec is one catalog entry: OCSF mapping, defaults, rules and the
// compliance controls the action supports.
type ActionSpec struct {
	Action         Action
	Group          string
	Title          string
	ClassUID       int
	ClassName      string
	ActivityID     int
	ActivityName   string
	Severity       int
	Purpose        string
	RetentionClass string
	Rules          Rules
	// Compliance lists control IDs from the control table in
	// compliance_controls.go. Entries are sorted and unique.
	Compliance []string
}

func (s ActionSpec) clone() ActionSpec {
	s.Rules.ActorTypes = append([]ActorType(nil), s.Rules.ActorTypes...)
	s.Rules.Statuses = append([]Status(nil), s.Rules.Statuses...)
	s.Rules.TargetTypes = append([]TargetType(nil), s.Rules.TargetTypes...)
	s.Rules.RequireTargetTypes = append([]TargetType(nil), s.Rules.RequireTargetTypes...)
	s.Rules.ClassifiedAny = append([]Classification(nil), s.Rules.ClassifiedAny...)
	s.Compliance = append([]string(nil), s.Compliance...)
	return s
}

// Catalog is the set of actions this deployment audits, with the secret
// attribute set that Validate enforces. The default catalog covers spec
// section 4; Clone it to extend or correct entries.
type Catalog struct {
	specs       map[Action]ActionSpec
	secretAttrs map[string]struct{}
}

var (
	defaultCatalogOnce sync.Once
	defaultCatalog     *Catalog
)

// DefaultCatalog returns the shared catalog of spec section 4. Treat it as
// read-only; call Clone before changing anything.
func DefaultCatalog() *Catalog {
	defaultCatalogOnce.Do(func() {
		c, err := NewCatalog(defaultSpecs(), DefaultSecretAttributes())
		if err != nil {
			// The data tables are compiled in and covered by tests; failing
			// here means a programming error caught on first use.
			defaultCatalog = &Catalog{specs: map[Action]ActionSpec{}, secretAttrs: map[string]struct{}{}}
			return
		}
		defaultCatalog = c
	})
	return defaultCatalog
}

// NewCatalog builds a catalog from specs and a secret attribute set. It
// rejects duplicate actions and malformed specs.
func NewCatalog(specs []ActionSpec, secretAttrs []string) (*Catalog, error) {
	c := &Catalog{specs: make(map[Action]ActionSpec, len(specs)), secretAttrs: map[string]struct{}{}}
	for _, a := range secretAttrs {
		c.secretAttrs[NormalizeAttribute(a)] = struct{}{}
	}
	for _, s := range specs {
		if err := c.Set(s); err != nil {
			return nil, err
		}
	}
	if len(c.specs) != len(specs) {
		return nil, errors.New("audit: duplicate action in catalog")
	}
	return c, nil
}

// Set adds or replaces a spec after checking it is well formed.
func (c *Catalog) Set(s ActionSpec) error {
	if s.Action == "" || strings.TrimSpace(string(s.Action)) != string(s.Action) {
		return fmt.Errorf("audit: invalid action name %q", s.Action)
	}
	if SeverityName(s.Severity) == "" {
		return fmt.Errorf("audit: action %s has invalid severity %d", s.Action, s.Severity)
	}
	if s.ClassUID == 0 || s.ClassName == "" || s.ActivityID < 0 || s.ActivityName == "" {
		return fmt.Errorf("audit: action %s has incomplete OCSF mapping", s.Action)
	}
	ids := append([]string(nil), s.Compliance...)
	sort.Strings(ids)
	ids = uniqueStrings(ids)
	for _, id := range ids {
		if !ValidControlID(id) {
			return fmt.Errorf("audit: action %s has malformed control id %q", s.Action, id)
		}
	}
	s.Compliance = ids
	c.specs[s.Action] = s.clone()
	return nil
}

// AddCompliance appends control IDs to an action's mapping.
func (c *Catalog) AddCompliance(a Action, ids ...string) error {
	s, ok := c.specs[a]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownAction, a)
	}
	s.Compliance = append(append([]string(nil), s.Compliance...), ids...)
	return c.Set(s)
}

// AddSecretAttributes extends the attribute names Validate requires to be redacted.
func (c *Catalog) AddSecretAttributes(names ...string) {
	for _, n := range names {
		c.secretAttrs[NormalizeAttribute(n)] = struct{}{}
	}
}

// IsSecretAttribute reports whether name (case-insensitive) is in the secret set.
func (c *Catalog) IsSecretAttribute(name string) bool {
	_, ok := c.secretAttrs[NormalizeAttribute(name)]
	return ok || CredentialLikeAttribute(name)
}

// Clone returns an independent copy.
func (c *Catalog) Clone() *Catalog {
	n := &Catalog{specs: make(map[Action]ActionSpec, len(c.specs)), secretAttrs: make(map[string]struct{}, len(c.secretAttrs))}
	for k, v := range c.specs {
		n.specs[k] = v.clone()
	}
	for k := range c.secretAttrs {
		n.secretAttrs[k] = struct{}{}
	}
	return n
}

// Lookup returns a copy of the spec for a.
func (c *Catalog) Lookup(a Action) (ActionSpec, bool) {
	s, ok := c.specs[a]
	if !ok {
		return ActionSpec{}, false
	}
	return s.clone(), true
}

// Actions returns every action in the catalog, sorted.
func (c *Catalog) Actions() []Action {
	out := make([]Action, 0, len(c.specs))
	for a := range c.specs {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

func uniqueStrings(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
