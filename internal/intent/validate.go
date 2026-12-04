// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on untrusted input.
const (
	MaxInputBytes  = 64 << 10
	maxSentence    = 1000
	maxOwner       = 128
	maxEffects     = 32
	maxEffectLen   = 500
	maxRules       = 32
	maxScopes      = 16
	maxActions     = 32
	maxConditions  = 16
	maxRoles       = 16
	maxApprovals   = 10
	maxLiteral     = 128
	maxIdentifier  = 128
	maxStringValue = 256
)

var (
	idPattern       = regexp.MustCompile(`^INT-\d{3,6}$`)
	typePattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*$`)
	attrPattern     = regexp.MustCompile(`^(principal|resource|context)(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
	durationPattern = regexp.MustCompile(`^([0-9]{1,4}d)?([0-9]{1,4}h)?([0-9]{1,4}m)?([0-9]{1,4}s)?([0-9]{1,4}ms)?$`)
)

// reserved lists Cedar keywords that cannot be used as bare identifiers.
var reserved = map[string]bool{
	"true": true, "false": true, "if": true, "then": true, "else": true, "in": true, "is": true,
	"like": true, "has": true, "principal": true, "action": true, "resource": true, "context": true,
	"permit": true, "forbid": true, "when": true, "unless": true,
}

// ValidIntentID reports whether id has the form INT-014.
func ValidIntentID(id string) bool { return idPattern.MatchString(id) }

// text checks free text: valid UTF-8, no control characters, no invisible or
// bidirectional formatting characters (which can disguise what an approver
// reads), within the length limit.
func text(field, s string, limit int, required bool) error {
	if required && strings.TrimSpace(s) == "" {
		return invalid(field, "is required")
	}
	if utf8.RuneCountInString(s) > limit {
		return invalid(field, "is longer than %d characters", limit)
	}
	if !utf8.ValidString(s) {
		return invalid(field, "is not valid UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return invalid(field, "contains a control or invisible character")
		}
	}
	return nil
}

func typeName(field, s string) error {
	if len(s) > maxIdentifier || !typePattern.MatchString(s) {
		return invalid(field, "%q is not a valid entity type", s)
	}
	for seg := range strings.SplitSeq(s, "::") {
		if reserved[seg] {
			return invalid(field, "%q uses a reserved word", s)
		}
	}
	return nil
}

func uniqueStrings(field string, list []string, limit int, required bool) error {
	if required && len(list) == 0 {
		return invalid(field, "needs at least one entry")
	}
	if len(list) > limit {
		return invalid(field, "has more than %d entries", limit)
	}
	seen := map[string]bool{}
	for _, s := range list {
		if err := text(field, s, maxLiteral, true); err != nil {
			return err
		}
		if seen[s] {
			return invalid(field, "duplicate entry %q", s)
		}
		seen[s] = true
	}
	return nil
}

// Validate checks an intent's content. It does not look at lifecycle fields.
func (i *Intent) Validate() error {
	if !idPattern.MatchString(i.ID) {
		return invalid("id", "%q does not match INT-nnn", i.ID)
	}
	if i.Version < 1 {
		return invalid("version", "must be at least 1")
	}
	if err := text("sentence", i.Sentence, maxSentence, true); err != nil {
		return err
	}
	if err := text("owner", i.Owner, maxOwner, true); err != nil {
		return err
	}
	if len(i.Effects) > maxEffects {
		return invalid("effects", "has more than %d entries", maxEffects)
	}
	for _, e := range i.Effects {
		if err := text("effects", e, maxEffectLen, true); err != nil {
			return err
		}
	}
	if err := validateGoverns(i.Governs); err != nil {
		return err
	}
	if i.CreatedAt.IsZero() {
		return invalid("created_at", "is required")
	}
	if len(i.Rules) == 0 || len(i.Rules) > maxRules {
		return invalid("rules", "needs between 1 and %d rules", maxRules)
	}
	for n, r := range i.Rules {
		if err := r.validate(fmt.Sprintf("rules[%d]", n)); err != nil {
			return err
		}
	}
	return nil
}

func (r Rule) validate(p string) error {
	for _, check := range []func(string) error{
		r.validateEffectAndPrincipal, r.validateActionsAndResource, r.validateConditionSets,
		r.validateApprovals, r.validateRequirements,
	} {
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}

func (r Rule) validateEffectAndPrincipal(p string) error {
	switch r.Effect {
	case "", EffectPermit, EffectForbid:
	default:
		return invalid(p+".effect", "%q is not permit or forbid", r.Effect)
	}
	if r.PrincipalRole != "" {
		if err := text(p+".principal_role", r.PrincipalRole, maxLiteral, true); err != nil {
			return err
		}
	}
	if r.PrincipalType != "" {
		return typeName(p+".principal_type", r.PrincipalType)
	}
	return nil
}

func (r Rule) validateActionsAndResource(p string) error {
	if err := uniqueStrings(p+".actions", r.Actions, maxActions, true); err != nil {
		return err
	}
	if r.ResourceType != "" {
		if err := typeName(p+".resource_type", r.ResourceType); err != nil {
			return err
		}
	}
	if r.ResourceID != "" {
		if r.ResourceType == "" {
			return invalid(p+".resource_id", "needs a resource_type")
		}
		return text(p+".resource_id", r.ResourceID, maxLiteral, true)
	}
	return nil
}

func (r Rule) validateConditionSets(p string) error {
	for _, set := range []struct {
		name  string
		conds []Condition
	}{{".conditions", r.Conditions}, {".unless", r.Unless}} {
		if len(set.conds) > maxConditions {
			return invalid(p+set.name, "has more than %d conditions", maxConditions)
		}
		for n, c := range set.conds {
			if err := c.validate(fmt.Sprintf("%s%s[%d]", p, set.name, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r Rule) validateApprovals(p string) error {
	if r.Approvals == nil {
		return nil
	}
	a := r.Approvals
	if a.Count < 1 || a.Count > maxApprovals {
		return invalid(p+".approvals.count", "must be between 1 and %d", maxApprovals)
	}
	return uniqueStrings(p+".approvals.roles", a.Roles, maxRoles, false)
}

func (r Rule) validateRequirements(p string) error {
	if r.MaxDuration != "" && !durationPattern.MatchString(r.MaxDuration) {
		return invalid(p+".max_duration", "%q is not a duration such as 4h or 1d12h", r.MaxDuration)
	}
	if r.Effect == EffectForbid &&
		(r.Approvals != nil || r.MaxDuration != "" || r.RequireVerification || r.RequireStepUp || r.RequireTicket) {
		return invalid(p, "a forbid rule cannot carry approval, duration or verification requirements; use unless")
	}
	return nil
}

func (c Condition) validate(p string) error {
	if err := c.validateOperands(p); err != nil {
		return err
	}
	return c.validateOperator(p)
}

// validateOperands checks the attribute, the optional reference and the
// optional literal value.
func (c Condition) validateOperands(p string) error {
	if len(c.Attribute) > maxIdentifier || !attrPattern.MatchString(c.Attribute) {
		return invalid(p+".attribute", "%q is not principal.x, resource.x or context.x", c.Attribute)
	}
	if err := checkAttrWords(p+".attribute", c.Attribute); err != nil {
		return err
	}
	if c.Ref != "" {
		if len(c.Ref) > maxIdentifier || !attrPattern.MatchString(c.Ref) {
			return invalid(p+".ref", "%q is not an attribute reference", c.Ref)
		}
		if err := checkAttrWords(p+".ref", c.Ref); err != nil {
			return err
		}
	}
	if c.Value == nil {
		return nil
	}
	if !c.Value.valid() {
		return invalid(p+".value", "is empty")
	}
	if c.Value.kind == kindString {
		return text(p+".value", c.Value.s, maxStringValue, false)
	}
	return nil
}

// validateOperator checks that the operator fits the operands present.
func (c Condition) validateOperator(p string) error {
	hasRef, hasValue := c.Ref != "", c.Value != nil
	switch c.Op {
	case "":
		if hasValue || hasRef {
			return invalid(p, "a bare boolean attribute takes no value or ref")
		}
	case OpEq, OpNe, OpContains:
		if hasValue == hasRef {
			return invalid(p, "needs exactly one of value or ref")
		}
	case OpLt, OpLe, OpGt, OpGe:
		if hasRef || !hasValue {
			return invalid(p, "ordering comparisons need an integer value")
		}
		if _, ok := c.Value.IsLong(); !ok {
			return invalid(p+".value", "ordering comparisons need an integer")
		}
	default:
		return invalid(p+".op", "%q is not a supported operator", c.Op)
	}
	return nil
}

func checkAttrWords(field, attr string) error {
	for _, seg := range strings.Split(attr, ".")[1:] {
		if reserved[seg] {
			return invalid(field, "%q uses a reserved word", attr)
		}
	}
	return nil
}

func validateGoverns(governs []Scope) error {
	if len(governs) > maxScopes {
		return invalid("governs", "has more than %d entries", maxScopes)
	}
	for n, sc := range governs {
		p := fmt.Sprintf("governs[%d]", n)
		if err := uniqueStrings(p+".actions", sc.Actions, maxActions, true); err != nil {
			return err
		}
		if sc.ResourceType != "" {
			if err := typeName(p+".resource_type", sc.ResourceType); err != nil {
				return err
			}
		}
	}
	return nil
}
