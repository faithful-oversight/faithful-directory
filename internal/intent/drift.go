// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

// Object is a directory object reachable through a grant.
type Object struct {
	DN   string
	Type string // entity type, such as "Person"; empty when unknown
	Tier int    // administrative tier; 0 is the most privileged
}

// Grant is one standing permission observed in the directory, for example
// "HD-Operators holds Reset Password on OU=Admins". Roles are the intent
// roles the principal belongs to, as resolved by the integration layer.
type Grant struct {
	Principal string
	Roles     []string
	Action    string // intent action vocabulary, such as "reset"
	Right     string // directory wording, such as "Reset Password"
	Scope     string // where the grant applies, such as "OU=Admins,DC=hq"
	Objects   []Object
}

// DirectoryState supplies observed grants. Implementations read the live
// directory; tests use fakes.
type DirectoryState interface {
	Grants(ctx context.Context) ([]Grant, error)
}

// ProposedFix is a flight plan stub for the integration layer to turn into a
// real flight (it carries no ID, actor or timestamps).
type ProposedFix struct {
	Title string
	Kind  flight.Kind
	Plan  []flight.Step
}

// Drift is a place where the directory disagrees with an intent.
type Drift struct {
	IntentID      string
	IntentVersion int
	Description   string
	Objects       []string
	ProposedFix   ProposedFix
}

// CheckDrift compares observed grants with the intent and returns every
// disagreement, ordered by principal, scope and action.
//
// An object reachable through a grant is governed by the intent when some
// permit rule names the grant's role and action, or when the grant's action
// (and the object's type) falls inside the Governs scopes (by default the
// actions and resource types of the permit rules); the latter
// catches principals the intent never names. An object is drift when either
//
//   - a forbid rule covers it (governed or not): the rule's role (if any), action and resource
//     type match and its resource.tier conditions hold. Anything that cannot
//     be checked against a standing grant (other resource attributes, named
//     resources, principal types, exceptions in unless) is treated as
//     holding, because unknown is never a pass; or
//   - it is governed and no permit rule allows it: a permit rule whose role is absent or among
//     the grant's roles, which lists the action, whose resource type and
//     resource.tier conditions match the object, and which does not demand
//     per-request approvals or a time limit (a standing grant would bypass
//     them). Unverifiable resource conditions count as not matched.
//
// Principal and context conditions are enforced at request time and are
// ignored here.
func CheckDrift(ctx context.Context, in *Intent, st DirectoryState) ([]Drift, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	grants, err := st.Grants(ctx)
	if err != nil {
		return nil, fmt.Errorf("intent: reading directory grants: %w", err)
	}
	var out []Drift
	for _, g := range grants {
		var bad []Object
		forbidden := 0
		for _, o := range g.Objects {
			switch {
			case forbidCovers(in, g, o):
				bad = append(bad, o)
				forbidden++
			case governed(in, g, o) && !permitted(in, g, o):
				bad = append(bad, o)
			}
		}
		if len(bad) > 0 {
			out = append(out, newDrift(in, g, bad, forbidden))
		}
	}
	key := func(d Drift) string {
		p := d.ProposedFix.Plan[0].Params
		return p["principal"] + "\x00" + p["scope"] + "\x00" + p["action"]
	}
	sort.SliceStable(out, func(a, b int) bool { return key(out[a]) < key(out[b]) })
	for i := range out {
		out[i].ProposedFix.Plan[0].ID = fmt.Sprintf("revoke-%d", i+1)
	}
	return out, nil
}

// effectiveGoverns returns the declared Governs scopes, or, when the intent
// declares none, the union of (actions, resource type) of its permit rules, so
// that principals the intent never names are checked by default.
func effectiveGoverns(in *Intent) []Scope {
	if len(in.Governs) > 0 {
		return in.Governs
	}
	var out []Scope
	for _, r := range in.Rules {
		if r.Effect != EffectForbid {
			out = append(out, Scope{Actions: r.Actions, ResourceType: r.ResourceType})
		}
	}
	return out
}

func governed(in *Intent, g Grant, o Object) bool {
	for _, r := range in.Rules {
		if r.Effect != EffectForbid && r.PrincipalRole != "" && has(g.Roles, r.PrincipalRole) && has(r.Actions, g.Action) {
			return true
		}
	}
	for _, sc := range effectiveGoverns(in) {
		if has(sc.Actions, g.Action) && (sc.ResourceType == "" || o.Type == "" || o.Type == sc.ResourceType) {
			return true
		}
	}
	return false
}

func forbidCovers(in *Intent, g Grant, o Object) bool {
	for _, r := range in.Rules {
		if r.Effect != EffectForbid || !has(r.Actions, g.Action) {
			continue
		}
		if r.PrincipalRole != "" && !has(g.Roles, r.PrincipalRole) {
			continue
		}
		if r.ResourceType != "" && o.Type != "" && o.Type != r.ResourceType {
			continue
		}
		if forbidConditionsMayHold(r, o) {
			return true
		}
	}
	return false
}

// forbidConditionsMayHold is true unless a resource.tier condition is known
// not to hold for the object.
func forbidConditionsMayHold(r Rule, o Object) bool {
	for _, c := range r.Conditions {
		if c.Attribute == "resource.tier" && c.Value != nil {
			if _, ok := c.Value.IsLong(); ok && !tierHolds(c, o) {
				return false
			}
		}
	}
	return true
}

func permitted(in *Intent, g Grant, o Object) bool {
	for _, r := range in.Rules {
		if r.Effect == EffectForbid || !has(r.Actions, g.Action) {
			continue
		}
		if r.PrincipalRole != "" && !has(g.Roles, r.PrincipalRole) {
			continue
		}
		if standingAllows(r, o) {
			return true
		}
	}
	return false
}

func has(list []string, s string) bool {
	return slices.Contains(list, s)
}

func standingAllows(r Rule, o Object) bool {
	if r.Approvals != nil || r.MaxDuration != "" {
		return false
	}
	if r.ResourceType != "" && (o.Type == "" || o.Type != r.ResourceType) {
		return false
	}
	if r.ResourceID != "" {
		return false // a named resource is not an object set a grant can cover
	}
	for _, c := range r.Conditions {
		if !strings.HasPrefix(c.Attribute, "resource.") {
			continue
		}
		if !tierHolds(c, o) {
			return false
		}
	}
	for _, c := range r.Unless {
		if strings.HasPrefix(c.Attribute, "resource.") {
			return false // exception on an unobservable attribute: unknown
		}
	}
	return true
}

// tierHolds evaluates a resource condition; anything but a numeric comparison
// of resource.tier against a literal is unknown and does not hold.
func tierHolds(c Condition, o Object) bool {
	if c.Attribute != "resource.tier" || c.Value == nil {
		return false
	}
	n, ok := c.Value.IsLong()
	if !ok {
		return false
	}
	t := int64(o.Tier)
	switch c.Op {
	case OpEq:
		return t == n
	case OpNe:
		return t != n
	case OpLt:
		return t < n
	case OpLe:
		return t <= n
	case OpGt:
		return t > n
	case OpGe:
		return t >= n
	}
	return false
}

func newDrift(in *Intent, g Grant, bad []Object, forbidden int) Drift {
	tiers := map[int]int{}
	for _, o := range bad {
		tiers[o.Tier]++
	}
	keys := make([]int, 0, len(tiers))
	for k := range tiers {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("tier %d: %d", k, tiers[k])
	}
	right := g.Right
	if right == "" {
		right = g.Action
	}
	title := fmt.Sprintf("Remove '%s' for %s on %s", right, g.Principal, g.Scope)
	params := map[string]string{"principal": g.Principal, "action": g.Action, "right": right, "scope": g.Scope}
	inverse := map[string]string{"principal": g.Principal, "action": g.Action, "right": right, "scope": g.Scope}
	note := ""
	if forbidden > 0 {
		note = fmt.Sprintf(" %d of them are covered by a forbid rule.", forbidden)
	}
	return Drift{
		IntentID: in.ID, IntentVersion: in.Version,
		Description: fmt.Sprintf("The directory lets %s %s on %s, which includes %d object(s) that %s version %d does not allow it to reach (%s). That grant is not in this intent.",
			g.Principal, right, g.Scope, len(bad), in.ID, in.Version, strings.Join(parts, ", ")) + note,
		Objects: []string{g.Scope, g.Principal},
		ProposedFix: ProposedFix{
			Title: title,
			Kind:  flight.KindPosture,
			Plan: []flight.Step{{
				Description: title, Target: g.Scope,
				Operation: "revoke-grant", Params: params,
				InverseOp: "restore-grant", InverseParams: inverse,
				Canary: true,
			}},
		},
	}
}
