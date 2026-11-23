// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"context"
	"fmt"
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
// A grant is in the intent's scope when some permit rule names one of the
// grant's roles and the grant's action. Each object reachable through such a
// grant must be allowed by a permit rule that a standing grant can satisfy:
// the rule's resource type and resource.tier conditions must match the
// object, and the rule must not demand per-request approvals or a time limit
// (a standing grant would bypass them). Conditions on any other resource
// attribute cannot be checked against a grant, and unknown is never a pass, so
// they count as not matched. Principal and context conditions are enforced
// at request time and are ignored here.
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
		rules := inScopeRules(in, g)
		if len(rules) == 0 {
			continue
		}
		var bad []Object
		for _, o := range g.Objects {
			if !allowedByAny(rules, o) {
				bad = append(bad, o)
			}
		}
		if len(bad) == 0 {
			continue
		}
		out = append(out, newDrift(in, g, bad))
	}
	sort.SliceStable(out, func(a, b int) bool {
		return out[a].ProposedFix.Plan[0].Params["principal"]+"\x00"+out[a].ProposedFix.Plan[0].Params["scope"]+"\x00"+out[a].ProposedFix.Plan[0].Params["action"] <
			out[b].ProposedFix.Plan[0].Params["principal"]+"\x00"+out[b].ProposedFix.Plan[0].Params["scope"]+"\x00"+out[b].ProposedFix.Plan[0].Params["action"]
	})
	for i := range out {
		out[i].ProposedFix.Plan[0].ID = fmt.Sprintf("revoke-%d", i+1)
	}
	return out, nil
}

func inScopeRules(in *Intent, g Grant) []Rule {
	var out []Rule
	for _, r := range in.Rules {
		if r.Effect == EffectForbid || r.PrincipalRole == "" || !has(g.Roles, r.PrincipalRole) || !has(r.Actions, g.Action) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func allowedByAny(rules []Rule, o Object) bool {
	for _, r := range rules {
		if standingAllows(r, o) {
			return true
		}
	}
	return false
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

func newDrift(in *Intent, g Grant, bad []Object) Drift {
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
	return Drift{
		IntentID: in.ID, IntentVersion: in.Version,
		Description: fmt.Sprintf("The directory lets %s %s on %s, which includes %d object(s) that %s version %d does not allow it to reach (%s). That grant is not in this intent.",
			g.Principal, right, g.Scope, len(bad), in.ID, in.Version, strings.Join(parts, ", ")),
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
