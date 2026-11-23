// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faithful-oversight/faithful-directory/internal/flight"
)

type fakeState struct {
	grants []Grant
	err    error
}

func (f fakeState) Grants(context.Context) ([]Grant, error) { return f.grants, f.err }

func person(dn string, tier int) Object { return Object{DN: dn, Type: "Person", Tier: tier} }

// admins mirrors the concept data: OU=Admins holds three Domain Admin accounts.
func admins() []Object {
	return []Object{
		person("CN=da-okafor,OU=Admins,DC=hq", 0),
		person("CN=da-lee,OU=Admins,DC=hq", 0),
		person("CN=da-chen,OU=Admins,DC=hq", 0),
	}
}

func TestDriftINT014HelpDeskCanResetDomainAdmins(t *testing.T) {
	t.Parallel()
	in := load(t, "INT-014")
	st := fakeState{grants: []Grant{
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "reset", Right: "Reset Password", Scope: "OU=Admins,DC=hq", Objects: admins()},
		// A compliant grant on Tier 2 people: no drift.
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "reset", Right: "Reset Password", Scope: "OU=Staff,DC=hq",
			Objects: []Object{person("CN=jdoe,OU=Staff,DC=hq", 2), person("CN=asmith,OU=Staff,DC=hq", 2)}},
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "unlock", Right: "Unlock Account", Scope: "OU=Staff,DC=hq",
			Objects: []Object{person("CN=jdoe,OU=Staff,DC=hq", 2)}},
		// Not in this intent's scope: different role, different action.
		{Principal: "Backup-Operators", Roles: []string{"backup"}, Action: "reset", Scope: "OU=Admins,DC=hq", Objects: admins()},
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "readLogs", Scope: "OU=Admins,DC=hq", Objects: admins()},
	}}
	got, err := CheckDrift(context.Background(), in, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want one drift, got %d: %+v", len(got), got)
	}
	d := got[0]
	if d.IntentID != "INT-014" || d.IntentVersion != 12 {
		t.Fatalf("%+v", d)
	}
	want := "The directory lets HD-Operators Reset Password on OU=Admins,DC=hq, which includes 3 object(s) that INT-014 version 12 does not allow it to reach (tier 0: 3). That grant is not in this intent."
	if d.Description != want {
		t.Fatalf("description:\n got %s\nwant %s", d.Description, want)
	}
	if strings.Join(d.Objects, "|") != "OU=Admins,DC=hq|HD-Operators" {
		t.Fatalf("objects: %v", d.Objects)
	}
	fix := d.ProposedFix
	if fix.Title != "Remove 'Reset Password' for HD-Operators on OU=Admins,DC=hq" || fix.Kind != flight.KindPosture || len(fix.Plan) != 1 {
		t.Fatalf("fix: %+v", fix)
	}
	step := fix.Plan[0]
	if step.ID != "revoke-1" || step.Operation != "revoke-grant" || step.Target != "OU=Admins,DC=hq" || step.InverseOp != "restore-grant" || !step.Canary {
		t.Fatalf("step: %+v", step)
	}
	if step.Params["principal"] != "HD-Operators" || step.Params["scope"] != "OU=Admins,DC=hq" || step.Params["action"] != "reset" {
		t.Fatalf("params: %v", step.Params)
	}
	// The stub is directly usable as a flight plan.
	spec := flight.Spec{ID: "FLT-2000", Kind: fix.Kind, Title: fix.Title, IntentID: d.IntentID, IntentVersion: d.IntentVersion,
		Plan: fix.Plan, Gates: []flight.Gate{{Name: "Auth failures", Metric: "auth_fail", Comparator: flight.LE, Limit: 2}},
		WatchWindow: 900_000_000_000, CreatedBy: "posture-engine"}
	if _, err := flight.New(spec, now); err != nil {
		t.Fatalf("proposed fix is not a valid flight: %v", err)
	}
}

func TestDriftMixedScopeOnlyCountsOffendingObjects(t *testing.T) {
	t.Parallel()
	in := load(t, "INT-014")
	objs := append(admins(), person("CN=jdoe,OU=Mixed,DC=hq", 2), person("CN=ops1,OU=Mixed,DC=hq", 1))
	got, err := CheckDrift(context.Background(), in, fakeState{grants: []Grant{
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "reset", Scope: "DC=hq", Objects: objs},
	}})
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	if !strings.Contains(got[0].Description, "4 object(s)") || !strings.Contains(got[0].Description, "tier 0: 3, tier 1: 1") {
		t.Fatal(got[0].Description)
	}
	// Right falls back to the action name when the directory wording is absent.
	if !strings.Contains(got[0].Description, "HD-Operators reset on DC=hq") {
		t.Fatal(got[0].Description)
	}
}

func TestDriftNoneWhenDirectoryMatchesIntent(t *testing.T) {
	t.Parallel()
	got, err := CheckDrift(context.Background(), load(t, "INT-014"), fakeState{grants: []Grant{
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "reset", Scope: "OU=Staff", Objects: []Object{person("a", 2)}},
		{Principal: "HD-Operators", Roles: []string{"helpdesk"}, Action: "reset", Scope: "OU=Empty"},
	}})
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestDriftRuleSemantics(t *testing.T) {
	t.Parallel()
	mk := func(r Rule) *Intent {
		r.PrincipalRole, r.Actions = "ops", []string{"act"}
		return &Intent{ID: "INT-777", Version: 3, Sentence: "s", Owner: "o", CreatedAt: now, Rules: []Rule{r}}
	}
	obj := Object{DN: "x", Type: "Person", Tier: 2}
	cases := []struct {
		name  string
		rule  Rule
		obj   Object
		drift bool
	}{
		{"matching type and tier", Rule{ResourceType: "Person", Conditions: tier(OpEq, 2)}, obj, false},
		{"tier mismatch", Rule{ResourceType: "Person", Conditions: tier(OpEq, 1)}, obj, true},
		{"tier ne", Rule{Conditions: tier(OpNe, 0)}, obj, false},
		{"tier ge", Rule{Conditions: tier(OpGe, 2)}, obj, false},
		{"tier gt fails", Rule{Conditions: tier(OpGt, 2)}, obj, true},
		{"tier le", Rule{Conditions: tier(OpLe, 2)}, obj, false},
		{"tier lt fails", Rule{Conditions: tier(OpLt, 2)}, obj, true},
		{"type mismatch", Rule{ResourceType: "Computer"}, obj, true},
		{"unknown object type never matches a typed rule", Rule{ResourceType: "Person"}, Object{DN: "x", Tier: 2}, true},
		{"no type constraint", Rule{}, Object{DN: "x"}, false},
		{"approvals cannot be satisfied by a standing grant", Rule{Approvals: &Approvals{Count: 2}}, obj, true},
		{"time limit cannot be satisfied by a standing grant", Rule{MaxDuration: "4h"}, obj, true},
		{"named resource is not a covered set", Rule{ResourceType: "Person", ResourceID: "x"}, obj, true},
		{"unobservable resource attribute is unknown", Rule{Conditions: []Condition{{Attribute: "resource.owner", Op: OpEq, Value: ptr(StringValue("a"))}}}, obj, true},
		{"tier against a reference is unknown", Rule{Conditions: []Condition{{Attribute: "resource.tier", Op: OpEq, Ref: "principal.tier"}}}, obj, true},
		{"tier bare is unknown", Rule{Conditions: []Condition{{Attribute: "resource.tier"}}}, obj, true},
		{"tier against string is unknown", Rule{Conditions: []Condition{{Attribute: "resource.tier", Op: OpEq, Value: ptr(StringValue("2"))}}}, obj, true},
		{"tier with contains is unknown", Rule{Conditions: []Condition{{Attribute: "resource.tier", Op: OpContains, Value: ptr(LongValue(2))}}}, obj, true},
		{"exception on a resource attribute is unknown", Rule{Unless: []Condition{{Attribute: "resource.protected"}}}, obj, true},
		{"principal and context conditions are request-time", Rule{Conditions: []Condition{{Attribute: "principal.active"}, {Attribute: "context.ok"}}, Unless: []Condition{{Attribute: "principal.x"}},
			RequireStepUp: true, RequireTicket: true, RequireVerification: true}, obj, false},
		{"forbid rules do not grant", Rule{Effect: EffectForbid}, obj, false /* out of scope: no permit rule names the role */},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := CheckDrift(context.Background(), mk(tc.rule), fakeState{grants: []Grant{
				{Principal: "G", Roles: []string{"ops"}, Action: "act", Scope: "S", Objects: []Object{tc.obj}}}})
			if err != nil {
				t.Fatal(err)
			}
			if (len(got) == 1) != tc.drift {
				t.Fatalf("drift=%v, want %v: %+v", len(got) == 1, tc.drift, got)
			}
		})
	}
}

func tier(op string, n int64) []Condition {
	return []Condition{{Attribute: "resource.tier", Op: op, Value: ptr(LongValue(n))}}
}

func TestDriftOrderingAndIDs(t *testing.T) {
	t.Parallel()
	in := load(t, "INT-014")
	bad := []Object{person("x", 0)}
	got, err := CheckDrift(context.Background(), in, fakeState{grants: []Grant{
		{Principal: "Z-Group", Roles: []string{"helpdesk"}, Action: "reset", Scope: "A", Objects: bad},
		{Principal: "A-Group", Roles: []string{"helpdesk"}, Action: "unlock", Scope: "B", Objects: bad},
		{Principal: "A-Group", Roles: []string{"helpdesk"}, Action: "reset", Scope: "B", Objects: bad},
		{Principal: "A-Group", Roles: []string{"helpdesk"}, Action: "reset", Scope: "A", Objects: bad},
	}})
	if err != nil || len(got) != 4 {
		t.Fatalf("%v %v", got, err)
	}
	order := make([]string, 0, len(got))
	for _, d := range got {
		p := d.ProposedFix.Plan[0]
		order = append(order, p.ID+":"+p.Params["principal"]+"/"+p.Params["scope"]+"/"+p.Params["action"])
	}
	want := "revoke-1:A-Group/A/reset revoke-2:A-Group/B/reset revoke-3:A-Group/B/unlock revoke-4:Z-Group/A/reset"
	if strings.Join(order, " ") != want {
		t.Fatalf("order:\n got %s\nwant %s", strings.Join(order, " "), want)
	}
}

func TestDriftErrors(t *testing.T) {
	t.Parallel()
	in := load(t, "INT-014")
	boom := errors.New("ldap down")
	if _, err := CheckDrift(context.Background(), in, fakeState{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	in.ID = "x"
	if _, err := CheckDrift(context.Background(), in, fakeState{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}
