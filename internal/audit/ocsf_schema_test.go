// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// These tests check the catalog and the OCSF encoder against the pinned
// upstream schema, never against the catalog itself. The schema facts live in
// testdata/ocsf-<OCSFVersion>/classes.json, extracted by extract.py from a
// clone of github.com/ocsf/ocsf-schema; the file records the tag and the commit.
// testdata/ocsf-<OCSFVersion>/expected_actions.json is the reviewed statement of
// which class and activity each Faithful Directory action belongs to.

var updateLegacyOCSFSample = flag.Bool("update-legacy-ocsf-sample", false, "rewrite testdata/legacy-ocsf-activity")

type ocsfObjectFixture struct {
	Required    []string            `json:"required_attributes"`
	Attributes  []string            `json:"attributes"`
	Constraints map[string][]string `json:"constraints"`
}

type ocsfClassFixture struct {
	ocsfObjectFixture
	Caption     string            `json:"caption"`
	CategoryUID int               `json:"category_uid"`
	Activities  map[string]string `json:"activities"`
}

type ocsfFixture struct {
	Version string `json:"ocsf_version"`
	Source  struct {
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
		Branch     string `json:"branch_cloned"`
		Commit     string `json:"commit"`
	} `json:"source"`
	Categories  map[string]string            `json:"categories"`
	Classes     map[string]ocsfClassFixture  `json:"classes"`
	Objects     map[string]ocsfObjectFixture `json:"objects"`
	ObjectTypes map[string]string            `json:"attribute_object_types"`
}

func ocsfFixtureDir() string { return filepath.Join("testdata", "ocsf-"+OCSFVersion) }

func loadOCSFFixture(tb testing.TB) ocsfFixture {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(ocsfFixtureDir(), "classes.json"))
	if err != nil {
		tb.Fatalf("no schema fixture for the pinned OCSF version %s: %v", OCSFVersion, err)
	}
	var fx ocsfFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		tb.Fatal(err)
	}
	return fx
}

// activityID resolves an activity caption to its number in class.
func (c ocsfClassFixture) activityID(caption string) (int, bool) {
	for id, name := range c.Activities {
		if name == caption {
			n, err := strconv.Atoi(id)
			return n, err == nil
		}
	}
	return 0, false
}

func TestCatalogOCSFFixtureIsPinned(t *testing.T) {
	t.Parallel()
	fx := loadOCSFFixture(t)
	if fx.Version != OCSFVersion {
		t.Errorf("fixture is for OCSF %s, the code pins %s", fx.Version, OCSFVersion)
	}
	if fx.Source.Tag != OCSFVersion {
		t.Errorf("fixture tag %q, want the upstream tag %q", fx.Source.Tag, OCSFVersion)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(fx.Source.Commit) {
		t.Errorf("fixture commit %q is not a full SHA", fx.Source.Commit)
	}
	if fx.Source.Repository != "https://github.com/ocsf/ocsf-schema" {
		t.Errorf("fixture repository %q", fx.Source.Repository)
	}
	if len(fx.Classes) != 7 {
		t.Errorf("fixture has %d classes", len(fx.Classes))
	}
	meta := jobj(t, encodeSample(t, ActionUserCreate, ProfileFull)["metadata"])
	if meta["version"] != fx.Version {
		t.Errorf("exported metadata.version %v, want %s", meta["version"], fx.Version)
	}
}

type expectedActions struct {
	Actions map[Action]struct {
		ClassUID int    `json:"class_uid"`
		Activity string `json:"activity"`
	} `json:"actions"`
}

func loadExpectedActions(tb testing.TB) expectedActions {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Join(ocsfFixtureDir(), "expected_actions.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var ex expectedActions
	if err := json.Unmarshal(raw, &ex); err != nil {
		tb.Fatal(err)
	}
	return ex
}

// TestCatalogOCSFMatchesSchemaFixture compares every catalog entry with the
// schema and with the reviewed expectation. A reversed or shifted activity
// number fails here even when the encoder and the catalog agree with each other.
func TestCatalogOCSFMatchesSchemaFixture(t *testing.T) {
	t.Parallel()
	fx := loadOCSFFixture(t)
	ex := loadExpectedActions(t)
	c := DefaultCatalog()
	seen := map[Action]bool{}
	for _, a := range c.Actions() {
		seen[a] = true
		s, _ := c.Lookup(a)
		class, ok := fx.Classes[strconv.Itoa(s.ClassUID)]
		if !ok {
			t.Errorf("%s: class %d is not in OCSF %s", a, s.ClassUID, OCSFVersion)
			continue
		}
		if s.ClassName != class.Caption {
			t.Errorf("%s: class name %q, schema says %q", a, s.ClassName, class.Caption)
		}
		caption, ok := class.Activities[strconv.Itoa(s.ActivityID)]
		switch {
		case !ok:
			t.Errorf("%s: activity %d does not exist in class %d", a, s.ActivityID, s.ClassUID)
		case s.ActivityID == 99:
			if strings.TrimSpace(s.ActivityName) == "" || s.ActivityName == "Other" {
				t.Errorf("%s: activity 99 needs a descriptive activity_name, has %q", a, s.ActivityName)
			}
		case s.ActivityID == 0:
			t.Errorf("%s: activity 0 (Unknown) must not be used", a)
		case s.ActivityName != caption:
			t.Errorf("%s: activity %d is %q in the schema, the catalog calls it %q", a, s.ActivityID, caption, s.ActivityName)
		}
		want, ok := ex.Actions[a]
		if !ok {
			t.Errorf("%s: no entry in expected_actions.json", a)
			continue
		}
		if want.ClassUID != s.ClassUID {
			t.Errorf("%s: class %d, expected %d", a, s.ClassUID, want.ClassUID)
		}
		wantID, ok := class.activityID(want.Activity)
		if !ok {
			t.Errorf("%s: expected activity %q is not in class %d", a, want.Activity, s.ClassUID)
		} else if wantID != s.ActivityID {
			t.Errorf("%s: activity %d, expected %d (%s)", a, s.ActivityID, wantID, want.Activity)
		}
	}
	for a := range ex.Actions {
		if !seen[a] {
			t.Errorf("expected_actions.json names %s, which is not in the catalog", a)
		}
	}
}

// TestCatalogOCSFCorrectedMappings pins the mappings the review found wrong,
// with the numbers written out by hand from the OCSF 1.3.0 class files.
func TestCatalogOCSFCorrectedMappings(t *testing.T) {
	t.Parallel()
	for _, c := range correctedOCSFMappings {
		s := mustSpec(t, c.action)
		if s.ClassUID != c.class || s.ActivityID != c.newID || s.ActivityName != c.name {
			t.Errorf("%s: %d/%d %q, want %d/%d %q", c.action, s.ClassUID, s.ActivityID, s.ActivityName, c.class, c.newID, c.name)
		}
		if got := legacyActivityIDs[c.action]; got != c.oldID {
			t.Errorf("%s: legacy activity %d, want %d", c.action, got, c.oldID)
		}
	}
	if len(legacyActivityIDs) != len(correctedOCSFMappings) {
		t.Errorf("legacyActivityIDs has %d entries, the corrected table %d", len(legacyActivityIDs), len(correctedOCSFMappings))
	}
}

// correctedOCSFMappings is every action whose activity number changed, from the
// numbers earlier builds wrote to the numbers OCSF 1.3.0 defines.
var correctedOCSFMappings = []struct {
	action Action
	class  int
	oldID  int
	newID  int
	name   string
}{
	{ActionUserDisable, 3001, 3, 5, "Disable"},
	{ActionUserDelete, 3001, 8, 6, "Delete"},
	{ActionUserPasswordReset, 3001, 5, 4, "Password Reset"},
	{ActionUserPasswordSet, 3001, 4, 3, "Password Change"},
	{ActionUserPasswordChange, 3001, 4, 3, "Password Change"},
	{ActionUserMFAEnroll, 3001, 6, 10, "MFA Factor Enable"},
	{ActionUserMFARemove, 3001, 7, 11, "MFA Factor Disable"},
	{ActionGroupCreate, 3006, 5, 6, "Create"},
	{ActionGroupDelete, 3006, 6, 5, "Delete"},
}

func encodeSample(tb testing.TB, a Action, p Profile) map[string]any {
	tb.Helper()
	e := buildSample(tb, testDefaults(), NewManualClock(testEpoch), a)
	return encodeEvent(tb, e, p)
}

func encodeEvent(tb testing.TB, e Event, p Profile) map[string]any {
	tb.Helper()
	raw, err := EncodeOCSF(e, p)
	if err != nil {
		tb.Fatalf("%s/%s: %v", e.Action, p, err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		tb.Fatalf("%s/%s: %v", e.Action, p, err)
	}
	return m
}

// TestCatalogOCSFGoldenProjection encodes a real event for every action in both
// profiles and checks the output against the schema fixture: class, activity,
// type, category, required attributes, attribute names, and the constraints.
func TestCatalogOCSFGoldenProjection(t *testing.T) {
	t.Parallel()
	fx := loadOCSFFixture(t)
	ex := loadExpectedActions(t)
	for _, a := range DefaultCatalog().Actions() {
		want := ex.Actions[a]
		class := fx.Classes[strconv.Itoa(want.ClassUID)]
		wantID, ok := class.activityID(want.Activity)
		if !ok {
			t.Fatalf("%s: expected activity %q missing from the schema", a, want.Activity)
		}
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			label := string(a) + "/" + string(p)
			m := encodeSample(t, a, p)
			if got := int(jnum(t, m["class_uid"])); got != want.ClassUID {
				t.Errorf("%s: class_uid %d, want %d", label, got, want.ClassUID)
			}
			if got := int(jnum(t, m["activity_id"])); got != wantID {
				t.Errorf("%s: activity_id %d, want %d", label, got, wantID)
			}
			if got := int(jnum(t, m["type_uid"])); got != want.ClassUID*100+wantID {
				t.Errorf("%s: type_uid %d, want %d", label, got, want.ClassUID*100+wantID)
			}
			if got := int(jnum(t, m["category_uid"])); got != class.CategoryUID {
				t.Errorf("%s: category_uid %d, want %d", label, got, class.CategoryUID)
			}
			if m["category_name"] != fx.Categories[strconv.Itoa(class.CategoryUID)] || m["class_name"] != class.Caption {
				t.Errorf("%s: category_name %v class_name %v", label, m["category_name"], m["class_name"])
			}
			wantType := class.Caption + ": " + class.Activities[strconv.Itoa(wantID)]
			if m["type_name"] != wantType {
				t.Errorf("%s: type_name %v, want %q", label, m["type_name"], wantType)
			}
			if wantID != 99 && m["activity_name"] != class.Activities[strconv.Itoa(wantID)] {
				t.Errorf("%s: activity_name %v", label, m["activity_name"])
			}
			if wantID == 99 && (m["activity_name"] == nil || m["activity_name"] == "" || m["activity_name"] == "Other") {
				t.Errorf("%s: activity 99 without a descriptive activity_name: %v", label, m["activity_name"])
			}
			if _, top := m["fd"]; top {
				t.Errorf("%s: Faithful Directory data must be under unmapped, not a top-level fd", label)
			}
			fdObj := jobj(t, jobj(t, m["unmapped"])["fd"])
			if fdObj["action"] != string(a) {
				t.Errorf("%s: unmapped.fd.action %v", label, fdObj["action"])
			}
			checkConformance(t, fx, label, class, m)
		}
	}
}

// checkOCSFObject checks one object against its schema description and returns
// the problems: undefined attributes, missing required attributes, broken
// at_least_one and just_one constraints, then the same for nested objects.
func checkOCSFObject(fx ocsfFixture, path string, schema ocsfObjectFixture, m map[string]any) []string {
	var probs []string
	for k := range m {
		if !slices.Contains(schema.Attributes, k) {
			probs = append(probs, path+k+" is not an attribute the pinned schema defines here")
		}
	}
	for _, k := range schema.Required {
		if v, ok := m[k]; !ok || isEmptyJSON(v) {
			probs = append(probs, "required attribute "+path+k+" is missing or empty")
		}
	}
	for kind, names := range schema.Constraints {
		n := 0
		for _, k := range names {
			if v, ok := m[k]; ok && !isEmptyJSON(v) {
				n++
			}
		}
		switch {
		case kind == "at_least_one" && n < 1:
			probs = append(probs, path+"needs at least one of "+strings.Join(names, ","))
		case kind == "just_one" && n != 1:
			probs = append(probs, path+"needs exactly one of "+strings.Join(names, ","))
		case kind != "at_least_one" && kind != "just_one":
			probs = append(probs, "unhandled constraint kind "+kind)
		}
	}
	for k, v := range m {
		obj, ok := fx.Objects[fx.ObjectTypes[k]]
		if !ok {
			continue
		}
		switch t2 := v.(type) {
		case map[string]any:
			probs = append(probs, checkOCSFObject(fx, path+k+".", obj, t2)...)
		case []any:
			for i, item := range t2 {
				if im, ok := item.(map[string]any); ok {
					probs = append(probs, checkOCSFObject(fx, path+k+"["+strconv.Itoa(i)+"].", obj, im)...)
				}
			}
		}
	}
	slices.Sort(probs)
	return probs
}

// checkConformance requires an export to satisfy its class, unless it carries
// the documented partial marker. A marked export must really be non-conformant
// (the marker is never decoration), and may fail only on a missing group or a
// missing user.
func checkConformance(t *testing.T, fx ocsfFixture, label string, class ocsfClassFixture, m map[string]any) {
	t.Helper()
	probs := checkOCSFObject(fx, "", class.ocsfObjectFixture, m)
	proj, marked := jobj(t, m["unmapped"])["fd_projection"]
	if !marked {
		for _, p := range probs {
			t.Errorf("%s: %s", label, p)
		}
		return
	}
	pm := jobj(t, proj)
	if pm["ocsf_conformance"] != "partial" || len(jarr(t, pm["reasons"])) == 0 {
		t.Errorf("%s: malformed fd_projection %v", label, pm)
	}
	if len(probs) == 0 {
		t.Errorf("%s: marked partial but conforms to the schema", label)
	}
	switch m["class_uid"] {
	case float64(3001), float64(3002), float64(3003), float64(3005), float64(3006):
	default:
		t.Errorf("%s: class %v may not be partial", label, m["class_uid"])
	}
	for _, p := range probs {
		switch p {
		case "needs at least one of privileges,user", "required attribute group is missing or empty", "required attribute user is missing or empty",
			"required attribute privileges is missing or empty", "needs exactly one of privileges,group":
		default:
			t.Errorf("%s: partial export has an unexpected problem: %s", label, p)
		}
	}
}

func isEmptyJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case map[string]any:
		return len(t) == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// TestCatalogOCSFGroupManagement is the regression for the reported defect:
// create and delete were reversed and the group object was missing.
func TestCatalogOCSFGroupManagement(t *testing.T) {
	t.Parallel()
	cases := []struct {
		action   Action
		activity int
		name     string
	}{
		{ActionGroupCreate, 6, "Create"},
		{ActionGroupDelete, 5, "Delete"},
		{ActionGroupMemberAdd, 3, "Add User"},
		{ActionGroupMemberRemove, 4, "Remove User"},
	}
	for _, c := range cases {
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			m := encodeSample(t, c.action, p)
			if int(jnum(t, m["class_uid"])) != 3006 || int(jnum(t, m["activity_id"])) != c.activity || int(jnum(t, m["type_uid"])) != 300600+c.activity {
				t.Errorf("%s/%s: %v/%v/%v", c.action, p, m["class_uid"], m["activity_id"], m["type_uid"])
			}
			if m["type_name"] != "Group Management: "+c.name {
				t.Errorf("%s/%s: type_name %v", c.action, p, m["type_name"])
			}
			g := jobj(t, m["group"])
			if g["uid"] != "t-1" {
				t.Errorf("%s/%s: group %v", c.action, p, g)
			}
			_, hasName := g["name"]
			if p == ProfileFull && g["name"] != "Target One" || p == ProfileMinimal && hasName {
				t.Errorf("%s/%s: group name handling %v", c.action, p, g)
			}
			// The sample names no member: the operator must not stand in for one.
			if _, ok := m["user"]; ok {
				t.Errorf("%s/%s: user must be the member only, got %v", c.action, p, m["user"])
			}
		}
	}
}

// noGroupRuleCatalog is the default catalog as it was before the group-target
// rule, so a test can build the membership shapes that rule now refuses.
func noGroupRuleCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat := DefaultCatalog().Clone()
	for _, a := range []Action{ActionGroupMemberAdd, ActionGroupMemberRemove} {
		s := mustSpec(t, a)
		s.Rules.RequireTargetTypes = nil
		if err := cat.Set(s); err != nil {
			t.Fatal(err)
		}
	}
	return cat
}

// groupEvent builds a membership event for action with exactly these targets,
// through the builder so the personal-data paths match the targets.
func groupEvent(t *testing.T, action Action, targets ...Target) Event {
	t.Helper()
	d := testDefaults()
	d.Catalog = noGroupRuleCatalog(t)
	b := sampleBuilder(d, mustSpec(t, action))
	b.targets = nil
	for _, tg := range targets {
		b.Target(tg)
	}
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func projectionReasons(t *testing.T, m map[string]any) []string {
	t.Helper()
	p, ok := jobj(t, m["unmapped"])["fd_projection"]
	if !ok {
		return nil
	}
	var out []string
	for _, r := range jarr(t, jobj(t, p)["reasons"]) {
		str, ok := r.(string)
		if !ok {
			t.Fatalf("reason is not a string: %v", r)
		}
		out = append(out, str)
	}
	return out
}

// TestCatalogOCSFGroupMembershipShapes covers the member shapes in both
// profiles: a real user member, a non-user member, a missing member, and a
// membership record with no group target.
func TestCatalogOCSFGroupMembershipShapes(t *testing.T) {
	t.Parallel()
	fx := loadOCSFFixture(t)
	class := fx.Classes["3006"]
	grp := Target{Type: TargetGroup, UID: "g-1", Name: "Finance"}
	for _, action := range []Action{ActionGroupMemberAdd, ActionGroupMemberRemove} {
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			label := string(action) + "/" + string(p)

			// Actual user member: conformant, user is the member, actor kept apart.
			m := encodeEvent(t, groupEvent(t, action, grp, Target{Type: TargetUser, UID: "u-1", Name: "Member One"}), p)
			checkConformance(t, fx, label, class, m)
			if r := projectionReasons(t, m); r != nil {
				t.Errorf("%s: user member marked partial: %v", label, r)
			}
			u := jobj(t, m["user"])
			if p == ProfileFull && u["uid"] != "u-1" || p == ProfileMinimal && u["uid"] != ocsfWithheld {
				t.Errorf("%s: user %v is not the member", label, u)
			}
			if jobj(t, m["group"])["uid"] != "g-1" {
				t.Errorf("%s: group %v", label, m["group"])
			}
			fd := jobj(t, jobj(t, m["unmapped"])["fd"])
			act := jobj(t, fd["actor"])
			if p == ProfileFull && act["uid"] != "u-admin" || p == ProfileMinimal && (act["type"] != "user" || act["name"] != nil || act["uid"] != nil) {
				t.Errorf("%s: actor under unmapped.fd: %v", label, act)
			}
			if strings.Contains(string(mustJSON(t, m["user"])), "u-admin") {
				t.Errorf("%s: the operator leaked into user", label)
			}

			// Non-user members: no user, no invented person, marked partial.
			for _, kind := range []TargetType{TargetComputer, TargetGMSA, TargetGroup} {
				m = encodeEvent(t, groupEvent(t, action, grp, Target{Type: kind, UID: "x-1", Name: "Member Object"}), p)
				if _, ok := m["user"]; ok {
					t.Errorf("%s/%s member: user must be absent", label, kind)
				}
				if r := projectionReasons(t, m); !slices.Equal(r, []string{ocsfMemberNotUser}) {
					t.Errorf("%s/%s member: reasons %v", label, kind, r)
				}
				checkConformance(t, fx, label+"/"+string(kind), class, m)
				if !strings.Contains(string(mustJSON(t, m["unmapped"])), "x-1") {
					t.Errorf("%s/%s member: the member is not preserved under unmapped.fd", label, kind)
				}
			}

			// Missing member.
			m = encodeEvent(t, groupEvent(t, action, grp), p)
			if _, ok := m["user"]; ok {
				t.Errorf("%s missing member: user must be absent", label)
			}
			if r := projectionReasons(t, m); !slices.Equal(r, []string{ocsfNoUserMember}) {
				t.Errorf("%s missing member: reasons %v", label, r)
			}
			checkConformance(t, fx, label+"/missing", class, m)

			// No group target (possible only in a sealed legacy record).
			m = encodeEvent(t, groupEvent(t, action, Target{Type: TargetUser, UID: "u-1", Name: "Member One"}), p)
			if _, ok := m["group"]; ok {
				t.Errorf("%s: a group object was invented", label)
			}
			if r := projectionReasons(t, m); !slices.Equal(r, []string{ocsfNoGroupTarget}) {
				t.Errorf("%s no group target: reasons %v", label, r)
			}
			if _, ok := m["user"]; !ok {
				t.Errorf("%s no group target: the user member was dropped", label)
			}
			checkConformance(t, fx, label+"/nogroup", class, m)
		}
	}
}

// TestCatalogOCSFRequiresGroupTarget: a new group.member.* event without a group
// target is refused on the write path, but never by ValidateSealed.
func TestCatalogOCSFRequiresGroupTarget(t *testing.T) {
	t.Parallel()
	for _, a := range []Action{ActionGroupMemberAdd, ActionGroupMemberRemove} {
		e := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
		e.Targets = []Target{{Type: TargetUser, UID: "u-1"}}
		if err := Validate(e); !hasPathPrefix(err, "targets") {
			t.Errorf("%s accepted without a group target: %v", a, err)
		}
		if err := DefaultCatalog().ValidateSealed(e); hasPathPrefix(err, "targets") {
			t.Errorf("%s: the group-target rule must not apply to sealed records: %v", a, err)
		}
		e.Targets = append(e.Targets, Target{Type: TargetGroup, UID: "g-1"})
		if err := Validate(e); err != nil {
			t.Errorf("%s with a group and a user member: %v", a, err)
		}
		m := encodeEvent(t, e, ProfileFull)
		if jobj(t, m["group"])["uid"] != "g-1" || jobj(t, m["user"])["uid"] != "u-1" {
			t.Errorf("%s: group %v user %v", a, m["group"], m["user"])
		}
	}
}

// TestCatalogOCSFSubjectUser pins where the user object comes from.
func TestCatalogOCSFSubjectUser(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserDisable)
	m := encodeEvent(t, e, ProfileFull)
	if u := jobj(t, m["user"]); u["uid"] != "t-1" || u["name"] != "Target One" {
		t.Errorf("Account Change user must be the changed account: %v", u)
	}
	if a := jobj(t, jobj(t, m["actor"])["user"]); a["uid"] != "u-admin" {
		t.Errorf("actor user: %v", a)
	}
	// Group Management has no actor attribute and its user is only the member.
	gm := encodeSample(t, ActionGroupCreate, ProfileFull)
	if _, ok := gm["actor"]; ok {
		t.Error("Group Management has no actor attribute in the pinned schema")
	}
	if _, ok := gm["user"]; ok {
		t.Errorf("Group Management user is the member only: %v", gm["user"])
	}
	// Access events list their targets as privileges.
	am := encodeSample(t, ActionAccessDecision, ProfileFull)
	if p := jarr(t, am["privileges"]); len(p) != 1 || p[0] != "user:t-1" {
		t.Errorf("privileges: %v", p)
	}
	// The minimal profile drops personal identifiers; the schema still needs one.
	mm := encodeEvent(t, e, ProfileMinimal)
	if u := jobj(t, mm["user"]); u["uid"] != ocsfWithheld {
		t.Errorf("minimal user: %v", u)
	}
	if strings.Contains(string(mustJSON(t, mm)), "Target One") {
		t.Error("minimal output leaks the target name")
	}
}

func mustJSON(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// TestCatalogOCSFUnknownActionKeepsStoredNumbers: an action this build does not
// know cannot be re-projected, so its stored numbers are exported as they are.
func TestCatalogOCSFUnknownActionKeepsStoredNumbers(t *testing.T) {
	t.Parallel()
	e := buildSample(t, testDefaults(), NewManualClock(testEpoch), ActionUserCreate)
	e.Action = "future.action"
	e.ClassUID, e.ClassName, e.ActivityID, e.ActivityName = 6003, "API Activity", 99, "Future"
	m := encodeEvent(t, e, ProfileFull)
	if m["class_uid"] != float64(6003) || m["activity_id"] != float64(99) || m["type_uid"] != float64(600399) || m["activity_name"] != "Future" {
		t.Errorf("%v", m)
	}
}

// --- sealed records written under the superseded mapping ---

const legacySampleDir = "testdata/legacy-ocsf-activity"

// buildLegacyOCSFSample appends one event per corrected action to a ledger whose
// catalog still carries the superseded activity numbers, the way earlier builds
// sealed them.
func buildLegacyOCSFSample(t *testing.T) goldenFiles {
	t.Helper()
	cat := DefaultCatalog().Clone()
	for _, c := range correctedOCSFMappings {
		s := mustSpec(t, c.action)
		s.ActivityID = c.oldID
		if err := cat.Set(s); err != nil {
			t.Fatal(err)
		}
	}
	// Before the group-target rule, membership events with only the member
	// as a target were valid.
	for _, a := range legacyMembershipActions {
		s := cat.specs[a]
		s.Rules.RequireTargetTypes = nil
		if err := cat.Set(s); err != nil {
			t.Fatal(err)
		}
	}
	store := NewMemoryStore()
	clock := NewManualClock(time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC))
	l, err := Open(t.Context(), Config{
		Store: store, Clock: clock, Signer: testSigner(t, "k1"), Pseudonymizer: testPseudonymizer(t),
		CheckpointEvery: 3, Entropy: &seqReader{n: 1 << 41}, Catalog: cat,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range correctedOCSFMappings {
		clock.Advance(time.Second)
		e := buildSample(t, testDefaults(), clock, c.action)
		e.ActivityID = c.oldID
		if _, err := l.Append(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range legacyMembershipActions {
		clock.Advance(time.Second)
		d := testDefaults()
		d.Catalog = cat
		b := sampleBuilder(d, mustSpec(t, a))
		b.targets = nil
		b.Target(Target{Type: TargetUser, UID: "u-member-1", Name: "Member One", Directory: "ad"})
		e, err := b.Build(clock)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Append(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(t.Context()); err != nil {
		t.Fatal(err)
	}
	var g goldenFiles
	var buf bytes.Buffer
	for _, e := range mustEvents(t, store) {
		raw, _ := json.Marshal(e)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	g.events = append([]byte(nil), buf.Bytes()...)
	buf.Reset()
	for _, c := range mustCheckpoints(t, store) {
		raw, _ := json.Marshal(c)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	g.checkpoints = append([]byte(nil), buf.Bytes()...)
	return g
}

// legacyMembershipActions are the two user-only membership events that follow
// the corrected-mapping events in the legacy sample: signed before the group
// target rule, each has the user member as its only target.
var legacyMembershipActions = []Action{ActionGroupMemberAdd, ActionGroupMemberRemove}

// TestCatalogOCSFLegacySealedRecords proves the compatibility contract: records
// sealed under the old mapping, with their signed checkpoints, verify strictly
// and stay valid as sealed records, while their OCSF export uses the corrected
// numbers and the sealed bytes are untouched.
func TestCatalogOCSFLegacySealedRecords(t *testing.T) {
	// Not parallel: it may rewrite shared files.
	if *updateLegacyOCSFSample {
		g := buildLegacyOCSFSample(t)
		if err := os.MkdirAll(legacySampleDir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, b := range map[string][]byte{"events.jsonl": g.events, "checkpoints.jsonl": g.checkpoints} {
			if err := os.WriteFile(filepath.Join(legacySampleDir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rawEvents, err := os.ReadFile(filepath.Join(legacySampleDir, "events.jsonl"))
	if err != nil {
		t.Fatalf("%v (run with -update-legacy-ocsf-sample to create it)", err)
	}
	rawCps, err := os.ReadFile(filepath.Join(legacySampleDir, "checkpoints.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	events, err := ReadEventsJSONL(bytes.NewReader(rawEvents))
	if err != nil {
		t.Fatal(err)
	}
	cps, err := ReadCheckpointsJSONL(bytes.NewReader(rawCps))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != len(correctedOCSFMappings)+len(legacyMembershipActions) {
		t.Fatalf("sample has %d events", len(events))
	}

	// 1. Strict verification: signed checkpoints cover the whole chain.
	strict := VerifyOptions{PublicKeys: verifyOpts(t).PublicKeys, Pseudonymizer: testPseudonymizer(t)}
	res, err := Verify(t.Context(), events, cps, strict)
	if err != nil || !res.OK || res.UnanchoredEvents != 0 || res.Checkpoints != 4 {
		t.Fatalf("legacy sample does not verify: %v %+v %v", err, res, res.Failure)
	}

	for i, e := range events[:len(correctedOCSFMappings)] {
		c := correctedOCSFMappings[i]
		if e.Action != c.action || e.ActivityID != c.oldID {
			t.Fatalf("event %d is %s/%d, want %s/%d (sample out of date)", i, e.Action, e.ActivityID, c.action, c.oldID)
		}
		// 2. Valid as a sealed record; refused as a new event.
		if err := ValidateSealed(e); err != nil {
			t.Errorf("%s: sealed record under the old mapping is rejected: %v", e.Action, err)
		}
		if err := Validate(e); !hasPathPrefix(err, "activity_id") {
			t.Errorf("%s: a new event with the old number was accepted: %v", e.Action, err)
		}
		// Only the listed old number is tolerated.
		wrong := e
		wrong.ActivityID = 99
		if err := ValidateSealed(wrong); !hasPathPrefix(err, "activity_id") {
			t.Errorf("%s: ValidateSealed accepted an unrelated activity number: %v", e.Action, err)
		}
		// 3. The export re-projects from the action and leaves the record alone.
		before, _ := CanonicalJSON(e)
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			m := encodeEvent(t, e, p)
			if int(jnum(t, m["activity_id"])) != c.newID || int(jnum(t, m["type_uid"])) != c.class*100+c.newID {
				t.Errorf("%s/%s: exported %v/%v, want %d/%d", e.Action, p, m["activity_id"], m["type_uid"], c.newID, c.class*100+c.newID)
			}
		}
		full := jobj(t, jobj(t, encodeEvent(t, e, ProfileFull)["unmapped"])["fd"])
		if int(jnum(t, full["activity_id"])) != c.oldID {
			t.Errorf("%s: unmapped.fd must keep the sealed activity_id %d, has %v", e.Action, c.oldID, full["activity_id"])
		}
		after, _ := CanonicalJSON(e)
		if !bytes.Equal(before, after) {
			t.Errorf("%s: exporting changed the sealed event", e.Action)
		}
	}

	// The user-only membership records: sealed before the group-target rule.
	fx := loadOCSFFixture(t)
	for i, e := range events[len(correctedOCSFMappings):] {
		a := legacyMembershipActions[i]
		if e.Action != a || len(e.Targets) != 1 || e.Targets[0].Type != TargetUser {
			t.Fatalf("event %s is not a user-only membership record (sample out of date)", e.Action)
		}
		if err := ValidateSealed(e); err != nil {
			t.Errorf("%s: user-only membership record rejected by ValidateSealed: %v", a, err)
		}
		if err := Validate(e); !hasPathPrefix(err, "targets") {
			t.Errorf("%s: a new user-only membership event was accepted: %v", a, err)
		}
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			m := encodeEvent(t, e, p)
			label := string(a) + "/" + string(p)
			if m["class_uid"] != float64(3006) || m["type_uid"] != float64(300600+mustSpec(t, a).ActivityID) {
				t.Errorf("%s: %v/%v", label, m["class_uid"], m["type_uid"])
			}
			if _, ok := m["group"]; ok {
				t.Errorf("%s: a group object was invented", label)
			}
			if r := projectionReasons(t, m); !slices.Equal(r, []string{ocsfNoGroupTarget}) {
				t.Errorf("%s: reasons %v", label, r)
			}
			if u := jobj(t, m["user"]); p == ProfileFull && u["uid"] != "u-member-1" || p == ProfileMinimal && u["uid"] != ocsfWithheld {
				t.Errorf("%s: user %v", label, u)
			}
			checkConformance(t, fx, label, fx.Classes["3006"], m)
		}
	}

	// 4. Correcting a stored number in place breaks the hash: this is why the
	// projection corrects at export time instead of rewriting records.
	tampered := slices.Clone(events)
	tampered[0].ActivityID = correctedOCSFMappings[0].newID
	if res, _ := Verify(t.Context(), tampered, cps, strict); res.OK || res.Failure == nil || res.Failure.Kind != FailHash {
		t.Errorf("rewriting a sealed activity_id was not detected: %+v", res.Failure)
	}
}

// TestCatalogOCSFDocsPinSameVersion keeps ADR 0009 and the event spec on the
// version the code pins.
func TestCatalogOCSFDocsPinSameVersion(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`OCSF (\d+\.\d+\.\d+)`)
	for _, f := range []string{"../../docs/adr/0009-ocsf-events.md", "../../docs/architecture/audit-events.md"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := re.FindAllStringSubmatch(string(raw), -1)
		if len(found) == 0 {
			t.Errorf("%s does not name the pinned OCSF version %s", f, OCSFVersion)
		}
		for _, m := range found {
			if m[1] != OCSFVersion {
				t.Errorf("%s names OCSF %s, the code pins %s", f, m[1], OCSFVersion)
			}
		}
	}
}

// actorSubjectActions is the reviewed list of actions whose actor is the OCSF
// user when the event names no user target: the actor signs in, signs out, steps
// up, invokes break-glass, or requests access for itself. It is deliberately
// independent of the catalog flag it checks.
var actorSubjectActions = []Action{
	ActionAuthLogin, ActionAuthLogout, ActionAuthStepUp, ActionAuthFailure,
	ActionBreakGlassUse, ActionAccessRequest,
}

// subjectClasses are the classes whose OCSF user is the subject of the event.
var subjectClasses = []int{3001, 3002, 3003, 3005}

// looseSubjectCatalog drops the target-shape rules, so a test can build the
// event shapes that the write path refuses but that older records or other
// callers could carry.
func looseSubjectCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat := DefaultCatalog().Clone()
	for _, a := range cat.Actions() {
		s := mustSpec(t, a)
		s.Rules.TargetTypes, s.Rules.RequireTargetTypes, s.Rules.Targets = nil, nil, TargetsOptional
		s.Rules.ClassifiedAny, s.Rules.SecretAction, s.Rules.SelfService = nil, false, false
		s.Rules.Unauthenticated = true
		if err := cat.Set(s); err != nil {
			t.Fatal(err)
		}
	}
	return cat
}

func subjectEvent(t *testing.T, cat *Catalog, action Action, mutate func(*Builder), targets ...Target) Event {
	t.Helper()
	d := testDefaults()
	d.Catalog = cat
	b := sampleBuilder(d, mustSpec(t, action))
	b.targets = nil
	for _, tg := range targets {
		b.Target(tg)
	}
	if mutate != nil {
		mutate(b)
	}
	e, err := b.Build(NewManualClock(testEpoch))
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	return e
}

// TestCatalogOCSFSubjectUserShapes checks, for every action in Account Change,
// Authentication, Authorize Session and User Access Management, that OCSF user
// is the subject and never just whoever acted, in both profiles: with a user
// target, with only a non-user target, with no target, with an anonymous actor,
// and with an actor acting on behalf of someone.
func TestCatalogOCSFSubjectUserShapes(t *testing.T) {
	t.Parallel()
	fx := loadOCSFFixture(t)
	cat := looseSubjectCatalog(t)
	ex := loadExpectedActions(t)
	for _, a := range DefaultCatalog().Actions() {
		if got := mustSpec(t, a).Rules.ActorIsSubject; got != slices.Contains(actorSubjectActions, a) {
			t.Errorf("%s: ActorIsSubject=%v disagrees with the reviewed list", a, got)
		}
	}
	nonUser := Target{Type: TargetGroup, UID: "g-9", Name: "Finance Budget"}
	member := Target{Type: TargetUser, UID: "u-9", Name: "Subject Nine"}
	for _, a := range DefaultCatalog().Actions() {
		class := ex.Actions[a].ClassUID
		if !slices.Contains(subjectClasses, class) {
			continue
		}
		actorIsSubject := slices.Contains(actorSubjectActions, a)
		schema := fx.Classes[strconv.Itoa(class)]
		for _, p := range []Profile{ProfileFull, ProfileMinimal} {
			label := string(a) + "/" + string(p)
			wantUID := func(uid string) string {
				if p == ProfileMinimal {
					return ocsfWithheld
				}
				return uid
			}

			// A user target is the subject, never the actor.
			m := encodeEvent(t, subjectEvent(t, cat, a, nil, member), p)
			checkConformance(t, fx, label+"/user-target", schema, m)
			if r := projectionReasons(t, m); r != nil {
				t.Errorf("%s: user target marked partial: %v", label, r)
			}
			if u := jobj(t, m["user"]); u["uid"] != wantUID("u-9") {
				t.Errorf("%s: user %v is not the target", label, u)
			}

			// Only a non-user target, and no target at all.
			for name, targets := range map[string][]Target{"non-user-target": {nonUser}, "no-target": nil} {
				m = encodeEvent(t, subjectEvent(t, cat, a, nil, targets...), p)
				checkConformance(t, fx, label+"/"+name, schema, m)
				r := projectionReasons(t, m)
				u, hasUser := m["user"]
				var noPriv []string // these classes also need privileges, which come from targets
				if len(targets) == 0 && (class == 3003 || class == 3005) {
					noPriv = []string{ocsfNoPrivileges}
				}
				switch {
				case actorIsSubject:
					if !slices.Equal(r, noPriv) || !hasUser || jobj(t, u)["uid"] != wantUID("u-admin") {
						t.Errorf("%s/%s: the actor is the subject here: user %v reasons %v", label, name, u, r)
					}
				default:
					want := ocsfNoSubjectUser
					if name == "non-user-target" {
						want = ocsfSubjectNotUser
					}
					if hasUser || !slices.Equal(r, append([]string{want}, noPriv...)) {
						t.Errorf("%s/%s: the actor must not stand in for the subject: user %v reasons %v", label, name, u, r)
					}
				}
			}

			// Acting on behalf of someone: that person is the subject.
			if actorIsSubject {
				m = encodeEvent(t, subjectEvent(t, cat, a, func(b *Builder) {
					act := b.actor
					act.OnBehalfOf = &Principal{UID: "u-caller", Name: "Cal Caller"}
					b.Actor(act)
				}), p)
				checkConformance(t, fx, label+"/on-behalf", schema, m)
				if u := jobj(t, m["user"]); u["uid"] != wantUID("u-caller") {
					t.Errorf("%s: on-behalf user %v", label, u)
				}

				// An anonymous caller is nobody: no user, marked partial.
				m = encodeEvent(t, subjectEvent(t, cat, a, func(b *Builder) { b.Actor(AnonymousActor()) }), p)
				checkConformance(t, fx, label+"/anonymous", schema, m)
				wantAnon := []string{ocsfNoSubjectUser}
				if class == 3003 || class == 3005 {
					wantAnon = append(wantAnon, ocsfNoPrivileges)
				}
				if _, ok := m["user"]; ok || !slices.Equal(projectionReasons(t, m), wantAnon) {
					t.Errorf("%s: anonymous actor: user %v reasons %v", label, m["user"], projectionReasons(t, m))
				}
			}
		}
	}
}
