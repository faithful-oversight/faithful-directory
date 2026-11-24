// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestCatalogComplete iterates the catalog and fails if any action lacks a
// complete mapping, rules or compliance IDs (spec section 7).
func TestCatalogComplete(t *testing.T) {
	t.Parallel()
	c := DefaultCatalog()
	actions := c.Actions()
	if len(actions) < 60 {
		t.Fatalf("catalog has only %d actions", len(actions))
	}
	baseline := map[string]bool{}
	for _, id := range baselineControls {
		baseline[id] = true
	}
	for _, a := range actions {
		t.Run(string(a), func(t *testing.T) {
			t.Parallel()
			s, ok := c.Lookup(a)
			if !ok {
				t.Fatal("not found")
			}
			if s.Action != a || s.Group == "" || s.Title == "" {
				t.Errorf("incomplete identity: %+v", s)
			}
			if _, ok := groupControls[s.Group]; !ok {
				t.Errorf("group %q has no control mapping", s.Group)
			}
			if s.ClassUID == 0 || s.ClassName == "" || s.ActivityID < 0 || s.ActivityName == "" {
				t.Errorf("incomplete OCSF mapping: %+v", s)
			}
			if SeverityName(s.Severity) == "" {
				t.Errorf("bad severity %d", s.Severity)
			}
			if s.Purpose == "" || s.RetentionClass == "" {
				t.Errorf("missing purpose or retention class")
			}
			if len(s.Compliance) == 0 {
				t.Fatal("no compliance IDs")
			}
			have := map[string]bool{}
			for _, id := range s.Compliance {
				have[id] = true
			}
			for id := range baseline {
				if !have[id] {
					t.Errorf("missing baseline control %s", id)
				}
			}
			// The rules must be live: a sample that satisfies them validates,
			// and the sample builder exercises every rule the spec declares.
			e := buildSample(t, testDefaults(), NewManualClock(testEpoch), a)
			if err := Validate(e); err != nil {
				t.Errorf("sample does not validate: %v", err)
			}
			if r := s.Rules; r.Targets == TargetsRequired && len(e.Targets) == 0 {
				t.Errorf("sample lacks required targets")
			}
		})
	}
}

// extraActionsPendingSpec lists catalog actions that the server emits but spec
// section 4 does not name yet. The spec file is owned elsewhere; when it gains
// these actions, the test below fails until they are removed from this list,
// so the list cannot rot.
var extraActionsPendingSpec = map[Action]bool{
	ActionFlightApprove: true, ActionFlightRelease: true, ActionFlightResume: true, ActionFlightDeny: true,
	ActionFlightStep: true, ActionFlightRollbackStart: true, ActionFlightRollbackCheck: true, ActionFlightGate: true,
}

func TestCatalogMatchesSpecDocument(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/architecture/audit-events.md")
	if err != nil {
		t.Fatalf("reading the spec: %v", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "## 4. What must be logged")
	end := strings.Index(doc, "## 5.")
	if start < 0 || end < start {
		t.Fatal("cannot find section 4 in the spec")
	}
	section := doc[start:end]
	re := regexp.MustCompile("`([a-z_]+(?:\\.[a-z_]+)+)`")
	want := map[Action]bool{}
	for _, m := range re.FindAllStringSubmatch(section, -1) {
		want[Action(m[1])] = true
	}
	if len(want) < 60 {
		t.Fatalf("parsed only %d actions from the spec", len(want))
	}
	c := DefaultCatalog()
	for a := range want {
		if _, ok := c.Lookup(a); !ok {
			t.Errorf("spec action %s missing from the catalog", a)
		}
	}
	for _, a := range c.Actions() {
		switch {
		case want[a] && extraActionsPendingSpec[a]:
			t.Errorf("action %s is now in spec section 4: remove it from extraActionsPendingSpec", a)
		case !want[a] && !extraActionsPendingSpec[a]:
			t.Errorf("catalog action %s is not in spec section 4", a)
		}
	}
	for a := range extraActionsPendingSpec {
		if _, ok := c.Lookup(a); !ok {
			t.Errorf("pending action %s is not in the catalog", a)
		}
	}
}

// TestServerActions checks the actions internal/server emits, with the shapes
// its AuditEvent converter will produce.
func TestServerActions(t *testing.T) {
	t.Parallel()
	clock := NewManualClock(testEpoch)
	build := func(t *testing.T, a Action, mutate func(*Builder)) error {
		t.Helper()
		b := NewWith(testDefaults(), a).Message("Server event.")
		mutate(b)
		decision := Authorization{Decision: DecisionAllow, Reasons: []string{"system action"}}
		if strings.Contains(string(a), "rejected") || a == ActionAuthFailure {
			decision = Authorization{Decision: DecisionDeny, Reasons: []string{"unauthenticated"}}
		}
		b.Authz(decision)
		_, err := b.Build(clock)
		return err
	}
	src := Endpoint{IP: "192.0.2.77", Port: 5150}
	t.Run("anonymous actor", func(t *testing.T) {
		t.Parallel()
		a := AnonymousActor()
		if a.Type != ActorUser || a.UID != AnonymousActorUID || a.Auth != nil || a.Name != "" {
			t.Errorf("unexpected anonymous actor %+v", a)
		}
	})
	for _, tc := range []struct {
		name   string
		action Action
		mutate func(*Builder)
		want   string // empty means valid
	}{
		{"auth.failure anonymous", ActionAuthFailure, func(b *Builder) {
			b.Actor(AnonymousActor()).Source(src).Outcome(StatusDenied, "unauthenticated", "no credentials presented")
		}, ""},
		{"auth.failure anonymous needs src", ActionAuthFailure, func(b *Builder) {
			b.Actor(AnonymousActor()).Outcome(StatusDenied, "unauthenticated", "no credentials presented")
		}, "src_endpoint"},
		{"request.rejected anonymous", ActionRequestRejected, func(b *Builder) {
			b.Actor(AnonymousActor()).Source(src).Outcome(StatusDenied, "rate_limited", "too many requests")
		}, ""},
		{"request.rejected cannot succeed", ActionRequestRejected, func(b *Builder) {
			b.Actor(AnonymousActor()).Source(src)
		}, "status"},
		{"request.rejected needs a code", ActionRequestRejected, func(b *Builder) {
			b.Actor(AnonymousActor()).Source(src).Outcome(StatusDenied, "", "")
		}, "status_code"},
		{"server.panic failure", ActionServerPanic, func(b *Builder) {
			b.Actor(Actor{Type: ActorSystem, UID: "fd-server"}).Outcome(StatusFailure, "panic", "handler panic recovered")
		}, ""},
		{"server.panic cannot succeed", ActionServerPanic, func(b *Builder) {
			b.Actor(Actor{Type: ActorSystem, UID: "fd-server"})
		}, "status"},
		{"server.tls.reload failure", ActionServerTLSReload, func(b *Builder) {
			b.Actor(Actor{Type: ActorSystem, UID: "fd-server"}).Outcome(StatusFailure, "reload_failed", "certificate reload failed")
		}, ""},
		{"server.tls.reload denied is not allowed", ActionServerTLSReload, func(b *Builder) {
			b.Actor(Actor{Type: ActorSystem, UID: "fd-server"}).Outcome(StatusDenied, "x", "x")
		}, "status"},
		{"server.start needs a system actor", ActionServerStart, func(b *Builder) {
			b.Actor(Actor{Type: ActorUser, UID: "u1", Auth: &ActorAuth{Method: "password"}}).Source(src)
		}, "actor.type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := build(t, tc.action, tc.mutate)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("error %v does not mention %q", err, tc.want)
			}
		})
	}
}

func TestComplianceIDsWellFormed(t *testing.T) {
	t.Parallel()
	frameworks := map[string]bool{}
	for _, f := range []string{
		"PCI-DSS-4.0.1", "SOX-PCAOB-AS2201", "SOX-SEC-S-X", "SOX-SEC-802", "SOC2-TSC-2017r2022",
		"HIPAA-SR", "GDPR-2016-679", "CCPA-2026", "CPPA-REGS-2026", "NIST-800-53r5", "NIST-800-171r3",
		"CMMC-L2-800-171r2", "ISO-27001-2022", "NYDFS-500-2023", "CJIS-6.1",
	} {
		frameworks[f] = true
	}
	seen := map[string]bool{}
	for _, ctl := range Controls() {
		if !ValidControlID(ctl.ID) {
			t.Errorf("control %q is malformed", ctl.ID)
		}
		if !frameworks[ControlFramework(ctl.ID)] {
			t.Errorf("control %q has unknown framework", ctl.ID)
		}
		if seen[ctl.ID] {
			t.Errorf("duplicate control %q", ctl.ID)
		}
		seen[ctl.ID] = true
		if ctl.Title == "" {
			t.Errorf("control %q has no title", ctl.ID)
		}
		if ctl.Verified {
			t.Errorf("control %q claims to be verified, but the list is pending verification", ctl.ID)
		}
	}
	// The IDs the work order named, in the research document's spelling.
	for _, id := range []string{
		"PCI-DSS-4.0.1:10.2.1.2", "PCI-DSS-4.0.1:10.2.2", "NIST-800-53r5:AU-2", "NIST-800-53r5:AU-3",
		"NIST-800-53r5:AU-9", "SOC2-TSC-2017r2022:CC6.1", "SOC2-TSC-2017r2022:CC7.2", "SOC2-TSC-2017r2022:CC8.1",
		"ISO-27001-2022:A.8.15", "HIPAA-SR:164.312(b)", "NYDFS-500-2023:500.6(a)", "GDPR-2016-679:Art.30",
		"CPPA-REGS-2026:7101",
	} {
		if _, ok := KnownControl(id); !ok {
			t.Errorf("expected control %s in the table", id)
		}
	}
	used := map[string]bool{}
	for _, a := range DefaultCatalog().Actions() {
		s, _ := DefaultCatalog().Lookup(a)
		prev := ""
		for _, id := range s.Compliance {
			if !seen[id] {
				t.Errorf("%s maps to %q, which is not in the control table", a, id)
			}
			if id <= prev {
				t.Errorf("%s: compliance list not sorted and unique at %q", a, id)
			}
			prev = id
			used[id] = true
		}
	}
	// Every framework family of the ten must be reachable from at least one action.
	usedFamilies := map[string]bool{}
	for id := range used {
		fw := ControlFramework(id)
		switch {
		case strings.HasPrefix(fw, "PCI"):
			usedFamilies["PCI"] = true
		case strings.HasPrefix(fw, "SOX"):
			usedFamilies["SOX"] = true
		case strings.HasPrefix(fw, "SOC2"):
			usedFamilies["SOC2"] = true
		case strings.HasPrefix(fw, "HIPAA"):
			usedFamilies["HIPAA"] = true
		case strings.HasPrefix(fw, "GDPR"):
			usedFamilies["GDPR"] = true
		case strings.HasPrefix(fw, "CPPA") || strings.HasPrefix(fw, "CCPA"):
			usedFamilies["CCPA"] = true
		case strings.HasPrefix(fw, "NIST"):
			usedFamilies["NIST"] = true
		case strings.HasPrefix(fw, "ISO"):
			usedFamilies["ISO"] = true
		case strings.HasPrefix(fw, "NYDFS"):
			usedFamilies["NYDFS"] = true
		case strings.HasPrefix(fw, "CJIS"):
			usedFamilies["CJIS"] = true
		}
	}
	if len(usedFamilies) != 10 {
		t.Errorf("catalog maps to %d of the ten framework families: %v", len(usedFamilies), usedFamilies)
	}
	for _, bad := range []string{"", "PCI", "PCI:", ":AU-2", "pci-dss:1", "NIST AU-2:x", "X:-1", "X:a b"} {
		if ValidControlID(bad) {
			t.Errorf("%q should be malformed", bad)
		}
	}
	if _, ok := KnownControl("NOPE:1"); ok {
		t.Error("unknown control reported as known")
	}
}

func TestCatalogExtension(t *testing.T) {
	t.Parallel()
	c := DefaultCatalog().Clone()
	if err := c.AddCompliance(ActionUserCreate, "FOO-1:9.9"); err != nil {
		t.Fatal(err)
	}
	s, _ := c.Lookup(ActionUserCreate)
	found := false
	for _, id := range s.Compliance {
		found = found || id == "FOO-1:9.9"
	}
	if !found {
		t.Error("added control missing")
	}
	// The shared catalog is untouched.
	orig, _ := DefaultCatalog().Lookup(ActionUserCreate)
	for _, id := range orig.Compliance {
		if id == "FOO-1:9.9" {
			t.Error("Clone leaked into the default catalog")
		}
	}
	if err := c.AddCompliance("no.such", "FOO-1:1"); !errors.Is(err, ErrUnknownAction) {
		t.Errorf("got %v", err)
	}
	if err := c.AddCompliance(ActionUserCreate, "bad id"); err == nil {
		t.Error("malformed control accepted")
	}
	c.AddSecretAttributes("customThing")
	if !c.IsSecretAttribute("CUSTOMTHING") || DefaultCatalog().IsSecretAttribute("customThing") {
		t.Error("secret attribute set not independent or not case-insensitive")
	}

	// A new action can be added and used.
	spec := s
	spec.Action = "custom.action"
	if err := c.Set(spec); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Lookup("custom.action"); !ok {
		t.Error("custom action not found")
	}
	l := c.Actions()
	if l[0] > l[len(l)-1] {
		t.Error("Actions not sorted")
	}
}

func TestNewCatalogRejects(t *testing.T) {
	t.Parallel()
	good, _ := DefaultCatalog().Lookup(ActionUserCreate)
	cases := map[string]func(*ActionSpec){
		"empty action":      func(s *ActionSpec) { s.Action = "" },
		"padded action":     func(s *ActionSpec) { s.Action = " x" },
		"bad severity":      func(s *ActionSpec) { s.Severity = 9 },
		"no class":          func(s *ActionSpec) { s.ClassUID = 0 },
		"no activity name":  func(s *ActionSpec) { s.ActivityName = "" },
		"malformed control": func(s *ActionSpec) { s.Compliance = []string{"nope"} },
		"negative activity": func(s *ActionSpec) { s.ActivityID = -1 },
		"no class name":     func(s *ActionSpec) { s.ClassName = "" },
	}
	for name, mut := range cases {
		s := good
		s.Compliance = append([]string(nil), good.Compliance...)
		mut(&s)
		if _, err := NewCatalog([]ActionSpec{s}, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewCatalog([]ActionSpec{good, good}, nil); err == nil {
		t.Error("duplicate action accepted")
	}
	if _, ok := DefaultCatalog().Lookup("nope"); ok {
		t.Error("lookup of unknown action succeeded")
	}
}
