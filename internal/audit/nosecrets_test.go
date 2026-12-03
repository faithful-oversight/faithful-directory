// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

func secretFixtures() map[string]string {
	return map[string]string{
		"password": fakePassword(),
		"jwt":      fakeJWT(),
		"pem":      fakePEMHeader(),
		"aws":      fakeAWSKey(),
		"bearer":   fakeBearer(),
		"github":   fakeGitHubToken(),
		"slack":    fakeSlackToken(),
	}
}

// strongSecrets are the fixtures the pattern scanner must catch wherever they appear.
func strongSecrets() map[string]string {
	m := secretFixtures()
	delete(m, "password")
	return m
}

// outputsOf renders an event through every output path: JSON, canonical JSON,
// OCSF, CEF and LEEF (each in both profiles) and the pseudonymized copy.
func outputsOf(tb testing.TB, e Event) []string {
	tb.Helper()
	out := make([]string, 0, 10)
	raw, err := json.Marshal(e)
	if err != nil {
		tb.Fatal(err)
	}
	out = append(out, string(raw))
	canon, err := CanonicalJSON(e)
	if err != nil {
		tb.Fatal(err)
	}
	out = append(out, string(canon))
	for _, p := range []Profile{ProfileFull, ProfileMinimal} {
		o, err := EncodeOCSF(e, p)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, string(o))
		c, err := EncodeCEF(e, p)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, c)
		l, err := EncodeLEEF(e, p)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, l)
	}
	ps, err := Pseudonymize(e, testPseudonymizer(tb))
	if err != nil {
		tb.Fatal(err)
	}
	praw, _ := json.Marshal(ps)
	out = append(out, string(praw))
	return out
}

// TestNoSecretsInEvents builds, for every action in the catalog, events that
// carry secret-bearing inputs, and asserts that no serialized output contains
// a secret and that secrets in ordinary fields are rejected without echoing them.
func TestNoSecretsInEvents(t *testing.T) {
	t.Parallel()
	exhaustive := os.Getenv("FD_EXHAUSTIVE") == "1"
	sampledKinds := slices.Sorted(maps.Keys(strongSecrets()))
	secrets := secretFixtures()
	for i, a := range DefaultCatalog().Actions() {
		// The full injection matrix runs for every twelfth action (every fifth,
		// and the whole catalog's reduced matrix, when FD_EXHAUSTIVE=1 in the
		// nightly job); the rest get the three fields that differ most. The
		// matrix is the slow part of the suite under -race.
		full := i%12 == 0 || (exhaustive && i%5 == 0)
		t.Run(string(a), func(t *testing.T) {
			t.Parallel()
			spec := mustSpec(t, a)
			clock := NewManualClock(testEpoch)

			// A: secret attributes are redacted, whatever the caller passes.
			b := sampleBuilder(testDefaults(), spec)
			if spec.Rules.Changes != ChangesForbidden {
				for _, attr := range DefaultSecretAttributes() {
					b.Change(attr, OpReplace, secrets["password"], secrets["jwt"])
				}
				b.ChangeSecret("customSecretAttr", OpAdd, nil, secrets["pem"])
				b.Change("description", OpReplace, "before text", "after text")
				if spec.Rules.SecretAction {
					b.changes = b.changes[:len(b.changes)-1] // no ordinary attribute on a secret action
				}
			}
			e, err := b.Build(clock)
			if spec.Rules.SecretAction && spec.Rules.Changes != ChangesForbidden && err != nil {
				// An ordinary attribute on a secret action is refused; retry without it.
				t.Fatalf("secret action sample failed: %v", err)
			}
			if err != nil {
				t.Fatalf("build with secret attributes failed: %v", err)
			}
			for i, out := range outputsOf(t, e) {
				for name, s := range secrets {
					if strings.Contains(out, s) {
						t.Errorf("output %d contains the %s fixture", i, name)
					}
				}
				if fs := ScanSecrets(out); len(fs) != 0 {
					t.Errorf("output %d matches secret pattern %s", i, patternNames(fs))
				}
			}
			if fs := ScanEvent(e, ScanOptions{AllChangeValues: true}); len(fs) != 0 {
				t.Errorf("strict event scan: %s", patternNames(fs))
			}
			for i, ch := range e.Changes {
				if (spec.Rules.SecretAction || DefaultCatalog().IsSecretAttribute(ch.Attribute) || ch.Attribute == "customSecretAttr") && (!ch.Redacted || ch.Before != nil || ch.After != nil) {
					t.Errorf("change %d (%s) is not redacted: %+v", i, ch.Attribute, ch)
				}
			}

			// B: secrets in ordinary fields are replaced at Build, never quoted,
			// and recorded in privacy.redactions. (Build does not refuse the
			// event: an audited action is not blocked by what it mentions.)
			injections := map[string]func(*Builder, string){
				"message":       func(b *Builder, s string) { b.Message("note: " + s) },
				"actor name":    func(b *Builder, s string) { b.actor.Name = s },
				"target name":   func(b *Builder, s string) { b.targets[0].Name = s },
				"justification": func(b *Builder, s string) { b.authz.Justification = s },
				"reason":        func(b *Builder, s string) { b.authz.Reasons = append(b.authz.Reasons, s) },
				"request id":    func(b *Builder, s string) { b.corr.RequestID = s },
				"status detail": func(b *Builder, s string) {
					st := StatusFailure
					if len(spec.Rules.Statuses) > 0 && !slices.Contains(spec.Rules.Statuses, st) {
						st = StatusDenied // an action that cannot fail (flight.deny) takes a denial
					}
					b.Outcome(st, "E", s)
					b.authz.Decision = DecisionDeny
					b.authz.Approvals = nil
				},
			}
			if spec.Rules.Changes != ChangesForbidden {
				injections["change value"] = func(b *Builder, s string) { b.Change("description", OpReplace, "old", s) }
				injections["change nested"] = func(b *Builder, s string) {
					b.Change("blob", OpAdd, nil, map[string]any{"inner": []any{"x", s}})
				}
			}
			for where, inject := range injections {
				if where == "target name" && spec.Rules.Targets == TargetsOptional {
					continue
				}
				if !full && where != "message" && where != "change value" && where != "status detail" {
					continue
				}
				if where == "status detail" && len(spec.Rules.Statuses) > 0 &&
					!slices.Contains(spec.Rules.Statuses, StatusFailure) && !slices.Contains(spec.Rules.Statuses, StatusDenied) {
					continue // the action has no status that carries a detail
				}
				for name, s := range strongSecrets() {
					if !full && !exhaustive && name != sampledKinds[i%len(sampledKinds)] {
						continue // one kind of secret per action; every kind across the catalog (FD_EXHAUSTIVE=1 runs all)
					}
					if name == "aws" && (where == "target name" || where == "actor name") {
						continue // identity fields take only self-delimiting patterns, and not AWS key IDs (R3-5)
					}
					bb := sampleBuilder(testDefaults(), spec)
					if len(bb.targets) == 0 && spec.Rules.Targets == TargetsRequired {
						bb.targets = []Target{{Type: TargetUser, UID: "x", Name: "n"}}
					}
					inject(bb, s)
					got, err := bb.Build(clock)
					if spec.Rules.SecretAction && strings.HasPrefix(where, "change") {
						// Every change on a secret action is redacted, so the value is
						// dropped rather than rejected. Either way it must not survive.
						if err != nil {
							t.Errorf("%s in %s on a secret action: %v", name, where, err)
							continue
						}
						for i, out := range outputsOf(t, got) {
							if strings.Contains(out, s) {
								t.Errorf("%s in %s survived into output %d", name, where, i)
							}
						}
						continue
					}
					if err != nil {
						// A field with a format of its own (a request id) may reject the
						// replacement text. The error must still not quote the secret.
						if strings.Contains(err.Error(), s) {
							t.Errorf("error for %s in %s quotes the secret", name, where)
						}
						if where != "request id" {
							t.Errorf("%s in %s: Build failed: %v", name, where, err)
						}
						continue
					}
					if len(got.Privacy.Redactions) == 0 {
						t.Errorf("%s fixture in %s was neither redacted nor reported", name, where)
					}
					for i, out := range outputsOf(t, got) {
						if strings.Contains(out, s) {
							t.Errorf("%s in %s survived into output %d", name, where, i)
						}
						if fs := ScanSecrets(out); len(fs) != 0 {
							t.Errorf("%s in %s: output %d still matches %s", name, where, i, patternNames(fs))
						}
					}
				}
			}
		})
	}
}

// TestSecretFindingsAreReported checks Validate, the defense behind Build's
// redaction: an event that reaches it with a strong secret in an ordinary
// field (it was built by hand, or redaction missed it) is rejected with a
// Secret problem at the right path.
func TestSecretFindingsAreReported(t *testing.T) {
	t.Parallel()
	spec := mustSpec(t, ActionUserUpdate)
	for name, s := range strongSecrets() {
		cases := map[string]string{
			"message":                  "message",
			"actor.name":               "actor.name",
			"authorization.reasons[1]": "authorization.reasons[1]",
			"changes[1].after":         "changes[1].after",
		}
		for label, path := range cases {
			if label == "actor.name" && name == "aws" {
				continue // identity fields take only self-delimiting patterns, and not AWS key IDs (R3-5)
			}
			e, err := sampleBuilder(testDefaults(), spec).Change("notes", OpAdd, nil, "ok").Build(NewManualClock(testEpoch))
			if err != nil {
				t.Fatal(err)
			}
			e.Authorization.Reasons = []string{"policy", "ok"}
			switch label {
			case "message":
				e.Message = s
			case "actor.name":
				e.Actor.Name = s
			case "authorization.reasons[1]":
				e.Authorization.Reasons[1] = s
			case "changes[1].after":
				e.Changes[1].After = s
			}
			err = Validate(e)
			if !errors.Is(err, ErrSecretDetected) {
				t.Errorf("%s at %s: not reported as a secret: %v", name, label, err)
				continue
			}
			found := false
			for _, p := range Problems(err) {
				found = found || (p.Secret && p.Path == path)
			}
			if !found {
				t.Errorf("%s at %s: no secret problem at %s: %v", name, label, path, err)
			}
		}
	}
}
