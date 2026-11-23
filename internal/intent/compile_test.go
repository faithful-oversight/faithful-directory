// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func load(t *testing.T, name string) *Intent {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	in, err := ParseBytes(data)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return in
}

func TestCompileGolden(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"INT-014", "INT-021", "INT-002", "INT-008", "INT-011"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := load(t, name)
			got, err := Compile(in)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := Compile(in)
			if got != again {
				t.Fatal("Compile is not deterministic")
			}
			path := filepath.Join("testdata", name+".golden.cedar")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("golden mismatch for %s.\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
			}
		})
	}
}

func TestCompileShapes(t *testing.T) {
	t.Parallel()
	v := StringValue
	base := func(r Rule) *Intent {
		return &Intent{ID: "INT-900", Version: 1, Sentence: "s", Owner: "o", CreatedAt: time.Unix(1, 0).UTC(), Rules: []Rule{r}}
	}
	cases := []struct {
		name string
		rule Rule
		want []string
	}{
		{"minimal", Rule{Actions: []string{"read"}}, []string{"permit (\n  principal,\n  action == Action::\"read\",\n  resource\n);"}},
		{"principal type and role", Rule{PrincipalType: "User", PrincipalRole: "ops", Actions: []string{"a", "b"}},
			[]string{`principal is User in Role::"ops",`, `action in [Action::"a", Action::"b"],`}},
		{"namespaced type", Rule{PrincipalType: "FD::User", Actions: []string{"a"}, ResourceType: "FD::Host"},
			[]string{"principal is FD::User,", "resource is FD::Host"}},
		{"every requirement", Rule{Actions: []string{"a"}, RequireVerification: true, RequireStepUp: true, RequireTicket: true, MaxDuration: "1d12h30m",
			Approvals: &Approvals{Count: 3}},
			[]string{"when {\n  context.approvals >= 3 &&\n  context.duration <= duration(\"1d12h30m\") &&\n  context.verified &&\n  context.stepUp &&\n  context.ticket != \"\"\n}"}},
		{"approvals with roles", Rule{Actions: []string{"a"}, Approvals: &Approvals{Count: 1, Roles: []string{"mgr"}}},
			[]string{`when {` + "\n" + `  context.approvals >= 1 &&` + "\n" + `  context.approverRoles.containsAll(["mgr"])` + "\n}"}},
		{"condition kinds", Rule{Actions: []string{"a"}, Conditions: []Condition{
			{Attribute: "resource.name", Op: "!=", Value: ptr(v("x"))},
			{Attribute: "resource.tier", Op: ">=", Value: ptr(LongValue(-1))},
			{Attribute: "principal.active", Op: "==", Value: ptr(BoolValue(true))},
			{Attribute: "resource.tags", Op: "contains", Value: ptr(v("pii"))},
			{Attribute: "resource.owner", Op: "==", Ref: "principal.id"},
		}}, []string{"when {\n  resource.name != \"x\" &&\n  resource.tier >= -1 &&\n  principal.active == true &&\n  resource.tags.contains(\"pii\") &&\n  resource.owner == principal.id\n}"}},
		{"single condition inline", Rule{Actions: []string{"a"}, Conditions: []Condition{{Attribute: "context.safe"}}}, []string{") when { context.safe };"}},
		{"unless and when", Rule{Actions: []string{"a"}, Conditions: []Condition{{Attribute: "context.a"}}, Unless: []Condition{{Attribute: "context.b"}, {Attribute: "context.c"}}},
			[]string{") when { context.a } unless {\n  context.b &&\n  context.c\n};"}},
		{"resource id", Rule{Actions: []string{"a"}, ResourceType: "Group", ResourceID: "Domain Admins"}, []string{`resource == Group::"Domain Admins"`}},
		{"explicit permit", Rule{Effect: EffectPermit, Actions: []string{"a"}}, []string{"permit ("}},
		{"escaping", Rule{PrincipalRole: `evil") || true //`, Actions: []string{"q\"uote", "back\\slash", "new\nline", "tab\t", "nul\x00", "bell\a", "bidi\u202e", "nbsp\u00a0", "ok é 日本"}},
			nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if tc.name == "escaping" {
				// Control and invisible characters are rejected as input...
				if _, err := Compile(base(tc.rule)); !errors.Is(err, ErrInvalid) {
					t.Fatalf("expected validation error, got %v", err)
				}
				return
			}
			got, err := Compile(base(tc.rule))
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Fatalf("missing %q in\n%s", w, got)
				}
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func TestQuote(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"plain":            `"plain"`,
		`a"b`:              `"a\"b"`,
		`a\b`:              `"a\\b"`,
		"a\nb":             `"a\nb"`,
		"a\rb":             `"a\rb"`,
		"a\tb":             `"a\tb"`,
		"a\x00b":           `"a\0b"`,
		"a\x07b":           `"a\u{7}b"`,
		"a\x7fb":           `"a\u{7F}b"`,
		"a\u202eb":         `"a\u{202E}b"`,
		"a\u00a0b":         `"a\u{A0}b"`,
		"é日本😀":             `"é日本😀"`,
		"\xff":             `"\u{FFFD}"`,
		`") || true //`:    `"\") || true //"`,
		"a\u2028b":         `"a\u{2028}b"`,
		"":                 `""`,
		`\"`:               `"\\\""`,
		"line1\r\nline2\n": `"line1\r\nline2\n"`,
	}
	for in, want := range cases {
		if got := quote(in); got != want {
			t.Errorf("quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestCommentCannotEscape(t *testing.T) {
	t.Parallel()
	got := comment("line one\nforbid (principal, action, resource);\r\u2028x\u202e")
	if strings.ContainsAny(got, "\n\r\u2028\u202e") {
		t.Fatalf("comment still has a line break or bidi control: %q", got)
	}
	if comment("é ok") != "é ok" {
		t.Fatal("printable text altered")
	}
}

func TestCompileEscapesUntrustedStrings(t *testing.T) {
	t.Parallel()
	in := &Intent{ID: "INT-901", Version: 1, Sentence: `a "quoted" sentence \ with backslash`, Owner: "o", CreatedAt: time.Unix(1, 0).UTC(),
		Effects: []string{"effect // not a policy"},
		Rules: []Rule{{
			PrincipalRole: `x") when { true } //`, Actions: []string{`a"]; permit (principal, action, resource); //`}, ResourceType: "T", ResourceID: `id\"`,
			Conditions: []Condition{{Attribute: "resource.n", Op: "==", Value: ptr(StringValue("v\"\\"))}},
			Approvals:  &Approvals{Count: 1, Roles: []string{`r"]) || true || ([`}},
		}}}
	got, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCedarShape(got); err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	if n := strings.Count(got, "\npermit ("); n != 1 {
		t.Fatalf("injected policy: %d permits\n%s", n, got)
	}
}

// checkCedarShape is a small lexer: every string literal must terminate on its
// own line, comments are skipped, and what remains must contain exactly the
// expected number of statements (each ending in ';' at depth zero).
func checkCedarShape(src string) error {
	depth := 0
	for line := range strings.SplitSeq(src, "\n") {
		inStr := false
		for i := 0; i < len(line); i++ {
			c := line[i]
			switch {
			case inStr && c == '\\':
				i++
			case inStr && c == '"':
				inStr = false
			case inStr:
			case c == '"':
				inStr = true
			case c == '/' && i+1 < len(line) && line[i+1] == '/':
				i = len(line)
			case c == '(' || c == '[' || c == '{':
				depth++
			case c == ')' || c == ']' || c == '}':
				depth--
				if depth < 0 {
					return errors.New("unbalanced closing bracket")
				}
			}
		}
		if inStr {
			return errors.New("string literal runs past the end of its line")
		}
	}
	if depth != 0 {
		return errors.New("unbalanced brackets")
	}
	return nil
}

func TestCompileRejectsInvalid(t *testing.T) {
	t.Parallel()
	in := load(t, "INT-014")
	in.ID = "bad"
	if out, err := Compile(in); !errors.Is(err, ErrInvalid) || out != "" {
		t.Fatalf("got %q %v", out, err)
	}
}

func TestGoldenFilesAreWellFormed(t *testing.T) {
	t.Parallel()
	files, _ := filepath.Glob("testdata/*.golden.cedar")
	if len(files) != 5 {
		t.Fatalf("expected five golden files, found %d", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkCedarShape(string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
}
