// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rulesOf(t *testing.T, file, src string, pol Policy) []string {
	t.Helper()
	found, err := CheckGoFile(file, []byte(src), pol)
	if err != nil {
		t.Fatalf("CheckGoFile(%s): %v", file, err)
	}
	rules := make([]string, 0, len(found))
	for _, f := range found {
		rules = append(rules, f.Rule)
	}
	return rules
}

func sameRules(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestCheckGoFile(t *testing.T) {
	t.Parallel()
	allowFile := DefaultPolicy()
	allowFile.PanicAllowed = []string{"internal/server/middleware.go"}
	const hdr = "package p\n\n"
	tests := []struct {
		name string
		file string
		src  string
		want []string
	}{
		{"clean", "internal/a/a.go", hdr + "func f() int { return 1 }\n", nil},
		{
			"sprintf filter", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f(u string) string { return fmt.Sprintf(\"(&(objectClass=user)(sAMAccountName=%s))\", u) }\n",
			[]string{ruleLDAPFilter},
		},
		{
			"sprintf filter allowed in ldapx", "internal/ldapx/f.go",
			"package p\nimport \"fmt\"\nfunc f(u string) string { return fmt.Sprintf(\"(uid=%s)\", u) }\n",
			nil,
		},
		{
			"sprintf without values is not a builder", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f() string { return fmt.Sprintf(\"(uid=*)\") }\n",
			nil,
		},
		{
			"sprintf of ordinary text", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f(n int) string { return fmt.Sprintf(\"count (a) is %d\", n) }\n",
			nil,
		},
		{
			"fprintf filter", "internal/a/a.go",
			"package p\nimport (\"fmt\"; \"io\")\nfunc f(w io.Writer, u string) { fmt.Fprintf(w, \"(cn=%s)\", u) }\n",
			[]string{ruleLDAPFilter},
		},
		{
			"appendf filter", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f(b []byte, u string) []byte { return fmt.Appendf(b, \"(|(cn=%s)(uid=%s))\", u, u) }\n",
			[]string{ruleLDAPFilter},
		},
		{
			"sprint filter", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f(u string) string { return fmt.Sprint(\"(uid=\", u, \")\") }\n",
			[]string{ruleLDAPFilter},
		},
		{
			"errorf is not checked", "internal/a/a.go",
			"package p\nimport \"fmt\"\nfunc f(u string) error { return fmt.Errorf(\"bad (uid=%s)\", u) }\n",
			nil,
		},
		{
			"concat filter once per chain", "internal/a/a.go",
			"package p\nfunc f(u, v string) string { return \"(&(uid=\" + u + \")(cn=\" + v + \"))\" }\n",
			[]string{ruleLDAPFilter},
		},
		{
			"concat of constants", "internal/a/a.go",
			"package p\nconst c = \"(uid=\" + \"x)\"\n",
			nil,
		},
		{
			"concat filter allowed in ldapx", "internal/ldapx/f.go",
			"package p\nfunc f(u string) string { return \"(uid=\" + u + \")\" }\n",
			nil,
		},
		{
			"concat non filter", "internal/a/a.go",
			"package p\nfunc f(u string) string { return \"hello \" + u }\n",
			nil,
		},
		{
			"arithmetic plus", "internal/a/a.go",
			"package p\nfunc f(a, b int) int { return a + b }\n",
			nil,
		},
		{
			"exec import", "internal/a/a.go",
			"package p\nimport \"os/exec\"\nvar _ = exec.Command\n",
			[]string{ruleExecImport},
		},
		{
			"exec import approved", "internal/execx/x.go",
			"package p\nimport \"os/exec\"\nvar _ = exec.Command\n",
			nil,
		},
		{
			"math rand", "internal/a/a.go",
			"package p\nimport \"math/rand\"\nvar _ = rand.Int\n",
			[]string{ruleMathRand},
		},
		{
			"math rand v2", "internal/a/a.go",
			"package p\nimport \"math/rand/v2\"\nvar _ = rand.Int\n",
			[]string{ruleMathRand},
		},
		{
			"math rand in test", "internal/a/a_test.go",
			"package p\nimport \"math/rand\"\nvar _ = rand.Int\n",
			nil,
		},
		{
			"crypto rand", "internal/a/a.go",
			"package p\nimport \"crypto/rand\"\nvar _ = rand.Read\n",
			nil,
		},
		{
			"insecure skip verify key", "internal/a/a.go",
			"package p\nimport \"crypto/tls\"\nvar _ = tls.Config{InsecureSkipVerify: false}\n",
			[]string{ruleInsecureTLS},
		},
		{
			"insecure skip verify assign", "internal/a/a.go",
			"package p\nimport \"crypto/tls\"\nfunc f(c *tls.Config) { c.InsecureSkipVerify = true }\n",
			[]string{ruleInsecureTLS},
		},
		{
			"http get", "internal/a/a.go",
			"package p\nimport \"net/http\"\nfunc f() { _, _ = http.Get(\"https://example.com\") }\n",
			[]string{ruleHTTPDefault},
		},
		{
			"http default client", "internal/a/a.go",
			"package p\nimport \"net/http\"\nvar c = http.DefaultClient\n",
			[]string{ruleHTTPDefault},
		},
		{
			"http client without timeout", "internal/a/a.go",
			"package p\nimport \"net/http\"\nvar c = &http.Client{}\n",
			[]string{ruleHTTPClientTO},
		},
		{
			"http client with timeout", "internal/a/a.go",
			"package p\nimport (\"net/http\"; \"time\")\nvar c = &http.Client{Timeout: time.Second}\n",
			nil,
		},
		{
			"http server without header timeout", "internal/a/a.go",
			"package p\nimport \"net/http\"\nvar s = &http.Server{Addr: \":1\"}\n",
			[]string{ruleHTTPServerTO},
		},
		{
			"http server with header timeout", "internal/a/a.go",
			"package p\nimport (\"net/http\"; \"time\")\nvar s = &http.Server{ReadHeaderTimeout: time.Second}\n",
			nil,
		},
		{
			"unkeyed other literal", "internal/a/a.go",
			"package p\nimport \"net/http\"\nvar h = http.Header{}\nvar s = []int{1}\n",
			nil,
		},
		{
			"http listen and serve", "internal/a/a.go",
			"package p\nimport \"net/http\"\nfunc f() { _ = http.ListenAndServe(\":1\", nil) }\n",
			[]string{ruleHTTPServerTO},
		},
		{
			"aliased http", "internal/a/a.go",
			"package p\nimport h \"net/http\"\nfunc f() { _, _ = h.Head(\"x\") }\n",
			[]string{ruleHTTPDefault},
		},
		{
			"http name that is not the package", "internal/a/a.go",
			"package p\nfunc f(http interface{ Get(string) }) { http.Get(\"x\") }\n",
			nil,
		},
		{
			"receiver call", "internal/a/a.go",
			"package p\nfunc f(x interface{ Get(string) }) { x.Get(\"x\") }\n",
			nil,
		},
		{"panic in library", "internal/a/a.go", hdr + "func f() { panic(\"x\") }\n", []string{rulePanic}},
		{"panic in main", "cmd/x/main.go", "package main\nfunc main() { panic(\"x\") }\n", nil},
		{"panic in init of main", "cmd/x/main.go", "package main\nfunc init() { panic(\"x\") }\n", nil},
		{"panic in other func of main", "cmd/x/main.go", "package main\nfunc run() { panic(\"x\") }\nfunc main() {}\n", []string{rulePanic}},
		{"panic in test", "internal/a/a_test.go", hdr + "func f() { panic(\"x\") }\n", nil},
		{"panic in an allowed file", "internal/server/middleware.go", hdr + "func f() { panic(\"x\") }\n", nil},
		{"panic beside an allowed file", "internal/server/other.go", hdr + "func f() { panic(\"x\") }\n", []string{rulePanic}},
		{"panic at package level", "internal/a/a.go", hdr + "var _ = func() int { panic(\"x\") }()\n", []string{rulePanic}},
		{"stdlib log", "internal/a/a.go", "package p\nimport \"log\"\nvar _ = log.Println\n", []string{ruleStdlibLog}},
		{"stdlib log in main", "cmd/x/main.go", "package main\nimport \"log\"\nvar _ = log.Println\nfunc main() {}\n", nil},
		{"slog", "internal/a/a.go", "package p\nimport \"log/slog\"\nvar _ = slog.Info\n", nil},
		{"time now call", "internal/a/a.go", "package p\nimport \"time\"\nvar _ = time.Now()\n", []string{ruleTimeNow}},
		{"time now as value", "internal/a/a.go", "package p\nimport \"time\"\nvar now = time.Now\n", []string{ruleTimeNow}},
		{"time now in clock", "internal/clock/c.go", "package p\nimport \"time\"\nvar _ = time.Now()\n", nil},
		{"time since", "internal/a/a.go", "package p\nimport \"time\"\nvar _ = time.Since(time.Time{})\n", []string{ruleTimeNow}},
		{"generated file is skipped", "internal/a/gen.go", "// Code generated by x. DO NOT EDIT.\n\npackage p\nimport \"os/exec\"\nvar _ = exec.Command\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := rulesOf(t, tc.file, tc.src, allowFile)
			if !sameRules(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestComments(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{"bare marker", "package p\n// TODO fix this\n", []string{ruleTodoIssue}},
		{"fixme", "package p\n// FIXME: broken\n", []string{ruleTodoIssue}},
		{"marker with number", "package p\n// TODO(#12): fix this\n", nil},
		{"marker with repo issue", "package p\n// TODO(faithful-oversight/faithful-directory#12): fix this\n", nil},
		{"marker with url", "package p\n// TODO(https://example.com/issues/1): fix this\n", nil},
		{"marker with empty parens", "package p\n// TODO(): fix\n", []string{ruleTodoIssue}},
		{"two markers second bad", "package p\n// TODO(#1) and HACK later\n", []string{ruleTodoIssue}},
		{"block comment", "package p\n/*\nTODO fix\n*/\n", []string{ruleTodoIssue}},
		{"word inside text", "package p\n// the TODOS list is long\n", nil},
		{"marker in string is not a comment", "package p\nvar s = \"TODO fix\"\n", nil},
		{"bare nolint", "package p\n//nolint\nvar x int\n", []string{ruleNolintReason, ruleNolintReason}},
		{"nolint without reason", "package p\n//nolint:gosec\nvar x int\n", []string{ruleNolintReason}},
		{"nolint with short reason", "package p\n//nolint:gosec // ok\nvar x int\n", []string{ruleNolintReason}},
		{"nolint with reason", "package p\n//nolint:gosec // the value is a constant, not user input\nvar x int\n", nil},
		{"spaced nolint with reason", "package p\n// nolint:gosec // the value is a constant, not user input\nvar x int\n", nil},
		{"nolint mentioned in prose", "package p\n// we never use nolint here\nvar x int\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := rulesOf(t, "internal/a/a.go", tc.src, DefaultPolicy())
			if !sameRules(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIgnoreDirectives(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		src  string
		want []string
	}{
		{
			"same line", "package p\nimport \"os/exec\" //fdlint:ignore exec-import -- wraps the helper binary\nvar _ = exec.Command\n",
			nil,
		},
		{
			"previous line", "package p\n//fdlint:ignore exec-import -- wraps the helper binary\nimport \"os/exec\"\nvar _ = exec.Command\n",
			nil,
		},
		{
			"two lines away does not apply", "package p\n//fdlint:ignore exec-import -- wraps the helper binary\n\nimport \"os/exec\"\nvar _ = exec.Command\n",
			[]string{ruleExecImport},
		},
		{
			"missing reason", "package p\n//fdlint:ignore exec-import\nimport \"os/exec\"\nvar _ = exec.Command\n",
			[]string{ruleIgnoreReason, ruleExecImport},
		},
		{
			"short reason", "package p\n//fdlint:ignore exec-import -- no\nimport \"os/exec\"\nvar _ = exec.Command\n",
			[]string{ruleIgnoreReason, ruleExecImport},
		},
		{
			"unknown rule", "package p\n//fdlint:ignore nonsense -- a long enough reason\nvar x int\n",
			[]string{ruleIgnoreUnknown},
		},
		{
			"other rule not ignored", "package p\n//fdlint:ignore panic -- a long enough reason\nimport \"os/exec\"\nvar _ = exec.Command\n",
			[]string{ruleExecImport},
		},
		{
			"several rules", "package p\n//fdlint:ignore exec-import,math-rand -- test helper that needs both\nimport (\"os/exec\"; \"math/rand\")\nvar _, _ = exec.Command, rand.Int\n",
			nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := rulesOf(t, "internal/a/a.go", tc.src, DefaultPolicy())
			if !sameRules(got, tc.want) {
				t.Errorf("rules = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckGoFileParseError(t *testing.T) {
	t.Parallel()
	if _, err := CheckGoFile("a.go", []byte("package"), DefaultPolicy()); err == nil {
		t.Fatal("expected a parse error")
	}
}

func TestFindingPosition(t *testing.T) {
	t.Parallel()
	found, err := CheckGoFile("internal/a/a.go", []byte("package p\n\n// TODO later\n"), DefaultPolicy())
	if err != nil || len(found) != 1 {
		t.Fatalf("found %v, err %v", found, err)
	}
	if f := found[0]; f.Line != 3 || f.Col != 1 || f.File != "internal/a/a.go" {
		t.Errorf("finding = %+v", f)
	}
}

func TestDisabledRule(t *testing.T) {
	t.Parallel()
	pol := DefaultPolicy()
	pol.Disabled[rulePanic] = true
	got := rulesOf(t, "internal/a/a.go", "package p\nfunc f() { panic(1) }\n", pol)
	if len(got) != 0 {
		t.Errorf("rules = %v, want none", got)
	}
	if got := CheckTextFile("a.sh", []byte("# TODO later\n"), func() Policy { p := DefaultPolicy(); p.Disabled[ruleTodoIssue] = true; return p }()); got != nil {
		t.Errorf("text findings = %v, want none", got)
	}
}

func TestCheckTextFile(t *testing.T) {
	t.Parallel()
	src := "#!/bin/sh\n# TODO(#4): fine\necho x # FIXME broken\n# plain comment\necho \"${#a[@]}\"\n"
	got := CheckTextFile("scripts/x.sh", []byte(src), DefaultPolicy())
	if len(got) != 1 || got[0].Line != 3 || got[0].Rule != ruleTodoIssue {
		t.Errorf("findings = %+v", got)
	}
}

func TestParsePolicy(t *testing.T) {
	t.Parallel()
	in := "# comment\nexec-allowed a b # trailing\nldap-allowed c\nclock-allowed d\nlog-allowed e\nrand-allowed f\npanic-allowed g.go\ndisable panic time-now\n"
	p, err := ParsePolicy(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.ExecAllowed) != 2 || p.LDAPAllowed[0] != "c" || p.ClockAllowed[0] != "d" ||
		p.LogAllowed[0] != "e" || p.RandAllowed[0] != "f" || p.PanicAllowed[0] != "g.go" || !p.Disabled["panic"] || !p.Disabled["time-now"] {
		t.Errorf("policy = %+v", p)
	}
	for _, bad := range []string{"exec-allowed\n", "bogus x\n", "disable nonsense\n"} {
		if _, err := ParsePolicy(strings.NewReader(bad)); err == nil {
			t.Errorf("ParsePolicy(%q) succeeded, want an error", bad)
		}
	}
}

func TestUnder(t *testing.T) {
	t.Parallel()
	list := []string{"internal/x", "cmd/"}
	for dir, want := range map[string]bool{
		"internal/x": true, "internal/x/y": true, "internal/xy": false, "cmd": true, "cmd/a": true, "other": false,
	} {
		if got := under(dir, list); got != want {
			t.Errorf("under(%q) = %v, want %v", dir, got, want)
		}
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func inDir(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
}

// The subcommand tests change the working directory, so they do not run in parallel.

func TestRunRules(t *testing.T) {
	root := writeTree(t, map[string]string{
		"internal/a/a.go":         "package a\n\nfunc F() { panic(1) }\n",
		"internal/b/b.go":         "package b\n\nfunc G() int { return 1 }\n",
		"scripts/x.sh":            "# TODO later\n",
		"testdata/ignored.go":     "package x\nfunc f() { panic(1) }\n",
		"vendor/v/v.go":           "package v\nfunc f() { panic(1) }\n",
		"README.md":               "TODO in docs is not checked\n",
		"internal/a/policy.txt":   "",
		"node_modules/n/index.go": "package n\nfunc f() { panic(1) }\n",
	})
	inDir(t, root)

	var out, errb bytes.Buffer
	if code := run([]string{"rules"}, &out, &errb); code != exitFindings {
		t.Fatalf("exit = %d, want %d; out=%s err=%s", code, exitFindings, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "internal/a/a.go:3:") || !strings.Contains(out.String(), "scripts/x.sh:1:") {
		t.Errorf("output missing findings:\n%s", out.String())
	}
	if strings.Contains(out.String(), "testdata") || strings.Contains(out.String(), "vendor") || strings.Contains(out.String(), "node_modules") {
		t.Errorf("skipped directories were scanned:\n%s", out.String())
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"rules", "-format", "github", "internal/a"}, &out, &errb); code != exitFindings {
		t.Fatalf("github format exit = %d", code)
	}
	if !strings.HasPrefix(out.String(), "::error file=internal/a/a.go,line=3,") {
		t.Errorf("github output = %q", out.String())
	}

	out.Reset()
	errb.Reset()
	if code := run([]string{"rules", "internal/b"}, &out, &errb); code != exitOK {
		t.Fatalf("clean exit = %d; %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "no findings") {
		t.Errorf("output = %q", out.String())
	}
}

func TestRunRulesPolicyAndErrors(t *testing.T) {
	root := writeTree(t, map[string]string{
		"internal/a/a.go": "package a\n\nfunc F() { panic(1) }\n",
		"policy.txt":      "disable panic\n",
		"bad-policy.txt":  "bogus\n",
		"broken/b.go":     "package",
	})
	inDir(t, root)
	var out, errb bytes.Buffer
	if code := run([]string{"rules", "-policy", "policy.txt", "internal"}, &out, &errb); code != exitOK {
		t.Errorf("disabled rule: exit = %d, %s", code, errb.String())
	}
	if code := run([]string{"rules", "-policy", "missing.txt"}, &out, &errb); code != exitFailure {
		t.Errorf("missing policy: exit = %d", code)
	}
	if code := run([]string{"rules", "-policy", "bad-policy.txt"}, &out, &errb); code != exitFailure {
		t.Errorf("bad policy: exit = %d", code)
	}
	if code := run([]string{"rules", "broken"}, &out, &errb); code != exitFailure {
		t.Errorf("parse error: exit = %d", code)
	}
	if code := run([]string{"rules", "nonexistent"}, &out, &errb); code != exitFailure {
		t.Errorf("missing path: exit = %d", code)
	}
	if code := run([]string{"rules", "-format", "xml"}, &out, &errb); code != exitUsage {
		t.Errorf("bad format: exit = %d", code)
	}
	if code := run([]string{"rules", "-nonsense"}, &out, &errb); code != exitUsage {
		t.Errorf("bad flag: exit = %d", code)
	}
}

func writeFile(name, content string) error {
	return os.WriteFile(name, []byte(content), 0o600)
}
