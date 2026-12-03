// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"strings"
	"testing"
)

const testModule = "example.com/m"

const profile = `mode: atomic
example.com/m/internal/audit/a.go:1.1,2.2 10 1
example.com/m/internal/audit/a.go:3.1,4.2 10 0
example.com/m/internal/ldapx/l.go:1.1,2.2 5 3
example.com/m/internal/other/o.go:1.1,2.2 9 1
example.com/m/internal/other/o.go:3.1,4.2 1 0
example.com/m/internal/other/o.go:3.1,4.2 1 2
example.com/m/cmd/x/main.go:1.1,2.2 4 0
example.com/m/root.go:1.1,2.2 2 1
`

const thresholds = `# test
default 90
internal/audit 95
internal/ldapx 95
internal/ldapx/deep 100
exclude cmd
`

func TestParseProfile(t *testing.T) {
	t.Parallel()
	pkgs, err := ParseProfile(strings.NewReader(profile), testModule)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PkgCover{}
	for _, p := range pkgs {
		got[p.Dir] = p
	}
	want := map[string][2]int{
		"internal/audit": {10, 20},
		"internal/ldapx": {5, 5},
		"internal/other": {10, 10}, // the repeated block counts as covered if any listing covered it
		"cmd/x":          {0, 4},
		".":              {2, 2},
	}
	if len(got) != len(want) {
		t.Fatalf("packages = %v", got)
	}
	for dir, w := range want {
		if g := got[dir]; g.Covered != w[0] || g.Total != w[1] {
			t.Errorf("%s: covered/total = %d/%d, want %d/%d", dir, g.Covered, g.Total, w[0], w[1])
		}
	}
}

func TestParseProfileErrors(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"empty":         "",
		"no mode":       "example.com/m/a.go:1.1,2.2 1 1\n",
		"no colon":      "mode: set\nnonsense\n",
		"wrong fields":  "mode: set\nexample.com/m/a.go:1.1,2.2 1\n",
		"bad numbers":   "mode: set\nexample.com/m/a.go:1.1,2.2 x y\n",
		"blank only":    "\n\n",
		"mode then bad": "mode: set\nexample.com/m/a.go:1.1,2.2 1 1\ngarbage here\n",
	} {
		if _, err := ParseProfile(strings.NewReader(in), testModule); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// A profile with only a mode line is valid: nothing was measured.
	pkgs, err := ParseProfile(strings.NewReader("mode: set\n"), testModule)
	if err != nil || len(pkgs) != 0 {
		t.Errorf("mode only: %v, %v", pkgs, err)
	}
}

func TestParseThresholds(t *testing.T) {
	t.Parallel()
	th, err := ParseThresholds(strings.NewReader(thresholds))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		dir      string
		want     float64
		excluded bool
	}{
		{"internal/audit", 95, false},
		{"internal/audit/sub", 95, false},
		{"internal/ldapx/deep/x", 100, false},
		{"internal/ldapx", 95, false},
		{"internal/auditor", 90, false},
		{"internal/other", 90, false},
		{"cmd/x", 0, true},
		{".", 90, false},
	}
	for _, c := range cases {
		got, ex := th.required(c.dir)
		if got != c.want || ex != c.excluded {
			t.Errorf("required(%q) = %v, %v; want %v, %v", c.dir, got, ex, c.want, c.excluded)
		}
	}
	for name, in := range map[string]string{
		"no default":   "internal/a 90\n",
		"three fields": "default 90 extra\n",
		"not a number": "default high\n",
		"over 100":     "default 101\n",
		"negative":     "default -1\n",
	} {
		if _, err := ParseThresholds(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestEvaluateAndTable(t *testing.T) {
	t.Parallel()
	pkgs, err := ParseProfile(strings.NewReader(profile), testModule)
	if err != nil {
		t.Fatal(err)
	}
	th, err := ParseThresholds(strings.NewReader(thresholds))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	failures := PrintTable(&buf, Evaluate(pkgs, th))
	if failures != 1 {
		t.Errorf("failures = %d, want 1 (internal/audit at 50%% needs 95%%)\n%s", failures, buf.String())
	}
	out := buf.String()
	for _, want := range []string{"PACKAGE", "internal/audit", "FAIL", "excluded", "95.0%", "internal/other"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

func TestPkgCoverPercent(t *testing.T) {
	t.Parallel()
	if got := (PkgCover{}).Percent(); got != 100 {
		t.Errorf("empty package = %v", got)
	}
	r := Row{PkgCover: PkgCover{Covered: 9, Total: 10}, Required: 90}
	if !r.Pass() {
		t.Error("exactly at the threshold must pass")
	}
	r.Covered = 8
	if r.Pass() {
		t.Error("below the threshold must fail")
	}
}

func TestModuleOf(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":      "// comment\nmodule example.com/m\n\ngo 1.24\n",
		"quoted/go.m": "module \"example.com/q\"\n",
		"none/go.m":   "go 1.24\n",
	})
	inDir(t, root)
	if m, err := moduleOf("go.mod"); err != nil || m != "example.com/m" {
		t.Errorf("moduleOf = %q, %v", m, err)
	}
	if m, err := moduleOf("quoted/go.m"); err != nil || m != "example.com/q" {
		t.Errorf("quoted moduleOf = %q, %v", m, err)
	}
	if _, err := moduleOf("none/go.m"); err == nil {
		t.Error("expected an error without a module line")
	}
	if _, err := moduleOf("missing"); err == nil {
		t.Error("expected an error for a missing file")
	}
}

func TestRunCoverage(t *testing.T) {
	root := writeTree(t, map[string]string{
		"go.mod":         "module example.com/m\n",
		"thresholds.txt": thresholds,
		"low.out":        profile,
		"high.out":       "mode: atomic\nexample.com/m/internal/audit/a.go:1.1,2.2 10 1\n",
		"empty.out":      "",
		"bad-th.txt":     "nonsense\n",
	})
	inDir(t, root)
	var out, errb bytes.Buffer
	if code := run([]string{"coverage", "-profile", "low.out", "-thresholds", "thresholds.txt"}, &out, &errb); code != exitFindings {
		t.Errorf("low: exit %d\n%s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"coverage", "-profile", "high.out", "-thresholds", "thresholds.txt", "-module", "example.com/m"}, &out, &errb); code != exitOK {
		t.Errorf("high: exit %d\n%s%s", code, out.String(), errb.String())
	}
	cases := [][]string{
		{"coverage", "-profile", "missing.out", "-thresholds", "thresholds.txt"},
		{"coverage", "-profile", "empty.out", "-thresholds", "thresholds.txt"},
		{"coverage", "-profile", "high.out", "-thresholds", "missing.txt"},
		{"coverage", "-profile", "high.out", "-thresholds", "bad-th.txt"},
	}
	for _, c := range cases {
		if code := run(c, &out, &errb); code != exitFailure {
			t.Errorf("%v: exit %d, want %d", c, code, exitFailure)
		}
	}
	if code := run([]string{"coverage", "-bogus"}, &out, &errb); code != exitUsage {
		t.Errorf("bad flag: exit %d", code)
	}
}

func TestRunCoverageWithoutGoMod(t *testing.T) {
	root := writeTree(t, map[string]string{"thresholds.txt": thresholds, "p.out": "mode: set\n"})
	inDir(t, root)
	var out, errb bytes.Buffer
	if code := run([]string{"coverage", "-profile", "p.out", "-thresholds", "thresholds.txt"}, &out, &errb); code != exitFailure {
		t.Errorf("exit %d, want %d", code, exitFailure)
	}
}
