// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
)

// Thresholds is the coverage policy: a default minimum, per-package overrides
// matched by directory prefix (the longest prefix wins) and excluded prefixes.
type Thresholds struct {
	Default  float64
	Override map[string]float64
	Exclude  []string
}

// ParseThresholds reads the thresholds file. Lines: "default <percent>",
// "<package-prefix> <percent>" and "exclude <package-prefix>". "#" starts a comment.
func ParseThresholds(r io.Reader) (Thresholds, error) {
	t := Thresholds{Override: map[string]float64{}}
	haveDefault := false
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		fields := strings.Fields(stripComment(sc.Text()))
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return Thresholds{}, fmt.Errorf("thresholds line %d: want \"<name> <value>\"", lineNo)
		}
		if fields[0] == "exclude" {
			t.Exclude = append(t.Exclude, strings.TrimSuffix(fields[1], "/"))
			continue
		}
		pct, err := strconv.ParseFloat(fields[1], 64)
		if err != nil || pct < 0 || pct > 100 {
			return Thresholds{}, fmt.Errorf("thresholds line %d: %q is not a percentage", lineNo, fields[1])
		}
		if fields[0] == "default" {
			t.Default = pct
			haveDefault = true
			continue
		}
		t.Override[strings.TrimSuffix(fields[0], "/")] = pct
	}
	if err := sc.Err(); err != nil {
		return Thresholds{}, fmt.Errorf("reading thresholds: %w", err)
	}
	if !haveDefault {
		return Thresholds{}, errors.New("thresholds file has no \"default\" line")
	}
	return t, nil
}

// required returns the minimum for a package directory, and whether it is excluded.
func (t Thresholds) required(dir string) (float64, bool) {
	if under(dir, t.Exclude) {
		return 0, true
	}
	best, bestLen := t.Default, -1
	for prefix, pct := range t.Override {
		if under(dir, []string{prefix}) && len(prefix) > bestLen {
			best, bestLen = pct, len(prefix)
		}
	}
	return best, false
}

// PkgCover is the statement coverage of one package.
type PkgCover struct {
	Dir     string
	Covered int
	Total   int
}

// Percent is the share of statements covered. A package with no statements is
// fully covered by definition.
func (p PkgCover) Percent() float64 {
	if p.Total == 0 {
		return 100
	}
	return 100 * float64(p.Covered) / float64(p.Total)
}

type blockKey struct {
	file string
	pos  string
}

type block struct {
	stmts   int
	covered bool
}

// ParseProfile reads a Go cover profile and returns per-package coverage, keyed
// by directory relative to the module root. A block listed more than once (by
// several test binaries) counts as covered if any listing covered it.
func ParseProfile(r io.Reader, module string) ([]PkgCover, error) {
	blocks, err := readBlocks(r)
	if err != nil {
		return nil, err
	}
	byDir := map[string]*PkgCover{}
	for key, b := range blocks {
		dir := relDir(key.file, module)
		p := byDir[dir]
		if p == nil {
			p = &PkgCover{Dir: dir}
			byDir[dir] = p
		}
		p.Total += b.stmts
		if b.covered {
			p.Covered += b.stmts
		}
	}
	out := make([]PkgCover, 0, len(byDir))
	for _, p := range byDir {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out, nil
}

// readBlocks parses the profile lines into one entry per distinct block.
func readBlocks(r io.Reader) (map[blockKey]*block, error) {
	blocks := map[blockKey]*block{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	sawMode := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !sawMode {
			if !strings.HasPrefix(line, "mode: ") {
				return nil, errors.New("cover profile does not start with a mode line")
			}
			sawMode = true
			continue
		}
		key, stmts, count, err := parseBlockLine(line)
		if err != nil {
			return nil, err
		}
		b := blocks[key]
		if b == nil {
			b = &block{stmts: stmts}
			blocks[key] = b
		}
		b.covered = b.covered || count > 0
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading cover profile: %w", err)
	}
	if !sawMode {
		return nil, errors.New("cover profile is empty")
	}
	return blocks, nil
}

// parseBlockLine parses "file:start,end numstmt count".
func parseBlockLine(line string) (key blockKey, stmts, count int, err error) {
	colon := strings.LastIndex(line, ":")
	if colon < 0 {
		return blockKey{}, 0, 0, fmt.Errorf("bad cover profile line %q", line)
	}
	fields := strings.Fields(line[colon+1:])
	if len(fields) != 3 {
		return blockKey{}, 0, 0, fmt.Errorf("bad cover profile line %q", line)
	}
	stmts, errStmts := strconv.Atoi(fields[1])
	count, errCount := strconv.Atoi(fields[2])
	if errStmts != nil || errCount != nil {
		return blockKey{}, 0, 0, fmt.Errorf("bad numbers in cover profile line %q", line)
	}
	return blockKey{file: line[:colon], pos: fields[0]}, stmts, count, nil
}

// relDir turns "module/internal/x/file.go" into "internal/x".
func relDir(file, module string) string {
	dir := path.Dir(file)
	if dir == module {
		return "."
	}
	return strings.TrimPrefix(dir, module+"/")
}

// Row is one line of the coverage table.
type Row struct {
	PkgCover
	Required float64
	Excluded bool
}

// Pass reports whether the package meets its minimum.
func (r Row) Pass() bool {
	return r.Excluded || r.Percent()+1e-9 >= r.Required
}

// Evaluate applies the thresholds to every package.
func Evaluate(pkgs []PkgCover, t Thresholds) []Row {
	rows := make([]Row, 0, len(pkgs))
	for _, p := range pkgs {
		req, excluded := t.required(p.Dir)
		rows = append(rows, Row{PkgCover: p, Required: req, Excluded: excluded})
	}
	return rows
}

// PrintTable writes the coverage table and returns the number of failures.
func PrintTable(w io.Writer, rows []Row) int {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PACKAGE\tSTATEMENTS\tCOVERAGE\tREQUIRED\tRESULT")
	failures := 0
	for _, r := range rows {
		result := "ok"
		required := fmt.Sprintf("%.1f%%", r.Required)
		switch {
		case r.Excluded:
			result, required = "excluded", "-"
		case !r.Pass():
			result = "FAIL"
			failures++
		}
		fmt.Fprintf(tw, "%s\t%d/%d\t%.1f%%\t%s\t%s\n", r.Dir, r.Covered, r.Total, r.Percent(), required, result)
	}
	_ = tw.Flush()
	return failures
}

// moduleOf reads the module path from a go.mod file.
func moduleOf(goMod string) (string, error) {
	data, err := os.ReadFile(goMod)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", goMod, err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), "\""), nil
		}
	}
	return "", fmt.Errorf("no module line in %s", goMod)
}

func runCoverage(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("coverage", flag.ContinueOnError)
	flags.SetOutput(stderr)
	profile := flags.String("profile", "coverage.out", "cover profile written by go test -coverprofile")
	thresholds := flags.String("thresholds", "tools/coverage-thresholds.txt", "thresholds file")
	module := flags.String("module", "", "module path (default: read from go.mod)")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *module == "" {
		m, err := moduleOf("go.mod")
		if err != nil {
			fmt.Fprintf(stderr, "fdlint coverage: %v\n", err)
			return exitFailure
		}
		*module = m
	}
	tf, err := os.Open(*thresholds)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint coverage: %v\n", err)
		return exitFailure
	}
	defer tf.Close()
	t, err := ParseThresholds(tf)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint coverage: %v\n", err)
		return exitFailure
	}
	pf, err := os.Open(*profile)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint coverage: %v\n", err)
		return exitFailure
	}
	defer pf.Close()
	pkgs, err := ParseProfile(pf, *module)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint coverage: %v\n", err)
		return exitFailure
	}
	failures := PrintTable(stdout, Evaluate(pkgs, t))
	if failures > 0 {
		fmt.Fprintf(stderr, "fdlint coverage: %d package(s) below the required statement coverage\n", failures)
		return exitFindings
	}
	fmt.Fprintf(stdout, "fdlint coverage: %d packages, all meet their threshold\n", len(pkgs))
	return exitOK
}
