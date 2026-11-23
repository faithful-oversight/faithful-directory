// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
)

// Module is the part of `go list -m -json` output the license check reads.
type Module struct {
	Path    string `json:"Path"`
	Version string `json:"Version"`
	Dir     string `json:"Dir"`
	Main    bool   `json:"Main"`
	Replace *struct {
		Path string `json:"Path"`
		Dir  string `json:"Dir"`
	} `json:"Replace"`
}

// moduleLister returns the modules in the build list. Tests replace it.
type moduleLister func() ([]Module, error)

// goListModules runs `go list -m -json all`.
func goListModules() ([]Module, error) {
	cmd := exec.CommandContext(context.Background(), "go", "list", "-m", "-json", "all")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -m -json all: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return parseModules(bytes.NewReader(out))
}

// parseModules decodes the stream of JSON objects that go list prints.
func parseModules(r io.Reader) ([]Module, error) {
	dec := json.NewDecoder(r)
	var mods []Module
	for {
		var m Module
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				return mods, nil
			}
			return nil, fmt.Errorf("decoding go list output: %w", err)
		}
		mods = append(mods, m)
	}
}

// LicensePolicy lists the SPDX identifiers that are allowed and the modules
// whose license has been reviewed by hand.
type LicensePolicy struct {
	Allow      map[string]bool
	Exceptions map[string]string // module path -> reason
}

// ParseLicensePolicy reads "allow <SPDX>..." and "exception <module> <reason...>" lines.
func ParseLicensePolicy(r io.Reader) (LicensePolicy, error) {
	p := LicensePolicy{Allow: map[string]bool{}, Exceptions: map[string]string{}}
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		fields := strings.Fields(stripComment(sc.Text()))
		if len(fields) == 0 {
			continue
		}
		switch {
		case fields[0] == "allow" && len(fields) > 1:
			for _, id := range fields[1:] {
				p.Allow[id] = true
			}
		case fields[0] == "exception" && len(fields) >= 3:
			p.Exceptions[fields[1]] = strings.Join(fields[2:], " ")
		default:
			return LicensePolicy{}, fmt.Errorf("license policy line %d: want \"allow <SPDX>...\" or \"exception <module> <reason>\"", lineNo)
		}
	}
	if err := sc.Err(); err != nil {
		return LicensePolicy{}, fmt.Errorf("reading license policy: %w", err)
	}
	if len(p.Allow) == 0 {
		return LicensePolicy{}, errors.New("license policy allows no licenses")
	}
	return p, nil
}

// licenseNames are the base names (without extension) of files that hold a license.
var licenseNames = []string{
	"license",
	"licence", //nolint:misspell // LICENCE is a file name some projects really use
	"copying",
	"unlicense",
}

func isLicenseFile(name string) bool {
	base := strings.ToLower(name)
	for _, n := range licenseNames {
		if base == n || strings.HasPrefix(base, n+".") || strings.HasPrefix(base, n+"-") || strings.HasPrefix(base, n+"_") {
			return true
		}
	}
	return false
}

// signature identifies a license: it matches when text contains every string
// in at least one of the groups in anyOf.
type signature struct {
	id    string
	anyOf [][]string
}

// signatures are tried in order, so the more specific licenses come first.
var signatures = []signature{
	{"AGPL", [][]string{{"gnu affero general public license"}}},
	{"LGPL", [][]string{{"gnu lesser general public license"}, {"gnu library general public license"}}},
	{"GPL", [][]string{{"gnu general public license"}}},
	{"SSPL", [][]string{{"server side public license"}}},
	{"BUSL", [][]string{{"business source license"}}},
	{"MPL-2.0", [][]string{{"mozilla public license version 2.0"}, {"mozilla public license, version 2.0"}}},
	{"Apache-2.0", [][]string{{"apache license", "version 2.0"}}},
	{"MIT", [][]string{{"permission is hereby granted, free of charge, to any person obtaining a copy"}}},
	{"ISC", [][]string{
		{"permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted"},
		{"permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted"},
	}},
	{"BSD-4-Clause", [][]string{{"redistribution and use in source and binary forms", "all advertising materials"}}},
	{"BSD-3-Clause", [][]string{{"redistribution and use in source and binary forms", "neither the name"}}},
	{"BSD-2-Clause", [][]string{{"redistribution and use in source and binary forms"}}},
	{"Unlicense", [][]string{{"this is free and unencumbered software released into the public domain"}}},
}

// Classify identifies a license from its text. It recognizes the licenses that
// matter for this project's policy and a few common ones that must be refused;
// anything else returns "UNKNOWN". It is deliberately conservative: it needs
// the characteristic sentences, not just a name.
func Classify(text string) string {
	t := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	for _, sig := range signatures {
		for _, group := range sig.anyOf {
			if containsAll(t, group) {
				return sig.id
			}
		}
	}
	return "UNKNOWN"
}

func containsAll(text string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(text, p) {
			return false
		}
	}
	return true
}

// Result is the license verdict for one module.
type Result struct {
	Module    string
	Version   string
	Licenses  []string
	OK        bool
	Reason    string
	Exception string
}

// CheckModules classifies every non-main module. A module passes when at least
// one license file in it is on the allow list (a dual-licensed module may be
// used under either license) or when the policy lists it as an exception.
func CheckModules(mods []Module, pol LicensePolicy) []Result {
	var out []Result
	for _, m := range mods {
		if m.Main {
			continue
		}
		r := Result{Module: m.Path, Version: m.Version}
		if reason, ok := pol.Exceptions[m.Path]; ok {
			r.OK, r.Exception = true, reason
			out = append(out, r)
			continue
		}
		dir := m.Dir
		if m.Replace != nil && m.Replace.Dir != "" {
			dir = m.Replace.Dir
		}
		ids, err := licensesIn(dir)
		r.Licenses = ids
		switch {
		case err != nil:
			r.Reason = err.Error()
		case len(ids) == 0:
			r.Reason = "no license file found"
		default:
			for _, id := range ids {
				if pol.Allow[id] {
					r.OK = true
				}
			}
			if !r.OK {
				r.Reason = "no allowed license among " + strings.Join(ids, ", ")
			}
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Module < out[j].Module })
	return out
}

// licensesIn returns the distinct license identifiers found in a module directory.
func licensesIn(dir string) ([]string, error) {
	if dir == "" {
		return nil, errors.New("module is not in the module cache (run go mod download)")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading module directory: %w", err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !isLicenseFile(e.Name()) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", e.Name(), err)
		}
		seen[Classify(string(data))] = true
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func runLicenses(args []string, stdout, stderr io.Writer, list moduleLister) int {
	flags := flag.NewFlagSet("licenses", flag.ContinueOnError)
	flags.SetOutput(stderr)
	policyFile := flags.String("policy", "tools/license-policy.txt", "license policy file")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	f, err := os.Open(*policyFile)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint licenses: %v\n", err)
		return exitFailure
	}
	defer f.Close()
	pol, err := ParseLicensePolicy(f)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint licenses: %v\n", err)
		return exitFailure
	}
	mods, err := list()
	if err != nil {
		fmt.Fprintf(stderr, "fdlint licenses: %v\n", err)
		return exitFailure
	}
	results := CheckModules(mods, pol)
	if len(results) == 0 {
		fmt.Fprintln(stdout, "fdlint licenses: no third-party modules; nothing to check")
		return exitOK
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "MODULE\tVERSION\tLICENSE\tRESULT")
	bad := 0
	for _, r := range results {
		res := "ok"
		switch {
		case r.Exception != "":
			res = "exception: " + r.Exception
		case !r.OK:
			res = "FAIL: " + r.Reason
			bad++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Module, r.Version, strings.Join(r.Licenses, ","), res)
	}
	_ = tw.Flush()
	if bad > 0 {
		fmt.Fprintf(stderr, "fdlint licenses: %d module(s) without an allowed license\n", bad)
		return exitFindings
	}
	fmt.Fprintf(stdout, "fdlint licenses: %d modules, all licenses allowed\n", len(results))
	return exitOK
}
