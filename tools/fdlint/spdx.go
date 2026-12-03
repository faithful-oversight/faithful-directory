// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

const (
	licenseID = "Apache-2.0"
	holder    = "Faithful Oversight, LLC"
	// The tag names are built from parts so that the REUSE tool, which reads any
	// text that looks like a tag, does not mistake this file's strings for headers.
	copyrightTag = "SPDX-" + "FileCopyrightText: "
	licenseTag   = "SPDX-" + "License-Identifier: "
)

// copyrightRE accepts a year or a year range followed by the copyright holder.
var copyrightRE = regexp.MustCompile(`^` + copyrightTag + `20[0-9]{2}(-20[0-9]{2})? ` + regexp.QuoteMeta(holder) + `$`)

// commentPrefix returns the line-comment prefix for a source file, or "" if
// the file type does not need a header.
func commentPrefix(p string) string {
	switch path.Ext(p) {
	case ".go", ".ts", ".tsx", ".js", ".mjs", ".cjs":
		return "//"
	case ".sh", ".bash", ".py":
		return "#"
	}
	return ""
}

// CheckSPDX verifies that a source file begins with the project's SPDX header:
// the copyright line, then the license line, with only a shebang allowed
// before them. Generated Go files are exempt.
func CheckSPDX(filePath string, src []byte) []Finding {
	prefix := commentPrefix(filePath)
	if prefix == "" {
		return nil
	}
	text := string(src)
	lines := strings.Split(text, "\n")
	if path.Ext(filePath) == ".go" && generatedHeader(lines) {
		return nil
	}
	start := 0
	if len(lines) > 0 && strings.HasPrefix(lines[0], "#!") {
		start = 1
	}
	problem := func(line int, msg string) []Finding {
		return []Finding{{File: filePath, Line: line, Col: 1, Rule: ruleSPDX, Message: msg}}
	}
	if len(lines) < start+2 {
		return problem(1, "missing SPDX header: "+headerHint(prefix))
	}
	copyright := strings.TrimSpace(strings.TrimPrefix(lines[start], prefix))
	if !strings.HasPrefix(lines[start], prefix+" ") || !copyrightRE.MatchString(copyright) {
		return problem(start+1, "line must be \""+prefix+" "+copyrightTag+"2026 "+holder+"\"")
	}
	license := strings.TrimSpace(strings.TrimPrefix(lines[start+1], prefix))
	if !strings.HasPrefix(lines[start+1], prefix+" ") || license != licenseTag+licenseID {
		return problem(start+2, "line must be \""+prefix+" "+licenseTag+licenseID+"\"")
	}
	return nil
}

func headerHint(prefix string) string {
	return prefix + " " + copyrightTag + "2026 " + holder + " then " + prefix + " " + licenseTag + licenseID
}

// generatedHeader reports whether the leading comments mark generated code.
func generatedHeader(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "package ") {
			return false
		}
		if strings.HasPrefix(l, "// Code generated ") && strings.HasSuffix(l, " DO NOT EDIT.") {
			return true
		}
	}
	return false
}

// spdxSkipTop are top-level directories whose files are covered by REUSE.toml
// annotations rather than inline headers (documentation, design sources).
var spdxSkipTop = map[string]bool{"docs": true}

func runSPDX(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("spdx", flag.ContinueOnError)
	flags.SetOutput(stderr)
	format := flags.String("format", "text", "output format: text or github")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	roots := flags.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	files, err := walkFiles(roots)
	if err != nil {
		fmt.Fprintf(stderr, "fdlint spdx: %v\n", err)
		return exitFailure
	}
	var all []Finding
	checked := 0
	for _, file := range files {
		if commentPrefix(file) == "" || spdxSkipTop[strings.SplitN(file, "/", 2)[0]] {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			fmt.Fprintf(stderr, "fdlint spdx: %v\n", err)
			return exitFailure
		}
		checked++
		all = append(all, CheckSPDX(file, src)...)
	}
	sortFindings(all)
	printFindings(stdout, all, *format)
	if len(all) > 0 {
		fmt.Fprintf(stderr, "fdlint spdx: %d file(s) without a valid header, of %d checked\n", len(all), checked)
		return exitFindings
	}
	fmt.Fprintf(stdout, "fdlint spdx: %d source files checked, all have headers\n", checked)
	return exitOK
}
