// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
)

// Finding is one problem found in one file.
type Finding struct {
	File    string
	Line    int
	Col     int
	Rule    string
	Message string
}

// sortFindings orders findings by file, line, column and rule so output is stable.
func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Col != b.Col {
			return a.Col < b.Col
		}
		return a.Rule < b.Rule
	})
}

// printFindings writes findings as plain text or as GitHub workflow annotations.
func printFindings(w io.Writer, findings []Finding, format string) {
	for _, f := range findings {
		if format == "github" {
			fmt.Fprintf(w, "::error file=%s,line=%d,col=%d,title=fdlint %s::%s\n",
				f.File, f.Line, f.Col, f.Rule, escapeAnnotation(f.Message))
			continue
		}
		fmt.Fprintf(w, "%s:%d:%d: [%s] %s\n", f.File, f.Line, f.Col, f.Rule, f.Message)
	}
}

func escapeAnnotation(s string) string {
	r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	return r.Replace(s)
}

// skipDirs are directories no check descends into.
var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"testdata":     true,
	"dist":         true,
	"build":        true,
}

// walkFiles returns every file under the given roots (files or directories),
// as slash-separated paths relative to the working directory, skipping
// directories in skipDirs and hidden tool directories such as .tools and .vale.
func walkFiles(roots []string) ([]string, error) {
	var files []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root && skipDir(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			files = append(files, filepath.ToSlash(filepath.Clean(path)))
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("walking %s: %w", root, err)
		}
	}
	sort.Strings(files)
	return files, nil
}

func skipDir(name string) bool {
	if skip, ok := skipDirs[name]; ok {
		return skip
	}
	switch name {
	case ".tools", ".vale", ".venv", ".cache":
		return true
	}
	return false
}
