// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Rule names. They appear in findings, in ignore directives and in the policy
// file's "disable" lines.
const (
	ruleLDAPFilter      = "ldap-filter"
	ruleExecImport      = "exec-import"
	ruleMathRand        = "math-rand"
	ruleInsecureTLS     = "insecure-skip-verify"
	ruleHTTPDefault     = "http-default-client"
	ruleHTTPClientTO    = "http-client-timeout"
	ruleHTTPServerTO    = "http-server-timeout"
	ruleTodoIssue       = "todo-issue"
	ruleNolintReason    = "nolint-reason"
	rulePanic           = "panic"
	ruleStdlibLog       = "stdlib-log"
	ruleTimeNow         = "time-now"
	ruleIgnoreReason    = "ignore-reason"
	ruleIgnoreUnknown   = "ignore-unknown-rule"
	ruleSPDX            = "spdx"
	directivePrefixText = "fdlint:ignore"
)

// allRules lists every rule that an ignore directive or a disable line may name.
var allRules = []string{
	ruleLDAPFilter, ruleExecImport, ruleMathRand, ruleInsecureTLS, ruleHTTPDefault,
	ruleHTTPClientTO, ruleHTTPServerTO, ruleTodoIssue, ruleNolintReason, rulePanic,
	ruleStdlibLog, ruleTimeNow,
}

// Policy says where each otherwise forbidden construct is allowed. Every list
// holds slash-separated paths relative to the repository root: a directory
// (which also covers the directories beneath it) or a single file.
type Policy struct {
	ExecAllowed  []string
	LDAPAllowed  []string
	ClockAllowed []string
	LogAllowed   []string
	RandAllowed  []string
	PanicAllowed []string
	Disabled     map[string]bool
}

// DefaultPolicy is the policy used when no file is given.
func DefaultPolicy() Policy {
	return Policy{
		ExecAllowed:  []string{"internal/execx", "tools/fdlint"},
		LDAPAllowed:  []string{"internal/ldapx"},
		ClockAllowed: []string{"cmd", "internal/clock"},
		LogAllowed:   []string{"cmd", "internal/logging"},
		Disabled:     map[string]bool{},
	}
}

// ParsePolicy reads a policy file. Lines are "<directive> <value>..."; "#"
// starts a comment. Directives: exec-allowed, ldap-allowed, clock-allowed,
// log-allowed, rand-allowed, panic-allowed (each adds directories or files) and
// disable (adds rules).
// A policy file replaces the default lists entirely, so a repository states
// every exception it has.
func ParsePolicy(r io.Reader) (Policy, error) {
	p := Policy{Disabled: map[string]bool{}}
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return Policy{}, fmt.Errorf("policy line %d: %q needs a value", lineNo, line)
		}
		values := fields[1:]
		switch fields[0] {
		case "exec-allowed":
			p.ExecAllowed = append(p.ExecAllowed, values...)
		case "ldap-allowed":
			p.LDAPAllowed = append(p.LDAPAllowed, values...)
		case "clock-allowed":
			p.ClockAllowed = append(p.ClockAllowed, values...)
		case "log-allowed":
			p.LogAllowed = append(p.LogAllowed, values...)
		case "rand-allowed":
			p.RandAllowed = append(p.RandAllowed, values...)
		case "panic-allowed":
			p.PanicAllowed = append(p.PanicAllowed, values...)
		case "disable":
			for _, v := range values {
				if !knownRule(v) {
					return Policy{}, fmt.Errorf("policy line %d: unknown rule %q", lineNo, v)
				}
				p.Disabled[v] = true
			}
		default:
			return Policy{}, fmt.Errorf("policy line %d: unknown directive %q", lineNo, fields[0])
		}
	}
	if err := sc.Err(); err != nil {
		return Policy{}, fmt.Errorf("reading policy: %w", err)
	}
	return p, nil
}

func stripComment(s string) string {
	before, _, _ := strings.Cut(s, "#")
	return before
}

func knownRule(name string) bool {
	return slices.Contains(allRules, name)
}

// under reports whether dir is one of the listed directories or beneath one.
func under(dir string, list []string) bool {
	for _, p := range list {
		p = strings.TrimSuffix(p, "/")
		if dir == p || strings.HasPrefix(dir, p+"/") {
			return true
		}
	}
	return false
}
