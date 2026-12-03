// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package intent

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// quote renders s as a Cedar string literal. It escapes the quote and the
// backslash, uses the short escapes Cedar defines for newline, carriage
// return, tab and NUL, and writes every other control, format or otherwise
// non-printable character as \u{hex}, so the literal always stays on one line
// and cannot terminate early.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == 0:
			b.WriteString(`\0`)
		case r == unicode.ReplacementChar || !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\u{%X}`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// comment makes s safe for a single // comment line: any character that could
// end the line or hide text becomes a space.
func comment(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || (unicode.IsPrint(r) && r != unicode.ReplacementChar) {
			return r
		}
		return ' '
	}, s)
}

func entity(typ, id string) string { return typ + "::" + quote(id) }

func (v Value) cedar() string {
	switch v.kind {
	case kindString:
		return quote(v.s)
	case kindLong:
		return strconv.FormatInt(v.n, 10)
	default:
		return strconv.FormatBool(v.b)
	}
}

func (c Condition) cedar() string {
	switch c.Op {
	case "":
		return c.Attribute
	case OpContains:
		if c.Value != nil {
			return c.Attribute + ".contains(" + c.Value.cedar() + ")"
		}
		return c.Attribute + ".contains(" + c.Ref + ")"
	}
	if c.Value != nil {
		return c.Attribute + " " + c.Op + " " + c.Value.cedar()
	}
	return c.Attribute + " " + c.Op + " " + c.Ref
}

func (r Rule) head() string {
	var b strings.Builder
	if r.Effect == EffectForbid {
		b.WriteString("forbid (\n")
	} else {
		b.WriteString("permit (\n")
	}
	switch {
	case r.PrincipalType != "" && r.PrincipalRole != "":
		fmt.Fprintf(&b, "  principal is %s in %s,\n", r.PrincipalType, entity("Role", r.PrincipalRole))
	case r.PrincipalRole != "":
		fmt.Fprintf(&b, "  principal in %s,\n", entity("Role", r.PrincipalRole))
	case r.PrincipalType != "":
		fmt.Fprintf(&b, "  principal is %s,\n", r.PrincipalType)
	default:
		b.WriteString("  principal,\n")
	}
	if len(r.Actions) == 1 {
		fmt.Fprintf(&b, "  action == %s,\n", entity("Action", r.Actions[0]))
	} else {
		acts := make([]string, len(r.Actions))
		for i, a := range r.Actions {
			acts[i] = entity("Action", a)
		}
		fmt.Fprintf(&b, "  action in [%s],\n", strings.Join(acts, ", "))
	}
	switch {
	case r.ResourceID != "":
		fmt.Fprintf(&b, "  resource == %s\n", entity(r.ResourceType, r.ResourceID))
	case r.ResourceType != "":
		fmt.Fprintf(&b, "  resource is %s\n", r.ResourceType)
	default:
		b.WriteString("  resource\n")
	}
	b.WriteString(")")
	return b.String()
}

// whenClauses lists the conjuncts of the rule's when block in a fixed order:
// declared conditions, then approvals, duration, verification, step-up and
// ticket requirements.
func (r Rule) whenClauses() []string {
	var out []string
	for _, c := range r.Conditions {
		out = append(out, c.cedar())
	}
	if a := r.Approvals; a != nil {
		out = append(out, fmt.Sprintf("context.approvals >= %d", a.Count))
		if len(a.Roles) > 0 {
			roles := make([]string, len(a.Roles))
			for i, role := range a.Roles {
				roles[i] = quote(role)
			}
			out = append(out, "context.approverRoles.containsAll(["+strings.Join(roles, ", ")+"])")
		}
	}
	if r.MaxDuration != "" {
		out = append(out, "context.duration <= duration("+quote(r.MaxDuration)+")")
	}
	if r.RequireVerification {
		out = append(out, "context.verified")
	}
	if r.RequireStepUp {
		out = append(out, "context.stepUp")
	}
	if r.RequireTicket {
		out = append(out, `context.ticket != ""`)
	}
	return out
}

func block(keyword string, clauses []string) string {
	if len(clauses) == 0 {
		return ""
	}
	if len(clauses) == 1 {
		return " " + keyword + " { " + clauses[0] + " }"
	}
	return " " + keyword + " {\n  " + strings.Join(clauses, " &&\n  ") + "\n}"
}

// Compile renders the intent's rules as Cedar policy text. The output is
// deterministic. It returns an error wrapping ErrInvalid if the intent does
// not validate; it never emits text built from invalid input.
//
// Each rule becomes one policy annotated with @intent, @intent_version and
// @rule so that every authorization decision can record the intent and
// version that allowed it. The sentence and effects appear only in comments,
// sanitized to one line each.
func Compile(i *Intent) (string, error) {
	if err := i.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "// %s version %d\n", i.ID, i.Version)
	fmt.Fprintf(&b, "// %s\n", comment(i.Sentence))
	fmt.Fprintf(&b, "// Owner: %s\n", comment(i.Owner))
	for _, e := range i.Effects {
		fmt.Fprintf(&b, "// Effect: %s\n", comment(e))
	}
	for n, r := range i.Rules {
		b.WriteString("\n")
		fmt.Fprintf(&b, "@intent(%s)\n@intent_version(%s)\n@rule(%s)\n", quote(i.ID), quote(strconv.Itoa(i.Version)), quote(strconv.Itoa(n+1)))
		b.WriteString(r.head())
		b.WriteString(block("when", r.whenClauses()))
		var unless []string
		for _, c := range r.Unless {
			unless = append(unless, c.cedar())
		}
		b.WriteString(block("unless", unless))
		b.WriteString(";\n")
	}
	return b.String(), nil
}
