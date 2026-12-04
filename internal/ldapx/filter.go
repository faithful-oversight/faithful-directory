// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Limits applied by both Parse and Build.
const (
	// MaxFilterLength is the maximum rendered or parsed filter length in bytes.
	MaxFilterLength = 16 * 1024
	// MaxFilterDepth is the maximum nesting of parentheses.
	MaxFilterDepth = 32
)

// Active Directory extensible matching rule OIDs.
const (
	// OIDMatchingRuleInChain is LDAP_MATCHING_RULE_IN_CHAIN.
	OIDMatchingRuleInChain = "1.2.840.113556.1.4.1941"
	// OIDMatchingRuleBitAnd is LDAP_MATCHING_RULE_BIT_AND.
	OIDMatchingRuleBitAnd = "1.2.840.113556.1.4.803"
	// OIDMatchingRuleBitOr is LDAP_MATCHING_RULE_BIT_OR.
	OIDMatchingRuleBitOr = "1.2.840.113556.1.4.804"
)

type kind uint8

const (
	kErr kind = iota
	kAnd
	kOr
	kNot
	kTrue
	kFalse
	kEq
	kGE
	kLE
	kApprox
	kPresent
	kSubstr
	kExt
)

// node is the immutable representation behind Filter. Nodes are never
// modified after construction, so they can be shared freely.
type node struct {
	kind    kind
	attr    string
	value   string // item and extensible value; substring "initial" is in initial
	raw     bool   // render every byte of value as \XX
	initial string
	final   string
	any     []string
	rule    string
	dnAttrs bool
	kids    []*node
	err     error
}

// Filter is an immutable LDAP search filter. The zero value is invalid and
// renders to ErrNilFilter.
type Filter struct{ n *node }

func fail(err error) Filter { return Filter{&node{kind: kErr, err: err}} }

// errEmptyAssertion is the reason given when an equality, ordering or
// approximate match carries no value. See the package comment.
const errEmptyAssertion = "empty assertion value; use Present to test whether an attribute exists"

func invalid(msg string) Filter {
	return fail(fmt.Errorf("%w: %s", ErrInvalidFilter, msg))
}

func composite(k kind, fs []Filter) Filter {
	if len(fs) == 0 {
		return fail(ErrEmptyComposite)
	}
	kids := make([]*node, len(fs))
	for i, f := range fs {
		if f.n == nil {
			return fail(ErrNilFilter)
		}
		kids[i] = f.n
	}
	return Filter{&node{kind: k, kids: kids}}
}

// And returns the conjunction of its operands. Zero operands is an error;
// use AllTrue for the explicit RFC 4526 absolute true filter.
func And(fs ...Filter) Filter { return composite(kAnd, fs) }

// Or returns the disjunction of its operands. Zero operands is an error;
// use AllFalse for the explicit RFC 4526 absolute false filter.
func Or(fs ...Filter) Filter { return composite(kOr, fs) }

// Not returns the negation of f.
func Not(f Filter) Filter {
	if f.n == nil {
		return fail(ErrNilFilter)
	}
	return Filter{&node{kind: kNot, kids: []*node{f.n}}}
}

// AllTrue is the RFC 4526 absolute true filter "(&)". It matches every entry
// and is therefore only available under this explicit name.
func AllTrue() Filter { return Filter{&node{kind: kTrue}} }

// AllFalse is the RFC 4526 absolute false filter "(|)".
func AllFalse() Filter { return Filter{&node{kind: kFalse}} }

func item(k kind, attr, value string, raw bool) Filter {
	if err := ValidateAttribute(attr); err != nil {
		return fail(err)
	}
	if value == "" {
		return invalid(errEmptyAssertion)
	}
	return Filter{&node{kind: k, attr: attr, value: value, raw: raw}}
}

// Eq matches attr=value. The value may contain any bytes; it is escaped. An
// empty value is refused with ErrInvalidFilter: see the package comment.
func Eq(attr, value string) Filter { return item(kEq, attr, value, false) }

// EqBytes matches attr against binary data; every byte is rendered as \XX.
// Empty data is refused with ErrInvalidFilter.
func EqBytes(attr string, value []byte) Filter { return item(kEq, attr, string(value), true) }

// GE matches attr>=value. An empty value is refused with ErrInvalidFilter.
func GE(attr, value string) Filter { return item(kGE, attr, value, false) }

// LE matches attr<=value. An empty value is refused with ErrInvalidFilter.
func LE(attr, value string) Filter { return item(kLE, attr, value, false) }

// Approx matches attr~=value. An empty value is refused with ErrInvalidFilter.
func Approx(attr, value string) Filter { return item(kApprox, attr, value, false) }

// Present matches entries that have attr.
func Present(attr string) Filter {
	if err := ValidateAttribute(attr); err != nil {
		return fail(err)
	}
	return Filter{&node{kind: kPresent, attr: attr}}
}

// Substring matches attr against initial*parts[0]*...*final. Empty initial or
// final means that part is absent. At least one component must be non-empty
// (use Present otherwise) and no element of parts may be empty.
func Substring(attr, initial string, parts []string, final string) Filter {
	if err := ValidateAttribute(attr); err != nil {
		return fail(err)
	}
	if initial == "" && final == "" && len(parts) == 0 {
		return invalid("substring needs at least one component; use Present")
	}
	if slices.Contains(parts, "") {
		return invalid("empty substring component")
	}
	return Filter{&node{kind: kSubstr, attr: attr, initial: initial, final: final, any: append([]string(nil), parts...)}}
}

// ExtensibleMatch builds (attr[:dn][:rule]:=value). attr may be empty if rule
// is set, and rule may be empty if attr is set; at least one is required.
func ExtensibleMatch(attr, rule, value string, dnAttrs bool) Filter {
	if attr == "" && rule == "" {
		return invalid("extensible match needs an attribute or a rule")
	}
	if attr != "" {
		if err := ValidateAttribute(attr); err != nil {
			return fail(err)
		}
	}
	if rule != "" {
		if err := validateRule(rule); err != nil {
			return fail(err)
		}
	}
	return Filter{&node{kind: kExt, attr: attr, rule: rule, value: value, dnAttrs: dnAttrs}}
}

// InChain matches entries whose DN-valued attribute attr (for example
// "memberOf") contains dn directly or through nested links, using
// LDAP_MATCHING_RULE_IN_CHAIN. The DN is parsed and re-escaped, so a
// malformed or hostile DN is rejected rather than interpolated.
func InChain(attr, dn string) Filter {
	d, err := ParseDN(dn)
	if err != nil {
		return fail(err)
	}
	if d.IsRoot() {
		return invalid("in-chain match needs a non-root DN")
	}
	return ExtensibleMatch(attr, OIDMatchingRuleInChain, d.String(), false)
}

// MemberOfChain matches users and groups that are transitive members of the
// group with the given DN: (memberOf:1.2.840.113556.1.4.1941:=dn).
func MemberOfChain(dn string) Filter { return InChain("memberOf", dn) }

// BitAnd matches when (attr & mask) == mask, using LDAP_MATCHING_RULE_BIT_AND.
func BitAnd(attr string, mask uint32) Filter {
	return ExtensibleMatch(attr, OIDMatchingRuleBitAnd, strconv.FormatUint(uint64(mask), 10), false)
}

// BitOr matches when (attr & mask) != 0, using LDAP_MATCHING_RULE_BIT_OR.
func BitOr(attr string, mask uint32) Filter {
	return ExtensibleMatch(attr, OIDMatchingRuleBitOr, strconv.FormatUint(uint64(mask), 10), false)
}

// EqDN matches a DN-valued attribute against dn, re-escaped from the parsed form.
func EqDN(attr string, dn DN) Filter { return Eq(attr, dn.String()) }

// ObjectGUIDEq matches objectGUID against the raw (mixed-endian) GUID bytes.
func ObjectGUIDEq(g [16]byte) Filter { return EqBytes("objectGUID", g[:]) }

// ObjectSIDEq matches objectSid against the binary form of sid.
func ObjectSIDEq(sid SID) Filter { return EqBytes("objectSid", sid.Bytes()) }

// writer accumulates output and enforces MaxFilterLength while rendering.
type writer struct {
	b strings.Builder
}

func (w *writer) put(s string) error {
	if w.b.Len()+len(s) > MaxFilterLength {
		return fmt.Errorf("%w: rendered filter exceeds %d bytes", ErrTooLong, MaxFilterLength)
	}
	w.b.WriteString(s)
	return nil
}

func (n *node) render(w *writer, depth int) error {
	if depth > MaxFilterDepth {
		return fmt.Errorf("%w: limit %d", ErrTooDeep, MaxFilterDepth)
	}
	switch n.kind {
	case kErr:
		return n.err
	case kAnd, kOr, kNot:
		return n.renderComposite(w, depth)
	case kTrue:
		return w.put("(&)")
	case kFalse:
		return w.put("(|)")
	case kEq, kGE, kLE, kApprox, kPresent, kSubstr, kExt:
		// Leaf nodes: written piece by piece below.
	}
	for _, s := range n.leafSteps() {
		if err := w.put(s); err != nil {
			return err
		}
	}
	return nil
}

// renderComposite writes an And, Or or Not node and its children.
func (n *node) renderComposite(w *writer, depth int) error {
	op := map[kind]string{kAnd: "&", kOr: "|", kNot: "!"}[n.kind]
	if err := w.put("(" + op); err != nil {
		return err
	}
	for _, k := range n.kids {
		if err := k.render(w, depth+1); err != nil {
			return err
		}
	}
	return w.put(")")
}

// leafSteps returns the pieces of a leaf node (a comparison, presence,
// substring or extensible match) in output order, parentheses included.
func (n *node) leafSteps() []string {
	steps := []string{"("}
	switch n.kind {
	case kPresent:
		steps = append(steps, n.attr, "=*")
	case kSubstr:
		steps = append(steps, n.attr, "=", EscapeValue(n.initial), "*")
		for _, a := range n.any {
			steps = append(steps, EscapeValue(a), "*")
		}
		steps = append(steps, EscapeValue(n.final))
	case kExt:
		steps = append(steps, n.attr)
		if n.dnAttrs {
			steps = append(steps, ":dn")
		}
		if n.rule != "" {
			steps = append(steps, ":", n.rule)
		}
		steps = append(steps, ":=", EscapeValue(n.value))
	default:
		op := map[kind]string{kEq: "=", kGE: ">=", kLE: "<=", kApprox: "~="}[n.kind]
		v := EscapeValue(n.value)
		if n.raw {
			v = EscapeBytes([]byte(n.value))
		}
		steps = append(steps, n.attr, op, v)
	}
	return append(steps, ")")
}

// Build renders the filter as an RFC 4515 string, or returns the first error
// found in the tree (invalid attribute, empty And/Or, nil child, limits).
func (f Filter) Build() (string, error) {
	if f.n == nil {
		return "", ErrNilFilter
	}
	var w writer
	if err := f.n.render(&w, 1); err != nil {
		return "", err
	}
	return w.b.String(), nil
}

// String renders the filter, or returns "" if it is invalid. The empty string
// is not a valid LDAP filter, so ignoring the error fails closed. Use Build
// when the reason matters.
func (f Filter) String() string {
	s, err := f.Build()
	if err != nil {
		return ""
	}
	return s
}

// Equal reports whether two filters have the same structure. The choice
// between Eq and EqBytes rendering is not significant.
func Equal(a, b Filter) bool { return equalNode(a.n, b.n) }

// Equal reports whether f and other have the same structure.
func (f Filter) Equal(other Filter) bool { return Equal(f, other) }

func equalNode(a, b *node) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil || !sameFields(a, b) {
		return false
	}
	if a.kind == kErr {
		return a.err.Error() == b.err.Error()
	}
	return slices.Equal(a.any, b.any) && slices.EqualFunc(a.kids, b.kids, equalNode)
}

// sameFields compares the scalar fields of two nodes and the lengths of their
// lists, so the element-wise comparison can assume equal lengths.
func sameFields(a, b *node) bool {
	return a.kind == b.kind && a.attr == b.attr && a.value == b.value &&
		a.initial == b.initial && a.final == b.final && a.rule == b.rule &&
		a.dnAttrs == b.dnAttrs && len(a.any) == len(b.any) && len(a.kids) == len(b.kids)
}
