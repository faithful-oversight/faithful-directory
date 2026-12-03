// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

type parser struct {
	s   string
	pos int
}

func (p *parser) errf(format string, args ...any) error {
	return fmt.Errorf("%w: offset %d: %s", ErrInvalidFilter, p.pos, fmt.Sprintf(format, args...))
}

func (p *parser) peek() byte {
	if p.pos < len(p.s) {
		return p.s[p.pos]
	}
	return 0
}

func (p *parser) expect(c byte) error {
	if p.pos >= len(p.s) || p.s[p.pos] != c {
		return p.errf("expected %q", c)
	}
	p.pos++
	return nil
}

// Parse parses an RFC 4515 filter strictly. It accepts no whitespace outside
// values, requires the outer parentheses, rejects invalid UTF-8 and raw
// control characters, and enforces MaxFilterLength and MaxFilterDepth.
// Parse(f.String()) is Equal to f for every valid f.
func Parse(s string) (Filter, error) {
	if len(s) > MaxFilterLength {
		return Filter{}, fmt.Errorf("%w: limit %d bytes", ErrTooLong, MaxFilterLength)
	}
	if !utf8.ValidString(s) {
		return Filter{}, fmt.Errorf("%w: invalid UTF-8", ErrInvalidFilter)
	}
	p := &parser{s: s}
	n, err := p.filter(1)
	if err != nil {
		return Filter{}, err
	}
	if p.pos != len(s) {
		return Filter{}, p.errf("trailing data")
	}
	return Filter{n}, nil
}

func (p *parser) filter(depth int) (*node, error) {
	if depth > MaxFilterDepth {
		return nil, fmt.Errorf("%w: limit %d", ErrTooDeep, MaxFilterDepth)
	}
	if err := p.expect('('); err != nil {
		return nil, err
	}
	var n *node
	var err error
	switch p.peek() {
	case '&', '|':
		n, err = p.list(depth)
	case '!':
		p.pos++
		var kid *node
		if kid, err = p.filter(depth + 1); err == nil {
			n = &node{kind: kNot, kids: []*node{kid}}
		}
	default:
		n, err = p.item()
	}
	if err != nil {
		return nil, err
	}
	if err := p.expect(')'); err != nil {
		return nil, err
	}
	return n, nil
}

func (p *parser) list(depth int) (*node, error) {
	k := kAnd
	if p.peek() == '|' {
		k = kOr
	}
	p.pos++
	var kids []*node
	for p.peek() == '(' {
		kid, err := p.filter(depth + 1)
		if err != nil {
			return nil, err
		}
		kids = append(kids, kid)
	}
	if len(kids) == 0 {
		if k == kAnd {
			return &node{kind: kTrue}, nil
		}
		return &node{kind: kFalse}, nil
	}
	return &node{kind: k, kids: kids}, nil
}

func (p *parser) item() (*node, error) {
	end := strings.IndexByte(p.s[p.pos:], ')')
	if end < 0 {
		return nil, p.errf("unterminated item")
	}
	text := p.s[p.pos : p.pos+end]
	if strings.IndexByte(text, '(') >= 0 {
		return nil, p.errf("unexpected '('")
	}
	i := 0
	for i < len(text) && (isKeyChar(text[i]) || text[i] == '.' || text[i] == ';') {
		i++
	}
	attr, rest := text[:i], text[i:]
	n, err := p.itemBody(attr, rest)
	if err != nil {
		return nil, err
	}
	p.pos += end
	return n, nil
}

func (p *parser) itemBody(attr, rest string) (*node, error) {
	var k kind
	var value string
	switch {
	case strings.HasPrefix(rest, ":"):
		return p.extensible(attr, rest)
	case strings.HasPrefix(rest, "~="):
		k, value = kApprox, rest[2:]
	case strings.HasPrefix(rest, ">="):
		k, value = kGE, rest[2:]
	case strings.HasPrefix(rest, "<="):
		k, value = kLE, rest[2:]
	case strings.HasPrefix(rest, "="):
		k, value = kEq, rest[1:]
	default:
		return nil, p.errf("expected filter operator")
	}
	if err := ValidateAttribute(attr); err != nil {
		return nil, err
	}
	if k == kEq && strings.IndexByte(value, '*') >= 0 {
		return p.wildcard(attr, value)
	}
	v, allHex, err := unescapeValue(value)
	if err != nil {
		return nil, err
	}
	if v == "" {
		return nil, p.errf("%s", errEmptyAssertion)
	}
	return &node{kind: k, attr: attr, value: v, raw: allHex}, nil
}

func (p *parser) wildcard(attr, value string) (*node, error) {
	if value == "*" {
		return &node{kind: kPresent, attr: attr}, nil
	}
	parts := strings.Split(value, "*")
	vals := make([]string, len(parts))
	for i, part := range parts {
		v, _, err := unescapeValue(part)
		if err != nil {
			return nil, err
		}
		if v == "" && i != 0 && i != len(parts)-1 {
			return nil, p.errf("empty substring component")
		}
		vals[i] = v
	}
	n := &node{kind: kSubstr, attr: attr, initial: vals[0], final: vals[len(vals)-1]}
	if len(vals) > 2 {
		n.any = vals[1 : len(vals)-1]
	}
	return n, nil
}

// extensibleOptions reads the optional ":dn" and ":rule" parts that sit
// between the attribute and ":=" into n.
func (p *parser) extensibleOptions(n *node, head string) error {
	var parts []string
	if head != "" {
		parts = strings.Split(head[1:], ":")
	}
	if len(parts) > 0 && strings.EqualFold(parts[0], "dn") {
		n.dnAttrs = true
		parts = parts[1:]
	}
	switch len(parts) {
	case 0:
	case 1:
		if parts[0] == "" {
			return p.errf("empty matching rule")
		}
		n.rule = parts[0]
	default:
		return p.errf("malformed extensible match")
	}
	return nil
}

func (p *parser) extensible(attr, rest string) (*node, error) {
	head, value, found := strings.Cut(rest, ":=")
	if !found {
		return nil, p.errf("expected ':='")
	}
	n := &node{kind: kExt, attr: attr}
	if err := p.extensibleOptions(n, head); err != nil {
		return nil, err
	}
	if n.attr == "" && n.rule == "" {
		return nil, p.errf("extensible match needs an attribute or a rule")
	}
	if n.attr != "" {
		if err := ValidateAttribute(n.attr); err != nil {
			return nil, err
		}
	}
	if n.rule != "" {
		if err := validateRule(n.rule); err != nil {
			return nil, err
		}
	}
	if strings.IndexByte(value, '*') >= 0 {
		return nil, p.errf("unescaped '*' in extensible value")
	}
	v, _, err := unescapeValue(value)
	if err != nil {
		return nil, err
	}
	n.value = v
	return n, nil
}
