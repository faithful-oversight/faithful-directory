// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package ldapx

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits for DN parsing.
const (
	// MaxDNLength is the maximum accepted DN length in bytes.
	MaxDNLength = 16 * 1024
)

// AVA is one attribute type and value assertion, for example CN=Jane.
// The zero value is not valid; use NewAVA or ParseDN.
type AVA struct {
	typ string
	val string // decoded bytes; for a #hex value the raw BER bytes
	hex bool   // value was written as #hexstring
}

// NewAVA creates an AVA with a string value. The type must be an RFC 4512
// descr or numeric OID and the value must be valid UTF-8 (NUL is allowed and
// will be escaped on output).
func NewAVA(typ, value string) (AVA, error) {
	if err := validateDNType(typ); err != nil {
		return AVA{}, err
	}
	if !utf8.ValidString(value) {
		return AVA{}, fmt.Errorf("%w: value is not valid UTF-8", ErrInvalidDN)
	}
	return AVA{typ: typ, val: value}, nil
}

// Type returns the attribute type as written.
func (a AVA) Type() string { return a.typ }

// Value returns the decoded value. For #hexstring values it is the raw bytes.
func (a AVA) Value() string { return a.val }

// IsHex reports whether the value was written as a #hexstring.
func (a AVA) IsHex() bool { return a.hex }

// String renders the AVA with RFC 4514 escaping.
func (a AVA) String() string {
	if a.hex {
		return a.typ + "=#" + hex.EncodeToString([]byte(a.val))
	}
	return a.typ + "=" + EscapeDNValue(a.val)
}

// canon returns the normalized form of the AVA and whether it is fully
// canonical: a known attribute type name or OID, and a value that is a string
// or decodable DirectoryString #hex whose characters we can compare the way AD
// does (see foldValue in canon.go).
func (a AVA) canon() (string, bool) {
	t, ok := canonType(a.typ)
	s := a.val
	if a.hex {
		var dok bool
		if s, dok = decodeDirectoryString([]byte(a.val)); !dok {
			return t + "=#" + hex.EncodeToString([]byte(a.val)), false
		}
	}
	v, vok := foldValue(s)
	return t + "=" + EscapeDNValue(v), ok && vok
}

// RDN is a relative distinguished name: one or more AVAs joined by '+'.
type RDN struct{ avas []AVA }

// NewRDN creates an RDN from at least one AVA.
func NewRDN(avas ...AVA) (RDN, error) {
	if len(avas) == 0 {
		return RDN{}, fmt.Errorf("%w: empty RDN", ErrInvalidDN)
	}
	for _, a := range avas {
		if a.typ == "" {
			return RDN{}, fmt.Errorf("%w: zero-value AVA", ErrInvalidDN)
		}
	}
	return RDN{avas: append([]AVA(nil), avas...)}, nil
}

// AVAs returns a copy of the RDN's AVAs in written order.
func (r RDN) AVAs() []AVA { return append([]AVA(nil), r.avas...) }

// String renders the RDN.
func (r RDN) String() string {
	parts := make([]string, len(r.avas))
	for i, a := range r.avas {
		parts[i] = a.String()
	}
	return strings.Join(parts, "+")
}

// canon sorts AVAs so that multi-valued RDNs compare as sets.
func (r RDN) canon() (string, bool) {
	parts := make([]string, len(r.avas))
	all := true
	for i, a := range r.avas {
		var ok bool
		parts[i], ok = a.canon()
		all = all && ok
	}
	sort.Strings(parts)
	return strings.Join(parts, "+"), all
}

// DN is an immutable distinguished name. RDNs are ordered leaf first, as
// written. The zero value is the root DN (empty string).
type DN struct{ rdns []RDN }

// NewDN builds a DN from RDNs, leaf first.
func NewDN(rdns ...RDN) (DN, error) {
	for _, r := range rdns {
		if len(r.avas) == 0 {
			return DN{}, fmt.Errorf("%w: empty RDN", ErrInvalidDN)
		}
	}
	return DN{rdns: append([]RDN(nil), rdns...)}, nil
}

// RDNs returns a copy of the RDNs, leaf first.
func (d DN) RDNs() []RDN { return append([]RDN(nil), d.rdns...) }

// Len returns the number of RDNs.
func (d DN) Len() int { return len(d.rdns) }

// IsRoot reports whether d is the empty (root) DN.
func (d DN) IsRoot() bool { return len(d.rdns) == 0 }

// Parent returns the DN with the leaf RDN removed; the parent of the root is
// the root.
func (d DN) Parent() DN {
	if len(d.rdns) <= 1 {
		return DN{}
	}
	return DN{rdns: append([]RDN(nil), d.rdns[1:]...)}
}

// Child returns a new DN with rdn as the leaf beneath d.
func (d DN) Child(rdn RDN) (DN, error) {
	return NewDN(append([]RDN{rdn}, d.rdns...)...)
}

// String renders the DN with RFC 4514 escaping, preserving attribute type case.
func (d DN) String() string {
	parts := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

// CanonicalLoose returns a normalized string for display, logging and
// tests: attribute types lower-cased with well-known OIDs and long names
// mapped to their short names (2.5.4.11 and organizationalUnitName become
// ou), string values case-folded, #hex values that hold a BER
// DirectoryString decoded to that string, and multi-valued RDNs sorted.
//
// AD semantics (assumption, verify against a real domain): AD compares DN
// string values case-insensitively. This package uses Unicode simple case
// folding, does not normalize Unicode forms and does not collapse
// insignificant spaces. A #hex value that cannot be decoded stays opaque and
// never equals a string value.
//
// Fullwidth ASCII (U+FF01-U+FF5E) and the ideographic space U+3000 are mapped
// to ASCII before folding because AD's default comparison ignores width.
//
// SECURITY: the result drops the "cannot reproduce Active Directory" signal.
// CanonicalLoose, EqualLoose, IsDescendantOfLoose and
// IsSelfOrDescendantOfLoose cannot know every alias or compatibility
// equivalence AD accepts (unknown OIDs, other BER types, halfwidth katakana,
// other compatibility forms, combining marks). Never base an allow or deny
// decision on them, and never use the result as a key for an authorization
// lookup. Use Equal, IsDescendantOf or IsSelfOrDescendantOf and treat an
// error as "deny".
func (d DN) CanonicalLoose() string {
	parts := make([]string, len(d.rdns))
	for i, r := range d.rdns {
		parts[i], _ = r.canon()
	}
	return strings.Join(parts, ",")
}

// EqualLoose reports whether two DNs are equal under the CanonicalLoose
// semantics. It is for display, logging and tests only, never for an allow or
// deny decision; use Equal.
func (d DN) EqualLoose(other DN) bool {
	if len(d.rdns) != len(other.rdns) {
		return false
	}
	for i := range d.rdns {
		x, _ := d.rdns[i].canon()
		y, _ := other.rdns[i].canon()
		if x != y {
			return false
		}
	}
	return true
}

// IsDescendantOfLoose reports whether child is strictly below parent in the
// tree. Every non-root DN is a descendant of the root DN. It is for display,
// logging and tests only and is NOT safe for security decisions; use
// IsDescendantOf.
func IsDescendantOfLoose(child, parent DN) bool {
	return len(child.rdns) > len(parent.rdns) && hasSuffix(child, parent)
}

// IsSelfOrDescendantOfLoose reports whether child equals parent or is below
// it. Like IsDescendantOfLoose it is for display, logging and tests only; use
// IsSelfOrDescendantOf for security decisions.
func IsSelfOrDescendantOfLoose(child, parent DN) bool {
	return len(child.rdns) >= len(parent.rdns) && hasSuffix(child, parent)
}

// CheckCanonical returns ErrNonCanonical if any component of d cannot be
// reduced to a canonical form: an attribute type that is a numeric OID this
// package does not know, a #hex value that is not a decodable DirectoryString
// (UTF8String, PrintableString, IA5String, TeletexString limited to ASCII,
// BMPString), or a string value containing a character whose AD comparison
// behavior this package cannot reproduce (combining marks, compatibility and
// width forms, non-printable characters; see foldValue). AD might resolve such
// a component to the same object as a different spelling, so a comparison
// involving it is unsafe. Equal, IsDescendantOf and IsSelfOrDescendantOf check only the
// components they actually compare; this method checks the whole DN.
func (d DN) CheckCanonical() error { return checkRDNs(d.rdns) }

func checkRDNs(rdns []RDN) error {
	for _, r := range rdns {
		if _, ok := r.canon(); !ok {
			return fmt.Errorf("%w: %q", ErrNonCanonical, clip(r.String()))
		}
	}
	return nil
}

// Equal reports whether two DNs are equal, for security decisions. It fails
// closed, which is why it is the short name. DNs with different numbers of
// RDNs are simply unequal. Otherwise every component of both is compared and:
//   - ErrNonCanonical is returned if any component cannot be canonicalized;
//   - ErrAmbiguousComparison is returned if a pair of components differs after
//     canonicalization and either side contains any non-ASCII character (see
//     IsDescendantOf).
//
// Callers must treat an error as "deny".
func (d DN) Equal(other DN) (bool, error) {
	a, b := d, other
	if len(a.rdns) != len(b.rdns) {
		return false, nil
	}
	if err := checkRDNs(a.rdns); err != nil {
		return false, err
	}
	if err := checkRDNs(b.rdns); err != nil {
		return false, err
	}
	if err := checkAmbiguity(a.rdns, b.rdns); err != nil {
		return false, err
	}
	return a.EqualLoose(b), nil
}

// checkAmbiguity compares two equally long RDN lists pairwise. A pair that is
// canonically identical is fine, whatever it contains. A pair that differs
// while either side holds any non-ASCII character (letter, digit, dash,
// punctuation or symbol) is ambiguous: AD's name
// comparison treats some different spellings as equal (for example Müller and
// Muller, Meißner and Meissner, İ and I, ı and i; Microsoft KB 938447), and the
// standard library cannot reproduce those rules, so "different" cannot be
// trusted.
func checkAmbiguity(x, y []RDN) error {
	for i := range x {
		cx, _ := x[i].canon()
		cy, _ := y[i].canon()
		if cx != cy && (hasNonASCII(cx) || hasNonASCII(cy)) {
			return fmt.Errorf("%w: %q vs %q", ErrAmbiguousComparison, clip(x[i].String()), clip(y[i].String()))
		}
	}
	return nil
}

func hasNonASCII(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// strictBelow implements IsDescendantOf and IsSelfOrDescendantOf. Only the components
// that are compared are examined: all of parent and the last len(parent) RDNs
// of child. Extra leaf RDNs of child are never compared, so unusual characters
// there (accents, other scripts) cannot cause an error.
func strictBelow(child, parent DN, orSelf bool) (bool, error) {
	if err := checkRDNs(parent.rdns); err != nil {
		return false, err
	}
	n := len(parent.rdns)
	if len(child.rdns) < n {
		return false, nil
	}
	tail := child.rdns[len(child.rdns)-n:]
	if err := checkRDNs(tail); err != nil {
		return false, err
	}
	if err := checkAmbiguity(tail, parent.rdns); err != nil {
		return false, err
	}
	if orSelf {
		return IsSelfOrDescendantOfLoose(child, parent), nil
	}
	return IsDescendantOfLoose(child, parent), nil
}

// IsDescendantOf reports whether child is strictly below parent, for
// security decisions such as
// "never touch objects under this OU". Only compared components are examined:
// all of parent and the corresponding trailing RDNs of child; extra leaf RDNs
// of child are never examined. It returns:
//   - ErrNonCanonical if a compared component cannot be canonicalized;
//   - ErrAmbiguousComparison if a compared pair of components differs after
//     canonicalization and either side contains any non-ASCII character (letters, but also
//     digits, Unicode dashes, the middle dot and U+2019). AD treats
//     some different spellings as equal (Müller = Muller, Meißner = Meissner;
//     KB 938447) and this package cannot reproduce those rules, so a "not
//     under" answer would be untrustworthy. Pairs that are canonically
//     identical, non-ASCII included, are fine, as are pairs that differ but
//     are pure ASCII on both sides.
//
// Callers must treat any error as "deny"; the boolean is false whenever err is
// non-nil.
//
// Recommended mitigation for names that trigger an error: resolve the object
// and compare objectGUID, or compare against the DN returned by the server,
// instead of comparing DN strings.
func IsDescendantOf(child, parent DN) (bool, error) {
	return strictBelow(child, parent, false)
}

// IsSelfOrDescendantOf is the security-decision form of
// IsSelfOrDescendantOfLoose, with the same errors, fail-closed behavior and
// compared-components rule as IsDescendantOf.
func IsSelfOrDescendantOf(child, parent DN) (bool, error) {
	return strictBelow(child, parent, true)
}

func hasSuffix(child, parent DN) bool {
	off := len(child.rdns) - len(parent.rdns)
	tail := DN{rdns: child.rdns[off:]}
	return tail.EqualLoose(parent)
}

// foldString maps each rune to the smallest member of its simple case-fold
// orbit, which is consistent with strings.EqualFold.
func foldString(s string) string {
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// EscapeDNValue escapes a value for use in a DN per RFC 4514: the characters
// " + , ; < > \ = are backslash-escaped, as are a leading space or '#' and a
// trailing space. Control characters, non-printable runes and bytes outside
// valid UTF-8 are written as \XX.
func EscapeDNValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			writeHex(&b, s[i])
		case (i == 0 && (r == ' ' || r == '#')) || (i == len(s)-1 && r == ' '):
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case r < utf8.RuneSelf:
			switch {
			case r < 0x20 || r == 0x7f:
				writeHex(&b, s[i])
			case strings.IndexByte(`"+,;<>\=`, s[i]) >= 0:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			default:
				b.WriteByte(s[i])
			}
		case !unicode.IsPrint(r):
			for j := range size {
				writeHex(&b, s[i+j])
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// ParseDN parses an RFC 4514 distinguished name strictly. The empty string is
// the root DN. Optional spaces, ';' separators and "OID." prefixes (RFC 2253)
// are rejected, string values must be valid UTF-8 after unescaping, and the
// input is limited to MaxDNLength bytes. #hexstring values are decoded but
// their BER content is not validated.
func ParseDN(s string) (DN, error) {
	if len(s) > MaxDNLength {
		return DN{}, fmt.Errorf("%w: longer than %d bytes", ErrTooLong, MaxDNLength)
	}
	if s == "" {
		return DN{}, nil
	}
	p := &dnParser{s: s}
	var rdns []RDN
	for {
		var avas []AVA
		for {
			a, err := p.ava()
			if err != nil {
				return DN{}, err
			}
			avas = append(avas, a)
			if p.pos < len(s) && s[p.pos] == '+' {
				p.pos++
				continue
			}
			break
		}
		rdns = append(rdns, RDN{avas: avas})
		if p.pos >= len(s) {
			return DN{rdns: rdns}, nil
		}
		p.pos++ // consume ','
	}
}

type dnParser struct {
	s   string
	pos int
}

func (p *dnParser) errf(format string, args ...any) error {
	return fmt.Errorf("%w: offset %d: %s", ErrInvalidDN, p.pos, fmt.Sprintf(format, args...))
}

func (p *dnParser) ava() (AVA, error) {
	eq := strings.IndexByte(p.s[p.pos:], '=')
	if eq < 0 {
		return AVA{}, p.errf("missing '='")
	}
	typ := p.s[p.pos : p.pos+eq]
	if err := validateDNType(typ); err != nil {
		return AVA{}, err
	}
	p.pos += eq + 1
	if p.pos < len(p.s) && p.s[p.pos] == '#' {
		return p.hexValue(typ)
	}
	return p.stringValue(typ)
}

func (p *dnParser) hexValue(typ string) (AVA, error) {
	start := p.pos + 1
	end := start
	for end < len(p.s) && p.s[end] != ',' && p.s[end] != '+' {
		end++
	}
	raw, err := hex.DecodeString(p.s[start:end])
	if err != nil || len(raw) == 0 {
		return AVA{}, p.errf("invalid #hexstring")
	}
	p.pos = end
	return AVA{typ: typ, val: string(raw), hex: true}, nil
}

func (p *dnParser) stringValue(typ string) (AVA, error) {
	var val []byte
	start := p.pos
	trailingSpace := false
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == ',' || c == '+' {
			break
		}
		b, n, space, err := p.valueChar(c, start)
		if err != nil {
			return AVA{}, err
		}
		val = append(val, b)
		p.pos += n
		trailingSpace = space
	}
	if trailingSpace {
		return AVA{}, p.errf("unescaped trailing space")
	}
	if !utf8.Valid(val) {
		return AVA{}, p.errf("value is not valid UTF-8")
	}
	return AVA{typ: typ, val: string(val)}, nil
}

// valueChar decodes the byte c at p.pos of a string value that began at start.
// It returns the decoded byte, how many input bytes it used, and whether it
// was an unescaped space (which must not end the value).
func (p *dnParser) valueChar(c byte, start int) (b byte, n int, space bool, err error) {
	switch {
	case c == '\\':
		b, n, err = p.escape()
		return b, n, false, err
	case c == ' ' && p.pos == start:
		return 0, 0, false, p.errf("unescaped leading space")
	case c == ' ':
		return c, 1, true, nil
	case c == '"' || c == '<' || c == '>' || c == ';' || c == 0:
		return 0, 0, false, p.errf("unescaped special character %q", c)
	}
	return c, 1, false, nil
}

// escape decodes the escape at p.pos and returns the byte and its length.
func (p *dnParser) escape() (byte, int, error) {
	if p.pos+1 >= len(p.s) {
		return 0, 0, p.errf("truncated escape")
	}
	c := p.s[p.pos+1]
	if strings.IndexByte(` #="+,;<>\`, c) >= 0 {
		return c, 2, nil
	}
	if p.pos+2 < len(p.s) {
		hi, ok1 := unhex(c)
		lo, ok2 := unhex(p.s[p.pos+2])
		if ok1 && ok2 {
			return hi<<4 | lo, 3, nil
		}
	}
	return 0, 0, p.errf("invalid escape")
}
