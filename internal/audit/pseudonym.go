// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const tokenPrefix = "fdpseud1:" //nolint:gosec // G101: a format prefix, not a credential

var tokenRe = regexp.MustCompile(`^fdpseud1:[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}$`)

// IsPseudonymToken reports whether s has the shape of a pseudonym token,
// "fdpseud1:<key id>:<64 hex digits>".
func IsPseudonymToken(s string) bool { return tokenRe.MatchString(s) }

// Pseudonymizer replaces personal data with keyed hashes (spec section 5).
// The same key and value always give the same token, so analysts can still
// correlate events; without the key the token cannot be reversed or guessed
// by hashing candidate values.
type Pseudonymizer struct {
	keyID string
	key   []byte
}

// NewPseudonymizer returns a Pseudonymizer for a key of at least 32 bytes.
// keyID is embedded in every token so keys can be rotated and told apart.
func NewPseudonymizer(keyID string, key []byte) (*Pseudonymizer, error) {
	if !keyIDRe.MatchString(keyID) {
		return nil, errors.New("audit: pseudonym key id must match [A-Za-z0-9._-]{1,64}")
	}
	if len(key) < minKeyBytes {
		return nil, fmt.Errorf("audit: pseudonym key must be at least %d bytes", minKeyBytes)
	}
	return &Pseudonymizer{keyID: keyID, key: append([]byte(nil), key...)}, nil
}

// KeyID returns the key identifier embedded in tokens.
func (p *Pseudonymizer) KeyID() string { return p.keyID }

// Token returns the pseudonym token for a JSON value. The input is
// canonicalized first, so the string "5" and the number 5 get different tokens.
func (p *Pseudonymizer) Token(v any) (string, error) {
	canon, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	return tokenPrefix + p.keyID + ":" + hmacSHA256Hex(p.key, domainPseudonym, canon), nil
}

// maxPersonalPaths bounds privacy.personal_data. A hostile or buggy caller
// cannot make path checking, hashing or pseudonymization cost more than this
// many paths, whatever the event holds.
const maxPersonalPaths = 64

// personalLeaves are the only places personal data may be declared: leaves
// that hold a string, plus any value under changes.*.before and .after. A "*"
// segment stands for an array index. Envelope fields that identify or chain
// the event (schema, ids, times, action, status, integrity, privacy flags,
// compliance) are never pseudonymized, and neither are typed fields (ports,
// flags, times) or whole objects, because replacing them with a token would
// change their type and make the event unreadable.
// Top-level event field names used in several places.
const (
	fieldActor         = "actor"
	fieldTargets       = "targets"
	fieldAuthorization = "authorization"
	fieldPrivacy       = "privacy"
)

var personalLeaves = [][]string{
	{fieldActor, "uid"}, {fieldActor, "name"}, {fieldActor, "upn"}, {fieldActor, "domain"}, {fieldActor, "sid"},
	{fieldActor, "session_uid"}, {fieldActor, "roles", "*"},
	{fieldActor, "on_behalf_of", "uid"}, {fieldActor, "on_behalf_of", "name"}, {fieldActor, "on_behalf_of", "upn"},
	{fieldActor, "delegated_by", "uid"}, {fieldActor, "delegated_by", "name"}, {fieldActor, "delegated_by", "upn"},
	{"src_endpoint", "ip"}, {"src_endpoint", "hostname"}, {"src_endpoint", "user_agent"}, {"src_endpoint", "device_id"},
	{"dst_endpoint", "ip"}, {"dst_endpoint", "hostname"}, {"dst_endpoint", "tenant"},
	{fieldTargets, "*", "uid"}, {fieldTargets, "*", "sid"}, {fieldTargets, "*", "dn"}, {fieldTargets, "*", "name"}, {fieldTargets, "*", "domain"},
	{"changes", "*", "attribute"},
	{fieldAuthorization, "justification"}, {fieldAuthorization, "ticket"}, {fieldAuthorization, "reasons", "*"},
	{fieldAuthorization, "approvals", "*", "actor_uid"}, {fieldAuthorization, "approvals", "*", "name"},
	{"message"}, {"status_detail"}, {fieldPrivacy, "data_subjects", "*"},
}

// personalSubtrees are paths under which any value, at any depth, may be declared.
var personalSubtrees = [][]string{{"changes", "*", "before"}, {"changes", "*", "after"}}

// ValidatePersonalPaths checks privacy.personal_data: at most maxPersonalPaths
// paths, each dotted, well formed, resolving to a string field (or a value
// under a change's before or after), and no path contains or equals another.
// A segment is a field name, an array index, or "*" for every array element.
// At most one overlap is reported, so the error stays small.
func ValidatePersonalPaths(paths []string) error {
	if len(paths) > maxPersonalPaths {
		return FieldError{Path: "privacy.personal_data", Msg: "too many entries"}
	}
	var errs []error
	split := make([][]string, len(paths))
	for i, p := range paths {
		split[i] = strings.Split(p, ".")
		if msg := personalPathProblem(split[i]); msg != "" {
			errs = append(errs, FieldError{Path: personalDataPath(i), Msg: msg})
		}
	}
	if len(errs) == 0 {
		if i := firstOverlap(split); i >= 0 {
			errs = append(errs, FieldError{Path: personalDataPath(i), Msg: "path overlaps another personal_data path"})
		}
	}
	return errors.Join(errs...)
}

func personalDataPath(i int) string { return "privacy.personal_data[" + itoa(i) + "]" }

// shapeKey turns every array index (a number or "*") into "#", so paths that
// can only overlap share a key.
func shapeKey(segs []string) []string {
	out := make([]string, len(segs))
	for i, s := range segs {
		if _, ok := arrayIndex(s, math.MaxInt); ok || s == "*" {
			s = "#"
		}
		out[i] = s
	}
	return out
}

// firstOverlap returns the index of a path that overlaps an earlier one in
// sorted order, or -1. Sorting by shape puts every pair that can overlap next
// to each other (equal shapes, or an ancestor followed by its descendants), so
// the scan is O(n log n) comparisons of whole paths plus pairwise checks
// inside runs of equal shape.
func firstOverlap(split [][]string) int {
	n := len(split)
	order := make([]int, n)
	shapes := make([][]string, n)
	for i := range split {
		order[i], shapes[i] = i, shapeKey(split[i])
	}
	slices.SortFunc(order, func(a, b int) int { return slices.Compare(shapes[a], shapes[b]) })
	var open []int // earlier paths whose shape is a prefix of the current one
	for _, j := range order {
		for len(open) > 0 && !isSegmentPrefix(shapes[open[len(open)-1]], shapes[j]) {
			open = open[:len(open)-1]
		}
		for _, i := range open {
			if pathsOverlap(split[i], split[j]) {
				return max(i, j)
			}
		}
		open = append(open, j)
	}
	return -1
}

func isSegmentPrefix(a, b []string) bool {
	return len(a) <= len(b) && slices.Equal(a, b[:len(a)])
}

// personalPathProblem returns what is wrong with one path, or "".
func personalPathProblem(segs []string) string {
	if slices.Contains(segs, "") {
		return "path has an empty segment"
	}
	for _, leaf := range personalLeaves {
		if matchPattern(leaf, segs, false) {
			return ""
		}
	}
	for _, sub := range personalSubtrees {
		if matchPattern(sub, segs, true) {
			return ""
		}
	}
	return "path must point to a string field, or to a value under a change's before or after"
}

// matchPattern reports whether segs matches pattern: field names equal, "*"
// matching an array index (a number or "*"). With prefix, segs may continue
// below the pattern.
func matchPattern(pattern, segs []string, prefix bool) bool {
	if len(segs) < len(pattern) || (!prefix && len(segs) != len(pattern)) {
		return false
	}
	for i, want := range pattern {
		if want == "*" {
			if _, ok := arrayIndex(segs[i], math.MaxInt); !ok && segs[i] != "*" {
				return false
			}
			continue
		}
		if segs[i] != want {
			return false
		}
	}
	return true
}

func pathsOverlap(a, b []string) bool {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] && a[i] != "*" && b[i] != "*" {
			return false
		}
	}
	return true
}

type pathStats struct {
	resolved  int // paths that pointed at a value
	plaintext int // of those, values that were not yet tokens
}

// replaceAt walks node along segs and tokenizes whatever it reaches. Paths
// that do not resolve are skipped. Values that are already tokens are kept,
// which makes the operation idempotent.
func replaceAt(node any, segs []string, p *Pseudonymizer, st *pathStats) (any, error) {
	if len(segs) == 0 {
		st.resolved++
		if s, ok := node.(string); ok && IsPseudonymToken(s) {
			return node, nil
		}
		st.plaintext++
		if p == nil {
			return nil, ErrPseudonymKeyRequired
		}
		return p.Token(node)
	}
	switch t := node.(type) {
	case map[string]any:
		child, ok := t[segs[0]]
		if !ok {
			return node, nil
		}
		nc, err := replaceAt(child, segs[1:], p, st)
		if err != nil {
			return nil, err
		}
		t[segs[0]] = nc
	case []any:
		return node, replaceInSlice(t, segs, p, st)
	}
	return node, nil
}

// replaceInSlice applies the rest of a path to the elements of an array that
// segs[0] selects: every element for "*", or one element for a plain index.
func replaceInSlice(t []any, segs []string, p *Pseudonymizer, st *pathStats) error {
	var selected []int
	if segs[0] == "*" {
		for i := range t {
			selected = append(selected, i)
		}
	} else if idx, ok := arrayIndex(segs[0], len(t)); ok {
		selected = []int{idx}
	}
	for _, i := range selected {
		nc, err := replaceAt(t[i], segs[1:], p, st)
		if err != nil {
			return err
		}
		t[i] = nc
	}
	return nil
}

// arrayIndex parses a canonical decimal index (no sign, no leading zeros)
// that lies inside an array of length n.
func arrayIndex(seg string, n int) (int, bool) {
	idx, err := strconv.Atoi(seg)
	if err != nil || idx < 0 || idx >= n || strconv.Itoa(idx) != seg {
		return 0, false
	}
	return idx, true
}

type formInfo struct {
	form map[string]any
	pathStats
}

// derivedPseudonymized is what privacy.pseudonymized must be: true exactly
// when the event declares personal data that resolved and every such value is a token.
func (f formInfo) derivedPseudonymized() bool { return f.resolved > 0 && f.plaintext == 0 }

// verificationForm builds the tree that is hashed. It differs from the event
// as stored in three ways, and only these three:
//
//  1. integrity.hash is the empty string.
//  2. Every value at a privacy.personal_data path is replaced by its
//     pseudonym token (values that already are tokens stay as they are).
//  3. privacy.pseudonymized is false; Verify checks it separately against the
//     tokens, so it is still tamper-evident.
//
// Because of 2 and 3, the full event and any pseudonymized copy of it have
// the same verification form, hence the same hash.
func verificationForm(e Event, p *Pseudonymizer) (formInfo, error) {
	g, err := toGeneric(e)
	if err != nil {
		return formInfo{}, err
	}
	m, ok := g.(map[string]any)
	if !ok {
		return formInfo{}, fmt.Errorf("%w: event is not an object", ErrCanonical)
	}
	if err := ValidatePersonalPaths(e.Privacy.PersonalData); err != nil {
		return formInfo{}, err
	}
	integ, _ := m["integrity"].(map[string]any)
	priv, _ := m["privacy"].(map[string]any)
	integ["hash"] = ""
	fi := formInfo{form: m}
	for _, path := range e.Privacy.PersonalData {
		if _, err := replaceAt(m, strings.Split(path, "."), p, &fi.pathStats); err != nil {
			return formInfo{}, err
		}
	}
	priv["pseudonymized"] = false
	return fi, nil
}

// ComputeHash returns the ledger hash of e: hex SHA-256 of the canonical
// verification form (see verificationForm and docs/architecture/audit-ledger.md).
// p may be nil when every personal-data value in e is already a token.
func ComputeHash(e Event, p *Pseudonymizer) (string, error) {
	h, _, err := computeHash(e, p)
	return h, err
}

func computeHash(e Event, p *Pseudonymizer) (string, formInfo, error) {
	fi, err := verificationForm(e, p)
	if err != nil {
		return "", formInfo{}, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, fi.form); err != nil {
		return "", formInfo{}, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), fi, nil
}

// Pseudonymize returns a copy of e in which every value at a
// privacy.personal_data path is replaced by its keyed-hash token, and
// privacy.pseudonymized is true. Integrity fields are untouched: the copy
// verifies against the same chain. An event with no resolvable personal data
// comes back unchanged, with pseudonymized false.
func Pseudonymize(e Event, p *Pseudonymizer) (Event, error) {
	if p == nil {
		return Event{}, ErrPseudonymKeyRequired
	}
	if err := ValidatePersonalPaths(e.Privacy.PersonalData); err != nil {
		return Event{}, err
	}
	g, err := toGeneric(e)
	if err != nil {
		return Event{}, err
	}
	m, _ := g.(map[string]any)
	priv, _ := m["privacy"].(map[string]any)
	var st pathStats
	for _, path := range e.Privacy.PersonalData {
		if _, err := replaceAt(m, strings.Split(path, "."), p, &st); err != nil {
			return Event{}, err
		}
	}
	priv["pseudonymized"] = st.resolved > 0
	raw, err := json.Marshal(m)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrCanonical, err)
	}
	return ParseEvent(raw)
}
