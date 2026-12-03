// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxRedactions bounds privacy.redactions and privacy.escapes. Past it a list
// ends with one entry of kind "overflow" at path "$".
const maxRedactions = 1024

// Kinds of privacy.escapes entries.
const (
	escapeControl       = "control"
	escapeBidi          = "bidi"
	escapeInvisible     = "invisible"
	escapeLineSeparator = "line-separator"
	// escapeMarker is a literal "[REDACTED:" in the input, written as
	// "[REDACTED\:" so that only Build's own markers look like markers.
	escapeMarker = "marker"
	// escapeTruncated is text cut at the end because redaction or escaping
	// made it longer than the field allows.
	escapeTruncated = "truncated"
)

// EscapeKinds lists every kind that can appear in privacy.escapes.
func EscapeKinds() []string {
	return []string{escapeControl, escapeBidi, escapeInvisible, escapeLineSeparator, escapeMarker, escapeTruncated, kindOverflow}
}

// freeTextPaths are the prose fields: the only ones the password-phrase
// heuristic applies to. See textClass for the others.
var freeTextPaths = map[string]struct{}{
	"message": {}, "status_detail": {}, "authorization.justification": {},
}

// limitFor is the longest string the schema allows at path.
func limitFor(path string) int {
	switch path {
	case "message":
		return maxMessageBytes
	case "authorization.justification":
		return maxJustifyBytes
	}
	return maxStringBytes
}

// escapeKindOf names the kind of a character that Build escapes and Validate
// refuses, or returns "" for any other character. The zero-width non-joiner
// and joiner are ordinary text (names in several scripts need them).
func escapeKindOf(r rune) string {
	switch {
	case r == 0x2028 || r == 0x2029:
		return escapeLineSeparator
	case isSpoofingRune(r):
		return escapeBidi
	case unicode.IsControl(r):
		return escapeControl
	case r != 0x200c && r != 0x200d && isInvisibleRune(r):
		return escapeInvisible
	}
	return ""
}

// keepsLineBreaks reports a char that change values (configuration text,
// scripts, descriptions) may hold unescaped.
func keepsLineBreaks(r rune) bool { return r == '\t' || r == '\n' || r == '\r' }

// firstUnsafe returns the kind of the first character in s that must be
// escaped, or "". With keepWS, tab, line feed and carriage return are allowed.
func firstUnsafe(s string, keepWS bool) string {
	for _, r := range s {
		if keepWS && keepsLineBreaks(r) {
			continue
		}
		if k := escapeKindOf(r); k != "" {
			return k
		}
	}
	return ""
}

// escapeText replaces each unsafe character with a visible \u{XXXX} escape.
func escapeText(s string, keepWS bool) string {
	if firstUnsafe(s, keepWS) == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for _, r := range s {
		if (keepWS && keepsLineBreaks(r)) || escapeKindOf(r) == "" {
			b.WriteRune(r)
			continue
		}
		b.WriteString(`\u{`)
		hex := strings.ToUpper(strconv.FormatInt(int64(r), 16))
		for i := len(hex); i < 4; i++ {
			b.WriteByte('0')
		}
		b.WriteString(hex + "}")
	}
	return b.String()
}

// cutRunes cuts s to at most n bytes on a rune boundary.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// maxCutBack is the most cutText moves a cut back: for a rune boundary or a marker.
const maxCutBack = 64

// inputBound is the most of a free-text field that is read at all: four times
// its limit. Redaction and escaping cost time in proportion to what they read,
// and the field is cut at its limit afterwards. Other fields are not bounded
// here; they are refused when too long (structure) or are change values, which
// the event size limit bounds.
func inputBound(path string, keepWS bool) int {
	if keepWS || !isFreeTextPath(path) {
		return int(^uint(0) >> 1)
	}
	return 4 * limitFor(path)
}

// boundFreeText cuts every free-text field to its input bound before the
// event is converted for sanitizing, so the conversion, redaction and escaping
// all cost time in proportion to the bound, not to the input. Slices are
// copied first: the caller's event is never changed.
func boundFreeText(e Event) Event {
	b := func(v *string, path string) {
		if bound := inputBound(path, false); len(*v) > bound {
			*v = cutRunes(*v, bound)
		}
	}
	b(&e.Message, "message")
	b(&e.StatusDetail, "status_detail")
	b(&e.Authorization.Justification, "authorization.justification")
	b(&e.Actor.Name, "actor.name")
	if e.Actor.OnBehalfOf != nil {
		p := *e.Actor.OnBehalfOf
		b(&p.Name, "actor.on_behalf_of.name")
		e.Actor.OnBehalfOf = &p
	}
	if e.Actor.DelegatedBy != nil {
		p := *e.Actor.DelegatedBy
		b(&p.Name, "actor.delegated_by.name")
		e.Actor.DelegatedBy = &p
	}
	if len(e.Targets) > 0 {
		e.Targets = append([]Target(nil), e.Targets...)
		for i := range e.Targets {
			b(&e.Targets[i].Name, "targets[0].name")
		}
	}
	if len(e.Authorization.Approvals) > 0 {
		e.Authorization.Approvals = append([]Approval(nil), e.Authorization.Approvals...)
		for i := range e.Authorization.Approvals {
			b(&e.Authorization.Approvals[i].Name, "authorization.approvals[0].name")
		}
	}
	return e
}

// cutAndRescan cuts s to lim bytes and scans the cut again until the text is
// stable. A cut can create a match that the whole text did not have (a key ID
// that needs a boundary after it, a hash that needs a non-hex character, a
// date cut into something that looks like a password); that match is
// redacted, which can lengthen the text, which is cut again. If it will not
// settle, the field becomes one marker of the kind that kept matching.
func cutAndRescan(s string, lim int, c textClass) string {
	for range 16 {
		s = cutText(s, lim)
		redacted, _ := redactText(s, c)
		if redacted == s {
			return s
		}
		s = redacted
		if len(s) <= lim {
			if again, _ := redactText(s, c); again == s {
				return s
			}
		}
	}
	if fs := scanText(s, c); len(fs) > 0 {
		return "[" + redactedPrefix + fs[0].Pattern + "]"
	}
	return cutText(s, lim)
}

// isFreeTextPath reports the fields whose length is content, not structure:
// prose and display names. Identifiers, distinguished names and enumerations
// are structure: one that is too long is refused, not cut.
func isFreeTextPath(path string) bool {
	if _, ok := freeTextPaths[path]; ok {
		return true
	}
	return strings.HasSuffix(path, ".name") && (strings.HasPrefix(path, "actor.") || strings.HasPrefix(path, "targets[") || strings.HasPrefix(path, "authorization.approvals["))
}

// cutText cuts s to at most n bytes, on a rune boundary and never inside a
// redaction marker or a \u{XXXX} escape: half a marker ("[REDACT") after a keyword would look like
// a value, and a marker is all that is left of a secret.
func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := cutRunes(s, n)
	if i := strings.LastIndexByte(cut, '['); i >= 0 && len(cut)-i < maxCutBack {
		if m := markerPrefixRe.FindStringIndex(s[i:min(len(s), i+maxCutBack)]); len(m) == 2 && i+m[1] > len(cut) {
			cut = cut[:i]
		}
	}
	if i := strings.LastIndexByte(cut, '\\'); i >= 0 && len(cut)-i < maxCutBack {
		if m := escapeSeqRe.FindStringIndex(s[i:min(len(s), i+maxCutBack)]); len(m) == 2 && m[0] == 0 && i+m[1] > len(cut) {
			cut = cut[:i]
		}
	}
	return cut
}

// sanitizeEvent makes the text of e safe, in this order for every string:
//  1. a literal "[REDACTED:" is written "[REDACTED\:" (only Build's markers
//     look like markers);
//  2. secrets are replaced with "[REDACTED:<kind>]", by the rules of the
//     field's class (see textClass);
//  3. control, bidirectional and invisible characters are replaced with
//     visible \u{XXXX} escapes;
//  4. change values longer than the limit are truncated, with the SHA-256 of
//     the full transformed value, and any other string that the steps above
//     made longer than its field allows is cut.
//
// It never fails an event because of its content: that is the point. The
// privacy.redactions and privacy.escapes lists are then derived from the
// final text, so they cannot disagree with it. Text outside a matched secret
// or character is never changed.
func sanitizeEvent(e Event, red *Redactor) (Event, error) {
	e = boundFreeText(e)
	g, err := toGeneric(e)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	root, ok := g.(map[string]any)
	if !ok {
		return Event{}, fmt.Errorf("%w: event is not an object", ErrInvalidEvent)
	}
	if priv, ok := root["privacy"].(map[string]any); ok {
		delete(priv, "redactions") // derived below from the final text
		delete(priv, "escapes")
	}
	s := &sanitizer{cut: map[string]struct{}{}}
	root = s.object(root, "", false)
	cutAny, err := truncateChanges(root, red)
	if err != nil {
		return Event{}, err
	}
	s.changed = s.changed || cutAny
	w := newClaimWalker()
	w.object(root, "", false)
	for p := range s.cut {
		// Later steps can shorten a text that was cut (a truncated value whose
		// tail became a marker): the cut is claimed only where the final text
		// still reaches the limit, which is all Validate can check.
		if w.lens[p] >= limitFor(p)-maxCutBack {
			w.escs[Redaction{Path: p, Kind: escapeTruncated}] = struct{}{}
		}
	}
	reds, escs := claimList(w.reds), claimList(w.escs)
	if len(reds) == 0 && len(escs) == 0 && !s.changed {
		return e, nil
	}
	setClaims(root, reds, escs)
	raw, err := marshalRecord(root)
	if err != nil {
		return Event{}, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
	}
	n, err := ParseEvent(raw)
	if err != nil {
		return Event{}, fmt.Errorf("%w: the event does not survive a write and read: %w", ErrInvalidEvent, err)
	}
	return n, nil
}

// setClaims writes the two lists into the privacy block of the tree.
func setClaims(root map[string]any, reds, escs []Redaction) {
	priv, _ := root["privacy"].(map[string]any)
	if priv == nil {
		priv = map[string]any{}
		root["privacy"] = priv
	}
	for key, list := range map[string][]Redaction{"redactions": reds, "escapes": escs} {
		if len(list) == 0 {
			continue
		}
		out := make([]any, len(list))
		for i, f := range list {
			out[i] = map[string]any{"path": f.Path, "kind": f.Kind}
		}
		priv[key] = out
	}
}

// claimList sorts a set of claims and applies the length bound.
func claimList(set map[Redaction]struct{}) []Redaction {
	list := make([]Redaction, 0, len(set))
	for f := range set {
		list = append(list, f)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Path != list[j].Path {
			return list[i].Path < list[j].Path
		}
		return list[i].Kind < list[j].Kind
	})
	if len(list) > maxRedactions {
		list = append(list[:maxRedactions-1], Redaction{Path: "$", Kind: kindOverflow})
	}
	return list
}

// truncateChanges cuts each change value longer than the limit, last (after
// redaction and escaping), and records the SHA-256 of the value it cut.
func truncateChanges(root map[string]any, red *Redactor) (bool, error) {
	cutAny := false
	changes, _ := root["changes"].([]any)
	for _, c := range changes {
		m, ok := c.(map[string]any)
		if !ok || m["redacted"] == true {
			continue
		}
		for _, side := range []string{sideBefore, sideAfter} {
			v, present := m[side]
			if !present {
				continue
			}
			out, cut, sum, err := red.limit(v, true)
			if err != nil {
				return false, fmt.Errorf("%w: %w", ErrInvalidEvent, err)
			}
			if cut {
				cutAny = true
				if str, ok := out.(string); ok {
					// A cut of structured text is JSON text ("pwd": ...) that the
					// structure hid from the patterns; the cut text is scanned again.
					out, _ = redactText(str, classValue)
				}
				m[side] = out
				m[side+"_sha256"] = sum
				m["truncated"] = true
			}
		}
	}
	return cutAny, nil
}

// sanitizer rewrites the text of a generic event tree.
type sanitizer struct {
	changed bool
	// cut holds the paths of strings that were cut to fit their field.
	cut map[string]struct{}
}

// text transforms one string. keepWS is set for change values, which may
// hold line breaks; member names never do.
func (s *sanitizer) text(v, path string, keepWS bool) string {
	in := len(v)
	out := v
	if bound := inputBound(path, keepWS); len(out) > bound {
		out = cutRunes(out, bound) // bounded work: the field is cut at its limit below anyway
	}
	if strings.Contains(out, "[REDACTED:") {
		out = strings.ReplaceAll(out, "[REDACTED:", `[REDACTED\:`)
	}
	out, _ = redactText(out, classOfPath(path))
	out = escapeText(out, keepWS)
	if lim := limitFor(path); !keepWS && len(out) > lim && (in <= lim || isFreeTextPath(path)) {
		out = cutAndRescan(out, lim, classOfPath(path))
		if len(out) >= lim-maxCutBack {
			s.cut[path] = struct{}{} // recorded when the stored text still shows a cut at the limit
		}
	}
	if out != v {
		s.changed = true
	}
	return out
}

// value walks one node. frozen is set inside a change's before or after
// value: paths stop there so no member name reaches the privacy lists.
func (s *sanitizer) value(v any, path string, frozen bool) any {
	switch t := v.(type) {
	case string:
		return s.text(t, path, frozen)
	case []any:
		out := make([]any, len(t))
		for i, el := range t {
			p := path
			if !frozen {
				p = indexPath(path, i)
			}
			out[i] = s.value(el, p, frozen)
		}
		return out
	case map[string]any:
		return s.object(t, path, frozen)
	}
	return v
}

func (s *sanitizer) object(m map[string]any, path string, frozen bool) map[string]any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(m))
	for _, k := range keys {
		val := m[k]
		childFrozen := frozen || (isChangeElement(path) && (k == sideBefore || k == sideAfter))
		childPath := path
		if !frozen {
			childPath = joinPath(path, k)
		}
		nk := k
		if frozen {
			// Only the members of a change value are free-form: every other
			// key is a schema field name.
			nk = s.text(k, path, false)
			if nk != k {
				nk = uniqueKey(out, nk)
			}
		}
		if str, ok := val.(string); ok && frozen && str != "" && !isRedactionMarker(str) && memberKeyRe.MatchString(k) {
			out[nk] = "[" + redactedPrefix + kindSecretMember + "]"
			s.changed = true
			continue
		}
		out[nk] = s.value(val, childPath, childFrozen)
	}
	return out
}

// isChangeElement reports a path of the form changes[N].
func isChangeElement(path string) bool {
	return strings.HasPrefix(path, "changes[") && strings.HasSuffix(path, "]") && !strings.Contains(path, ".")
}

// uniqueKey returns k, or k with a numeric suffix if m already holds it.
func uniqueKey(m map[string]any, k string) string {
	if _, taken := m[k]; !taken {
		return k
	}
	for i := 2; ; i++ {
		c := k + "#" + itoa(i)
		if _, taken := m[c]; !taken {
			return c
		}
	}
}

var escapeSeqRe = regexp.MustCompile(`\\u\{([0-9A-F]{4,6})\}`)

// claimWalker finds what the text of an event shows: the markers that
// Build writes for secrets and the escapes it writes for characters. Build
// records what it finds as privacy.redactions and privacy.escapes, and
// Validate compares those lists with what it finds, so a list is never a
// claim that the text does not bear out.
//
// Markers are recognized exactly ("[REDACTED:" and lower-case letters and
// dashes and "]"), and so are escapes (a backslash, "u{", 4 to 6 upper-case
// hex digits and "}", naming a character that is escaped). Anything that
// only resembles one is ordinary text.
type claimWalker struct {
	reds, escs map[Redaction]struct{}
	// lens holds, for each path, the longest string seen there.
	lens map[string]int
}

func newClaimWalker() *claimWalker {
	return &claimWalker{reds: map[Redaction]struct{}{}, escs: map[Redaction]struct{}{}, lens: map[string]int{}}
}

func (w *claimWalker) text(path, s string) {
	w.lens[path] = max(w.lens[path], len(s))
	if strings.Contains(s, "[REDACTED") {
		for _, m := range markerRe.FindAllString(s, -1) {
			w.reds[Redaction{Path: path, Kind: m[len("[REDACTED:") : len(m)-1]}] = struct{}{}
		}
		if strings.Contains(s, `[REDACTED\:`) {
			w.escs[Redaction{Path: path, Kind: escapeMarker}] = struct{}{}
		}
	}
	if strings.Contains(s, `\u{`) {
		for _, m := range escapeSeqRe.FindAllStringSubmatch(s, -1) {
			n, err := strconv.ParseInt(m[1], 16, 32)
			if err != nil {
				continue
			}
			if k := escapeKindOf(rune(n)); k != "" {
				w.escs[Redaction{Path: path, Kind: k}] = struct{}{}
			}
		}
	}
}

func (w *claimWalker) value(v any, path string, frozen bool) {
	switch t := v.(type) {
	case string:
		w.text(path, t)
	case []any:
		for i, el := range t {
			p := path
			if !frozen {
				p = indexPath(path, i)
			}
			w.value(el, p, frozen)
		}
	case map[string]any:
		w.object(t, path, frozen)
	}
}

func (w *claimWalker) object(m map[string]any, path string, frozen bool) {
	for k, val := range m {
		if path == "privacy" && (k == "redactions" || k == "escapes") {
			continue // the lists are not themselves text to check
		}
		childFrozen := frozen || (isChangeElement(path) && (k == sideBefore || k == sideAfter))
		childPath := path
		if !frozen {
			childPath = joinPath(path, k)
		}
		if frozen {
			w.text(path, k)
		}
		w.value(val, childPath, childFrozen)
	}
}

// validateTransforms checks privacy.redactions and privacy.escapes against
// the text: every entry must name a path that shows a marker (or escape) of
// that kind, and every marker must have an entry, unless the list ends with
// the overflow entry.
func validateTransforms(p *problems, root map[string]any, e Event) {
	w := newClaimWalker()
	w.object(root, "", false)
	checkClaims(p, "privacy.redactions", e.Privacy.Redactions, w.reds, nil)
	checkClaims(p, "privacy.escapes", e.Privacy.Escapes, w.escs, func(c Redaction) bool {
		// A cut cannot be seen in the text; it can only be shown to be possible.
		return c.Kind == escapeTruncated && w.lens[c.Path] >= limitFor(c.Path)-maxCutBack
	})
}

func checkClaims(p *problems, name string, list []Redaction, derived map[Redaction]struct{}, extra func(Redaction) bool) {
	overflow := false
	claimed := make(map[Redaction]struct{}, len(list))
	for i, c := range list {
		if i > maxRedactions {
			break
		}
		base := name + "[" + itoa(i) + "]"
		if c.Kind == kindOverflow {
			overflow = true
			p.addf(base, c.Path == "$" && i == len(list)-1 && len(derived) >= maxRedactions-1, "the overflow entry must be last, at path $, and only when the list is full")
			continue
		}
		claimed[c] = struct{}{}
		if _, ok := derived[c]; !ok && (extra == nil || !extra(c)) {
			p.add(base, "no matching "+strings.TrimPrefix(name, "privacy.")+" text at this path")
		}
	}
	if overflow {
		return
	}
	var missing []string
	for d := range derived {
		if _, ok := claimed[d]; !ok {
			missing = append(missing, d.Path)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		p.add(name, itoa(len(missing))+" marker(s) have no entry, the first at "+missing[0])
	}
}
