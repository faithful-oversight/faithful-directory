// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/base64"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// Finding is one secret-pattern match. It names the pattern and never carries
// the matched text, so findings are safe to log.
type Finding struct {
	// Pattern is the name of the matching pattern, for example "jwt".
	Pattern string
	// Path is the JSON path of the string that matched, when known.
	Path string
}

// secretPattern finds one kind of secret. Patterns are high confidence: a
// match is a credential with very little doubt, so Build replaces the matched
// part and Validate rejects any event that still holds one.
type secretPattern struct {
	// name is the kind recorded in privacy.redactions and in findings.
	name string
	// gate is a cheap necessary condition for spans to find anything. It lets
	// the scanner skip the pattern for the great majority of strings (UUIDs,
	// timestamps, names). A test checks that gate is never false when the
	// pattern matches.
	gate func(string) bool
	// spans returns the byte ranges of s to replace. At most maxMatches are
	// examined, so the cost on hostile text is bounded.
	spans func(s string) [][2]int
}

func contains(sub string) func(string) bool {
	return func(s string) bool { return strings.Contains(s, sub) }
}

// containsFold reports whether s contains sub, ignoring ASCII case, without allocating.
func containsFold(sub string) func(string) bool {
	return func(s string) bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if strings.EqualFold(s[i:i+len(sub)], sub) {
				return true
			}
		}
		return false
	}
}

// both is a gate that needs every one of its parts.
func both(gates ...func(string) bool) func(string) bool {
	return func(s string) bool {
		for _, g := range gates {
			if !g(s) {
				return false
			}
		}
		return true
	}
}

func minLen(n int) func(string) bool {
	return func(s string) bool { return len(s) >= n }
}

// maxMatches bounds the work done by one pattern on one string.
const maxMatches = 64

// groupSpans returns the span of capture group g (0 for the whole match) of
// each match of re. A group that did not take part is skipped.
func groupSpans(re *regexp.Regexp, g int) func(string) [][2]int {
	return func(s string) [][2]int {
		out := make([][2]int, 0, 1)
		for _, m := range re.FindAllStringSubmatchIndex(s, maxMatches) {
			if 2*g+1 < len(m) && m[2*g] >= 0 && !strings.Contains(s[m[2*g]:m[2*g+1]], redactedPrefix) {
				out = append(out, [2]int{m[2*g], m[2*g+1]})
			}
		}
		return out
	}
}

// Quote class used in the key/value patterns: a plain quote, optionally
// preceded by backslashes so the patterns also match JSON that was escaped
// into another JSON string.
const q = `\\*"`

const credWords = `passw(?:or)?d|pwd|secret|api[_-]?key|token|credential|private[_-]?key` //nolint:gosec // G101: a pattern fragment naming credential words, not a credential

// secretPatterns are the high-confidence patterns.
var secretPatterns = []secretPattern{
	{"jwt", contains("eyJ"), groupSpans(regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), 0)},
	{"pem-private-key", contains("-----BEGIN "), pemSpans},
	{"aws-access-key-id", minLen(20), groupSpans(regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b`), 0)},
	// "aws" and "sk" are whole words, so "AWS help desk" is not a key.
	{"aws-secret-access-key", both(minLen(45), containsFold("aws")), groupSpans(regexp.MustCompile(`(?i)\baws(?:_|\b).{0,30}?(?:secret|[^a-z0-9]sk(?:[^a-z0-9]|$)).{0,30}?[A-Za-z0-9/+=]{40}`), 0)},
	{"bearer-token", both(minLen(23), containsFold("bearer")), groupSpans(regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{16,})`), 1)},
	{"github-token", contains("_"), groupSpans(regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})`), 0)},
	{"slack-token", contains("xox"), groupSpans(regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), 0)},
	// The password in scheme://user:password@host.
	{"url-credentials", contains("://"), groupSpans(regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:([^\s/@]+)@`), 1)},
	// "unicodePwd":"value" and friends: a quoted key that ends in a credential word.
	{"secret-json-member", contains(`"`), groupSpans(regexp.MustCompile(`(?i)`+q+`[a-z0-9_.-]*(?:`+credWords+`)`+q+`\s*:\s*`+q+`([^"\\]{4,})`), 1)},
	// password=value, pw: value, secret = "value", api_key=[value].
	{"secret-assignment", both(minLen(6), func(s string) bool { return strings.ContainsAny(s, "=:") }), assignmentSpans},
	{"ntlm-hash-pair", contains(":"), groupSpans(regexp.MustCompile(`(?i)(?:^|[^0-9a-f])([0-9a-f]{32}:[0-9a-f]{32})(?:[^0-9a-f]|$)`), 1)},
	{"empty-lm-hash", minLen(32), groupSpans(regexp.MustCompile(`(?i)aad3b435b51404eeaad3b435b51404ee`), 0)},
	{"named-nt-hash", both(minLen(36), func(s string) bool { return containsFold("nt")(s) || containsFold("lm")(s) }), groupSpans(regexp.MustCompile(`(?i)\b(?:ntlm|nthash|lmhash|nt|lm)\b[ _-]{0,2}(?:hash\b)?[^0-9a-f]{0,4}([0-9a-f]{32})\b`), 1)},
	{"basic-auth", both(minLen(18), containsFold("basic")), basicAuthSpans},
}

// patternPhrase and patternMember name the two kinds that are not in
// secretPatterns: the free-text heuristic (Build only) and credential-named
// object members.
const (
	kindPasswordPhrase = "password-phrase"
	kindSecretMember   = "secret-member-name"
	kindOverflow       = "overflow"
)

// RedactionKinds lists every kind that can appear in privacy.redactions.
func RedactionKinds() []string {
	out := make([]string, 0, len(secretPatterns)+3)
	for _, p := range secretPatterns {
		out = append(out, p.name)
	}
	return append(out, kindPasswordPhrase, kindSecretMember, kindOverflow)
}

var (
	pemBeginRe  = regexp.MustCompile(`-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-{5}`)
	basicAuthRe = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/_-]{12,}={0,2})`)
	// The key words of key=value credentials. "pw" must stand alone.
	kvKeyRe       = regexp.MustCompile(`(?i)(?:passw(?:or)?d|pwd|passphrase|passcode|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|\bpw)\s*([=:])\s*`)
	passwordWordR = regexp.MustCompile(`(?i)\b(?:passw(?:or)?d|pwd|passcode|passphrase|pw)\b`)
)

// pemSpans covers a PEM private key from its header through its footer, or to
// the end of the string when the footer is missing (a cut-off key).
func pemSpans(s string) [][2]int {
	out := make([][2]int, 0, 1)
	for _, m := range pemBeginRe.FindAllStringIndex(s, maxMatches) {
		end := len(s)
		if i := strings.Index(s[m[1]:], "-----END "); i >= 0 {
			end = m[1] + i + len("-----END ")
			if j := strings.Index(s[end:], "-----"); j >= 0 {
				end += j + len("-----")
			} else {
				end = len(s)
			}
		}
		out = append(out, [2]int{m[0], end})
	}
	return out
}

// basicAuthSpans finds "Basic <base64>" where the base64 decodes to user:password.
func basicAuthSpans(s string) [][2]int {
	var out [][2]int
	for _, m := range basicAuthRe.FindAllStringSubmatchIndex(s, maxMatches) {
		tok := strings.TrimRight(s[m[2]:m[3]], "=")
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if raw, err := enc.DecodeString(tok); err == nil && bytes.IndexByte(raw, ':') > 0 {
				out = append(out, [2]int{m[2], m[3]})
				break
			}
		}
	}
	return out
}

// maxValueScan bounds how far past a keyword a value is read.
const maxValueScan = 256

// assignmentSpans finds credential key words followed by "=" or ":" and a
// value: a quoted value, a bracketed value or a bare word. After "=" any
// value of 4 (quoted) or 6 (bare) characters counts. After ":", which is also
// ordinary punctuation ("Password: expired"), the value must look like a
// password. Already-replaced values and masks ("****") do not count.
func assignmentSpans(s string) [][2]int {
	var out [][2]int
	for _, m := range kvKeyRe.FindAllStringSubmatchIndex(s, maxMatches) {
		colon := s[m[2]:m[3]] == ":"
		start, end, quoted := valueSpan(s, m[1], colon)
		if start < 0 {
			continue
		}
		v := s[start:end]
		if strings.Contains(v, redactedPrefix) || isMask(v) {
			continue
		}
		switch {
		case colon && !LooksLikePassword(v):
			continue
		case !colon && quoted && len(v) < 4, !colon && !quoted && len(v) < 6:
			continue
		}
		out = append(out, [2]int{start, end})
	}
	return out
}

// valueSpan reads the value that starts at pos: the inside of a quoted or
// square-bracketed value, or a bare run up to a space, quote or (after "=") "&".
func valueSpan(s string, pos int, colon bool) (start, end int, quoted bool) {
	if pos >= len(s) {
		return -1, -1, false
	}
	window := s[pos:min(len(s), pos+maxValueScan)]
	switch window[0] {
	case '"', '\'', '[':
		closer := window[0]
		if closer == '[' {
			closer = ']'
		}
		i := strings.IndexByte(window[1:], closer)
		if i < 0 {
			return -1, -1, false
		}
		return pos + 1, pos + 1 + i, true
	}
	stop := " \t\r\n\"'"
	if !colon {
		stop += "&"
	}
	i := strings.IndexAny(window, stop)
	if i < 0 {
		i = len(window)
	}
	v := strings.TrimRight(window[:i], ".,;)")
	if v == "" {
		return -1, -1, false
	}
	return pos, pos + len(v), false
}

// isMask reports a value made of one repeated character ("********").
func isMask(v string) bool {
	for _, r := range v {
		if r != rune(v[0]) {
			return false
		}
	}
	return true
}

const redactedPrefix = "REDACTED:"

// isRedactionMarker reports whether s is exactly a "[REDACTED:kind]" marker.
func isRedactionMarker(s string) bool {
	return strings.HasPrefix(s, "["+redactedPrefix) && strings.HasSuffix(s, "]")
}

// phraseWindowTokens is how many words after "password" are examined.
const phraseWindowTokens = 5

// phraseWindowBytes bounds the text examined after each keyword.
const phraseWindowBytes = 192

// isLinkWord introduces a value in prose: "password is X", "password set to X".
func isLinkWord(w string) bool {
	switch strings.ToLower(w) {
	case "is", "was", "to", "equals", "=", ":", "=>", "->":
		return true
	}
	return false
}

var kvTokenRe = regexp.MustCompile(`^\w+=\S`)

// phraseSpans is the low-confidence heuristic for free text: the word
// "password" (or pwd, passcode, passphrase, pw) followed within a few words
// by a value. A quoted or bracketed value counts when it looks like a
// password. A bare value counts when it follows a link word ("is", "to", "=",
// ":") and is at least 8 characters with a digit or symbol, or when it is the
// very next word and has a symbol beyond "-", "_" and "." as well as the
// shape of a password. Words that are part of an identifier ("Password-Reset-
// Operators", "OU=Password-Exempt") are skipped, and so is anything that has
// the shape of an address, URL, GUID, hash, SID or DN. Build applies it to
// free-text fields only, and redacts instead of rejecting.
func phraseSpans(s string) [][2]int {
	var out [][2]int
	for _, loc := range passwordWordR.FindAllStringIndex(s, maxMatches) {
		if embeddedWord(s, loc[0], loc[1]) {
			continue
		}
		rest := s[loc[1]:min(len(s), loc[1]+phraseWindowBytes)]
		if i := strings.IndexAny(rest, "\r\n{}|"); i >= 0 {
			rest = rest[:i]
		}
		if sp, ok := windowSpan(rest); ok {
			out = append(out, [2]int{loc[1] + sp[0], loc[1] + sp[1]})
		}
	}
	return out
}

// embeddedWord reports a keyword that is part of a longer identifier.
func embeddedWord(s string, start, end int) bool {
	if start > 0 && strings.IndexByte("-=_./@\\", s[start-1]) >= 0 {
		return true
	}
	return end < len(s) && (s[end] == '-' || s[end] == '_')
}

// nextWord returns the word that starts at or after pos in rest: its start,
// end and text. ok is false when only spaces remain.
func nextWord(rest string, pos int) (start, end int, tok string, ok bool) {
	for pos < len(rest) && (rest[pos] == ' ' || rest[pos] == '\t') {
		pos++
	}
	if pos >= len(rest) {
		return 0, 0, "", false
	}
	end = pos
	for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' {
		end++
	}
	return pos, end, rest[pos:end], true
}

// windowSpan examines the words that follow a keyword and returns the span of
// the value, relative to rest.
func windowSpan(rest string) ([2]int, bool) {
	linked := false
	pos := 0
	for n := range phraseWindowTokens {
		start, end, tok, ok := nextWord(rest, pos)
		if !ok || (n > 0 && kvTokenRe.MatchString(tok)) {
			return [2]int{}, false // nothing left, or the next key=value ends the window
		}
		pos = end
		if isLinkWord(tok) {
			linked = true
			continue
		}
		if n == 0 && (tok[0] == ':' || tok[0] == '=') {
			linked = true // "password:value": the link is part of the word
			trim := strings.TrimLeft(tok, ":=")
			if trim == "" {
				continue
			}
			start += len(tok) - len(trim)
			tok = trim
		}
		if sp, ok := phraseCandidate(rest, start, tok, n == 0, linked); ok {
			return sp, true
		}
		linked = false
	}
	return [2]int{}, false
}

// phraseCandidate decides whether the word that starts at start is the value.
func phraseCandidate(rest string, start int, tok string, first, linked bool) ([2]int, bool) {
	if strings.Contains(tok, redactedPrefix) {
		return [2]int{}, false
	}
	if c := tok[0]; c == '"' || c == '\'' || c == '[' {
		return quotedCandidate(rest, start, c)
	}
	trimmed := strings.TrimRight(strings.Trim(tok, "'()"), ".,;:!?")
	// A trailing "!" or "?" is punctuation after a word and part of a password
	// after a symbol-free one; the next-word rule keeps it ("with password Winter2026!").
	core := strings.TrimRight(strings.Trim(tok, "'()"), ".,;:")
	switch {
	case trimmed == "":
		return [2]int{}, false
	case linked && valueLooksSecret(core, 8):
		trimmed = core
	case linked && valueLooksSecret(trimmed, 8):
	case first && LooksLikePassword(core) && strings.ContainsFunc(core, isSymbolRune):
		trimmed = core
	default:
		return [2]int{}, false
	}
	off := strings.Index(tok, trimmed)
	return [2]int{start + off, start + off + len(trimmed)}, true
}

// isSymbolRune reports a character beyond letters, digits and "-", "_", ".":
// the mark of a chosen password rather than a host or account name.
func isSymbolRune(r rune) bool {
	plain := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
	return !plain
}

// quotedCandidate reads a quoted or square-bracketed word that starts at
// start (the opening character is open) and returns the span of its inside
// when that looks like a password.
func quotedCandidate(rest string, start int, open byte) ([2]int, bool) {
	closer := open
	if open == '[' {
		closer = ']'
	}
	window := rest[start+1:]
	window = window[:min(len(window), maxValueScan)]
	i := strings.IndexByte(window, closer)
	if i < 0 {
		return [2]int{}, false
	}
	v := window[:i]
	if strings.Contains(v, redactedPrefix) || !valueLooksSecret(v, 6) {
		return [2]int{}, false
	}
	return [2]int{start + 1, start + 1 + i}, true
}

// valueLooksSecret reports a word that is not identifier-shaped and either
// looks like a password or is at least minLen characters with a digit or
// symbol in it.
func valueLooksSecret(v string, minLen int) bool {
	if len(v) < 4 || len(v) > 128 || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	for _, re := range notPasswordRes {
		if re.MatchString(v) {
			return false
		}
	}
	return LooksLikePassword(v) || (len(v) >= minLen && strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsLetter(r) }))
}

// ScanSecrets runs the high-confidence patterns over text, for example a
// serialized event, and returns what matched. It never returns the matches.
func ScanSecrets(text string) []Finding {
	var out []Finding
	for _, p := range secretPatterns {
		if p.gate(text) && len(p.spans(text)) > 0 {
			out = append(out, Finding{Pattern: p.name})
		}
	}
	return out
}

// RedactString replaces every high-confidence secret in s with
// "[REDACTED:<kind>]" and returns the new text and the kinds that matched
// (sorted, without duplicates). With freeText it also applies the
// password-phrase heuristic, which is meant only for prose fields. The
// result is safe to run through ScanSecrets again; the replacement is
// repeated until nothing matches, so joining text cannot hide a secret.
func RedactString(s string, freeText bool) (string, []string) {
	kinds := map[string]struct{}{}
	for range 3 {
		spans := findSpans(s, freeText)
		if len(spans) == 0 {
			break
		}
		s = replaceSpans(s, spans, kinds)
	}
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return s, out
}

// findSpans collects the spans every pattern finds in s, then those of the
// phrase heuristic when freeText is set and no pattern covers the same text.
func findSpans(s string, freeText bool) []kindSpan {
	var spans []kindSpan
	for _, p := range secretPatterns {
		if !p.gate(s) {
			continue
		}
		for _, sp := range p.spans(s) {
			spans = append(spans, kindSpan{p.name, sp[0], sp[1]})
		}
	}
	if freeText && len(s) >= 14 {
		strong := spans
		for _, sp := range phraseSpans(s) {
			if !overlapsAny(strong, sp) {
				spans = append(spans, kindSpan{kindPasswordPhrase, sp[0], sp[1]})
			}
		}
	}
	return spans
}

func overlapsAny(spans []kindSpan, sp [2]int) bool {
	for _, o := range spans {
		if sp[0] < o.end && o.start < sp[1] {
			return true
		}
	}
	return false
}

type kindSpan struct {
	kind       string
	start, end int
}

// replaceSpans replaces the merged spans, last first so offsets stay valid.
func replaceSpans(s string, spans []kindSpan, kinds map[string]struct{}) string {
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	var merged []kindSpan
	for _, sp := range spans {
		if n := len(merged); n > 0 && sp.start < merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, sp.end)
			continue // the region keeps the kind of its first (widest) span
		}
		kinds[sp.kind] = struct{}{}
		merged = append(merged, sp)
	}
	for _, m := range slices.Backward(merged) {
		s = s[:m.start] + "[" + redactedPrefix + m.kind + "]" + s[m.end:]
	}
	return s
}

var (
	uuidAnyRe  = regexp.MustCompile(`^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexOnlyRe  = regexp.MustCompile(`^(?i)[0-9a-f]+$`)
	sidRe      = regexp.MustCompile(`^S-1-\d+(?:-\d+)+$`)
	dnLikeRe   = regexp.MustCompile(`^(?i)[a-z]+=[^,]+(?:,\s*[a-z]+=[^,]+)+$`)
	emailLikeR = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$`)
	urlLikeRe  = regexp.MustCompile(`^(?i)[a-z][a-z0-9+.-]*://`)
)

// LooksLikePassword is a heuristic: a short string with no spaces, mixing at
// least three of upper case, lower case, digits and symbols, with
// high enough entropy, that is not a GUID, hash, SID, DN, e-mail address or
// URL. It is deliberately conservative about what it excuses, so it can
// false-positive on tokens such as "Server-01_Prod"; callers apply it only
// where a password-like value is already suspect.
func LooksLikePassword(s string) bool {
	if len(s) < 8 || len(s) > 128 || strings.ContainsAny(s, " \t\r\n") || isRedactionMarker(s) {
		return false
	}
	for _, re := range notPasswordRes {
		if re.MatchString(s) {
			return false
		}
	}
	return charClassCount(s) >= 3 && shannonEntropy(s) >= 2.8
}

// notPasswordRes match strings that look like identifiers rather than passwords.
var notPasswordRes = []*regexp.Regexp{uuidAnyRe, hexOnlyRe, sidRe, dnLikeRe, emailLikeR, urlLikeRe}

// charClassCount counts how many of upper case, lower case, digits and
// everything else appear in s.
func charClassCount(s string) int {
	var upper, lower, digit, symbol bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	n := 0
	for _, b := range []bool{upper, lower, digit, symbol} {
		if b {
			n++
		}
	}
	return n
}

func shannonEntropy(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// credentialAttrRe flags attribute names that probably hold credentials. It is
// deliberately broad: a change to a credential-like attribute is redacted
// outright (names and operation kept, values dropped), so a false positive
// costs an audit record some detail and a false negative leaks a secret.
var credentialAttrRe = regexp.MustCompile(`(?i)passw|pwd|passphrase|passcode|secret|credential|recovery|token|key|trustauth|initialauth|pkcs12|temporaryaccess|\botp\b|pin$`)

// knownSecretAttrs are attributes that hold secrets although nothing in their
// names says so: the LSA secret object's values.
var knownSecretAttrs = map[string]struct{}{"currentvalue": {}, "priorvalue": {}}

// nonSecretCredentialAttrs are attributes that mention passwords or keys but
// hold metadata (timestamps, counters, policy numbers) or public material.
var nonSecretCredentialAttrs = map[string]struct{}{
	"pwdlastset": {}, "badpwdcount": {}, "badpasswordtime": {}, "pwdproperties": {},
	"minpwdlength": {}, "minpwdage": {}, "maxpwdage": {}, "pwdhistorylength": {},
	"msds-userpasswordexpirytimecomputed": {}, "msds-passwordsettings": {},
	"msds-keyversionnumber": {}, "sshpublickey": {}, "keywords": {}, "keyusage": {},
	"msds-managedpasswordinterval": {},
}

// attributeOIDs maps the object identifiers of credential attributes to their
// names, so an LDAP client that sends the OID form cannot slip a secret past
// the name check.
var attributeOIDs = map[string]string{
	"1.2.840.113556.1.4.90":   "unicodepwd",
	"1.2.840.113556.1.4.55":   "dbcspwd",
	"1.2.840.113556.1.4.94":   "ntpwdhistory",
	"1.2.840.113556.1.4.160":  "lmpwdhistory",
	"1.2.840.113556.1.4.125":  "supplementalcredentials",
	"1.2.840.113556.1.4.2276": "msds-managedpassword",
	"1.2.840.113556.1.4.2278": "msds-managedpasswordid",
	"1.2.840.113556.1.4.2328": "msds-keycredentiallink",
	"2.5.4.35":                "userpassword",
}

var oidRe = regexp.MustCompile(`^\d+(?:\.\d+)+$`)

// NormalizeAttribute returns the form of an attribute name used for secret
// checks: trimmed, lower-cased, with any ";option" suffix (";binary",
// ";range=0-1499") removed and a known object identifier replaced by the
// attribute name. Whether the result is secret is a separate question.
func NormalizeAttribute(name string) string {
	n, _, _ := strings.Cut(name, ";")
	n = strings.ToLower(strings.TrimSpace(n))
	n = strings.TrimPrefix(n, "oid.")
	if mapped, ok := attributeOIDs[n]; ok {
		return mapped
	}
	return n
}

// CredentialLikeAttribute reports whether an attribute name suggests a
// credential: after normalization, its name matches a credential word, or it
// is an object identifier this package cannot name (which is treated as
// secret, because it could be any attribute).
func CredentialLikeAttribute(name string) bool {
	n := NormalizeAttribute(name)
	if _, ok := knownSecretAttrs[n]; ok {
		return true
	}
	if _, ok := nonSecretCredentialAttrs[n]; ok {
		return false
	}
	return credentialAttrRe.MatchString(n) || oidRe.MatchString(n)
}

// ScanOptions tunes ScanEvent.
type ScanOptions struct {
	// AllChangeValues applies the password-like heuristic to every string
	// change value instead of only credential-named attributes. Tests use it;
	// Validate does not, because it would reject legitimate values such as
	// group names.
	AllChangeValues bool
}

// ScanEvent scans the serialized form of an event, string by string, and
// returns findings with JSON paths. Findings never include matched text.
func ScanEvent(e Event, opts ScanOptions) []Finding {
	g, err := toGeneric(e)
	if err != nil {
		return []Finding{{Pattern: "unserializable", Path: "$"}}
	}
	return scanGeneric(g, opts)
}

// scanGeneric is ScanEvent over an already generic tree, so Validate can
// share one serialization between its checks.
func scanGeneric(g any, opts ScanOptions) []Finding {
	var out []Finding
	walkStrings(g, "", func(path string, s string) {
		for _, f := range ScanSecrets(s) {
			f.Path = path
			out = append(out, f)
		}
	})
	// Object members inside change values: {"password":"..."}.
	out = append(out, scanMemberKeys(g, "")...)
	changes, _ := g.(map[string]any)["changes"].([]any)
	for i, c := range changes {
		cm, ok := c.(map[string]any)
		if !ok {
			continue
		}
		attr, _ := cm["attribute"].(string)
		if cm["redacted"] == true {
			continue
		}
		if !opts.AllChangeValues && !CredentialLikeAttribute(attr) {
			continue
		}
		for _, side := range []string{"before", "after"} {
			found := false
			walkStrings(cm[side], "", func(_, s string) { found = found || LooksLikePassword(s) })
			if found {
				out = append(out, Finding{Pattern: "password-like-value", Path: indexPath("changes", i) + "." + side})
			}
		}
	}
	return out
}

func indexPath(base string, i int) string {
	return base + "[" + itoa(i) + "]"
}

// scanMemberKeys finds object members named like credentials that hold a
// non-empty string, anywhere in the event, except the schema's own fields.
func scanMemberKeys(v any, path string) []Finding {
	var out []Finding
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			p := joinPath(path, k)
			if s, ok := val.(string); ok && s != "" && !isRedactionMarker(s) && memberKeyRe.MatchString(k) {
				out = append(out, Finding{Pattern: "secret-member-name", Path: p})
			}
			out = append(out, scanMemberKeys(val, p)...)
		}
	case []any:
		for i, val := range t {
			out = append(out, scanMemberKeys(val, indexPath(path, i))...)
		}
	}
	return out
}

var memberKeyRe = regexp.MustCompile(`(?i)(?:` + credWords + `)$`)

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

// walkStrings visits every string value and object key in a generic JSON tree.
func walkStrings(v any, path string, fn func(path, s string)) {
	switch t := v.(type) {
	case string:
		fn(path, t)
	case []any:
		for i, val := range t {
			walkStrings(val, indexPath(path, i), fn)
		}
	case map[string]any:
		for k, val := range t {
			p := joinPath(path, k)
			fn(p, k)
			walkStrings(val, p, fn)
		}
	}
}
