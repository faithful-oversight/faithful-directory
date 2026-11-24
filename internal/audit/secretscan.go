// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/base64"
	"math"
	"regexp"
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

type secretPattern struct {
	name string
	re   *regexp.Regexp
	// gate is a cheap necessary condition for re to match. It lets the scanner
	// skip the regular expression for the great majority of strings (UUIDs,
	// timestamps, names). A test checks that gate is never false when re matches.
	gate func(string) bool
	// check, when set, replaces the regular expression: it is for patterns
	// that need more than a regexp can say (decoding, a second test).
	check func(string) bool
}

func contains(sub string) func(string) bool {
	return func(s string) bool { return strings.Contains(s, sub) }
}

func minLen(n int) func(string) bool {
	return func(s string) bool { return len(s) >= n }
}

// Quote class used in the key/value patterns: a plain quote, optionally
// preceded by backslashes so the patterns also match JSON that was escaped
// into another JSON string.
const q = `\\*"`

const credWords = `passw(?:or)?d|pwd|secret|api[_-]?key|token|credential|private[_-]?key` //nolint:gosec // G101: a pattern fragment naming credential words, not a credential

// secretPatterns are the strong, low-false-positive patterns. Validate rejects
// any event string that matches one of them.
var secretPatterns = append(basePatterns, extraPatterns...)

var basePatterns = []secretPattern{
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), contains("eyJ"), nil},
	{"pem-private-key", regexp.MustCompile(`-{5}BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-{5}`), contains("-----BEGIN "), nil},
	{"aws-access-key-id", regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b`), minLen(20), nil},
	{"aws-secret-access-key", regexp.MustCompile(`(?i)aws.{0,30}?(?:secret|sk).{0,30}?[A-Za-z0-9/+=]{40}`), minLen(45), nil},
	{"bearer-token", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`), minLen(23), nil},
	{"github-token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})`), contains("_"), nil},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), contains("xox"), nil},
	{"url-credentials", regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@`), contains("://"), nil},
	// "unicodePwd":"value" and friends: a quoted key that ends in a credential word.
	{"secret-json-member", regexp.MustCompile(`(?i)` + q + `[a-z0-9_.-]*(?:` + credWords + `)` + q + `\s*:\s*` + q + `[^"\\]{4,}`), contains(`"`), nil},
	// password=value, access_token=value.
	{"secret-assignment", regexp.MustCompile(`(?i)(?:passw(?:or)?d|pwd|passphrase|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\s*=\s*[^\s&"']{6,}`), contains("="), nil},
}

var extraPatterns = []secretPattern{
	{name: "ntlm-hash-pair", re: regexp.MustCompile(`(?i)(?:^|[^0-9a-f])[0-9a-f]{32}:[0-9a-f]{32}(?:[^0-9a-f]|$)`), gate: contains(":")},
	{name: "empty-lm-hash", re: regexp.MustCompile(`(?i)aad3b435b51404eeaad3b435b51404ee`), gate: minLen(32)},
	{name: "named-nt-hash", re: regexp.MustCompile(`(?i)\b(?:ntlm|nthash|lmhash|nt|lm)\b[ _-]{0,2}(?:hash\b)?[^0-9a-f]{0,4}[0-9a-f]{32}\b`), gate: minLen(36)},
	{name: "basic-auth", gate: minLen(18), check: hasBasicAuth},
	{name: "password-phrase", gate: minLen(14), check: hasPasswordPhrase},
}

var (
	basicAuthRe   = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/_-]{12,}={0,2})`)
	passwordWordR = regexp.MustCompile(`(?i)\b(?:passw(?:or)?d|pwd|passcode|pw|pass)\b`)
)

// maxPhraseMatches bounds the work done on one string.
const maxPhraseMatches = 64

// phraseWindowTokens is how many words after "password" are examined.
const phraseWindowTokens = 5

// hasBasicAuth finds "Basic <base64>" where the base64 decodes to user:password.
func hasBasicAuth(s string) bool {
	for _, m := range basicAuthRe.FindAllStringSubmatch(s, maxPhraseMatches) {
		tok := strings.TrimRight(m[1], "=")
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			if raw, err := enc.DecodeString(tok); err == nil && bytes.IndexByte(raw, ':') > 0 {
				return true
			}
		}
	}
	return false
}

// isLinkWord introduces a value in prose: "password is X", "password set to X".
func isLinkWord(w string) bool {
	switch strings.ToLower(w) {
	case "is", "was", "to", "equals", "=", ":", "=>", "->":
		return true
	}
	return false
}

// hasPasswordPhrase finds prose that gives a password: the word "password"
// (or pwd, passcode, pw) followed within a few words by a value. A value
// that looks like a password counts wherever it is in that window. A value
// introduced by "is", "to" or "=" counts when it is at least 8 characters
// with a digit or symbol and does not have the shape of an identifier (an
// address, URL, GUID, hash, SID or DN). The window ends at structural
// characters and at the next key=value, so serialized JSON and CEF text do
// not run into neighboring fields.
func hasPasswordPhrase(s string) bool {
	for _, loc := range passwordWordR.FindAllStringIndex(s, maxPhraseMatches) {
		rest := s[loc[1]:]
		if i := strings.IndexAny(rest, "\"{}[]|\r\n"); i >= 0 {
			rest = rest[:i]
		}
		if windowHoldsPassword(rest) {
			return true
		}
	}
	return false
}

// windowHoldsPassword examines the words that follow the word "password".
func windowHoldsPassword(rest string) bool {
	linked := false
	for n, tok := range strings.Fields(rest) {
		if n >= phraseWindowTokens || (n > 0 && strings.Contains(tok, "=")) {
			return false
		}
		if isLinkWord(tok) {
			linked = true
			continue
		}
		trimmed := strings.TrimRight(strings.Trim(tok, "'()"), ".,;:!?")
		if n == 0 && !linked {
			linked = strings.HasPrefix(tok, "=") || strings.HasPrefix(tok, ":")
		}
		if isPasswordCandidate(tok, trimmed, linked) {
			return true
		}
		linked = false
	}
	return false
}

func isPasswordCandidate(raw, trimmed string, linked bool) bool {
	raw = strings.Trim(raw, "'(")
	for _, re := range notPasswordRes {
		if re.MatchString(trimmed) {
			return false
		}
	}
	if LooksLikePassword(raw) || LooksLikePassword(trimmed) {
		return true
	}
	return linked && len(trimmed) >= 8 && strings.ContainsFunc(trimmed, func(r rune) bool { return !unicode.IsLetter(r) })
}

// ScanSecrets runs the strong secret patterns over text, for example a
// serialized event, and returns what matched. It never returns the matches.
func ScanSecrets(text string) []Finding {
	var out []Finding
	for _, p := range secretPatterns {
		if !p.gate(text) {
			continue
		}
		var hit bool
		if p.check != nil {
			hit = p.check(text)
		} else {
			hit = p.re.MatchString(text)
		}
		if hit {
			out = append(out, Finding{Pattern: p.name})
		}
	}
	return out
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
	if len(s) < 8 || len(s) > 128 || strings.ContainsAny(s, " \t\r\n") {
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
var credentialAttrRe = regexp.MustCompile(`(?i)passw|pwd|passphrase|passcode|secret|credential|recovery|token|key|\botp\b|pin$`)

// nonSecretCredentialAttrs are attributes that mention passwords or keys but
// hold metadata (timestamps, counters, policy numbers) or public material.
var nonSecretCredentialAttrs = map[string]struct{}{
	"pwdlastset": {}, "badpwdcount": {}, "badpasswordtime": {}, "pwdproperties": {},
	"minpwdlength": {}, "minpwdage": {}, "maxpwdage": {}, "pwdhistorylength": {},
	"msds-userpasswordexpirytimecomputed": {}, "msds-passwordsettings": {},
	"msds-keyversionnumber": {}, "sshpublickey": {}, "keywords": {}, "keyusage": {},
	"msds-managedpasswordinterval": {}, "msds-managedpasswordpreviousid": {},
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
			if s, ok := val.(string); ok && s != "" && memberKeyRe.MatchString(k) {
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
