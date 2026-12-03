// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// Redacted replaces secret values.
	Redacted = "[REDACTED]"
	// Omitted replaces values that must never be logged at all (bodies).
	Omitted = "[OMITTED]"

	maxDepth      = 16
	maxQueryBytes = 1024
	// maxQueryInput is how much of a raw query RedactQuery examines.
	maxQueryInput = 4096
)

// sensitiveKeyTokens are matched, as substrings, against the lower-cased key
// with '_', '-', '.' and spaces removed, so "Set-Cookie", "ms-Mcs-AdmPwd",
// "x-api-key" and "dbPassword" all match.
var sensitiveKeyTokens = []string{
	"password", "passwd", "pwd", "secret", "token", "authorization", "cookie",
	"apikey", "privatekey", "clientsecret", "unicodepwd", "msmcsadmpwd",
	"mslapspassword", "msfverecoverypassword", "passphrase", "credential",
	"session", "recovery", "bearer", "signingkey", "encryptionkey", "masterkey",
}

// shortSensitiveTokens are too short to match anywhere in a key without
// false positives, so they match only at its start or end ("dbpass",
// "otp_code", "pass").
var shortSensitiveTokens = []string{"pass", "otp", "tap"}

// omittedKeys are matched exactly (after the same normalization).
var omittedKeys = map[string]bool{
	"body": true, "requestbody": true, "responsebody": true, "payload": true, "rawbody": true,
}

// extraSensitiveParams are query parameter names that carry credentials in
// OAuth, OIDC and SAML flows even though their names are not secret-like.
var extraSensitiveParams = map[string]bool{
	"code": true, "state": true, "sig": true, "signature": true, "assertion": true,
	"samlresponse": true, "samlrequest": true, "relaystate": true, "session": true,
	"sessionid": true, "sid": true, "key": true, "auth": true, "ticket": true,
	"otp": true, "pin": true, "nonce": true, "codeverifier": true,
}

var keyNormalizer = strings.NewReplacer("_", "", "-", "", ".", "", " ", "")

func normalizeKey(k string) string { return keyNormalizer.Replace(strings.ToLower(k)) }

// IsSensitiveKey reports whether values stored under key must be redacted.
//
// Any key that ends in "key" is treated as sensitive (recovery_key,
// signing_key, x-api-key, ...). That over-redacts keys such as "cache_key";
// the cost of a missed secret is higher than the cost of a missing value.
func IsSensitiveKey(key string) bool {
	k := normalizeKey(key)
	for _, t := range sensitiveKeyTokens {
		if strings.Contains(k, t) {
			return true
		}
	}
	for _, t := range shortSensitiveTokens {
		if strings.HasPrefix(k, t) || strings.HasSuffix(k, t) {
			return true
		}
	}
	if strings.HasSuffix(k, "key") {
		return true
	}
	return hasWholeWord(key, wholeWordTokens)
}

// wholeWordTokens are secret-bearing words that are also prefixes of
// ordinary words ("pin"/"pinned", "auth"/"author", "cred"/"credit"), so they
// match only as a complete word of the key: split at separators and at
// camelCase boundaries ("dbAuth" -> db, Auth). "author" and "authority" are
// therefore not redacted.
var wholeWordTokens = []string{"pw", "creds", "cred", "pin", "auth"}

// hasWholeWord reports whether any word of key (lower-cased) is in set.
func hasWholeWord(key string, set []string) bool {
	var word []rune
	flush := func() bool {
		w := strings.ToLower(string(word))
		word = word[:0]
		return slices.Contains(set, w)
	}
	var prev rune
	for _, r := range key {
		alnum := unicode.IsLetter(r) || unicode.IsDigit(r)
		switch {
		case !alnum:
			if flush() {
				return true
			}
		case unicode.IsUpper(r) && unicode.IsLower(prev) && len(word) > 0:
			if flush() {
				return true
			}
			word = append(word, r)
		default:
			word = append(word, r)
		}
		prev = r
	}
	return flush()
}

// sensitiveNames matches the names of secret-bearing fields inside free text.
const sensitiveNames = `(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|signing[_-]?key|recovery[_-]?key|encryption[_-]?key|credential|session[_-]?id|cookie|authorization)`

var (
	pemRe    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)`)
	jwtRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	bearerRe = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*`)
	basicRe  = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})`)
	userRe   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]*:)\S+@`)
	// kvRe finds name=value, name: value and "name":"value" where the name
	// contains a secret word. No leading \b: dbpassword=x and PGPASSWORD=x
	// must match. The value may be quoted (JSON or shell) or bare.
	kvRe = regexp.MustCompile(`(?i)(["']?[\w.-]*` + sensitiveNames + `[\w.-]*["']?\s*[=:]\s*)(\[REDACTED\]|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s&,;"'}\]]+)`)
	// shortKVRe covers short names that are only secret as a whole word.
	shortKVRe = regexp.MustCompile(`(?i)((?:^|[^\w])["']?(?:otp|tap)["']?\s*[=:]\s*)(\[REDACTED\]|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s&,;"'}\]]+)`)
	// phraseRe catches prose such as "set password to hunter2".
	// bindRe covers LDAP bind failures of the form: bind "DN" with "secret" failed.
	bindRe = regexp.MustCompile(`(?i)(\bbind\s+"[^"]*"\s+with\s+)"[^"]*"`)
	// quotedPhraseRe: password "X". A bare word after "password" is prose, a
	// quoted one is a value.
	quotedPhraseRe = regexp.MustCompile(`(?i)(\b(?:pass(?:word|wd|phrase)?|pwd|pw|secret)\s+)("[^"]*"|'[^']*')`)
	// pwRe: "pw X" ("pw" is never an ordinary word).
	pwRe = regexp.MustCompile(`(?i)(\bpw\s+)([^\s\[]\S*)`)
	// forPhraseRe: password for svc-ldap: X.
	forPhraseRe = regexp.MustCompile(`(?i)(\b(?:pass(?:word|wd|phrase)?|pwd|pw)\s+for\s+\S+?\s*[:=]\s*)([^\s\[]\S*)`)
	phraseRe    = regexp.MustCompile(`(?i)(\b(?:pass(?:word|wd|phrase)?|pwd|secret|api[_-]?key)\s+(?:to|is|was)\s+)("[^"]*"|'[^']*'|\S+)`)
)

// isBasicCredential distinguishes base64 credentials from prose such as
// "basic configuration": real ones contain a digit, uppercase letter or
// base64 punctuation.
func isBasicCredential(tok string) bool {
	return strings.ContainsAny(tok, "0123456789+/=ABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

// maxRedactBytes bounds the work RedactString does on one value. A longer
// value is not scanned at all: cutting it first would let a secret straddle the
// cut (or a JSON document lose its key-based redaction when truncation made it
// invalid), and scanning all of it costs too much. It is replaced by
// oversizeMarker instead, which fails closed.
const maxRedactBytes = 64 << 10

// oversizeMarker replaces a value above maxRedactBytes. It carries the length
// and a short digest (enough to tell two such values apart, not to recover
// one) so the event can still be correlated.
func oversizeMarker(n int, sum [32]byte) string {
	return "[REDACTED:oversize " + strconv.Itoa(n) + " bytes sha256=" + hex.EncodeToString(sum[:4]) + "]"
}

func oversize(s string) string { return oversizeMarker(len(s), sha256.Sum256([]byte(s))) }

// RedactString removes secrets recognizable by value pattern from s. A
// string that is itself a JSON document is parsed and redacted by key. A value
// longer than 64 KiB, or a JSON document that re-encodes to more than that, is
// replaced by an oversize marker without being scanned.
//
// Percent-encoding can hide the delimiter a pattern looks for
// ("password%3Dhunter2"), so the already-redacted text is also decoded and
// scanned. The decoded text is only ever used to detect: if it reveals a
// secret the first pass missed, the whole value is replaced by Redacted. The
// decoded form is never returned, so decoding can only add redaction, and a
// '+' is a literal plus here (only a URL query treats it as a space).
func RedactString(s string) string {
	if s == "" {
		return s
	}
	if len(s) > maxRedactBytes {
		return oversize(s)
	}
	if t := strings.TrimSpace(s); t != "" && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
		var doc any
		if err := json.Unmarshal([]byte(t), &doc); err == nil {
			if out, ok := marshalNoEscape(redactValue(doc, 1)); ok {
				if len(out) > maxRedactBytes { // control characters expand sixfold
					return oversize(s)
				}
				s = out
			}
		}
	}
	out := redactPatterns(s)
	if revealsSecret(out, percentUnescape) {
		return Redacted
	}
	return out
}

// revealsSecret reports whether decoding s (up to three layers, to catch
// password%253D...) exposes text that the value patterns would redact.
func revealsSecret(s string, decode func(string) string) bool {
	for range 3 {
		next := decode(s)
		if next == s {
			return false
		}
		if redactPatterns(next) != next {
			return true
		}
		s = next
	}
	return false
}

// marshalNoEscape encodes v as compact JSON without escaping <, > and & (which
// would grow each to six bytes).
func marshalNoEscape(v any) (string, bool) {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", false
	}
	return strings.TrimSuffix(b.String(), "\n"), true
}

// maxMemberName bounds the quoted text examined as a member name.
const maxMemberName = 1024

// redactMembers redacts the value of every `"<sensitive key>" : <value>` it
// finds, wherever it sits in s. It does not need s to be valid JSON, so two
// documents, a prefixed or truncated document, a trailing comma and an error
// that wraps a body are all covered. The value is a quoted string (up to its
// closing quote, or the end if unterminated), a bracketed object or array
// (to its matching close, or the end), or a bare token. The keys are those of
// IsSensitiveKey, the same rule the JSON path uses.
//
// One pass: each quote is tried as the opening of a name, and the scan for the
// closing quote never passes the next quote, so the work is linear.
func redactMembers(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	var b strings.Builder
	last := 0 // s[:last] has been copied to b
	for i := 0; i < len(s); {
		if s[i] != '"' {
			i++
			continue
		}
		closeQ := skipString(s, i+1)
		if closeQ >= len(s) {
			break // no closing quote: not a name
		}
		k := skipSpace(s, closeQ+1)
		if k >= len(s) || s[k] != ':' || closeQ-i-1 > maxMemberName || !isSensitiveMember(s[i:closeQ+1]) {
			i = closeQ // the closing quote may open the next name
			continue
		}
		k = skipSpace(s, k+1)
		end, quoted := memberValueEnd(s, k)
		b.WriteString(s[last:k])
		if quoted {
			b.WriteString(`"` + Redacted + `"`)
		} else {
			b.WriteString(Redacted)
		}
		last, i = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// skipString returns the index of the first unescaped quote at or after i, or
// len(s) when there is none.
func skipString(s string, i int) int {
	for i < len(s) && s[i] != '"' {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		i++
	}
	return i
}

func skipSpace(s string, i int) int {
	for i < len(s) && isJSONSpace(s[i]) {
		i++
	}
	return i
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// isSensitiveMember reports whether the quoted member name q (with its
// quotes) is a sensitive key, after resolving JSON escapes ("mast\u0065rkey").
func isSensitiveMember(q string) bool {
	name := q[1 : len(q)-1]
	if strings.Contains(name, `\`) {
		var u string
		if err := json.Unmarshal([]byte(q), &u); err == nil {
			name = u
		}
	}
	return IsSensitiveKey(name)
}

// memberValueEnd returns where the value starting at s[k] ends, and whether
// it was a quoted string. An empty value (the end of s, or a delimiter)
// ends at k.
func memberValueEnd(s string, k int) (end int, quoted bool) {
	if k >= len(s) {
		return k, false
	}
	switch s[k] {
	case '"':
		return min(skipString(s, k+1)+1, len(s)), true
	case '{', '[':
		return bracketEnd(s, k), false
	}
	j := k
	for j < len(s) && !isJSONSpace(s[j]) && s[j] != ',' && s[j] != '}' && s[j] != ']' {
		j++
	}
	return j, false
}

// bracketEnd returns the index just past the bracket that closes the one at
// s[k] (strings are skipped), or len(s) if it is never closed.
func bracketEnd(s string, k int) int {
	depth := 0
	for j := k; j < len(s); j++ {
		switch s[j] {
		case '"':
			j = skipString(s, j+1)
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return len(s)
}

// secretNameHints are substrings (lower case) that every name in
// sensitiveNames contains, so a text with none of them cannot match kvRe.
var secretNameHints = []string{"pass", "pwd", "secret", "token", "key", "credential", "session", "cookie", "authorization"}

// mayNameSecret is a cheap, case-insensitive test that s could hold a name
// from sensitiveNames.
func mayNameSecret(s string) bool {
	// (?i) also folds U+212A (Kelvin) to k and U+017F (long s) to s; lower-casing
	// maps the first, upper-casing the second, and no hint holds both letters.
	lower, upper := strings.ToLower(s), strings.ToUpper(s)
	for _, h := range secretNameHints {
		if strings.Contains(lower, h) || strings.Contains(upper, strings.ToUpper(h)) {
			return true
		}
	}
	return false
}

// redactPatterns applies every value-pattern rule to s as written.
func redactPatterns(s string) string {
	s = redactMembers(s)
	s = pemRe.ReplaceAllString(s, Redacted)
	s = jwtRe.ReplaceAllString(s, Redacted)
	s = bearerRe.ReplaceAllString(s, "Bearer "+Redacted)
	s = basicRe.ReplaceAllStringFunc(s, func(m string) string {
		if sub := basicRe.FindStringSubmatch(m); len(sub) == 2 && isBasicCredential(sub[1]) {
			return "Basic " + Redacted
		}
		return m
	})
	s = userRe.ReplaceAllString(s, "${1}"+Redacted+"@")
	if mayNameSecret(s) { // kvRe is the costliest rule; skip it when no name can match
		s = kvRe.ReplaceAllString(s, "${1}"+Redacted)
	}
	s = shortKVRe.ReplaceAllString(s, "${1}"+Redacted)
	s = phraseRe.ReplaceAllString(s, "${1}"+Redacted)
	s = quotedPhraseRe.ReplaceAllString(s, "${1}"+Redacted)
	s = pwRe.ReplaceAllString(s, "${1}"+Redacted)
	s = forPhraseRe.ReplaceAllString(s, "${1}"+Redacted)
	s = bindRe.ReplaceAllString(s, "${1}\""+Redacted+"\"")
	return s
}

// RedactQuery returns a log-safe form of a raw URL query string: values of
// credential-bearing parameters are replaced, the rest pass through
// RedactString, and the result is truncated.
func RedactQuery(raw string) string {
	if raw == "" {
		return ""
	}
	suffix := ""
	if len(raw) > maxQueryInput {
		// Bound the work before splitting. The cut backs up to the last '&' so
		// a half parameter (a secret prefix) is dropped, not logged.
		suffix = "&...[TRUNCATED " + strconv.Itoa(len(raw)) + " bytes]"
		raw = raw[:maxQueryInput]
		if i := strings.LastIndexByte(raw, '&'); i >= 0 {
			raw = raw[:i]
		} else {
			raw = ""
		}
	}
	parts := strings.Split(raw, "&")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		k, v, hasVal := strings.Cut(p, "=")
		uk := lenientUnescape(k)
		switch {
		case hasVal && (IsSensitiveKey(uk) || extraSensitiveParams[normalizeKey(uk)]):
			out = append(out, k+"="+Redacted)
		case hasVal:
			out = append(out, k+"="+redactEscaped(v))
		default:
			out = append(out, redactEscaped(k))
		}
	}
	s := strings.Join(out, "&")
	if len(s) > maxQueryBytes {
		s = s[:maxQueryBytes] + "..."
	}
	if s == "" {
		return strings.TrimPrefix(suffix, "&")
	}
	return s + suffix
}

// redactEscaped applies value-pattern redaction to a percent-encoded query
// component. The value is redacted as written; if its decoded form ('+' as a
// space, as in a query) reveals a secret that the written form did not, the
// whole value is replaced. The decoded text is never returned.
func redactEscaped(raw string) string {
	out := RedactString(raw)
	if out == Redacted || revealsSecret(out, lenientUnescape) {
		return Redacted
	}
	return out
}

// percentUnescape decodes %XX only; '+' stays a plus.
func percentUnescape(s string) string { return unescape(s, false) }

// lenientUnescape decodes %XX and '+' (as a space) like url.QueryUnescape but leaves
// malformed escapes as they are instead of failing, so one bad escape cannot
// hide a credential elsewhere in the value from redaction.
func lenientUnescape(s string) string { return unescape(s, true) }

func unescape(s string, plusIsSpace bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+' && plusIsSpace:
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// maxItems bounds how many elements of one container are logged.
const maxItems = 1000

// redactValue walks an arbitrary value, returning a redacted copy.
//
// Policy: structs are never logged, because their field names (and JSON
// tags) can hide secrets from key-based redaction; they must implement
// slog.LogValuer to say exactly what is safe. Byte slices are logged only as
// their length. Maps, slices, pointers and LogValuers are walked.
func redactValue(v any, depth int) any {
	if depth > maxDepth {
		return "[TRUNCATED]"
	}
	switch t := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return t
	case string:
		return RedactString(t)
	case []byte:
		return fmt.Sprintf("[%d bytes]", len(t))
	case error:
		return RedactString(t.Error())
	case time.Time:
		return t.UTC().Format(time.RFC3339Nano)
	case time.Duration:
		return t.String()
	case slog.Value:
		return redactSlogValue(t, depth)
	case slog.LogValuer:
		return redactSlogValue(t.LogValue(), depth)
	}
	return redactReflect(reflect.ValueOf(v), depth)
}

// redactSlogValue converts a resolved slog.Value, applying key redaction to
// group members.
func redactSlogValue(v slog.Value, depth int) any {
	v = v.Resolve()
	if v.Kind() != slog.KindGroup {
		return redactValue(v.Any(), depth+1)
	}
	out := map[string]any{}
	for _, a := range v.Group() {
		out[RedactString(a.Key)] = redactKeyed(a.Key, slogAny(a.Value), depth)
	}
	return out
}

func slogAny(v slog.Value) any {
	v = v.Resolve()
	if v.Kind() == slog.KindGroup {
		return v
	}
	return v.Any()
}

// mapKeyText renders a map key for logging. Keys can themselves be secrets (a
// JWT used as a key), so string keys pass through RedactString. Only basic
// kinds are rendered; structs, pointers and Stringers are never formatted,
// which would defeat the policy that structs are not logged.
func mapKeyText(k reflect.Value) string {
	if k.Kind() == reflect.Interface && !k.IsNil() {
		k = k.Elem()
	}
	switch k.Kind() {
	case reflect.String:
		return RedactString(k.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(k.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(k.Uint(), 10)
	case reflect.Bool:
		return strconv.FormatBool(k.Bool())
	default:
		return "[unlogged key type]"
	}
}

// redactReflect handles the remaining kinds through reflection.
func redactReflect(rv reflect.Value, depth int) any {
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return redactValue(rv.Elem().Interface(), depth+1)
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint()
	case reflect.Float32, reflect.Float64:
		return rv.Float()
	case reflect.String:
		return RedactString(rv.String())
	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return fmt.Sprintf("[%d bytes]", rv.Len())
		}
		n := min(rv.Len(), maxItems)
		out := make([]any, n)
		for i := range n {
			out[i] = redactValue(rv.Index(i).Interface(), depth+1)
		}
		return out
	case reflect.Map:
		out := map[string]any{}
		it := rv.MapRange()
		for n := 0; it.Next() && n < maxItems; n++ {
			key := mapKeyText(it.Key())
			out[key] = redactKeyed(key, it.Value().Interface(), depth)
		}
		return out
	case reflect.Struct:
		return "[unlogged " + rv.Type().String() + ": implement slog.LogValuer]"
	default:
		return "[unlogged " + rv.Type().String() + "]"
	}
}

func redactKeyed(key string, val any, depth int) any {
	switch {
	case IsSensitiveKey(key):
		return Redacted
	case omittedKeys[normalizeKey(key)]:
		return Omitted
	}
	return redactValue(val, depth+1)
}
