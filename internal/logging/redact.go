// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	// Redacted replaces secret values.
	Redacted = "[REDACTED]"
	// Omitted replaces values that must never be logged at all (bodies).
	Omitted = "[OMITTED]"

	maxDepth      = 16
	maxQueryBytes = 1024
)

// sensitiveKeyTokens are matched against the lower-cased key with '_', '-',
// '.' and spaces removed, so "Set-Cookie", "ms-Mcs-AdmPwd" and "api_key" all
// match.
var sensitiveKeyTokens = []string{
	"password", "passwd", "pwd", "secret", "token", "authorization", "cookie",
	"apikey", "privatekey", "clientsecret", "unicodepwd", "msmcsadmpwd",
	"mslapspassword", "msfverecoverypassword", "passphrase", "credential",
}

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
func IsSensitiveKey(key string) bool {
	k := normalizeKey(key)
	for _, t := range sensitiveKeyTokens {
		if strings.Contains(k, t) {
			return true
		}
	}
	return false
}

var (
	pemRe    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|$)`)
	jwtRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
	bearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9\-._~+/]+=*`)
	userRe   = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^/\s@]+@`)
	kvRe     = regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key)[a-z0-9_-]*)(\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&,;"']+)`)
)

// RedactString removes secrets recognizable by value pattern from s.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	s = pemRe.ReplaceAllString(s, Redacted)
	s = jwtRe.ReplaceAllString(s, Redacted)
	s = bearerRe.ReplaceAllString(s, "Bearer "+Redacted)
	s = userRe.ReplaceAllString(s, "${1}"+Redacted+"@")
	s = kvRe.ReplaceAllString(s, "${1}${2}"+Redacted)
	return s
}

// RedactQuery returns a log-safe form of a raw URL query string: values of
// credential-bearing parameters are replaced, the rest pass through
// RedactString, and the result is truncated.
func RedactQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		k, v, hasVal := strings.Cut(p, "=")
		uk, err := url.QueryUnescape(k)
		if err != nil {
			uk = k
		}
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
	return s
}

// redactEscaped applies value-pattern redaction to a percent-encoded query
// component, matching against its decoded form so "Bearer%20abc" is caught.
func redactEscaped(raw string) string {
	dec, err := url.QueryUnescape(raw)
	if err != nil {
		return RedactString(raw)
	}
	if red := RedactString(dec); red != dec {
		return red
	}
	return raw
}

// redactValue walks an arbitrary value, returning a redacted copy.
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
	case map[string]any, map[string]string, []any, []string:
		return redactContainer(t, depth)
	default:
		return redactViaJSON(t, depth)
	}
}

// redactContainer redacts the common container types natively, applying
// key-based redaction to map keys.
func redactContainer(v any, depth int) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = redactKeyed(k, val, depth)
		}
		return out
	case map[string]string:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = redactKeyed(k, val, depth)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = redactValue(val, depth+1)
		}
		return out
	case []string:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = RedactString(val)
		}
		return out
	}
	return "[UNSUPPORTED]" // unreachable: redactValue routes only the cases above here
}

// redactViaJSON handles structs, pointers and other maps and slices by
// round-tripping through JSON so key-based redaction applies to field names.
func redactViaJSON(v any, depth int) any {
	b, err := json.Marshal(v)
	if err != nil {
		return RedactString(fmt.Sprintf("%v", v))
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return RedactString(string(b))
	}
	return redactValue(generic, depth+1)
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
