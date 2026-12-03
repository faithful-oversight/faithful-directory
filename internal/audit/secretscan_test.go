// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func patternNames(fs []Finding) string {
	n := make([]string, 0, len(fs))
	for _, f := range fs {
		n = append(n, f.Pattern)
	}
	return strings.Join(n, ",")
}

func TestScanSecretsPositive(t *testing.T) {
	t.Parallel()
	cases := map[string]string{ //nolint:gosec // G101: the keys name kinds of secret; the values are fixtures assembled at run time
		"jwt":                   "token is " + fakeJWT(),
		"pem-private-key":       "x " + fakePEMHeader() + " y",
		"aws-access-key-id":     "key " + fakeAWSKey(),
		"aws-secret-access-key": fakeAWSSecret(),
		"bearer-token":          "Authorization: " + fakeBearer(),
		"github-token":          "pat " + fakeGitHubToken(),
		"slack-token":           "hook " + fakeSlackToken(),
		"url-credentials":       "postgres://svc:" + "hunter2" + "@db.corp.example/app",
		"secret-json-member":    `{"unicodePwd":"correct-horse"}`,
		"secret-assignment":     "connecting with password=correct-horse-battery",
	}
	for want, text := range cases {
		got := ScanSecrets(text)
		found := false
		for _, f := range got {
			found = found || f.Pattern == want
		}
		if !found {
			t.Errorf("%s: not detected in %q (got %s)", want, text, patternNames(got))
		}
	}
	// The same JSON member inside a string-escaped JSON blob.
	escaped := `{"after":"{\"msLAPS-Password\":\"correct-horse\"}"}`
	if len(ScanSecrets(escaped)) == 0 {
		t.Error("escaped JSON member not detected")
	}
	// Findings never carry the matched text.
	for _, f := range ScanSecrets(fakeJWT()) {
		if strings.Contains(f.Pattern+f.Path, "eyJ") {
			t.Error("finding leaks the match")
		}
	}
}

func TestScanSecretsNegative(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"Daniel Ortiz approved Priya Shah's request for Finance Budget (read)",
		"Password reset completed for jsmith",
		"token expired, please sign in again",
		"the secret rotation policy was applied",
		"pwdLastSet=0",
		"pwdLastSet changed",
		"CN=Priya Shah,OU=Finance,DC=corp,DC=example",
		"S-1-5-21-1004336348-1177238915-682003330-512",
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8",
		`{"attribute":"unicodePwd","operation":"replace","redacted":true}`,
		`{"fingerprint":"hmac-sha256:k1:` + strings.Repeat("a", 64) + `"}`,
		"https://example.com/path?a=b",
		"traceparent 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		"",
	} {
		if got := ScanSecrets(text); len(got) != 0 {
			t.Errorf("false positive on %q: %s", text, patternNames(got))
		}
	}
}

func TestLooksLikePassword(t *testing.T) {
	t.Parallel()
	yes := []string{fakePassword(), "P@ssw0rd!", "Tr0ub4dor&3", "xK9#mQ2$vL7!pZ", "Summer-2026_ok"}
	no := []string{
		"", "short1!", "alllowercaseletters", "ALLUPPERCASE123", "has space In It 1!",
		"6ba7b810-9dad-11d1-80b4-00c04fd430c8", "deadbeefdeadbeefdeadbeef", "S-1-5-21-1004336348-1177238915-682003330-512",
		"CN=Priya Shah,OU=Finance,DC=corp,DC=example", "priya.shah@corp.example", "https://example.com/Path1",
		strings.Repeat("aB1!", 40), "aaaaaaaA1", "1111111a!",
	}
	for _, s := range yes {
		if !LooksLikePassword(s) {
			t.Errorf("%q should look like a password", s)
		}
	}
	for _, s := range no {
		if LooksLikePassword(s) {
			t.Errorf("%q should not look like a password", s)
		}
	}
}

func TestCredentialLikeAttribute(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"unicodePwd", "userPassword", "recoveryPassphrase", "clientSecret", "credentialBlob", "otp", "mfa-pin"} {
		if !CredentialLikeAttribute(a) {
			t.Errorf("%s should look credential-like", a)
		}
	}
	for _, a := range []string{"pwdLastSet", "badPwdCount", "badPasswordTime", "displayName", "description", "title", "PWDLASTSET"} {
		if CredentialLikeAttribute(a) {
			t.Errorf("%s should not look credential-like", a)
		}
	}
}

func eventWithChange(tb testing.TB, ch Change) Event {
	tb.Helper()
	e := buildSample(tb, testDefaults(), NewManualClock(testEpoch), ActionUserUpdate)
	e.Changes = []Change{ch}
	return e
}

func TestScanEvent(t *testing.T) {
	t.Parallel()
	// A credential-named attribute with a password-like value is flagged.
	e := eventWithChange(t, Change{Attribute: "notesPassword", Operation: OpReplace, After: fakePassword()})
	if fs := ScanEvent(e, ScanOptions{}); patternNames(fs) != "password-like-value" {
		t.Errorf("got %q", patternNames(fs))
	} else if fs[0].Path != "changes[0].after" {
		t.Errorf("path %q", fs[0].Path)
	}
	// An ordinary attribute is only flagged under AllChangeValues.
	e = eventWithChange(t, Change{Attribute: "description", Operation: OpReplace, Before: fakePassword()})
	if fs := ScanEvent(e, ScanOptions{}); len(fs) != 0 {
		t.Errorf("default scan flagged an ordinary attribute: %s", patternNames(fs))
	}
	if fs := ScanEvent(e, ScanOptions{AllChangeValues: true}); patternNames(fs) != "password-like-value" || fs[0].Path != "changes[0].before" {
		t.Errorf("strict scan: %+v", fs)
	}
	// Redacted changes are skipped.
	e = eventWithChange(t, Change{Attribute: "unicodePwd", Operation: OpReplace, Redacted: true})
	if fs := ScanEvent(e, ScanOptions{AllChangeValues: true}); len(fs) != 0 {
		t.Errorf("redacted change flagged: %s", patternNames(fs))
	}
	// A credential-named member inside a structured value is flagged by name.
	e = eventWithChange(t, Change{Attribute: "blob", Operation: OpAdd, After: map[string]any{"nested": []any{map[string]any{"apiKey": "abcd1234"}}}})
	fs := ScanEvent(e, ScanOptions{})
	if patternNames(fs) != "secret-member-name" || !strings.HasPrefix(fs[0].Path, "changes[0].after.nested[0]") {
		t.Errorf("member scan: %+v", fs)
	}
	// An empty value under a credential-like name is not a leak.
	e = eventWithChange(t, Change{Attribute: "blob", Operation: OpAdd, After: map[string]any{"apiKey": ""}})
	if fs := ScanEvent(e, ScanOptions{}); len(fs) != 0 {
		t.Errorf("empty value flagged: %+v", fs)
	}
	// Non-string values never match the password heuristic.
	e = eventWithChange(t, Change{Attribute: "notesPassword", Operation: OpReplace, After: 12345678})
	if fs := ScanEvent(e, ScanOptions{}); len(fs) != 0 {
		t.Errorf("number flagged: %+v", fs)
	}
	// Unserializable events are reported rather than panicking.
	e = eventWithChange(t, Change{Attribute: "x", Operation: OpAdd, After: make(chan int)})
	if fs := ScanEvent(e, ScanOptions{}); patternNames(fs) != "unserializable" {
		t.Errorf("got %+v", fs)
	}
}

// TestPatternGatesAreNecessary checks the scanner's speed-up: a pattern's gate
// must never be false for a string its regular expression matches, or the
// scanner would miss secrets. It builds strings from fragments chosen to hit
// the edges of every pattern.
func TestPatternGatesAreNecessary(t *testing.T) {
	t.Parallel()
	frags := []string{
		"eyJ", "eyJhbGciOiJIUzI1NiJ9", ".", "AKIA", "ASIA", "AIDA", "aws", "AWS", "secret", "sk", "Bearer ", "bearer\t", "BEARER  ",
		"gh", "ghp_", "ghs_", "github_pat_", "_", "xox", "xoxb-", "-", "://", "http", "user", ":", "pass", "@", "host", "/",
		"\"", "\\\"", "\\", "password", "Pwd", "token", "api_key", "unicodePwd", "=", "&", "'", " ", "-----BEGIN ", "RSA ", "PRIVATE KEY", "-----",
		"pw", "pwd", "passphrase", "passcode", "[", "]", "Tr0ub4dor&3", "REDACTED:", "aad3b435b51404eeaad3b435b51404ee", "ntlm", "basic ", "Zm9vOmJhcg==", "Q", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN", strings.Repeat("A1", 12), "0123456789", "ſ", "K", "é", "\n",
	}
	r := newDeterministicRand(7)
	matches := 0
	// The full 25,000 strings run when FD_EXHAUSTIVE=1 (the nightly job); a
	// third of them prove the same under -race in the regular run.
	rounds := 8000
	if os.Getenv("FD_EXHAUSTIVE") == "1" {
		rounds = 25000
	}
	for range rounds {
		var b strings.Builder
		for n := 1 + r.Intn(9); n > 0; n-- {
			b.WriteString(frags[r.Intn(len(frags))])
		}
		s := b.String()
		for _, p := range secretPatterns {
			if len(p.spans(s)) > 0 {
				matches++
				if !p.gate(s) {
					t.Fatalf("pattern %s matches %q but its gate is false", p.name, s)
				}
			}
		}
	}
	if matches < 200 {
		t.Fatalf("generator rarely hit a pattern (%d matches); the test proves little", matches)
	}
	// The fixtures every pattern is documented against pass their gates too.
	for _, s := range []string{fakeJWT(), fakeAWSKey(), fakePEMHeader(), fakeBearer(), fakeGitHubToken(), fakeSlackToken(), fakeAWSSecret()} {
		if len(ScanSecrets(s)) == 0 {
			t.Errorf("fixture not detected: %.12s...", s)
		}
	}
}

// detRand is a tiny deterministic generator (xorshift64*), so tests that need
// "random-looking" input stay reproducible without math/rand.
type detRand struct{ s uint64 }

func newDeterministicRand(seed uint64) *detRand { return &detRand{s: seed*0x9E3779B97F4A7C15 + 1} }

func (r *detRand) Intn(n int) int {
	r.s ^= r.s >> 12
	r.s ^= r.s << 25
	r.s ^= r.s >> 27
	return int((r.s * 0x2545F4914F6CDD1D >> 33) % uint64(max(n, 1))) //nolint:gosec // G115: n is a small positive bound; the result is below n
}

// FuzzRedactString checks the properties Build and Validate rely on: no
// panic, valid UTF-8 stays valid, nothing a high-confidence pattern finds
// survives, and a second pass changes nothing.
func FuzzRedactString(f *testing.F) {
	for _, s := range []string{
		"", "password=hunter2hunter2", "pw: Tr0ub4dor&3 (ask me)", `temporary password "Winter2026!" issued`, "password [x",
		"temp password: " + fakeBasicPassword(), fakeBearer(), "ldap://svc:Hunter2Hunter2@dc01/", "api_key=[abc123def456]",
		"aws sk " + strings.Repeat("A", 40), "-----BEGIN PRIVATE KEY-----", "Basic dXNlcjpwYXNz", "[REDACTED:jwt]", "password [[REDACTED:x]]",
		"secret = \"a b c d\"", "pw pw pw pw pw pw pw pw: x1!x1!x1!x1!",
	} {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, s string, free bool) {
		out, kinds := RedactString(s, free)
		if utf8.ValidString(s) && !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 produced from %q", s)
		}
		if fs := ScanSecrets(out); len(fs) != 0 {
			t.Fatalf("%q still matches %v after redaction (kinds %v)", out, fs, kinds)
		}
		if again, k2 := RedactString(out, free); again != out || len(k2) != 0 {
			t.Fatalf("not idempotent: %q -> %q (%v)", out, again, k2)
		}
	})
}
