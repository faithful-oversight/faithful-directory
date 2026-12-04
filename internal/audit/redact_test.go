// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func mustRedactor(tb testing.TB, o RedactorOptions) *Redactor {
	tb.Helper()
	r, err := NewRedactor(o)
	if err != nil {
		tb.Fatal(err)
	}
	return r
}

func TestRedactorDefaultSecretSet(t *testing.T) {
	t.Parallel()
	r := DefaultRedactor()
	for _, attr := range []string{
		"unicodePwd", "userPassword", "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword",
		"msFVE-RecoveryPassword", "UNICODEPWD", "mslaps-password",
	} {
		ch, err := r.Apply(Change{Attribute: attr, Operation: OpReplace, Before: "old-secret", After: "new-secret"}, false)
		if err != nil {
			t.Fatal(err)
		}
		if !ch.Redacted || ch.Before != nil || ch.After != nil || ch.Fingerprint != "" || ch.Truncated {
			t.Errorf("%s not fully redacted: %+v", attr, ch)
		}
		if ch.Attribute != attr || ch.Operation != OpReplace {
			t.Errorf("%s: identity lost: %+v", attr, ch)
		}
	}
	ch, _ := r.Apply(Change{Attribute: "displayName", Operation: OpReplace, Before: "a", After: "b"}, false)
	if ch.Redacted || ch.Before != "a" || ch.After != "b" {
		t.Errorf("ordinary attribute altered: %+v", ch)
	}
	if !r.IsSecretAttribute("UnicodePwd") || r.IsSecretAttribute("cn") {
		t.Error("IsSecretAttribute wrong")
	}
}

func TestRedactorForceAndPreMarked(t *testing.T) {
	t.Parallel()
	r := DefaultRedactor()
	ch, err := r.Apply(Change{Attribute: "custom", Operation: OpAdd, After: "x"}, true)
	if err != nil || !ch.Redacted || ch.After != nil {
		t.Errorf("force: %+v %v", ch, err)
	}
	ch, err = r.Apply(Change{Attribute: "custom", Operation: OpAdd, After: "x", Redacted: true}, false)
	if err != nil || !ch.Redacted || ch.After != nil {
		t.Errorf("pre-marked: %+v %v", ch, err)
	}
}

func TestRedactorFingerprint(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(`^hmac-sha256:fp1:[0-9a-f]{64}$`)
	r := mustRedactor(t, RedactorOptions{FingerprintKey: testKeyBytes(1), FingerprintKeyID: "fp1"})
	fp := func(rr *Redactor, before, after any) string {
		t.Helper()
		ch, err := rr.Apply(Change{Attribute: "unicodePwd", Operation: OpReplace, Before: before, After: after}, false)
		if err != nil {
			t.Fatal(err)
		}
		return ch.Fingerprint
	}
	a := fp(r, nil, "hunter2-value")
	if !re.MatchString(a) {
		t.Fatalf("malformed fingerprint %q", a)
	}
	if strings.Contains(a, "hunter2") {
		t.Fatal("fingerprint leaks the value")
	}
	if a != fp(r, "other", "hunter2-value") {
		t.Error("equal new values must give equal fingerprints regardless of the old value")
	}
	if a == fp(r, nil, "hunter3-value") {
		t.Error("different values gave the same fingerprint")
	}
	if fp(r, nil, "5") == fp(r, nil, 5) {
		t.Error("string and number collide")
	}
	if fp(r, "only-before", nil) == "" {
		t.Error("fingerprint should fall back to the before value")
	}
	if fp(r, nil, nil) != "" {
		t.Error("no value, no fingerprint")
	}
	other := mustRedactor(t, RedactorOptions{FingerprintKey: testKeyBytes(2), FingerprintKeyID: "fp1"})
	if a == fp(other, nil, "hunter2-value") {
		t.Error("different keys gave the same fingerprint")
	}
	// A fingerprint is not a pseudonym: the domains differ even with the same key.
	p, _ := NewPseudonymizer("fp1", testKeyBytes(1))
	tok, _ := p.Token("hunter2-value")
	if strings.HasSuffix(tok, strings.TrimPrefix(a, "hmac-sha256:fp1:")) {
		t.Error("fingerprint and pseudonym share a domain")
	}
	if _, err := r.Apply(Change{Attribute: "unicodePwd", Operation: OpAdd, After: make(chan int)}, false); err == nil {
		t.Error("unfingerprintable value accepted")
	}
}

func TestRedactorOptions(t *testing.T) {
	t.Parallel()
	if _, err := NewRedactor(RedactorOptions{FingerprintKey: []byte("short"), FingerprintKeyID: "k"}); err == nil {
		t.Error("short key accepted")
	}
	if _, err := NewRedactor(RedactorOptions{FingerprintKey: testKeyBytes(1), FingerprintKeyID: "bad id"}); err == nil {
		t.Error("bad key id accepted")
	}
	r := mustRedactor(t, RedactorOptions{SecretAttributes: []string{"Custom"}, ReplaceDefaults: true})
	// The explicit defaults are gone; the credential-name heuristic is a
	// separate safety net that ReplaceDefaults does not remove.
	if _, kept := r.secret["unicodepwd"]; kept || !r.IsSecretAttribute("custom") {
		t.Error("ReplaceDefaults ignored")
	}
	if !r.IsSecretAttribute("unicodePwd") {
		t.Error("the credential-name safety net must survive ReplaceDefaults")
	}
	r = mustRedactor(t, RedactorOptions{SecretAttributes: []string{"Custom"}})
	if !r.IsSecretAttribute("unicodePwd") || !r.IsSecretAttribute("CUSTOM") {
		t.Error("defaults plus custom not applied")
	}
}

func TestRedactorTruncation(t *testing.T) {
	t.Parallel()
	r := DefaultRedactor()
	long := strings.Repeat("a", DefaultMaxValueBytes+500)
	ch, err := r.Apply(Change{Attribute: "description", Operation: OpReplace, Before: "short", After: long}, false)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := ch.After.(string)
	if !ch.Truncated || len(after) != DefaultMaxValueBytes {
		t.Fatalf("truncated=%v len=%d", ch.Truncated, len(after))
	}
	sum := sha256.Sum256([]byte(long))
	if ch.AfterSHA256 != hex.EncodeToString(sum[:]) {
		t.Error("after_sha256 is not the SHA-256 of the full value")
	}
	if ch.BeforeSHA256 != "" || ch.Before != "short" {
		t.Errorf("untruncated side changed: %+v", ch)
	}

	// Exactly at the limit stays whole.
	exact := strings.Repeat("b", DefaultMaxValueBytes)
	ch, _ = r.Apply(Change{Attribute: "d", Operation: OpAdd, After: exact}, false)
	if ch.Truncated || ch.After != exact {
		t.Error("value at the limit was truncated")
	}

	// Truncation never splits a multi-byte character.
	euro := strings.Repeat("€", 2000) // three bytes each
	ch, _ = r.Apply(Change{Attribute: "d", Operation: OpAdd, After: euro}, false)
	got, _ := ch.After.(string)
	if !ch.Truncated || !utf8.ValidString(got) || len(got) > DefaultMaxValueBytes {
		t.Errorf("bad rune-boundary truncation: len=%d valid=%v", len(got), utf8.ValidString(got))
	}

	// Both sides over the limit.
	ch, _ = r.Apply(Change{Attribute: "d", Operation: OpReplace, Before: long, After: long + "x"}, false)
	if ch.BeforeSHA256 == "" || ch.AfterSHA256 == "" || ch.BeforeSHA256 == ch.AfterSHA256 {
		t.Errorf("both sides should carry distinct hashes: %+v", ch)
	}

	// A large structured value becomes a canonical-JSON prefix.
	big := map[string]any{"k": strings.Repeat("z", DefaultMaxValueBytes)}
	ch, err = r.Apply(Change{Attribute: "blob", Operation: OpAdd, After: big}, false)
	if err != nil {
		t.Fatal(err)
	}
	prefix, ok := ch.After.(string)
	if !ch.Truncated || !ok || !strings.HasPrefix(prefix, `{"k":"zzz`) || ch.AfterSHA256 == "" {
		t.Errorf("structured truncation: %+v", ch)
	}
	// A small structured value is kept as is.
	small := map[string]any{"k": "v"}
	ch, _ = r.Apply(Change{Attribute: "blob", Operation: OpAdd, After: small}, false)
	if ch.Truncated || ch.After == nil {
		t.Errorf("small structured value altered: %+v", ch)
	}
	if _, err := r.Apply(Change{Attribute: "blob", Operation: OpAdd, After: make(chan int)}, false); err == nil {
		t.Error("unserializable after accepted")
	}
	if _, err := r.Apply(Change{Attribute: "blob", Operation: OpAdd, Before: make(chan int)}, false); err == nil {
		t.Error("unserializable before accepted")
	}

	small2 := mustRedactor(t, RedactorOptions{MaxValueBytes: 10})
	ch, _ = small2.Apply(Change{Attribute: "d", Operation: OpAdd, After: "0123456789ABC"}, false)
	if !ch.Truncated || ch.After != "0123456789" {
		t.Errorf("custom limit: %+v", ch)
	}
}

// TestSecretValuesAreNeverDigested backs the dismissal of CodeQL alert #1
// (go/weak-sensitive-data-hashing at limit's sha256.Sum256): the plain SHA-256
// digest is an integrity digest of a cut, non-secret value. A secret attribute
// is dropped before limit runs, however long its value, so it never gets a
// SHA-256 digest; with a key it gets only a keyed HMAC fingerprint.
func TestSecretValuesAreNeverDigested(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("Hunter2!", DefaultMaxValueBytes)
	for _, r := range []*Redactor{DefaultRedactor(), mustRedactor(t, RedactorOptions{FingerprintKey: bytes.Repeat([]byte{7}, 32), FingerprintKeyID: "k1"})} {
		for _, attr := range []string{"unicodePwd", "userPassword", "password"} {
			ch, err := r.Apply(Change{Attribute: attr, Operation: OpReplace, Before: long, After: long}, false)
			if err != nil {
				t.Fatal(err)
			}
			if !ch.Redacted || ch.Before != nil || ch.After != nil || ch.BeforeSHA256 != "" || ch.AfterSHA256 != "" || ch.Truncated {
				t.Errorf("%s: secret value kept or digested: %+v", attr, ch)
			}
			if ch.Fingerprint != "" && !strings.HasPrefix(ch.Fingerprint, "hmac-sha256:k1:") {
				t.Errorf("%s: fingerprint %q is not a keyed HMAC", attr, ch.Fingerprint)
			}
		}
	}
}
