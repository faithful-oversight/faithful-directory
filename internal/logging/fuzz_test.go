// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

var sensitiveKeys = []string{
	"password", "Passwd", "SECRET", "token", "Authorization", "cookie", "Set-Cookie", "apikey",
	"api_key", "private_key", "client_secret", "unicodePwd", "ms-Mcs-AdmPwd", "msLAPS-Password",
	"msFVE-RecoveryPassword", "x.Access-Token", "recovery_key", "signing_key", "x-api-key", "otp", "tap", "session_id", "Pass", "refresh_token", "pw", "creds", "cred", "pin", "auth", "db_Auth",
}

// plant wraps secret in one of several recognizable forms.
func plant(form uint8, secret string) (value string, keyed bool) {
	switch form % 20 {
	case 0:
		return secret, true // plain value, protected by a sensitive key
	case 1:
		return "Bearer " + secret, false
	case 2:
		return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + secret, false
	case 3:
		return "-----BEGIN PRIVATE KEY-----\n" + secret + "\n-----END PRIVATE KEY-----", false
	case 4:
		return "password=" + secret, false
	case 5:
		return `{"user":"a","nested":{"Password":"` + secret + `"}}`, false
	case 6:
		return "Basic " + secret, false
	case 7:
		return "host=db dbPassword=" + secret + " port=1", false
	case 8:
		return `ldap bind "CN=svc,DC=x" with "` + secret + `" failed`, false
	case 9:
		return "set password to " + secret, false
	case 10:
		return "PGPASSWORD=" + secret, false
	case 11:
		return `password "` + secret + `"`, false
	case 12:
		return "pw " + secret, false
	case 13:
		return "password for svc-ldap: " + secret, false
	case 14:
		return "user=a&password%3D" + secret, false
	case 15:
		return "ldaps://svc-ldap:" + secret + "@dc01:636", false
	case 16: // two documents
		return `{"user":"a","masterkey":"` + secret + `"}` + "\n" + `{"pin":"` + secret + `","n":1}`, false
	case 17: // prefixed document with a trailing comma
		return `upstream said: {"a":1, "creds" : "` + secret + `",}`, false
	case 18: // truncated mid-value
		return `{"x":[1,2],"otp_code":"` + secret, false
	default: // bare value and nested object value
		return `{"session":{"inner":"` + secret + `"},"auth":` + secret + `,"k":1`, false
	}
}

// tailSeparators join the two halves of a secret that contains characters
// which decoding or delimiters could split on.
var tailSeparators = []string{"", "%40", "%20", "+", "@", "%2B", "%3D", "/", "%2540", "!", "%"}

// splitSafe lists the plant forms whose value is one whole token, so the
// whole of it (both halves) must be redacted.
func splitSafe(form uint8) bool {
	switch form % 20 {
	case 0, 4, 10, 14, 15:
		return true
	}
	return false
}

// FuzzRedactionNeverLeaks plants a unique secret into randomly shaped
// attribute structures and asserts it never reaches the output.
func FuzzRedactionNeverLeaks(f *testing.F) {
	f.Add([]byte{1, 2, 3}, uint8(0), uint8(0), uint8(0), uint8(1), "k")
	f.Add([]byte("seed"), uint8(1), uint8(3), uint8(7), uint8(0), "Some-Key")
	f.Add([]byte("big"), uint8(4), uint8(0), uint8(2), uint8(6), "k")
	f.Add([]byte("big2"), uint8(5), uint8(4), uint8(0), uint8(12), "k")
	f.Add([]byte{255, 0}, uint8(4), uint8(5), uint8(200), uint8(3), "")
	f.Fuzz(checkRedactionNeverLeaks)
}

// checkRedactionNeverLeaks is the body of FuzzRedactionNeverLeaks.
func checkRedactionNeverLeaks(t *testing.T, seed []byte, form, shape, keyIdx, big uint8, randomKey string) {
	secret := "pl4nted" + hex.EncodeToString(seed) + "x"
	tail := "t4il" + hex.EncodeToString(seed) + "y"
	planted := secret
	if splitSafe(form) {
		planted = secret + tailSeparators[int(keyIdx)%len(tailSeparators)] + tail
	}
	val, keyed := plant(form, planted)
	if big%6 == 0 {
		// Over the size cap, with the secret before, across or after the
		// old 64 KiB cut point.
		pad := strings.Repeat("a", maxRedactBytes-20-int(big)%40)
		switch big / 6 % 3 {
		case 0:
			val = pad + " " + val
		case 1:
			val += " " + pad
		default:
			val = pad[:len(pad)/2] + " " + val + " " + pad[len(pad)/2:]
		}
	}
	key := randomKey
	if keyed || shape%2 == 0 {
		key = sensitiveKeys[int(keyIdx)%len(sensitiveKeys)]
		if keyed && shape%3 == 0 { // random case
			key = strings.ToUpper(key)
		}
	}
	if IsSensitiveKey(randomKey) && !keyed {
		// A sensitive random key would also redact; fine, still must not leak.
		key = randomKey
	}

	var buf bytes.Buffer
	l := New(Options{Writer: &buf, Service: "s"})
	switch shape % 9 {
	case 0:
		l.Info("msg", slog.String(key, val))
	case 1:
		l.Info("msg", slog.Group("g", slog.Group("h", slog.String(key, val))))
	case 2:
		l.Info("msg", slog.Any("m", map[string]any{key: val, "n": []any{map[string]any{key: val}}}))
	case 3:
		l.With(slog.String(key, val)).Info("msg")
	case 4:
		if keyed { // a bare value is only protected by its key, never by position in a message
			l.Info("msg", slog.String(key, val))
		} else {
			l.Info("msg "+val, slog.String("other", "x"))
		}
	case 5:
		if keyed {
			l.Info("msg", slog.Any("smap", map[string]string{key: val}))
		} else {
			l.Info("msg", slog.Any("slice", []string{val}), slog.Any("smap", map[string]string{key: val}))
		}
	case 8:
		if keyed { // a bare value is only protected by its key
			l.Info("msg", slog.String(key, val))
		} else {
			l.Info("msg", slog.Any("m", map[string]bool{val: true}), slog.Group(val, slog.Int("n", 1)))
		}
	case 7:
		type holder struct {
			A string
			B string `json:"p"`
		}
		l.Info("msg", slog.Any("h", holder{A: val, B: val}))
		if !keyed { // a bare value in an error is only caught by pattern
			l.Info("msg", slog.Any("e", errors.New(val)))
		}
	default:
		l.WithGroup("w").Info("msg", slog.Any("a", map[string]any{"deep": map[string]any{key: val}}))
	}
	if out := buf.String(); strings.Contains(out, secret) || (splitSafe(form) && strings.Contains(out, tail)) {
		t.Fatalf("secret leaked (form=%d shape=%d key=%q): %s", form%20, shape%9, key, out)
	}
}
