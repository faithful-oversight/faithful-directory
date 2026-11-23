// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
)

var sensitiveKeys = []string{
	"password", "Passwd", "SECRET", "token", "Authorization", "cookie", "Set-Cookie", "apikey",
	"api_key", "private_key", "client_secret", "unicodePwd", "ms-Mcs-AdmPwd", "msLAPS-Password",
	"msFVE-RecoveryPassword", "x.Access-Token",
}

// plant wraps secret in one of several recognizable forms.
func plant(form uint8, secret string) (value string, keyed bool) {
	switch form % 5 {
	case 0:
		return secret, true // plain value, protected by a sensitive key
	case 1:
		return "Bearer " + secret, false
	case 2:
		return "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + secret, false
	case 3:
		return "-----BEGIN PRIVATE KEY-----\n" + secret + "\n-----END PRIVATE KEY-----", false
	default:
		return "password=" + secret, false
	}
}

// FuzzRedactionNeverLeaks plants a unique secret into randomly shaped
// attribute structures and asserts it never reaches the output.
func FuzzRedactionNeverLeaks(f *testing.F) {
	f.Add([]byte{1, 2, 3}, uint8(0), uint8(0), uint8(0), "k")
	f.Add([]byte("seed"), uint8(1), uint8(3), uint8(7), "Some-Key")
	f.Add([]byte{255, 0}, uint8(4), uint8(5), uint8(200), "")
	f.Fuzz(func(t *testing.T, seed []byte, form, shape, keyIdx uint8, randomKey string) {
		secret := "pl4nted" + hex.EncodeToString(seed) + "x"
		val, keyed := plant(form, secret)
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
		switch shape % 7 {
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
		default:
			l.WithGroup("w").Info("msg", slog.Any("a", map[string]any{"deep": map[string]any{key: val}}))
		}
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("secret leaked (form=%d shape=%d key=%q): %s", form%5, shape%7, key, buf.String())
		}
	})
}
