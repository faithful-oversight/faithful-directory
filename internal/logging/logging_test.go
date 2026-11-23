// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

const (
	jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
)

func newTest(t *testing.T, o Options) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	o.Writer = &buf
	return New(o), &buf
}

func decodeLine(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	var m map[string]any
	line := strings.TrimSpace(buf.String())
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("not JSON: %q: %v", line, err)
	}
	return m
}

func TestStaticFieldsAndLevel(t *testing.T) {
	t.Parallel()
	var lv slog.LevelVar
	lv.Set(slog.LevelWarn)
	l, buf := newTest(t, Options{Service: "faithful-directory", Version: "v1", Node: "n1", Level: &lv})
	l.Info("hidden")
	if buf.Len() != 0 {
		t.Fatal("info should be filtered at warn level")
	}
	l.Warn("shown", slog.Int("k", 1))
	m := decodeLine(t, buf)
	if m["service"] != "faithful-directory" || m["version"] != "v1" || m["node"] != "n1" || m["msg"] != "shown" {
		t.Errorf("record = %v", m)
	}
	lv.Set(slog.LevelDebug)
	buf.Reset()
	l.Debug("now")
	if buf.Len() == 0 {
		t.Error("level change not honored")
	}
}

func TestDefaultsWriterAndLevel(t *testing.T) {
	t.Parallel()
	h := NewHandler(Options{})
	if h.Enabled(t.Context(), slog.LevelDebug) || !h.Enabled(t.Context(), slog.LevelInfo) {
		t.Error("default level should be info")
	}
}

func TestParseLevel(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]slog.Level{
		"debug": slog.LevelDebug, "INFO": slog.LevelInfo, "warn": slog.LevelWarn,
		"warning": slog.LevelWarn, "Error": slog.LevelError,
	} {
		got, err := ParseLevel(in)
		if err != nil || got != want {
			t.Errorf("ParseLevel(%q) = %v, %v", in, got, err)
		}
	}
	if got, err := ParseLevel(" warn "); err != nil || got != slog.LevelWarn {
		t.Errorf("whitespace should be trimmed: %v %v", got, err)
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Error("expected error")
	}
}

func TestRedactsByKey(t *testing.T) {
	t.Parallel()
	keys := []string{
		"password", "Password", "PASSWD", "client_secret", "clientSecret", "token", "access_token",
		"Authorization", "Cookie", "Set-Cookie", "apikey", "api_key", "X-Api-Key", "private_key",
		"unicodePwd", "ms-Mcs-AdmPwd", "msLAPS-Password", "msFVE-RecoveryPassword", "db.password", "passphrase",
	}
	for _, k := range keys {
		l, buf := newTest(t, Options{})
		l.Info("m", slog.String(k, "planted-secret-value"))
		if strings.Contains(buf.String(), "planted-secret-value") {
			t.Errorf("key %q leaked: %s", k, buf)
		}
		if !strings.Contains(buf.String(), Redacted) {
			t.Errorf("key %q not marked: %s", k, buf)
		}
	}
}

func TestRedactsAllValueKinds(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.Info("m", slog.Int("password", 12345678), slog.Group("token", slog.String("a", "planted")))
	if strings.Contains(buf.String(), "12345678") || strings.Contains(buf.String(), "planted") {
		t.Errorf("leak: %s", buf)
	}
}

func TestRedactsNestedGroupsAndWithAttrs(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l = l.With(slog.Any("outer", slog.GroupValue(slog.String("password", "planted-1")))).
		With(slog.String("note", "Bearer planted-2"))
	l.Info("m", slog.Group("g", slog.Group("h", slog.String("Token", "planted-3"))))
	out := buf.String()
	for _, s := range []string{"planted-1", "planted-2", "planted-3"} {
		if strings.Contains(out, s) {
			t.Errorf("leaked %s in %s", s, out)
		}
	}
}

func TestWithGroupSensitive(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.WithGroup("authorization").Info("m", slog.String("scheme", "planted-x"), slog.Int("n", 5))
	g, ok := decodeLine(t, buf)["authorization"].(map[string]any)
	if !ok {
		t.Fatalf("authorization group missing: %s", buf)
	}
	if strings.Contains(buf.String(), "planted-x") || g["scheme"] != Redacted || g["n"] != Redacted {
		t.Errorf("sensitive group leaked: %s", buf)
	}
	l2, buf2 := newTest(t, Options{})
	l2.WithGroup("").WithGroup("req").Info("m", slog.String("a", "b"))
	m := decodeLine(t, buf2)
	if g, ok := m["req"].(map[string]any); !ok || g["a"] != "b" {
		t.Errorf("record = %v", m)
	}
	// A sensitive group stays sensitive for nested ordinary groups.
	l3, buf3 := newTest(t, Options{})
	l3.WithGroup("secrets").WithGroup("inner").Info("m", slog.String("a", "planted-y"))
	if strings.Contains(buf3.String(), "planted-y") {
		t.Errorf("nested leak: %s", buf3)
	}
}

func TestRedactsByValuePattern(t *testing.T) {
	t.Parallel()
	cases := map[string]string{ //nolint:gosec // G101 false positive: synthetic secrets that feed the redactor under test
		"bearer":       "request failed with header Bearer abc123.def-456_ghi",
		"bearer lower": "got bearer abc123def",
		"jwt":          "token was " + jwt + " ok",
		"pem":          "key " + pem + " end",
		"pem partial":  "key -----BEGIN RSA PRIVATE KEY-----\nMIIE",
		"userinfo":     "dial postgres://admin:hunter2secret@db:5432/x failed",
		"kv equals":    "connecting with password=hunter2secret now",
		"kv colon":     "config token: hunter2secret",
		"kv quoted":    `client_secret="hunter2secret"`,
		"kv url":       "https://x/cb?access_token=hunter2secret&a=b",
	}
	for name, in := range cases {
		out := RedactString(in)
		for _, secret := range []string{"abc123", "eyJhbGci", "MIIE", "hunter2secret"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s: %q leaked %q -> %q", name, in, secret, out)
			}
		}
		if !strings.Contains(out, Redacted) {
			t.Errorf("%s: no marker in %q", name, out)
		}
		// Applied through the logger on both message and attribute.
		l, buf := newTest(t, Options{})
		l.Info(in, slog.String("detail", in))
		for _, secret := range []string{"abc123", "eyJhbGci", "MIIE", "hunter2secret"} {
			if strings.Contains(buf.String(), secret) {
				t.Errorf("%s: logger leaked %q: %s", name, secret, buf)
			}
		}
	}
	if RedactString("") != "" || RedactString("plain text") != "plain text" {
		t.Error("plain strings must pass unchanged")
	}
	if got := RedactString(RedactString("password=x")); !strings.Contains(got, Redacted) {
		t.Errorf("idempotence: %q", got)
	}
}

type creds struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Inner    struct {
		APIKey string `json:"apiKey"`
		Note   string `json:"note"`
	} `json:"inner"`
}

type unmarshalable struct{ C chan int }

func TestRedactsAnyValues(t *testing.T) {
	t.Parallel()
	c := creds{User: "bob", Password: "planted-pw"}
	c.Inner.APIKey = "planted-key"
	c.Inner.Note = "Bearer planted-note"
	l, buf := newTest(t, Options{})
	l.Info("m",
		slog.Any("struct", c),
		slog.Any("ptr", &c),
		slog.Any("map", map[string]any{"password": "planted-m1", "list": []any{"Bearer planted-m2", map[string]any{"token": "planted-m3"}}}),
		slog.Any("smap", map[string]string{"Authorization": "planted-m4", "ok": "fine"}),
		slog.Any("slice", []string{"password=planted-m5", "fine"}),
		slog.Any("err", errors.New("failed with Bearer planted-err")),
		slog.Any("bytes", []byte("planted-bytes")),
		slog.Any("other", map[int]string{1: "password=planted-other"}),
		slog.Any("bad", unmarshalable{}),
		slog.Any("nil", nil),
		slog.Float64("num", 3.5),
		slog.Time("time", time.Unix(0, 0).UTC()),
	)
	out := buf.String()
	if strings.Contains(out, "planted-") {
		t.Fatalf("leak: %s", out)
	}
	for _, want := range []string{"bob", "fine", "[13 bytes]"} {
		if !strings.Contains(out, want) {
			t.Errorf("lost non-secret %q: %s", want, out)
		}
	}
}

func TestDepthLimit(t *testing.T) {
	t.Parallel()
	var v any = "planted-deep password=planted-deep2"
	for range maxDepth + 5 {
		v = map[string]any{"n": v}
	}
	l, buf := newTest(t, Options{})
	l.Info("m", slog.Any("deep", v))
	if strings.Contains(buf.String(), "planted-deep") || !strings.Contains(buf.String(), "TRUNCATED") {
		t.Errorf("depth handling: %s", buf)
	}
}

type valuer struct{}

func (valuer) LogValue() slog.Value { return slog.StringValue("Bearer planted-valuer") }

func TestLogValuerResolved(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.Info("m", slog.Any("v", valuer{}))
	if strings.Contains(buf.String(), "planted-valuer") {
		t.Errorf("leak: %s", buf)
	}
}

func TestBodiesNeverLogged(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.Info("m", slog.String("body", "planted-body"), slog.String("Request_Body", "planted-rb"),
		slog.String("response-body", "planted-resp"), slog.Any("payload", map[string]any{"a": "planted-payload"}))
	if strings.Contains(buf.String(), "planted-") {
		t.Errorf("body logged: %s", buf)
	}
	if !strings.Contains(buf.String(), Omitted) {
		t.Errorf("no omitted marker: %s", buf)
	}
}

func TestRedactQuery(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{"", ""},
		{"a=1&b=2", "a=1&b=2"},
		{"password=hunter2&a=1", "password=" + Redacted + "&a=1"},
		{"access_token=abc&x=y", "access_token=" + Redacted + "&x=y"},
		{"code=abc123&state=xyz", "code=" + Redacted + "&state=" + Redacted},
		{"SAMLResponse=PHNhbWw%2B", "SAMLResponse=" + Redacted},
		{"pass%77ord=x", "pass%77ord=" + Redacted},
		{"a=Bearer%20abc", "a=Bearer " + Redacted},
		{"flag&k=v", "flag&k=v"},
		{"x=Bearer+abcdef", "x=Bearer " + Redacted},
		{"%zz=1", "%zz=1"},
	}
	for _, tc := range cases {
		got := RedactQuery(tc.in)
		if got != tc.want {
			t.Errorf("RedactQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	long := RedactQuery("a=" + strings.Repeat("x", 5000))
	if len(long) > maxQueryBytes+3 || !strings.HasSuffix(long, "...") {
		t.Errorf("not truncated: %d", len(long))
	}
	if got := RedactQuery("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigsigsig"); strings.Contains(got, "sigsigsig") {
		t.Errorf("bare JWT leaked: %q", got)
	}
}

func TestIsSensitiveKeyNegatives(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"method", "path", "status", "request_id", "node", "duration_ms"} {
		if IsSensitiveKey(k) {
			t.Errorf("%q should not be sensitive", k)
		}
	}
}

func TestEnabledDelegates(t *testing.T) {
	t.Parallel()
	l, _ := newTest(t, Options{Level: slog.LevelError})
	if l.Enabled(t.Context(), slog.LevelWarn) {
		t.Error("warn should be disabled at error level")
	}
}
