// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The synthetic secrets are assembled at run time from short parts so that no
// literal credential appears in the source for a secret scanner to flag.
var (
	jwt = strings.Join([]string{"ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0", "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"}, ".")
	pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + "PRIVATE KEY-----"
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
		"pem partial":  "key -----BEGIN " + "RSA PRIVATE KEY-----\nMIIE",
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
	for _, want := range []string{"unlogged logging.creds", "fine", "[13 bytes]"} {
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
		{"a=Bearer%20abc", "a=" + Redacted},
		{"flag&k=v", "flag&k=v"},
		{"x=Bearer+abcdef", "x=" + Redacted},
		{"%zz=1", "%zz=1"},
	}
	for _, tc := range cases {
		got := RedactQuery(tc.in)
		if got != tc.want {
			t.Errorf("RedactQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	long := RedactQuery("a=" + strings.Repeat("x", 5000))
	if len(long) > maxQueryBytes+40 || !strings.HasSuffix(long, "bytes]") {
		t.Errorf("not truncated: %d", len(long))
	}
	if got := RedactQuery("ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxIn0.sigsigsig"); strings.Contains(got, "sigsigsig") {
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

// safeCreds opts in to logging by saying exactly what is safe.
type safeCreds struct{ User, Pass string }

func (c safeCreds) LogValue() slog.Value { return slog.GroupValue(slog.String("user", c.User)) }

func TestLogValuerStructsAreLogged(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.Info("m", slog.Any("who", safeCreds{User: "bob", Pass: "planted-lv"}),
		slog.Any("nested", map[string]any{"c": safeCreds{User: "amy", Pass: "planted-lv2"}}))
	out := buf.String()
	if strings.Contains(out, "planted-lv") || !strings.Contains(out, "bob") || !strings.Contains(out, "amy") {
		t.Errorf("LogValuer handling: %s", out)
	}
}

// TestReviewRedactionBypasses holds every bypass found by the independent
// review (finding 9): each secret must be absent from the output.
func TestReviewRedactionBypasses(t *testing.T) {
	t.Parallel()
	const secret = "Hunter2zz"
	type tagged struct {
		User string
		Data []byte
		Pass string `json:"p"`
	}
	type embedded struct{ Inner tagged }
	cases := map[string]func(l *slog.Logger){
		"json-in-string": func(l *slog.Logger) {
			l.Info("upstream", slog.String("error", `upstream said: {"password":"`+secret+`"}`))
		},
		"json-document": func(l *slog.Logger) {
			l.Info("x", slog.String("body2", `{"user":"a","nested":{"password":{"a":"`+secret+`"}}}`))
		},
		"json-array":            func(l *slog.Logger) { l.Info("x", slog.String("v", `[{"token":"`+secret+`"}]`)) },
		"basic-auth":            func(l *slog.Logger) { l.Info("req", slog.String("hdr", "Basic dXNlcjpIdW50ZXIyenoh"+secret)) },
		"dbpassword=":           func(l *slog.Logger) { l.Info("dsn", slog.String("dsn", "host=db dbpassword="+secret)) },
		"PGPASSWORD=":           func(l *slog.Logger) { l.Info("env", slog.String("e", "PGPASSWORD="+secret)) },
		"DB_PASSWORD=":          func(l *slog.Logger) { l.Info("env", slog.String("e", "DB_PASSWORD='"+secret+"'")) },
		"pass=":                 func(l *slog.Logger) { l.Info("x", slog.String("q", "user=a pass="+secret)) },
		"otp=":                  func(l *slog.Logger) { l.Info("x", slog.String("q", "user=a otp="+secret)) },
		"recovery_key attr":     func(l *slog.Logger) { l.Info("x", slog.String("recovery_key", secret)) },
		"signing_key attr":      func(l *slog.Logger) { l.Info("x", slog.String("signing_key", secret)) },
		"x-api-key attr":        func(l *slog.Logger) { l.Info("x", slog.String("x-api-key", secret)) },
		"tap attr":              func(l *slog.Logger) { l.Info("x", slog.String("tap", secret)) },
		"otp attr":              func(l *slog.Logger) { l.Info("x", slog.String("otp", secret)) },
		"session_id attr":       func(l *slog.Logger) { l.Info("x", slog.String("session_id", secret)) },
		"sessionid attr":        func(l *slog.Logger) { l.Info("x", slog.String("sessionid", secret)) },
		"set-cookie attr":       func(l *slog.Logger) { l.Info("x", slog.String("set-cookie", secret)) },
		"refresh_token attr":    func(l *slog.Logger) { l.Info("x", slog.String("refresh_token", secret)) },
		"id_token attr":         func(l *slog.Logger) { l.Info("x", slog.String("id_token", secret)) },
		"client_secret attr":    func(l *slog.Logger) { l.Info("x", slog.String("client_secret", secret)) },
		"pass attr":             func(l *slog.Logger) { l.Info("x", slog.String("pass", secret)) },
		"struct json-tag":       func(l *slog.Logger) { l.Info("x", slog.Any("c", tagged{User: "u", Pass: secret})) },
		"struct bytes":          func(l *slog.Logger) { l.Info("x", slog.Any("c", tagged{User: "u", Data: []byte(secret)})) },
		"struct pointer":        func(l *slog.Logger) { l.Info("x", slog.Any("c", &tagged{Pass: secret})) },
		"struct in map":         func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]any{"c": tagged{Pass: secret}})) },
		"struct in slice":       func(l *slog.Logger) { l.Info("x", slog.Any("m", []any{embedded{Inner: tagged{Pass: secret}}})) },
		"typed slice of struct": func(l *slog.Logger) { l.Info("x", slog.Any("m", []tagged{{Pass: secret}})) },
		"bytes direct":          func(l *slog.Logger) { l.Info("x", slog.Any("b", []byte(secret))) },
		"bytes in map":          func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string][]byte{"b": []byte(secret)})) },
		"error wrap": func(l *slog.Logger) {
			l.Error("x", slog.Any("err", errors.New(`ldap bind "CN=svc" with "`+secret+`" failed`)))
		},
		"wrapped error": func(l *slog.Logger) {
			l.Error("x", slog.Any("err", fmt.Errorf("outer: %w", errors.New("password="+secret))))
		},
		"message text":      func(l *slog.Logger) { l.Info("set password to " + secret) },
		"key=value in msg":  func(l *slog.Logger) { l.Info("password: " + secret) },
		"slog.Group nested": func(l *slog.Logger) { l.Info("x", slog.Group("db", slog.String("pass", secret))) },
		"deep group":        func(l *slog.Logger) { l.Info("x", slog.Group("a", slog.Group("b", slog.String("Pass", secret)))) },
		"nested map": func(l *slog.Logger) {
			l.Info("x", slog.Any("m", map[string]any{"cfg": map[string]string{"Pass": secret}}))
		},
		"With attr":          func(l *slog.Logger) { l.With(slog.String("pass", secret)).Info("x") },
		"WithGroup":          func(l *slog.Logger) { l.WithGroup("secrets").Info("x", slog.String("a", secret)) },
		"map non-string key": func(l *slog.Logger) { l.Info("x", slog.Any("m", map[int]string{1: "token=" + secret})) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, buf := newTest(t, Options{})
			fn(l)
			if strings.Contains(buf.String(), secret) || strings.Contains(buf.String(), "aHVudGVy") {
				t.Errorf("leaked: %s", buf)
			}
		})
	}
}

func TestBasicAuthProseNotRedacted(t *testing.T) {
	t.Parallel()
	if got := RedactString("basic configuration is fine"); got != "basic configuration is fine" {
		t.Errorf("prose changed: %q", got)
	}
}

func TestRedactStringIsIdempotent(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"access_token=[REDACTED]&code=[REDACTED]", "password=hunter2", `{"password":"x"}`, "Bearer abc",
		"Basic dXNlcjpIdW50ZXIy", "set password to hunter2", "host=db dbpassword=x otp=123456",
	} {
		once := RedactString(in)
		if twice := RedactString(once); twice != once {
			t.Errorf("not idempotent: %q -> %q -> %q", in, once, twice)
		}
	}
}

type (
	namedInt    int32
	namedUint   uint16
	namedFloat  float32
	namedBool   bool
	namedString string
)

func TestRedactValueKinds(t *testing.T) {
	t.Parallel()
	var nilPtr *int
	num := 7
	big := make([]int, maxItems+50)
	bigMap := map[int]int{}
	for i := range maxItems + 50 {
		bigMap[i] = i
	}
	l, buf := newTest(t, Options{})
	l.Info("m",
		slog.Any("int", namedInt(-3)), slog.Any("uint", namedUint(9)), slog.Any("float", namedFloat(1.5)),
		slog.Any("bool", namedBool(true)), slog.Any("str", namedString("password=planted-kind")),
		slog.Any("nilptr", nilPtr), slog.Any("ptr", &num), slog.Any("array", [2]string{"a", "token=planted-arr"}),
		slog.Any("ints", []int{1, 2}), slog.Any("bytearray", [3]byte{1, 2, 3}),
		slog.Any("chan", make(chan int)), slog.Any("times", []any{1500 * time.Millisecond, time.Unix(0, 0)}), slog.Any("sv", slog.StringValue("x")),
		slog.Any("big", big), slog.Any("bigmap", bigMap),
		slog.Any("val", slog.GroupValue(slog.String("pass", "planted-val"), slog.Int("n", 1))),
		slog.Any("lv", valuer{}),
		slog.Bool("password", true), // sensitive key with a non-string kind
	)
	out := buf.String()
	if strings.Contains(out, "planted-") {
		t.Fatal("leak in output")
	}
	for _, want := range []string{"[unlogged chan int]", "1.5s", "1970-01-01T00:00:00Z", "[3 bytes]"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	m := decodeLine(t, buf)
	if arr, ok := m["big"].([]any); !ok || len(arr) != maxItems {
		t.Errorf("large slice not bounded: %d", len(arr))
	}
	if mp, ok := m["bigmap"].(map[string]any); !ok || len(mp) != maxItems {
		t.Errorf("large map not bounded: %d", len(mp))
	}
}

func TestHandlerWithEmptyGroupAndOmittedKeys(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewHandler(Options{Writer: &buf})
	if h.WithGroup("") != h {
		t.Error("empty group name must return the same handler")
	}
	if got := redactKeyed("Body", "x", 0); got != Omitted {
		t.Errorf("body not omitted: %v", got)
	}
}

func TestRedactQueryBadEscape(t *testing.T) {
	t.Parallel()
	if got := RedactQuery("a=%zz%20Bearer%20abc123"); strings.Contains(got, "abc123") {
		t.Errorf("leak: %q", got)
	}
	if got := RedactQuery("x=%zzBearer abc123"); strings.Contains(got, "abc123") {
		t.Errorf("leak with bad escape: %q", got)
	}
}

type credKey struct{ User, Pass string }

type stringerKey struct{ secret string }

func (k stringerKey) String() string { return "k=" + k.secret }

var (
	jwtKey = strings.Join([]string{"ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxIn0", "planted-sig-N8"}, ".")
	pemKey = "-----BEGIN " + "PRIVATE KEY-----\nplanted-pem-N8\n-----END " + "PRIVATE KEY-----"
)

// TestRound2RedactionN8 holds the round-2 review findings: map keys that are
// themselves secrets, short key names, and message phrasings.
func TestRound2RedactionN8(t *testing.T) {
	t.Parallel()
	const secret = "Hunter2zz"
	cases := map[string]func(l *slog.Logger){
		"jwt map key":      func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]time.Time{jwtKey: {}})) },
		"bearer map key":   func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]bool{"Bearer planted-N8": true})) },
		"pem map key":      func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]int{pemKey: 1})) },
		"kv map key":       func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]int{"password=planted-N8": 1})) },
		"struct map key":   func(l *slog.Logger) { l.Info("x", slog.Any("m", map[credKey]bool{{"svc", "planted-N8"}: true})) },
		"stringer map key": func(l *slog.Logger) { l.Info("x", slog.Any("m", map[stringerKey]bool{{"planted-N8"}: true})) },
		"pointer map key":  func(l *slog.Logger) { l.Info("x", slog.Any("m", map[*credKey]bool{{"svc", "planted-N8"}: true})) },
		"interface map key": func(l *slog.Logger) {
			l.Info("x", slog.Any("m", map[any]bool{credKey{"a", "planted-N8"}: true, jwtKey: true}))
		},
		"group key":          func(l *slog.Logger) { l.Info("x", slog.Group(jwtKey, slog.Int("n", 1))) },
		"pw attr":            func(l *slog.Logger) { l.Info("x", slog.String("pw", secret)) },
		"creds attr":         func(l *slog.Logger) { l.Info("x", slog.String("creds", secret)) },
		"cred attr":          func(l *slog.Logger) { l.Info("x", slog.String("cred", secret)) },
		"pin attr":           func(l *slog.Logger) { l.Info("x", slog.String("pin", secret)) },
		"auth attr":          func(l *slog.Logger) { l.Info("x", slog.String("auth", secret)) },
		"x-auth attr":        func(l *slog.Logger) { l.Info("x", slog.String("x-auth", secret)) },
		"dbAuth camel attr":  func(l *slog.Logger) { l.Info("x", slog.String("dbAuth", secret)) },
		"db_pw attr":         func(l *slog.Logger) { l.Info("x", slog.String("db_pw", secret)) },
		"nested pw":          func(l *slog.Logger) { l.Info("x", slog.Any("m", map[string]any{"a": map[string]string{"pw": secret}})) },
		"group creds":        func(l *slog.Logger) { l.Info("x", slog.Group("g", slog.String("creds", secret))) },
		"group auth":         func(l *slog.Logger) { l.Info("x", slog.Group("g", slog.Group("h", slog.String("Auth", secret)))) },
		"msg quoted":         func(l *slog.Logger) { l.Info(`password "` + secret + `"`) },
		"msg single quoted":  func(l *slog.Logger) { l.Info("password '" + secret + "'") },
		"msg pw":             func(l *slog.Logger) { l.Info("pw " + secret) },
		"msg for":            func(l *slog.Logger) { l.Info("password for svc-ldap: " + secret) },
		"msg colon":          func(l *slog.Logger) { l.Info("password: " + secret) },
		"msg percent":        func(l *slog.Logger) { l.Info("password%3D" + secret) },
		"msg percent lower":  func(l *slog.Logger) { l.Info("pass%3d" + secret) },
		"attr percent":       func(l *slog.Logger) { l.Info("x", slog.String("q", "user=a&password%3D"+secret)) },
		"msg double encoded": func(l *slog.Logger) { l.Info("password%253D" + secret) },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, buf := newTest(t, Options{})
			fn(l)
			out := buf.String()
			if strings.Contains(out, secret) || strings.Contains(out, "planted-") {
				t.Errorf("leaked: %s", out)
			}
		})
	}
}

func TestWholeWordKeysDoNotOverRedact(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"author", "authority", "authors", "pinned", "pinging", "credit", "credits", "spinner", "method", "path"} {
		if IsSensitiveKey(k) {
			t.Errorf("%q must not be treated as sensitive", k)
		}
	}
	for _, k := range []string{"auth", "Auth", "x-auth", "db.auth", "dbAuth", "AUTH_TOKEN", "pw", "db_pw", "dbPW", "pin", "user-pin", "cred", "creds", "my_creds"} {
		if !IsSensitiveKey(k) {
			t.Errorf("%q must be sensitive", k)
		}
	}
	l, buf := newTest(t, Options{})
	l.Info("x", slog.String("author", "alice"), slog.String("authority", "ca-1"))
	if !strings.Contains(buf.String(), "alice") || !strings.Contains(buf.String(), "ca-1") {
		t.Errorf("author fields were redacted: %s", buf)
	}
}

func TestMapKeysRenderBasicKinds(t *testing.T) {
	t.Parallel()
	l, buf := newTest(t, Options{})
	l.Info("x", slog.Any("i", map[int]string{1: "a"}), slog.Any("u", map[uint8]string{2: "b"}),
		slog.Any("b", map[bool]string{true: "c"}), slog.Any("s", map[namedString]string{"k": "d"}))
	for _, want := range []string{`"1":"a"`, `"2":"b"`, `"true":"c"`, `"k":"d"`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %s in %s", want, buf)
		}
	}
}

func TestPhraseProseUntouched(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"password reset requested", "password policy updated", "the pin was removed", "authority unreachable"} {
		if got := RedactString(in); got != in {
			t.Errorf("prose changed: %q -> %q", in, got)
		}
	}
}

// TestRound3PercentDecodingNeverWeakensRedaction holds R3-1: decoding used to
// replace the redacted original and moved a secret's delimiter, leaving most of
// it in clear. Every row must be absent from the output of the production
// logger, as a message, an attribute value and an error.
func TestRound3PercentDecodingNeverWeakensRedaction(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in    string
		leaks []string
	}{
		{"client_secret=" + "Ab3+xYz/QwErTy+uIoP==", []string{"Ab3", "xYz", "QwErTy", "uIoP"}},
		{"api_key=" + "k9+Zz8+Yy7+Xx6", []string{"Zz8", "Yy7", "Xx6"}},
		{"password=Tr0ub4dor+3", []string{"Tr0ub4dor"}},
		{"ldaps://svc-ldap:Winter%402026!xyz@dc01:636", []string{"Winter", "2026!xyz"}},
		{"postgres://app:p%40ssw0rd-Secret@db01/app", []string{"ssw0rd", "Secret"}},
		{"pwd=Hunter2%20Secret%20Two", []string{"Hunter2", "Secret", "Two"}},
		{"token=abc%2Bdef", []string{"abc", "def"}},
		{"user=a&password%3Dp%40ss+word%20Zed", []string{"ss+word", "Zed"}},
		{"ldap://u:p@ss@word@host/x", []string{"ss", "word"}},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		l := New(Options{Writer: &buf})
		l.Info("using "+tc.in+" failed", slog.String("v", tc.in), slog.Any("e", errors.New(tc.in)))
		for _, leak := range tc.leaks {
			if strings.Contains(buf.String(), leak) {
				t.Errorf("%q leaked %q: %s", tc.in, leak, buf.String())
			}
		}
		if got := RedactString(tc.in); strings.Contains(got, "%") && !strings.Contains(got, Redacted) {
			t.Errorf("RedactString(%q) = %q", tc.in, got)
		}
	}
}

// Decoding must only add redaction: text that needs none is returned exactly as
// written, with '+' and %XX left alone.
func TestRound3DecodeDoesNotRewriteOrdinaryText(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"a+b=c%20d", "path /x%2Fy 100%", "q=hello+world", "C++ and 50%25 done"} {
		if got := RedactString(in); got != in {
			t.Errorf("RedactString(%q) = %q, want unchanged", in, got)
		}
	}
	if got := RedactQuery("q=hello+world&n=a%20b"); got != "q=hello+world&n=a%20b" {
		t.Errorf("RedactQuery rewrote ordinary values: %q", got)
	}
	// The decoded form is never returned: a delimiter hidden by encoding gives
	// a whole-value redaction, not a decoded string.
	if got := RedactString("x password%3Dhunter2 y"); got != Redacted {
		t.Errorf("hidden delimiter: %q", got)
	}
	if got := RedactQuery("a=password%3Dhunter2"); strings.Contains(got, "hunter2") || strings.Contains(got, "password=") {
		t.Errorf("RedactQuery returned decoded text: %q", got)
	}
}

// TestRound3RedactionCostIsBounded: a value over 64 KiB is not scanned or cut
// (a cut could split a secret); it is replaced by an oversize marker.
func TestRound3RedactionCostIsBounded(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("x-forwarded-for: 10.0.0.1 password=planted ", 5000) // ~220 KB
	out := RedactString(big)
	if want := "[REDACTED:oversize " + strconv.Itoa(len(big)) + " bytes sha256="; !strings.HasPrefix(out, want) || len(out) > 100 {
		t.Fatalf("oversize value = %q", out)
	}
	if RedactString(big) != out {
		t.Error("marker is not deterministic")
	}
	if RedactString(big+"x") == out {
		t.Error("marker does not distinguish values")
	}
	if got := RedactString(strings.Repeat("a", maxRedactBytes)); strings.Contains(got, "oversize") {
		t.Error("a value of exactly the limit was replaced")
	}
	if got := RedactString(strings.Repeat("a", maxRedactBytes+1)); !strings.Contains(got, "oversize") {
		t.Error("a value over the limit was scanned")
	}
}

// TestRound4OversizeFailsClosed holds R4-4: past the cap, nothing of the value
// may be logged, whatever its shape: JSON with sensitive keys, a quoted secret
// or URL credential across the old cut point, or a secret anywhere.
func TestRound4OversizeFailsClosed(t *testing.T) {
	t.Parallel()
	secret := "S3cr" + "etVal" + "ue9"
	pad := strings.Repeat("a", 70000)
	cases := map[string]string{
		"json":       `{"masterkey":"` + secret + `","filler":"` + pad + `"}`,
		"json last":  `{"filler":"` + pad + `","otp_code":"` + secret + `"}`,
		"quoted":     strings.Repeat("x", maxRedactBytes-30) + `,"password":"` + secret + strings.Repeat("Q", 100) + `","n":1`,
		"url":        strings.Repeat("y", maxRedactBytes-40) + ",ldaps://svc-ldap:" + secret + strings.Repeat("Z", 60) + "@dc01:636",
		"before cut": "password=" + secret + " " + pad,
		"after cut":  pad + " password=" + secret,
	}
	for name, in := range cases {
		var buf bytes.Buffer
		l := New(Options{Writer: &buf})
		l.Info("resp", slog.String("v", in), slog.Any("e", errors.New(in)), slog.Any("m", map[string]string{in: "k"}))
		if strings.Contains(buf.String(), secret) || strings.Contains(buf.String(), "aaaaaaaa") || buf.Len() > 2000 {
			t.Errorf("%s: oversize value reached the log (%d bytes)", name, buf.Len())
		}
		if !strings.Contains(buf.String(), "REDACTED:oversize") {
			t.Errorf("%s: no marker: %s", name, buf.String())
		}
	}
}

// R4-6: JSON re-encoding must not expand <, > and & sixfold, and a value that
// still grows past the cap (invalid UTF-8 re-encodes from 1 byte to 3) is
// replaced instead of emitted.
func TestRound4JSONReencodingBounded(t *testing.T) {
	t.Parallel()
	lt := `["` + strings.Repeat("<>&", 10000) + `"]`
	if got := RedactString(lt); got != lt {
		t.Errorf("html characters were escaped or the value rewritten: %d bytes from %d", len(got), len(lt))
	}
	bad := `["` + strings.Repeat("\xff", 25000) + `"]` // 25 KB in, 75 KB of U+FFFD out
	if out := RedactString(bad); len(out) > maxRedactBytes || !strings.Contains(out, "oversize") {
		t.Errorf("re-encoded value of %d bytes escaped the cap: %.60s", len(out), out)
	}
}

// R4-6: RedactQuery examines a fixed budget of the raw query.
func TestRound4QueryBounded(t *testing.T) {
	t.Parallel()
	big := strings.Repeat("v="+strings.Repeat("password%25253D", 4000)+"&", 20) // 1.2 MB
	start := time.Now()
	out := RedactQuery(big)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("1.2 MB query took %v", d)
	}
	if len(out) > maxQueryBytes+100 || !strings.Contains(out, "[TRUNCATED "+strconv.Itoa(len(big))+" bytes]") {
		t.Errorf("output %d bytes: %.120s", len(out), out)
	}
	// The half parameter at the cut is dropped, not logged.
	secret := "Winter2026Secret"
	q := "a=1&" + strings.Repeat("b=2&", maxQueryInput/4) + "note=" + secret
	if out := RedactQuery(q); strings.Contains(out, "Winter") {
		t.Errorf("query tail leaked: %.200s", out)
	}
	if out := RedactQuery(strings.Repeat("z", maxQueryInput+10)); !strings.HasPrefix(out, "...[TRUNCATED") {
		t.Errorf("single huge parameter: %.80s", out)
	}
}

// R4-7: an empty user name is the normal form of a Redis URL.
func TestRound4EmptyUserURLCredential(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"redis://:Hunter2Secret@cache01:6379/0", "rediss://:Hunter2Secret@cache01", "amqp://:Hunter2Secret@mq01/", "redis://:p%40ss%3Aword@cache01"} {
		var buf bytes.Buffer
		l := New(Options{Writer: &buf})
		l.Info("dial "+u+" failed", slog.String("url", u), slog.Any("e", errors.New(u)))
		for _, leak := range []string{"Hunter2", "ss%3Aword", "p%40"} {
			if strings.Contains(buf.String(), leak) {
				t.Errorf("%q leaked %q: %s", u, leak, buf.String())
			}
		}
	}
	if got := RedactString("see http://host:8080/path and a://b"); got != "see http://host:8080/path and a://b" {
		t.Errorf("ordinary URLs rewritten: %q", got)
	}
}

// Redaction time must not grow with input size beyond the cap: a 1 MiB header
// (the largest max_header_bytes) costs about the same as a 64 KiB one.
func TestRound3RedactionCostDoesNotGrowPastCap(t *testing.T) {
	unit := "Cookie: a=b; Authorization: Bearer abc.def password=x%20y +/= "
	small := strings.Repeat(unit, (64<<10)/len(unit))
	large := strings.Repeat(unit, (1<<20)/len(unit))
	timeIt := func(s string) time.Duration {
		best := time.Hour
		for range 2 {
			start := time.Now()
			_ = RedactString(s)
			best = min(best, time.Since(start))
		}
		return best
	}
	ts, tl := timeIt(small), timeIt(large)
	if tl > 8*ts+50*time.Millisecond {
		t.Errorf("1 MiB took %v vs %v for 64 KiB: cost is not capped", tl, ts)
	}
}

func BenchmarkRedactString(b *testing.B) {
	unit := "Cookie: a=b; Authorization: Bearer abc.def password=x%20y +/= "
	for _, size := range []int{4 << 10, 64 << 10, 1 << 20} {
		in := strings.Repeat(unit, size/len(unit))
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			b.SetBytes(int64(len(in)))
			for range b.N {
				_ = RedactString(in)
			}
		})
	}
}

// TestRound5MembersRedactedWithoutValidJSON holds R5-5: key rules applied only
// to a value that was exactly one valid JSON document. The members must be
// redacted wherever they sit in the text.
func TestRound5MembersRedactedWithoutValidJSON(t *testing.T) {
	t.Parallel()
	const a, b, c, d = "S3cretValueA", "4321x", "S3cretValueB", "908172x"
	doc := `{"masterkey":"` + a + `","pin":"` + b + `","creds":"` + c + `","otp_code":"` + d + `"}`
	variants := map[string]string{
		"single":             doc,
		"two documents":      doc + "\n" + doc,
		"prefixed":           "upstream response: " + doc,
		"trailing comma":     strings.TrimSuffix(doc, "}") + `,}`,
		"truncated":          doc[:len(doc)-1],
		"truncated mid":      doc[:len(doc)-4],
		"wrapped error":      fmt.Sprintf("upstream: %s (status 502)", doc),
		"spaces":             strings.NewReplacer(`":`, `" :  `, `,"`, " ,\n\t\"").Replace(doc),
		"stray quote first":  `he said "oops ` + doc,
		"escaped key":        `{"masterkey":"` + a + `","pin":"` + b + `","creds":"` + c + `","otp_code":"` + d + `"}`,
		"escaped quote":      `{"masterkey":"a\"` + a + `","pin":"` + b + `","creds":"` + c + `","otp_code":"` + d + `"}`,
		"percent encoded":    url.QueryEscape(doc),
		"bare values":        `{"masterkey":` + a + `,"pin":` + b + `,"creds": ` + c + ` ,"otp_code":` + d + `}`,
		"array and object":   `{"masterkey":["` + a + `"],"pin":{"x":"` + b + `"},"creds":[{"y":"` + c + `"}],"otp_code":"` + d + `"`,
		"unterminated value": `{"x":1,"masterkey":"` + a + `","pin":"` + b + `","creds":"` + c + `","otp_code":"` + d,
	}
	for name, v := range variants {
		var buf bytes.Buffer
		l := New(Options{Writer: &buf})
		l.Info("m "+v, slog.String("v", v), slog.Any("e", errors.New(v)))
		out := buf.String()
		for _, secret := range []string{a, b, c, d} {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q: %s", name, secret, out)
			}
		}
		if got := RedactString(v); strings.Contains(got, a) || strings.Contains(got, d) {
			t.Errorf("%s: RedactString leaked: %s", name, got)
		}
	}
}

// Members that are not sensitive, and the text around redacted values, stay.
func TestRound5MembersLeaveOtherTextAlone(t *testing.T) {
	t.Parallel()
	in := `status 502 from {"user":"alice","author":"bob","n":7,"masterkey":"xx","ok":true} end`
	got := RedactString(in)
	for _, keep := range []string{`status 502 from {`, `"user":"alice"`, `"author":"bob"`, `"n":7`, `"ok":true} end`} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q: %s", keep, got)
		}
	}
	if strings.Contains(got, `"xx"`) || !strings.Contains(got, `"masterkey":"[REDACTED]"`) {
		t.Errorf("masterkey not redacted: %s", got)
	}
	// A quoted word followed by a colon in prose is only redacted when the word
	// is a sensitive key.
	if got := RedactString(`say "hello": world and "pin": 4`); strings.Contains(got, "4") || !strings.Contains(got, `"hello": world`) {
		t.Errorf("prose: %s", got)
	}
	// Idempotent.
	if again := RedactString(got); again != got {
		t.Errorf("not idempotent:\n%s\n%s", got, again)
	}
}

// The member scan is linear: worst-case shapes at the cap stay fast.
func TestRound5MembersScanIsLinear(t *testing.T) {
	shapes := map[string]string{
		"many quotes":      strings.Repeat(`"a`, maxRedactBytes/2),
		"quote colon":      strings.Repeat(`"a":`, maxRedactBytes/4),
		"unclosed sens":    strings.Repeat(`"pin":`, maxRedactBytes/6),
		"nested brackets":  `{"pin":` + strings.Repeat("[", maxRedactBytes-10),
		"escaped runs":     strings.Repeat(`"\\`, maxRedactBytes/3),
		"long name":        `"` + strings.Repeat("k", maxRedactBytes-10) + `":1`,
		"sensitive repeat": strings.Repeat(`"masterkey":"x",`, maxRedactBytes/16),
	}
	for name, in := range shapes {
		start := time.Now()
		_ = redactMembers(in)
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("%s: redactMembers took %v on %d bytes", name, d, len(in))
		}
	}
}

// The kv rule's cheap pre-filter must not skip names that (?i) matches through
// Unicode case folding (Kelvin sign for k, long s for s).
func TestRound5KVPrefilterKeepsFolding(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"paſſword=Hunter2zz", "toKen=Hunter2zz", "PASSWORD=Hunter2zz", "api_Key: Hunter2zz"} {
		if got := RedactString(in); strings.Contains(got, "Hunter2zz") {
			t.Errorf("%q leaked: %q", in, got)
		}
	}
	if mayNameSecret("plain text with no names") {
		t.Error("hint matched plain text")
	}
}
