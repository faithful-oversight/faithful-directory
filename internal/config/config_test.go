// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// writeFile writes content with the given mode and returns the path.
func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // defeat umask
		t.Fatal(err)
	}
	return p
}

func skipOnWindows(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows; ACLs are not inspected")
	}
}

// validTLSEnv creates cert and key files and returns env overrides naming them.
func validTLSEnv(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	cert := writeFile(t, dir, "cert.pem", "x", 0o644)
	key := writeFile(t, dir, "key.pem", "x", 0o600)
	return []string{"FD_TLS_CERT_FILE=" + cert, "FD_TLS_KEY_FILE=" + key}
}

func decode(t *testing.T, doc string, env ...string) (*Config, error) {
	t.Helper()
	return Decode(strings.NewReader(doc), env)
}

func TestDefaultsAreSecure(t *testing.T) {
	t.Parallel()
	d := Defaults()
	if d.Server.Listen != "127.0.0.1:8443" {
		t.Errorf("listen = %q", d.Server.Listen)
	}
	if d.Server.DevMode {
		t.Error("dev mode must default off")
	}
	if d.TLS.MinVersion != "1.2" {
		t.Errorf("min version = %q", d.TLS.MinVersion)
	}
	if !d.RateLimit.Enabled {
		t.Error("rate limit must default on")
	}
	if d.TLSEnabled() {
		t.Error("no cert by default")
	}
}

func TestDecodeMinimalTLSConfig(t *testing.T) {
	t.Parallel()
	cfg, err := decode(t, "{}", validTLSEnv(t)...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NodeID == "" || !nodeIDRe.MatchString(cfg.NodeID) {
		t.Errorf("node id %q", cfg.NodeID)
	}
	if len(cfg.Meta.Digest) != 64 {
		t.Errorf("digest = %q", cfg.Meta.Digest)
	}
	if !cfg.TLSEnabled() {
		t.Error("TLS should be enabled")
	}
}

func TestDigestChangesWithOverrides(t *testing.T) {
	t.Parallel()
	env := validTLSEnv(t)
	a, err := decode(t, "{}", env...)
	if err != nil {
		t.Fatal(err)
	}
	b, err := decode(t, "{}", append(env, "FD_LOGGING_LEVEL=debug")...)
	if err != nil {
		t.Fatal(err)
	}
	if a.Meta.Digest == b.Meta.Digest {
		t.Error("digest must reflect environment overrides")
	}
}

func TestDevModeWarnsLoudly(t *testing.T) {
	t.Parallel()
	cfg, err := decode(t, `{"server":{"dev_mode":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Meta.Warnings) == 0 || !strings.Contains(cfg.Meta.Warnings[0], "INSECURE DEVELOPMENT MODE") {
		t.Errorf("warnings = %v", cfg.Meta.Warnings)
	}
}

func TestWarningsVariants(t *testing.T) {
	t.Parallel()
	c := Defaults()
	c.Server.DevMode = true
	c.TLS.CertFile, c.TLS.KeyFile = "a", "b"
	c.RateLimit.Enabled = false
	c.Logging.Level = "DEBUG"
	w := strings.Join(c.Warnings(), "|")
	for _, want := range []string{"no effect while TLS", "rate limiting is disabled", "debug logging"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing %q in %q", want, w)
		}
	}
}

func TestAuditAllowNonDurable(t *testing.T) {
	t.Parallel()
	def, err := decode(t, `{"server":{"dev_mode":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if def.Audit.AllowNonDurable || strings.Contains(strings.Join(def.Meta.Warnings, "|"), "AUDIT IS NOT DURABLE") {
		t.Errorf("default must be durable-only: %+v %v", def.Audit, def.Meta.Warnings)
	}
	file, err := decode(t, `{"server":{"dev_mode":true},"audit":{"allow_non_durable":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Decode(strings.NewReader(`{"server":{"dev_mode":true}}`), []string{"FD_AUDIT_ALLOW_NON_DURABLE=true"})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*Config{"file": file, "env": env} {
		if !c.Audit.AllowNonDurable || !strings.Contains(strings.Join(c.Meta.Warnings, "|"), "AUDIT IS NOT DURABLE") {
			t.Errorf("%s: %+v %v", name, c.Audit, c.Meta.Warnings)
		}
		if c.Meta.Digest == def.Meta.Digest {
			t.Errorf("%s: digest must reflect the setting", name)
		}
	}
	if _, err := Decode(strings.NewReader(`{"server":{"dev_mode":true}}`), []string{"FD_AUDIT_ALLOW_NON_DURABLE=maybe"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad bool: %v", err)
	}
}

func TestValidationTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		doc  string
		env  []string
		want string // substring expected among problems
	}{
		{"no tls without dev mode", `{}`, nil, "TLS is required"},
		{"cert without key", `{"tls":{"cert_file":"/x"}}`, nil, "must be set together"},
		{"dev mode public listen", `{"server":{"dev_mode":true,"listen":"0.0.0.0:8080"}}`, nil, "loopback"},
		{"dev mode wildcard listen", `{"server":{"dev_mode":true,"listen":":8080"}}`, nil, "loopback"},
		{"bad listen", `{"server":{"dev_mode":true,"listen":"nonsense"}}`, nil, "host:port"},
		{"port zero", `{"server":{"dev_mode":true,"listen":"127.0.0.1:0"}}`, nil, "port"},
		{"port huge", `{"server":{"dev_mode":true,"listen":"127.0.0.1:99999"}}`, nil, "port"},
		{"port text", `{"server":{"dev_mode":true,"listen":"127.0.0.1:http"}}`, nil, "port"},
		{"bad host", `{"server":{"dev_mode":true,"listen":"ex ample:80"}}`, nil, "not an IP"},
		{"tls 1.1", `{"server":{"dev_mode":true},"tls":{"min_version":"1.1"}}`, nil, "min_version"},
		{"tls 1.0", `{"server":{"dev_mode":true},"tls":{"min_version":"1.0"}}`, nil, "min_version"},
		{"tls empty", `{"server":{"dev_mode":true},"tls":{"min_version":""}}`, nil, "min_version"},
		{"reload too fast", `{"server":{"dev_mode":true},"tls":{"reload_interval":"1ms"}}`, nil, "tls.reload_interval"},
		{"zero read timeout", `{"server":{"dev_mode":true,"read_timeout":"0s"}}`, nil, "server.read_timeout"},
		{"huge write timeout", `{"server":{"dev_mode":true,"write_timeout":"24h"}}`, nil, "server.write_timeout"},
		{"header gt read", `{"server":{"dev_mode":true,"read_header_timeout":"50s"}}`, nil, "must not exceed server.read_timeout"},
		{"request gt write", `{"server":{"dev_mode":true,"request_timeout":"5m","write_timeout":"1m"}}`, nil, "must not exceed server.write_timeout"},
		{"tiny header bytes", `{"server":{"dev_mode":true,"max_header_bytes":10}}`, nil, "max_header_bytes"},
		{"huge header bytes", `{"server":{"dev_mode":true,"max_header_bytes":99999999}}`, nil, "max_header_bytes"},
		{"zero body", `{"server":{"dev_mode":true,"max_body_bytes":0}}`, nil, "max_body_bytes"},
		{"huge body", `{"server":{"dev_mode":true,"max_body_bytes":9999999999}}`, nil, "max_body_bytes"},
		{"bad level", `{"server":{"dev_mode":true},"logging":{"level":"trace"}}`, nil, "logging.level"},
		{"bad node id", `{"server":{"dev_mode":true},"node_id":"bad id!"}`, nil, "node_id"},
		{"rate zero", `{"server":{"dev_mode":true},"rate_limit":{"requests_per_second":0}}`, nil, "requests_per_second"},
		{"rate burst", `{"server":{"dev_mode":true},"rate_limit":{"burst":0}}`, nil, "burst"},
		{"rate clients", `{"server":{"dev_mode":true},"rate_limit":{"max_clients":1}}`, nil, "max_clients"},
		{"rate ttl", `{"server":{"dev_mode":true},"rate_limit":{"idle_ttl":"0s"}}`, nil, "idle_ttl"},
		{"missing cert", `{"tls":{"cert_file":"/nonexistent/c","key_file":"/nonexistent/k"}}`, nil, "tls.cert_file"},
		{"missing key", `{"tls":{"cert_file":"/nonexistent/c","key_file":"/nonexistent/k"}}`, nil, "tls.key_file"},
		{"missing secret file", `{"server":{"dev_mode":true},"secrets":{"session_key_file":"/nonexistent/s"}}`, nil, "secrets.session_key_file"},
		{"env bad bool", `{}`, []string{"FD_SERVER_DEV_MODE=maybe"}, "FD_SERVER_DEV_MODE"},
		{"env bad int", `{"server":{"dev_mode":true}}`, []string{"FD_SERVER_MAX_HEADER_BYTES=abc"}, "FD_SERVER_MAX_HEADER_BYTES"},
		{"env bad int64", `{"server":{"dev_mode":true}}`, []string{"FD_SERVER_MAX_BODY_BYTES=abc"}, "FD_SERVER_MAX_BODY_BYTES"},
		{"env bad float", `{"server":{"dev_mode":true}}`, []string{"FD_RATE_LIMIT_REQUESTS_PER_SECOND=fast"}, "FD_RATE_LIMIT_REQUESTS_PER_SECOND"},
		{"env bad duration", `{"server":{"dev_mode":true}}`, []string{"FD_SERVER_READ_TIMEOUT=soon"}, "FD_SERVER_READ_TIMEOUT"},
		{"env inline secret", `{"server":{"dev_mode":true}}`, []string{"FD_DB_PASSWORD=hunter2"}, "inline secrets"},
		{"env inline token", `{"server":{"dev_mode":true}}`, []string{"FD_API_TOKEN=abc"}, "inline secrets"},
		{"json inline password", `{"server":{"dev_mode":true},"database":{"password":"hunter2"}}`, nil, "database.password: inline secrets"},
		{"json inline token in array", `{"server":{"dev_mode":true},"x":[{"api_token":"a"}]}`, nil, "inline secrets"},
		{"json inline client secret", `{"server":{"dev_mode":true},"client-secret":"a"}`, nil, "inline secrets"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decode(t, tc.doc, tc.env...)
			if err == nil {
				t.Fatalf("expected error, got config %+v", cfg)
			}
			if cfg != nil {
				t.Error("config must be nil on error")
			}
			// Inline-secret docs also contain unknown fields; they must be
			// classified invalid (not malformed) so the secret is never echoed.
			if strings.Contains(tc.want, "inline") && !errors.Is(err, ErrInvalid) {
				t.Errorf("want ErrInvalid, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q lacks %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Error("error leaked secret value")
			}
		})
	}
}

func TestAllProblemsReportedTogether(t *testing.T) {
	t.Parallel()
	_, err := decode(t, `{"server":{"listen":"bad","max_body_bytes":0},"tls":{"min_version":"1.0"},"logging":{"level":"x"}}`)
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("want ValidationError, got %v", err)
	}
	if len(ve.Problems) < 5 {
		t.Errorf("expected several problems, got %v", ve.Problems)
	}
	if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrMalformed) {
		t.Error("classification wrong")
	}
}

func TestMalformedInputs(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"empty":            "",
		"not json":         "nope",
		"array":            "[]",
		"unknown field":    `{"bogus":1}`,
		"unknown nested":   `{"server":{"bogus":1}}`,
		"duplicate key":    `{"node_id":"a","node_id":"b"}`,
		"duplicate nested": `{"server":{"listen":"a","listen":"b"}}`,
		"trailing data":    `{} {}`,
		"trailing junk":    `{} x`,
		"numeric duration": `{"server":{"dev_mode":true,"read_timeout":30}}`,
		"bad duration":     `{"server":{"dev_mode":true,"read_timeout":"soon"}}`,
		"wrong type":       `{"server":{"dev_mode":"yes"}}`,
		"truncated":        `{"server":{`,
		"too deep":         "{" + strings.Repeat(`"a":{`, 40) + strings.Repeat("}", 40) + "}",
		"deep array":       `{"a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "}",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := decode(t, doc)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("want ErrMalformed, got %v", err)
			}
		})
	}
}

func TestTooLargeInput(t *testing.T) {
	t.Parallel()
	big := `{"node_id":"` + strings.Repeat("a", maxConfigBytes) + `"}`
	if _, err := decode(t, big); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestReadError(t *testing.T) {
	t.Parallel()
	if _, err := Decode(errReader{}, nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}

func TestEnvOverridesAndWarnings(t *testing.T) {
	t.Parallel()
	env := append(validTLSEnv(t),
		"FD_NODE_ID=node-7",
		"FD_SERVER_LISTEN=127.0.0.1:9443",
		"FD_SERVER_READ_HEADER_TIMEOUT=5s",
		"FD_SERVER_READ_TIMEOUT=20s",
		"FD_SERVER_WRITE_TIMEOUT=40s",
		"FD_SERVER_IDLE_TIMEOUT=60s",
		"FD_SERVER_REQUEST_TIMEOUT=15s",
		"FD_SERVER_READINESS_TIMEOUT=1s",
		"FD_SERVER_SHUTDOWN_TIMEOUT=10s",
		"FD_SERVER_MAX_HEADER_BYTES=8192",
		"FD_SERVER_MAX_BODY_BYTES=2048",
		"FD_TLS_MIN_VERSION=1.3",
		"FD_TLS_RELOAD_INTERVAL=5s",
		"FD_RATE_LIMIT_ENABLED=true",
		"FD_RATE_LIMIT_REQUESTS_PER_SECOND=2.5",
		"FD_RATE_LIMIT_BURST=7",
		"FD_RATE_LIMIT_MAX_CLIENTS=500",
		"FD_RATE_LIMIT_IDLE_TTL=1m",
		"FD_LOGGING_LEVEL=warn",
		"FD_SERVER_DEV_MODE=false",
		"FD_CONFIG=/ignored",
		"FD_MYSTERY=1",
		"PATH=/bin",
		"malformed-no-equals",
	)
	cfg, err := decode(t, `{"node_id":"from-file"}`, env...)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Server
	switch {
	case cfg.NodeID != "node-7", s.Listen != "127.0.0.1:9443", s.ReadHeaderTimeout.D() != 5*time.Second,
		s.ReadTimeout.D() != 20*time.Second, s.WriteTimeout.D() != 40*time.Second,
		s.IdleTimeout.D() != time.Minute, s.RequestTimeout.D() != 15*time.Second,
		s.ReadinessTimeout.D() != time.Second, s.ShutdownTimeout.D() != 10*time.Second,
		s.MaxHeaderBytes != 8192, s.MaxBodyBytes != 2048, cfg.TLS.MinVersion != "1.3",
		cfg.TLS.ReloadInterval.D() != 5*time.Second, cfg.RateLimit.RequestsPerSecond != 2.5,
		cfg.RateLimit.Burst != 7, cfg.RateLimit.MaxClients != 500, cfg.RateLimit.IdleTTL.D() != time.Minute,
		cfg.Logging.Level != "warn":
		t.Errorf("override mismatch: %+v", cfg)
	}
	joined := strings.Join(cfg.Meta.Warnings, "|")
	if !strings.Contains(joined, "FD_MYSTERY") || strings.Contains(joined, "FD_CONFIG") {
		t.Errorf("warnings = %v", cfg.Meta.Warnings)
	}
}

func TestSecretEnvFileVariablesAllowed(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	sk := writeFile(t, dir, "sk", "s", 0o600)
	dbp := writeFile(t, dir, "dbp", "s", 0o400)
	env := []string{"FD_SECRETS_SESSION_KEY_FILE=" + sk, "FD_SECRETS_DATABASE_PASSWORD_FILE=" + dbp}
	cfg, err := decode(t, `{"server":{"dev_mode":true}}`, env...)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Secrets.SessionKeyFile != sk {
		t.Error("env override not applied")
	}
}

func TestSecretFilePermissions(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	cases := []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true}, {0o400, true}, {0o640, false}, {0o604, false}, {0o660, false}, {0o644, false}, {0o777, false},
	}
	for _, tc := range cases {
		p := writeFile(t, dir, "s"+tc.mode.String(), "secret\n", tc.mode)
		err := CheckSecretFilePerms(p)
		if (err == nil) != tc.ok {
			t.Errorf("mode %v: err = %v, want ok=%v", tc.mode, err, tc.ok)
		}
		cfgDoc := `{"server":{"dev_mode":true},"secrets":{"session_key_file":` + quote(p) + `}}`
		_, derr := decode(t, cfgDoc)
		if (derr == nil) != tc.ok {
			t.Errorf("mode %v: decode err = %v, want ok=%v", tc.mode, derr, tc.ok)
		}
	}
	if err := CheckSecretFilePerms(dir); err == nil {
		t.Error("directory must be rejected")
	}
}

func quote(s string) string { return strconv.Quote(s) }

func TestTLSKeyPermissionsRejected(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	cert := writeFile(t, dir, "c", "x", 0o644)
	key := writeFile(t, dir, "k", "x", 0o644)
	_, err := decode(t, "{}", "FD_TLS_CERT_FILE="+cert, "FD_TLS_KEY_FILE="+key)
	if err == nil || !strings.Contains(err.Error(), "tls.key_file") {
		t.Fatalf("got %v", err)
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decode(t, "{}", "FD_TLS_CERT_FILE="+cert, "FD_TLS_KEY_FILE="+key); err != nil {
		t.Fatal(err)
	}
	// A directory is not a certificate.
	if _, err := decode(t, "{}", "FD_TLS_CERT_FILE="+dir, "FD_TLS_KEY_FILE="+key); err == nil {
		t.Fatal("directory accepted as certificate")
	}
}

func TestReadSecretFile(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "hunter2\r\n\n", 0o600)
	b, err := ReadSecretFile(p)
	if err != nil || string(b) != "hunter2" {
		t.Fatalf("got %q, %v", b, err)
	}
	loose := writeFile(t, dir, "loose", "x", 0o644)
	if _, err := ReadSecretFile(loose); err == nil {
		t.Error("loose permissions accepted")
	}
	if _, err := ReadSecretFile(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
	big := writeFile(t, dir, "big", strings.Repeat("a", maxSecretBytes+1), 0o600)
	if _, err := ReadSecretFile(big); err == nil {
		t.Error("oversized secret accepted")
	}
	unreadable := writeFile(t, dir, "unreadable", "x", 0o000)
	if os.Geteuid() != 0 {
		if _, err := ReadSecretFile(unreadable); err == nil {
			t.Error("unreadable file accepted")
		}
	}
}

func TestLoadFile(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	path := writeFile(t, dir, "c.json", `{"server":{"dev_mode":true},"node_id":"n1"}`, 0o640)
	cfg, err := Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Meta.Source != path || cfg.NodeID != "n1" {
		t.Errorf("meta = %+v", cfg.Meta)
	}

	if _, err = Load(filepath.Join(dir, "missing.json"), nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("missing: %v", err)
	}
	if _, err = Load(dir, nil); !errors.Is(err, ErrMalformed) {
		t.Errorf("directory: %v", err)
	}
	writable := writeFile(t, dir, "w.json", "{}", 0o666)
	if _, err = Load(writable, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("world-writable: %v", err)
	}
	groupw := writeFile(t, dir, "g.json", "{}", 0o620)
	if _, err = Load(groupw, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("group-writable: %v", err)
	}
	bad := writeFile(t, dir, "bad.json", "{", 0o600)
	cfg, err = Load(bad, nil)
	if !errors.Is(err, ErrMalformed) || cfg != nil {
		t.Errorf("bad json: %v", err)
	}
	if os.Geteuid() != 0 {
		nr := writeFile(t, dir, "nr.json", "{}", 0o000)
		if _, err = Load(nr, nil); !errors.Is(err, ErrMalformed) {
			t.Errorf("unreadable: %v", err)
		}
	}
}

func TestRedacted(t *testing.T) {
	t.Parallel()
	c := Defaults()
	c.TLS.CertFile = "/etc/fd/cert.pem"
	c.TLS.KeyFile = "/etc/fd/key.pem"
	c.Secrets.SessionKeyFile = "/etc/fd/session.key"
	c.Secrets.DatabasePasswordFile = "/run/secrets/db"
	c.Meta.Warnings = []string{"w"}
	r := c.Redacted()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, leaked := range []string{"key.pem", "session.key", "/run/secrets/db"} {
		if strings.Contains(out, leaked) {
			t.Errorf("redacted view leaks %q: %s", leaked, out)
		}
	}
	if !strings.Contains(out, Redacted) || !strings.Contains(out, "cert.pem") {
		t.Errorf("unexpected redaction: %s", out)
	}
	if c.TLS.KeyFile != "/etc/fd/key.pem" {
		t.Error("Redacted must not modify the receiver")
	}
	r.Meta.Warnings[0] = "changed"
	if c.Meta.Warnings[0] != "w" {
		t.Error("warnings slice aliased")
	}
	d := Defaults()
	if got := d.Redacted().Secrets.SessionKeyFile; got != "" {
		t.Errorf("unset path should stay empty, got %q", got)
	}
}

func TestDurationJSON(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(Duration(90 * time.Second))
	if err != nil || string(b) != `"1m30s"` {
		t.Fatalf("got %s, %v", b, err)
	}
	var d Duration
	if err := json.Unmarshal([]byte(`"2m"`), &d); err != nil || d.D() != 2*time.Minute {
		t.Fatalf("got %v, %v", d, err)
	}
}

func TestSanitizeNodeID(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"host.example.com":       "host.example.com",
		"My Host!":               "My-Host",
		"":                       "node",
		"___":                    "node",
		strings.Repeat("a", 100): strings.Repeat("a", 64),
	}
	for in, want := range cases {
		if got := SanitizeNodeID(in); got != want {
			t.Errorf("SanitizeNodeID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSecretLike(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"password", "DB_PASSWORD", "client-secret", "apiKey", "api_key", "private.key", "Passphrase", "authToken", "unicodePwd"} {
		if !secretLike(k) {
			t.Errorf("%q should be secret-like", k)
		}
	}
	for _, k := range []string{"listen", "session_key_file", "node_id", "min_version"} {
		if secretLike(k) {
			t.Errorf("%q should not be secret-like", k)
		}
	}
}

func TestDecodeDoesNotMutateInputOrLeakOnTrailingNull(t *testing.T) {
	t.Parallel()
	// null values for secret-looking keys carry no secret and are tolerated
	// only if the decoder accepts the field; unknown fields still fail.
	_, err := decode(t, `{"server":{"dev_mode":true},"password":null}`)
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v", err)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"server":{"dev_mode":true}}`)
	if _, err := Decode(&buf, nil); err != nil {
		t.Fatal(err)
	}
}

// TestReviewCaseSmuggling covers review finding 14: encoding/json matches keys
// case-insensitively, so a second spelling could silently override the first.
func TestReviewCaseSmuggling(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"duplicate by case":     `{"server":{"listen":"127.0.0.1:8080","dev_mode":true,"Listen":"127.0.0.2:8080"}}`,
		"rate_limit by case":    `{"server":{"dev_mode":true},"rate_limit":{"enabled":true,"ENABLED":false}}`,
		"tls min_version":       `{"server":{"dev_mode":true},"tls":{"min_version":"1.3","Min_Version":"1.2"}}`,
		"top-level by case":     `{"node_id":"a","NODE_ID":"b","server":{"dev_mode":true}}`,
		"wrong case alone":      `{"server":{"dev_mode":true,"Listen":"127.0.0.1:9999"}}`,
		"wrong case section":    `{"Server":{"dev_mode":true}}`,
		"wrong case nested":     `{"server":{"dev_mode":true},"TLS":{"min_version":"1.2"}}`,
		"wrong case single key": `{"server":{"DEV_MODE":true}}`,
		"wrong case rate_limit": `{"server":{"dev_mode":true},"rate_limit":{"Burst":1}}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decode(t, doc)
			if err == nil || cfg != nil || !errors.Is(err, ErrMalformed) {
				t.Fatalf("want ErrMalformed, got cfg=%v err=%v", cfg, err)
			}
		})
	}
	if _, err := decode(t, `{"server":{"listen":"127.0.0.1:8080","dev_mode":true}}`); err != nil {
		t.Errorf("exact case must still work: %v", err)
	}
}

// TestReviewSymlinksAndOwnership covers review finding 15.
func TestReviewSymlinksAndOwnership(t *testing.T) {
	skipOnWindows(t)
	dir := t.TempDir()
	secret := writeFile(t, dir, "secret", "s3cret\n", 0o600)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}

	if err := CheckSecretFilePerms(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked secret accepted: %v", err)
	}
	if _, err := ReadSecretFile(link); err == nil {
		t.Error("symlinked secret read")
	}
	if _, err := decode(t, `{"server":{"dev_mode":true},"secrets":{"session_key_file":`+quote(link)+`}}`); err == nil || !errors.Is(err, ErrInvalid) {
		t.Errorf("config naming a symlinked secret: %v", err)
	}

	cfgReal := writeFile(t, dir, "real.json", `{"server":{"dev_mode":true}}`, 0o600)
	cfgLink := filepath.Join(dir, "cfg.json")
	if err := os.Symlink(cfgReal, cfgLink); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(cfgLink, nil); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlinked config file accepted: %v", err)
	}
	// A symlinked directory component is the operator's business; only the
	// final component is refused.
	parent := filepath.Join(dir, "parentlink")
	if err := os.Symlink(dir, parent); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(filepath.Join(parent, "secret")); err != nil {
		t.Errorf("symlinked parent directory rejected: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := CheckSecretFilePerms(filepath.Join(dir, "dangling")); err == nil {
		t.Error("dangling symlink accepted")
	}
}

func TestReviewOwnerCheck(t *testing.T) {
	skipOnWindows(t)
	if os.Geteuid() != 0 {
		t.Skip("changing file ownership needs root")
	}
	dir := t.TempDir()
	p := writeFile(t, dir, "s", "x", 0o600)
	if err := os.Chown(p, 54321, 54321); err != nil {
		t.Skipf("chown unsupported here: %v", err)
	}
	if err := CheckSecretFilePerms(p); err == nil || !strings.Contains(err.Error(), "owned by uid 54321") {
		t.Errorf("foreign-owned secret accepted: %v", err)
	}
	c := writeFile(t, dir, "c.json", `{"server":{"dev_mode":true}}`, 0o600)
	if err := os.Chown(c, 54321, 54321); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(c, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("foreign-owned config accepted: %v", err)
	}
}

func TestAllowedHostsConfig(t *testing.T) {
	t.Parallel()
	cfg, err := decode(t, `{"server":{"dev_mode":true}}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.EffectiveAllowedHosts(), ","); got != "127.0.0.1,localhost,127.0.0.1,::1" {
		t.Errorf("dev default = %s", got)
	}
	env := validTLSEnv(t)
	if _, err := decode(t, `{"server":{"listen":"0.0.0.0:8443"}}`, env...); err == nil || !strings.Contains(err.Error(), "allowed_hosts is required") {
		t.Errorf("wildcard listen without allowed_hosts: %v", err)
	}
	if _, err := decode(t, `{"server":{"listen":":8443"}}`, env...); err == nil {
		t.Error("empty-host wildcard accepted without allowed_hosts")
	}
	cfg, err = decode(t, `{"server":{"listen":"[::]:8443","allowed_hosts":["FD.example.com.","[::1]"]}}`, env...)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.EffectiveAllowedHosts(), ","); got != "fd.example.com,::1" {
		t.Errorf("explicit = %s", got)
	}
	if _, err := decode(t, `{"server":{"allowed_hosts":["bad host!"]}}`, env...); err == nil || !strings.Contains(err.Error(), "allowed_hosts entry") {
		t.Errorf("bad entry: %v", err)
	}
	cfg, err = decode(t, `{"server":{"listen":"0.0.0.0:8443"}}`, append(env, "FD_SERVER_ALLOWED_HOSTS= a.example , b.example,,")...)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Server.AllowedHosts, "|"); got != "a.example|b.example" {
		t.Errorf("env list = %q", got)
	}
}

func TestAuditRecordTimeout(t *testing.T) {
	t.Parallel()
	if got := Defaults().Audit.RecordTimeout.D(); got != 5*time.Second {
		t.Errorf("default = %v, want 5s", got)
	}
	// A file that does not mention it keeps the default.
	cfg, err := decode(t, `{"server":{"dev_mode":true},"audit":{"allow_non_durable":true}}`)
	if err != nil || cfg.Audit.RecordTimeout.D() != 5*time.Second {
		t.Fatalf("file without the field: %v, %v", cfg, err)
	}
	cfg, err = decode(t, `{"server":{"dev_mode":true},"audit":{"record_timeout":"2s"}}`)
	if err != nil || cfg.Audit.RecordTimeout.D() != 2*time.Second {
		t.Fatalf("file value: %v, %v", cfg, err)
	}
	cfg, err = decode(t, `{"server":{"dev_mode":true},"audit":{"record_timeout":"2s"}}`, "FD_AUDIT_RECORD_TIMEOUT=750ms")
	if err != nil || cfg.Audit.RecordTimeout.D() != 750*time.Millisecond {
		t.Fatalf("env override: %v, %v", cfg, err)
	}
	for _, bad := range []string{"0s", "99ms", "61s", "-1s"} {
		_, err := decode(t, `{"server":{"dev_mode":true},"audit":{"record_timeout":"`+bad+`"}}`)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "audit.record_timeout") {
			t.Errorf("%s: err = %v, want ErrInvalid naming audit.record_timeout", bad, err)
		}
	}
	for _, ok := range []string{"100ms", "1m"} {
		if _, err := decode(t, `{"server":{"dev_mode":true},"audit":{"record_timeout":"`+ok+`"}}`); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
