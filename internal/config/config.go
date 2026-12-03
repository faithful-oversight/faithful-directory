// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Sentinel errors. Use errors.Is to classify a failure from Load or Decode.
var (
	// ErrMalformed marks input that could not be read or parsed: missing
	// file, bad JSON, unknown fields, duplicate keys, trailing data.
	ErrMalformed = errors.New("config: malformed")
	// ErrInvalid marks input that parsed but failed validation, including
	// inline secrets, insecure settings and unsafe file permissions.
	ErrInvalid = errors.New("config: invalid")
)

// Redacted is the placeholder shown in place of sensitive paths.
const Redacted = "[set]"

// Duration is a time.Duration that is written in JSON as a Go duration
// string such as "30s". Bare numbers are rejected because their unit is
// ambiguous.
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("duration must be a string such as \"30s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration: %w", err)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Config is the complete server configuration.
type Config struct {
	// NodeID identifies this node in logs and audit events. Defaults to the
	// sanitized host name.
	NodeID    string          `json:"node_id"`
	Server    ServerConfig    `json:"server"`
	TLS       TLSConfig       `json:"tls"`
	RateLimit RateLimitConfig `json:"rate_limit"`
	Logging   LoggingConfig   `json:"logging"`
	Audit     AuditConfig     `json:"audit"`
	// Secrets lists files that hold secrets. Values are paths, never the
	// secrets themselves.
	Secrets SecretsConfig `json:"secrets"`

	// Meta describes where the configuration came from. Not part of the file.
	Meta Meta `json:"-"`
}

// Meta records provenance for audit and diagnostics.
type Meta struct {
	// Source is the config file path ("" when decoded from a reader).
	Source string
	// Digest is the SHA-256 (hex) of the effective configuration after
	// environment overrides. It contains no secrets: only paths are present.
	Digest string
	// Warnings are non-fatal findings, for example dev mode.
	Warnings []string
}

// ServerConfig controls the HTTP listener and its limits.
type ServerConfig struct {
	// Listen is host:port. Default 127.0.0.1:8443.
	Listen string `json:"listen"`
	// DevMode permits plain HTTP when no TLS certificate is configured, on
	// loopback addresses only. Never enable it in production.
	DevMode bool `json:"dev_mode"`

	ReadHeaderTimeout Duration `json:"read_header_timeout"`
	ReadTimeout       Duration `json:"read_timeout"`
	WriteTimeout      Duration `json:"write_timeout"`
	IdleTimeout       Duration `json:"idle_timeout"`
	// RequestTimeout bounds handler execution for API routes.
	RequestTimeout Duration `json:"request_timeout"`
	// ReadinessTimeout bounds each readiness check.
	ReadinessTimeout Duration `json:"readiness_timeout"`
	// ShutdownTimeout is the graceful shutdown deadline.
	ShutdownTimeout Duration `json:"shutdown_timeout"`

	// AllowedHosts lists the Host header values (names or IP literals, no
	// port) the server answers; anything else gets 421. This blocks DNS
	// rebinding. When empty it defaults to the host part of Listen, plus
	// localhost, 127.0.0.1 and ::1 in dev mode. Probes on /healthz and /readyz
	// are exempt so orchestrators that probe by pod IP keep working.
	AllowedHosts []string `json:"allowed_hosts"`

	MaxHeaderBytes int   `json:"max_header_bytes"`
	MaxBodyBytes   int64 `json:"max_body_bytes"`
}

// TLSConfig controls the server certificate and protocol floor.
type TLSConfig struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// MinVersion is "1.2" (default) or "1.3".
	MinVersion string `json:"min_version"`
	// ReloadInterval is the minimum time between certificate file checks.
	ReloadInterval Duration `json:"reload_interval"`
}

// RateLimitConfig controls the per-client token bucket.
type RateLimitConfig struct {
	Enabled           bool    `json:"enabled"`
	RequestsPerSecond float64 `json:"requests_per_second"`
	Burst             int     `json:"burst"`
	// MaxClients bounds limiter memory; least recently used clients are
	// evicted beyond it.
	MaxClients int      `json:"max_clients"`
	IdleTTL    Duration `json:"idle_ttl"`
}

// LoggingConfig controls log output.
type LoggingConfig struct {
	// Level is debug, info, warn or error.
	Level string `json:"level"`
}

// AuditConfig controls how the server treats its audit sink.
type AuditConfig struct {
	// AllowNonDurable lets the server start with an audit sink that does not
	// durably record events, such as the log-only interim sink. Default false:
	// the server refuses to start. It exists for developer workstations until
	// the audit ledger is wired into the binary. Never enable it in production.
	AllowNonDurable bool `json:"allow_non_durable"`
	// RecordTimeout bounds every delivery of a server audit event to the
	// sink (startup, shutdown, TLS reload and request rejections). A sink
	// that has not returned by then is treated as failed: startup refuses to
	// run, and later deliveries fail fast while one abandoned call is still
	// outstanding. Default 5s; allowed range 100ms to 1m.
	RecordTimeout Duration `json:"record_timeout"`
}

// SecretsConfig lists secret file paths. Each file must be mode 0600 or
// stricter on Unix.
type SecretsConfig struct {
	SessionKeyFile       string `json:"session_key_file"`
	DatabasePasswordFile string `json:"database_password_file"`
	// TrustedDirs lists absolute directories into which a symlinked secret or
	// TLS key may resolve. Empty (the default) refuses every symlink. Kubernetes
	// secret volumes link each file through "..data", so a deployment sets
	// ["/var/run/secrets", "/etc/faithful-directory"] (the directories the
	// volumes are mounted under). The resolved target must still be a regular
	// file with owner and mode checks passing; only root or the service user
	// should be able to write in these directories. The same list, from
	// FD_SECRETS_TRUSTED_DIRS, also lets a symlinked configuration file load;
	// the configuration file cannot authorize its own location.
	TrustedDirs []string `json:"trusted_dirs"`
}

// Defaults returns the secure default configuration.
func Defaults() Config {
	return Config{
		Server: ServerConfig{
			Listen:            "127.0.0.1:8443",
			ReadHeaderTimeout: Duration(10 * time.Second),
			ReadTimeout:       Duration(30 * time.Second),
			WriteTimeout:      Duration(60 * time.Second),
			IdleTimeout:       Duration(120 * time.Second),
			RequestTimeout:    Duration(30 * time.Second),
			ReadinessTimeout:  Duration(2 * time.Second),
			ShutdownTimeout:   Duration(30 * time.Second),
			MaxHeaderBytes:    16 << 10,
			MaxBodyBytes:      1 << 20,
		},
		TLS: TLSConfig{
			MinVersion:     "1.2",
			ReloadInterval: Duration(30 * time.Second),
		},
		RateLimit: RateLimitConfig{
			Enabled:           true,
			RequestsPerSecond: 5,
			Burst:             20,
			MaxClients:        10000,
			IdleTTL:           Duration(10 * time.Minute),
		},
		Logging: LoggingConfig{Level: "info"},
		Audit:   AuditConfig{RecordTimeout: Duration(5 * time.Second)},
	}
}

// TLSEnabled reports whether a certificate and key are configured.
func (c *Config) TLSEnabled() bool {
	return c.TLS.CertFile != "" && c.TLS.KeyFile != ""
}

// Redacted returns a copy that is safe to print: secret and private-key file
// paths are replaced with "[set]" (or left empty when unset).
func (c *Config) Redacted() Config {
	mask := func(s string) string {
		if s == "" {
			return ""
		}
		return Redacted
	}
	out := *c
	out.TLS.KeyFile = mask(c.TLS.KeyFile)
	out.Secrets.SessionKeyFile = mask(c.Secrets.SessionKeyFile)
	out.Secrets.DatabasePasswordFile = mask(c.Secrets.DatabasePasswordFile)
	out.Meta.Warnings = append([]string(nil), c.Meta.Warnings...)
	return out
}

// EffectiveAllowedHosts returns the lower-cased Host values the server
// accepts: AllowedHosts when set, otherwise the listen host (unless it is a
// wildcard) and, in dev mode, the loopback names.
func (c *Config) EffectiveAllowedHosts() []string {
	var out []string
	if len(c.Server.AllowedHosts) > 0 {
		for _, h := range c.Server.AllowedHosts {
			out = append(out, strings.ToLower(strings.Trim(strings.TrimSuffix(h, "."), "[]")))
		}
		return out
	}
	if host, _, err := net.SplitHostPort(c.Server.Listen); err == nil && !isWildcardHost(host) {
		out = append(out, strings.ToLower(host))
	}
	if c.Server.DevMode {
		out = append(out, "localhost", "127.0.0.1", "::1")
	}
	return out
}

// isWildcardHost reports whether host listens on every interface.
func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}
