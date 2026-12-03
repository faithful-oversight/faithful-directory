// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ValidationError lists every problem found. It matches ErrInvalid.
type ValidationError struct {
	Problems []string
}

// Error implements error.
func (e *ValidationError) Error() string {
	return fmt.Sprintf("config: invalid: %d problem(s):\n  - %s", len(e.Problems), strings.Join(e.Problems, "\n  - "))
}

// Is lets errors.Is(err, ErrInvalid) succeed.
func (e *ValidationError) Is(target error) bool { return target == ErrInvalid }

var (
	nodeIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	invalidID  = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

type problems []string

func (p *problems) addf(format string, a ...any) { *p = append(*p, fmt.Sprintf(format, a...)) }

func (p *problems) durRange(name string, d Duration, lo, hi time.Duration) {
	if got := d.D(); got < lo || got > hi {
		p.addf("%s must be between %s and %s (got %s)", name, lo, hi, got)
	}
}

// Validate checks the configuration and returns a *ValidationError listing
// every problem, or nil. It only stats files; it never reads secrets.
func (c *Config) Validate() error {
	var p problems
	if !nodeIDRe.MatchString(c.NodeID) {
		p.addf("node_id must match %s", nodeIDRe)
	}
	c.validateListen(&p)
	c.validateTLS(&p)
	c.validateLimits(&p)
	c.validateRateLimit(&p)
	if _, ok := levels[strings.ToLower(c.Logging.Level)]; !ok {
		p.addf("logging.level must be one of debug, info, warn, error (got %q)", c.Logging.Level)
	}
	for i, d := range c.Secrets.TrustedDirs {
		if !filepath.IsAbs(d) || isRootPath(d) {
			p.addf("secrets.trusted_dirs[%d]: must be an absolute directory other than a filesystem or volume root", i)
		} else if rd, err := filepath.EvalSymlinks(d); err == nil && isRootPath(rd) {
			p.addf("secrets.trusted_dirs[%d]: resolves to a filesystem or volume root", i)
		}
	}
	for name, path := range map[string]string{
		"secrets.session_key_file":       c.Secrets.SessionKeyFile,
		"secrets.database_password_file": c.Secrets.DatabasePasswordFile,
	} {
		if path == "" {
			continue
		}
		if err := CheckSecretFilePermsTrusted(path, c.Secrets.TrustedDirs); err != nil {
			p.addf("%s: %v", name, err)
		}
	}
	if len(p) == 0 {
		return nil
	}
	sort.Strings(p) // map iteration above is random; keep output deterministic
	return &ValidationError{Problems: p}
}

var levels = map[string]struct{}{"debug": {}, "info": {}, "warn": {}, "error": {}}

// validateLimits checks timeouts and size limits.
func (c *Config) validateLimits(p *problems) {
	s := &c.Server
	p.durRange("server.read_header_timeout", s.ReadHeaderTimeout, time.Second, time.Minute)
	p.durRange("server.read_timeout", s.ReadTimeout, time.Second, 10*time.Minute)
	p.durRange("server.write_timeout", s.WriteTimeout, time.Second, 10*time.Minute)
	p.durRange("server.idle_timeout", s.IdleTimeout, time.Second, time.Hour)
	p.durRange("server.request_timeout", s.RequestTimeout, time.Second, 10*time.Minute)
	p.durRange("server.readiness_timeout", s.ReadinessTimeout, 100*time.Millisecond, time.Minute)
	p.durRange("server.shutdown_timeout", s.ShutdownTimeout, time.Second, 10*time.Minute)
	p.durRange("audit.record_timeout", c.Audit.RecordTimeout, 100*time.Millisecond, time.Minute)
	if s.ReadHeaderTimeout > s.ReadTimeout {
		p.addf("server.read_header_timeout must not exceed server.read_timeout")
	}
	if s.RequestTimeout > s.WriteTimeout {
		p.addf("server.request_timeout must not exceed server.write_timeout")
	}
	if s.MaxHeaderBytes < 1<<10 || s.MaxHeaderBytes > 1<<20 {
		p.addf("server.max_header_bytes must be between 1024 and 1048576 (got %d)", s.MaxHeaderBytes)
	}
	if s.MaxBodyBytes < 1 || s.MaxBodyBytes > 64<<20 {
		p.addf("server.max_body_bytes must be between 1 and 67108864 (got %d)", s.MaxBodyBytes)
	}
}

// validateRateLimit checks the limiter settings when it is enabled.
func (c *Config) validateRateLimit(p *problems) {
	r := &c.RateLimit
	if !r.Enabled {
		return
	}
	if !(r.RequestsPerSecond > 0 && r.RequestsPerSecond <= 10000) {
		p.addf("rate_limit.requests_per_second must be greater than 0 and at most 10000")
	}
	if r.Burst < 1 || r.Burst > 100000 {
		p.addf("rate_limit.burst must be between 1 and 100000 (got %d)", r.Burst)
	}
	if r.MaxClients < 100 || r.MaxClients > 1000000 {
		p.addf("rate_limit.max_clients must be between 100 and 1000000 (got %d)", r.MaxClients)
	}
	p.durRange("rate_limit.idle_ttl", r.IdleTTL, time.Second, 24*time.Hour)
}

// validateListen checks the listen address and the dev-mode restriction.
func (c *Config) validateListen(p *problems) {
	host, port, err := net.SplitHostPort(c.Server.Listen)
	if err != nil {
		p.addf("server.listen must be host:port (got %q)", c.Server.Listen)
		return
	}
	if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
		p.addf("server.listen port must be between 1 and 65535 (got %q)", port)
	}
	if host != "" && net.ParseIP(host) == nil && !hostnameRe.MatchString(host) {
		p.addf("server.listen host %q is not an IP address or host name", host)
	}
	for _, h := range c.Server.AllowedHosts {
		if net.ParseIP(strings.Trim(h, "[]")) == nil && !hostnameRe.MatchString(strings.TrimSuffix(h, ".")) {
			p.addf("server.allowed_hosts entry %q is not a host name or IP address (omit the port)", h)
		}
	}
	if len(c.EffectiveAllowedHosts()) == 0 {
		p.addf("server.allowed_hosts is required when listening on a wildcard address (it lists the names clients use to reach this server)")
	}
	if c.Server.DevMode && !isLoopbackHost(host) {
		p.addf("server.dev_mode=true is only allowed on a loopback listen address (got %q)", c.Server.Listen)
	}
}

// validateTLS checks the certificate settings, the protocol floor, and that
// plain HTTP is only used in dev mode.
func (c *Config) validateTLS(p *problems) {
	hasCert, hasKey := c.TLS.CertFile != "", c.TLS.KeyFile != ""
	switch {
	case hasCert != hasKey:
		p.addf("tls.cert_file and tls.key_file must be set together")
	case !hasCert && !c.Server.DevMode:
		p.addf("TLS is required: set tls.cert_file and tls.key_file (plain HTTP is only allowed with server.dev_mode=true on a loopback address)")
	}
	if c.TLS.MinVersion != "1.2" && c.TLS.MinVersion != "1.3" {
		p.addf("tls.min_version must be \"1.2\" or \"1.3\" (got %q)", c.TLS.MinVersion)
	}
	p.durRange("tls.reload_interval", c.TLS.ReloadInterval, time.Second, 24*time.Hour)

	if hasCert {
		if fi, err := os.Stat(c.TLS.CertFile); err != nil {
			p.addf("tls.cert_file: %v", err)
		} else if !fi.Mode().IsRegular() {
			p.addf("tls.cert_file: %s is not a regular file", c.TLS.CertFile)
		}
	}
	if hasKey {
		if err := CheckSecretFilePermsTrusted(c.TLS.KeyFile, c.Secrets.TrustedDirs); err != nil {
			p.addf("tls.key_file: %v", err)
		}
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Warnings returns non-fatal findings that operators should see. The
// development-mode warning is deliberately loud.
func (c *Config) Warnings() []string {
	var w []string
	if c.Server.DevMode && !c.TLSEnabled() {
		w = append(w, "INSECURE DEVELOPMENT MODE: serving plain HTTP without TLS. Credentials and sessions are exposed to anyone who can observe this traffic. Never use server.dev_mode outside a developer workstation.")
	} else if c.Server.DevMode {
		w = append(w, "server.dev_mode is enabled; it has no effect while TLS is configured, but remove it from production configuration.")
	}
	if c.Audit.AllowNonDurable {
		w = append(w, "AUDIT IS NOT DURABLE: audit.allow_non_durable is enabled, so security events may be written only to the log, which has no tamper evidence and can lose records. Never use this outside a developer workstation.")
	}
	if !c.RateLimit.Enabled {
		w = append(w, "rate limiting is disabled; authentication endpoints will not be throttled")
	}
	if strings.EqualFold(c.Logging.Level, "debug") {
		w = append(w, "debug logging is enabled; it is verbose and should not be left on in production")
	}
	return w
}

// SanitizeNodeID turns an arbitrary host name into a valid node ID.
func SanitizeNodeID(s string) string {
	s = strings.Trim(invalidID.ReplaceAllString(s, "-"), "-._")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "node"
	}
	return s
}
