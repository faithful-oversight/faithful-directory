// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// envPrefix is the prefix of every recognized environment variable.
const envPrefix = "FD_"

// envIgnored lists FD_ variables that other components read; they are not
// configuration overrides and are not reported as unknown.
var envIgnored = map[string]bool{"FD_CONFIG": true}

type envVar struct {
	name string
	set  func(c *Config, v string) error
}

func strVar(name string, p func(*Config) *string) envVar {
	return envVar{name, func(c *Config, v string) error { *p(c) = v; return nil }}
}

func durVar(name string, p func(*Config) *Duration) envVar {
	return envVar{name, func(c *Config, v string) error {
		var d Duration
		if err := d.UnmarshalJSON([]byte(strconv.Quote(v))); err != nil {
			return err
		}
		*p(c) = d
		return nil
	}}
}

func intVar(name string, p func(*Config) *int) envVar {
	return envVar{name, func(c *Config, v string) error {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("not an integer")
		}
		*p(c) = n
		return nil
	}}
}

func int64Var(name string, p func(*Config) *int64) envVar {
	return envVar{name, func(c *Config, v string) error {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return errors.New("not an integer")
		}
		*p(c) = n
		return nil
	}}
}

func floatVar(name string, p func(*Config) *float64) envVar {
	return envVar{name, func(c *Config, v string) error {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return errors.New("not a number")
		}
		*p(c) = n
		return nil
	}}
}

func boolVar(name string, p func(*Config) *bool) envVar {
	return envVar{name, func(c *Config, v string) error {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("not a boolean")
		}
		*p(c) = b
		return nil
	}}
}

var envVars = []envVar{
	strVar("FD_NODE_ID", func(c *Config) *string { return &c.NodeID }),
	strVar("FD_SERVER_LISTEN", func(c *Config) *string { return &c.Server.Listen }),
	{"FD_SERVER_ALLOWED_HOSTS", func(c *Config, v string) error {
		c.Server.AllowedHosts = nil
		for h := range strings.SplitSeq(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.Server.AllowedHosts = append(c.Server.AllowedHosts, h)
			}
		}
		return nil
	}},
	{"FD_SECRETS_TRUSTED_DIRS", func(c *Config, v string) error {
		c.Secrets.TrustedDirs = splitPathList(v)
		return nil
	}},
	boolVar("FD_SERVER_DEV_MODE", func(c *Config) *bool { return &c.Server.DevMode }),
	durVar("FD_SERVER_READ_HEADER_TIMEOUT", func(c *Config) *Duration { return &c.Server.ReadHeaderTimeout }),
	durVar("FD_SERVER_READ_TIMEOUT", func(c *Config) *Duration { return &c.Server.ReadTimeout }),
	durVar("FD_SERVER_WRITE_TIMEOUT", func(c *Config) *Duration { return &c.Server.WriteTimeout }),
	durVar("FD_SERVER_IDLE_TIMEOUT", func(c *Config) *Duration { return &c.Server.IdleTimeout }),
	durVar("FD_SERVER_REQUEST_TIMEOUT", func(c *Config) *Duration { return &c.Server.RequestTimeout }),
	durVar("FD_SERVER_READINESS_TIMEOUT", func(c *Config) *Duration { return &c.Server.ReadinessTimeout }),
	durVar("FD_SERVER_SHUTDOWN_TIMEOUT", func(c *Config) *Duration { return &c.Server.ShutdownTimeout }),
	intVar("FD_SERVER_MAX_HEADER_BYTES", func(c *Config) *int { return &c.Server.MaxHeaderBytes }),
	int64Var("FD_SERVER_MAX_BODY_BYTES", func(c *Config) *int64 { return &c.Server.MaxBodyBytes }),
	strVar("FD_TLS_CERT_FILE", func(c *Config) *string { return &c.TLS.CertFile }),
	strVar("FD_TLS_KEY_FILE", func(c *Config) *string { return &c.TLS.KeyFile }),
	strVar("FD_TLS_MIN_VERSION", func(c *Config) *string { return &c.TLS.MinVersion }),
	durVar("FD_TLS_RELOAD_INTERVAL", func(c *Config) *Duration { return &c.TLS.ReloadInterval }),
	boolVar("FD_RATE_LIMIT_ENABLED", func(c *Config) *bool { return &c.RateLimit.Enabled }),
	floatVar("FD_RATE_LIMIT_REQUESTS_PER_SECOND", func(c *Config) *float64 { return &c.RateLimit.RequestsPerSecond }),
	intVar("FD_RATE_LIMIT_BURST", func(c *Config) *int { return &c.RateLimit.Burst }),
	intVar("FD_RATE_LIMIT_MAX_CLIENTS", func(c *Config) *int { return &c.RateLimit.MaxClients }),
	durVar("FD_RATE_LIMIT_IDLE_TTL", func(c *Config) *Duration { return &c.RateLimit.IdleTTL }),
	strVar("FD_LOGGING_LEVEL", func(c *Config) *string { return &c.Logging.Level }),
	boolVar("FD_AUDIT_ALLOW_NON_DURABLE", func(c *Config) *bool { return &c.Audit.AllowNonDurable }),
	durVar("FD_AUDIT_RECORD_TIMEOUT", func(c *Config) *Duration { return &c.Audit.RecordTimeout }),
	strVar("FD_SECRETS_SESSION_KEY_FILE", func(c *Config) *string { return &c.Secrets.SessionKeyFile }),
	strVar("FD_SECRETS_DATABASE_PASSWORD_FILE", func(c *Config) *string { return &c.Secrets.DatabasePasswordFile }),
}

// applyEnv applies FD_ overrides from environ ("KEY=value" strings). It
// returns policy problems (never containing values), and warnings for
// unrecognized FD_ names.
func applyEnv(c *Config, environ []string) (problems, warnings []string) {
	byName := make(map[string]envVar, len(envVars))
	for _, ev := range envVars {
		byName[ev.name] = ev
	}
	given := map[string]string{}
	for _, kv := range environ {
		name, val, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, envPrefix) {
			continue
		}
		given[name] = val
	}
	names := make([]string, 0, len(given))
	for n := range given {
		names = append(names, n)
	}
	sort.Strings(names) // deterministic problem order

	for _, name := range names {
		if envIgnored[name] {
			continue
		}
		if secretLike(name) && !strings.HasSuffix(name, "_FILE") && name != "FD_SECRETS_TRUSTED_DIRS" {
			problems = append(problems, fmt.Sprintf(
				"environment variable %s: inline secrets are not accepted; use a *_FILE variable that names a file", name))
			continue
		}
		ev, ok := byName[name]
		if !ok {
			warnings = append(warnings, "ignoring unknown environment variable "+name)
			continue
		}
		if err := ev.set(c, given[name]); err != nil {
			problems = append(problems, fmt.Sprintf("environment variable %s: %v", name, err))
		}
	}
	return problems, warnings
}

// splitPathList splits an OS path list (":" on Unix, ";" on Windows),
// dropping empty entries.
func splitPathList(v string) []string {
	var out []string
	for d := range strings.SplitSeq(v, string(os.PathListSeparator)) {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}

// trustedDirsFromEnv reads FD_SECRETS_TRUSTED_DIRS before the configuration
// file is opened, because a symlinked file cannot name its own directory.
func trustedDirsFromEnv(environ []string) []string {
	var dirs []string
	for _, kv := range environ {
		if v, ok := strings.CutPrefix(kv, "FD_SECRETS_TRUSTED_DIRS="); ok {
			dirs = splitPathList(v)
		}
	}
	return dirs
}
