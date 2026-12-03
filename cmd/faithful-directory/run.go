// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/faithful-oversight/faithful-directory/internal/config"
	"github.com/faithful-oversight/faithful-directory/internal/logging"
	"github.com/faithful-oversight/faithful-directory/internal/server"
	"github.com/faithful-oversight/faithful-directory/internal/version"
)

// Process exit codes, the portfolio table. Documented in main.go. A
// configuration that cannot be read and one that is invalid are both input
// errors (3); stderr tells them apart.
const (
	exitOK               = 0
	exitUsage            = 2
	exitConfigUnreadable = 3
	exitConfigInvalid    = 3
	exitRuntime          = 4
	service              = "faithful-directory"
	configEnvVar         = "FD_CONFIG"
)

var signalContext = server.SignalContext

// say and sayln write operator-facing text. A failed write to stdout or
// stderr has no recovery path, so the error is deliberately dropped here, in
// one place.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
func sayln(w io.Writer, s string)              { _, _ = fmt.Fprintln(w, s) }

// envLookup returns the value of name from "KEY=value" entries.
func envLookup(environ []string, name string) string {
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// run is the testable body of main. It never calls os.Exit.
func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(service, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		configPath = fs.String("config", envLookup(environ, configEnvVar), "path to the JSON configuration file (or set "+configEnvVar+")")
		showVer    = fs.Bool("version", false, "print version and exit")
		check      = fs.Bool("check-config", false, "validate the configuration, print it redacted, and exit")
		devAudit   = fs.Bool("dev-allow-log-audit", false, "DEVELOPMENT ONLY: allow the non-durable log-only audit sink (same as audit.allow_non_durable)")
	)
	fs.Usage = func() {
		say(stderr, "Usage: %s --config FILE [--check-config] [--dev-allow-log-audit]\n       %s --version\n\nExit codes: 0 ok, 2 usage error, 3 configuration unreadable, malformed or invalid, 4 internal or runtime failure.\n\n", service, service)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		say(stderr, "unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		fs.Usage()
		return exitUsage
	}
	if *showVer {
		say(stdout, "%s %s\n", service, version.String())
		return exitOK
	}
	if *configPath == "" {
		sayln(stderr, "a configuration file is required: use --config or "+configEnvVar)
		fs.Usage()
		return exitUsage
	}

	if *devAudit {
		// Applied as an override before loading so the digest, warnings and
		// --check-config output all reflect it. Later entries win.
		environ = append(slices.Clip(environ), "FD_AUDIT_ALLOW_NON_DURABLE=true")
	}
	cfg, err := config.Load(*configPath, environ)
	if err != nil {
		say(stderr, "configuration error: %v\n", err)
		return configExitCode(err)
	}

	if *check {
		return checkConfig(cfg, stdout, stderr)
	}
	return serve(ctx, cfg, stderr)
}

// binarySink is the audit sink this binary wires in: the interim log sink
// until the ledger is connected (Phase 1). --check-config asks the same
// durability question about it that start-up does.
func binarySink(logger *slog.Logger) server.AuditSink { return server.LogAuditSink{Logger: logger} }

func configExitCode(err error) int {
	if errors.Is(err, config.ErrInvalid) {
		return exitConfigInvalid
	}
	return exitConfigUnreadable
}

// checkConfig verifies that the TLS pair actually loads, then prints the
// redacted configuration. Warnings go to stderr so stdout stays valid JSON.
func checkConfig(cfg *config.Config, stdout, stderr io.Writer) int {
	if cfg.TLSEnabled() {
		if _, err := server.NewConfigCertReloader(cfg, server.ReloaderOptions{}); err != nil {
			say(stderr, "configuration error: tls: %v\n", err)
			return exitConfigInvalid
		}
	}
	// The same decision server.New makes at start-up, so --check-config exits
	// 3 exactly when running would refuse to start.
	if err := server.CheckAuditDurability(binarySink(nil), cfg); err != nil {
		say(stderr, "configuration error: %v\n", err)
		return exitConfigInvalid
	}
	for _, w := range cfg.Meta.Warnings {
		say(stderr, "WARNING: %s\n", w)
	}
	red := cfg.Redacted()
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(red); err != nil {
		say(stderr, "cannot print configuration: %v\n", err)
		return exitRuntime
	}
	say(stderr, "configuration OK (sha256 %s)\n", cfg.Meta.Digest)
	return exitOK
}

func serve(ctx context.Context, cfg *config.Config, stderr io.Writer) int {
	level, err := logging.ParseLevel(cfg.Logging.Level) // validated already; fail safe anyway
	if err != nil {
		level = slog.LevelInfo
	}
	logger := logging.New(logging.Options{
		Writer: stderr, Level: level, Service: service, Version: version.Version, Node: cfg.NodeID,
	})
	logger.Info("starting", slog.String("build", version.String()),
		slog.String("config_source", cfg.Meta.Source), slog.String("config_sha256", cfg.Meta.Digest))

	// The notice goes straight to stderr, not through the logger, so the
	// configured log level (for example "error") cannot hide it.
	if cfg.Audit.AllowNonDurable {
		say(stderr, "WARNING: AUDIT IS NOT DURABLE: audit events go only to the log, which has no tamper evidence (audit.allow_non_durable / --dev-allow-log-audit). Development use only; /readyz reports \"audit\":\"non_durable\".\n")
	}

	// Interim sink: audit events are written to the log until the ledger is
	// connected (Phase 1). LogAuditSink is not durable, so server.New refuses
	// it unless audit.allow_non_durable or --dev-allow-log-audit is set.
	srv, err := server.New(server.Options{Config: cfg, Logger: logger, Audit: binarySink(logger)})
	if err != nil {
		logger.Error("cannot create server", slog.String("error", err.Error()))
		return exitRuntime
	}
	if err := srv.Run(ctx); err != nil {
		logger.Error("server failed", slog.String("error", err.Error()))
		return exitRuntime
	}
	return exitOK
}
