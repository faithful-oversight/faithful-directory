// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Command faithful-directory is the Faithful Directory server.
//
// Usage:
//
//	faithful-directory --config /etc/faithful-directory/config.json
//	faithful-directory --config config.json --check-config
//	faithful-directory --version
//
// --check-config exits 3 exactly when start-up would refuse to run,
// including when the audit sink is not durable and audit.allow_non_durable
// (or --dev-allow-log-audit) is not set. Both use server.CheckAuditDurability.
//
// The configuration path may also be given in the FD_CONFIG environment
// variable. Individual settings can be overridden with FD_* environment
// variables (see internal/config). Secrets are never accepted inline.
//
// Exit codes (the portfolio table in knowledge/14-open-source-standard.md,
// shared with fdirctl):
//
//	0  success (clean shutdown, valid --check-config, --version)
//	1  not used: the portfolio's "findings" code, which a server has none of
//	2  command-line usage error
//	3  configuration input error: the file could not be read or parsed
//	   (missing file, bad JSON, unknown field, duplicate key), or parsed but
//	   is invalid or unsafe (failed validation, inline secret, loose file
//	   permissions, unloadable TLS certificate). The message on stderr says
//	   which.
//	4  internal error: a runtime failure (cannot listen, audit sink refused
//	   or timed out at startup, stop event not recorded, shutdown deadline
//	   exceeded, ...)
package main

import (
	"context"
	"os"
)

func main() {
	ctx, stop := signalContext(context.Background())
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
