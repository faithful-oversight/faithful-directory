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
// The configuration path may also be given in the FD_CONFIG environment
// variable. Individual settings can be overridden with FD_* environment
// variables (see internal/config). Secrets are never accepted inline.
//
// Exit codes:
//
//	0   success (clean shutdown, valid --check-config, --version)
//	1   runtime failure (cannot listen, audit sink refused startup,
//	    shutdown deadline exceeded, ...)
//	2   configuration could not be read or parsed (missing file, bad JSON,
//	    unknown field, duplicate key)
//	3   configuration parsed but is invalid or unsafe (failed validation,
//	    inline secret, loose file permissions, unloadable TLS certificate)
//	64  command-line usage error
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
