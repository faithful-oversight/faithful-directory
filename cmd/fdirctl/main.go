// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Command fdirctl is the Faithful Directory administration CLI. This file is
// deliberately thin: the commands live in internal/audit/cli.
//
// Usage:
//
//	fdirctl version
//	fdirctl audit verify --events FILE --checkpoints FILE --pubkey FILE
//
// "audit verify" checks an exported audit ledger offline. Run
// "fdirctl audit verify -h" for its options.
//
// Exit codes (the portfolio table in knowledge/14-open-source-standard.md,
// shared with cmd/faithful-directory):
//
//	0  success (for audit verify: the ledger verified)
//	1  audit verify found a problem; the ledger did not verify
//	2  usage error
//	3  an input file could not be read or parsed, or the run was interrupted
//	4  internal error
//
// Any nonzero code means the ledger was not verified.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/faithful-oversight/faithful-directory/internal/audit/cli"
	"github.com/faithful-oversight/faithful-directory/internal/version"
)

// exit is os.Exit, replaceable so a test can run main.
var exit = os.Exit

func main() {
	exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable body of main. It never calls os.Exit.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return cli.Run(ctx, args, stdout, stderr, version.String())
}
