// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// Exit codes returned by Run. They are part of the command's interface and
// follow the portfolio contract in knowledge/14-open-source-standard.md
// (0 ok, 1 findings, 2 usage, 3 input error, 4 internal error), the same
// table as cmd/faithful-directory.
const (
	// ExitOK means the ledger verified.
	ExitOK = 0
	// ExitVerifyFailed is the contract's "findings" code: verification ran and
	// found a problem, so the ledger did not verify. It is the only code that
	// means the ledger itself is bad; every other nonzero code means it was
	// not (or could not be) verified.
	ExitVerifyFailed = 1
	// ExitUsage means the command line was wrong.
	ExitUsage = 2
	// ExitInput means an input could not be read or parsed, or the run was interrupted.
	ExitInput = 3
	// ExitInternal means the tool failed in a way no input explains. The
	// ledger was not verified.
	ExitInternal = 4
)

const program = "fdirctl"

// say writes operator-facing text. A failed write to stdout or stderr has no
// recovery path, so the error is dropped in this one place.
func say(w io.Writer, format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }

// Run executes one fdirctl command line and returns the process exit code.
// version is the build description printed by "fdirctl version".
func Run(ctx context.Context, args []string, stdout, stderr io.Writer, version string) int {
	if len(args) == 0 {
		usage(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "version", "--version", "-version":
		if len(args) > 1 {
			say(stderr, "%s version takes no arguments\n", program)
			return ExitUsage
		}
		say(stdout, "%s %s\n", program, version)
		return ExitOK
	case "help", "--help", "-h", "-help":
		usage(stdout)
		return ExitOK
	case "audit":
		return runAudit(ctx, args[1:], stdout, stderr)
	default:
		say(stderr, "unknown command %q\n\n", args[0])
		usage(stderr)
		return ExitUsage
	}
}

func usage(w io.Writer) {
	say(w, `Usage:
  %[1]s version
  %[1]s audit verify --events FILE --checkpoints FILE --pubkey FILE [options]

Commands:
  version        print the build version
  audit verify   check an exported audit ledger offline

Run "%[1]s audit verify -h" for the verify options and exit codes.
`, program)
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "verify" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
			usage(stdout)
			return ExitOK
		}
		say(stderr, "usage: %s audit verify --events FILE --checkpoints FILE --pubkey FILE\n", program)
		return ExitUsage
	}
	return runVerify(ctx, args[1:], stdout, stderr)
}

// verifyArgs holds the parsed flags of "audit verify".
type verifyArgs struct {
	events, checkpoints, pubkey string
	pseudonymKey, pseudonymID   string
	anchorSeq                   uint64
	anchorHash                  string
	anchorSeqSet                bool
	expectHead                  string
	minCheckpointSeq            uint64
	allowUnanchored             uint64
	keyID                       string
}

func parseVerifyArgs(args []string, stderr io.Writer) (verifyArgs, int, bool) {
	var a verifyArgs
	fs := flag.NewFlagSet(program+" audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&a.events, "events", "", "events file (JSON Lines), required")
	fs.StringVar(&a.checkpoints, "checkpoints", "", "checkpoints file (JSON Lines), required")
	fs.StringVar(&a.pubkey, "pubkey", "", "checkpoint public keys, required: a PEM Ed25519 public key (trusted for ONE key id, see --key-id), or lines of '<key_id> <hex or base64 raw key> [last-seq=N] [not-after=RFC3339]'; the optional fields bound a retired key (it may sign no checkpoint past that sequence number or time), and only a key list can carry them")
	fs.StringVar(&a.keyID, "key-id", "", "with a PEM --pubkey: the key id that key stands for. Every checkpoint and event must carry exactly this key id, and the key has no bound. Without it, the first checkpoint's key id is used, and every other record must match it")
	fs.StringVar(&a.pseudonymKey, "pseudonym-key", "", "file holding the pseudonymization key as hex or base64; needed to verify full-form events that carry personal data")
	fs.StringVar(&a.pseudonymID, "pseudonym-key-id", "", "key id of the pseudonymization key; required with --pseudonym-key")
	fs.Uint64Var(&a.anchorSeq, "anchor-seq", 0, "start mid-chain: sequence number of the last trusted event (with --anchor-hash)")
	fs.StringVar(&a.anchorHash, "anchor-hash", "", "start mid-chain: hash of the last trusted event (with --anchor-seq)")
	fs.StringVar(&a.expectHead, "expect-head", "", "fail unless the ledger holds this event: 'SEQ:HASH' (64 hex digits), taken from a copy kept off the ledger host such as the SIEM's newest audit.checkpoint")
	fs.Uint64Var(&a.minCheckpointSeq, "min-checkpoint-seq", 0, "fail unless a signed checkpoint covers at least this sequence number")
	fs.Uint64Var(&a.allowUnanchored, "allow-unanchored", 0, "accept at most this many newest events beyond the last signed checkpoint; the default 0 fails any unsigned tail, because it cannot be told from a rewritten or truncated one")
	fs.Usage = func() {
		say(stderr, "Usage: %s audit verify --events FILE --checkpoints FILE --pubkey FILE [options]\n\nOptions:\n", program)
		fs.PrintDefaults()
		say(stderr, "\nExit codes: 0 verified, 1 verification failed, 2 usage error, 3 input could not be read or parsed, 4 internal error.\nAny nonzero code means the ledger was not verified.\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return a, ExitOK, false
		}
		return a, ExitUsage, false
	}
	fs.Visit(func(f *flag.Flag) { a.anchorSeqSet = a.anchorSeqSet || f.Name == "anchor-seq" })
	if msg := a.problem(fs.NArg(), fs.Args()); msg != "" {
		say(stderr, "%s\n", msg)
		fs.Usage()
		return a, ExitUsage, false
	}
	return a, ExitOK, true
}

// problem returns what is wrong with the combination of flags, or "".
func (a verifyArgs) problem(nargs int, rest []string) string {
	switch {
	case nargs > 0:
		return "unexpected arguments: " + strings.Join(rest, " ")
	case a.events == "":
		return "--events is required"
	case a.checkpoints == "":
		return "--checkpoints is required"
	case a.pubkey == "":
		return "--pubkey is required"
	case (a.pseudonymKey == "") != (a.pseudonymID == ""):
		return "--pseudonym-key and --pseudonym-key-id go together"
	case a.anchorSeqSet != (a.anchorHash != ""):
		return "--anchor-seq and --anchor-hash go together"
	}
	return ""
}
