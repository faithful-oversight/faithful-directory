// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
// SPDX-License-Identifier: Apache-2.0

// Package cli implements the fdirctl command line, so cmd/fdirctl stays a
// thin main. Run takes its arguments and writers explicitly and never calls
// os.Exit, which makes every path testable.
//
// Commands:
//
//	fdirctl version
//	fdirctl audit verify --events FILE --checkpoints FILE --pubkey FILE
//	    [--key-id ID] [--expect-head SEQ:HASH] [--min-checkpoint-seq N]
//	    [--allow-unanchored N]
//	    [--pseudonym-key FILE --pseudonym-key-id ID]
//	    [--anchor-seq N --anchor-hash HEX]
//
// "audit verify" checks a ledger export offline: sequence continuity, hash
// chain, event hashes, checkpoint signatures and links. It needs no running
// system and no trust in the process that wrote the files.
//
// Exit codes, for scripts and auditors:
//
//	0  the ledger verified
//	1  verification failed; the report names the first problem
//	64 usage error (bad flags or arguments), as in cmd/faithful-directory
//	3  the inputs could not be read or parsed, or the run was interrupted
//
// Any nonzero code means the ledger was not verified. Exit 3 is not "the tool
// broke, ignore it": a corrupt or truncated file is reported this way.
package cli
