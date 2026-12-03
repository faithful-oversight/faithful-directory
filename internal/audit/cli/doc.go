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
// --pubkey takes either one PEM public key, which stands for one key id
// (--key-id) and signs every checkpoint, or a key list with a line per key:
//
//	<key_id> <hex or base64 raw key> [last-seq=N] [not-after=RFC3339]
//
// After a key rotation, give each retired key a bound. A checkpoint signed by
// that key with a sequence number above N, or dated after the time, fails as
// checkpoint_key_retired. A line with no bound trusts the key at every
// sequence number, so bound every retired key. A bound needs a key list: a
// PEM key is a single key and cannot be retired.
//
// Exit codes, for scripts and auditors:
//
//	0  the ledger verified
//	1  verification failed; the report names the first problem
//	2  usage error (bad flags or arguments)
//	3  the inputs could not be read or parsed, or the run was interrupted
//	4  internal error: the tool failed in a way no input explains
//
// This is the portfolio exit-code table (knowledge/14-open-source-standard.md),
// shared with cmd/faithful-directory. Exit 1 is the "findings" code: it alone
// says the ledger itself did not verify. Any nonzero code means the ledger was
// not verified. Exit 3 is not "the tool broke, ignore it": a corrupt or
// truncated file is reported this way.
package cli
